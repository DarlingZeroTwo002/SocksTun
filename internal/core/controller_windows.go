//go:build windows

package core

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	t2sengine "github.com/xjasonlyu/tun2socks/v2/engine"
	"golang.org/x/sys/windows"

	"sockstun/internal/leakguard"
	"sockstun/internal/logx"
	"sockstun/internal/netsys"
	"sockstun/internal/probe"
)

var ErrUserDeclined = errors.New("用户取消开启")

// State is the lifecycle state shown in the tray and log window.
type State string

const (
	StateDisabled  State = "disabled"
	StateEnabling  State = "enabling"
	StateEnabled   State = "enabled"
	StateDisabling State = "disabling"
	StateError     State = "error"
)

// Config controls the local proxy and optional manual bypass endpoints.
type Config struct {
	ProxyAddr   string
	ExtraBypass []netip.Addr
	ProbeWait   time.Duration
	ExeDir      string
	// AutoBlockLeak is the remembered user option for the optional STUN/UDP
	// firewall rule applied after TUN setup.
	AutoBlockLeak bool
}

// Status is an immutable snapshot for the UI.
type Status struct {
	State           State
	Since           time.Time
	LastError       string
	ProxyAddr       string
	Baseline        netsys.Baseline
	TunLUID         uint64
	Upstreams       []netip.Addr
	Routes          []netsys.RouteSpec
	Probe           probe.Result
	DefaultInfo     string
	BlockLeakWanted bool
	LeakGuardActive bool
	LeakGuardKind   string
}

// Controller serializes tray toggles and owns the tun2socks engine lifecycle.
type Controller struct {
	opMu sync.Mutex
	mu   sync.RWMutex

	cfg          Config
	log          *logx.Logger
	guard        *leakguard.Guard
	shutdownOnce sync.Once

	state     State
	since     time.Time
	lastErr   error
	active    *SavedState
	probe     probe.Result
	upstreams []netip.Addr
	blockLeak bool
}

func NewController(cfg Config, log *logx.Logger) *Controller {
	if cfg.ProxyAddr == "" {
		cfg.ProxyAddr = "127.0.0.1:10808"
	}
	if cfg.ProbeWait <= 0 {
		cfg.ProbeWait = 2 * time.Second
	}
	if cfg.ExeDir == "" {
		if exe, err := os.Executable(); err == nil {
			cfg.ExeDir = filepath.Dir(exe)
		}
	}
	return &Controller{
		cfg: cfg, log: log, guard: leakguard.New(log),
		state: StateDisabled, since: time.Now(), blockLeak: cfg.AutoBlockLeak,
	}
}

func (c *Controller) setState(s State, err error) {
	c.mu.Lock()
	c.state = s
	c.since = time.Now()
	c.lastErr = err
	c.mu.Unlock()
}

// Status returns a copy safe for concurrent UI reads.
func (c *Controller) Status() Status {
	c.mu.RLock()
	defer c.mu.RUnlock()
	st := Status{
		State:           c.state,
		Since:           c.since,
		ProxyAddr:       c.cfg.ProxyAddr,
		Probe:           c.probe,
		BlockLeakWanted: c.blockLeak,
	}
	if c.lastErr != nil {
		st.LastError = c.lastErr.Error()
	}
	st.Upstreams = append(st.Upstreams, c.upstreams...)
	if c.active != nil {
		st.Baseline = c.active.Baseline
		st.TunLUID = c.active.TunLUID
		st.Routes = append(st.Routes, c.active.Routes...)
		if c.active.HasTunDefault {
			st.Routes = append(st.Routes, c.active.TunDefault)
		}
	}
	if d, err := netsys.SelectedIPv4Default(); err == nil {
		st.DefaultInfo = fmt.Sprintf("%s via %s（有效跃点 %d）", d.InterfaceName, d.NextHop, d.Effective)
	}
	st.LeakGuardActive = c.guard.Active()
	st.LeakGuardKind = c.guard.Mechanism()
	return st
}

// HasActiveSession reports whether routes from a session still need cleanup.
func (c *Controller) HasActiveSession() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.active != nil
}

// LeakGuardActive reports whether this session applied the optional built-in
// firewall block.
func (c *Controller) LeakGuardActive() bool { return c.guard.Active() }

// SetBlockLeak changes the optional STUN/UDP firewall block at runtime and
// immediately applies/removes it when takeover is active.
func (c *Controller) SetBlockLeak(want bool) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	c.mu.Lock()
	state := c.state
	c.mu.Unlock()
	if want {
		if state == StateEnabled {
			if err := c.guard.Apply(); err != nil {
				return err
			}
		}
	} else {
		if err := c.guard.Remove(); err != nil {
			return err
		}
	}
	c.mu.Lock()
	c.blockLeak = want
	c.mu.Unlock()
	return nil
}

func (c *Controller) proxyOwner() (uint32, string, []netip.Addr, error) {
	host, portStr, err := net.SplitHostPort(c.cfg.ProxyAddr)
	if err != nil {
		return 0, "", nil, fmt.Errorf("代理地址无效: %w", err)
	}
	if host != "127.0.0.1" && host != "localhost" {
		return 0, "", nil, errors.New("当前版本仅支持 127.0.0.1 上的本地 SOCKS5 代理")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return 0, "", nil, errors.New("本地代理端口无效")
	}
	pid, err := netsys.FindProxyOwner(uint16(port))
	if err != nil {
		return 0, "", nil, err
	}
	name := netsys.ProcessImageName(pid)
	endpoints, err := netsys.ProxyPublicEndpoints(pid)
	if err != nil {
		return pid, name, nil, err
	}
	return pid, name, endpoints, nil
}

func bypassSpecs(base netsys.Baseline, upstreams []netip.Addr, extras []netip.Addr) ([]netsys.RouteSpec, error) {
	if base.LUID == 0 {
		return nil, errors.New("缺少原始默认接口")
	}
	var prefixes []netip.Prefix
	seen := map[netip.Prefix]bool{}
	addAddr := func(ip netip.Addr, why string) error {
		ip = ip.Unmap()
		if !ip.Is4() || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() {
			return fmt.Errorf("%s 不是可用的 IPv4 单播地址: %s", why, ip)
		}
		for _, existing := range prefixes {
			if existing.Contains(ip) {
				return nil
			}
		}
		prefix := netip.PrefixFrom(ip, 32)
		if !seen[prefix] {
			seen[prefix] = true
			prefixes = append(prefixes, prefix)
		}
		return nil
	}
	for _, ip := range upstreams {
		if err := addAddr(ip, "代理上游节点"); err != nil {
			return nil, err
		}
	}
	for _, p := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"} {
		prefix := netip.MustParsePrefix(p)
		if !seen[prefix] {
			seen[prefix] = true
			prefixes = append(prefixes, prefix)
		}
	}
	for _, ip := range extras {
		if err := addAddr(ip, "--bypass"); err != nil {
			return nil, err
		}
	}
	out := make([]netsys.RouteSpec, 0, len(prefixes))
	for _, p := range prefixes {
		out = append(out, netsys.RouteSpec{
			LUID:          base.LUID,
			InterfaceName: base.InterfaceName,
			Destination:   p.String(),
			NextHop:       base.Gateway,
			Metric:        10,
		})
	}
	return out, nil
}

// Enable runs the SOCKS5/TCP/UDP self-check, then creates Wintun, installs
// bypass routes, and finally raises the TUN default route above the untouched
// physical default. warn is called (on the caller's goroutine) when UDP test
// failures require explicit confirmation; nil means fail closed.
func (c *Controller) Enable(warn func(probe.Result) bool) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()

	c.mu.RLock()
	st := c.state
	c.mu.RUnlock()
	if st == StateEnabled || st == StateEnabling {
		return nil
	}
	c.setState(StateEnabling, nil)
	c.log.Infof("开始启用整机接管；本地 SOCKS5 = %s", c.cfg.ProxyAddr)

	fail := func(err error) error {
		c.log.Errorf("启用失败：%v", err)
		c.setState(StateError, err)
		return err
	}

	c.log.Infof("正在检测 SOCKS5 TCP 与 UDP Associate（每次 UDP 探测等待 %s）...", c.cfg.ProbeWait)
	res := probe.Check(c.cfg.ProxyAddr, c.cfg.ProbeWait)
	c.mu.Lock()
	c.probe = res
	c.mu.Unlock()
	c.log.Infof("代理自检结果：%s", res.HumanSummary())
	if res.DNSDetail != "" {
		c.log.Infof("UDP DNS 探测：%s", res.DNSDetail)
	}
	for _, w := range res.Warnings {
		c.log.Warnf("%s", w)
	}
	if res.STUNDetail != "" {
		if res.STUNDatagramVerified {
			c.log.Infof("UDP STUN 探测：%s", res.STUNDetail)
		} else {
			c.log.Warnf("UDP STUN 探测：%s", res.STUNDetail)
		}
	}
	if res.FatalError != "" {
		return fail(errors.New(res.FatalError))
	}
	if !res.ReadyForWebRTCTraffic {
		if warn == nil || !warn(res) {
			err := ErrUserDeclined
			c.log.Warnf("UDP/WebRTC 自检未通过，用户未确认继续，保持关闭")
			c.setState(StateDisabled, nil)
			return err
		}
		c.log.Warnf("用户已确认：UDP/WebRTC 探测未通过仍继续；按默认路由发送的流量会进入 TUN，但绑定物理网卡的 WebRTC 仍可能绕过，须应用浏览器/应用层策略")
	}

	ipv6Routes, err := netsys.IPv6DefaultRoutes()
	if err != nil {
		return fail(fmt.Errorf("检查 IPv6 默认路由失败: %w", err))
	}
	if len(ipv6Routes) > 0 {
		return fail(fmt.Errorf("检测到 IPv6 默认路由（%s）；当前版本只接管 IPv4，为避免 IPv6 静默绕过已拒绝启用。请先在网络适配器禁用 IPv6 后重试", strings.Join(ipv6Routes, "；")))
	}

	before, err := netsys.IPv4Adapters()
	if err != nil {
		return fail(fmt.Errorf("枚举网络适配器失败: %w", err))
	}
	for _, a := range before {
		if strings.EqualFold(a.Name, netsys.TunInterfaceName) {
			return fail(fmt.Errorf("发现已存在的 %s 网卡；请确认没有另一个实例正在运行，必要时重启系统后再试", a.Name))
		}
	}

	base, err := netsys.ChooseBaseline()
	if err != nil {
		return fail(err)
	}
	c.log.Infof("原始默认出口：%s (%s) via %s，路由跃点 %d + 接口跃点 %d = %d", base.InterfaceName, base.Description, base.Gateway, base.RouteMetric, base.InterfaceMetric, base.EffectiveMetric)

	pid, image, upstreams, err := c.proxyOwner()
	if err != nil {
		c.log.Warnf("自动识别本地代理上游失败：%v", err)
	}
	if pid != 0 {
		if image == "" {
			image = "无法读取进程名"
		}
		c.log.Infof("本地代理进程：PID %d（%s）", pid, image)
	}
	for _, ip := range upstreams {
		c.log.Infof("识别到代理上游公网地址：%s（将添加 /32 直连例外防止回环）", ip)
	}
	if len(upstreams) == 0 && len(c.cfg.ExtraBypass) == 0 {
		return fail(errors.New("未能识别本地代理进程已连接的代理节点公网 IP，为避免路由回环已拒绝启用；请先确认代理已连接，或用 --bypass 指定节点 IP"))
	}

	allUpstreams := append(append([]netip.Addr(nil), upstreams...), c.cfg.ExtraBypass...)
	planned, err := bypassSpecs(base, upstreams, c.cfg.ExtraBypass)
	if err != nil {
		return fail(err)
	}
	var toAdd []netsys.RouteSpec
	for _, spec := range planned {
		prefix := netip.MustParsePrefix(spec.Destination)
		if exists, next := netsys.RouteExistsOnLUID(spec.LUID, prefix); exists {
			c.log.Infof("直连例外 %s 已存在于原接口（下一跳 %s），不重复添加也不在退出时删除", spec.Destination, next)
			continue
		}
		toAdd = append(toAdd, spec)
	}

	dllPath, err := EnsureWintun()
	if err != nil {
		return fail(fmt.Errorf("准备 wintun.dll 失败: %w", err))
	}
	c.log.Infof("wintun.dll 已校验（官方签名版 v0.14.1）：%s", dllPath)

	engineActive := false
	guardApplied := false
	var activeSaved *SavedState
	rollback := func() {
		var cleanupErr error
		if activeSaved != nil {
			cleanupErr = cleanupState(activeSaved, c.log)
			if cleanupErr == nil {
				_ = os.Remove(StatePath())
			} else {
				c.log.Errorf("回滚清理路由时出错：%v", cleanupErr)
			}
		}
		if engineActive {
			_ = t2sengine.Stop()
			engineActive = false
			time.Sleep(150 * time.Millisecond)
		}
		if guardApplied {
			if err := c.guard.Remove(); err != nil {
				c.log.Errorf("回滚移除防泄露防火墙规则失败：%v", err)
			} else {
				guardApplied = false
			}
		}
		if cleanupErr != nil && activeSaved != nil {
			// Keep the recorded routes visible and retryable by Disable. The
			// kernel has already removed interface-bound TUN routes when the
			// engine closed; the watchdog/state file remains the final backstop.
			c.mu.Lock()
			c.active = activeSaved
			c.mu.Unlock()
		}
	}

	c.log.Infof("正在创建 Wintun 网卡 %q 并启动 gVisor/tun2socks...", netsys.TunInterfaceName)
	t2sengine.Insert(&t2sengine.Key{
		MTU:        1500,
		Proxy:      "socks5://" + c.cfg.ProxyAddr,
		Device:     "tun://" + netsys.TunInterfaceName,
		LogLevel:   "error",
		UDPTimeout: 60 * time.Second,
	})
	if err := t2sengine.Start(); err != nil {
		_ = t2sengine.Stop()
		return fail(fmt.Errorf("启动 Wintun/tun2socks 失败: %w", err))
	}
	engineActive = true

	var tun netsys.AdapterInfo
	for i := 0; i < 60; i++ {
		if tun, err = netsys.FindTunAdapter(netsys.TunInterfaceName); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		_ = t2sengine.Stop()
		return fail(fmt.Errorf("Wintun 已启动但找不到 TUN 网卡: %w", err))
	}
	c.log.Infof("已创建 TUN 网卡：%s，LUID %d，索引 %d", tun.Name, tun.LUID, tun.Index)

	processStart, err := currentProcessStartTime()
	if err != nil {
		_ = t2sengine.Stop()
		return fail(fmt.Errorf("读取当前进程创建时间失败: %w", err))
	}
	saved := &SavedState{
		Version:          stateVersion,
		PID:              os.Getpid(),
		ProcessStartTime: processStart,
		Session:          newSessionID(),
		CreatedAt:        time.Now().Format(time.RFC3339),
		Baseline:         base,
		TunName:          tun.Name,
		TunLUID:          tun.LUID,
		TunGateway:       netsys.TunGateway,
	}
	activeSaved = saved
	if err := writeState(StatePath(), saved); err != nil {
		_ = t2sengine.Stop()
		return fail(fmt.Errorf("写入路由状态文件失败: %w", err))
	}
	if err := configureTun(tun.LUID); err != nil {
		rollback()
		return fail(err)
	}
	c.log.Infof("TUN 地址 %s，接口跃点 %d，已准备接管", netsys.TunAddress, netsys.TunInterfaceMet)

	if err := startWatchdog(os.Getpid()); err != nil {
		rollback()
		return fail(fmt.Errorf("启动崩溃清理看门狗失败，为避免异常退出无法恢复已取消启用: %w", err))
	}
	c.log.Infof("崩溃清理看门狗已启动（父进程 PID %d）", os.Getpid())

	for _, spec := range toAdd {
		if err := netsys.AddRoute(spec); err != nil {
			rollback()
			return fail(err)
		}
		saved.Routes = append(saved.Routes, spec)
		if err := writeState(StatePath(), saved); err != nil {
			rollback()
			return fail(fmt.Errorf("记录已添加路由失败: %w", err))
		}
		c.log.Infof("已添加直连例外：%s via %s（接口 %s，跃点 %d）", spec.Destination, spec.NextHop, spec.InterfaceName, spec.Metric)
	}

	saved.TunDefault = netsys.RouteSpec{
		LUID:          tun.LUID,
		InterfaceName: tun.Name,
		Destination:   "0.0.0.0/0",
		NextHop:       netsys.TunGateway,
		Metric:        netsys.TunRouteMetric,
	}
	saved.HasTunDefault = true
	if err := writeState(StatePath(), saved); err != nil {
		rollback()
		return fail(fmt.Errorf("记录 TUN 默认路由失败: %w", err))
	}
	if err := netsys.AddRoute(saved.TunDefault); err != nil {
		rollback()
		return fail(err)
	}
	selected, err := netsys.WaitForSelectedDefault(tun.LUID, 5*time.Second)
	if err != nil {
		rollback()
		return fail(fmt.Errorf("TUN 默认路由未生效: %w", err))
	}
	c.log.Infof("默认路由已切到 TUN：%s via %s（有效跃点 %d）；原默认路由未删除，退出时只需移除新增 TUN 路由即可恢复", selected.InterfaceName, selected.NextHop, selected.Effective)
	c.log.Infof("IPv4 默认路由已接管：按默认路由发送的 TCP/UDP 进入 gVisor → SOCKS5 %s；显式绑定物理接口的 socket（常见于 WebRTC）不受 TUN 控制，须禁用/限制 WebRTC", c.cfg.ProxyAddr)
	c.mu.RLock()
	wantBlockLeak := c.blockLeak
	c.mu.RUnlock()
	if wantBlockLeak {
		c.log.Infof("配置要求自动应用防泄露规则；在 TUN 建立后执行…")
		if err := c.guard.Apply(); err != nil {
			rollback()
			return fail(fmt.Errorf("应用防泄露防火墙规则失败: %w", err))
		}
		guardApplied = true
	}
	c.mu.Lock()
	c.upstreams = allUpstreams
	c.active = saved
	c.mu.Unlock()
	c.setState(StateEnabled, nil)
	return nil
}

func configureTun(luid uint64) error {
	if err := netsys.ConfigureTunIP(luid); err != nil {
		return err
	}
	return nil
}

// Disable removes the routes created by this tool and stops the tunnel.
func (c *Controller) Disable() error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	return c.disableLocked(true)
}

func (c *Controller) disableLocked(cleanupLeakRules bool) error {
	c.mu.RLock()
	saved := c.active
	st := c.state
	c.mu.RUnlock()
	guardActive := c.guard.Active()
	if st == StateDisabled && saved == nil && !(cleanupLeakRules && guardActive) {
		return nil
	}
	if st == StateDisabling {
		return nil
	}
	c.setState(StateDisabling, nil)
	c.log.Infof("正在关闭整机接管并恢复路由...")
	var cleanupErr error
	if saved != nil {
		cleanupErr = cleanupState(saved, c.log)
	}
	// Even if route deletion reported a problem, always close the TUN so the
	// kernel removes any interface-bound routes. The state file is retained
	// when cleanup was incomplete so the watchdog or next launch can retry.
	_ = t2sengine.Stop()
	time.Sleep(150 * time.Millisecond)
	var guardErr error
	if cleanupLeakRules {
		if guardActive {
			c.log.Infof("正在移除本次会话应用的防泄露防火墙规则…")
			if err := c.guard.Remove(); err != nil {
				c.log.Errorf("清理防泄露防火墙规则失败：%v", err)
				guardErr = err
			}
		}
	} else if guardActive {
		c.log.Infof("按用户选择保留防泄露防火墙规则（%s）；下次启用会复用/重新校验", c.guard.Mechanism())
	}
	if cleanupErr == nil {
		_ = os.Remove(StatePath())
		c.mu.Lock()
		c.active = nil
		c.upstreams = nil
		c.mu.Unlock()
		c.log.Infof("接管已关闭：新增路由已全部清理，系统恢复原默认路由")
		c.setState(StateDisabled, guardErr)
		return guardErr
	}
	c.log.Errorf("关闭时清理未完全成功：%v；状态文件保留供重试", cleanupErr)
	c.setState(StateError, cleanupErr)
	return cleanupErr
}

// Shutdown is the idempotent normal-exit cleanup path. cleanupLeakRules=false
// implements the user's choice to keep firewall rules installed.
func (c *Controller) Shutdown(cleanupLeakRules bool) {
	c.shutdownOnce.Do(func() {
		c.opMu.Lock()
		defer c.opMu.Unlock()
		c.log.Infof("收到退出请求，执行清理（清理防泄露规则=%v）...", cleanupLeakRules)
		if err := c.disableLocked(cleanupLeakRules); err != nil {
			c.log.Errorf("退出清理未完全成功：%v", err)
			// Give the watchdog a final chance after this process exits.
			time.Sleep(250 * time.Millisecond)
		}
	})
}

func startWatchdog(parentPID int) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, "--watchdog", "--parent", strconv.Itoa(parentPID))
	cmd.Dir = filepath.Dir(exe)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.CREATE_NO_WINDOW,
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	// Deliberately do not Wait: the child must outlive us so it can clean up.
	return nil
}
