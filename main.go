//go:build windows

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/windows"

	"sockstun/internal/appcfg"
	"sockstun/internal/core"
	"sockstun/internal/leakguard"
	"sockstun/internal/logx"
	"sockstun/internal/netsys"
	"sockstun/internal/probe"
	"sockstun/internal/ui"
)

const version = "0.2.0"

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func main() {
	os.Exit(run())
}

func run() int {
	var (
		showVersion  = flag.Bool("version", false, "显示版本")
		probeOnly    = flag.Bool("probe", false, "仅检测本地 SOCKS5 TCP/UDP 能力并输出 JSON（不需管理员）")
		checkOnly    = flag.Bool("check", false, "只读检查代理、原始默认出口和上游节点（不创建 TUN、不改路由）")
		cleanupStale = flag.Bool("cleanup-stale", false, "清理上次强制终止遗留的路由并退出")
		removeRules  = flag.Bool("remove-firewall-rules", false, "删除 SocksTun 内置 STUN 阻断防火墙规则并退出（需管理员）")
		watchdog     = flag.Bool("watchdog", false, "内部使用：崩溃清理看门狗")
		parentPID    = flag.Int("parent", 0, "内部使用：看门狗的父进程 PID")
		proxyAddr    = flag.String("proxy", "", "显式指定本地 SOCKS5 地址，如 socks5://127.0.0.1:10808；默认自动探测")
		portFlag     = flag.Int("port", 0, "显式指定本地 SOCKS5 端口，如 10808；默认自动探测")
		probeWaitMS  = flag.Int("probe-timeout-ms", 2000, "每个 SOCKS5 UDP 探测端点的超时毫秒数")
		bypassFlag   stringList
		noElevate    = flag.Bool("no-elevate", false, "开发测试：不自动请求 UAC（非管理员时无法启用）")
		elevatedFlag = flag.Bool("elevated", false, "内部使用：已由 UAC 重新启动")
		smokeUI      = flag.Bool("ui-smoke-test", false, "内部使用：非管理员创建真实托盘/窗口后自动退出，不接管")
		blockLeak    = flag.Bool("block-leak", false, "把防泄露防火墙规则选项设为开启并写入 config.json，下次开启接管时在 TUN 建立后自动应用")
		noBlockLeak  = flag.Bool("no-block-leak", false, "把防泄露防火墙规则选项设为关闭并写入 config.json")
	)
	flag.Var(&bypassFlag, "bypass", "额外直连的代理节点 IPv4，可重复或逗号分隔")
	flag.Usage = usage
	flag.Parse()

	if *showVersion {
		fmt.Printf("SocksTun %s\n", version)
		return 0
	}
	if *watchdog {
		if *parentPID <= 0 {
			fmt.Fprintln(os.Stderr, "watchdog: --parent is required")
			return 2
		}
		return core.RunWatchdog(*parentPID)
	}
	if *blockLeak && *noBlockLeak {
		fmt.Fprintln(os.Stderr, "--block-leak and --no-block-leak cannot be used together")
		return 2
	}

	exePath, err := os.Executable()
	if err != nil {
		reportFatal("初始化失败", "无法确定程序目录："+err.Error())
		return 1
	}
	exeDir := filepath.Dir(exePath)
	cfgPath := appcfg.Path(exeDir)
	appCfg, cfgErr := appcfg.Load(cfgPath)

	explicit := strings.TrimSpace(*proxyAddr)
	if *portFlag != 0 {
		if *portFlag < 1 || *portFlag > 65535 {
			fmt.Fprintln(os.Stderr, "--port 必须在 1-65535 之间")
			return 2
		}
		if explicit != "" {
			fmt.Fprintln(os.Stderr, "--proxy 与 --port 只能指定一个")
			return 2
		}
		explicit = "127.0.0.1:" + strconv.Itoa(*portFlag)
	}

	probeWait := time.Duration(*probeWaitMS) * time.Millisecond
	if probeWait < 300*time.Millisecond {
		probeWait = 300 * time.Millisecond
	}
	if probeWait > 10*time.Second {
		probeWait = 10 * time.Second
	}

	// CLI diagnostics intentionally stay non-elevated and never prompt with GUI.
	if *probeOnly || *checkOnly {
		if cfgErr != nil {
			fmt.Fprintln(os.Stderr, "config.json 无效，已忽略："+cfgErr.Error())
			appCfg = appcfg.File{}
		}
		choice, err := core.ResolveLocalProxy(explicit, appCfg.Port, nil)
		if err != nil {
			fmt.Fprintf(os.Stderr, "代理端口自动探测失败：%v\n请先启动本地 SOCKS5 代理，或用 --port 指定端口（例如 --port 10808）。\n", err)
			return 2
		}
		if *probeOnly {
			res := probe.Check(choice.Addr, probeWait)
			fmt.Println(res.JSON())
			if res.FatalError != "" {
				return 1
			}
			if !res.ReadyForWebRTCTraffic {
				return 2
			}
			return 0
		}
		return runCheck(choice.Addr, probeWait)
	}

	bypass, err := parseBypass(bypassFlag)
	if err != nil {
		reportFatal("参数错误", err.Error())
		return 2
	}

	if !netsys.IsElevated() {
		if *smokeUI {
			// Internal UI regression test: continue without elevation. The
			// controller is never enabled in this mode and exits automatically.
		} else {
			if *noElevate {
				reportFatal("需要管理员权限", "创建 Wintun 网卡和修改路由需要管理员权限。请正常启动（不带 --no-elevate）以触发 UAC。")
				return 1
			}
			if *elevatedFlag {
				reportFatal("提权未生效", "已通过 UAC 重新启动，但当前进程仍不是管理员。")
				return 1
			}
			args := append([]string(nil), os.Args[1:]...)
			args = append(args, "--elevated")
			if err := netsys.RelaunchElevated(args); err != nil {
				if !errors.Is(err, windows.ERROR_CANCELLED) {
					netsys.ShowError("SocksTun · 无法提权", "请求管理员权限失败：\n"+err.Error())
				}
				return 1
			}
			return 0
		}
	}

	log, err := logx.New(core.LogPath(), false)
	if err != nil {
		netsys.ShowError("SocksTun · 初始化失败", "无法打开日志文件：\n"+err.Error())
		return 1
	}
	defer log.Close()
	log.Infof("===== SocksTun %s 启动（管理员=%v，PID %d）=====", version, netsys.IsElevated(), os.Getpid())
	log.Infof("程序目录：%s；config.json：%s；日志：%s", exeDir, cfgPath, core.LogPath())
	if cfgErr != nil {
		log.Warnf("config.json 解析失败，将忽略并使用自动探测：%v", cfgErr)
		if !*smokeUI {
			netsys.ShowError("SocksTun · config.json 无效", cfgErr.Error()+"\n\n将忽略该文件并自动探测代理端口。")
		}
		appCfg = appcfg.File{}
	}

	if *cleanupStale {
		if err := core.RecoverStaleState(log); err != nil {
			log.Errorf("遗留状态清理未完全成功：%v", err)
			return 1
		}
		return 0
	}
	if *removeRules {
		if err := leakguard.RemoveBuiltinRule(log); err != nil {
			log.Errorf("删除内置防泄露规则失败：%v", err)
			netsys.ShowError("SocksTun · 清理防火墙规则失败", err.Error())
			return 1
		}
		return 0
	}
	if *smokeUI {
		log.Infof("UI 快速自检模式：跳过 UAC 与依赖释放，仅创建托盘/日志窗口，不执行接管")
	}
	if *blockLeak || *noBlockLeak {
		appCfg.AutoBlockLeak = *blockLeak
		if err := appcfg.Save(cfgPath, appCfg); err != nil {
			log.Warnf("保存 config.json 失败：%v", err)
			if !*smokeUI {
				netsys.ShowError("SocksTun · 保存配置失败", err.Error())
				return 1
			}
		}
		log.Infof("config.json：auto_block_leak=%v", appCfg.AutoBlockLeak)
	}

	// Startup dependency check: wintun.dll must live next to the exe. Since the
	// official signed copy is embedded, a missing/invalid file can be released
	// after an explicit prompt; copying the exe alone is still enough.
	if !*smokeUI {
		dllPath, exists, valid, inspectErr := core.WintunNextToExe()
		if inspectErr != nil {
			log.Errorf("检查 wintun.dll 失败：%v", inspectErr)
			netsys.ShowError("SocksTun · 依赖检查失败", "无法检查程序同目录的 wintun.dll：\n"+inspectErr.Error())
			return 1
		}
		if !exists || !valid {
			if exists {
				log.Warnf("同目录 wintun.dll 校验失败（可能损坏或版本不符）：%s", dllPath)
			} else {
				log.Warnf("同目录缺少 wintun.dll：%s", dllPath)
			}
			msg := "程序目录缺少 wintun.dll：\n" + dllPath + "\n\n这是创建 TUN 虚拟网卡必需的官方签名依赖。\n是否从本程序内置的官方签名 v0.14.1 副本释放到同目录？"
			if exists {
				msg = "同目录的 wintun.dll 校验失败（可能损坏或不是官方 v0.14.1）：\n" + dllPath + "\n\n是否用本程序内置的官方签名副本覆盖它？"
			}
			if !netsys.AskYesNo("SocksTun · 缺少/损坏 wintun.dll", msg) {
				log.Errorf("用户拒绝释放 wintun.dll，退出")
				return 1
			}
			released, err := core.InstallEmbeddedWintunNextToExe()
			if err != nil {
				log.Errorf("释放 wintun.dll 失败：%v", err)
				netsys.ShowError("SocksTun · 释放 wintun.dll 失败", err.Error())
				return 1
			}
			log.Infof("已释放内置官方签名 wintun.dll：%s", released)
		} else {
			log.Infof("依赖检查通过：%s 存在且 SHA-256 与内置官方签名 v0.14.1 一致", dllPath)
		}
	}

	if err := core.RecoverStaleState(log); err != nil {
		log.Warnf("遗留状态恢复未完全成功：%v（继续启动；下次可再重试）", err)
	}
	choice, err := core.ResolveLocalProxy(explicit, appCfg.Port, log)
	if err != nil {
		if errors.Is(err, core.ErrNoLocalSOCKS5) && !*smokeUI {
			log.Warnf("%v；将弹出手动端口输入窗口", err)
			chosen, ok := ui.PromptForProxyPort(appCfg.Port)
			if !ok {
				log.Warnf("用户取消手动输入端口，退出")
				return 1
			}
			appCfg.Port = chosen
			if saveErr := appcfg.Save(cfgPath, appCfg); saveErr != nil {
				log.Errorf("记住端口到 config.json 失败：%v", saveErr)
				netsys.ShowError("SocksTun · 无法保存 config.json", saveErr.Error())
				return 1
			}
			log.Infof("已把手动端口 %d 保存到 %s", chosen, cfgPath)
			choice = core.ProxyChoice{Addr: "127.0.0.1:" + strconv.Itoa(chosen), Port: uint16(chosen), Source: "界面手动输入并写入 config.json"}
		} else {
			log.Errorf("代理端口探测/指定失败：%v", err)
			if !*smokeUI {
				netsys.ShowError("SocksTun · 未找到本地 SOCKS5 代理", err.Error()+"\n\n请先启动本地代理，或使用 --port 指定端口并确认它支持 SOCKS5。")
			}
			return 1
		}
	}
	log.Infof("最终使用本地代理：socks5://%s（来源：%s）", choice.Addr, choice.Source)

	iconPath, err := core.EnsureIcon()
	if err != nil {
		log.Warnf("提取图标失败（不影响核心功能）：%v", err)
		iconPath = ""
	}
	cfg := core.Config{
		ProxyAddr:     choice.Addr,
		ExtraBypass:   bypass,
		ProbeWait:     probeWait,
		ExeDir:        exeDir,
		AutoBlockLeak: appCfg.AutoBlockLeak,
	}
	ctrl := core.NewController(cfg, log)
	defer ctrl.Shutdown(true)
	if !*elevatedFlag {
		log.Infof("当前已是管理员进程")
	}
	if err := ui.RunTray(ctrl, log, iconPath, *smokeUI, &appCfg, cfgPath); err != nil {
		log.Errorf("托盘界面退出：%v", err)
		if *smokeUI {
			return 1
		}
		if strings.Contains(err.Error(), "已在运行") {
			netsys.ShowMessage("SocksTun", "SocksTun 已经在运行。\n请查看系统托盘中的图标。", false)
			return 0
		}
		netsys.ShowError("SocksTun · 启动失败", err.Error())
		return 1
	}
	log.Infof("SocksTun 已退出")
	return 0
}

func usage() {
	fmt.Fprintf(flag.CommandLine.Output(), "SocksTun %s — 便携式 Wintun + tun2socks 系统托盘接管工具\n\n", version)
	fmt.Fprintln(flag.CommandLine.Output(), "用法：")
	fmt.Fprintln(flag.CommandLine.Output(), "  SocksTun.exe                         双击：自动探测本地 SOCKS5、请求 UAC、显示托盘")
	fmt.Fprintln(flag.CommandLine.Output(), "  SocksTun.exe --port 10808            显式指定本地 SOCKS5 端口")
	fmt.Fprintln(flag.CommandLine.Output(), "  SocksTun.exe --probe                 只读检测 SOCKS5 TCP/UDP（输出 JSON）")
	fmt.Fprintln(flag.CommandLine.Output(), "  SocksTun.exe --check                 只读检查原始出口、代理上游与 IPv6")
	fmt.Fprintln(flag.CommandLine.Output(), "  SocksTun.exe --block-leak            记住：开启接管后自动应用 STUN/UDP 阻断规则")
	fmt.Fprintln(flag.CommandLine.Output(), "  SocksTun.exe --remove-firewall-rules 以管理员身份清理内置防泄露防火墙规则")
	fmt.Fprintln(flag.CommandLine.Output(), "  SocksTun.exe --cleanup-stale         以管理员身份清理上次遗留的路由状态")
	fmt.Fprintln(flag.CommandLine.Output(), "\n配置/依赖位置：config.json、wintun.dll 与 exe 同目录；block_leak.cmd 是可选的手工脚本，程序不会自动执行它。")
	fmt.Fprint(flag.CommandLine.Output(), "默认启动会请求 UAC，只显示系统托盘，不自动开启接管。\n\n")
	flag.PrintDefaults()
}

func parseBypass(items []string) ([]netip.Addr, error) {
	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	for _, item := range items {
		for _, raw := range strings.FieldsFunc(item, func(r rune) bool { return r == ',' || r == ';' || r == ' ' }) {
			if strings.Contains(raw, "/") {
				p, err := netip.ParsePrefix(raw)
				if err != nil || !p.Addr().Is4() || p.Bits() != 32 {
					return nil, fmt.Errorf("--bypass 仅接受单个 IPv4 地址，不支持网段: %s", raw)
				}
				raw = p.Addr().String()
			}
			ip, err := netip.ParseAddr(raw)
			if err != nil || !ip.Is4() {
				return nil, fmt.Errorf("--bypass 值不是 IPv4 地址: %s", raw)
			}
			ip = ip.Unmap()
			if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() {
				return nil, fmt.Errorf("--bypass 不能是回环、未指定或组播地址: %s", raw)
			}
			if !seen[ip] {
				seen[ip] = true
				out = append(out, ip)
			}
		}
	}
	return out, nil
}

func reportFatal(title, text string) {
	fmt.Fprintln(os.Stderr, title+": "+text)
	netsys.ShowError("SocksTun · "+title, text)
}

// checkReport is the machine-readable output of --check. It performs no
// network changes.
type checkReport struct {
	Version        string           `json:"version"`
	Probe          probe.Result     `json:"probe"`
	Baseline       *netsys.Baseline `json:"baseline,omitempty"`
	BaselineError  string           `json:"baseline_error,omitempty"`
	IPv6Defaults   []string         `json:"ipv6_default_routes,omitempty"`
	ProxyOwnerPID  uint32           `json:"proxy_owner_pid,omitempty"`
	ProxyImage     string           `json:"proxy_owner_image,omitempty"`
	UpstreamIPs    []string         `json:"proxy_public_endpoints,omitempty"`
	OwnerLookupErr string           `json:"owner_lookup_error,omitempty"`
	IPv6CheckErr   string           `json:"ipv6_check_error,omitempty"`
	DefaultNow     string           `json:"current_default,omitempty"`
}

func runCheck(proxyAddr string, probeWait time.Duration) int {
	rep := checkReport{Version: version, Probe: probe.Check(proxyAddr, probeWait)}
	if b, err := netsys.ChooseBaseline(); err == nil {
		rep.Baseline = &b
	} else {
		rep.BaselineError = err.Error()
	}
	if v6, err := netsys.IPv6DefaultRoutes(); err == nil {
		rep.IPv6Defaults = v6
	} else {
		rep.IPv6CheckErr = err.Error()
	}
	if d, err := netsys.SelectedIPv4Default(); err == nil {
		rep.DefaultNow = fmt.Sprintf("%s via %s (effective metric %d)", d.InterfaceName, d.NextHop, d.Effective)
	}
	if _, portStr, err := splitProxy(proxyAddr); err == nil {
		if port, err := strconv.ParseUint(portStr, 10, 16); err == nil {
			if pid, err := netsys.FindProxyOwner(uint16(port)); err == nil {
				rep.ProxyOwnerPID = pid
				rep.ProxyImage = netsys.ProcessImageName(pid)
				if eps, err := netsys.ProxyPublicEndpoints(pid); err == nil {
					for _, ip := range eps {
						rep.UpstreamIPs = append(rep.UpstreamIPs, ip.String())
					}
				} else {
					rep.OwnerLookupErr = err.Error()
				}
			} else {
				rep.OwnerLookupErr = err.Error()
			}
		}
	}
	b, _ := json.MarshalIndent(rep, "", "  ")
	fmt.Println(string(b))
	if rep.Probe.FatalError != "" {
		return 1
	}
	if !rep.Probe.ReadyForWebRTCTraffic {
		return 2
	}
	return 0
}

func splitProxy(proxy string) (string, string, error) {
	i := strings.LastIndexByte(proxy, ':')
	if i <= 0 || i == len(proxy)-1 {
		return "", "", errors.New("proxy address must be host:port")
	}
	return proxy[:i], proxy[i+1:], nil
}
