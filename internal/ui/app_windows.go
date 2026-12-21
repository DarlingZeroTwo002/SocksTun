//go:build windows

package ui

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/lxn/walk"
	decl "github.com/lxn/walk/declarative"
	"github.com/lxn/win"
	"golang.org/x/sys/windows"

	"sockstun/internal/appcfg"
	"sockstun/internal/core"
	"sockstun/internal/logx"
	"sockstun/internal/probe"
)

// App owns the native tray icon and the hidden-until-opened log window.
type App struct {
	ctrl *core.Controller
	log  *logx.Logger

	mw              *walk.MainWindow
	statusLabel     *walk.Label
	logEdit         *walk.TextEdit
	toggleButton    *walk.PushButton
	ni              *walk.NotifyIcon
	icon            *walk.Icon
	toggleAction    *walk.Action
	statusAction    *walk.Action
	blockLeakAction *walk.Action
	showLogAction   *walk.Action
	exitAction      *walk.Action
	cfg             *appcfg.File
	cfgPath         string

	busy    atomic.Bool
	exiting atomic.Bool

	done     chan struct{}
	doneOnce sync.Once

	lastLogText string
}

// RunTray creates the single-instance mutex, builds the UI and blocks in the
// Windows message loop until the user chooses Exit. smokeUI is an internal
// diagnostic mode: it builds the real UI without elevation, never enables
// takeover, and exits automatically after a couple of seconds.
func RunTray(ctrl *core.Controller, log *logx.Logger, iconPath string, smokeUI bool, cfg *appcfg.File, cfgPath string) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	mutexName := `Local\SocksTunTray-v1`
	if smokeUI {
		// Allow the non-routing smoke test to run while a real protected
		// session is active in the notification area.
		mutexName = fmt.Sprintf(`Local\SocksTunTray-smoke-%d`, os.Getpid())
	}
	h, err := windows.CreateMutex(nil, false, windows.StringToUTF16Ptr(mutexName))
	if err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return fmt.Errorf("创建单实例互斥体失败: %w", err)
	}
	if h != 0 {
		defer windows.CloseHandle(h)
	}
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return errors.New("SocksTun 已在运行")
	}

	var icon *walk.Icon
	if iconPath != "" {
		icon, _ = walk.NewIconFromFile(iconPath)
	}
	a := &App{ctrl: ctrl, log: log, icon: icon, done: make(chan struct{}), cfg: cfg, cfgPath: cfgPath}

	var statusLabel *walk.Label
	var logEdit *walk.TextEdit
	var toggleButton *walk.PushButton
	var mw *walk.MainWindow
	if err := (decl.MainWindow{
		AssignTo: &mw,
		Title:    "SocksTun · 整机代理接管状态与实时日志",
		MinSize:  decl.Size{Width: 720, Height: 520},
		Size:     decl.Size{Width: 920, Height: 660},
		Layout: decl.VBox{
			Margins: decl.Margins{Left: 12, Top: 12, Right: 12, Bottom: 12},
			Spacing: 8,
		},
		Children: []decl.Widget{
			decl.Label{
				AssignTo:  &statusLabel,
				MinSize:   decl.Size{Width: 680, Height: 112},
				Text:      "正在读取状态…",
				TextColor: walk.RGB(31, 61, 102),
				Font:      decl.Font{Family: "Microsoft YaHei UI", PointSize: 10},
			},
			decl.TextEdit{
				AssignTo:      &logEdit,
				ReadOnly:      true,
				VScroll:       true,
				HScroll:       false,
				StretchFactor: 1,
				MinSize:       decl.Size{Width: 680, Height: 280},
				Font:          decl.Font{Family: "Consolas", PointSize: 9},
			},
			decl.Composite{
				Layout: decl.HBox{MarginsZero: true, Spacing: 8},
				Children: []decl.Widget{
					decl.PushButton{
						AssignTo:  &toggleButton,
						Text:      "开启整机接管",
						OnClicked: func() { a.onToggle() },
					},
					decl.PushButton{
						Text: "刷新日志",
						OnClicked: func() {
							a.lastLogText = ""
							a.refreshLog()
						},
					},
				},
			},
		},
	}).Create(); err != nil {
		return fmt.Errorf("创建日志窗口失败: %w", err)
	}
	a.mw, a.statusLabel, a.logEdit, a.toggleButton = mw, statusLabel, logEdit, toggleButton
	if icon != nil {
		_ = mw.SetIcon(icon)
	}
	mw.Closing().Attach(func(canceled *bool, _ walk.CloseReason) {
		if !a.exiting.Load() {
			*canceled = true
			mw.Hide()
		}
	})

	ni, err := walk.NewNotifyIcon(mw)
	if err != nil {
		return fmt.Errorf("创建系统托盘图标失败: %w", err)
	}
	a.ni = ni
	defer ni.Dispose()
	if icon != nil {
		_ = ni.SetIcon(icon)
	}

	statusAction := walk.NewAction()
	statusAction.SetEnabled(false)
	toggleAction := walk.NewAction()
	toggleAction.SetDefault(true)
	toggleAction.Triggered().Attach(func() { a.onToggle() })
	showLogAction := walk.NewAction()
	showLogAction.SetText("查看运行状态与实时日志")
	showLogAction.Triggered().Attach(func() { a.showWindow() })
	blockLeakAction := walk.NewAction()
	_ = blockLeakAction.SetCheckable(true)
	_ = blockLeakAction.SetChecked(cfg != nil && cfg.AutoBlockLeak)
	blockLeakAction.SetText("防泄露防火墙规则：阻断 STUN/UDP 3478、19302、5349")
	blockLeakAction.Triggered().Attach(func() { a.onToggleBlockLeak() })
	exitAction := walk.NewAction()
	exitAction.SetText("退出并恢复网络")
	exitAction.Triggered().Attach(func() { a.onExit() })
	for _, act := range []*walk.Action{statusAction, toggleAction, blockLeakAction, showLogAction, exitAction} {
		if err := ni.ContextMenu().Actions().Add(act); err != nil {
			return fmt.Errorf("创建托盘菜单失败: %w", err)
		}
	}
	a.statusAction, a.toggleAction, a.blockLeakAction, a.showLogAction, a.exitAction = statusAction, toggleAction, blockLeakAction, showLogAction, exitAction
	ni.MouseDown().Attach(func(_, _ int, button walk.MouseButton) {
		if button == walk.LeftButton {
			a.showWindow()
		}
	})
	if err := ni.SetVisible(true); err != nil {
		return fmt.Errorf("显示系统托盘图标失败: %w", err)
	}
	a.refresh(a.ctrl.Status())
	a.startTicker()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sig)
	go func() {
		select {
		case <-sig:
			a.log.Warnf("收到系统中断信号，执行退出清理")
			a.exitAsync(true)
		case <-a.done:
		}
	}()

	if smokeUI {
		go func() {
			time.Sleep(2 * time.Second)
			a.log.Infof("UI 快速自检通过，自动退出（未接管、未改路由）")
			a.exitAsync(false)
		}()
	} else {
		_ = ni.ShowInfo("SocksTun 已启动", "当前未接管。左键托盘图标查看状态与实时日志；右键菜单可开启或退出。")
	}
	mw.Run()
	a.stopTicker()
	a.ctrl.Shutdown(true)
	if icon != nil {
		defer icon.Dispose()
	}
	return nil
}

func (a *App) stopTicker() {
	a.doneOnce.Do(func() { close(a.done) })
}

func (a *App) startTicker() {
	go func() {
		t := time.NewTicker(400 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-a.done:
				return
			case <-t.C:
				if a.exiting.Load() {
					return
				}
				a.mw.Synchronize(func() {
					if a.exiting.Load() {
						return
					}
					a.refresh(a.ctrl.Status())
					if a.mw.Visible() {
						a.refreshLog()
					}
				})
			}
		}
	}()
}

func (a *App) showWindow() {
	a.mw.Show()
	_ = a.mw.Activate()
	a.lastLogText = ""
	a.refreshLog()
}

func (a *App) refreshLog() {
	lines := a.log.Snapshot(800)
	text := strings.Join(lines, "\r\n")
	if text == a.lastLogText {
		return
	}
	a.lastLogText = text
	if len(text) > 200_000 {
		text = text[len(text)-200_000:]
	}
	_ = a.logEdit.SetText(text)
	a.logEdit.SetTextSelection(a.logEdit.TextLength(), a.logEdit.TextLength())
	a.logEdit.ScrollToCaret()
}

func stateText(s core.State) string {
	switch s {
	case core.StateEnabled:
		return "已开启"
	case core.StateEnabling:
		return "正在开启"
	case core.StateDisabling:
		return "正在关闭并恢复路由"
	case core.StateError:
		return "出错"
	default:
		return "未接管"
	}
}

func boolPass(v bool) string {
	if v {
		return "通过"
	}
	return "未通过"
}

func formatUptime(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	d = d.Round(time.Second)
	h := int(d / time.Hour)
	m := int(d/time.Minute) % 60
	s := int(d/time.Second) % 60
	if h > 0 {
		return fmt.Sprintf("%02d:%02d:%02d", h, m, s)
	}
	return fmt.Sprintf("%02d:%02d", m, s)
}

func (a *App) refresh(st core.Status) {
	state := stateText(st.State)
	var b strings.Builder
	fmt.Fprintf(&b, "状态：%s", state)
	if st.State == core.StateEnabled || st.State == core.StateEnabling || st.State == core.StateDisabling {
		fmt.Fprintf(&b, "　已持续 %s", formatUptime(time.Since(st.Since)))
	}
	b.WriteString("\r\n")
	fmt.Fprintf(&b, "本地代理：socks5://%s　UDP Associate：%s　DNS：%s　STUN：%s\r\n",
		st.ProxyAddr, boolPass(st.Probe.UDPAssociate), boolPass(st.Probe.DNSDatagramVerified), boolPass(st.Probe.STUNDatagramVerified))
	fmt.Fprintf(&b, "当前 IPv4 默认：%s\r\n", fallback(st.DefaultInfo, "读取失败"))
	if st.Baseline.LUID != 0 {
		fmt.Fprintf(&b, "原始出口：%s via %s　上游直连例外：%d 个　已记录新增路由：%d 条\r\n",
			st.Baseline.InterfaceName, st.Baseline.Gateway, len(st.Upstreams), len(st.Routes))
	}
	guardText := "未启用（可在托盘菜单开启）"
	if st.LeakGuardActive {
		guardText = "已应用 · " + st.LeakGuardKind
	} else if st.BlockLeakWanted {
		guardText = "已勾选，开启接管后在 TUN 建立完成时自动应用"
	}
	fmt.Fprintf(&b, "防泄露防火墙规则：%s\r\n", guardText)
	if st.LastError != "" {
		fmt.Fprintf(&b, "最近错误：%s", st.LastError)
	}
	_ = a.statusLabel.SetText(strings.TrimRight(b.String(), "\r\n"))

	busy := a.busy.Load() || st.State == core.StateEnabling || st.State == core.StateDisabling
	switch {
	case busy:
		a.toggleAction.SetText("处理中…")
	case st.State == core.StateEnabled:
		a.toggleAction.SetText("关闭整机接管并恢复网络")
	case st.State == core.StateError && a.ctrl.HasActiveSession():
		a.toggleAction.SetText("重试关闭并清理路由")
	case st.State == core.StateError:
		a.toggleAction.SetText("重试开启整机接管")
	default:
		a.toggleAction.SetText("开启整机接管")
	}
	_ = a.toggleAction.SetEnabled(!busy)
	a.toggleButton.SetEnabled(!busy)
	if st.State == core.StateEnabled {
		_ = a.toggleButton.SetText("关闭整机接管并恢复网络")
	} else if busy {
		_ = a.toggleButton.SetText("正在处理…")
	} else if st.State == core.StateError && a.ctrl.HasActiveSession() {
		_ = a.toggleButton.SetText("重试关闭并清理路由")
	} else if st.State == core.StateError {
		_ = a.toggleButton.SetText("重试开启整机接管")
	} else {
		_ = a.toggleButton.SetText("开启整机接管")
	}
	a.statusAction.SetText("状态：" + state)
	tip := "SocksTun · 未接管"
	if st.State == core.StateEnabled {
		tip = "SocksTun · 整机 IPv4 已接管 → SOCKS5"
	} else if busy {
		tip = "SocksTun · " + state
	}
	_ = a.ni.SetToolTip(tip)
}

func fallback(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}

func (a *App) onToggle() {
	if a.busy.Load() || a.exiting.Load() {
		return
	}
	a.busy.Store(true)
	a.refresh(a.ctrl.Status())
	active := a.ctrl.HasActiveSession()
	if active {
		go a.doDisable()
	} else {
		go a.doEnable()
	}
}

func (a *App) onToggleBlockLeak() {
	want := a.blockLeakAction.Checked()
	if err := a.ctrl.SetBlockLeak(want); err != nil {
		_ = a.blockLeakAction.SetChecked(!want)
		a.log.Errorf("切换防泄露防火墙规则失败：%v", err)
		walk.MsgBox(a.mw, "SocksTun · 防泄露规则操作失败", err.Error(), walk.MsgBoxOK|walk.MsgBoxIconError)
		return
	}
	if a.cfg != nil {
		a.cfg.AutoBlockLeak = want
		if err := appcfg.Save(a.cfgPath, *a.cfg); err != nil {
			a.log.Warnf("保存 config.json 失败（本次选择仍生效）：%v", err)
		}
	}
	if want {
		a.log.Infof("防泄露防火墙规则选项已开启（接管运行中会立即应用；未接管时在下次开启且 TUN 建立后应用）")
	} else {
		a.log.Infof("防泄露防火墙规则选项已关闭，相关规则已请求清理")
	}
	a.refresh(a.ctrl.Status())
}

func (a *App) confirmUDP(res probe.Result) bool {
	var b strings.Builder
	b.WriteString("代理的 UDP 转发自检没有完全通过：\r\n\r\n")
	for _, w := range res.Warnings {
		b.WriteString("• " + w + "\r\n")
	}
	b.WriteString("\r\n继续开启后，按默认路由发送的 TCP/UDP 会进入 TUN → SOCKS5。但 TUN 无法阻止应用绑定物理网卡源地址发送的 WebRTC；Chrome/Edge 须先运行 harden-browsers.cmd 并彻底重启。\r\n")
	b.WriteString("依赖 UDP 的语音、视频通话、游戏或 QUIC 也可能不可用。\r\n\r\n")
	b.WriteString("是否确认仍然开启？\r\n选择“否”将保持关闭且不修改路由。")
	answer := make(chan bool, 1)
	a.mw.Synchronize(func() {
		ret := walk.MsgBox(a.mw, "SocksTun · UDP 自检警告", b.String(), walk.MsgBoxYesNo|walk.MsgBoxIconWarning)
		answer <- ret == win.IDYES
	})
	return <-answer
}

func (a *App) doEnable() {
	err := a.ctrl.Enable(a.confirmUDP)
	a.busy.Store(false)
	if a.exiting.Load() {
		return
	}
	a.mw.Synchronize(func() {
		if a.exiting.Load() {
			return
		}
		a.refresh(a.ctrl.Status())
		a.lastLogText = ""
		a.refreshLog()
		switch {
		case err == nil:
			_ = a.ni.ShowInfo("SocksTun", "整机 IPv4 接管已开启：默认路由 → TUN → SOCKS5。")
		case errors.Is(err, core.ErrUserDeclined):
			_ = a.ni.ShowWarning("SocksTun", "已取消开启，系统路由未修改。")
		default:
			_ = a.ni.ShowError("SocksTun", "启用失败："+err.Error())
			walk.MsgBox(a.mw, "SocksTun · 启用失败", err.Error(), walk.MsgBoxOK|walk.MsgBoxIconError)
		}
	})
}

func (a *App) doDisable() {
	err := a.ctrl.Disable()
	a.busy.Store(false)
	if a.exiting.Load() {
		return
	}
	a.mw.Synchronize(func() {
		if a.exiting.Load() {
			return
		}
		a.refresh(a.ctrl.Status())
		a.lastLogText = ""
		a.refreshLog()
		if err != nil {
			_ = a.ni.ShowError("SocksTun", "关闭清理未完全成功，详见日志。")
			walk.MsgBox(a.mw, "SocksTun · 清理未完成", err.Error(), walk.MsgBoxOK|walk.MsgBoxIconError)
		} else {
			_ = a.ni.ShowInfo("SocksTun", "已关闭接管，原默认路由已恢复；防泄露防火墙规则也已清理。")
		}
	})
}

func (a *App) onExit() {
	if a.exiting.Load() {
		return
	}
	cleanupRules := true
	if a.ctrl.LeakGuardActive() {
		ret := walk.MsgBox(a.mw, "SocksTun · 退出时如何处理防泄露防火墙规则？",
			"本次会话已应用 SocksTun 防泄露防火墙规则（阻断出站 UDP 3478、19302、5349）。\r\n\r\n"+
				"选择“是(Y)”：退出前删除这些规则，恢复原网络过滤。\r\n"+
				"选择“否(N)”：保留这些规则；下次启用接管时会检测/复用，之后也可在托盘菜单关闭。",
			walk.MsgBoxYesNo|walk.MsgBoxIconQuestion)
		cleanupRules = ret == win.IDYES
		a.log.Infof("退出选项：清理防泄露防火墙规则=%v", cleanupRules)
	}
	if !a.exiting.CompareAndSwap(false, true) {
		return
	}
	// Never block the UI thread while the controller waits for an in-flight
	// operation (which may itself need the UI to answer a warning dialog).
	go a.exitAsync(cleanupRules)
}

func (a *App) exitAsync(cleanupRules bool) {
	a.exiting.Store(true)
	a.stopTicker()
	a.ctrl.Shutdown(cleanupRules)
	if a.mw != nil {
		a.mw.Synchronize(func() { walk.App().Exit(0) })
	}
}
