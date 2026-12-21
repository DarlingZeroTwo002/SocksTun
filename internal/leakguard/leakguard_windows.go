//go:build windows

package leakguard

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/windows"

	"sockstun/internal/logx"
)

const (
	// RuleName is the single Windows Firewall rule managed by SocksTun. The
	// standalone block_leak.cmd helper uses the same name so its manual
	// apply/cleanup actions remain interchangeable with the built-in path.
	RuleName         = "SocksTun_Block_STUN_UDP"
	BlockedUDPPorts  = "3478,19302,5349"
	maxCommandOutput = 1200
)

type commandRunner func(timeout time.Duration, name string, args ...string) (string, error)

// Guard owns the optional STUN/WebRTC UDP blocking rule. SocksTun runs elevated,
// so it deliberately never auto-executes scripts from its (potentially
// user-writable) program directory. The rule is managed only through the
// absolute-path, system-provided netsh.exe. block_leak.cmd ships as a manual
// standalone helper and is not invoked by the application.
type Guard struct {
	mu        sync.Mutex
	log       *logx.Logger
	active    bool
	mechanism string
	run       commandRunner
}

func New(log *logx.Logger) *Guard {
	return &Guard{log: log, run: runWithTimeout}
}

func (g *Guard) runner() commandRunner {
	if g.run != nil {
		return g.run
	}
	return runWithTimeout
}

func (g *Guard) Active() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.active
}

func (g *Guard) Mechanism() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.mechanism
}

func runWithTimeout(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	c := exec.CommandContext(ctx, name, args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	out, err := c.CombinedOutput()
	s := strings.TrimSpace(string(out))
	if len(s) > maxCommandOutput {
		s = s[:maxCommandOutput] + "…"
	}
	if ctx.Err() == context.DeadlineExceeded {
		return s, fmt.Errorf("命令超时: %s", name)
	}
	return s, err
}

func netshPath() string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	return filepath.Join(root, "System32", "netsh.exe")
}

func netRuleShow(run commandRunner) (string, error) {
	return run(25*time.Second, netshPath(), "advfirewall", "firewall", "show", "rule", "name="+RuleName)
}

// Apply installs the optional rule. It is idempotent.
func (g *Guard) Apply() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.active {
		return nil
	}
	run := g.runner()
	g.log.Infof("正在添加内置 Windows 防火墙出站规则 %q：阻止 UDP %s（所有配置文件）", RuleName, BlockedUDPPorts)
	// Delete any stale copy first so the rule definition is always current.
	_, _ = run(25*time.Second, netshPath(), "advfirewall", "firewall", "delete", "rule", "name="+RuleName)
	out, err := run(30*time.Second, netshPath(),
		"advfirewall", "firewall", "add", "rule",
		"name="+RuleName, "dir=out", "action=block", "enable=yes", "profile=any",
		"protocol=UDP", "remoteport="+BlockedUDPPorts)
	if err != nil {
		return fmt.Errorf("netsh 添加防火墙规则失败: %v: %s", err, out)
	}
	if show, showErr := netRuleShow(run); showErr != nil {
		cleanupOut, cleanupErr := run(25*time.Second, netshPath(), "advfirewall", "firewall", "delete", "rule", "name="+RuleName)
		if cleanupErr != nil {
			return fmt.Errorf("防火墙规则添加后校验失败: %v: %s；回滚删除也失败: %v: %s", showErr, show, cleanupErr, cleanupOut)
		}
		return fmt.Errorf("防火墙规则添加后校验失败，已回滚: %v: %s", showErr, show)
	}
	g.active = true
	g.mechanism = "Windows 防火墙（内置 netsh 规则）"
	g.log.Infof("内置防泄露规则已生效：出站 UDP %s 被阻止", BlockedUDPPorts)
	return nil
}

// Remove deletes the rule installed by Apply and verifies that it is gone.
func (g *Guard) Remove() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.active {
		return nil
	}
	run := g.runner()
	g.log.Infof("正在删除内置防泄露规则 %q…", RuleName)
	if _, err := netRuleShow(run); err != nil {
		// Already absent.
		g.active = false
		g.mechanism = ""
		g.log.Infof("规则已不存在")
		return nil
	}
	out, err := run(25*time.Second, netshPath(), "advfirewall", "firewall", "delete", "rule", "name="+RuleName)
	if err != nil {
		return fmt.Errorf("删除防泄露规则失败: %v: %s", err, out)
	}
	if show, showErr := netRuleShow(run); showErr == nil {
		return fmt.Errorf("删除防泄露规则后仍能检测到该规则: %s", show)
	}
	g.active = false
	g.mechanism = ""
	g.log.Infof("防泄露防火墙规则已删除，网络过滤恢复")
	return nil
}

func removeBuiltinRule(run commandRunner, log *logx.Logger) error {
	if _, err := netRuleShow(run); err != nil {
		if log != nil {
			log.Infof("未发现内置规则 %s", RuleName)
		}
		return nil
	}
	out, err := run(25*time.Second, netshPath(), "advfirewall", "firewall", "delete", "rule", "name="+RuleName)
	if err != nil {
		return fmt.Errorf("删除内置规则失败: %v: %s", err, out)
	}
	if show, showErr := netRuleShow(run); showErr == nil {
		return fmt.Errorf("删除内置规则后仍能检测到该规则: %s", show)
	}
	if log != nil {
		log.Infof("已删除内置规则 %s", RuleName)
	}
	return nil
}

// RemoveBuiltinRule removes only the built-in rule (used by CLI cleanup). It
// never invokes an external script.
func RemoveBuiltinRule(log *logx.Logger) error {
	return removeBuiltinRule(runWithTimeout, log)
}
