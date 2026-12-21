//go:build windows

package core

import (
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/windows"

	"sockstun/internal/logx"
)

// RunWatchdog waits for the tray process to exit. If a state file belonging to
// that exact PID still exists, it removes the routes recorded there. The
// watchdog is a normal child process with the same elevated token.
func RunWatchdog(parentPID int) int {
	log, err := logx.New(LogPath(), false)
	if err != nil {
		return 2
	}
	defer log.Close()
	pid := uint32(parentPID)
	var parentStart uint64
	h, openErr := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if openErr == nil {
		defer windows.CloseHandle(h)
		parentStart, _ = processCreationTime(h)
		_, _ = windows.WaitForSingleObject(h, windows.INFINITE)
	}
	// Small grace period: a normal shutdown may be deleting the state file at
	// the exact instant the process object is signaled.
	time.Sleep(300 * time.Millisecond)
	s, err := readState(StatePath())
	if err != nil {
		log.Errorf("看门狗读取状态失败：%v", err)
		return 3
	}
	if s == nil {
		return 0
	}
	if s.PID != parentPID || (parentStart != 0 && s.ProcessStartTime != 0 && s.ProcessStartTime != parentStart) {
		// A newer instance has already replaced the state (or the PID was
		// reused by an unrelated process); never touch it.
		log.Infof("看门狗忽略不属于父进程 %d 的新状态（当前 PID %d）", parentPID, s.PID)
		return 0
	}
	log.Warnf("看门狗检测到主进程 PID %d 已退出但路由状态仍在，开始异常清理", parentPID)
	if err := cleanupState(s, log); err != nil {
		log.Errorf("看门狗清理未完全成功：%v；保留状态文件供下次启动重试", err)
		return 4
	}
	if err := os.Remove(StatePath()); err != nil && !os.IsNotExist(err) {
		log.Warnf("看门狗删除状态文件失败：%v", err)
		return 5
	}
	log.Infof("看门狗异常清理完成，默认路由已恢复")
	return 0
}

// WatchdogUsage is used by --help.
const WatchdogUsage = "看门狗由主程序自动启动：--watchdog --parent <pid>"

func watchdogError(pid int) error {
	return fmt.Errorf("watchdog parent pid %d unavailable", pid)
}
