//go:build windows

package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"

	"sockstun/internal/logx"
	"sockstun/internal/netsys"
)

const stateVersion = 1

// SavedState is written before any route is changed. The watchdog reads it if
// this process disappears, and the next launch uses it to recover from a
// previously killed watchdog too.
type SavedState struct {
	Version          int                `json:"version"`
	PID              int                `json:"pid"`
	ProcessStartTime uint64             `json:"process_start_time,omitempty"`
	Session          string             `json:"session"`
	CreatedAt        string             `json:"created_at"`
	Baseline         netsys.Baseline    `json:"baseline"`
	TunName          string             `json:"tun_name"`
	TunLUID          uint64             `json:"tun_luid"`
	TunGateway       string             `json:"tun_gateway"`
	Routes           []netsys.RouteSpec `json:"routes_added"`
	HasTunDefault    bool               `json:"has_tun_default"`
	TunDefault       netsys.RouteSpec   `json:"tun_default"`
}

func writeState(path string, s *SavedState) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func readState(path string) (*SavedState, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var s SavedState
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("解析路由状态文件失败: %w", err)
	}
	if s.Version != stateVersion {
		return nil, fmt.Errorf("不支持的路由状态版本 %d", s.Version)
	}
	return &s, nil
}

func routeStillExists(spec netsys.RouteSpec) bool {
	prefix, err := netip.ParsePrefix(spec.Destination)
	if err != nil {
		return false
	}
	ok, _ := netsys.RouteExistsOnLUID(spec.LUID, prefix)
	return ok
}

// cleanupState removes only routes this tool recorded as newly added. The
// original physical default route was never removed, so deleting the TUN
// default route naturally restores it.
func cleanupState(s *SavedState, log *logx.Logger) error {
	if s == nil {
		return nil
	}
	var firstErr error
	record := func(format string, args ...any) {
		if log != nil {
			log.Infof(format, args...)
		}
	}
	recordWarn := func(format string, args ...any) {
		if log != nil {
			log.Warnf(format, args...)
		}
	}

	// Remove the TUN default first so connectivity returns to the original
	// gateway as early as possible.
	if s.HasTunDefault {
		if err := netsys.DeleteRoute(s.TunDefault); err != nil {
			if routeStillExists(s.TunDefault) {
				recordWarn("删除 TUN 默认路由失败：%v", err)
				if firstErr == nil {
					firstErr = err
				}
			} else {
				record("TUN 默认路由已随网卡消失")
			}
		} else {
			record("已删除 TUN 默认路由，原物理默认路由重新生效")
		}
	}
	for i := len(s.Routes) - 1; i >= 0; i-- {
		spec := s.Routes[i]
		if err := netsys.DeleteRoute(spec); err != nil {
			if routeStillExists(spec) {
				recordWarn("清理直连例外路由 %s 失败：%v", spec.Destination, err)
				if firstErr == nil {
					firstErr = err
				}
			} else {
				record("直连例外路由 %s 已不存在", spec.Destination)
			}
		} else {
			record("已删除直连例外路由 %s（接口 %s）", spec.Destination, spec.InterfaceName)
		}
	}
	if d, err := netsys.SelectedIPv4Default(); err == nil {
		if d.LUID == s.TunLUID && strings.EqualFold(d.InterfaceName, s.TunName) {
			err := fmt.Errorf("清理后默认路由仍指向 SocksTun (%s)", d.NextHop)
			recordWarn("%v", err)
			if firstErr == nil {
				firstErr = err
			}
		} else {
			record("默认路由已恢复到接口 %q via %s", d.InterfaceName, d.NextHop)
		}
	} else {
		recordWarn("清理后读取默认路由失败：%v", err)
		if firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// RecoverStaleState is called once at startup. It cleans up routes and an
// orphaned Wintun adapter left behind by a hard kill that also killed the
// watchdog, or by a previous boot.
func RecoverStaleState(log *logx.Logger) error {
	path := StatePath()
	s, err := readState(path)
	if err != nil {
		log.Warnf("读取遗留状态失败：%v", err)
		_ = os.Remove(path)
		return nil
	}
	if s == nil {
		return nil
	}
	if s.PID == os.Getpid() {
		return nil
	}
	if processAlive(s.PID, s.ProcessStartTime, s.CreatedAt) {
		log.Infof("发现属于运行中进程 PID %d 的接管状态，跳过恢复（不会干扰正在运行的实例）", s.PID)
		return nil
	}
	log.Warnf("发现上次未正常清理的接管状态（PID %d，%s），开始恢复", s.PID, s.CreatedAt)
	adapterErr := cleanupOrphanTunAdapter(s.TunName, log)
	if err := cleanupState(s, log); err != nil {
		log.Errorf("遗留路由清理未完全成功：%v；状态文件已保留供下次重试", err)
		return err
	}
	if adapterErr != nil {
		log.Warnf("遗留 Wintun 网卡清理未成功：%v；状态文件已保留供下次重试", adapterErr)
		return adapterErr
	}
	_ = os.Remove(path)
	log.Infof("遗留路由清理完成")
	return nil
}

func newSessionID() string {
	return fmt.Sprintf("%x", time.Now().UnixNano())
}

func processCreationTime(h windows.Handle) (uint64, error) {
	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &creation, &exit, &kernel, &user); err != nil {
		return 0, err
	}
	return uint64(creation.HighDateTime)<<32 | uint64(creation.LowDateTime), nil
}

func currentProcessStartTime() (uint64, error) {
	h, err := windows.GetCurrentProcess()
	if err != nil {
		return 0, err
	}
	return processCreationTime(h)
}

// processAlive checks both PID and process creation time. PIDs are routinely
// reused; trusting the PID alone can make stale-state recovery skip cleanup
// while the leftover TUN default route is still active.
func processAlive(pid int, startTime uint64, createdAt string) bool {
	if pid <= 0 {
		return false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	actual, err := processCreationTime(h)
	if err != nil {
		return false
	}
	if startTime != 0 {
		return actual == startTime
	}
	// State files written before process_start_time was added: the live owner
	// (if any) must have started before the state was written. A process that
	// merely reused the old PID later cannot satisfy this.
	created, err := time.Parse(time.RFC3339, createdAt)
	if err != nil {
		return false
	}
	createdFT := windows.Filetime{LowDateTime: uint32(actual), HighDateTime: uint32(actual >> 32)}
	started := time.Unix(0, createdFT.Nanoseconds())
	return !started.After(created.Add(5*time.Second)) && started.After(created.Add(-48*time.Hour))
}
