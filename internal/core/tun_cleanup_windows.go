//go:build windows

package core

import (
	"errors"
	"fmt"
	"time"

	"golang.zx2c4.com/wintun"
	"golang.org/x/sys/windows"

	"sockstun/internal/logx"
	"sockstun/internal/netsys"
)

func wintunAdapterMissing(err error) bool {
	return errors.Is(err, windows.ERROR_NOT_FOUND) ||
		errors.Is(err, windows.ERROR_FILE_NOT_FOUND) ||
		errors.Is(err, windows.ERROR_PATH_NOT_FOUND)
}

// cleanupOrphanTunAdapter removes a Wintun adapter left behind when the
// tun2socks owner died without calling WintunCloseAdapter. WintunOpenAdapter
// followed by Close removes the adapter; closing is the supported cleanup
// operation for an orphaned Wintun instance.
func cleanupOrphanTunAdapter(name string, log *logx.Logger) error {
	if name != netsys.TunInterfaceName {
		return fmt.Errorf("拒绝清理非预期的网卡名称 %q", name)
	}
	if _, err := EnsureWintun(); err != nil {
		return fmt.Errorf("加载 wintun.dll 失败: %w", err)
	}
	adapter, err := wintun.OpenAdapter(name)
	if err != nil {
		if wintunAdapterMissing(err) {
			if log != nil {
				log.Infof("未发现遗留的 Wintun 网卡 %s", name)
			}
			return nil
		}
		return fmt.Errorf("打开遗留 Wintun 网卡 %s 失败: %w", name, err)
	}
	if log != nil {
		log.Infof("发现遗留 Wintun 网卡 %s，正在移除…", name)
	}
	if err := adapter.Close(); err != nil {
		return fmt.Errorf("关闭遗留 Wintun 网卡 %s 失败: %w", name, err)
	}
	time.Sleep(300 * time.Millisecond)
	check, err := wintun.OpenAdapter(name)
	if err == nil {
		_ = check.Close()
		return fmt.Errorf("关闭遗留 Wintun 网卡 %s 后仍能重新打开", name)
	}
	if !wintunAdapterMissing(err) {
		return fmt.Errorf("校验遗留 Wintun 网卡 %s 移除失败: %w", name, err)
	}
	if log != nil {
		log.Infof("已移除遗留 Wintun 网卡 %s", name)
	}
	return nil
}
