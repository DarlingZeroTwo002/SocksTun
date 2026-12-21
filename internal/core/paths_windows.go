//go:build windows

package core

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/sys/windows"
	"sockstun/internal/assets"
)

const AppName = "SocksTun"

var (
	loadedDLLMu sync.Mutex
	loadedDLL   windows.Handle
)

// DataDir is the per-user writable directory for state, logs and the icon.
func DataDir() string {
	if d := os.Getenv("LOCALAPPDATA"); d != "" {
		return filepath.Join(d, AppName)
	}
	d, err := os.UserCacheDir()
	if err != nil {
		return filepath.Join(os.TempDir(), AppName)
	}
	return filepath.Join(d, AppName)
}

func LogPath() string    { return filepath.Join(DataDir(), "sockstun.log") }
func StatePath() string  { return filepath.Join(DataDir(), "routes-state.json") }
func IconPath() string   { return filepath.Join(DataDir(), "app.ico") }
func TunDLLPath() string { return filepath.Join(DataDir(), "wintun.dll") }

func materialize(path string, data []byte, mode os.FileMode) error {
	if b, err := os.ReadFile(path); err == nil {
		if len(b) == len(data) {
			oldSum := sha256.Sum256(b)
			newSum := sha256.Sum256(data)
			if oldSum == newSum {
				return nil
			}
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".sockstun-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		_ = f.Close()
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	_ = os.Chmod(tmp, mode)
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	return nil
}

// EnsureIcon extracts the embedded application icon to the data directory.
func EnsureIcon() (string, error) {
	path := IconPath()
	if err := materialize(path, assets.AppIcon, 0o600); err != nil {
		return "", err
	}
	return path, nil
}

// EnsureWintun makes the signed embedded wintun.dll available to the WireGuard
// loader and verifies its SHA-256. It is written next to the exe when possible
// (the loader searches the application directory), otherwise to LocalAppData
// and preloaded by absolute path.
func EnsureWintun() (string, error) {
	sum := sha256.Sum256(assets.WintunDLL)
	want := hex.EncodeToString(sum[:])
	exe, _ := os.Executable()
	candidates := []string{}
	if exe != "" {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), "wintun.dll"))
	}
	candidates = append(candidates, TunDLLPath())

	var lastErr error
	for i, path := range candidates {
		if err := materialize(path, assets.WintunDLL, 0o600); err != nil {
			lastErr = err
			continue
		}
		b, err := os.ReadFile(path)
		if err != nil {
			lastErr = err
			continue
		}
		got := sha256.Sum256(b)
		if hex.EncodeToString(got[:]) != want {
			lastErr = errors.New("wintun.dll 哈希校验失败")
			continue
		}
		if i == 0 {
			return path, nil
		}
		// The loader used by the tun2socks dependency only searches the
		// application directory and System32. Preloading the absolute path
		// makes its later LoadLibraryEx("wintun.dll") reuse this module.
		loadedDLLMu.Lock()
		if loadedDLL == 0 {
			h, err := windows.LoadLibraryEx(path, 0, 0)
			if err != nil {
				loadedDLLMu.Unlock()
				lastErr = fmt.Errorf("预加载 wintun.dll 失败: %w", err)
				continue
			}
			loadedDLL = h
		}
		loadedDLLMu.Unlock()
		return path, nil
	}
	if lastErr == nil {
		lastErr = errors.New("无法解压 wintun.dll")
	}
	return "", lastErr
}
