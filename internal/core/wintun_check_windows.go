//go:build windows

package core

import (
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"

	"sockstun/internal/assets"
)

// WintunNextToExe inspects exeDir\wintun.dll and verifies it byte-for-byte
// against the embedded official signed v0.14.1 amd64 binary.
func WintunNextToExe() (path string, exists bool, valid bool, err error) {
	exe, err := os.Executable()
	if err != nil {
		return "", false, false, err
	}
	path = filepath.Join(filepath.Dir(exe), "wintun.dll")
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return path, false, false, nil
		}
		return path, false, false, err
	}
	want := sha256.Sum256(assets.WintunDLL)
	got := sha256.Sum256(b)
	return path, true, got == want, nil
}

// InstallEmbeddedWintunNextToExe releases the embedded signed copy into the
// executable directory and validates the result.
func InstallEmbeddedWintunNextToExe() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	path := filepath.Join(filepath.Dir(exe), "wintun.dll")
	if err := materialize(path, assets.WintunDLL, 0o600); err != nil {
		return "", err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	want := sha256.Sum256(assets.WintunDLL)
	got := sha256.Sum256(b)
	if got != want {
		return "", errors.New("释放后的 wintun.dll 校验失败")
	}
	return path, nil
}
