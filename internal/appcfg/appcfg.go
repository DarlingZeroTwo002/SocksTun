// Package appcfg reads and writes the portable config.json stored next to the
// executable.
package appcfg

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// File is the on-disk configuration. Fields are deliberately simple so the
// file can be edited by hand on a new machine.
type File struct {
	// Port is a manually chosen local SOCKS5 port. Zero means no manual choice.
	Port int `json:"port,omitempty"`
	// AutoBlockLeak applies the optional Windows Firewall STUN-block rule when
	// takeover is enabled.
	AutoBlockLeak bool `json:"auto_block_leak"`
}

// Path returns config.json next to the executable.
func Path(exeDir string) string { return filepath.Join(exeDir, "config.json") }

// Load reads path. A missing file is not an error and returns the zero config.
func Load(path string) (File, error) {
	var c File
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return c, nil
		}
		return c, err
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return File{}, fmt.Errorf("解析 config.json 失败: %w", err)
	}
	if c.Port < 0 || c.Port > 65535 {
		return File{}, fmt.Errorf("config.json 中 port=%d 超出 1-65535", c.Port)
	}
	return c, nil
}

// Save atomically writes c to path with indented JSON.
func Save(path string, c File) error {
	if c.Port < 0 || c.Port > 65535 {
		return fmt.Errorf("port=%d 超出 1-65535", c.Port)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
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
