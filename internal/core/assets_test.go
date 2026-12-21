//go:build windows

package core

import (
	"crypto/sha256"
	"os"
	"testing"

	"golang.zx2c4.com/wintun"
	"sockstun/internal/assets"
)

func TestEmbeddedWintunIsMaterializedAndLoadable(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())
	path, err := EnsureWintun()
	if err != nil {
		t.Fatalf("EnsureWintun: %v", err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	a, c := sha256.Sum256(b), sha256.Sum256(assets.WintunDLL)
	if a != c {
		t.Fatal("materialized wintun.dll hash mismatch")
	}
	ver := wintun.Version()
	if ver == "unknown" || ver == "" {
		t.Fatalf("wintun.dll could not be loaded by the Go binding: version=%q", ver)
	}
	t.Logf("embedded wintun.dll loaded: version %s from %s", ver, path)
}

func TestEmbeddedIconIsMaterialized(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())
	path, err := EnsureIcon()
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil || st.Size() != int64(len(assets.AppIcon)) {
		t.Fatalf("icon materialization failed: %v %v", st, err)
	}
}
