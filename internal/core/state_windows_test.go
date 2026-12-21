//go:build windows

package core

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"sockstun/internal/logx"
)

func TestProcessAliveUsesCreationTimeNotJustPID(t *testing.T) {
	pid := os.Getpid()
	start, err := currentProcessStartTime()
	if err != nil {
		t.Fatalf("currentProcessStartTime: %v", err)
	}
	if start == 0 {
		t.Fatal("current process start time is zero")
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		t.Fatalf("OpenProcess current PID: %v", err)
	}
	defer windows.CloseHandle(h)
	fromHandle, err := processCreationTime(h)
	if err != nil || fromHandle != start {
		t.Fatalf("creation time mismatch from handle=%d start=%d err=%v", fromHandle, start, err)
	}

	now := time.Now().Format(time.RFC3339)
	if !processAlive(pid, start, now) {
		t.Fatal("live current process with matching creation time should be detected")
	}
	if processAlive(pid, start+1, now) {
		t.Fatal("same PID with a different creation time must not be treated as the state owner")
	}
	// Legacy state without process_start_time: a process started after the
	// state was written is a reused PID, not the original owner.
	oldCreated := time.Now().Add(-time.Hour).Format(time.RFC3339)
	if processAlive(pid, 0, oldCreated) {
		t.Fatal("reused PID created after legacy state timestamp must be treated as stale")
	}
	if !processAlive(pid, 0, now) {
		t.Fatal("legacy state written by this still-running process should be treated as alive")
	}
	if processAlive(0, 0, now) || processAlive(pid, 0, "not-a-timestamp") {
		t.Fatal("invalid PID or timestamp must not be treated as alive")
	}
}

func TestWintunAdapterMissingClassification(t *testing.T) {
	for _, err := range []error{windows.ERROR_NOT_FOUND, windows.ERROR_FILE_NOT_FOUND, windows.ERROR_PATH_NOT_FOUND} {
		if !wintunAdapterMissing(err) {
			t.Fatalf("%v should mean the adapter is absent", err)
		}
	}
	if wintunAdapterMissing(windows.ERROR_ACCESS_DENIED) {
		t.Fatal("access denied must not be treated as successful adapter cleanup")
	}
}

func TestRecoverStaleStateSkipsLiveOwner(t *testing.T) {
	start, err := currentProcessStartTime()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		startTime uint64
	}{
		{"current state format", start},
		{"legacy state without process_start_time", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dataDir := t.TempDir()
			t.Setenv("LOCALAPPDATA", dataDir)
			log, err := logx.New(filepath.Join(t.TempDir(), "test.log"), false)
			if err != nil {
				t.Fatal(err)
			}
			defer log.Close()
			state := &SavedState{
				Version:          1,
				PID:              os.Getpid(),
				ProcessStartTime: tc.startTime,
				CreatedAt:        time.Now().Format(time.RFC3339),
				TunName:          "SocksTun",
			}
			if err := writeState(StatePath(), state); err != nil {
				t.Fatal(err)
			}
			if err := RecoverStaleState(log); err != nil {
				t.Fatalf("RecoverStaleState: %v", err)
			}
			if _, err := os.Stat(StatePath()); err != nil {
				t.Fatalf("live owner's state file must be preserved: %v", err)
			}
		})
	}
}
