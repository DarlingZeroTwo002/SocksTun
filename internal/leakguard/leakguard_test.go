//go:build windows

package leakguard

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sockstun/internal/logx"
)

type fakeFirewall struct {
	existing       bool
	failAdd        bool
	failDelete     bool
	stickyShow     bool
	showFailures   int
	calls          []string
	nonNetshCalled bool
}

func (f *fakeFirewall) run(_ time.Duration, name string, args ...string) (string, error) {
	if name != netshPath() {
		f.nonNetshCalled = true
		return "", errors.New("unexpected executable: " + name)
	}
	op := ""
	for _, a := range args {
		if a == "show" || a == "add" || a == "delete" {
			op = a
			break
		}
	}
	f.calls = append(f.calls, op+" "+strings.Join(args, " "))
	switch op {
	case "show":
		if f.showFailures > 0 {
			f.showFailures--
			return "No rules match the specified criteria.", errors.New("exit status 1")
		}
		if f.existing {
			return "Rule SocksTun_Block_STUN_UDP is present.", nil
		}
		return "No rules match the specified criteria.", errors.New("exit status 1")
	case "add":
		if f.failAdd {
			return "The requested operation requires elevation.", errors.New("exit status 1")
		}
		f.existing = true
		return "Ok.", nil
	case "delete":
		if f.failDelete {
			return "The requested operation requires elevation.", errors.New("exit status 1")
		}
		if !f.stickyShow {
			f.existing = false
		}
		return "Deleted 1 rule(s).", nil
	default:
		return "", errors.New("unexpected netsh operation")
	}
}

func newTestGuard(t *testing.T, fw *fakeFirewall) *Guard {
	t.Helper()
	log, err := logx.New(filepath.Join(t.TempDir(), "test.log"), false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { log.Close() })
	g := New(log)
	g.run = fw.run
	return g
}

// The elevated application must never execute block_leak.cmd (or any other
// file) merely because it sits in the program directory or working directory.
func TestGuardUsesOnlyBuiltinNetsh(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "planted-script-ran.txt")
	script := "@echo off\r\necho ran>\"%~dp0planted-script-ran.txt\"\r\nexit /b 0\r\n"
	if err := os.WriteFile(filepath.Join(dir, "block_leak.cmd"), []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	oldWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(oldWD) })

	fw := &fakeFirewall{}
	g := newTestGuard(t, fw)
	if g.Active() {
		t.Fatal("guard should start inactive")
	}
	if err := g.Apply(); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !g.Active() || !strings.Contains(g.Mechanism(), "Windows") {
		t.Fatalf("unexpected state active=%v mechanism=%q", g.Active(), g.Mechanism())
	}
	if fw.nonNetshCalled {
		t.Fatal("guard attempted to run a non-netsh command")
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("planted block_leak.cmd was executed (marker err=%v)", err)
	}
	if len(fw.calls) != 3 || !strings.HasPrefix(fw.calls[0], "delete ") || !strings.HasPrefix(fw.calls[1], "add ") || !strings.HasPrefix(fw.calls[2], "show ") {
		t.Fatalf("unexpected Apply calls: %#v", fw.calls)
	}
	if !strings.Contains(fw.calls[1], "remoteport="+BlockedUDPPorts) || !strings.Contains(fw.calls[1], "profile=any") {
		t.Fatalf("unexpected add arguments: %s", fw.calls[1])
	}

	// Idempotent while active.
	callsBefore := len(fw.calls)
	if err := g.Apply(); err != nil || len(fw.calls) != callsBefore {
		t.Fatalf("second Apply should be a no-op, err=%v calls=%d", err, len(fw.calls)-callsBefore)
	}

	if err := g.Remove(); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if g.Active() || g.Mechanism() != "" || fw.existing {
		t.Fatalf("unexpected state after Remove active=%v mechanism=%q existing=%v", g.Active(), g.Mechanism(), fw.existing)
	}
	if len(fw.calls) != callsBefore+3 {
		t.Fatalf("expected show/delete/show for Remove, got %#v", fw.calls[callsBefore:])
	}
	callsBefore = len(fw.calls)
	if err := g.Remove(); err != nil || len(fw.calls) != callsBefore {
		t.Fatalf("second Remove should be a no-op, err=%v", err)
	}
}

func TestGuardApplyFailureStaysInactive(t *testing.T) {
	fw := &fakeFirewall{failAdd: true}
	g := newTestGuard(t, fw)
	if err := g.Apply(); err == nil {
		t.Fatal("Apply should fail when netsh add fails")
	}
	if g.Active() {
		t.Fatal("guard must remain inactive after add failure")
	}
	if fw.existing {
		t.Fatal("rule should not exist after add failure")
	}
}

func TestGuardApplyRollsBackWhenVerificationFails(t *testing.T) {
	fw := &fakeFirewall{showFailures: 1}
	g := newTestGuard(t, fw)
	if err := g.Apply(); err == nil {
		t.Fatal("Apply should fail when post-add verification fails")
	}
	if g.Active() {
		t.Fatal("guard must remain inactive after verification failure")
	}
	if fw.existing {
		t.Fatal("unverified rule should have been rolled back")
	}
	last := fw.calls[len(fw.calls)-1]
	if !strings.HasPrefix(last, "delete ") {
		t.Fatalf("expected rollback delete, calls=%#v", fw.calls)
	}
}

func TestGuardRemoveFailureKeepsState(t *testing.T) {
	fw := &fakeFirewall{}
	g := newTestGuard(t, fw)
	if err := g.Apply(); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	fw.failDelete = true
	if err := g.Remove(); err == nil {
		t.Fatal("Remove should report a delete failure")
	}
	if !g.Active() || !fw.existing {
		t.Fatal("failed delete must keep guard active and rule present")
	}
	fw.failDelete = false
	if err := g.Remove(); err != nil || g.Active() || fw.existing {
		t.Fatalf("Remove after failure should succeed, err=%v active=%v existing=%v", err, g.Active(), fw.existing)
	}
}

func TestGuardRemoveVerificationFailureKeepsState(t *testing.T) {
	fw := &fakeFirewall{}
	g := newTestGuard(t, fw)
	if err := g.Apply(); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	// Delete reports success but the rule is still visible in the follow-up show.
	fw.stickyShow = true
	if err := g.Remove(); err == nil {
		t.Fatal("Remove should fail when the rule is still present after deletion")
	}
	if !g.Active() {
		t.Fatal("guard must stay active when the rule remains")
	}
	fw.stickyShow = false
	if err := g.Remove(); err != nil || g.Active() || fw.existing {
		t.Fatalf("Remove after verification failure should succeed, err=%v active=%v existing=%v", err, g.Active(), fw.existing)
	}
}

func TestRemoveBuiltinRuleVerifiesDeletion(t *testing.T) {
	log, err := logx.New(filepath.Join(t.TempDir(), "test.log"), false)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	fw := &fakeFirewall{}
	if err := removeBuiltinRule(fw.run, log); err != nil {
		t.Fatalf("absent rule should be a successful no-op: %v", err)
	}
	if len(fw.calls) != 1 || !strings.HasPrefix(fw.calls[0], "show ") {
		t.Fatalf("unexpected calls for absent rule: %#v", fw.calls)
	}
	fw = &fakeFirewall{existing: true}
	if err := removeBuiltinRule(fw.run, log); err != nil {
		t.Fatalf("remove existing rule: %v", err)
	}
	if fw.existing || len(fw.calls) != 3 {
		t.Fatalf("unexpected state existing=%v calls=%#v", fw.existing, fw.calls)
	}
	fw = &fakeFirewall{existing: true, stickyShow: true}
	if err := removeBuiltinRule(fw.run, log); err == nil {
		t.Fatal("removeBuiltinRule should fail when rule survives deletion")
	}
	fw = &fakeFirewall{existing: true, failDelete: true}
	if err := removeBuiltinRule(fw.run, log); err == nil {
		t.Fatal("removeBuiltinRule should report delete errors")
	}
}
