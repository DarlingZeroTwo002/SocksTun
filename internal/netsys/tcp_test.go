//go:build windows

package netsys

import (
	"net/netip"
	"testing"
)

func TestIsPublicIPv4(t *testing.T) {
	tests := []struct {
		ip   string
		want bool
	}{
		{"8.8.8.8", true},
		{"203.0.113.10", true}, // RFC 5737 documentation address
		{"100.64.0.1", true}, // CGNAT may be a relay; needs bypass if observed
		{"127.0.0.1", false},
		{"192.168.0.1", false},
		{"10.1.2.3", false},
		{"172.16.0.1", false},
		{"172.31.255.1", false},
		{"172.32.0.1", true},
		{"169.254.1.1", false},
		{"224.0.0.1", false},
		{"0.0.0.0", false},
		{"255.255.255.255", false},
		{"::1", false},
	}
	for _, tt := range tests {
		got := IsPublicIPv4(netip.MustParseAddr(tt.ip))
		if got != tt.want {
			t.Errorf("IsPublicIPv4(%s)=%v want %v", tt.ip, got, tt.want)
		}
	}
}

func TestTCPSocketTableIsReadable(t *testing.T) {
	rows, err := getTCPRows(tcpTableOwnerPIDAll)
	if err != nil {
		t.Fatalf("GetExtendedTcpTable failed: %v", err)
	}
	if len(rows) == 0 {
		t.Fatal("expected at least one TCP socket on this host")
	}
	foundUsable := false
	for _, r := range rows {
		if r.localPort != 0 && r.ownerPID != 0 {
			foundUsable = true
			break
		}
	}
	if !foundUsable {
		t.Fatal("TCP rows were not decoded correctly")
	}
}
