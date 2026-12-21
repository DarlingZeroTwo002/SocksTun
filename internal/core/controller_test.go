//go:build windows

package core

import (
	"net/netip"
	"testing"

	"sockstun/internal/netsys"
)

func TestBypassSpecsOrderAndDedup(t *testing.T) {
	base := netsys.Baseline{LUID: 42, InterfaceName: "eth0", Gateway: "192.168.10.1"}
	ups := []netip.Addr{netip.MustParseAddr("198.51.100.20"), netip.MustParseAddr("203.0.113.7")}
	extra := []netip.Addr{
		netip.MustParseAddr("203.0.113.7"),   // duplicate upstream
		netip.MustParseAddr("10.20.30.40"),   // already covered by LAN /8
		netip.MustParseAddr("198.51.100.99"), // new host
	}
	got, err := bypassSpecs(base, ups, extra)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"198.51.100.20/32", "203.0.113.7/32",
		"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
		"198.51.100.99/32", // extra host appears after fixed LAN prefixes
	}
	if len(got) != len(want) {
		t.Fatalf("got %d routes: %+v", len(got), got)
	}
	for i, r := range got {
		if r.Destination != want[i] {
			t.Errorf("route %d = %s want %s", i, r.Destination, want[i])
		}
		if r.LUID != base.LUID || r.NextHop != base.Gateway || r.InterfaceName != base.InterfaceName || r.Metric != 10 {
			t.Errorf("route %d has wrong physical bypass target: %+v", i, r)
		}
	}
	// An extra /8 entry was covered by the LAN allowlist and must not create
	// a duplicate route or appear as a separate host /32.
	for _, r := range got {
		if r.Destination == "10.20.30.40/32" {
			t.Error("extra host should be deduplicated by LAN coverage")
		}
	}
}

func TestBypassSpecsRejectsInvalidExtra(t *testing.T) {
	base := netsys.Baseline{LUID: 1, InterfaceName: "eth0", Gateway: "192.168.1.1"}
	if _, err := bypassSpecs(base, nil, []netip.Addr{netip.MustParseAddr("127.0.0.1")}); err == nil {
		t.Fatal("loopback should not be accepted as a bypass node")
	}
}
