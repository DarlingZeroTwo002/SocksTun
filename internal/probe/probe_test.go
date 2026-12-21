package probe

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func TestUDPEnvelopeRoundTrip(t *testing.T) {
	target := netip.MustParseAddrPort("1.1.1.1:53")
	want := []byte("hello-udp")
	enc, err := encodeUDPRequest(target, want)
	if err != nil {
		t.Fatal(err)
	}
	if enc[0] != 0 || enc[1] != 0 || enc[2] != 0 || enc[3] != atypIPv4 {
		t.Fatalf("bad header: %x", enc[:4])
	}
	// Simulate a server reply envelope for the same destination.
	gotTarget, gotPayload, err := decodeUDPReply(enc)
	if err != nil {
		t.Fatal(err)
	}
	if gotTarget != target || !bytes.Equal(gotPayload, want) {
		t.Fatalf("round trip got %v %q", gotTarget, gotPayload)
	}
}

func TestDecodeRejectsFragmentsAndBadATYP(t *testing.T) {
	frag := []byte{0, 0, 1, atypIPv4, 1, 1, 1, 1, 0, 53}
	if _, _, err := decodeUDPReply(frag); err == nil {
		t.Fatal("expected fragmentation to be rejected")
	}
	bad := []byte{0, 0, 0, 9, 1, 2, 3}
	if _, _, err := decodeUDPReply(bad); err == nil {
		t.Fatal("expected unknown ATYP to be rejected")
	}
}

func TestDNSReplyValidation(t *testing.T) {
	id := []byte{0x12, 0x34}
	q := dnsQuery(id, "example.com")
	if !bytes.Contains(q, []byte{7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0}) {
		t.Fatalf("question encoding wrong: %x", q)
	}
	reply := append([]byte(nil), id...)
	reply = append(reply, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0)
	if err := validateDNSReply(reply, id); err != nil {
		t.Fatal(err)
	}
	bad := append([]byte(nil), reply...)
	bad[0] ^= 0xff
	if err := validateDNSReply(bad, id); err == nil {
		t.Fatal("expected mismatched transaction ID to fail")
	}
	bad = append([]byte(nil), reply...)
	bad[3] = 0x83 // NXDOMAIN
	if err := validateDNSReply(bad, id); err == nil {
		t.Fatal("expected non-zero RCODE to fail")
	}
}

func TestSTUNBindingRoundTrip(t *testing.T) {
	txid := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	req := stunBindingRequest(txid)
	if len(req) != 20 || binary.BigEndian.Uint16(req[:2]) != 1 || binary.BigEndian.Uint32(req[4:8]) != stunCookie {
		t.Fatalf("bad STUN request: %x", req)
	}
	reply := append([]byte(nil), req...)
	binary.BigEndian.PutUint16(reply[0:2], stunBindOK)
	if err := validateSTUNBindingReply(reply, txid); err != nil {
		t.Fatal(err)
	}
	bad := append([]byte(nil), reply...)
	bad[19] ^= 0xff
	if err := validateSTUNBindingReply(bad, txid); err == nil {
		t.Fatal("expected transaction ID mismatch")
	}
}

func TestSOCKSReplyParsing(t *testing.T) {
	reply := []byte{5, 0, 0, 1, 127, 0, 0, 1, 0x2a, 0x38}
	got, err := readSOCKSReply(bytes.NewReader(reply))
	if err != nil {
		t.Fatal(err)
	}
	if got != netip.MustParseAddrPort("127.0.0.1:10808") {
		t.Fatalf("got %v", got)
	}
	reply[1] = 5
	if _, err := readSOCKSReply(bytes.NewReader(reply)); err == nil {
		t.Fatal("expected SOCKS reply error")
	}
}

func TestSTUNTargetTimeoutIsBounded(t *testing.T) {
	start := time.Now()
	_ = stunTargets(500 * time.Millisecond)
	if time.Since(start) > 10*time.Second {
		t.Fatal("DNS resolution for STUN targets took unexpectedly long")
	}
}
