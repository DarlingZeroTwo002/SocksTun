// Package probe implements a dependency-free SOCKS5 TCP + UDP ASSOCIATE
// health check. It is used before enabling the TUN so a missing UDP relay is
// never silently mistaken for working WebRTC transport.
package probe

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const (
	socksVersion  = 0x05
	cmdUDPAssoc   = 0x03
	atypIPv4      = 0x01
	atypDomain    = 0x03
	atypIPv6      = 0x04
	stunCookie    = 0x2112a442
	stunBindOK    = 0x0101
	defaultTimout = 3 * time.Second
)

// Result is both the internal health report and the JSON emitted by --probe.
type Result struct {
	Proxy                 string   `json:"proxy"`
	CheckedAt             string   `json:"checked_at"`
	TCPProxyReachable     bool     `json:"tcp_proxy_reachable"`
	SOCKS5NoAuth          bool     `json:"socks5_no_auth"`
	UDPAssociate          bool     `json:"udp_associate"`
	UDPRelay              string   `json:"udp_relay,omitempty"`
	DNSDatagramVerified   bool     `json:"dns_datagram_verified"`
	STUNDatagramVerified  bool     `json:"stun_datagram_verified"`
	UDPForwardingVerified bool     `json:"udp_forwarding_verified"`
	ReadyForWebRTCTraffic bool     `json:"ready_for_webrtc_traffic"`
	Warnings              []string `json:"warnings,omitempty"`
	FatalError            string   `json:"fatal_error,omitempty"`
	ProxyOwnerPID         uint32   `json:"-"`
	ProxyOwnerProcess     string   `json:"-"`
	ProxyPublicEndpoints  []string `json:"-"`
	DNSDetail             string   `json:"dns_detail,omitempty"`
	STUNDetail            string   `json:"stun_detail,omitempty"`
}

// SOCKS5Hello performs only the RFC 1928 no-auth greeting (05 01 00) and
// checks for an exact 05 00 reply. It is used for fast port discovery and
// deliberately rejects HTTP and other non-SOCKS5 services.
func SOCKS5Hello(addr string, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 500 * time.Millisecond
	}
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte{socksVersion, 1, 0x00}); err != nil {
		return err
	}
	var reply [2]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return err
	}
	if reply[0] != socksVersion || reply[1] != 0x00 {
		return fmt.Errorf("非免认证 SOCKS5 服务（握手回复 %x）", reply[:])
	}
	return nil
}

// JSON returns an indented JSON representation.
func (r Result) JSON() string {
	b, _ := json.MarshalIndent(r, "", "  ")
	return string(b)
}

// Check probes host:port (normally 127.0.0.1:10808). perAttempt controls
// individual UDP probes; the TCP handshake uses a fixed short timeout.
func Check(proxyAddr string, perAttempt time.Duration) Result {
	if perAttempt <= 0 {
		perAttempt = 2 * time.Second
	}
	r := Result{Proxy: proxyAddr, CheckedAt: time.Now().Format(time.RFC3339)}
	fail := func(err error) Result {
		r.FatalError = err.Error()
		return r
	}

	proxyTCP, err := net.DialTimeout("tcp", proxyAddr, defaultTimout)
	if err != nil {
		return fail(fmt.Errorf("无法连接本地 SOCKS5 端口 %s: %w", proxyAddr, err))
	}
	defer proxyTCP.Close()
	r.TCPProxyReachable = true

	_ = proxyTCP.SetDeadline(time.Now().Add(defaultTimout))
	if _, err := proxyTCP.Write([]byte{socksVersion, 1, 0x00}); err != nil {
		return fail(fmt.Errorf("SOCKS5 握手发送失败: %w", err))
	}
	var greeting [2]byte
	if _, err := io.ReadFull(proxyTCP, greeting[:]); err != nil {
		return fail(fmt.Errorf("SOCKS5 握手读取失败: %w", err))
	}
	if greeting[0] != socksVersion || greeting[1] != 0x00 {
		return fail(fmt.Errorf("SOCKS5 未提供免认证方式（回复 %x）；当前工具仅支持免认证本地代理", greeting[:]))
	}
	r.SOCKS5NoAuth = true

	// RFC 1928 UDP ASSOCIATE. 0.0.0.0:0 means "do not constrain the source".
	req := []byte{socksVersion, cmdUDPAssoc, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0}
	if _, err := proxyTCP.Write(req); err != nil {
		return fail(fmt.Errorf("SOCKS5 UDP ASSOCIATE 发送失败: %w", err))
	}
	relayAddr, err := readSOCKSReply(proxyTCP)
	if err != nil {
		return fail(fmt.Errorf("SOCKS5 UDP ASSOCIATE 失败: %w", err))
	}
	proxyHost, _, _ := net.SplitHostPort(proxyAddr)
	if relayAddr.Addr().IsUnspecified() {
		relayAddr = netip.AddrPortFrom(netip.MustParseAddr(proxyHost), relayAddr.Port())
	}
	r.UDPAssociate = true
	r.UDPRelay = relayAddr.String()

	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return fail(fmt.Errorf("创建本地 UDP 套接字失败: %w", err))
	}
	defer udpConn.Close()

	// A DNS query is a small, harmless real UDP payload. A successful reply
	// alone is not enough: some proxies special-case DNS.
	var dnsOK bool
	var dnsDetails []string
	for _, ns := range []netip.Addr{
		netip.MustParseAddr("1.1.1.1"),
		netip.MustParseAddr("8.8.8.8"),
	} {
		id := make([]byte, 2)
		_, _ = rand.Read(id)
		q := dnsQuery(id, "example.com")
		reply, err := udpExchange(udpConn, relayAddr, netip.AddrPortFrom(ns, 53), q, perAttempt)
		if err != nil {
			dnsDetails = append(dnsDetails, fmt.Sprintf("%s:53 %v", ns, err))
			continue
		}
		if err := validateDNSReply(reply, id); err != nil {
			dnsDetails = append(dnsDetails, fmt.Sprintf("%s:53 回复无效: %v", ns, err))
			continue
		}
		dnsOK = true
		dnsDetails = append(dnsDetails, fmt.Sprintf("%s:53 收到有效 DNS 响应", ns))
		break
	}
	r.DNSDatagramVerified = dnsOK
	r.DNSDetail = strings.Join(dnsDetails, "；")

	// STUN Binding Request is the closest harmless analogue to WebRTC's own
	// UDP checks. It needs the relay to carry arbitrary UDP, not only DNS.
	var stunDetails []string
	for _, target := range stunTargets(perAttempt) {
		txid := make([]byte, 12)
		_, _ = rand.Read(txid)
		reply, err := udpExchange(udpConn, relayAddr, target, stunBindingRequest(txid), perAttempt)
		if err != nil {
			stunDetails = append(stunDetails, fmt.Sprintf("%s %v", target, err))
			continue
		}
		if err := validateSTUNBindingReply(reply, txid); err != nil {
			stunDetails = append(stunDetails, fmt.Sprintf("%s 回复无效: %v", target, err))
			continue
		}
		r.STUNDatagramVerified = true
		stunDetails = append(stunDetails, fmt.Sprintf("%s 收到有效 STUN Binding Success", target))
		break
	}
	r.STUNDetail = strings.Join(stunDetails, "；")
	// DNS is UDP too, but only an arbitrary UDP service such as STUN proves
	// that the relay is usable for WebRTC. Keep the general "UDP forwarding"
	// verdict tied to the STUN check; DNS remains a separate diagnostic.
	r.UDPForwardingVerified = r.STUNDatagramVerified
	r.ReadyForWebRTCTraffic = r.STUNDatagramVerified

	switch {
	case r.STUNDatagramVerified && r.DNSDatagramVerified:
		// No warning.
	case r.STUNDatagramVerified && !r.DNSDatagramVerified:
		r.Warnings = append(r.Warnings, "任意 UDP 数据报已通过 STUN 验证，但 DNS 端口 53 探测失败；经代理的域名解析可能受影响。")
	case r.DNSDatagramVerified && !r.STUNDatagramVerified:
		r.Warnings = append(r.Warnings, "SOCKS5 UDP ASSOCIATE 和 DNS 数据报可用，但公共 STUN 探测失败。当前节点可能无法转发 WebRTC/任意 UDP；启用后通话、视频或 QUIC 可能不可用。注意：TUN 只接管按默认路由发送的流量，无法阻止绑定物理网卡的 WebRTC；Chrome/Edge 须同时应用 harden-browsers.cmd 并重启。")
	default:
		r.Warnings = append(r.Warnings, "SOCKS5 UDP ASSOCIATE 已建立，但 DNS 与 STUN 数据报均未收到有效回复。当前代理很可能不支持 UDP 转发；启用后依赖 UDP 的 WebRTC、语音、视频和 QUIC 将不可用。注意：TUN 只接管按默认路由发送的流量，无法阻止绑定物理网卡的 WebRTC；Chrome/Edge 须同时应用 harden-browsers.cmd 并重启。")
	}
	return r
}

func readSOCKSReply(r io.Reader) (netip.AddrPort, error) {
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return netip.AddrPort{}, err
	}
	if head[0] != socksVersion {
		return netip.AddrPort{}, fmt.Errorf("版本异常 %#x", head[0])
	}
	if head[1] != 0x00 {
		return netip.AddrPort{}, fmt.Errorf("REP=%#x (%s)", head[1], socksReplyText(head[1]))
	}

	var host netip.Addr
	switch head[3] {
	case atypIPv4:
		var b [4]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return netip.AddrPort{}, err
		}
		host = netip.AddrFrom4(b)
	case atypIPv6:
		var b [16]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return netip.AddrPort{}, err
		}
		host = netip.AddrFrom16(b)
	case atypDomain:
		var n [1]byte
		if _, err := io.ReadFull(r, n[:]); err != nil {
			return netip.AddrPort{}, err
		}
		name := make([]byte, int(n[0]))
		if _, err := io.ReadFull(r, name); err != nil {
			return netip.AddrPort{}, err
		}
		ips, err := net.LookupIP(string(name))
		if err != nil || len(ips) == 0 {
			return netip.AddrPort{}, errors.New("代理返回了无法解析的域名")
		}
		host, _ = netip.AddrFromSlice(ips[0])
		host = host.Unmap()
	default:
		return netip.AddrPort{}, fmt.Errorf("未知 ATYP %#x", head[3])
	}
	var port [2]byte
	if _, err := io.ReadFull(r, port[:]); err != nil {
		return netip.AddrPort{}, err
	}
	return netip.AddrPortFrom(host, binary.BigEndian.Uint16(port[:])), nil
}

func socksReplyText(rep byte) string {
	switch rep {
	case 1:
		return "general SOCKS server failure"
	case 2:
		return "connection not allowed by ruleset"
	case 3:
		return "network unreachable"
	case 4:
		return "host unreachable"
	case 5:
		return "connection refused"
	case 6:
		return "TTL expired"
	case 7:
		return "command not supported"
	case 8:
		return "address type not supported"
	default:
		return "unknown"
	}
}

func encodeUDPRequest(target netip.AddrPort, payload []byte) ([]byte, error) {
	addr := target.Addr().Unmap()
	var b []byte
	if addr.Is4() {
		a := addr.As4()
		b = append([]byte{0, 0, 0, atypIPv4}, a[:]...)
	} else if addr.Is6() {
		a := addr.As16()
		b = append([]byte{0, 0, 0, atypIPv6}, a[:]...)
	} else {
		return nil, errors.New("target is not an IP address")
	}
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], target.Port())
	b = append(b, p[:]...)
	return append(b, payload...), nil
}

func decodeUDPReply(packet []byte) (target netip.AddrPort, payload []byte, err error) {
	if len(packet) < 4 {
		return target, nil, io.ErrUnexpectedEOF
	}
	if packet[0] != 0 || packet[1] != 0 {
		return target, nil, errors.New("reserved bytes are not zero")
	}
	if packet[2] != 0 {
		return target, nil, fmt.Errorf("fragmented UDP datagram (FRAG=%#x) is not supported", packet[2])
	}
	var host netip.Addr
	var off int
	switch packet[3] {
	case atypIPv4:
		if len(packet) < 10 {
			return target, nil, io.ErrUnexpectedEOF
		}
		var a [4]byte
		copy(a[:], packet[4:8])
		host = netip.AddrFrom4(a)
		off = 8
	case atypIPv6:
		if len(packet) < 22 {
			return target, nil, io.ErrUnexpectedEOF
		}
		var a [16]byte
		copy(a[:], packet[4:20])
		host = netip.AddrFrom16(a)
		off = 20
	default:
		return target, nil, fmt.Errorf("unsupported reply ATYP %#x", packet[3])
	}
	port := binary.BigEndian.Uint16(packet[off : off+2])
	return netip.AddrPortFrom(host, port), packet[off+2:], nil
}

func udpExchange(conn *net.UDPConn, relay, target netip.AddrPort, payload []byte, timeout time.Duration) ([]byte, error) {
	packet, err := encodeUDPRequest(target, payload)
	if err != nil {
		return nil, err
	}
	if _, err := conn.WriteToUDPAddrPort(packet, relay); err != nil {
		return nil, fmt.Errorf("发送失败: %w", err)
	}
	deadline := time.Now().Add(timeout)
	buf := make([]byte, 4096)
	for {
		_ = conn.SetReadDeadline(deadline)
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return nil, fmt.Errorf("%s 内无有效回复: %w", timeout, err)
		}
		if from.Addr().Unmap() != relay.Addr().Unmap() || from.Port() != relay.Port() {
			continue
		}
		_, inner, err := decodeUDPReply(buf[:n])
		if err != nil {
			return nil, fmt.Errorf("UDP 封装无效: %w", err)
		}
		return append([]byte(nil), inner...), nil
	}
}

func dnsQuery(id []byte, name string) []byte {
	q := append([]byte(nil), id...)
	q = append(q, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 {
			continue
		}
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	q = append(q, 0x00, 0x00, 0x01, 0x00, 0x01)
	return q
}

func validateDNSReply(reply, id []byte) error {
	if len(reply) < 12 {
		return errors.New("DNS 响应过短")
	}
	if len(id) != 2 || reply[0] != id[0] || reply[1] != id[1] {
		return errors.New("DNS 事务 ID 不匹配")
	}
	if reply[2]&0x80 == 0 {
		return errors.New("不是 DNS 响应")
	}
	if rcode := reply[3] & 0x0f; rcode != 0 {
		return fmt.Errorf("DNS RCODE=%d", rcode)
	}
	return nil
}

func stunBindingRequest(txid []byte) []byte {
	p := make([]byte, 20)
	binary.BigEndian.PutUint16(p[0:2], 0x0001) // Binding Request
	binary.BigEndian.PutUint16(p[2:4], 0)      // no attributes
	binary.BigEndian.PutUint32(p[4:8], stunCookie)
	copy(p[8:20], txid)
	return p
}

func validateSTUNBindingReply(reply, txid []byte) error {
	if len(reply) < 20 {
		return errors.New("STUN 响应过短")
	}
	typ := binary.BigEndian.Uint16(reply[0:2])
	if typ != stunBindOK {
		return fmt.Errorf("STUN 类型 %#04x", typ)
	}
	if binary.BigEndian.Uint32(reply[4:8]) != stunCookie {
		return errors.New("STUN magic cookie 不匹配")
	}
	if len(txid) != 12 || string(reply[8:20]) != string(txid) {
		return errors.New("STUN 事务 ID 不匹配")
	}
	if int(binary.BigEndian.Uint16(reply[2:4]))+20 != len(reply) {
		return errors.New("STUN 长度不一致")
	}
	return nil
}

func stunTargets(timeout time.Duration) []netip.AddrPort {
	type stunServer struct {
		host string
		port uint16
	}
	servers := []stunServer{
		{"stun.cloudflare.com", 3478},
		{"stun.l.google.com", 19302},
		{"stun1.l.google.com", 19302},
	}
	seen := map[netip.AddrPort]bool{}
	var out []netip.AddrPort
	for _, s := range servers {
		if len(out) >= 5 {
			break
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		ips, _ := net.DefaultResolver.LookupNetIP(ctx, "ip4", s.host)
		cancel()
		for _, ip := range ips {
			if !ip.Is4() {
				continue
			}
			ap := netip.AddrPortFrom(ip.Unmap(), s.port)
			if !seen[ap] {
				seen[ap] = true
				out = append(out, ap)
				break // one IPv4 address per STUN service is enough
			}
		}
	}
	return out
}

// HumanSummary is used in startup logs.
func (r Result) HumanSummary() string {
	return "TCP=" + strconv.FormatBool(r.TCPProxyReachable) +
		", SOCKS5=" + strconv.FormatBool(r.SOCKS5NoAuth) +
		", UDP_ASSOCIATE=" + strconv.FormatBool(r.UDPAssociate) +
		", DNS=" + strconv.FormatBool(r.DNSDatagramVerified) +
		", STUN=" + strconv.FormatBool(r.STUNDatagramVerified)
}
