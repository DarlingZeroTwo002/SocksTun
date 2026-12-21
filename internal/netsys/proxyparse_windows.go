//go:build windows

package netsys

import (
	"errors"
	"net"
	"strconv"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// CommonLocalProxyPorts is the fallback scan order when the Windows proxy
// setting has no usable local SOCKS5 port.
var CommonLocalProxyPorts = []uint16{10808, 10809, 1080, 7890, 7891, 7897, 2080, 2081}

// SystemProxyPorts reads HKCU Internet Settings\ProxyServer and returns local
// loopback ports found in its value. Explicit socks= entries come first.
func SystemProxyPorts() ([]uint16, string, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER,
		`Software\Microsoft\Windows\CurrentVersion\Internet Settings`, registry.QUERY_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return nil, "", nil
		}
		return nil, "", err
	}
	defer k.Close()
	value, _, err := k.GetStringValue("ProxyServer")
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return nil, "", nil
		}
		return nil, "", err
	}
	return ParseProxyServer(value), value, nil
}

type proxyToken struct {
	port uint16
	prio int
}

// ParseProxyServer understands both "127.0.0.1:10808" and WinINET's
// per-protocol form "http=host:port;https=host:port;socks=host:port".
func ParseProxyServer(value string) []uint16 {
	var tokens []proxyToken
	seen := map[uint16]bool{}
	for _, raw := range strings.FieldsFunc(value, func(r rune) bool {
		return r == ';' || r == ',' || r == ' ' || r == '\t' || r == '\r' || r == '\n'
	}) {
		scheme := ""
		entry := raw
		if eq := strings.IndexByte(entry, '='); eq >= 0 {
			scheme = strings.ToLower(strings.TrimSpace(entry[:eq]))
			entry = entry[eq+1:]
		}
		if i := strings.Index(entry, "://"); i >= 0 {
			if scheme == "" {
				scheme = strings.ToLower(entry[:i])
			}
			entry = entry[i+3:]
		}
		host, portText, err := net.SplitHostPort(entry)
		if err != nil {
			continue
		}
		host = strings.Trim(host, "[]")
		local := strings.EqualFold(host, "localhost")
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			local = true
		}
		if !local {
			continue
		}
		p, err := strconv.ParseUint(portText, 10, 16)
		if err != nil || p == 0 || seen[uint16(p)] {
			continue
		}
		prio := 1
		if scheme == "socks" || scheme == "socks5" || scheme == "socks5h" {
			prio = 0
		}
		seen[uint16(p)] = true
		tokens = append(tokens, proxyToken{port: uint16(p), prio: prio})
	}
	// Stable ordering: socks entries first, otherwise the order in the value.
	var out []uint16
	for prio := 0; prio <= 1; prio++ {
		for _, t := range tokens {
			if t.prio == prio {
				out = append(out, t.port)
			}
		}
	}
	return out
}
