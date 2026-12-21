//go:build windows

package core

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"sockstun/internal/logx"
	"sockstun/internal/netsys"
	"sockstun/internal/probe"
)

// ErrNoLocalSOCKS5 means automatic discovery found no usable local SOCKS5
// service and the caller should prompt for a port or tell the CLI user.
var ErrNoLocalSOCKS5 = errors.New("未找到可用的本地 SOCKS5 代理")

// ProxyChoice describes the selected local proxy endpoint and how it was found.
type ProxyChoice struct {
	Addr   string
	Port   uint16
	Source string
}

// ResolveLocalProxy implements the portable discovery order:
//  1. explicit command-line override (if any)
//  2. local port parsed from HKCU Internet Settings ProxyServer
//  3. remembered config.json port
//  4. common local proxy ports
//
// Every candidate must answer the real SOCKS5 no-auth greeting with 05 00.
func ResolveLocalProxy(explicitAddr string, savedPort int, log *logx.Logger) (ProxyChoice, error) {
	logf := func(format string, args ...any) {
		if log != nil {
			log.Infof(format, args...)
		}
	}
	warnf := func(format string, args ...any) {
		if log != nil {
			log.Warnf(format, args...)
		}
	}
	const helloTimeout = 600 * time.Millisecond
	try := func(port uint16, source string) bool {
		if port == 0 {
			return false
		}
		addr := "127.0.0.1:" + strconv.Itoa(int(port))
		if err := probe.SOCKS5Hello(addr, helloTimeout); err == nil {
			logf("SOCKS5 端口探测成功：%s（来源：%s）", addr, source)
			return true
		} else {
			logf("候选端口 %d 不可用（%s）：%v", port, source, err)
		}
		return false
	}

	// An explicit override is not silently ignored: if it is not a working
	// local SOCKS5 port, return a clear error.
	if strings.TrimSpace(explicitAddr) != "" {
		ports := netsys.ParseProxyServer(explicitAddr)
		if len(ports) == 0 {
			return ProxyChoice{}, fmt.Errorf("--proxy/--port 指定的地址不是可用的本地回环端口: %s", explicitAddr)
		}
		for _, p := range ports {
			addr := "127.0.0.1:" + strconv.Itoa(int(p))
			if err := probe.SOCKS5Hello(addr, helloTimeout); err != nil {
				warnf("显式指定的代理端口 %s 不是可用的免认证 SOCKS5：%v", addr, err)
				continue
			}
			logf("SOCKS5 端口探测成功：%s（来源：命令行显式指定）", addr)
			return ProxyChoice{Addr: addr, Port: p, Source: "命令行显式指定"}, nil
		}
		return ProxyChoice{}, fmt.Errorf("显式指定的本地端口未通过 SOCKS5 握手验证: %s", explicitAddr)
	}

	tried := map[uint16]bool{}
	sysPorts, raw, err := netsys.SystemProxyPorts()
	if err != nil {
		warnf("读取系统 ProxyServer 失败：%v", err)
	} else if len(sysPorts) == 0 {
		logf("系统 ProxyServer 未配置本地回环端口（当前值：%q）", raw)
	} else {
		logf("系统 ProxyServer=%q，解析出本地端口：%v", raw, sysPorts)
	}
	for _, p := range sysPorts {
		tried[p] = true
		if try(p, "系统代理 ProxyServer") {
			return ProxyChoice{Addr: "127.0.0.1:" + strconv.Itoa(int(p)), Port: p, Source: "系统代理 ProxyServer"}, nil
		}
	}

	if savedPort > 0 && savedPort <= 65535 {
		p := uint16(savedPort)
		if !tried[p] {
			tried[p] = true
			if try(p, "config.json 已记住端口") {
				return ProxyChoice{Addr: "127.0.0.1:" + strconv.Itoa(int(p)), Port: p, Source: "config.json 已记住端口"}, nil
			}
		}
	}

	logf("开始扫描常见本地代理端口：%v", netsys.CommonLocalProxyPorts)
	for _, p := range netsys.CommonLocalProxyPorts {
		if tried[p] {
			continue
		}
		tried[p] = true
		if try(p, "常见代理端口扫描") {
			return ProxyChoice{Addr: "127.0.0.1:" + strconv.Itoa(int(p)), Port: p, Source: "常见代理端口扫描"}, nil
		}
	}
	return ProxyChoice{}, ErrNoLocalSOCKS5
}

// ValidateManualPort checks a user-entered port with a real SOCKS5 greeting.
func ValidateManualPort(port int) error {
	if port < 1 || port > 65535 {
		return errors.New("端口必须在 1-65535 之间")
	}
	addr := "127.0.0.1:" + strconv.Itoa(port)
	if err := probe.SOCKS5Hello(addr, 800*time.Millisecond); err != nil {
		return fmt.Errorf("%s 不是可用的免认证本地 SOCKS5 服务: %w", addr, err)
	}
	return nil
}
