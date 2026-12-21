//go:build windows

package core

import (
	"fmt"
	"net"
	"testing"
)

func TestResolveLocalProxyExplicit(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 3)
				if _, err := c.Read(buf); err == nil {
					_, _ = c.Write([]byte{5, 0})
				}
			}(c)
		}
	}()
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	choice, err := ResolveLocalProxy(fmt.Sprintf("socks5://127.0.0.1:%d", port), 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if choice.Port != port || choice.Addr != fmt.Sprintf("127.0.0.1:%d", port) || choice.Source != "命令行显式指定" {
		t.Fatalf("unexpected choice: %+v", choice)
	}
	if err := ValidateManualPort(int(port)); err != nil {
		t.Fatalf("ValidateManualPort: %v", err)
	}
}

func TestResolveLocalProxyRejectsNonSOCKS(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 32)
		_, _ = c.Read(buf)
		_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	if _, err := ResolveLocalProxy(fmt.Sprintf("127.0.0.1:%d", port), 0, nil); err == nil {
		t.Fatal("HTTP endpoint must be rejected")
	}
}
