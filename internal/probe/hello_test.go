package probe

import (
	"net"
	"testing"
	"time"
)

func TestSOCKS5HelloAcceptsExactGreeting(t *testing.T) {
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
		var b [3]byte
		if _, err := c.Read(b[:]); err == nil && string(b[:]) == "\x05\x01\x00" {
			_, _ = c.Write([]byte{5, 0})
		}
	}()
	if err := SOCKS5Hello(ln.Addr().String(), time.Second); err != nil {
		t.Fatal(err)
	}
}

func TestSOCKS5HelloRejectsHTTP(t *testing.T) {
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
		var b [64]byte
		_, _ = c.Read(b[:])
		_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
	}()
	if err := SOCKS5Hello(ln.Addr().String(), time.Second); err == nil {
		t.Fatal("HTTP endpoint must not be accepted as SOCKS5")
	}
}
