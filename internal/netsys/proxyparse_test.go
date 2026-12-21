//go:build windows

package netsys

import (
	"reflect"
	"testing"
)

func TestParseProxyServer(t *testing.T) {
	tests := []struct {
		value string
		want  []uint16
	}{
		{"127.0.0.1:10808", []uint16{10808}},
		{"localhost:7890", []uint16{7890}},
		{"http=127.0.0.1:10809;https=127.0.0.1:10808;socks=127.0.0.1:1080", []uint16{1080, 10809, 10808}},
		{"http://127.0.0.1:8080", []uint16{8080}},
		{"[::1]:1080", []uint16{1080}},
		{"http=10.0.0.2:8080;https=example.com:8443", nil},
		{"", nil},
		{"not-a-proxy", nil},
	}
	for _, tt := range tests {
		if got := ParseProxyServer(tt.value); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("ParseProxyServer(%q)=%v want %v", tt.value, got, tt.want)
		}
	}
}
