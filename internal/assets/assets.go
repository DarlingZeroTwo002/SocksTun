// Package assets embeds the signed Wintun binary and application icon so the
// released executable can be distributed as one file.
package assets

import _ "embed"

// WintunDLL is the official amd64 wintun.dll v0.14.1 from wintun.net.
//
//go:embed wintun_amd64.dll
var WintunDLL []byte

// AppIcon is a multi-resolution Windows ICO used for the tray, log window and
// executable resource.
//
//go:embed app.ico
var AppIcon []byte
