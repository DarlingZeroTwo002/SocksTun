# Third-party notices

The release executable embeds and at first run extracts the official signed
`wintun.dll` **v0.14.1** (amd64) from <https://www.wintun.net/builds/wintun-0.14.1.zip>.
The binary's Authenticode signature was validated against `CN=WireGuard LLC`.
Its license is in `assets/WINTUN-LICENSE.txt`; the DLL is distributed only
under the terms of that document.

Go module dependencies (see `go.mod` / `go.sum`):

- `github.com/xjasonlyu/tun2socks/v2` (MIT), pinned to main commit
  `0031bdbd3c003a5af33cff1c627de60355189834` (post-v2.7.0 API required for
  returning startup errors instead of terminating the process).
- `gvisor.dev/gvisor` (Apache-2.0) — userspace TCP/IP stack used by tun2socks.
- `golang.zx2c4.com/wireguard` and `golang.zx2c4.com/wintun` (MIT) — Wintun
  integration.
- `golang.zx2c4.com/wireguard/windows/tunnel/winipcfg` (MIT) — IP Helper route
  and adapter APIs.
- `github.com/lxn/walk` and `github.com/lxn/win` (BSD-3-Clause) — native tray
  and log window.
- Other transitive modules retain their own licenses in the Go module cache.

The application icon and all other source code in this directory were created
for this project.
