//go:build windows

package netsys

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"net/netip"
	"slices"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	tcpTableOwnerPIDListener = 3
	tcpTableOwnerPIDAll      = 5
	mibTCPStateListen        = 2
	mibTCPStateSynSent       = 3
	mibTCPStateEstablished   = 5
)

var (
	iphlpapi             = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTable = iphlpapi.NewProc("GetExtendedTcpTable")
)

type rawTCPRow struct {
	state      uint32
	localAddr  netip.Addr
	localPort  uint16
	remoteAddr netip.Addr
	remotePort uint16
	ownerPID   uint32
}

// getTCPRows calls GetExtendedTcpTable without depending on localized
// netstat output or PowerShell.
func getTCPRows(class uint32) ([]rawTCPRow, error) {
	var size uint32
	ret, _, _ := procGetExtendedTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, windows.AF_INET, uintptr(class), 0)
	if ret != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) && ret != 0 {
		return nil, fmt.Errorf("GetExtendedTcpTable(size) failed: %w", windows.Errno(ret))
	}
	if size < 4 {
		return nil, errors.New("GetExtendedTcpTable returned an empty table")
	}
	buf := make([]byte, size)
	ret, _, _ = procGetExtendedTable.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
		0,
		windows.AF_INET,
		uintptr(class),
		0,
	)
	if ret != 0 {
		return nil, fmt.Errorf("GetExtendedTcpTable failed: %w", windows.Errno(ret))
	}
	if len(buf) < 4 {
		return nil, errors.New("invalid TCP table buffer")
	}
	count := int(binary.LittleEndian.Uint32(buf[0:4]))
	const rowSize = 24
	if count < 0 || 4+count*rowSize > len(buf) {
		return nil, fmt.Errorf("invalid TCP table: %d rows in %d bytes", count, len(buf))
	}
	out := make([]rawTCPRow, 0, count)
	for i := 0; i < count; i++ {
		b := buf[4+i*rowSize : 4+(i+1)*rowSize]
		var a4 [4]byte
		binary.LittleEndian.PutUint32(a4[:], binary.LittleEndian.Uint32(b[4:8]))
		var r4 [4]byte
		binary.LittleEndian.PutUint32(r4[:], binary.LittleEndian.Uint32(b[12:16]))
		out = append(out, rawTCPRow{
			state:      binary.LittleEndian.Uint32(b[0:4]),
			localAddr:  netip.AddrFrom4(a4),
			localPort:  bits.ReverseBytes16(uint16(binary.LittleEndian.Uint32(b[8:12]))),
			remoteAddr: netip.AddrFrom4(r4),
			remotePort: bits.ReverseBytes16(uint16(binary.LittleEndian.Uint32(b[16:20]))),
			ownerPID:   binary.LittleEndian.Uint32(b[20:24]),
		})
	}
	return out, nil
}

// FindProxyOwner returns the PID listening on 127.0.0.1:port (or 0.0.0.0:port).
func FindProxyOwner(port uint16) (uint32, error) {
	rows, err := getTCPRows(tcpTableOwnerPIDListener)
	if err != nil {
		return 0, err
	}
	for _, row := range rows {
		if row.state != mibTCPStateListen || row.localPort != port || row.ownerPID == 0 {
			continue
		}
		if row.localAddr.IsLoopback() || row.localAddr.IsUnspecified() {
			return row.ownerPID, nil
		}
	}
	return 0, fmt.Errorf("没有找到监听本地端口 %d 的进程", port)
}

// IsPublicIPv4 reports whether an address needs an explicit bypass host route
// so the local proxy process can reach its own upstream server.
func IsPublicIPv4(a netip.Addr) bool {
	a = a.Unmap()
	if !a.Is4() || a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast() {
		return false
	}
	if a.IsPrivate() {
		return false
	}
	// 255.255.255.255 and the legacy class-E range are not usable unicast
	// destinations for bypass routes.
	b := a.As4()
	if b[0] >= 240 {
		return false
	}
	return true
}

// ProxyPublicEndpoints returns public IPv4 peers currently connected to by the
// process that owns localPort. These are typically the proxy's upstream node
// connections and must stay on the original physical default route.
func ProxyPublicEndpoints(ownerPID uint32) ([]netip.Addr, error) {
	rows, err := getTCPRows(tcpTableOwnerPIDAll)
	if err != nil {
		return nil, err
	}
	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	for _, row := range rows {
		if row.ownerPID != ownerPID || row.remotePort == 0 {
			continue
		}
		if row.state != mibTCPStateEstablished && row.state != mibTCPStateSynSent {
			continue
		}
		ip := row.remoteAddr.Unmap()
		if !IsPublicIPv4(ip) || seen[ip] {
			continue
		}
		seen[ip] = true
		out = append(out, ip)
	}
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	return out, nil
}

// ProcessImageName returns the executable path for a PID when accessible.
func ProcessImageName(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, 1024)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}
