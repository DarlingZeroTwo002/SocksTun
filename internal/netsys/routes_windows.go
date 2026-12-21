//go:build windows

package netsys

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

const (
	TunInterfaceName = "SocksTun"
	TunAddress       = "198.18.0.1/15"
	TunGateway       = "198.18.0.1"
	TunRouteMetric   = 1
	TunInterfaceMet  = 1
)

// AdapterInfo is a compact, JSON-friendly view of an IPv4 interface.
type AdapterInfo struct {
	LUID        uint64 `json:"luid"`
	Index       uint32 `json:"index"`
	Name        string `json:"name"`
	Description string `json:"description"`
	IPv4Metric  uint32 `json:"ipv4_metric"`
	OperStatus  uint32 `json:"oper_status"`
	IfType      uint32 `json:"if_type"`
}

// Baseline is the original working IPv4 default route and interface. We keep
// the original route in place and add a preferential TUN route above it.
type Baseline struct {
	LUID            uint64 `json:"luid"`
	InterfaceIndex  uint32 `json:"interface_index"`
	InterfaceName   string `json:"interface_name"`
	Description     string `json:"description"`
	Gateway         string `json:"gateway"`
	RouteMetric     uint32 `json:"route_metric"`
	InterfaceMetric uint32 `json:"interface_metric"`
	EffectiveMetric uint32 `json:"effective_metric"`
}

// RouteSpec describes one route created by this tool.
type RouteSpec struct {
	LUID          uint64 `json:"luid"`
	InterfaceName string `json:"interface_name"`
	Destination   string `json:"destination"`
	NextHop       string `json:"next_hop"`
	Metric        uint32 `json:"metric"`
}

// DefaultRoute describes the currently selected IPv4 default route.
type DefaultRoute struct {
	LUID          uint64
	InterfaceName string
	NextHop       string
	Metric        uint32
	Effective     uint32
}

func addressFamily(af uint32) winipcfg.AddressFamily { return winipcfg.AddressFamily(af) }

// IPv4Adapters lists all IPv4 interfaces with stable LUIDs.
func IPv4Adapters() ([]AdapterInfo, error) {
	ads, err := winipcfg.GetAdaptersAddresses(addressFamily(windows.AF_INET), winipcfg.GAAFlagDefault)
	if err != nil {
		return nil, err
	}
	out := make([]AdapterInfo, 0, len(ads))
	for _, ad := range ads {
		out = append(out, AdapterInfo{
			LUID:        uint64(ad.LUID),
			Index:       ad.IfIndex,
			Name:        ad.FriendlyName(),
			Description: ad.Description(),
			IPv4Metric:  ad.Ipv4Metric,
			OperStatus:  uint32(ad.OperStatus),
			IfType:      uint32(ad.IfType),
		})
	}
	return out, nil
}

func adapterByLUID() (map[uint64]AdapterInfo, error) {
	ads, err := IPv4Adapters()
	if err != nil {
		return nil, err
	}
	m := make(map[uint64]AdapterInfo, len(ads))
	for _, a := range ads {
		m[a.LUID] = a
	}
	return m, nil
}

func isTunLike(a AdapterInfo) bool {
	if strings.EqualFold(a.Name, TunInterfaceName) {
		return true
	}
	d := strings.ToLower(a.Description)
	return strings.Contains(d, "wintun") || strings.Contains(d, "tun2socks") || strings.Contains(d, "sockstun")
}

// ChooseBaseline picks the active IPv4 default route with the lowest effective
// metric, excluding TUN-like and loopback interfaces. It validates that the
// gateway is on-link for that interface.
func ChooseBaseline() (Baseline, error) {
	ads, err := adapterByLUID()
	if err != nil {
		return Baseline{}, err
	}
	rows, err := winipcfg.GetIPForwardTable2(addressFamily(windows.AF_INET))
	if err != nil {
		return Baseline{}, err
	}
	type candidate struct {
		route   winipcfg.MibIPforwardRow2
		adapter AdapterInfo
		gateway netip.Addr
		eff     uint32
	}
	var candidates []candidate
	for i := range rows {
		r := &rows[i]
		p := r.DestinationPrefix.Prefix()
		next := r.NextHop.Addr().Unmap()
		if !p.IsValid() || p.Addr().Unmap() != netip.IPv4Unspecified() || p.Bits() != 0 {
			continue
		}
		if !next.Is4() || next.IsUnspecified() {
			continue
		}
		ad, ok := ads[uint64(r.InterfaceLUID)]
		if !ok {
			continue
		}
		if ad.OperStatus != uint32(winipcfg.IfOperStatusUp) || uint32(winipcfg.IfTypeSoftwareLoopback) == ad.IfType || isTunLike(ad) {
			continue
		}
		if ad.IfType == uint32(winipcfg.IfTypeTunnel) {
			continue
		}
		if !gatewayIsOnLink(ad.LUID, next) {
			continue
		}
		eff := r.Metric + ad.IPv4Metric
		candidates = append(candidates, candidate{route: *r, adapter: ad, gateway: next, eff: eff})
	}
	if len(candidates) == 0 {
		return Baseline{}, errors.New("找不到可用的物理 IPv4 默认网关（已排除 TUN、回环和隧道接口）")
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].eff != candidates[j].eff {
			return candidates[i].eff < candidates[j].eff
		}
		return candidates[i].route.Metric < candidates[j].route.Metric
	})
	c := candidates[0]
	return Baseline{
		LUID:            c.adapter.LUID,
		InterfaceIndex:  c.adapter.Index,
		InterfaceName:   c.adapter.Name,
		Description:     c.adapter.Description,
		Gateway:         c.gateway.String(),
		RouteMetric:     c.route.Metric,
		InterfaceMetric: c.adapter.IPv4Metric,
		EffectiveMetric: c.eff,
	}, nil
}

func gatewayIsOnLink(luid uint64, gateway netip.Addr) bool {
	rows, err := winipcfg.GetUnicastIPAddressTable(addressFamily(windows.AF_INET))
	if err != nil {
		return false
	}
	for i := range rows {
		row := &rows[i]
		if uint64(row.InterfaceLUID) != luid {
			continue
		}
		addr := row.Address.Addr().Unmap()
		if !addr.Is4() || addr.IsLoopback() {
			continue
		}
		prefix := netip.PrefixFrom(addr, int(row.OnLinkPrefixLength)).Masked()
		if prefix.Contains(gateway) {
			return true
		}
	}
	return false
}

// SelectedIPv4Default returns the effective default route Windows should use.
func SelectedIPv4Default() (DefaultRoute, error) {
	ads, err := adapterByLUID()
	if err != nil {
		return DefaultRoute{}, err
	}
	rows, err := winipcfg.GetIPForwardTable2(addressFamily(windows.AF_INET))
	if err != nil {
		return DefaultRoute{}, err
	}
	var best *DefaultRoute
	for i := range rows {
		r := &rows[i]
		p := r.DestinationPrefix.Prefix()
		if !p.IsValid() || p.Bits() != 0 || !p.Addr().IsUnspecified() {
			continue
		}
		ad, ok := ads[uint64(r.InterfaceLUID)]
		if !ok || ad.OperStatus != uint32(winipcfg.IfOperStatusUp) {
			continue
		}
		eff := r.Metric + ad.IPv4Metric
		d := DefaultRoute{
			LUID:          ad.LUID,
			InterfaceName: ad.Name,
			NextHop:       r.NextHop.Addr().String(),
			Metric:        r.Metric,
			Effective:     eff,
		}
		if best == nil || d.Effective < best.Effective || (d.Effective == best.Effective && d.Metric < best.Metric) {
			tmp := d
			best = &tmp
		}
	}
	if best == nil {
		return DefaultRoute{}, errors.New("系统当前没有可用的 IPv4 默认路由")
	}
	return *best, nil
}

// IPv6DefaultRoutes lists non-TUN, non-loopback IPv6 default routes. This
// version deliberately refuses to enable if any are present so IPv6 cannot
// silently bypass the IPv4-only TUN.
func IPv6DefaultRoutes() ([]string, error) {
	ads, err := adapterByLUID()
	if err != nil {
		return nil, err
	}
	rows, err := winipcfg.GetIPForwardTable2(addressFamily(windows.AF_INET6))
	if err != nil {
		return nil, err
	}
	var out []string
	for i := range rows {
		r := &rows[i]
		p := r.DestinationPrefix.Prefix()
		if !p.IsValid() || p.Bits() != 0 || !p.Addr().IsUnspecified() {
			continue
		}
		ad, ok := ads[uint64(r.InterfaceLUID)]
		if !ok || ad.OperStatus != uint32(winipcfg.IfOperStatusUp) || uint32(winipcfg.IfTypeSoftwareLoopback) == ad.IfType || isTunLike(ad) {
			continue
		}
		out = append(out, fmt.Sprintf("%s via %s", ad.Name, r.NextHop.Addr()))
	}
	return out, nil
}

// FindTunAdapter finds the Wintun adapter by its exact friendly name.
func FindTunAdapter(name string) (AdapterInfo, error) {
	ads, err := IPv4Adapters()
	if err != nil {
		return AdapterInfo{}, err
	}
	for _, a := range ads {
		if strings.EqualFold(a.Name, name) {
			return a, nil
		}
	}
	return AdapterInfo{}, fmt.Errorf("未找到 TUN 网卡 %q", name)
}

// ConfigureTunIP assigns the private benchmark address and a low interface
// metric to the Wintun adapter.
func ConfigureTunIP(tunLUID uint64) error {
	luid := winipcfg.LUID(tunLUID)
	addr := netip.MustParsePrefix(TunAddress)
	if err := luid.AddIPAddress(addr); err != nil {
		return fmt.Errorf("给 TUN 配置地址失败: %w", err)
	}
	row, err := luid.IPInterface(addressFamily(windows.AF_INET))
	if err != nil {
		return fmt.Errorf("读取 TUN IPv4 接口参数失败: %w", err)
	}
	row.UseAutomaticMetric = false
	row.Metric = TunInterfaceMet
	if err := row.Set(); err != nil {
		return fmt.Errorf("设置 TUN 接口跃点数失败: %w", err)
	}
	return nil
}

// RouteExistsOnLUID reports whether prefix already exists on the interface.
func RouteExistsOnLUID(luid uint64, prefix netip.Prefix) (bool, string) {
	rows, err := winipcfg.GetIPForwardTable2(addressFamily(windows.AF_INET))
	if err != nil {
		return false, ""
	}
	prefix = prefix.Masked()
	for i := range rows {
		r := &rows[i]
		if uint64(r.InterfaceLUID) != luid {
			continue
		}
		p := r.DestinationPrefix.Prefix()
		if p.IsValid() && p.Masked() == prefix {
			return true, r.NextHop.Addr().String()
		}
	}
	return false, ""
}

// AddRoute creates one active route. It does not make the route persistent.
func AddRoute(spec RouteSpec) error {
	luid := winipcfg.LUID(spec.LUID)
	prefix, err := netip.ParsePrefix(spec.Destination)
	if err != nil {
		return err
	}
	next, err := netip.ParseAddr(spec.NextHop)
	if err != nil {
		return err
	}
	if err := luid.AddRoute(prefix.Masked(), next.Unmap(), spec.Metric); err != nil {
		return fmt.Errorf("添加路由 %s via %s (LUID %d) 失败: %w", spec.Destination, spec.NextHop, spec.LUID, err)
	}
	return nil
}

// DeleteRoute removes one route from the active table.
func DeleteRoute(spec RouteSpec) error {
	luid := winipcfg.LUID(spec.LUID)
	prefix, err := netip.ParsePrefix(spec.Destination)
	if err != nil {
		return err
	}
	next, err := netip.ParseAddr(spec.NextHop)
	if err != nil {
		return err
	}
	if err := luid.DeleteRoute(prefix.Masked(), next.Unmap()); err != nil {
		return fmt.Errorf("删除路由 %s via %s (LUID %d) 失败: %w", spec.Destination, spec.NextHop, spec.LUID, err)
	}
	return nil
}

// WaitForSelectedDefault waits briefly for the routing table to reflect a
// newly added default route.
func WaitForSelectedDefault(wantLUID uint64, timeout time.Duration) (DefaultRoute, error) {
	deadline := time.Now().Add(timeout)
	var last DefaultRoute
	for {
		d, err := SelectedIPv4Default()
		if err == nil {
			last = d
			if d.LUID == wantLUID {
				return d, nil
			}
		}
		if time.Now().After(deadline) {
			if err != nil {
				return last, err
			}
			return last, fmt.Errorf("默认路由尚未切到 TUN：当前仍为 %s via %s (effective metric %d)", last.InterfaceName, last.NextHop, last.Effective)
		}
		time.Sleep(120 * time.Millisecond)
	}
}
