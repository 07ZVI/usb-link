//go:build windows && amd64

package vpntunnel

import (
	"context"
	"errors"
	"fmt"
	"math/bits"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"suhang/usbnet/internal/platform/windows/netconfig"
	"suhang/usbnet/internal/transport/wintun"
)

var vpnAddress = netip.MustParseAddr("10.6.11.1")
var vpnGUID, _ = windows.GUIDFromString(wintun.VPNGUID)

func ipCall(name string, arg unsafe.Pointer) error {
	p := ipHelper.NewProc(name)
	if err := p.Find(); err != nil {
		return err
	}
	code, _, _ := p.Call(uintptr(arg))
	if code != 0 {
		return windows.Errno(code)
	}
	return nil
}

func vpnInterface() (windows.MibIfRow2, error) {
	var table *windows.MibIfTable2
	if err := windows.GetIfTable2Ex(windows.MibIfEntryNormal, &table); err != nil {
		return windows.MibIfRow2{}, err
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	var found windows.MibIfRow2
	if table.NumEntries > 65536 {
		return found, fmt.Errorf("VPN_INTERFACE_IDENTITY")
	}
	for _, row := range unsafe.Slice(&table.Table[0], int(table.NumEntries)) {
		alias := windows.UTF16ToString(row.Alias[:])
		if row.InterfaceGuid == vpnGUID || strings.EqualFold(alias, wintun.VPNName) {
			if row.InterfaceGuid != vpnGUID || alias != wintun.VPNName || row.Type != 53 ||
				row.InterfaceLuid == 0 || row.InterfaceIndex == 0 || found.InterfaceLuid != 0 {
				return windows.MibIfRow2{}, fmt.Errorf("VPN_INTERFACE_IDENTITY")
			}
			found = row
		}
	}
	if found.InterfaceLuid == 0 {
		return found, windows.ERROR_NOT_FOUND
	}
	return found, nil
}

func noRow(err error) bool {
	return errors.Is(err, windows.ERROR_NOT_FOUND) || errors.Is(err, windows.ERROR_FILE_NOT_FOUND)
}

func routeRows(luid uint64, index uint32) [3]windows.MibIpForwardRow2 {
	var rows [3]windows.MibIpForwardRow2
	init := ipHelper.NewProc("InitializeIpForwardEntry")
	hasInit := init.Find() == nil
	prefixes := [3]struct {
		addr byte
		bits uint8
	}{
		{0, 1},
		{128, 1},
		{0, 0},
	}
	for i := range rows {
		row := &rows[i]
		if hasInit {
			init.Call(uintptr(unsafe.Pointer(row)))
		}
		row.InterfaceLuid, row.InterfaceIndex = luid, index
		row.DestinationPrefix.PrefixLength = prefixes[i].bits
		row.Metric, row.Protocol = 0, windows.MIB_IPPROTO_NETMGMT
		row.ValidLifetime, row.PreferredLifetime, row.Immortal = ^uint32(0), ^uint32(0), 1
		*(*windows.RawSockaddrInet4)(unsafe.Pointer(&row.DestinationPrefix.Prefix)) = windows.RawSockaddrInet4{Family: windows.AF_INET, Addr: [4]byte{prefixes[i].addr}}
		*(*windows.RawSockaddrInet4)(unsafe.Pointer(&row.NextHop)) = windows.RawSockaddrInet4{Family: windows.AF_INET}
	}
	return rows
}

func addressRow(luid uint64, index uint32) windows.MibUnicastIpAddressRow {
	var row windows.MibUnicastIpAddressRow
	if init := ipHelper.NewProc("InitializeUnicastIpAddressEntry"); init.Find() == nil {
		init.Call(uintptr(unsafe.Pointer(&row)))
	}
	row.InterfaceLuid, row.InterfaceIndex = luid, index
	row.PrefixOrigin, row.SuffixOrigin, row.OnLinkPrefixLength = 1, 1, 30
	row.ValidLifetime, row.PreferredLifetime = ^uint32(0), ^uint32(0)
	*(*windows.RawSockaddrInet4)(unsafe.Pointer(&row.Address)) = windows.RawSockaddrInet4{Family: windows.AF_INET, Addr: vpnAddress.As4()}
	return row
}

func removeRows(luid uint64, index uint32) error {
	var result error
	for _, row := range routeRows(luid, index) {
		current := row
		if err := windows.GetIpForwardEntry2(&current); !noRow(err) {
			if err == nil && (current.Metric != row.Metric || current.Protocol != row.Protocol || current.InterfaceLuid != luid) {
				err = fmt.Errorf("VPN_ROUTE_IDENTITY")
			}
			if err == nil {
				err = ipCall("DeleteIpForwardEntry2", unsafe.Pointer(&current))
			}
			result = errors.Join(result, err)
		}
	}
	row := addressRow(luid, index)
	if err := windows.GetUnicastIpAddressEntry(&row); !noRow(err) {
		if err == nil && row.OnLinkPrefixLength == 30 && row.InterfaceLuid == luid && row.PrefixOrigin == 1 {
			err = ipCall("DeleteUnicastIpAddressEntry", unsafe.Pointer(&row))
		} else if err == nil {
			err = fmt.Errorf("VPN_ROUTE_IDENTITY")
		}
		result = errors.Join(result, err)
	}
	return result
}

type RouteJournal struct {
	LUID          uint64         `json:"luid,omitempty"`
	Index         uint32         `json:"index,omitempty"`
	LegacyDefault legacyUSBRoute `json:"gateway,omitempty,omitzero"`
	LegacyProbe   legacyUSBRoute `json:"probe,omitempty,omitzero"`
}

func VerifyAdapterAbsent() error {
	absent, err := netconfig.VPNAdapterAbsent()
	if err != nil {
		return err
	}
	if !absent {
		return fmt.Errorf("VPN_INTERFACE_OCCUPIED")
	}
	return nil
}

// Recover uses the protected intent and exact adapter mapping. The /1
// routes, address and DNS live only on that adapter.
func Recover(j RouteJournal) error {
	for _, route := range []legacyUSBRoute{j.LegacyDefault, j.LegacyProbe} {
		if err := route.Remove(); err != nil {
			return err
		}
	}
	if j.LUID == 0 && !j.LegacyProbe.IsZero() && j.LegacyDefault.IsZero() {
		return nil
	}
	return recoverVPNAdapter(j, vpnInterface, netconfig.VPNAdapterAbsent, removeRows, netconfig.RemoveJournaledVPNAdapter)
}

func recoverVPNAdapter(j RouteJournal, lookup func() (windows.MibIfRow2, error), adapterAbsent func() (bool, error), removeNetworkRows func(uint64, uint32) error, removeAdapter func(uint32, uint64) error) error {
	row, err := lookup()
	if noRow(err) {
		absent, err := adapterAbsent()
		if err != nil || absent {
			return err
		}
		// A PnP-only adapter can still be found by its registered GUID. The old
		// index may now identify another interface, so check addresses by LUID.
		return removeAdapter(0, j.LUID)
	}
	if err != nil {
		return err
	}
	// lookup already verified the VPN GUID, alias and type. Windows may
	// renumber an interface, so use its current index after matching the LUID.
	if j.LUID != 0 && j.LUID != row.InterfaceLuid {
		return fmt.Errorf("VPN_ROUTE_IDENTITY")
	}
	if err := removeNetworkRows(row.InterfaceLuid, row.InterfaceIndex); err != nil {
		return err
	}
	return removeAdapter(row.InterfaceIndex, row.InterfaceLuid)
}

type Device struct {
	*wintun.Device
	stack   *Stack
	cancel  context.CancelFunc
	workers sync.WaitGroup
	failed  chan error
	done    <-chan struct{}
}

func OpenDevice(dll string, dial func(context.Context, Flow) (net.Conn, error)) (*Device, error) {
	if err := VerifyAdapterAbsent(); err != nil {
		return nil, err
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	subnet := netip.PrefixFrom(vpnAddress, 30).Masked()
	for _, intf := range interfaces {
		addrs, err := intf.Addrs()
		if err != nil {
			return nil, err
		}
		for _, address := range addrs {
			prefix, err := netip.ParsePrefix(address.String())
			if err == nil && prefix.Overlaps(subnet) {
				return nil, fmt.Errorf("VPN_SUBNET_CONFLICT")
			}
		}
	}
	device, err := wintun.OpenVPN(dll)
	if err != nil {
		return nil, fmt.Errorf("VPN_ADAPTER_FAILED: %w", err)
	}
	ip, err := NewStack(dial)
	if err != nil {
		device.Close()
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	d := &Device{Device: device, stack: ip, cancel: cancel, failed: make(chan error, 1), done: ctx.Done()}
	d.workers.Add(2)
	go func() {
		defer d.workers.Done()
		for ctx.Err() == nil {
			packet, err := d.Receive()
			if err == windows.ERROR_NO_MORE_ITEMS {
				err = d.Wait()
				if err == nil {
					continue
				}
			}
			if err != nil {
				d.fail(err)
				return
			}
			ip.Inject(packet)
		}
	}()
	go func() {
		defer d.workers.Done()
		for ctx.Err() == nil {
			b := ip.Read(ctx)
			if len(b) == 0 {
				return
			}
			if err := d.Send(b); err != nil && err != windows.ERROR_BUFFER_OVERFLOW {
				d.fail(err)
				return
			}
		}
	}()
	return d, nil
}

func (d *Device) Done() <-chan struct{} { return d.done }

func (d *Device) Failed() <-chan error { return d.failed }

func (d *Device) fail(err error) {
	select {
	case d.failed <- fmt.Errorf("VPN_ADAPTER_FAILED: %w", err):
	default:
	}
	d.cancel()
}

func (d *Device) InstallRoutes(ctx context.Context) error {
	intf := windows.MibIpInterfaceRow{Family: windows.AF_INET, InterfaceLuid: d.LUID}
	if err := windows.GetIpInterfaceEntry(&intf); err != nil {
		return fmt.Errorf("GetIpInterfaceEntry: %w", err)
	}
	intf.SitePrefixLength = 0
	intf.UseAutomaticMetric, intf.Metric, intf.NlMtu = 0, 1, 1500
	if err := ipCall("SetIpInterfaceEntry", unsafe.Pointer(&intf)); err != nil {
		return fmt.Errorf("SetIpInterfaceEntry: %w", err)
	}
	row := addressRow(d.LUID, d.Index)
	if err := ipCall("CreateUnicastIpAddressEntry", unsafe.Pointer(&row)); err != nil {
		return fmt.Errorf("CreateUnicastIpAddressEntry: %w", err)
	}
	for {
		if err := windows.GetUnicastIpAddressEntry(&row); err != nil {
			return fmt.Errorf("GetUnicastIpAddressEntry: %w", err)
		}
		if row.DadState == windows.IpDadStatePreferred {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	if err := d.configureDNS(); err != nil {
		return fmt.Errorf("configureDNS: %w", err)
	}
	for _, row := range routeRows(d.LUID, d.Index) {
		if err := ipCall("CreateIpForwardEntry2", unsafe.Pointer(&row)); err != nil {
			return fmt.Errorf("CreateIpForwardEntry2: %w", err)
		}
		actual := row
		if err := windows.GetIpForwardEntry2(&actual); err != nil || actual.Metric != row.Metric || actual.InterfaceLuid != d.LUID {
			return fmt.Errorf("VPN_ROUTE_READBACK")
		}
	}
	for _, target := range [][4]byte{{8, 8, 4, 4}, {208, 67, 222, 222}} {
		var selected uint32
		if err := windows.GetBestInterfaceEx(&windows.SockaddrInet4{Addr: target}, &selected); err != nil || selected != d.Index {
			return fmt.Errorf("VPN_ROUTE_READBACK")
		}
	}
	return nil
}

func (d *Device) configureDNS() error {
	// DNS_INTERFACE_SETTINGS v1, DNS_SETTING_NAMESERVER.
	type dnsSettings struct {
		version                                               uint32
		flags                                                 uint64
		domain, nameServer, searchList                        *uint16
		registration, registerSuffix, llmnr, queryAdapterName uint32
		profileNameServer                                     *uint16
	}
	settings := dnsSettings{version: 1, flags: 2 | 8 | 0x80, nameServer: windows.StringToUTF16Ptr(tunnelDNS.String())}
	proc := ipHelper.NewProc("SetInterfaceDnsSettings")
	if err := proc.Find(); err != nil {
		return err
	}
	guid := vpnGUID
	code, _, _ := proc.Call(uintptr(unsafe.Pointer(&guid)), uintptr(unsafe.Pointer(&settings)))
	if code != 0 {
		return windows.Errno(code)
	}
	return nil
}

func (d *Device) Close() error {
	d.cancel()
	d.workers.Wait()
	d.stack.Close()
	err := removeRows(d.LUID, d.Index)
	d.Device.Close()
	if waitErr := netconfig.WaitVPNAdapterAbsent(""); waitErr != nil {
		if removeErr := netconfig.RemoveJournaledVPNAdapter(d.Index, d.LUID); removeErr != nil {
			return errors.Join(err, waitErr, removeErr)
		}
	}
	return err
}

func InterfaceDialer(index uint32) net.Dialer {
	return net.Dialer{
		Timeout: 8 * time.Second,
		Control: func(_, _ string, socket syscall.RawConn) error {
			var sockErr error
			err := socket.Control(func(fd uintptr) {
				sockErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, 31, int(bits.ReverseBytes32(index)))
			})
			return errors.Join(err, sockErr)
		},
	}
}

type LocalRoute struct {
	LUID   uint64
	Prefix netip.Prefix
}

func LocalRoutes(exclude uint64) ([]LocalRoute, error) {
	var table *windows.MibUnicastIpAddressTable
	if err := windows.GetUnicastIpAddressTable(windows.AF_UNSPEC, &table); err != nil {
		return nil, err
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	if table.NumEntries > 65536 {
		return nil, fmt.Errorf("VPN_ROUTE_READBACK")
	}
	var result []LocalRoute
	seen := make(map[LocalRoute]bool)
	for _, row := range unsafe.Slice(&table.Table[0], int(table.NumEntries)) {
		if row.InterfaceLuid == 0 || row.InterfaceLuid == exclude || row.OnLinkPrefixLength <= 1 ||
			(row.DadState != windows.IpDadStatePreferred && row.DadState != windows.IpDadStateDeprecated) {
			continue
		}
		address := sockaddrIP((*windows.RawSockaddrInet)(unsafe.Pointer(&row.Address)))
		if !address.IsValid() || address.IsUnspecified() {
			continue
		}
		item := LocalRoute{row.InterfaceLuid, netip.PrefixFrom(address, int(row.OnLinkPrefixLength)).Masked()}
		if !item.Prefix.IsValid() || seen[item] {
			continue
		}
		seen[item] = true
		result = append(result, item)
	}
	return result, nil
}

func sockaddrIP(raw *windows.RawSockaddrInet) netip.Addr {
	switch *(*uint16)(unsafe.Pointer(raw)) {
	case windows.AF_INET:
		return netip.AddrFrom4((*windows.RawSockaddrInet4)(unsafe.Pointer(raw)).Addr)
	case windows.AF_INET6:
		return netip.AddrFrom16((*windows.RawSockaddrInet6)(unsafe.Pointer(raw)).Addr)
	}
	return netip.Addr{}
}

func physicalIndex(exclude uint32) (uint32, error) {
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windows.AF_INET, &table); err != nil {
		return 0, err
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	var index uint32
	best := ^uint64(0)
	for _, route := range table.Rows() {
		if route.DestinationPrefix.PrefixLength != 0 || route.InterfaceIndex == exclude || route.InterfaceIndex == 0 || sockaddrIP(&route.NextHop).String() == MacUSBIP {
			continue
		}
		hardware := windows.MibIfRow2{InterfaceLuid: route.InterfaceLuid}
		if windows.GetIfEntry2Ex(windows.MibIfEntryNormal, &hardware) != nil ||
			hardware.InterfaceAndOperStatusFlags&1 == 0 || hardware.OperStatus != 1 || hardware.InterfaceIndex != route.InterfaceIndex {
			continue
		}
		iface := windows.MibIpInterfaceRow{Family: windows.AF_INET, InterfaceLuid: route.InterfaceLuid}
		if windows.GetIpInterfaceEntry(&iface) != nil {
			continue
		}
		metric := uint64(route.Metric) + uint64(iface.Metric)
		if metric < best {
			index, best = route.InterfaceIndex, metric
		}
	}
	if index == 0 {
		return 0, fmt.Errorf("VPN_PHYSICAL_INTERFACE_UNAVAILABLE")
	}
	return index, nil
}

// PhysicalDialer acknowledges the original global /1 route by restricting
// route lookup to a hardware interface, binding the selected source address,
// and setting IP_UNICAST_IF. Each operation must agree on the same interface.
func PhysicalDialer(exclude uint32, protocol string, destination netip.Addr) (net.Dialer, error) {
	index, err := physicalIndex(exclude)
	if err != nil {
		return net.Dialer{}, err
	}
	proc := ipHelper.NewProc("GetBestRoute2")
	if err := proc.Find(); err != nil {
		return net.Dialer{}, err
	}
	var target, address windows.RawSockaddrInet
	*(*windows.RawSockaddrInet4)(unsafe.Pointer(&target)) = windows.RawSockaddrInet4{Family: windows.AF_INET, Addr: destination.As4()}
	var route windows.MibIpForwardRow2
	code, _, _ := proc.Call(0, uintptr(index), 0, uintptr(unsafe.Pointer(&target)), 0, uintptr(unsafe.Pointer(&route)), uintptr(unsafe.Pointer(&address)))
	if code != 0 {
		return net.Dialer{}, windows.Errno(code)
	}
	source := sockaddrIP(&address)
	if route.InterfaceIndex != index || !source.Is4() || source.IsUnspecified() || source == vpnAddress {
		return net.Dialer{}, fmt.Errorf("VPN_PHYSICAL_INTERFACE_UNAVAILABLE")
	}
	local := addressRow(route.InterfaceLuid, index)
	(*windows.RawSockaddrInet4)(unsafe.Pointer(&local.Address)).Addr = source.As4()
	if err := windows.GetUnicastIpAddressEntry(&local); err != nil || local.InterfaceIndex != index {
		return net.Dialer{}, fmt.Errorf("VPN_PHYSICAL_INTERFACE_UNAVAILABLE")
	}
	dialer := InterfaceDialer(index)
	if protocol == "udp" {
		dialer.LocalAddr = &net.UDPAddr{IP: net.IP(source.AsSlice())}
	} else {
		dialer.LocalAddr = &net.TCPAddr{IP: net.IP(source.AsSlice())}
	}
	return dialer, nil
}
