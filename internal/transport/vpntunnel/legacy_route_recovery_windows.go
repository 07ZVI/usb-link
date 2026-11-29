//go:build windows && amd64

package vpntunnel

import (
	"fmt"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

// These identities are read only from pre-SS recovery receipts. ActiveStore
// rows left by an interrupted upgrade must be removed before Wintun recovers.
const legacyRouteMetric = 500

type legacyUSBRoute struct {
	LUID    uint64 `json:"luid"`
	Index   uint32 `json:"index"`
	DNSOnly bool   `json:"dns_only,omitempty"`
}

func (r legacyUSBRoute) IsZero() bool { return r == legacyUSBRoute{} }

func (j RouteJournal) Valid() bool {
	return (j.LUID == 0) == (j.Index == 0) &&
		(j.LegacyDefault.IsZero() || j.LUID != 0 && j.LegacyDefault.LUID != 0 && j.LegacyDefault.Index != 0 && !j.LegacyDefault.DNSOnly) &&
		(j.LegacyProbe.IsZero() || j.LegacyProbe.LUID != 0 && j.LegacyProbe.Index != 0 && j.LegacyProbe.DNSOnly)
}

func (r legacyUSBRoute) row() windows.MibIpForwardRow2 {
	row := routeRows(r.LUID, r.Index)[0]
	row.DestinationPrefix.PrefixLength, row.Metric = 0, legacyRouteMetric
	if r.DNSOnly {
		row.DestinationPrefix.PrefixLength = 32
		(*windows.RawSockaddrInet4)(unsafe.Pointer(&row.DestinationPrefix.Prefix)).Addr = [4]byte{198, 19, 0, 3}
	}
	(*windows.RawSockaddrInet4)(unsafe.Pointer(&row.NextHop)).Addr = netip.MustParseAddr(MacUSBIP).As4()
	return row
}

func (r legacyUSBRoute) current() (windows.MibIpForwardRow2, error) {
	row := r.row()
	if err := windows.GetIpForwardEntry2(&row); err != nil {
		return row, err
	}
	if row.InterfaceLuid != r.LUID || row.InterfaceIndex != r.Index ||
		row.Metric != legacyRouteMetric || row.Protocol != windows.MIB_IPPROTO_NETMGMT || row.Immortal == 0 {
		return row, fmt.Errorf("VPN_ROUTE_IDENTITY")
	}
	return row, nil
}

func (r legacyUSBRoute) Remove() error {
	if r.IsZero() {
		return nil
	}
	row, err := r.current()
	if noRow(err) {
		return nil
	}
	if err != nil {
		return err
	}
	err = ipCall("DeleteIpForwardEntry2", unsafe.Pointer(&row))
	if noRow(err) {
		return nil
	}
	return err
}
