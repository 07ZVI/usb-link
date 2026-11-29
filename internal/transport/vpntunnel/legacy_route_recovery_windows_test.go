//go:build windows && amd64

package vpntunnel

import (
	"net/netip"
	"testing"
)

func TestLegacyRouteRecoveryKeysAndJournal(t *testing.T) {
	oldDefault := legacyUSBRoute{LUID: 34, Index: 8}
	probe := oldDefault
	probe.DNSOnly = true
	row := oldDefault.row()
	if row.InterfaceLuid != 34 || row.InterfaceIndex != 8 ||
		row.DestinationPrefix.PrefixLength != 0 || sockaddrIP(&row.NextHop).String() != MacUSBIP || row.Metric != 500 {
		t.Fatalf("incorrect old default row: %+v", row)
	}
	dns := probe.row()
	if dns.DestinationPrefix.PrefixLength != 32 || sockaddrIP(&dns.DestinationPrefix.Prefix) != netip.AddrFrom4([4]byte{198, 19, 0, 3}) {
		t.Fatalf("probe route must only reach the old DNS endpoint: %+v", dns)
	}
	if !(RouteJournal{LegacyProbe: probe}).Valid() || !(RouteJournal{LUID: 21, Index: 9, LegacyDefault: oldDefault}).Valid() ||
		(RouteJournal{LegacyDefault: oldDefault}).Valid() || (RouteJournal{LegacyProbe: oldDefault}).Valid() {
		t.Fatal("route journal admitted an unowned route or rejected an owned route")
	}
}
