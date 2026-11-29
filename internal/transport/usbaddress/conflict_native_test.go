package usbaddress

import (
	"net/netip"
	"testing"
)

func TestNativeSubnetRowsRejectForeignAndBroadOverlap(t *testing.T) {
	proofs := []InterfaceProof{{Index: 7, LUID: 70}, {Index: 8, LUID: 80}}
	route := subnetRoute{Index: 7, LUID: 70, Prefix: netip.MustParsePrefix("10.6.9.3/32"), NextHop: netip.IPv4Unspecified()}
	address := subnetAddress{8, 80, netip.MustParseAddr("10.6.9.1"), 32}
	if e := verifyUSBSubnetRows(proofs, []subnetRoute{route}, []subnetAddress{address}); e != nil {
		t.Fatal(e)
	}
	for _, r := range []subnetRoute{
		{Index: 9, LUID: 90, Prefix: route.Prefix, NextHop: route.NextHop},
		{Index: 7, LUID: 71, Prefix: route.Prefix, NextHop: route.NextHop},
		{Index: 7, LUID: 70, Prefix: netip.MustParsePrefix("10.6.9.0/24"), NextHop: route.NextHop},
		{Index: 7, LUID: 70, Prefix: netip.MustParsePrefix("10.0.0.0/8"), NextHop: route.NextHop},
		{Index: 7, LUID: 70, Prefix: netip.MustParsePrefix("10.6.9.9/32"), NextHop: route.NextHop},
		{Index: 7, LUID: 70, Prefix: route.Prefix, NextHop: netip.MustParseAddr("10.6.9.1")},
	} {
		if verifyUSBSubnetRows(proofs, []subnetRoute{r}, nil) == nil {
			t.Fatal("conflicting route accepted", r)
		}
	}
	for _, a := range []subnetAddress{
		{9, 90, address.IP, 32}, {8, 81, address.IP, 32}, {8, 80, address.IP, 24}, {8, 80, netip.MustParseAddr("10.6.9.3"), 32},
	} {
		if verifyUSBSubnetRows(proofs, nil, []subnetAddress{a}) == nil {
			t.Fatal("conflicting address accepted", a)
		}
	}
	if e := verifyUSBSubnetRows(proofs, []subnetRoute{
		{Index: 9, LUID: 90, Prefix: netip.MustParsePrefix("0.0.0.0/0"), NextHop: netip.MustParseAddr("192.168.1.1")},
		{Index: 9, LUID: 90, Prefix: netip.MustParsePrefix("192.168.1.0/24"), NextHop: netip.IPv4Unspecified()},
	}, nil); e != nil {
		t.Fatal("unrelated LAN or default route blocked", e)
	}
}

func TestNativeSubnetAllowsOnlyOwnedVPNLowerDefault(t *testing.T) {
	route := subnetRoute{Index: 31, LUID: 310, Prefix: vpnLowerDefaultPrefix, NextHop: netip.IPv4Unspecified(), Protocol: 3, OwnedVPN: true}
	if err := verifyUSBSubnetRows(nil, []subnetRoute{route}, nil); err != nil {
		t.Fatalf("owned VPN default blocks USB setup: %v", err)
	}
	for _, change := range []func(*subnetRoute){
		func(r *subnetRoute) { r.OwnedVPN = false },
		func(r *subnetRoute) { r.Prefix = netip.MustParsePrefix("10.6.9.0/24") },
		func(r *subnetRoute) { r.Metric = 1 },
		func(r *subnetRoute) { r.Protocol = 2 },
		func(r *subnetRoute) { r.NextHop = netip.MustParseAddr("10.6.9.2") },
	} {
		conflict := route
		change(&conflict)
		if verifyUSBSubnetRows(nil, []subnetRoute{conflict}, nil) == nil {
			t.Fatalf("foreign or unexpected route accepted: %+v", conflict)
		}
	}
}
