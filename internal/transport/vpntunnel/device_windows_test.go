//go:build windows && amd64

package vpntunnel

import (
	"testing"

	"golang.org/x/sys/windows"
)

func TestRecoverVPNAdapterUsesCurrentIndex(t *testing.T) {
	const luid = 14918723555033088
	journal := RouteJournal{LUID: luid, Index: 31}
	for _, tc := range []struct {
		name       string
		row        windows.MibIfRow2
		lookupErr  error
		absent     bool
		wantRemove bool
		wantIndex  uint32
		wantError  bool
	}{
		{name: "renumbered", row: windows.MibIfRow2{InterfaceLuid: luid, InterfaceIndex: 16}, wantRemove: true, wantIndex: 16},
		{name: "unchanged", row: windows.MibIfRow2{InterfaceLuid: luid, InterfaceIndex: 31}, wantRemove: true, wantIndex: 31},
		{name: "different LUID", row: windows.MibIfRow2{InterfaceLuid: luid + 1, InterfaceIndex: 31}, wantError: true},
		{name: "PnP only", lookupErr: windows.ERROR_NOT_FOUND, wantRemove: true},
		{name: "already removed", lookupErr: windows.ERROR_NOT_FOUND, absent: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var removedRows, removedAdapter bool
			err := recoverVPNAdapter(journal, func() (windows.MibIfRow2, error) {
				return tc.row, tc.lookupErr
			}, func() (bool, error) {
				return tc.absent, nil
			}, func(gotLUID uint64, index uint32) error {
				removedRows = true
				if gotLUID != luid || index != tc.wantIndex {
					t.Fatalf("removed rows for LUID %d, index %d", gotLUID, index)
				}
				return nil
			}, func(index uint32, gotLUID uint64) error {
				removedAdapter = true
				if gotLUID != luid || index != tc.wantIndex {
					t.Fatalf("removed adapter with LUID %d, index %d", gotLUID, index)
				}
				return nil
			})
			if (err != nil) != tc.wantError || removedRows != (tc.wantIndex != 0) || removedAdapter != tc.wantRemove {
				t.Fatalf("recovery error = %v, removed rows = %v, removed adapter = %v", err, removedRows, removedAdapter)
			}
		})
	}
}

func TestRouteRowsIncludeDefaultAndSplitRoutes(t *testing.T) {
	const luid = 14918723555033088
	const index = uint32(31)
	rows := routeRows(luid, index)
	want := [3]struct {
		addr [4]byte
		bits uint8
	}{
		{[4]byte{0, 0, 0, 0}, 1},
		{[4]byte{128, 0, 0, 0}, 1},
		{[4]byte{0, 0, 0, 0}, 0},
	}
	for i, row := range rows {
		if row.InterfaceLuid != luid || row.InterfaceIndex != index {
			t.Fatalf("row %d interface = (%d, %d), want (%d, %d)", i, row.InterfaceLuid, row.InterfaceIndex, luid, index)
		}
		if row.DestinationPrefix.PrefixLength != want[i].bits || sockaddrIP(&row.DestinationPrefix.Prefix).As4() != want[i].addr {
			t.Fatalf("row %d prefix = %v/%d, want %v/%d", i, sockaddrIP(&row.DestinationPrefix.Prefix), row.DestinationPrefix.PrefixLength, want[i].addr, want[i].bits)
		}
		if sockaddrIP(&row.NextHop).As4() != ([4]byte{}) {
			t.Fatalf("row %d next hop = %v, want 0.0.0.0", i, sockaddrIP(&row.NextHop))
		}
		if row.Metric != 0 || row.Protocol != windows.MIB_IPPROTO_NETMGMT || row.Immortal != 1 {
			t.Fatalf("row %d attrs = (metric=%d, proto=%d, immortal=%d)", i, row.Metric, row.Protocol, row.Immortal)
		}
	}
}
