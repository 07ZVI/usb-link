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
