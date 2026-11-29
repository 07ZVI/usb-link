//go:build windows && amd64

package connectioninstall

import (
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Before a SID is durable, only this attempt's unique marker on a disabled
// account can establish ownership. Name or the ordinary marker is insufficient.
func pinPendingSMBAccount(path string, a *smbAccount) error {
	if a.SID != "" {
		return nil
	}
	u, free, rc, err := querySMBUser(a.Name)
	if err != nil {
		return err
	}
	if rc == 2221 {
		return os.ErrNotExist
	}
	if rc != 0 {
		return fmt.Errorf("SMB_ACCOUNT_READBACK_FAILED: %d", rc)
	}
	defer free()
	if !matchesPendingSMBAccount(a.CreationID, windows.UTF16PtrToString(u.Comment), u.Flags&2 != 0) {
		return fmt.Errorf("SMB_ACCOUNT_OWNERSHIP_CHANGED")
	}
	pinned := *a
	pinned.SID = u.SID.String()
	if err := writeRemote(path, pinned); err != nil {
		return err
	}
	*a = pinned
	return nil
}

// Restore the ordinary marker before enabling the account. An older release
// can still read the SID and marker after a rollback to that release.
func finishSMBAccountCreation(a smbAccount) error {
	u, free, rc, err := querySMBUser(a.Name)
	if err != nil {
		return err
	}
	if rc != 0 {
		return fmt.Errorf("SMB_ACCOUNT_READBACK_FAILED: %d", rc)
	}
	sid, comment, disabled := u.SID.String(), windows.UTF16PtrToString(u.Comment), u.Flags&2 != 0
	free()
	if !matchesPinnedSMBAccount(a.SID, a.CreationID, sid, comment, disabled) {
		return fmt.Errorf("SMB_ACCOUNT_OWNERSHIP_CHANGED")
	}
	if comment == smbAccountMarker {
		return nil
	}
	proc := nativeNet.NewProc("NetUserSetInfo")
	if err := proc.Find(); err != nil {
		return err
	}
	info := struct{ Comment *uint16 }{windows.StringToUTF16Ptr(smbAccountMarker)}
	var field uint32
	result, _, _ := proc.Call(0, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(a.Name))), 1007, uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&field)))
	runtime.KeepAlive(info)
	if result != 0 {
		return fmt.Errorf("SMB_ACCOUNT_MARKER_UPDATE_FAILED: %d field=%d", result, field)
	}
	a.CreationID = ""
	return verifySMBAccount(a)
}
