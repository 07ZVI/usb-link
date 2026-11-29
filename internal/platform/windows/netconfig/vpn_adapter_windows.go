//go:build windows && amd64

package netconfig

import (
	"context"
	"fmt"
	"strings"
	"suhang/usbnet/internal/transport/wintun"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// VPNAdapterAbsent checks only present network interfaces and present PnP
// devices matching VPNGUID/VPNName. Phantom non-present Wintun nodes after
// WintunCloseAdapter must not leave the VPN stuck in recovery_required.
func VPNAdapterAbsent() (bool, error) {
	var table *windows.MibIfTable2
	if windows.GetIfTable2Ex(windows.MibIfEntryNormal, &table) != nil || table == nil {
		return false, fmt.Errorf("USB_HOST_NATIVE_ABSENCE_QUERY_FAILED")
	}
	if table.NumEntries > 65536 {
		windows.FreeMibTable(unsafe.Pointer(table))
		return false, fmt.Errorf("USB_HOST_NATIVE_INTERFACE_TABLE_INVALID")
	}
	present := false
	for _, r := range unsafe.Slice(&table.Table[0], int(table.NumEntries)) {
		if strings.EqualFold(r.InterfaceGuid.String(), wintun.VPNGUID) || windows.UTF16ToString(r.Alias[:]) == wintun.VPNName {
			present = true
		}
	}
	windows.FreeMibTable(unsafe.Pointer(table))
	if present {
		return false, nil
	}
	class, _ := windows.GUIDFromString(hostNetClass)
	set, e := windows.SetupDiGetClassDevsEx(&class, "", 0, windows.DIGCF_PRESENT, 0, "")
	if e != nil {
		return false, fmt.Errorf("USB_HOST_NATIVE_ABSENCE_QUERY_FAILED")
	}
	defer set.Close()
	for i := 0; i < 4096; i++ {
		info, e := set.EnumDeviceInfo(i)
		if e == windows.ERROR_NO_MORE_ITEMS {
			return true, nil
		}
		if e != nil {
			return false, fmt.Errorf("USB_HOST_NATIVE_ABSENCE_QUERY_FAILED")
		}
		key, err := set.OpenDevRegKey(info, windows.DICS_FLAG_GLOBAL, 0, windows.DIREG_DRV, windows.KEY_QUERY_VALUE)
		if err == windows.ERROR_FILE_NOT_FOUND {
			continue
		}
		if err != nil {
			return false, fmt.Errorf("USB_HOST_NATIVE_ABSENCE_BINDING_UNREADABLE")
		}
		bindingGUID, found, err := nativeHostRegistryGUID(key)
		windows.RegCloseKey(key)
		if err != nil {
			return false, err
		}
		if found && strings.EqualFold(bindingGUID, wintun.VPNGUID) {
			return false, nil
		}
	}
	return false, fmt.Errorf("USB_HOST_NATIVE_ABSENCE_ENUMERATION_LIMIT")
}

// RemoveJournaledVPNAdapter is used only after recovery has checked the
// protected receipt and removed the exact temporary VPN network rows.
func RemoveJournaledVPNAdapter(index uint32, luid uint64) error {
	if index != 0 || luid != 0 {
		f := nativeHostInterface{GUID: wintun.VPNGUID, Alias: wintun.VPNName, Type: 53, Index: index, LUID: luid}
		if err := nativeHostIPv4Absent(f); err != nil {
			return err
		}
	}
	class, _ := windows.GUIDFromString(hostNetClass)
	set, err := windows.SetupDiGetClassDevsEx(&class, "", 0, 0, 0, "")
	if err != nil {
		return fmt.Errorf("USB_HOST_NATIVE_PNP_ENUMERATION_FAILED")
	}
	defer set.Close()
	for i := 0; i < 4096; i++ {
		info, e := set.EnumDeviceInfo(i)
		if e == windows.ERROR_NO_MORE_ITEMS {
			break
		}
		if e != nil {
			return fmt.Errorf("USB_HOST_NATIVE_PNP_ENUMERATION_FAILED")
		}
		key, err := set.OpenDevRegKey(info, windows.DICS_FLAG_GLOBAL, 0, windows.DIREG_DRV, windows.KEY_QUERY_VALUE)
		if err == windows.ERROR_FILE_NOT_FOUND {
			continue
		}
		if err != nil {
			return fmt.Errorf("USB_HOST_NATIVE_SETUP_BINDING_UNREADABLE")
		}
		bindingGUID, found, err := nativeHostRegistryGUID(key)
		windows.RegCloseKey(key)
		if err != nil {
			return err
		}
		if !found || !strings.EqualFold(bindingGUID, wintun.VPNGUID) {
			continue
		}
		params, err := set.DeviceInstallParams(info)
		if err != nil {
			return err
		}
		params.Flags |= windows.DI_QUIETINSTALL
		if err := set.SetDeviceInstallParams(info, params); err != nil {
			return err
		}
		remove := windows.RemoveDeviceParams{ClassInstallHeader: *windows.MakeClassInstallHeader(windows.DIF_REMOVE), Scope: windows.DI_REMOVEDEVICE_GLOBAL}
		if err := set.SetClassInstallParams(info, &remove.ClassInstallHeader, uint32(unsafe.Sizeof(remove))); err != nil {
			return err
		}
		if err := set.CallClassInstaller(windows.DIF_REMOVE, info); err != nil {
			return err
		}
	}
	return WaitVPNAdapterAbsent("")
}

func WaitVPNAdapterAbsent(_ string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		absent, err := VPNAdapterAbsent()
		if err != nil || absent {
			return err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("VPN_RECOVERY_REQUIRED")
		case <-ticker.C:
		}
	}
}
