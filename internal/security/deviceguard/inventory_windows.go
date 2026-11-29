//go:build windows && amd64

// Package deviceguard observes PnP state without opening USB interfaces or
// reading input events. It never disables keyboard/mouse devices.
package deviceguard

import (
	"context"
	"errors"
	"fmt"
	"golang.org/x/sys/windows"
	"strings"
	"suhang/usbnet/internal/security/securitypolicy"
	"time"
	"unsafe"
)

var cfg = windows.NewLazySystemDLL("cfgmgr32.dll")
var getParent = cfg.NewProc("CM_Get_Parent")
var getID = cfg.NewProc("CM_Get_Device_IDW")
var getProperty = windows.NewLazySystemDLL("setupapi.dll").NewProc("SetupDiGetDevicePropertyW")
var containerKey = windows.DEVPROPKEY{FmtID: windows.DEVPROPGUID{Data1: 0x8c7ed206, Data2: 0x3f8a, Data3: 0x4827, Data4: [8]byte{0xb3, 0xab, 0xae, 0x9e, 0x1f, 0xae, 0xfc, 0x6c}}, PID: 2}

// Inventory includes non-USB input devices so a future host installation gate
// can preserve built-in keyboards and touchpads. Every failure is explicit;
// partial results must never establish a trusted baseline.
func Inventory(ctx context.Context) ([]securitypolicy.DeviceNode, error) {
	return inventory(ctx, true)
}

func inventory(ctx context.Context, display bool) ([]securitypolicy.DeviceNode, error) {
	set, err := windows.SetupDiGetClassDevsEx(nil, "", 0, windows.DIGCF_PRESENT|windows.DIGCF_ALLCLASSES, 0, "")
	if err != nil {
		return nil, inventoryError("PNP_INVENTORY_UNAVAILABLE", err)
	}
	defer set.Close()
	var nodes []securitypolicy.DeviceNode
	for i := 0; i < 4096; i++ {
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		info, err := set.EnumDeviceInfo(i)
		if err == windows.ERROR_NO_MORE_ITEMS {
			return nodes, nil
		}
		if err != nil {
			return nil, inventoryError("PNP_ENUMERATION_FAILED", err)
		}
		id, err := set.DeviceInstanceID(info)
		if err != nil {
			return nil, inventoryError("PNP_ID_UNAVAILABLE", err)
		}
		n := securitypolicy.DeviceNode{ID: id, ClassGUID: info.ClassGUID.String()}
		var parent uint32
		cr, _, _ := getParent.Call(uintptr(unsafe.Pointer(&parent)), uintptr(info.DevInst), 0)
		if cr == 0 {
			var b [200]uint16
			cr, _, _ = getID.Call(uintptr(parent), uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), 0)
			if cr != 0 {
				return nil, fmt.Errorf("PNP_PARENT_ID_UNAVAILABLE: CR_0X%08X", uint32(cr))
			}
			n.Parent = windows.UTF16ToString(b[:])
		} else if cr != uintptr(windows.CR_NO_SUCH_DEVNODE) || !strings.HasPrefix(strings.ToUpper(id), `HTREE\ROOT\`) {
			return nil, fmt.Errorf("PNP_PARENT_UNAVAILABLE: CR_0X%08X", uint32(cr))
		}
		service, err := set.DeviceRegistryProperty(info, windows.SPDRP_SERVICE)
		if err == nil {
			n.Service, _ = service.(string)
		} else if err != windows.ERROR_INVALID_DATA && err != windows.ERROR_FILE_NOT_FOUND {
			return nil, inventoryError("PNP_SERVICE_UNAVAILABLE", err)
		}
		ids, err := set.DeviceRegistryProperty(info, windows.SPDRP_COMPATIBLEIDS)
		if err == nil {
			n.CompatibleIDs, _ = ids.([]string)
		} else if err != windows.ERROR_INVALID_DATA && err != windows.ERROR_FILE_NOT_FOUND {
			return nil, inventoryError("PNP_CLASSES_UNAVAILABLE", err)
		}
		if display {
			readDisplayProperties(set, info, &n)
		}
		nodes = append(nodes, n)
	}
	return nil, fmt.Errorf("PNP_INVENTORY_LIMIT")
}

func inventoryError(stage string, err error) error {
	var native windows.Errno
	if errors.As(err, &native) {
		return fmt.Errorf("%s: WIN32_0X%08X", stage, uint32(native))
	}
	return errors.New(stage)
}

func readDisplayProperties(set windows.DevInfo, info *windows.DevInfoData, node *securitypolicy.DeviceNode) {
	var container windows.GUID
	var propertyType, propertySize uint32
	result, _, _ := getProperty.Call(uintptr(set), uintptr(unsafe.Pointer(info)), uintptr(unsafe.Pointer(&containerKey)), uintptr(unsafe.Pointer(&propertyType)), uintptr(unsafe.Pointer(&container)), 16, uintptr(unsafe.Pointer(&propertySize)), 0)
	if result != 0 && propertyType == 13 && propertySize == 16 && container != (windows.GUID{}) {
		node.ContainerID = container.String()
	}
	if paths, err := set.DeviceRegistryProperty(info, windows.SPDRP_LOCATION_PATHS); err == nil {
		node.LocationPaths, _ = paths.([]string)
	}
	if driver, err := set.DeviceRegistryProperty(info, windows.SPDRP_DRIVER); err == nil {
		node.DriverKey, _ = driver.(string)
	}
	name, err := set.DeviceRegistryProperty(info, windows.SPDRP_FRIENDLYNAME)
	if err != nil {
		name, _ = set.DeviceRegistryProperty(info, windows.SPDRP_DEVICEDESC)
	}
	node.Name, _ = name.(string)
}

func CheckUSB(ctx context.Context, root string) securitypolicy.DeviceVerdict {
	nodes, err := inventory(ctx, false)
	verdict := securitypolicy.USBAdmission(root, nodes, err == nil)
	if err != nil {
		verdict.Detail = err.Error()
	}
	return verdict
}

func CheckUSBForAdmission(ctx context.Context, root string) securitypolicy.DeviceVerdict {
	return confirmUSBInventory(ctx, root, CheckUSB, 150*time.Millisecond)
}
