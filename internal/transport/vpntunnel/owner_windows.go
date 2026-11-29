//go:build windows && amd64

package vpntunnel

import (
	"context"
	"encoding/binary"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
	"suhang/usbnet/internal/security/appfirewall"
)

var (
	ipHelper  = windows.NewLazySystemDLL("iphlpapi.dll")
	tcpOwners = ipHelper.NewProc("GetExtendedTcpTable")
	udpOwners = ipHelper.NewProc("GetExtendedUdpTable")
)

type Owner struct {
	Path   string `json:"path"`
	PID    uint32 `json:"pid"`
	SHA256 string `json:"sha256"`
}

type fileVersion struct {
	volume, indexHigh, indexLow, sizeHigh, sizeLow uint32
	modified, changed                              int64
}

type fingerprint struct {
	version fileVersion
	digest  string
}

type Owners struct {
	mu    sync.Mutex
	cache map[string]fingerprint
}

func (o *Owners) Fingerprint(ctx context.Context, path string) (string, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	// Deny writers and deletion while checking identity and hashing.
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return "", err
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		return "", fmt.Errorf("VPN_IMAGE_UNAVAILABLE")
	}
	var basic struct {
		creation, access, modified, changed int64
		attributes, padding                 uint32
	}
	if err := windows.GetFileInformationByHandleEx(h, windows.FileBasicInfo, (*byte)(unsafe.Pointer(&basic)), uint32(unsafe.Sizeof(basic))); err != nil {
		return "", err
	}
	final := make([]uint16, 32768)
	size, err := windows.GetFinalPathNameByHandle(h, &final[0], uint32(len(final)), 0)
	if err != nil || size == 0 || size >= uint32(len(final)) ||
		!strings.EqualFold(strings.TrimPrefix(windows.UTF16ToString(final[:size]), `\\?\`), path) {
		return "", fmt.Errorf("VPN_IMAGE_UNAVAILABLE")
	}
	v := fileVersion{info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow, info.FileSizeHigh, info.FileSizeLow, basic.modified, basic.changed}
	key := strings.ToLower(path)
	if item, ok := o.cache[key]; ok && item.version == v {
		return item.digest, nil
	}
	identity, err := (appfirewall.WindowsExecutor{}).Inspect(ctx, path)
	if err != nil {
		return "", err
	}
	if len(o.cache) >= 512 {
		clear(o.cache)
	}
	if o.cache == nil {
		o.cache = make(map[string]fingerprint)
	}
	o.cache[key] = fingerprint{v, identity.SHA256}
	return identity.SHA256, nil
}

func (o *Owners) Lookup(ctx context.Context, flow Flow) (Owner, error) {
	pid, err := ownerPID(flow)
	if err != nil {
		return Owner{}, err
	}
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return Owner{}, err
	}
	defer windows.CloseHandle(process)
	path := make([]uint16, 32768)
	size := uint32(len(path))
	if err := windows.QueryFullProcessImageName(process, 0, &path[0], &size); err != nil {
		return Owner{}, err
	}
	name := filepath.Clean(windows.UTF16ToString(path[:size]))
	hash, err := o.Fingerprint(ctx, name)
	if err != nil {
		return Owner{}, err
	}
	current, err := ownerPID(flow)
	if err != nil || current != pid {
		return Owner{}, fmt.Errorf("VPN_OWNER_UNAVAILABLE")
	}
	return Owner{Path: name, PID: pid, SHA256: hash}, nil
}

func ownerPID(flow Flow) (uint32, error) {
	proc, class, stride := tcpOwners, uintptr(5), 24 // TCP_TABLE_OWNER_PID_ALL
	if flow.Protocol == "udp" {
		proc, class, stride = udpOwners, 1, 12 // UDP_TABLE_OWNER_PID
	}
	if err := proc.Find(); err != nil {
		return 0, err
	}
	size := uint32(16 * 1024)
	for tries := 0; tries < 4 && size >= 4 && size <= 8<<20; tries++ {
		b := make([]byte, size)
		rc, _, _ := proc.Call(uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&size)), 0, windows.AF_INET, class, 0)
		if rc == uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
			continue
		}
		if rc != 0 {
			return 0, windows.Errno(rc)
		}
		rows := int(binary.LittleEndian.Uint32(b[:4]))
		if rows > (len(b)-4)/stride {
			break
		}
		return matchOwner(b[4:4+rows*stride], flow, stride)
	}
	return 0, fmt.Errorf("VPN_OWNER_UNAVAILABLE")
}

func matchOwner(table []byte, flow Flow, stride int) (uint32, error) {
	local, remote := flow.Local.Addr().As4(), flow.Remote.Addr().As4()
	var pid uint32
	for len(table) >= stride {
		row := table[:stride]
		table = table[stride:]
		offset := 0
		if stride == 24 {
			// Exclude listeners, closed/deleted endpoints and old TIME_WAIT rows.
			state := binary.LittleEndian.Uint32(row[:4])
			if state < 3 || state >= 11 || [4]byte(row[12:16]) != remote || binary.BigEndian.Uint16(row[16:18]) != flow.Remote.Port() {
				continue
			}
			offset = 4
		}
		address := [4]byte(row[offset : offset+4])
		if (address != local && (stride != 12 || address != [4]byte{})) || binary.BigEndian.Uint16(row[offset+4:offset+6]) != flow.Local.Port() {
			continue
		}
		candidate := binary.LittleEndian.Uint32(row[stride-4:])
		if candidate == 0 || (pid != 0 && pid != candidate) {
			return 0, fmt.Errorf("VPN_OWNER_UNAVAILABLE")
		}
		pid = candidate
	}
	if pid == 0 {
		return 0, fmt.Errorf("VPN_OWNER_UNAVAILABLE")
	}
	return pid, nil
}
