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
	proc, class, stride4, stride6 := tcpOwners, uintptr(5), tcp4RowStride, tcp6RowStride // TCP_TABLE_OWNER_PID_ALL
	if flow.Protocol == "udp" {
		proc, class, stride4, stride6 = udpOwners, 1, udp4RowStride, udp6RowStride // UDP_TABLE_OWNER_PID
	}
	if err := proc.Find(); err != nil {
		return 0, err
	}
	pid4, err := queryOwnerTable(proc, windows.AF_INET, class, stride4, flow, matchOwnerV4)
	if err != nil {
		return 0, err
	}
	// Only fall back to AF_INET6 when no AF_INET owner was found: UDP
	// AF_INET6 sockets default to IPV6_V6ONLY=1 and can bind [::]:port
	// independently of AF_INET, and an active IPv4 TCP 4-tuple cannot belong
	// to a different dual-stack AF_INET6 socket simultaneously.
	if pid4 != 0 {
		return pid4, nil
	}
	pid6, err := queryOwnerTable(proc, windows.AF_INET6, class, stride6, flow, matchOwnerV6)
	if err != nil {
		if err == windows.ERROR_NOT_SUPPORTED || err == windows.WSAEAFNOSUPPORT || err == windows.ERROR_NOT_FOUND || err == windows.ERROR_NO_DATA {
			pid6 = 0
		} else {
			return 0, err
		}
	}
	pid := pid4
	if pid6 != 0 {
		pid, err = mergeOwnerCandidate(pid, pid6)
		if err != nil {
			return 0, err
		}
	}
	if pid == 0 {
		return 0, fmt.Errorf("VPN_OWNER_UNAVAILABLE")
	}
	return pid, nil
}

func queryOwnerTable(proc *windows.LazyProc, family uintptr, class uintptr, stride int, flow Flow, match func([]byte, Flow, int) (uint32, error)) (uint32, error) {
	size := uint32(16 * 1024)
	for tries := 0; tries < 4 && size >= 4 && size <= 8<<20; tries++ {
		b := make([]byte, size)
		rc, _, _ := proc.Call(uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&size)), 0, family, class, 0)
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
		return match(b[4:4+rows*stride], flow, stride)
	}
	return 0, fmt.Errorf("VPN_OWNER_UNAVAILABLE")
}
