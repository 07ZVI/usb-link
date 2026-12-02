//go:build windows && amd64

package ipadncm

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"suhang/usbnet/internal/platform/windows/machinepaths"
)

const connectionLastStatusFile = "last-status.txt"
const connectionLastStatusMaxBytes = 8192

var connectionStatusLog = struct {
	sync.Mutex
	lastKey   map[string]string
	lastBody  []byte
	wakeOnce  sync.Once
	wakeCh    chan struct{}
}{
	lastKey: make(map[string]string),
}

func init() {
	observeConnectionStateLog = recordConnectionStateTransition
}

func latestCompactNativeStart() *compactNativeStartEvidence {
	startupReadinessHistory.Lock()
	defer startupReadinessHistory.Unlock()
	if len(startupReadinessHistory.recent) == 0 {
		return nil
	}
	return compactNativeStart(startupReadinessHistory.recent[len(startupReadinessHistory.recent)-1])
}

func connectionStateDigest(r ApplicationResult) string {
	switch r.DeviceKind {
	case "iPad":
		ns := latestCompactNativeStart()
		fastPath, adapters, oper, media, adapterErr := "", 0, uint32(0), uint32(0), ""
		if ns != nil {
			fastPath = ns.FastPathReason
			adapters = ns.ConfiguredProof.AdapterCount
			oper = ns.ConfiguredProof.AdapterOperStatus
			media = ns.ConfiguredProof.AdapterMediaState
			adapterErr = ns.ConfiguredProof.AdapterError
		}
		return fmt.Sprintf("status=%s err=%q ip=%s speed=%q dhcp=%t/%d peer=%t http=%t tcp=%t retry=%d fp=%s adapters=%d oper=%d media=%d aerr=%q",
			r.Status, r.Error, r.ProposedIPadIPv4, r.USBSpeed, r.DHCPStarted, r.DHCPACKs,
			r.PeerIPv4NeighborVerified, r.HTTPVerified, r.SunshineClientTCPObserved,
			r.AutoRetryAttempt, fastPath, adapters, oper, media, adapterErr)
	case "Mac":
		return fmt.Sprintf("status=%s err=%q prep_err=%q svc_err=%q speed=%q speed_err=%q dhcp=%t/%d peer=%t tcp=%t retry=%d mtu_warn=%q",
			r.Status, r.Error, r.RuntimePreparationError, r.ServicesError, r.USBSpeed, r.USBSpeedError,
			r.ServicesReady, r.MacDHCPACKs, r.MacPeerResolved, r.MacSunshineTCPObserved,
			r.AutoRetryAttempt, r.MacPathMTUWarning)
	default:
		return ""
	}
}

func recordConnectionStateTransition(r ApplicationResult) {
	if r.DeviceKind != "iPad" && r.DeviceKind != "Mac" {
		return
	}
	digest := connectionStateDigest(r)
	if digest == "" {
		return
	}
	connectionStatusLog.Lock()
	changed := connectionStatusLog.lastKey[r.DeviceKind] != digest
	if changed {
		connectionStatusLog.lastKey[r.DeviceKind] = digest
	}
	connectionStatusLog.Unlock()
	if !changed {
		return
	}
	if r.DeviceKind == "iPad" {
		log.Printf("IPAD_STATE %s", digest)
	} else {
		log.Printf("MAC_STATE %s", digest)
	}
	scheduleConnectionLastStatusFlush()
}

func scheduleConnectionLastStatusFlush() {
	if !machinepaths.StoreOpened() {
		return
	}
	connectionStatusLog.wakeOnce.Do(func() {
		connectionStatusLog.wakeCh = make(chan struct{}, 1)
		go connectionLastStatusLoop()
	})
	select {
	case connectionStatusLog.wakeCh <- struct{}{}:
	default:
	}
}

func connectionLastStatusLoop() {
	for range connectionStatusLog.wakeCh {
		writeConnectionLastStatus()
	}
}

func formatConnectionLastStatusBody() string {
	var b strings.Builder
	for _, r := range deviceDisplaySnapshots() {
		if r.DeviceKind == "Mac" {
			fmt.Fprintf(&b, "[Mac USB]\r\nState: %s\r\nError: %s\r\nPrepError: %s\r\nServicesError: %s\r\nUSBSpeed: %s\r\nDHCPACKs: %d  PeerResolved: %t  SunshineTCP: %t\r\n\r\n",
				r.Status, r.Error, r.RuntimePreparationError, r.ServicesError, r.USBSpeed,
				r.MacDHCPACKs, r.MacPeerResolved, r.MacSunshineTCPObserved)
		} else if r.DeviceKind == "iPad" {
			fmt.Fprintf(&b, "[iPad USB]\r\nState: %s\r\nError: %s\r\nCandidateIP: %s\r\nUSBSpeed: %s\r\nDHCPStarted: %t  DHCPACKs: %d  PeerVerified: %t  HTTPVerified: %t  SunshineTCP: %t\r\n\r\n",
				r.Status, r.Error, r.ProposedIPadIPv4, r.USBSpeed,
				r.DHCPStarted, r.DHCPACKs, r.PeerIPv4NeighborVerified, r.HTTPVerified, r.SunshineClientTCPObserved)
		}
	}
	ev := CompactConnectionEvidence()
	fmt.Fprintf(&b, "[iPad Diagnostics]\r\nAttempts: %d  AutoRetries: %d  ManualRetries: %d\r\n", ev.Attempts, ev.AutomaticRetries, ev.ManualRetries)
	if ev.GroupingReceipt != nil {
		fmt.Fprintf(&b, "GroupingReceipt: lookup=%s reuse=%s configured=%s pending=%s\r\n",
			ev.GroupingReceipt.LookupResult, ev.GroupingReceipt.ReuseResult, ev.GroupingReceipt.ConfiguredRead, ev.GroupingReceipt.PendingRead)
	}
	if ev.NativeStart != nil {
		ns := ev.NativeStart
		p := ns.ConfiguredProof
		fmt.Fprintf(&b, "NativeStart: status=%s exit=%s fast_path=%s controls=%d started=%d failed=%d orphan_data=%d\r\n",
			ns.Status, ns.ExitReason, ns.FastPathReason, ns.Controls, ns.StartedControls, ns.FailedControls, ns.OrphanData)
		fmt.Fprintf(&b, "ConfiguredProof: valid=%t owned=%t same_root=%t root_ok=%t topo_ok=%t mapping=%t adapters=%d oper=%d media=%d adapter_err=%s\r\n",
			p.ReceiptValid, p.RegistryOwned, p.SameUSBRoot, p.RootHealthy, p.ControlTopology, p.MappingVerified,
			p.AdapterCount, p.AdapterOperStatus, p.AdapterMediaState, p.AdapterError)
	}
	if iso, err := json.Marshal(DefaultNetworkIsolationDiagnostics()); err == nil {
		fmt.Fprintf(&b, "Isolation: %s\r\n", iso)
	}
	return b.String()
}

func formatConnectionLastStatus(now time.Time, stateBody string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "USB Link Status Summary\r\nVersion: %s\r\nUpdated (UTC): %s\r\n\r\n%s", productVersion, now.UTC().Format(time.RFC3339), stateBody)
	data := []byte(b.String())
	if len(data) > connectionLastStatusMaxBytes {
		data = data[:connectionLastStatusMaxBytes]
	}
	return data
}

func writeConnectionLastStatus() {
	logs, err := machinepaths.LogsFolder()
	if err != nil {
		return
	}
	dir := logs.Active()
	attrs, err := windows.GetFileAttributes(windows.StringToUTF16Ptr(dir))
	if err != nil || attrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0 || attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return
	}
	stateBody := formatConnectionLastStatusBody()
	stateBytes := []byte(stateBody)
	connectionStatusLog.Lock()
	same := bytes.Equal(connectionStatusLog.lastBody, stateBytes)
	connectionStatusLog.Unlock()
	if same {
		return
	}
	body := formatConnectionLastStatus(time.Now(), stateBody)
	target := filepath.Join(dir, connectionLastStatusFile)
	if tAttrs, tErr := windows.GetFileAttributes(windows.StringToUTF16Ptr(target)); tErr == nil && tAttrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return
	}
	tmp, err := os.CreateTemp(dir, "last-status-*.tmp")
	if err != nil {
		return
	}
	tmpPath := tmp.Name()
	_, wErr := tmp.Write(body)
	cErr := tmp.Close()
	if wErr != nil || cErr != nil {
		_ = os.Remove(tmpPath)
		return
	}
	from, _ := windows.UTF16PtrFromString(tmpPath)
	to, _ := windows.UTF16PtrFromString(target)
	if windows.MoveFileEx(from, to, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH) != nil {
		_ = os.Remove(tmpPath)
		return
	}
	connectionStatusLog.Lock()
	connectionStatusLog.lastBody = append(connectionStatusLog.lastBody[:0], stateBytes...)
	connectionStatusLog.Unlock()
}
