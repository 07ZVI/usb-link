//go:build windows && amd64

package launcher

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"suhang/usbnet/internal/app/connectioninstall"
	"suhang/usbnet/internal/app/ipadncm"
	"suhang/usbnet/internal/dependencies"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// Pinned, unmodified files from the Microsoft-hosted Apple driver package.
var driverFiles = map[string]string{
	"AppleUsb.inf":         "95cab1fbf0e6cd6211a6d14d75041c83c182740c39c21c5d7a4e2430bd8b1e56",
	"appleusb.cat":         "09b243b79396357d982016ad043c6102b7281eca7076e3d6593d23f65bea823d",
	"AppleLowerFilter.sys": "61c6533dadad5c47bdcf996297e69501092ffb0d1f1dcc2ac6df92e6043d5b43",
	"AppleKmdfFilter.sys":  "e044b74ff494725d56b292ace8d558e315ae406085ee3695d859ad97254897fa",
	"AppleUsbFilter.dll":   "84536890ac36f4fbcaeaef44ee38eb73123093e9253d07a6906f918b8b974ae8",
}

type DriverPreparation struct {
	Version                 string           `json:"bundled_driver_version"`
	Before                  ipadncm.Snapshot `json:"before"`
	AlreadyBound            bool             `json:"official_composite_binding_present"`
	Consent                 bool             `json:"repair_consent"`
	HashesVerified          bool             `json:"all_driver_file_hashes_verified"`
	CatalogVerified         bool             `json:"windows_catalog_signature_verified"`
	DriverStoreVerified     bool             `json:"windows_driver_store_verified"`
	Attempted               bool             `json:"pnputil_registration_attempted"`
	Exit                    *int             `json:"pnputil_exit_code,omitempty"`
	RebootRequired          bool             `json:"reboot_required"`
	ServiceBefore           uint32           `json:"apple_service_state_before"`
	ServiceAfter            uint32           `json:"apple_service_state_after"`
	ServiceStartAttempted   bool             `json:"apple_service_start_attempted"`
	NetworkOnlyStopVerified bool             `json:"expected_network_only_service_stop_verified"`
	Error                   string           `json:"error,omitempty"`
}

func serviceState() uint32 {
	m, e := mgr.Connect()
	if e != nil {
		return 0
	}
	defer m.Disconnect()
	s, e := m.OpenService("Apple Mobile Device Service")
	if e != nil {
		return 0
	}
	defer s.Close()
	state, e := s.Query()
	if e != nil {
		return 0
	}
	return uint32(state.State)
}
func ensureService(d *DriverPreparation) bool {
	m, e := mgr.Connect()
	if e != nil {
		return false
	}
	defer m.Disconnect()
	s, e := m.OpenService("Apple Mobile Device Service")
	if e != nil {
		return false
	}
	defer s.Close()
	state, e := s.Query()
	if e != nil {
		return false
	}
	if state.State == svc.Stopped {
		d.ServiceStartAttempted = true
		if e = s.Start(); e != nil {
			return false
		}
	} else if state.State != svc.Running && state.State != svc.StartPending {
		return false
	}
	end := time.Now().Add(10 * time.Second)
	for time.Now().Before(end) {
		state, e = s.Query()
		if e != nil {
			return false
		}
		if state.State == svc.Running {
			return true
		}
		if state.State != svc.StartPending {
			return false
		}
		time.Sleep(200 * time.Millisecond)
	}
	return false
}
func verifyCatalog(path, system string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	script := `$ErrorActionPreference='Stop'; $s=Get-AuthenticodeSignature -LiteralPath $env:SUHANG_APPLE_CAT_PATH; if ($s.Status -eq 'Valid' -and $s.SignerCertificate.Subject -match '(^|,\s*)CN=Microsoft Windows Hardware Compatibility Publisher(,|$)' -and $s.SignerCertificate.Subject -match '(^|,\s*)O=Microsoft Corporation(,|$)') { Write-Output 'VALID_DRIVER_CATALOG'; exit 0 }; exit 2`
	c := exec.CommandContext(ctx, filepath.Join(system, "WindowsPowerShell", "v1.0", "powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", script)
	for _, v := range os.Environ() {
		if !strings.HasPrefix(strings.ToUpper(v), "SUHANG_APPLE_CAT_PATH=") {
			c.Env = append(c.Env, v)
		}
	}
	c.Env = append(c.Env, "SUHANG_APPLE_CAT_PATH="+path)
	b, e := c.Output()
	return e == nil && strings.TrimSpace(string(b)) == "VALID_DRIVER_CATALOG"
}

func prepareIPadMediaDriver(r *Result, system string) bool {
	ctx := ctxForInstall()
	before, verify, waitForBinding := ipadncm.IPadMediaDriverPreparation(ctx)
	if verify == nil {
		return false
	}
	d := DriverPreparation{Version: "486.0.0.0", Before: before}
	r.USBDriver = &d
	defer func() { r.Error = d.Error; r.RebootRequired = d.RebootRequired }()
	if !verify() {
		d.Error = "DRIVER_CURRENT_USB_AUTHORIZATION_LOST"
		return false
	}
	d.Consent, _ = ipadncm.NativePanelWithContext(ctx, "準備 iPad USB 驅動", "Windows 目前將這台 iPad 辨識為媒體裝置。允許 USB Link 核驗並安裝支援這台設備的官方 Apple USB 驅動嗎？\n\n安裝可能暫時中斷 USB。Windows 如需重新啟動會顯示提示。", "安裝官方 USB 驅動", nil)
	if !d.Consent {
		d.Error = "OFFICIAL_DRIVER_REPAIR_DECLINED"
		return false
	}
	prepareCtx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	source, err := dependencies.Ensure(prepareCtx, "apple-driver")
	if err != nil {
		d.Error = err.Error()
		return false
	}
	registerAppleUSBDriver(prepareCtx, system, source, &d, verify)
	if d.RebootRequired {
		d.Error = "REBOOT_REQUIRED_BEFORE_RETEST"
	} else if d.Error == "" {
		d.Error = waitForBinding()
	}
	return d.Error == ""
}
func prepareDriver(system string) (d DriverPreparation) {
	d.Version = "486.0.0.0"
	d.ServiceBefore = serviceState()
	defer func() { d.ServiceAfter = serviceState() }()
	d.Before = ipadncm.Inspect()
	if d.Before.Error != "" || len(d.Before.Devices) != 1 || d.Before.Devices[0].PID != "12AB" {
		d.Error = "NEED_ONLY_TARGET_05AC_12AB_CONNECTED"
		return
	}
	d.AlreadyBound = ipadncm.IPadOfficialDriverBound(d.Before)
	// The USB filter and exact root, not AMDS runtime state, are prerequisites.
	// Full installed hash/native-root admission follows in the no-session path.
	if d.AlreadyBound {
		return
	}
	ctx, cancel := context.WithTimeout(ctxForInstall(), 15*time.Minute)
	defer cancel()
	waitForBinding := ipadncm.IPadDriverBindingReadback(ctx, d.Before)
	if waitForBinding == nil {
		d.Error = "DRIVER_CURRENT_USB_AUTHORIZATION_LOST"
		return
	}
	d.Consent = dialog("是否補齊／註冊蘋果官方 USB 驅動並在需要時啟動蘋果通信服務？\n\n這份未修改的 Apple USB 486.0.0.0 驅動來自微軟 Windows Update，明確支援目前的 05AC:12AB。\n\n它使用 Windows 內建的 USB 組合裝置與 WinUSB 驅動，也包含蘋果官方的 AppleLowerFilter、AppleKmdfFilter 及 AppleUsbFilter 元件。這些是蘋果官方驅動，不是 USB Link 自製驅動。\n\n會先核對全部檔案與微軟驅動目錄簽名，再由 Windows 安裝。可能短暫中斷 USB；不強制覆蓋較高優先級的驅動，不改安全設定、不自動重啟。請只連接這一台 iPad。", 0x4|0x20|0x100) == 6
	if !d.Consent {
		d.Error = "OFFICIAL_DRIVER_REPAIR_DECLINED"
		return
	}
	source, err := dependencies.Ensure(ctx, "apple-driver")
	if err != nil {
		d.Error = err.Error()
		return
	}
	registerAppleUSBDriver(ctx, system, source, &d, func() bool { return !coreProcessMode || applicationConsent() })
	if d.Error != "" || d.RebootRequired {
		return
	}
	if !ensureService(&d) {
		d.Error = "APPLE_COMMUNICATION_SERVICE_NOT_RUNNING"
		return
	}
	d.Error = waitForBinding()
	return
}

// A nil authorization callback stages the selected package in the Windows
// driver store. Device rebinding requires the caller's fresh USB authorization.
func registerAppleUSBDriver(ctx context.Context, system, source string, d *DriverPreparation, authorizeBinding func() bool) {
	dir, err := privateStage()
	if err != nil {
		d.Error = "PRIVATE_STAGING_FAILED"
		return
	}
	defer os.RemoveAll(dir)
	for name, hash := range driverFiles {
		path := filepath.Join(source, name)
		if err = connectioninstall.VerifyDependencyPath(path); err != nil {
			d.Error = "OFFICIAL_DRIVER_FILE_UNVERIFIED"
			return
		}
		b, err := os.ReadFile(path)
		if err != nil || fmt.Sprintf("%x", sha256.Sum256(b)) != hash {
			d.Error = "OFFICIAL_DRIVER_FILE_MISSING_OR_HASH_MISMATCH"
			return
		}
		if err = os.WriteFile(filepath.Join(dir, name), b, 0600); err != nil {
			d.Error = "DRIVER_STAGING_FAILED"
			return
		}
	}
	d.HashesVerified = true
	if !verifyCatalog(filepath.Join(dir, "appleusb.cat"), system) {
		d.Error = "WINDOWS_DRIVER_CATALOG_NOT_VERIFIED"
		return
	}
	d.CatalogVerified = true
	inf := filepath.Join(dir, "AppleUsb.inf")
	if authorizeBinding == nil {
		if err = ctx.Err(); err != nil {
			d.Error = err.Error()
			return
		}
		if err = stageAppleDriverPackage(inf); err != nil {
			if errors.Is(err, windows.ERROR_SUCCESS_REBOOT_REQUIRED) || errors.Is(err, windows.ERROR_SUCCESS_REBOOT_INITIATED) {
				d.RebootRequired = true
			} else {
				d.Error = err.Error()
			}
			return
		}
		d.DriverStoreVerified = true
		return
	}
	if !authorizeBinding() {
		d.Error = "DRIVER_CURRENT_USB_AUTHORIZATION_LOST"
		return
	}
	if err = ctx.Err(); err != nil {
		d.Error = err.Error()
		return
	}
	// PnPUtil verifies package membership. Allow its transaction to finish.
	c := exec.Command(filepath.Join(system, "pnputil.exe"), "/add-driver", inf, "/install")
	d.Attempted = true
	err = c.Run()
	if c.ProcessState == nil {
		d.Error = "PNPUTIL_LAUNCH_FAILED"
		return
	}
	exit := c.ProcessState.ExitCode()
	d.Exit = &exit
	if exit == 3010 || exit == 1641 {
		d.RebootRequired = true
		return
	}
	if exit == 259 {
		d.Error = "OFFICIAL_DRIVER_NOT_SELECTED"
		return
	}
	if err != nil || exit != 0 {
		d.Error = "OFFICIAL_DRIVER_REGISTRATION_FAILED"
	}
}
