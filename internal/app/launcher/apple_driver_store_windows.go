//go:build windows && amd64

package launcher

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Stage via Windows SetupAPI and read back the package via its published INF.
// SetupCopyOEMInf also returns the assigned INF when the package already exists.
func stageAppleDriverPackage(inf string) error {
	const (
		sourceMediaPath = 1   // SPOST_PATH
		copyNoOverwrite = 0x8 // SP_COPY_NOOVERWRITE
	)
	source, err := windows.UTF16PtrFromString(inf)
	if err != nil {
		return err
	}
	var published, stored [windows.MAX_PATH]uint16
	setupAPI := windows.NewLazySystemDLL("setupapi.dll")
	copyINF := setupAPI.NewProc("SetupCopyOEMInfW")
	locateINF := setupAPI.NewProc("SetupGetInfDriverStoreLocationW")
	if err = copyINF.Find(); err != nil {
		return err
	}
	if err = locateINF.Find(); err != nil {
		return err
	}
	ok, _, callErr := copyINF.Call(uintptr(unsafe.Pointer(source)), 0, sourceMediaPath, copyNoOverwrite, uintptr(unsafe.Pointer(&published[0])), uintptr(len(published)), 0, 0)
	if ok == 0 && !errors.Is(callErr, windows.ERROR_FILE_EXISTS) {
		return fmt.Errorf("OFFICIAL_DRIVER_REGISTRATION_FAILED: %w", callErr)
	}
	if !filepath.IsAbs(windows.UTF16ToString(published[:])) {
		return errors.New("OFFICIAL_DRIVER_PUBLISHED_INF_UNAVAILABLE")
	}
	ok, _, callErr = locateINF.Call(uintptr(unsafe.Pointer(&published[0])), 0, 0, uintptr(unsafe.Pointer(&stored[0])), uintptr(len(stored)), 0)
	if ok == 0 {
		return fmt.Errorf("OFFICIAL_DRIVER_STORE_UNAVAILABLE: %w", callErr)
	}
	path := windows.UTF16ToString(stored[:])
	if !filepath.IsAbs(path) || !strings.EqualFold(filepath.Base(path), filepath.Base(inf)) {
		return errors.New("OFFICIAL_DRIVER_STORE_INF_CHANGED")
	}
	for name, want := range driverFiles {
		data, err := os.ReadFile(filepath.Join(filepath.Dir(path), name))
		if err != nil || fmt.Sprintf("%x", sha256.Sum256(data)) != want {
			return fmt.Errorf("OFFICIAL_DRIVER_STORE_FILE_UNVERIFIED: %s", name)
		}
	}
	return nil
}
