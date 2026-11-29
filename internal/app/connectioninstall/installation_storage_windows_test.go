//go:build windows && amd64

package connectioninstall

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// Exercises actual Windows ACL inheritance, no-replace publication, protected
// journal readback and cleanup in a temporary tree; never touches product SCM,
// registry, Program Files, installed data or network settings.
func TestNativeInstallationStorageContract(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("requires elevated Windows test runner for administrator-owned ACLs")
	}
	root, err := protectedRootAt(filepath.Join(t.TempDir(), "storage"), true)
	if err != nil {
		t.Fatal(err)
	}
	self := filepath.Join(root, "source.exe")
	content := bytes.Repeat([]byte("publisher source"), 256)
	if err := os.WriteFile(self, content, 0600); err != nil {
		t.Fatal(err)
	}
	archive := indexedDesktopZip(t, installationDesktopFixture(), nil)
	next := Receipt{ProductID, "0.10.10", testFileSum(content)}
	inv, err := plannedInstallationInventory(next, bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		t.Fatal(err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	transaction := InstallationTransaction{Schema: 1, Product: ProductID, OwnerSID: user.User.Sid.String(), Phase: InstallStaged, Next: next, NextFiles: inv}
	candidate := filepath.Join(root, "Candidate")
	app := filepath.Join(root, "App")
	journal := filepath.Join(root, "transaction.json")
	if err := writeInstallationJSON(journal, transaction); err != nil {
		t.Fatal(err)
	}
	raw, err := coreProtectedReadBounded(journal, false, true, 32768)
	if err != nil {
		t.Fatal(err)
	}
	var observed InstallationTransaction
	if json.Unmarshal(raw, &observed) != nil || observed.Next != next {
		t.Fatal("journal identity did not round trip")
	}
	for i := 0; i < 2; i++ {
		if err := stageInstallationPayload(installationReleaseFiles, candidate, transaction, self, bytes.NewReader(archive), int64(len(archive)), noReparse); err != nil {
			t.Fatalf("stage/resume: %v", err)
		}
	}
	if err := copyReleaseFiles(candidate, app, inv); err != nil {
		t.Fatal(err)
	}
	if err := verifyReleaseFiles(app, inv, false); err != nil {
		t.Fatal(err)
	}
	transaction.Phase = InstallComplete
	// A crash in an older installer can leave a partial write at its fixed
	// temporary name. The current writer must advance without touching it.
	legacyPartial := []byte(`{"schema":1,"phase":"restor`)
	if err := os.WriteFile(journal+".tmp", legacyPartial, 0600); err != nil {
		t.Fatal(err)
	}
	if err := writeInstallationJSON(journal, transaction); err != nil {
		t.Fatal(err)
	}
	raw, err = coreProtectedReadBounded(journal, false, true, 32768)
	if err != nil || json.Unmarshal(raw, &observed) != nil || observed.Phase != InstallComplete {
		t.Fatalf("interrupted writer blocked publication: phase=%s, err=%v", observed.Phase, err)
	}
	if raw, err = os.ReadFile(journal + ".tmp"); err != nil || !bytes.Equal(raw, legacyPartial) {
		t.Fatalf("legacy partial was changed: %q (%v)", raw, err)
	}
	if err := removeReleaseFiles(candidate, inv); err != nil {
		t.Fatal(err)
	}
	if err := removeReleaseFiles(app, inv); err != nil {
		t.Fatal(err)
	}
}

func TestNativeTransitionPublicationNeverReplacesExistingRecord(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("requires elevated Windows test runner for administrator-owned ACLs")
	}
	root, err := protectedRootAt(filepath.Join(t.TempDir(), "storage"), true)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, coreTransitionFile)
	before := []byte(`{"transition":1}`)
	if err := publishProtectedRecord(path, before, false); err != nil {
		t.Fatal(err)
	}
	if err := publishProtectedRecord(path, []byte(`{"transition":2}`), false); err == nil {
		t.Fatal("replaced existing transition")
	}
	if raw, err := coreProtectedRead(path, false, true); err != nil || !bytes.Equal(raw, before) {
		t.Fatalf("existing transition changed: %q (%v)", raw, err)
	}
	if files, err := filepath.Glob(filepath.Join(root, ".usb-link-record-*.tmp")); err != nil || len(files) != 0 {
		t.Fatalf("ordinary failure left a new staging file: %v (%v)", files, err)
	}
}

func TestNativeProtectedRootFirstCreationCanRetryAfterAbandonedStaging(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("requires elevated Windows test runner for administrator-owned ACLs")
	}
	parent := t.TempDir()
	leftover := filepath.Join(parent, ".usb-link-directory-abandoned.tmp")
	if err := os.Mkdir(leftover, 0700); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(parent, "fresh")
	const workers = 4
	results := make(chan error, workers)
	for range workers {
		go func() {
			path, err := protectedRootAt(root, true)
			if err == nil && path != root {
				err = os.ErrInvalid
			}
			results <- err
		}()
	}
	for range workers {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	if b, err := coreProtectedRead(filepath.Join(root, productMarkerName), false, true); err != nil || string(b) != ProductID {
		t.Fatalf("the published root lacked a complete protected marker: %q (%v)", b, err)
	}
	if _, err := os.Stat(leftover); err != nil {
		t.Fatalf("an abandoned sibling outside our attempt was touched: %v", err)
	}
	foreign := filepath.Join(parent, "unclaimed")
	if err := publishProtectedRoot(foreign); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(foreign, productMarkerName)
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	if _, err := protectedRootAt(foreign, true); err == nil {
		t.Fatal("an existing directory with matching permissions but no marker was adopted")
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("unexpected marker on existing directory: %v", err)
	}
}

func TestNativeUninstalledRootCanBeRecreatedAfterInterruptedCleanup(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("requires elevated Windows test runner for administrator-owned ACLs")
	}
	root := filepath.Join(t.TempDir(), "install")
	if _, err := protectedRootAt(root, true); err != nil {
		t.Fatal(err)
	}
	unknown := filepath.Join(root, "keep.txt")
	if err := os.WriteFile(unknown, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := removeUninstalledRoot(root); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(unknown); err != nil || string(b) != "keep" {
		t.Fatalf("unknown file was changed: %q (%v)", b, err)
	}
	if err := os.Remove(unknown); err != nil {
		t.Fatal(err)
	}
	retired, err := detachEmptyInstallRoot(root)
	if err != nil || retired == "" {
		t.Fatalf("detach install directory: %q (%v)", retired, err)
	}
	// Stop before deleting the old marker to model a killed uninstaller.
	if _, err := protectedRootAt(retired, false); err != nil {
		t.Fatal(err)
	}
	if _, err := protectedRootAt(root, true); err != nil {
		t.Fatalf("could not recreate the install directory: %v", err)
	}
	if err := removeUninstalledRoot(root); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(root); !os.IsNotExist(err) {
		t.Fatalf("normally uninstalled root still exists: %v", err)
	}
}
