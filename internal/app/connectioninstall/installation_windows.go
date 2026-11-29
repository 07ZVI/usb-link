//go:build windows && amd64

package connectioninstall

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
	"suhang/usbnet/internal/diagnostics/coreterm"
	"suhang/usbnet/internal/platform/windows/machinepaths"
	"suhang/usbnet/internal/transport/ipadsession"
)

const installationReadyName = "installation-ready.json"

type installationReady struct {
	Product, SHA256 string
	PID             uint32
	Creation        uint64
}
type nativeInstallation struct{ app, candidate, previous, state string }

func installationPaths() (*nativeInstallation, error) {
	root, e := protectedRoot(true)
	if e != nil {
		return nil, e
	}
	updates, e := installationUpdatesDirectory()
	if e != nil {
		return nil, e
	}
	state, e := StateDirectory()
	if e != nil {
		return nil, e
	}
	return &nativeInstallation{filepath.Join(root, CurrentApplicationDirectory), filepath.Join(updates, "Candidate"), filepath.Join(updates, "Previous"), state}, nil
}

// The setup runs from its original download/USB location and exits after the
// transaction. No permanent copy of the setup is placed inside Program Files.
func InstallRelease(ctx context.Context, version string, archive io.ReaderAt, size int64, cleanupOnly bool) (path string, result error) {
	token := windows.GetCurrentProcessToken()
	u, e := token.GetTokenUser()
	session, se := shareTokenDWORD(token, windows.TokenSessionId)
	if e != nil || se != nil || !token.IsElevated() || session == 0 || !versionPattern.MatchString(version) {
		return "", fmt.Errorf("INSTALL_INTERACTIVE_ADMIN_REQUIRED")
	}
	release, e := acquireUpgradeJobMutex(`Global\USBLinkInstallation-v1`, 5000)
	if e != nil {
		return "", e
	}
	defer func() { result = errors.Join(result, release()) }()
	// Keep the SCM lease across publication and acceptance. Nested service calls
	// stay on this same OS thread; other launchers cannot start the backup image.
	unlock, e := coreLifecycleLock()
	if e != nil {
		return "", e
	}
	defer func() { result = errors.Join(result, unlock()) }()
	// Component preparation can take minutes after the wizard's first
	// preflight. Recheck under the same lease used to schedule uninstall
	// deletions, before creating paths or entering any repair/resume branch.
	if e = pendingInstallationRemoval(); e != nil {
		return "", e
	}
	if !cleanupOnly {
		RepairProtectedStores()
	}
	if e := ValidateInstallationPayload(version, archive, size); e != nil {
		return "", e
	}
	self, e := os.Executable()
	if e != nil {
		return "", e
	}
	sum, e := fileHash(self)
	if e != nil {
		return "", e
	}
	next := Receipt{ProductID, version, sum}
	t, present, e := readInstallationTransaction()
	if e != nil {
		return "", e
	}
	if cleanupOnly && (!present || !acceptedCleanupMatches(t, next, u.User.Sid.String())) {
		return "", fmt.Errorf("INSTALL_CLEANUP_CHANGED_RETRY_SETUP: 安装状态已变更，请重新运行安装向导。")
	}
	ops, e := installationPaths()
	if e != nil {
		return "", e
	}
	if present && t.Phase != InstallComplete && t.Phase != InstallRolledBack {
		rollbackOnly := canFinishInstallationRollback(t, u.User.Sid.String(), version)
		if t.OwnerSID != u.User.Sid.String() || (t.Next != next && !rollbackOnly) {
			return "", fmt.Errorf("INSTALL_PENDING_USE_ORIGINAL_SETUP")
		}
		if !acceptedCleanupPhase(t.Phase) {
			if e = repairOrphanInstallationIntegrations(); e != nil {
				return "", e
			}
		}
		if t.Phase == InstallStaged {
			if e = stageInstallationRelease(ops, t, self, archive, size); e != nil {
				return "", e
			}
		}
		completed, runError := ExecuteInstallation(ctx, t, ops)
		// Deletion-only recovery consumes the old journal/inventory unchanged.
		// Only after durable rolled-back state may this setup start its OWN plan.
		if runError == nil && completed.Phase == InstallRolledBack && (t.Previous == nil || rollbackOnly) {
			t = completed
		} else {
			if runError == nil {
				runError = installationOutcomeError(completed)
			}
			if runError != nil && completed.Phase == InstallStaged && ctx.Err() != nil {
				runError = errors.Join(runError, discardStagedInstallation(ops, t, self, archive, size))
			}
			return filepath.Join(ops.app, BinaryName), runError
		}
	}

	if accepted, repair, err := inspectMissingAcceptedInstallation(version); err != nil {
		return "", err
	} else if repair {
		if err = repairMissingAcceptedInstallation(ops, accepted, self, archive, size); err != nil {
			return "", err
		}
		return filepath.Join(ops.app, BinaryName), ensureCompletedInstallationReady(ctx, ops, accepted)
	}
	if e = PreflightLocalInstallation(); e != nil {
		return "", e
	}
	if e = repairOrphanInstallationIntegrations(); e != nil {
		return "", e
	}
	if e = recoverCoreServiceTransition(); e != nil {
		return "", e
	}
	previous, found, e := readCoreBinding()
	if e != nil {
		return "", e
	}
	if found {
		if e := checkSetupReleaseChoice(previous, u.User.Sid.String(), version, func() (string, error) { return sum, nil }); e != nil {
			return "", e
		}
		want, planError := plannedInstallationInventory(next, archive, size)
		if planError != nil {
			return "", planError
		}
		if previous.SHA256 == sum && strings.EqualFold(filepath.Dir(previous.Executable), ops.app) && verifyReleaseFiles(ops.app, want, false) == nil {
			if present && t.Phase == InstallComplete && t.Next == next {
				return previous.Executable, ensureCompletedInstallationReady(ctx, ops, t)
			}
			// A rollback journal may describe a different failed release. Reinstall
			// through a new transaction so its acceptance proves the requested bytes.
		}
	}
	// Seal the planned inventory before materializing any candidate file. An
	// interrupted staging phase can resume using only this exact setup payload.
	inv, e := plannedInstallationInventory(next, archive, size)
	if e != nil {
		return "", e
	}
	t = InstallationTransaction{Schema: 1, Product: ProductID, OwnerSID: u.User.Sid.String(), Phase: InstallStaged, Next: next, NextFiles: inv}
	if found {
		m, err := mgr.Connect()
		if err != nil {
			return "", err
		}
		service, got, err := ownedCoreService(m)
		if err != nil {
			m.Disconnect()
			return "", err
		}
		config, err := service.Config()
		service.Close()
		m.Disconnect()
		if err != nil || got != previous {
			return "", fmt.Errorf("INSTALL_PREVIOUS_CONFIG_CHANGED")
		}
		t.PreviousStartType = config.StartType
		t.Previous = &previous
		t.PreviousFiles, e = releaseInventory(filepath.Dir(previous.Executable))
		if e != nil {
			return "", e
		}
	}
	startup := StartupTaskObservation{}
	// Candidate isn't materialized yet, so task discovery uses the independently
	// verified previous source. A first install has no startup task by default.
	if found {
		startup, e = ReadStartupTaskState(previous.Executable)
	} else {
		e = nil
	}
	if e != nil {
		return "", e
	}
	t.StartupEnabled = startup.Enabled
	if e = validateInstallationTransaction(t); e != nil {
		return "", e
	}
	if e = ops.Save(t); e != nil {
		return "", e
	}
	if e = stageInstallationRelease(ops, t, self, archive, size); e != nil {
		return "", e
	}
	completed, runError := ExecuteInstallation(ctx, t, ops)
	if runError == nil {
		runError = installationOutcomeError(completed)
	}
	if runError != nil && completed.Phase == InstallStaged && ctx.Err() != nil {
		runError = errors.Join(runError, discardStagedInstallation(ops, t, self, archive, size))
	}
	return filepath.Join(ops.app, BinaryName), runError
}

var installationReleaseFiles = installationFiles{
	protect: func(path string, directory bool) error { _, e := coreProtectedRead(path, directory, false); return e },
	publish: func(from, to string) error {
		return windows.MoveFileEx(windows.StringToUTF16Ptr(from), windows.StringToUTF16Ptr(to), windows.MOVEFILE_WRITE_THROUGH)
	},
}

func releaseInventory(p string) (map[string]string, error) {
	return installationReleaseFiles.inventory(p)
}
func installationFileHash(p string) (string, error) { return installationReleaseFiles.hash(p) }
func copyInstallationFile(a, b, h string) error     { return installationReleaseFiles.copy(a, b, h) }
func writeInstallationContent(p, h string, open func() (io.ReadCloser, error)) error {
	return installationReleaseFiles.write(p, h, open)
}
func cleanInstallationPartials(a, b string, inv map[string]string) error {
	return installationReleaseFiles.cleanPartials(a, b, inv)
}
func copyReleaseFiles(a, b string, inv map[string]string) error {
	return installationReleaseFiles.clone(a, b, inv)
}
func verifyReleaseFiles(p string, inv map[string]string, partial bool) error {
	return installationReleaseFiles.verify(p, inv, partial)
}
func osMkdirRelease(p string) error { return installationReleaseFiles.mkdir(p) }
func removeReleaseFiles(p string, inv map[string]string) error {
	return installationReleaseFiles.remove(p, inv)
}

func writeInstallationJSON(path string, v any) error {
	b, e := json.Marshal(v)
	if e != nil || len(b) > 32768 {
		return fmt.Errorf("INSTALL_RECORD_INVALID")
	}
	_, e = coreProtectedRead(path, false, false)
	if e != nil && !os.IsNotExist(e) && e != windows.ERROR_FILE_NOT_FOUND {
		return e
	}
	return publishProtectedRecord(path, b, e == nil)
}
func (o *nativeInstallation) Save(t InstallationTransaction) error {
	if e := validateInstallationTransaction(t); e != nil {
		return e
	}
	if e := writeInstallationJSON(filepath.Join(o.state, InstallationTransactionName), t); e != nil {
		return e
	}
	phase := t.Phase
	installationProgressPhase.Store(&phase)
	return nil
}
func (o *nativeInstallation) Verify(t InstallationTransaction) error {
	disk, ok, e := readInstallationTransaction()
	if e != nil || !ok || !reflect.DeepEqual(disk, t) {
		return fmt.Errorf("INSTALL_RECORD_CHANGED")
	}
	u, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil || u.User.Sid.String() != t.OwnerSID {
		return fmt.Errorf("INSTALL_OWNER_CHANGED")
	}
	requiresPublished := installationRequiresPublishedCore(t.Phase)
	if transition, pending, err := readCoreTransition(); err != nil {
		return err
	} else if pending {
		if requiresPublished {
			return fmt.Errorf("INSTALL_PUBLISHED_SERVICE_TRANSITION_PENDING")
		}
		allowedSource := func(b CoreServiceBinding) bool {
			if b == (CoreServiceBinding{1, ProductID, t.OwnerSID, filepath.Join(o.app, BinaryName), t.Next.SHA}) {
				return true
			}
			if t.Previous == nil {
				return false
			}
			backup := *t.Previous
			backup.Executable = filepath.Join(o.previous, BinaryName)
			return b == *t.Previous || b == backup
		}
		if !allowedSource(transition.Next) || transition.Previous != nil && !allowedSource(*transition.Previous) {
			return fmt.Errorf("INSTALL_SERVICE_TRANSITION_CHANGED")
		}
		if e = recoverCoreServiceTransition(); e != nil {
			return e
		}
	}
	if t.Phase == InstallStaged || t.Phase == InstallQuiescing {
		if e = verifyReleaseFiles(o.candidate, t.NextFiles, false); e != nil {
			return e
		}
	}
	m, e := mgr.Connect()
	if e != nil {
		return e
	}
	defer m.Disconnect()
	s, b, e := ownedCoreService(m)
	if !requiresPublished && t.Previous == nil && e == windows.ERROR_SERVICE_DOES_NOT_EXIST {
		return nil
	}
	if e != nil {
		return e
	}
	defer s.Close()
	allowed := b == CoreServiceBinding{1, ProductID, t.OwnerSID, filepath.Join(o.app, BinaryName), t.Next.SHA}
	if !requiresPublished && t.Previous != nil {
		prev := *t.Previous
		backup := prev
		backup.Executable = filepath.Join(o.previous, BinaryName)
		allowed = allowed || b == prev || b == backup
	}
	if !allowed {
		return fmt.Errorf("INSTALL_SERVICE_CHANGED")
	}
	return nil
}
func (o *nativeInstallation) Quiesce(ctx context.Context, t InstallationTransaction) error {
	RepairProtectedStores()
	if t.Previous == nil {
		return nil
	}
	if e := ctx.Err(); e != nil {
		return e
	}
	b, e := CurrentCoreBinding()
	if e != nil {
		return e
	}
	backup := *t.Previous
	backup.Executable = filepath.Join(o.previous, BinaryName)
	if b != *t.Previous && b != backup {
		return fmt.Errorf("INSTALL_SERVICE_CHANGED")
	}
	if b == *t.Previous {
		if e = closeInstallationLoginClients(ctx, b, func() error { return StopExpectedCoreService(b) }); e != nil {
			return fmt.Errorf("close_clients: %w", e)
		}
	}
	return StopExpectedCoreService(b)
}

func (o *nativeInstallation) BindPrevious(t InstallationTransaction) error {
	if t.Previous != nil {
		if e := copyReleaseFiles(filepath.Dir(t.Previous.Executable), o.previous, t.PreviousFiles); e != nil {
			return e
		}
		if e := bindCoreService(filepath.Join(o.previous, BinaryName), nil, "", false); e != nil {
			return e
		}
	}
	if t.Previous == nil || filepath.Base(filepath.Dir(t.Previous.Executable)) != CurrentApplicationDirectory {
		if e := migrateInstallationState(o.state); e != nil {
			return e
		}
	}
	return migrateInstallationSecurity(o.state)
}
func migrateInstallationState(state string) error {
	root, e := protectedRoot(false)
	if e != nil {
		return e
	}
	// Repeat each item independently: a crash after copying the binding must
	// not make the remaining preferences disappear on the next attempt.
	binding, present, e := readCoreBinding()
	if e != nil {
		return e
	}
	if present {
		if e = writeInstallationJSON(filepath.Join(state, coreBindingFile), binding); e != nil {
			return e
		}
	}
	source := filepath.Join(root, "connection-preferences.json")
	b, e := coreProtectedReadBounded(source, false, true, 32768)
	if os.IsNotExist(e) || e == windows.ERROR_FILE_NOT_FOUND {
		return nil
	}
	if e != nil {
		return e
	}
	if _, e = ipadsession.ParsePreferences(b); e != nil {
		return e
	}
	return writeInstallationJSON(filepath.Join(state, "connection-preferences.json"), json.RawMessage(b))
}

func (o *nativeInstallation) Publish(t InstallationTransaction) error {
	if e := cleanInstallationPartials(o.candidate, o.app, t.NextFiles); e != nil {
		return e
	}
	// Re-entering publication may find only some old files, no files, or some
	// next files. A mixed/foreign inventory is never silently overwritten.
	if e := verifyReleaseFiles(o.app, t.NextFiles, true); e != nil {
		if t.Previous == nil || !strings.EqualFold(filepath.Dir(t.Previous.Executable), o.app) {
			return e
		}
		deadline := time.Now().Add(20 * time.Second)
		for {
			err := removeReleaseFiles(o.app, t.PreviousFiles)
			if err == nil {
				break
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("INSTALL_FILES_IN_USE: %w", err)
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	return copyReleaseFiles(o.candidate, o.app, t.NextFiles)
}

func (o *nativeInstallation) Start(t InstallationTransaction) error {
	began := time.Now()
	RepairProtectedStores()
	exe := filepath.Join(o.app, BinaryName)
	expected := CoreServiceBinding{1, ProductID, t.OwnerSID, exe, t.Next.SHA}
	if current, err := CurrentCoreBinding(); err != nil || current != expected {
		if e := bindCoreService(exe, nil, "", false); e != nil {
			return fmt.Errorf("bind_service: %w", e)
		}
	}
	if e := SetStartupContext(context.Background(), t.StartupEnabled, exe); e != nil {
		return fmt.Errorf("startup_context: %w", e)
	}
	if e := Register(exe, t.Next.Version); e != nil {
		return fmt.Errorf("register: %w", e)
	}
	if e := UpdateShortcut(exe, false); e != nil {
		return fmt.Errorf("shortcut: %w", e)
	}
	if e := SetCoreAutomatic(t.StartupEnabled); e != nil {
		return fmt.Errorf("set_automatic: %w", e)
	}
	return startEvidence(StartCoreService(), t.Next.Version, began)
}
func (o *nativeInstallation) AwaitAcceptance(ctx context.Context, t InstallationTransaction, resumed bool) error {
	began := time.Now()
	if resumed {
		expected := CoreServiceBinding{1, ProductID, t.OwnerSID, filepath.Join(o.app, BinaryName), t.Next.SHA}
		if current, e := CurrentCoreBinding(); e != nil || current != expected {
			return fmt.Errorf("INSTALL_RESUME_CORE_BINDING_CHANGED")
		}
		status, e := coreServiceExitStatus()
		if e != nil {
			return e
		}
		// A manual-start service is stopped after reboot even if the last
		// installer had already started it. Start only the pinned candidate.
		if status.State == serviceStoppedState {
			if e = StartCoreService(); e != nil {
				return startEvidence(e, t.Next.Version, began)
			}
		}
	}
	return startEvidence(o.awaitAcceptance(ctx, t), t.Next.Version, began.Add(-30*time.Second))
}
func (o *nativeInstallation) awaitAcceptance(ctx context.Context, t InstallationTransaction) error {
	began := time.Now()
	wait, stop := context.WithTimeout(ctx, 90*time.Second)
	defer stop()
	stopped := 0
	for tick := 0; wait.Err() == nil; tick++ {
		b, e := coreProtectedRead(filepath.Join(o.state, installationReadyName), false, true)
		var r installationReady
		if e == nil && json.Unmarshal(b, &r) == nil && r.Product == ProductID && r.SHA256 == t.Next.SHA && installationReadyProcess(r) {
			return nil
		}
		// A core that has already ended cannot accept; fail with its reason
		// instead of waiting out the deadline. Two one-second polls ride out a
		// transition.
		if tick%10 == 9 {
			if exit, run := observeCoreEnd(t.Next.Version, began); coreEndedBeforeAcceptance(exit, run) {
				if stopped++; stopped >= 2 {
					return fmt.Errorf("INSTALL_CORE_INITIALIZATION_NOT_ACCEPTED: %s", acceptanceDiagnosis(exit, run))
				}
			} else {
				stopped = 0
			}
		}
		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case <-wait.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
	exit, run := observeCoreEnd(t.Next.Version, began)
	return fmt.Errorf("INSTALL_CORE_INITIALIZATION_NOT_ACCEPTED: %s: %w", acceptanceDiagnosis(exit, run), wait.Err())
}

// observeCoreEnd reads the SCM state and, if it belongs to this release's run,
// the core's own run record. Either may be absent; both are evidence only.
func observeCoreEnd(version string, began time.Time) (*coreServiceExit, *coreterm.Run) {
	exit, _ := coreServiceExitStatus()
	f, e := machinepaths.RecoveryFolder()
	if e != nil {
		return exit, nil
	}
	for _, dir := range []string{f.New, f.Old} {
		if run, ok := coreterm.Read(dir); ok && ownCoreRun(run, version, began.Add(-5*time.Minute)) {
			return exit, &run
		}
	}
	return exit, nil
}
func (o *nativeInstallation) Cleanup(t InstallationTransaction) error {
	if e := verifyReleaseFiles(o.app, t.NextFiles, false); e != nil {
		return e
	}
	if e := removeReleaseFiles(o.candidate, t.NextFiles); e != nil {
		return e
	}
	if t.Previous != nil {
		if e := removeReleaseFiles(o.previous, t.PreviousFiles); e != nil {
			return e
		}
	}
	if t.Previous != nil {
		root, e := protectedRoot(false)
		if e != nil {
			return e
		}
		path := filepath.Join(root, coreBindingFile)
		if raw, e := coreProtectedRead(path, false, true); e == nil {
			old, err := parseCoreBinding(raw)
			backup := *t.Previous
			backup.Executable = filepath.Join(o.previous, BinaryName)
			if err != nil || old != backup && old != *t.Previous {
				return fmt.Errorf("INSTALL_LEGACY_BINDING_CHANGED")
			}
			if e = os.Remove(path); e != nil {
				return e
			}
		} else if !os.IsNotExist(e) && e != windows.ERROR_FILE_NOT_FOUND {
			return e
		}
	}
	// Legacy files are pruned by the existing dependency-aware cleanup after
	// startup tasks have moved. It never removes referenced or unknown content.
	return nil
}
func (o *nativeInstallation) Restore(t InstallationTransaction) error {
	began := time.Now()
	RepairProtectedStores()
	if e := o.Verify(t); e != nil {
		return fmt.Errorf("restore_verify: %w", e)
	}
	if e := recoverCoreServiceTransition(); e != nil {
		return fmt.Errorf("restore_service_transition: %w", e)
	}
	current, found, e := readCoreBinding()
	if e != nil {
		return fmt.Errorf("restore_read_binding: %w", e)
	}
	if t.Previous == nil {
		exe := filepath.Join(o.app, BinaryName)
		expected := CoreServiceBinding{1, ProductID, t.OwnerSID, exe, t.Next.SHA}
		if found && current != expected {
			return fmt.Errorf("INSTALL_RESTORE_CORE_BINDING_CHANGED")
		}
		if e = cleanInstallationPartials(o.candidate, o.app, t.NextFiles); e != nil {
			return e
		}
		if found {
			// Removal stops a live candidate and also handles an already absent
			// service with its exact binding left by interrupted deletion.
			if e = RemoveExpectedCoreService(current); e != nil {
				return e
			}
		}
		if Verify(exe) == nil {
			if e = removeFailedInstallationIntegrations(exe); e != nil {
				return e
			}
			if e = removeExactRegistration(exe); e != nil {
				return e
			}
		}
		if e = removeReleaseFiles(o.app, t.NextFiles); e != nil {
			return e
		}
		return removeReleaseFiles(o.candidate, t.NextFiles)
	}
	if found {
		if e = StopExpectedCoreService(current); e != nil {
			return fmt.Errorf("restore: %w", e)
		}
	}
	old := *t.Previous
	if err := cleanInstallationPartials(o.candidate, o.app, t.NextFiles); err != nil {
		if err = cleanInstallationPartials(o.previous, o.app, t.PreviousFiles); err != nil {
			return err
		}
	}
	backup := old
	backup.Executable = filepath.Join(o.previous, BinaryName)
	if strings.EqualFold(filepath.Dir(old.Executable), o.app) && verifyReleaseFiles(o.app, t.PreviousFiles, false) != nil {
		// A failed quiesce/bind has not published anything. A partial old App uses
		// the full proven backup; a partial next App is removed by its own inventory.
		if e = verifyReleaseFiles(o.previous, t.PreviousFiles, false); e != nil {
			return e
		}
		if current != backup {
			if e = bindCoreService(backup.Executable, nil, "", false); e != nil {
				return e
			}
		}
		if verifyReleaseFiles(o.app, t.NextFiles, true) == nil {
			e = removeReleaseFiles(o.app, t.NextFiles)
		} else {
			e = removeReleaseFiles(o.app, t.PreviousFiles)
		}
		if e != nil {
			return e
		}
		if e = copyReleaseFiles(o.previous, o.app, t.PreviousFiles); e != nil {
			return e
		}
	}

	if e = bindCoreService(old.Executable, nil, "", false); e != nil {
		return fmt.Errorf("restore: bind_service: %w", e)
	}
	// An old release still reads its original Program Files metadata. Keep that
	// exact binding in sync before restarting it; protected state is retained.
	if filepath.Base(filepath.Dir(old.Executable)) != CurrentApplicationDirectory {
		root, e := protectedRoot(false)
		if e != nil {
			return e
		}
		nextSecurity := filepath.Join(o.state, "security")
		oldSecurity := filepath.Join(root, "security")
		if _, se := os.Lstat(nextSecurity); se == nil {
			if _, oe := os.Lstat(oldSecurity); !os.IsNotExist(oe) {
				return fmt.Errorf("INSTALL_SECURITY_ROLLBACK_CONFLICT")
			}
			if se = windows.MoveFileEx(windows.StringToUTF16Ptr(nextSecurity), windows.StringToUTF16Ptr(oldSecurity), windows.MOVEFILE_WRITE_THROUGH); se != nil {
				return se
			}
		}
		if e = writeInstallationJSON(filepath.Join(root, coreBindingFile), old); e != nil {
			return e
		}
	}
	r, e := readReceipt(filepath.Dir(old.Executable))
	if e != nil {
		return fmt.Errorf("restore_read_receipt: %w", e)
	}
	rv := r.Version
	if e = Register(old.Executable, r.Version); e != nil {
		return fmt.Errorf("restore: register: %w", e)
	}
	if e = UpdateShortcut(old.Executable, false); e != nil {
		return fmt.Errorf("restore: shortcut: %w", e)
	}
	if e = SetStartupContext(context.Background(), t.StartupEnabled, old.Executable); e != nil {
		return fmt.Errorf("restore: startup_context: %w", e)
	}
	if t.PreviousStartType != 0 {
		if e = SetCoreAutomatic(t.PreviousStartType == 2); e != nil {
			return fmt.Errorf("restore: set_automatic: %w", e)
		}
	}
	if e = StartCoreService(); e != nil {
		return fmt.Errorf("restore: %w", startEvidence(e, rv, began))
	}
	if !strings.EqualFold(filepath.Dir(old.Executable), o.app) {
		if e = removeReleaseFiles(o.app, t.NextFiles); e != nil {
			return e
		}
	}
	if e = cleanInstallationPartials(filepath.Dir(old.Executable), o.previous, t.PreviousFiles); e != nil {
		return e
	}
	if e = removeReleaseFiles(o.candidate, t.NextFiles); e != nil {
		return e
	}
	return removeReleaseFiles(o.previous, t.PreviousFiles)
}

// Only the authenticated SYSTEM core writes this acceptance, after original
// network/USB recovery and settings initialization, not merely SCM Running.
func AcceptInstallationReady() error {
	token := windows.GetCurrentProcessToken()
	u, e := token.GetTokenUser()
	if e != nil || !u.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		return fmt.Errorf("INSTALL_ACCEPT_SYSTEM_REQUIRED")
	}
	t, present, e := readInstallationTransaction()
	if e != nil || !present {
		return e
	}
	if t.Phase != InstallPublished && t.Phase != InstallStarted && t.Phase != InstallComplete {
		return nil
	}
	self, e := os.Executable()
	if e != nil {
		return e
	}
	b, e := CurrentCoreBinding()
	if e != nil || !strings.EqualFold(b.Executable, self) || b.SHA256 != t.Next.SHA || b.OwnerSID != t.OwnerSID {
		return fmt.Errorf("INSTALL_ACCEPT_SOURCE_CHANGED")
	}
	if e = VerifyCoreServiceProcess(uint32(os.Getpid())); e != nil {
		return e
	}
	state, e := StateDirectory()
	if e != nil {
		return e
	}
	created, e := processCreation(uint32(os.Getpid()))
	if e != nil {
		return e
	}
	return writeInstallationJSON(filepath.Join(state, installationReadyName), installationReady{ProductID, t.Next.SHA, uint32(os.Getpid()), created})
}

func migrateInstallationSecurity(state string) error {
	root, e := protectedRoot(false)
	if e != nil {
		return e
	}
	old := filepath.Join(root, "security")
	next := filepath.Join(state, "security")
	if _, e = os.Lstat(old); os.IsNotExist(e) {
		return nil
	} else if e != nil {
		return e
	}
	if _, e = os.Lstat(next); e == nil {
		return fmt.Errorf("INSTALL_SECURITY_CONFLICT")
	} else if !os.IsNotExist(e) {
		return e
	}
	sd, e := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if e != nil {
		return e
	}
	actual, e := windows.GetNamedSecurityInfo(old, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if e != nil || !sameACL(actual, sd) || noReparse(old) != nil {
		return fmt.Errorf("INSTALL_SECURITY_UNPROVEN")
	}
	// Existing policy writers only use these product records; unknown additions
	// require inspection and stay at their original location.
	known := map[string]bool{"native-smb.json": true, "native-smb-acls.json": true, "native-smb-volume-moves.json": true, "shared-folder-identities.json": true, "native-smb-guest.json": true, "native-smb-account.json": true, "native-smb-account-rename.json": true, "shared-folders.json": true, "policy.json": true, "usb-devices.json": true, "firewall.json": true, "device-policy.json": true, "usb-gateway.json": true, "application-firewall.json": true, "usb-device-policy.json": true}
	entries, e := os.ReadDir(old)
	if e != nil {
		return e
	}
	for _, entry := range entries {
		if entry.IsDir() || !known[entry.Name()] {
			return fmt.Errorf("INSTALL_UNKNOWN_SECURITY_DATA_PRESERVED: %s", entry.Name())
		}
		if _, e = coreProtectedRead(filepath.Join(old, entry.Name()), false, false); e != nil {
			return e
		}
	}
	return windows.MoveFileEx(windows.StringToUTF16Ptr(old), windows.StringToUTF16Ptr(next), windows.MOVEFILE_WRITE_THROUGH)
}

func stageInstallationRelease(o *nativeInstallation, t InstallationTransaction, self string, archive io.ReaderAt, size int64) error {
	return stageInstallationPayload(installationReleaseFiles, o.candidate, t, self, archive, size, noReparse)
}

func installationReadyProcess(r installationReady) bool {
	if r.Creation == 0 || VerifyCoreServiceProcess(r.PID) != nil {
		return false
	}
	creation, e := processCreation(r.PID)
	return e == nil && creation == r.Creation && VerifyCoreServiceProcess(r.PID) == nil
}

var installationProgressPhase atomic.Pointer[InstallationPhase]

func InstallationProgressText() string {
	phase := InstallStaged
	if p := installationProgressPhase.Load(); p != nil {
		phase = *p
	}
	switch phase {
	case InstallStaged:
		return "正在準備安裝檔案…\n原有程式與連線會保留到檔案核驗完成。"
	case InstallQuiescing:
		return "正在正常關閉舊介面與連線…"
	case InstallPreviousBound, InstallPublished:
		return "正在更新程式檔案…\n已保留本次更新的臨時恢復副本。"
	case InstallStarted:
		return "正在啟動並核驗新版本…"
	case InstallAccepted, InstallCleaning:
		return "新版本已完成初始化，正在清理舊程式檔案…"
	case InstallRestoring:
		return "更新未完成，正在恢復原有版本…\n請等候恢復結束。"
	case InstallRolledBack:
		return "已恢復原有版本。"
	case InstallComplete:
		return "安裝已完成。"
	}
	return "正在安裝 USB Link…"
}

func discardStagedInstallation(o *nativeInstallation, t InstallationTransaction, self string, archive io.ReaderAt, size int64) error {
	if t.Phase != InstallStaged {
		return fmt.Errorf("INSTALL_DISCARD_PHASE_CHANGED")
	}
	if e := cleanInstallationPartialsForPayload(o.candidate, t, self, archive, size); e != nil {
		return e
	}
	if e := removeReleaseFiles(o.candidate, t.NextFiles); e != nil {
		return e
	}
	t.Phase = InstallRolledBack
	return o.Save(t)
}
func cleanInstallationPartialsForPayload(dir string, t InstallationTransaction, self string, archive io.ReaderAt, size int64) error {
	clean := func(name string, open func() (io.ReadCloser, error)) error {
		path := filepath.Join(dir, filepath.FromSlash(name)) + ".part"
		if _, e := os.Lstat(path); os.IsNotExist(e) {
			return nil
		} else if e != nil {
			return e
		}
		if e := installationReleaseFiles.prefix(path, open); e != nil {
			return e
		}
		return os.Remove(path)
	}
	if e := clean(BinaryName, func() (io.ReadCloser, error) { return os.Open(self) }); e != nil {
		return e
	}
	receipt, _ := json.Marshal(t.Next)
	if e := clean("ownership.json", func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(receipt)), nil }); e != nil {
		return e
	}
	z, e := zip.NewReader(archive, size)
	if e != nil {
		return e
	}
	for _, entry := range z.File {
		if e = clean("Desktop/"+entry.Name, entry.Open); e != nil {
			return e
		}
	}
	return nil
}

// Re-running/repairing an accepted package still requires a live authenticated
// initialization acknowledgement. SCM Running or matching files alone do not
// mean that USB/network recovery and connection settings initialization finished.
func ensureCompletedInstallationReady(ctx context.Context, o *nativeInstallation, t InstallationTransaction) error {
	return confirmCompletedReinstall(ctx, t.Phase, completedReinstallActions{
		Verify: func() error {
			if e := o.Verify(t); e != nil {
				return e
			}
			return verifyReleaseFiles(o.app, t.NextFiles, false)
		},
		Metadata: func() error {
			exe := filepath.Join(o.app, BinaryName)
			if e := Register(exe, t.Next.Version); e != nil {
				return e
			}
			return UpdateShortcut(exe, false)
		},
		Start: StartCoreService,
		Await: func(ctx context.Context) error { return o.AwaitAcceptance(ctx, t, false) },
	})
}
