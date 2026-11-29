//go:build windows && amd64

package usbgateway

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type SSHRequest struct {
	ID      string    `json:"request_id"`
	Remote  string    `json:"remote"`
	Local   string    `json:"local"`
	Expires time.Time `json:"expires_at"`
}

type sshLockJournal struct {
	Path  string    `json:"path"`
	Sub   string    `json:"sublayer"`
	Block [2]string `json:"block_filters"`
	Allow []struct {
		Key string `json:"key"`
		Sub string `json:"sublayer"`
	} `json:"session_permits,omitempty"`
}

type sshLockPermit struct {
	engine  uintptr
	luid    uint64
	filters []appNetworkFilter
}

func validSSHExecutable(path string) bool {
	system, systemErr := windows.GetSystemDirectory()
	programs, programsErr := windows.KnownFolderPath(windows.FOLDERID_ProgramFilesX64, 0)
	return systemErr == nil && strings.EqualFold(path, filepath.Join(system, "OpenSSH", "sshd.exe")) ||
		programsErr == nil && strings.EqualFold(path, filepath.Join(programs, "OpenSSH", "sshd.exe"))
}

func (j *sshLockJournal) validate() bool {
	if !validSSHExecutable(j.Path) || len(j.Allow) > 3 {
		return false
	}
	seen := make(map[windows.GUID]bool, 6)
	check := func(raw string) bool {
		key, err := windows.GUIDFromString(raw)
		if err != nil || key == (windows.GUID{}) || seen[key] {
			return false
		}
		seen[key] = true
		return true
	}
	if !check(j.Sub) || !check(j.Block[0]) || !check(j.Block[1]) {
		return false
	}
	for _, permit := range j.Allow {
		sub, err := windows.GUIDFromString(permit.Sub)
		if err != nil || sub == (windows.GUID{}) || !check(permit.Key) {
			return false
		}
	}
	return true
}

func (m *Manager) EnableSSHLock(ctx context.Context, path string) error {
	if !validSSHExecutable(path) {
		return fmt.Errorf("SSH_LOCK_EXECUTABLE_INVALID")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if j := m.conf.SSHLock; j != nil {
		if !strings.EqualFold(j.Path, path) {
			return fmt.Errorf("SSH_LOCK_EXECUTABLE_CHANGED")
		}
	} else {
		keys := [3]string{}
		for i := range keys {
			key, err := randomGUID()
			if err != nil {
				return err
			}
			keys[i] = key.String()
		}
		m.conf.SSHLock = &sshLockJournal{Path: path, Sub: keys[0], Block: [2]string{keys[1], keys[2]}}
		if err := m.save(); err != nil {
			m.conf.SSHLock = nil
			return err
		}
	}
	if err := m.verifySSHBlock(); err != nil {
		if err := m.installSSHBlock(); err != nil {
			return err
		}
	}
	return m.refreshSSHPermit()
}

func (m *Manager) SSHLockStatus(path string) (configured, locked, macAllowed bool, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.conf.SSHLock == nil {
		return
	}
	configured = true
	if !strings.EqualFold(path, m.conf.SSHLock.Path) {
		return true, false, false, fmt.Errorf("SSH_LOCK_EXECUTABLE_CHANGED")
	}
	if err = m.verifySSHBlock(); err != nil {
		return true, false, false, errors.Join(err, m.closeSSHPermit())
	}
	if m.sshPermit != nil {
		for _, filter := range m.sshPermit.filters {
			if err := verifyFilter(m.engine, filter.key, filter.sub, filter.spec); err != nil {
				return true, true, false, errors.Join(err, m.closeSSHPermit())
			}
		}
		macAllowed = true
	}
	return true, true, macAllowed, m.sshProblem
}

func (m *Manager) installSSHBlock() error {
	j := m.conf.SSHLock
	sub := guid(j.Sub)
	if err := m.closeSSHPermit(); err != nil {
		return err
	}
	return commitThenVerify(func() error {
		return transaction(m.engine, func() error {
			for _, key := range j.Block {
				if err := removeFilter(m.engine, guid(key), sub); err != nil {
					return err
				}
			}
			if err := m.removeOwnedSublayer(sub); err != nil {
				return err
			}
			if err := addSublayerWithFlags(m.engine, sub, 1); err != nil { // FWPM_SUBLAYER_FLAG_PERSISTENT
				return err
			}
			for i, spec := range sshBlockPolicy(j.Path) {
				if _, err := addFilter(m.engine, guid(j.Block[i]), sub, spec); err != nil {
					return err
				}
			}
			return nil
		})
	}, m.verifySSHBlock)
}

func (m *Manager) verifySSHBlock() error {
	j := m.conf.SSHLock
	sub := guid(j.Sub)
	ids := make(map[uint64]bool, len(j.Block))
	for i, spec := range sshBlockPolicy(j.Path) {
		id, err := filterOperation(m.engine, guid(j.Block[i]), sub, spec, true)
		if err != nil {
			return fmt.Errorf("SSH_LOCK_BLOCK_UNCONFIRMED: %w", err)
		}
		if id != 0 {
			ids[id] = true
		}
	}
	m.sshBlockIDs = ids
	return nil
}

// FWPM_SESSION0's pointer fields and padding match the Windows amd64 ABI.
type sshWFPSession struct {
	key            windows.GUID
	display        display
	flags, timeout uint32
	pid            uint32
	sid, username  uintptr
	kernel         int32
}

var _ [72 - unsafe.Sizeof(sshWFPSession{})]byte
var _ [unsafe.Sizeof(sshWFPSession{}) - 72]byte

func openSSHPermitEngine() (uintptr, error) {
	session := sshWFPSession{flags: 1, timeout: 5000} // FWPM_SESSION_FLAG_DYNAMIC
	var handle uintptr
	err := call("FwpmEngineOpen0", 0, 10, 0, uintptr(unsafe.Pointer(&session)), uintptr(unsafe.Pointer(&handle)))
	return handle, err
}

// The journal records the exact dynamic filters even though BFE also revokes
// them when the owning process or session closes. No permit is valid on disk.
func (m *Manager) closeSSHPermit() error {
	j := m.conf.SSHLock
	if m.sshPermit != nil {
		if err := call("FwpmEngineClose0", m.sshPermit.engine); err != nil {
			return fmt.Errorf("SSH_LOCK_PERMIT_REVOKE_FAILED: %w", err)
		}
		m.sshPermit = nil
	}
	if j == nil || len(j.Allow) == 0 {
		return nil
	}
	for _, permit := range j.Allow {
		if err := m.verifySSHFilterAbsent(permit.Key); err != nil {
			return fmt.Errorf("SSH_LOCK_PERMIT_REVOKE_UNCONFIRMED: %w", err)
		}
	}
	allow := j.Allow
	j.Allow = nil
	if err := m.save(); err != nil {
		j.Allow = allow
		return err
	}
	return nil
}

func (m *Manager) verifySSHFilterAbsent(rawKey string) error {
	key := guid(rawKey)
	var actual *filter
	err := call("FwpmFilterGetByKey0", m.engine, uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(&actual)))
	if actual != nil {
		call("FwpmFreeMemory0", uintptr(unsafe.Pointer(&actual)))
	}
	if isNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("SSH_LOCK_FILTER_STILL_PRESENT")
}

func (m *Manager) refreshSSHPermit() error {
	err := m.replaceSSHPermit()
	m.sshProblem = err
	return err
}

func (m *Manager) closeSSHTempPermit() error {
	if m.sshTempTimer != nil {
		m.sshTempTimer.Stop()
		m.sshTempTimer = nil
	}
	m.sshTempUntil = time.Time{}
	if m.sshTempPermit == nil {
		return nil
	}
	err := call("FwpmEngineClose0", m.sshTempPermit.engine)
	m.sshTempPermit = nil
	if err != nil {
		return fmt.Errorf("SSH_LOCK_PERMIT_REVOKE_FAILED: %w", err)
	}
	return nil
}

func (m *Manager) expireSSHTempPermit() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.sshTempPermit != nil && !time.Now().Before(m.sshTempUntil) {
		if err := m.closeSSHTempPermit(); err != nil {
			m.sshProblem = err
		}
	}
}

func (m *Manager) recordSSHPrompt(remote, local string) {
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.conf.SSHLock == nil {
		m.sshPromptNote = "lock_nil"
		return
	}
	if now.Before(m.sshTempUntil) {
		m.sshPromptNote = "temp_permit_active"
		return
	}
	if now.Before(m.sshDenyUntil) {
		m.sshPromptNote = "deny_cooldown"
		return
	}
	if m.sshPrompt != nil && now.Before(m.sshPrompt.Expires) {
		m.sshPromptNote = "prompt_active"
		return
	}
	if err := m.verifySSHBlock(); err != nil {
		m.sshPromptNote = "verify_block_failed: " + err.Error()
		return
	}
	if _, err := m.attachedMac(); err != nil {
		m.sshPromptNote = "attached_mac_failed: " + err.Error()
		return
	}
	id, err := randomGUID()
	if err != nil {
		m.sshPromptNote = "random_guid_failed: " + err.Error()
		return
	}
	m.sshPrompt = &SSHRequest{
		ID:      id.String(),
		Remote:  remote,
		Local:   local,
		Expires: now.Add(60 * time.Second),
	}
	m.sshPromptNote = "prompt_created"
}

func (m *Manager) SSHDiagnostics() any {
	m.mu.Lock()
	defer m.mu.Unlock()
	path := ""
	if m.conf.SSHLock != nil {
		path = m.conf.SSHLock.Path
	}
	problem := ""
	if m.sshProblem != nil {
		problem = m.sshProblem.Error()
	}
	return map[string]any{
		"configured":         m.conf.SSHLock != nil,
		"path":               path,
		"block_id_count":     len(m.sshBlockIDs),
		"permit_active":      m.sshPermit != nil,
		"temp_permit_active": m.sshTempPermit != nil,
		"prompt_active":      m.sshPrompt != nil && time.Now().Before(m.sshPrompt.Expires),
		"prompt_note":        m.sshPromptNote,
		"problem":            problem,
		"recent_ssh_drops":   append([]map[string]any(nil), m.lastSSHDrops...),
	}
}

func (m *Manager) SSHRequests() []SSHRequest {
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.sshPrompt == nil || !now.Before(m.sshPrompt.Expires) {
		m.sshPrompt = nil
		return nil
	}
	return []SSHRequest{*m.sshPrompt}
}

func (m *Manager) DecideSSH(ctx context.Context, id, decision string) error {
	if decision != "allow" && decision != "deny" {
		return fmt.Errorf("SSH_DECISION_INVALID")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	now := time.Now()
	if m.conf.SSHLock == nil || m.sshPrompt == nil || m.sshPrompt.ID != id || !now.Before(m.sshPrompt.Expires) {
		return fmt.Errorf("SSH_REQUEST_EXPIRED")
	}
	m.sshPrompt = nil
	if decision == "deny" {
		m.sshDenyUntil = now.Add(3 * time.Second)
		return nil
	}
	if err := m.verifySSHBlock(); err != nil {
		return err
	}
	mac, err := m.attachedMac()
	if err != nil {
		return err
	}
	delivery := mac
	subs := []windows.GUID{guid(m.conf.SSHLock.Sub), mac.sub}
	if host := m.links[sharedHostLUID.Load()]; host != nil && host != mac {
		delivery = host
		subs = append(subs, host.sub)
	}
	if err := m.closeSSHTempPermit(); err != nil {
		return err
	}
	spec := sshPermitPolicy(m.conf.SSHLock.Path, delivery.luid, mac.luid)
	next := &sshLockPermit{luid: mac.luid}
	for _, sub := range subs {
		key, err := randomGUID()
		if err != nil {
			return err
		}
		next.filters = append(next.filters, appNetworkFilter{key: key, sub: sub, spec: spec})
	}
	next.engine, err = openSSHPermitEngine()
	if err != nil {
		return err
	}
	m.sshTempPermit = next
	err = commitThenVerify(func() error {
		return transaction(next.engine, func() error {
			for _, f := range next.filters {
				if _, err := addFilter(next.engine, f.key, f.sub, f.spec); err != nil {
					return err
				}
			}
			return nil
		})
	}, func() error {
		for _, f := range next.filters {
			if err := verifyFilter(next.engine, f.key, f.sub, f.spec); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return errors.Join(fmt.Errorf("SSH_LOCK_PERMIT_UNCONFIRMED: %w", err), m.closeSSHTempPermit())
	}
	m.sshTempUntil = now.Add(30 * time.Second)
	m.sshTempTimer = time.AfterFunc(30*time.Second, m.expireSSHTempPermit)
	return nil
}

func (m *Manager) replaceSSHPermit() error {
	j := m.conf.SSHLock
	if j == nil {
		return nil
	}
	if err := m.verifySSHBlock(); err != nil {
		return errors.Join(err, m.closeSSHTempPermit(), m.closeSSHPermit())
	}
	mac, err := m.attachedMac()
	if err != nil {
		m.sshPrompt = nil
		m.sshDenyUntil = time.Time{}
		// No unique admitted Mac means the permanent blocks are all that apply.
		return errors.Join(m.closeSSHTempPermit(), m.closeSSHPermit())
	}
	delivery := mac
	subs := []windows.GUID{guid(j.Sub), mac.sub}
	if host := m.links[sharedHostLUID.Load()]; host != nil && host != mac {
		delivery = host
		subs = append(subs, host.sub)
	}
	spec := sshReauthPermitPolicy(j.Path, delivery.luid)
	if permit := m.sshPermit; permit != nil && len(permit.filters) == len(subs) {
		matched := true
		for i, f := range permit.filters {
			if f.sub != subs[i] || f.spec != spec || verifyFilter(m.engine, f.key, f.sub, spec) != nil {
				matched = false
				break
			}
		}
		if matched {
			return nil
		}
	}
	if err := m.closeSSHPermit(); err != nil {
		return err
	}
	next := &sshLockPermit{luid: mac.luid}
	for _, sub := range subs {
		key, err := randomGUID()
		if err != nil {
			return err
		}
		next.filters = append(next.filters, appNetworkFilter{key: key, sub: sub, spec: spec})
	}
	for _, f := range next.filters {
		j.Allow = append(j.Allow, struct {
			Key string `json:"key"`
			Sub string `json:"sublayer"`
		}{f.key.String(), f.sub.String()})
	}
	if err := m.save(); err != nil {
		j.Allow = nil
		return err
	}
	next.engine, err = openSSHPermitEngine()
	if err != nil {
		return errors.Join(err, m.closeSSHPermit())
	}
	m.sshPermit = next
	err = commitThenVerify(func() error {
		return transaction(next.engine, func() error {
			for _, f := range next.filters {
				if _, err := addFilter(next.engine, f.key, f.sub, f.spec); err != nil {
					return err
				}
			}
			return nil
		})
	}, func() error {
		for _, f := range next.filters {
			if err := verifyFilter(next.engine, f.key, f.sub, f.spec); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return errors.Join(fmt.Errorf("SSH_LOCK_PERMIT_UNCONFIRMED: %w", err), m.closeSSHPermit())
	}
	return nil
}

func (m *Manager) DisableSSHLock(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	j := m.conf.SSHLock
	if j == nil {
		return nil
	}
	m.sshPrompt = nil
	m.sshDenyUntil = time.Time{}
	if err := m.closeSSHTempPermit(); err != nil {
		return err
	}
	if err := m.closeSSHPermit(); err != nil {
		return err
	}
	if err := m.removeOwned(guid(j.Sub), j.Block[:]); err != nil {
		return err
	}
	for _, key := range j.Block {
		if err := m.verifySSHFilterAbsent(key); err != nil {
			return fmt.Errorf("SSH_LOCK_DISABLE_UNCONFIRMED: %w", err)
		}
	}
	m.sshBlockIDs = nil
	m.conf.SSHLock = nil
	if err := m.save(); err != nil {
		m.conf.SSHLock = j
		return err
	}
	m.sshProblem = nil
	return nil
}
