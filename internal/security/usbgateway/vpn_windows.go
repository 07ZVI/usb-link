//go:build windows && amd64

package usbgateway

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"suhang/usbnet/internal/transport/usbaddress"
	"suhang/usbnet/internal/transport/vpntunnel"
)

var usbSubnet = netip.MustParsePrefix("10.6.9.0/24")

type VPNRequest struct {
	vpntunnel.Owner
	ID       string    `json:"request_id"`
	Protocol string    `json:"protocol"`
	Remote   string    `json:"remote"`
	Expires  time.Time `json:"expires_at"`
}

type vpnPrompt struct {
	VPNRequest
	result chan struct{}
	mode   string
}

type vpnSession struct {
	device       *vpntunnel.Device
	mu           sync.Mutex
	epoch        context.Context
	cancel       context.CancelFunc
	config       VPNConfig
	rules        map[string]VPNRule
	once         map[string]string
	pending      map[string]*vpnPrompt
	cooldown     map[string]time.Time
	problem      error
	disconnected bool
}

func (s *vpnSession) setRules(c VPNConfig) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancel != nil {
		s.cancel()
	}
	s.epoch, s.cancel = context.WithCancel(context.Background())
	if s.config.UpstreamMode != c.UpstreamMode || s.config.Port != c.Port ||
		(c.UpstreamMode == vpntunnel.UpstreamSS && s.config.Password != c.Password) {
		s.disconnected = true
	}
	s.config = c
	s.rules = make(map[string]VPNRule, len(c.Rules))
	for _, rule := range c.Rules {
		s.rules[strings.ToLower(rule.Path)] = rule
	}
	clear(s.once)
}

func (m *Manager) prepareVPNConfig(ctx context.Context, c VPNConfig) (VPNConfig, error) {
	if err := c.validateRules(false); err != nil {
		return c, err
	}
	m.mu.Lock()
	existing := slices.Clone(m.conf.VPN.Rules)
	m.mu.Unlock()
	c.Rules = slices.Clone(c.Rules)
	for i := range c.Rules {
		rule := &c.Rules[i]
		if m.protectedVPNProgram(rule.Path) {
			return c, fmt.Errorf("APP_NETWORK_CORE_PROTECTED")
		}
		found := slices.IndexFunc(existing, func(old VPNRule) bool {
			return strings.EqualFold(old.Path, rule.Path) && old.Mode == rule.Mode && old.SHA256 == rule.SHA256
		})
		if found >= 0 {
			continue // keep persisted missing files and original fingerprints
		}
		hash, err := m.vpnOwners.Fingerprint(ctx, rule.Path)
		if err != nil {
			return c, fmt.Errorf("VPN_IMAGE_UNAVAILABLE: %w", err)
		}
		if rule.SHA256 != "" && !strings.EqualFold(rule.SHA256, hash) {
			return c, fmt.Errorf("VPN_IMAGE_CHANGED")
		}
		rule.SHA256 = hash
	}
	return c, nil
}

func (m *Manager) protectedVPNProgram(path string) bool {
	exe, _ := os.Executable()
	if strings.EqualFold(exe, path) {
		return true
	}
	switch strings.ToLower(filepath.Base(path)) {
	case "suhang-usbnet.exe", "ipad-usb-easy.exe", "usb-resource.exe", "suhang.desktop.exe", "usblink.desktop.exe":
		return true
	}
	root, err := windows.GetWindowsDirectory()
	if err == nil && strings.HasPrefix(strings.ToLower(path), strings.ToLower(root)+`\`) {
		switch strings.ToLower(filepath.Base(path)) {
		case "registry", "system", "secure system", "smss.exe", "csrss.exe", "wininit.exe", "services.exe", "lsass.exe", "winlogon.exe":
			return true
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, a := range m.links {
		if a.core[strings.ToLower(path)] {
			return true
		}
	}
	return false
}

func (m *Manager) ApplyVPN(ctx context.Context, c VPNConfig, enabled bool, dll string, keepRules bool) error {
	m.vpnMu.Lock()
	defer m.vpnMu.Unlock()
	m.mu.Lock()
	saved := m.conf.VPN
	m.mu.Unlock()
	if keepRules && !enabled {
		return m.applyVPN(ctx, saved, false, dll)
	}
	rulesOnly := c.UpstreamMode == "" && c.Port == 0 && c.Password == ""
	c = c.withSavedUpstream(saved)
	if err := c.validateUpstream(enabled || !rulesOnly); err != nil {
		return err
	}
	if keepRules {
		c.Rules = saved.Rules
	}
	config, err := m.prepareVPNConfig(ctx, c)
	if err != nil {
		return err
	}
	return m.applyVPN(ctx, config, enabled, dll)
}

func (m *Manager) commitVPNConfig(config VPNConfig, specs []Specification) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	old := m.conf.VPN
	previous := m.vpnFilters
	m.conf.VPN = config
	if len(specs) == 0 && previous == nil {
		if err := m.save(); err != nil {
			m.conf.VPN = old
			return err
		}
		return nil
	}
	if err := m.replaceVPNFilters(specs); err != nil {
		if m.vpnFilters == previous {
			m.conf.VPN = old
			return errors.Join(err, m.save())
		}
		// BFE committed and the union journal is durable. Keep the policy
		// in sync with the effective filters if journal compaction failed.
		m.vpnProblem = err
	}
	return nil
}

func (m *Manager) applyVPN(ctx context.Context, config VPNConfig, enabled bool, dll string) error {
	m.mu.Lock()
	m.vpnProblem = nil
	m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	m.mu.Lock()
	s := m.vpn
	m.mu.Unlock()
	if enabled && s == nil {
		return m.startVPN(ctx, config, dll, self)
	}
	if !enabled && s != nil {
		if err := m.stopVPNDevice(s); err != nil {
			return err
		}
		s = nil
	} else if !enabled && s == nil {
		m.mu.Lock()
		routes := m.conf.VPNRoutes
		if routes != nil {
			if err := vpntunnel.Recover(*routes); err != nil {
				m.vpnProblem = fmt.Errorf("VPN_RECOVERY_REQUIRED: %w", err)
				m.mu.Unlock()
				return m.vpnProblem
			}
			m.conf.VPNRoutes = nil
			m.vpnProblem = nil
		}
		m.mu.Unlock()
	}
	var luid uint64
	if s != nil {
		luid = s.device.LUID
	}
	specs, err := vpnSpecifications(config, self, luid)
	if err != nil {
		return err
	}
	if err := m.commitVPNConfig(config, specs); err != nil {
		return err
	}
	if s != nil {
		s.setRules(config)
	}
	return nil
}

func (m *Manager) startVPN(ctx context.Context, config VPNConfig, dll, self string) error {
	release, err := usbaddress.ConfigurationLock(ctx)
	if err != nil {
		return err
	}
	defer release()
	m.mu.Lock()
	oldConfig := m.conf.VPN
	if err := m.reserveVPNRoutes(vpntunnel.Recover, vpntunnel.VerifyAdapterAbsent); err != nil {
		m.mu.Unlock()
		return err
	}
	m.mu.Unlock()
	s := &vpnSession{once: make(map[string]string), pending: make(map[string]*vpnPrompt), cooldown: make(map[string]time.Time), disconnected: true}
	s.setRules(config)
	device, err := vpntunnel.OpenDevice(dll, func(ctx context.Context, flow vpntunnel.Flow) (net.Conn, error) {
		return m.dialVPN(ctx, s, flow)
	})
	if err != nil {
		m.mu.Lock()
		if vpntunnel.VerifyAdapterAbsent() == nil {
			m.conf.VPNRoutes = nil
			err = errors.Join(err, m.save())
		}
		m.mu.Unlock()
		return err
	}
	s.device = device
	m.mu.Lock()
	m.conf.VPNRoutes = &vpntunnel.RouteJournal{LUID: device.LUID, Index: device.Index}
	err = m.save()
	m.mu.Unlock()
	var specs []Specification
	if err == nil {
		specs, err = vpnSpecifications(config, self, device.LUID)
	}
	if err == nil {
		err = m.commitVPNConfig(config, specs)
	}
	if err == nil {
		err = device.InstallRoutes(ctx)
	}
	if err != nil {
		if cleanup := m.stopVPNDevice(s); cleanup != nil {
			return errors.Join(err, cleanup)
		}
		oldSpecs, restore := vpnSpecifications(oldConfig, self, 0)
		if restore == nil {
			restore = m.commitVPNConfig(oldConfig, oldSpecs)
		}
		return errors.Join(err, restore)
	}
	m.mu.Lock()
	m.vpn = s
	m.mu.Unlock()
	go m.watchVPN(s)
	return nil
}

// reserveVPNRoutes runs under the configuration lock and m.mu, with no active VPN.
func (m *Manager) reserveVPNRoutes(recoverRoutes func(vpntunnel.RouteJournal) error, verifyAbsent func() error) error {
	previous := m.conf.VPNRoutes
	if previous != nil {
		if err := recoverRoutes(*previous); err != nil {
			m.vpnProblem = fmt.Errorf("VPN_RECOVERY_REQUIRED: %w", err)
			return m.vpnProblem
		}
	}
	if err := verifyAbsent(); err != nil {
		return err
	}
	m.conf.VPNRoutes = &vpntunnel.RouteJournal{}
	if err := m.save(); err != nil {
		m.conf.VPNRoutes = previous
		return err
	}
	return nil
}

func (m *Manager) stopVPNDevice(s *vpnSession) error {
	s.mu.Lock()
	s.cancel()
	s.mu.Unlock()
	err := s.device.Close()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.vpn = nil
	if err != nil {
		m.vpnProblem = err
		return fmt.Errorf("VPN_RECOVERY_REQUIRED: %w", err)
	}
	journal := m.conf.VPNRoutes
	m.conf.VPNRoutes = nil
	if err := m.save(); err != nil {
		m.conf.VPNRoutes = journal
		return err
	}
	return nil
}

func (m *Manager) ClearVPNForExit() error {
	m.vpnMu.Lock()
	defer m.vpnMu.Unlock()
	m.mu.Lock()
	s := m.vpn
	m.mu.Unlock()
	if s != nil {
		if err := m.stopVPNDevice(s); err != nil {
			return err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.conf.VPNRoutes != nil {
		if err := vpntunnel.Recover(*m.conf.VPNRoutes); err != nil {
			return fmt.Errorf("VPN_RECOVERY_REQUIRED: %w", err)
		}
		m.conf.VPNRoutes = nil
	}
	if err := m.replaceVPNFilters(nil); err != nil {
		return err
	}
	return m.save()
}

func (m *Manager) VPNStatus() VPNStatus {
	m.mu.Lock()
	s, config, problem := m.vpn, m.conf.VPN, m.vpnProblem
	m.mu.Unlock()
	status := config.status()
	status.Enabled = s != nil
	if s != nil {
		s.mu.Lock()
		status.State = "ready"
		if s.disconnected {
			status.State = "disconnected"
		}
		if s.problem != nil {
			problem = s.problem
		}
		s.mu.Unlock()
	}
	if problem != nil {
		status.State, status.Problem = "error", problem.Error()
	}
	return status
}

func (m *Manager) watchVPN(s *vpnSession) {
	ticker := time.NewTicker(4 * time.Second)
	defer ticker.Stop()
	for {
		s.mu.Lock()
		config, epoch := s.config, s.epoch
		s.mu.Unlock()
		err := m.probeVPN(epoch, config)
		s.mu.Lock()
		if s.epoch == epoch {
			s.disconnected = err != nil
		}
		s.mu.Unlock()
		select {
		case <-ticker.C:
			m.refreshVPNLocalRoutes(s)
		case err := <-s.device.Failed():
			s.mu.Lock()
			s.problem = err
			s.cancel()
			s.mu.Unlock()
			return
		case <-s.device.Done():
			select {
			case err := <-s.device.Failed():
				s.mu.Lock()
				s.problem = err
				s.cancel()
				s.mu.Unlock()
			default:
			}
			return
		}
	}
}

func (m *Manager) refreshVPNLocalRoutes(s *vpnSession) {
	if !m.vpnMu.TryLock() {
		return
	}
	defer m.vpnMu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.vpn != s || m.vpnFilters == nil {
		return
	}
	self, err := os.Executable()
	if err != nil {
		return
	}
	specs, err := vpnSpecifications(m.conf.VPN, self, s.device.LUID)
	if err != nil {
		m.vpnProblem = err
		return
	}
	unchanged := len(specs) == len(m.vpnFilters.filters)
	if unchanged {
		for i, f := range m.vpnFilters.filters {
			if f.spec != specs[i] {
				unchanged = false
				break
			}
		}
	}
	if !unchanged {
		m.vpnProblem = m.replaceVPNFilters(specs)
	}
}

func (m *Manager) VPNRequests() []VPNRequest {
	m.mu.Lock()
	s := m.vpn
	m.mu.Unlock()
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	result := make([]VPNRequest, 0, len(s.pending))
	for _, p := range s.pending {
		if p.mode == "" && time.Now().Before(p.Expires) {
			result = append(result, p.VPNRequest)
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Expires.Before(result[j].Expires) })
	return result
}

func (m *Manager) DecideVPN(ctx context.Context, id, decision string, remember bool) error {
	m.vpnMu.Lock()
	defer m.vpnMu.Unlock()
	m.mu.Lock()
	s := m.vpn
	m.mu.Unlock()
	if s == nil {
		return fmt.Errorf("VPN_REQUEST_EXPIRED")
	}
	s.mu.Lock()
	p := s.pending[id]
	config := s.config
	if p == nil || p.mode != "" || !time.Now().Before(p.Expires) {
		s.mu.Unlock()
		return fmt.Errorf("VPN_REQUEST_EXPIRED")
	}
	s.mu.Unlock()
	if decision != "always" && decision != "once" && decision != "deny" || remember && decision != "deny" {
		return fmt.Errorf("VPN_DECISION_INVALID")
	}
	mode := vpntunnel.ModeBlock
	if decision != "deny" {
		mode = vpntunnel.ModeVPN
	}
	if decision == "always" || remember {
		rule := VPNRule{Path: p.Path, SHA256: p.SHA256, Mode: mode}
		config.Rules = slices.DeleteFunc(slices.Clone(config.Rules), func(old VPNRule) bool { return strings.EqualFold(old.Path, rule.Path) })
		config.Rules = append(config.Rules, rule)
		var err error
		config, err = m.prepareVPNConfig(ctx, config)
		if err != nil {
			return err
		}
		self, err := os.Executable()
		if err != nil {
			return err
		}
		specs, err := vpnSpecifications(config, self, s.device.LUID)
		if err != nil {
			return err
		}
		if err := m.commitVPNConfig(config, specs); err != nil {
			return err
		}
		s.mu.Lock()
		s.config = config
		s.rules[strings.ToLower(p.Path)] = rule
		s.mu.Unlock()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if decision == "once" && len(s.once) < 128 {
		s.once[strings.ToLower(p.Path)] = p.SHA256
	}
	p.mode = mode
	close(p.result)
	return nil
}

func (m *Manager) authorizeVPN(ctx context.Context, s *vpnSession, flow vpntunnel.Flow) (string, error) {
	owner, err := m.vpnOwners.Lookup(ctx, flow)
	if err != nil {
		return "", err
	}
	if m.protectedVPNProgram(owner.Path) {
		return vpntunnel.ModeBlock, nil
	}
	key := strings.ToLower(owner.Path)
	s.mu.Lock()
	rule := s.rules[key]
	if rule.Mode == vpntunnel.ModeBlock || rule.SHA256 == owner.SHA256 && rule.Mode != "" {
		s.mu.Unlock()
		return rule.Mode, nil
	}
	if s.once[key] == owner.SHA256 {
		s.mu.Unlock()
		return vpntunnel.ModeVPN, nil
	}
	now := time.Now()
	if until, ok := s.cooldown[key]; ok {
		if now.Before(until) {
			s.mu.Unlock()
			return vpntunnel.ModeBlock, nil
		}
		delete(s.cooldown, key)
	}
	for _, pending := range s.pending {
		if pending.mode == "" && now.Before(pending.Expires) &&
			strings.EqualFold(pending.Path, owner.Path) && pending.SHA256 == owner.SHA256 {
			s.mu.Unlock()
			return m.awaitVPN(ctx, flow, pending)
		}
	}
	if len(s.pending) >= 4 {
		s.mu.Unlock()
		return vpntunnel.ModeBlock, nil
	}
	id, err := randomGUID()
	if err != nil {
		s.mu.Unlock()
		return "", err
	}
	p := &vpnPrompt{VPNRequest: VPNRequest{owner, id.String(), flow.Protocol, flow.Remote.String(), time.Now().Add(20 * time.Second)}, result: make(chan struct{})}
	s.pending[p.ID] = p
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.pending, p.ID)
		if p.mode == "" || p.mode == vpntunnel.ModeBlock {
			expiry := time.Now()
			if s.cooldown == nil {
				s.cooldown = make(map[string]time.Time)
			}
			if len(s.cooldown) > 256 {
				for k, until := range s.cooldown {
					if !expiry.Before(until) {
						delete(s.cooldown, k)
					}
				}
			}
			s.cooldown[key] = expiry.Add(60 * time.Second)
		}
		s.mu.Unlock()
	}()
	return m.awaitVPN(ctx, flow, p)
}

func (m *Manager) awaitVPN(ctx context.Context, flow vpntunnel.Flow, p *vpnPrompt) (string, error) {
	wait, cancel := context.WithDeadline(ctx, p.Expires)
	defer cancel()
	select {
	case <-wait.Done():
		return "", wait.Err()
	case <-p.result:
		if err := ctx.Err(); err != nil {
			return "", err
		}
		owner, err := m.vpnOwners.Lookup(ctx, flow)
		if err != nil || !strings.EqualFold(owner.Path, p.Path) || owner.SHA256 != p.SHA256 {
			return "", fmt.Errorf("VPN_IMAGE_CHANGED")
		}
		return p.mode, nil
	}
}

func (m *Manager) dialVPN(ctx context.Context, s *vpnSession, flow vpntunnel.Flow) (net.Conn, error) {
	dst := flow.Remote.Addr()
	if usbSubnet.Contains(dst) || dst.IsLoopback() || dst.IsMulticast() || dst.IsUnspecified() {
		return nil, fmt.Errorf("VPN_FLOW_BLOCKED")
	}
	s.mu.Lock()
	epoch, config := s.epoch, s.config
	s.mu.Unlock()
	flowCtx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(epoch, cancel)
	keep := false
	defer func() {
		if !keep {
			stop()
			cancel()
		}
	}()
	ctx = flowCtx
	remote, systemDNS := vpntunnel.DNSDestination(flow)
	mode := vpntunnel.ModeVPN
	if !systemDNS {
		var err error
		mode, err = m.authorizeVPN(ctx, s, flow)
		if err != nil {
			return nil, err
		}
	}
	var conn net.Conn
	var err error
	switch {
	case mode == vpntunnel.ModeBlock:
		return nil, fmt.Errorf("VPN_FLOW_BLOCKED")
	case mode == vpntunnel.ModeDirect && flow.Remote.Port() != 53:
		m.mu.Lock()
		device := m.vpn
		m.mu.Unlock()
		if device != s {
			return nil, fmt.Errorf("VPN_FLOW_BLOCKED")
		}
		dialer, e := vpntunnel.PhysicalDialer(s.device.Index, flow.Protocol, remote.Addr())
		if e != nil {
			return nil, e
		}
		conn, err = dialer.DialContext(ctx, flow.Protocol+"4", remote.String())
	default:
		var proxy vpntunnel.Upstream
		server := config.proxyEndpoint()
		if config.UpstreamMode == vpntunnel.UpstreamSS {
			proxy = vpntunnel.NewShadowsocks(m.dialVPNPeer, server.String(), config.Password)
		} else {
			proxy = vpntunnel.SOCKS{Dial: m.dialVPNPeer, Server: server}
		}
		if flow.Protocol == "udp" && remote.Port() != 53 {
			conn, err = proxy.Associate(ctx, remote)
		} else {
			conn, err = proxy.Connect(ctx, remote)
			if err == nil && flow.Protocol == "udp" {
				conn = vpntunnel.DNSStream{Conn: conn}
			}
		}
	}
	if err != nil {
		return nil, err
	}
	abort := context.AfterFunc(ctx, func() { conn.Close() })
	keep = true
	return &vpnConnection{Conn: conn, cleanup: func() { abort(); stop(); cancel() }}, nil
}

type vpnConnection struct {
	net.Conn
	cleanup func()
}

func (c *vpnConnection) Close() error {
	c.cleanup()
	return c.Conn.Close()
}

func (c *vpnConnection) CloseWrite() error {
	if conn, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return conn.CloseWrite()
	}
	return c.Close()
}

// RecoverVPNAtStartup keeps first-use gateway initialization lazy and reapplies
// saved policy when needed. New recovers under the manager singleton.
func RecoverVPNAtStartup(dir string) error {
	if Current() != nil {
		return nil
	}
	probe := &Manager{path: filepath.Join(dir, "usb-gateway.json"), conf: configuration{Version: 1}}
	if err := probe.load(); err != nil {
		return err
	}
	if probe.conf.VPNRoutes == nil && probe.conf.VPN.Port == 0 && len(probe.conf.VPN.Rules) == 0 {
		return nil
	}
	_, err := New(dir)
	return err
}

// VPNPassword returns the saved Shadowsocks password only for an explicit UI reveal request.
func (m *Manager) VPNPassword() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.conf.VPN.Password
}
