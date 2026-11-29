//go:build windows && amd64

package usbgateway

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"golang.org/x/sys/windows"
	"suhang/usbnet/internal/security/appfirewall"
)

type appNetworkFilter struct {
	key, sub windows.GUID
	spec     Specification
}

type appNetworkSession struct {
	config  AppNetworkConfiguration
	global  windows.GUID
	luid    uint64
	filters []appNetworkFilter
	problem string
}

func (m *Manager) ApplyAppNetwork(ctx context.Context, config AppNetworkConfiguration) error {
	if err := config.validate(); err != nil {
		return err
	}
	if config.Port == 0 && len(config.Applications) == 0 {
		return m.ClearAppNetwork()
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	for _, app := range config.Applications {
		if strings.EqualFold(app.Path, self) {
			return fmt.Errorf("APP_NETWORK_CORE_PROTECTED")
		}
		if _, err = (appfirewall.WindowsExecutor{}).Inspect(ctx, app.Path); err != nil {
			return err
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if err = ctx.Err(); err != nil {
		return err
	}
	var mac *attachment
	wantsProxy := config.hasProxyApps()
	for _, a := range m.links {
		for _, app := range config.Applications {
			if a.core[strings.ToLower(app.Path)] {
				return fmt.Errorf("APP_NETWORK_CORE_PROTECTED")
			}
		}
		if wantsProxy && a.peer == AppNetworkMacIP {
			if mac != nil {
				return fmt.Errorf("APP_NETWORK_MAC_AMBIGUOUS")
			}
			mac = a
		}
	}
	if wantsProxy && mac == nil {
		return fmt.Errorf("APP_NETWORK_MAC_NOT_ATTACHED")
	}

	next := &appNetworkSession{config: config}
	next.config.Applications = slices.Clone(config.Applications)
	if m.appNetwork == nil {
		next.global, err = randomGUID()
		if err != nil {
			return err
		}
		if len(m.conf.Journals) >= 32 {
			return fmt.Errorf("APP_NETWORK_JOURNAL_LIMIT")
		}
	} else {
		next.global = m.appNetwork.global
	}
	if mac != nil {
		next.luid = mac.luid
	}
	global, usb := appNetworkPolicies(config, next.luid)
	for _, spec := range global {
		if err = next.addSpec(next.global, spec); err != nil {
			return err
		}
	}
	for _, spec := range usb {
		if err = next.addSpec(mac.sub, spec); err != nil {
			return err
		}
		if shared := m.links[sharedHostLUID.Load()]; shared != nil && shared != mac {
			if err = next.addSpec(shared.sub, spec); err != nil {
				return err
			}
		}
	}
	return m.replaceAppNetwork(next)
}

func (s *appNetworkSession) addSpec(sub windows.GUID, spec Specification) error {
	key, err := randomGUID()
	if err == nil {
		s.filters = append(s.filters, appNetworkFilter{key: key, sub: sub, spec: spec})
	}
	return err
}

func (m *Manager) replaceAppNetwork(next *appNetworkSession) error {
	previous := m.appNetwork
	oldJournals := m.conf.Journals
	journals := slices.Clone(oldJournals)
	if previous == nil {
		journals = append(journals, journal{Sublayer: next.global.String()})
	}
	newKeys := make(map[string][]string)
	for _, f := range next.filters {
		sub := f.sub.String()
		newKeys[sub] = append(newKeys[sub], f.key.String())
	}
	for i := range journals {
		j := &journals[i]
		if keys := newKeys[j.Sublayer]; len(keys) != 0 {
			if len(j.Keys)+len(keys) > 2048 {
				return fmt.Errorf("APP_NETWORK_JOURNAL_LIMIT")
			}
			j.Keys = append(slices.Clone(j.Keys), keys...)
			delete(newKeys, j.Sublayer)
		}
	}
	if len(newKeys) != 0 {
		return fmt.Errorf("APP_NETWORK_JOURNAL_MISSING")
	}
	m.conf.Journals = journals
	if err := m.save(); err != nil {
		m.conf.Journals = oldJournals
		return err
	}
	err := transaction(m.engine, func() error {
		if previous == nil {
			if err := addSublayer(m.engine, next.global); err != nil {
				return err
			}
		} else {
			for _, f := range previous.filters {
				if err := removeFilter(m.engine, f.key, f.sub); err != nil {
					return err
				}
			}
		}
		for _, f := range next.filters {
			if _, err := addFilter(m.engine, f.key, f.sub, f.spec); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		m.conf.Journals = oldJournals
		return errors.Join(err, m.save())
	}
	m.appNetwork = next
	if previous != nil {
		m.forgetAppNetworkFilters(previous.filters)
	}
	for _, a := range m.links {
		for _, f := range next.filters {
			if f.sub == a.sub {
				a.keys = append(a.keys, f.key)
			}
		}
	}
	if err = m.verifyAppNetwork(); err != nil {
		next.problem = err.Error()
		return errors.Join(err, m.revokeAppNetworkPermits(), m.save())
	}
	return m.save()
}

func (m *Manager) forgetAppNetworkFilters(filters []appNetworkFilter) {
	keys := make(map[windows.GUID]bool, len(filters))
	names := make(map[string]bool, len(filters))
	for _, f := range filters {
		keys[f.key] = true
		names[f.key.String()] = true
	}
	for _, a := range m.links {
		a.keys = slices.DeleteFunc(a.keys, func(key windows.GUID) bool { return keys[key] })
	}
	for i := range m.conf.Journals {
		j := &m.conf.Journals[i]
		j.Keys = slices.DeleteFunc(j.Keys, func(key string) bool { return names[key] })
	}
}

func (m *Manager) verifyAppNetwork() error {
	for _, f := range m.appNetwork.filters {
		if err := verifyFilter(m.engine, f.key, f.sub, f.spec); err != nil {
			return err
		}
	}
	return nil
}

// Requires m.mu. Keep the endpoint deny and application blocks across detach.
func (m *Manager) revokeAppNetworkPermits() error {
	s := m.appNetwork
	var removed []appNetworkFilter
	err := transaction(m.engine, func() error {
		for _, f := range s.filters {
			if f.spec.Permit {
				if err := removeFilter(m.engine, f.key, f.sub); err != nil {
					return err
				}
				removed = append(removed, f)
			}
		}
		return nil
	})
	if err != nil {
		s.problem = err.Error()
		return err
	}
	s.filters = slices.DeleteFunc(s.filters, func(f appNetworkFilter) bool { return f.spec.Permit })
	s.luid = 0
	m.forgetAppNetworkFilters(removed)
	return m.save()
}

func (m *Manager) ClearAppNetwork() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.appNetwork
	if s == nil {
		return nil
	}
	err := transaction(m.engine, func() error {
		for _, f := range s.filters {
			if err := removeFilter(m.engine, f.key, f.sub); err != nil {
				return err
			}
		}
		return m.removeOwnedSublayer(s.global)
	})
	if err != nil {
		s.problem = err.Error()
		return err
	}
	m.forgetAppNetworkFilters(s.filters)
	journals := m.conf.Journals
	m.conf.Journals = slices.DeleteFunc(slices.Clone(journals), func(j journal) bool { return j.Sublayer == s.global.String() })
	if err := m.save(); err != nil {
		m.conf.Journals = journals
		s.problem = err.Error()
		return err
	}
	m.appNetwork = nil
	return nil
}

func (m *Manager) AppNetworkStatus() AppNetworkStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.appNetwork
	if s == nil {
		return AppNetworkStatus{State: "off", AppNetworkConfiguration: AppNetworkConfiguration{Applications: []AppNetworkApplication{}}}
	}
	if err := m.verifyAppNetwork(); err != nil {
		s.problem = err.Error()
		if s.luid != 0 {
			_ = m.revokeAppNetworkPermits()
		}
	}
	state := "blocked"
	switch {
	case s.problem != "":
		state = "error"
	case s.luid != 0:
		state = "proxy-configured"
	case s.config.hasProxyApps():
		state = "proxy-disconnected"
	case s.config.Port != 0:
		state = "proxy-guarded"
	}
	return AppNetworkStatus{
		State: state, Problem: s.problem,
		AppNetworkConfiguration: AppNetworkConfiguration{Port: s.config.Port, Applications: slices.Clone(s.config.Applications)},
	}
}
