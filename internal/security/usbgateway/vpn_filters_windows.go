//go:build windows && amd64

package usbgateway

import (
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"

	"golang.org/x/sys/windows"
	"suhang/usbnet/internal/transport/vpntunnel"
)

func vpnSpecifications(config VPNConfig, self string, luid uint64) ([]Specification, error) {
	var specs []Specification
	none := netip.Prefix{}
	endpoint := netip.PrefixFrom(netip.MustParseAddr(config.proxyHost()), 32)
	for _, proto := range []uint8{6, 17} {
		if config.Port != 0 && config.ValidateUpstream() == nil {
			specs = append(specs,
				vpnFilter(false, true, 800, self, endpoint, 0, config.Port, proto),
				vpnFilter(false, false, 750, "", endpoint, 0, config.Port, proto))
		}
	}
	for _, rule := range config.Rules {
		if rule.Mode == vpntunnel.ModeBlock {
			for _, v6 := range []bool{false, true} {
				specs = append(specs, vpnFilter(v6, false, 650, rule.Path, none, 0, 0, 0))
			}
		}
	}
	if len(specs) != 0 || luid != 0 {
		// Keep the existing USB gateway as the authority for local .2/.3.
		specs = append(specs, vpnFilter(false, true, 700, "", usbSubnet, 0, 0, 0))
	}
	if luid == 0 {
		return specs, nil
	}
	specs = append(specs, vpnFilter(false, true, 600, self, none, 0, 0, 0),
		vpnFilter(false, true, 550, "", none, luid, 0, 0))
	// The Windows DNS Client shares svchost.exe with other services. Allow its
	// synthetic DNS endpoint above app blocks, while keeping those blocks for
	// all other destinations and keeping physical-interface DNS blocked.
	systemDir, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	dnsClient := filepath.Join(systemDir, "svchost.exe")
	dnsEndpoint := netip.PrefixFrom(netip.MustParseAddr(vpntunnel.TunnelDNSAddress), 32)
	for _, proto := range []uint8{6, 17} {
		specs = append(specs, vpnFilter(false, true, 675, dnsClient, dnsEndpoint, luid, 53, proto))
	}
	// Route-local DNS would otherwise bypass the /1 routes.
	for _, v6 := range []bool{false, true} {
		specs = append(specs, vpnFilter(v6, false, 100, "", none, 0, 0, 0))
		for _, proto := range []uint8{6, 17} {
			specs = append(specs, vpnFilter(v6, false, 500, "", none, 0, 53, proto))
		}
	}
	for _, text := range []string{"127.0.0.0/8", "224.0.0.0/4", "255.255.255.255/32", "::1/128", "ff00::/8"} {
		prefix := netip.MustParsePrefix(text)
		specs = append(specs, vpnFilter(prefix.Addr().Is6(), true, 400, "", prefix, 0, 0, 0))
	}
	routes, err := vpntunnel.LocalRoutes(luid)
	if err != nil {
		return nil, err
	}
	for _, route := range routes {
		if !route.Prefix.Addr().IsPrivate() && !route.Prefix.Addr().IsLinkLocalUnicast() {
			continue
		}
		specs = append(specs, vpnFilter(route.Prefix.Addr().Is6(), true, 400, "", route.Prefix, route.LUID, 0, 0))
	}
	return specs, nil
}

// replaceVPNFilters runs under m.mu. Journal the union so a crash either side
// of the BFE transaction can remove the exact objects that were committed.
func (m *Manager) replaceVPNFilters(specs []Specification) error {
	old := m.vpnFilters
	if old == nil && len(specs) == 0 {
		return nil
	}
	if old != nil && len(old.filters) == len(specs) && len(specs) > 0 {
		unchanged := true
		for i, filter := range old.filters {
			if filter.spec != specs[i] {
				unchanged = false
				break
			}
		}
		if unchanged {
			return m.save()
		}
	}
	if len(specs) > 1024 {
		return fmt.Errorf("APP_NETWORK_JOURNAL_LIMIT")
	}
	next := &appNetworkSession{}
	var err error
	if old != nil {
		next.global = old.global
	} else {
		if len(m.conf.Journals) >= 32 {
			return fmt.Errorf("APP_NETWORK_JOURNAL_LIMIT")
		}
		next.global, err = randomGUID()
		if err != nil {
			return err
		}
	}
	var all []string
	if old != nil {
		for _, f := range old.filters {
			all = append(all, f.key.String())
		}
	}
	var keys []string
	for _, spec := range specs {
		if err = next.addSpec(next.global, spec); err != nil {
			return err
		}
		keys = append(keys, next.filters[len(next.filters)-1].key.String())
	}
	journals := m.conf.Journals
	m.setVPNJournal(next.global, append(all, keys...))
	if err = m.save(); err != nil {
		m.conf.Journals = journals
		return err
	}
	err = transaction(m.engine, func() error {
		if old == nil {
			if err := addSublayerWithFlags(m.engine, next.global, 1); err != nil {
				return err
			}
		} else {
			for _, f := range old.filters {
				if err := removeFilter(m.engine, f.key, f.sub); err != nil {
					return err
				}
			}
		}
		for _, f := range next.filters {
			if _, err := addFilter(m.engine, f.key, f.sub, f.spec); err != nil {
				return err
			}
			if err := verifyFilter(m.engine, f.key, f.sub, f.spec); err != nil {
				return err
			}
		}
		if len(keys) == 0 {
			return m.removeOwnedSublayer(next.global)
		}
		return nil
	})
	if err != nil {
		m.conf.Journals = journals
		return errors.Join(err, m.save())
	}
	m.vpnFilters = next
	if len(keys) == 0 {
		m.vpnFilters = nil
	}
	m.setVPNJournal(next.global, keys)
	// The union is already durable. Keep it as a recovery fallback if
	// compaction fails. The operation still needs to report the write error.
	return m.save()
}

func (m *Manager) setVPNJournal(key windows.GUID, keys []string) {
	name := key.String()
	next := slices.DeleteFunc(slices.Clone(m.conf.Journals), func(j journal) bool { return j.Sublayer == name })
	if len(keys) != 0 {
		next = append(next, journal{Sublayer: name, Keys: keys})
	}
	m.conf.Journals = next
}
