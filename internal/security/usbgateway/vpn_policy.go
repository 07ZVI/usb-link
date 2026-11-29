package usbgateway

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"

	"suhang/usbnet/internal/security/appfirewall"
	"suhang/usbnet/internal/transport/vpntunnel"
)

type VPNRule struct {
	Path   string `json:"path"`
	Mode   string `json:"mode"`
	SHA256 string `json:"sha256,omitempty"`
}

type VPNConfig struct {
	UpstreamMode string    `json:"upstream_mode"`
	Port         uint16    `json:"port"`
	Rules        []VPNRule `json:"rules"`
	Password     string    `json:"password,omitempty"`
}

// Stored ports outside the uint16 range are treated like an omitted port.
// Desktop IPC has its own typed request and rejects out-of-range values.
func (c *VPNConfig) UnmarshalJSON(data []byte) error {
	type fields VPNConfig
	record := struct {
		*fields
		Port json.RawMessage `json:"port"`
	}{fields: (*fields)(c)}
	if err := json.Unmarshal(data, &record); err != nil {
		return err
	}
	if len(record.Port) != 0 {
		var port uint16
		if err := json.Unmarshal(record.Port, &port); err != nil {
			port = 0
		}
		c.Port = port
	}
	return nil
}

// VPNStatus deliberately has no field capable of carrying the password.
type VPNStatus struct {
	UpstreamMode string    `json:"upstream_mode"`
	Port         uint16    `json:"port"`
	Rules        []VPNRule `json:"rules"`
	HasPassword  bool      `json:"has_password"`
	Enabled      bool      `json:"enabled"`
	State        string    `json:"state"`
	Problem      string    `json:"problem,omitempty"`
}

func (c VPNConfig) status() VPNStatus {
	c = c.normalized()
	return VPNStatus{UpstreamMode: c.UpstreamMode, Port: c.Port, Rules: c.Rules, HasPassword: c.Password != "", State: "off"}
}

type vpnScope struct {
	weight     uint64
	prefix     netip.Prefix
	port       uint16
	protocol   uint8
	attachment bool
	sourceUSB  bool
}

const (
	defaultSSPort        = 8889
	defaultSOCKSPort     = 1080
	defaultIPadSOCKSPort = 1096
	upstreamIPadSOCKS5   = "ipad-socks5"
	ipadProxyHost        = "10.6.9.3"
)

func (c VPNConfig) proxyHost() string {
	if c.UpstreamMode == upstreamIPadSOCKS5 {
		return ipadProxyHost
	}
	return AppNetworkMacIP
}

func (c VPNConfig) normalized() VPNConfig {
	if c.UpstreamMode == "" {
		c.UpstreamMode = vpntunnel.UpstreamSS
	}
	if c.Port == 0 {
		if c.UpstreamMode == upstreamIPadSOCKS5 {
			c.Port = defaultIPadSOCKSPort
		} else if c.UpstreamMode == vpntunnel.UpstreamSOCKS5 {
			c.Port = defaultSOCKSPort
		} else {
			c.Port = defaultSSPort
		}
	}
	return c
}

func (c VPNConfig) withSavedUpstream(saved VPNConfig) VPNConfig {
	if c.UpstreamMode == "" && c.Port == 0 {
		c.UpstreamMode, c.Port = saved.UpstreamMode, saved.Port
	}
	if c.Password == "" {
		c.Password = saved.Password
	}
	return c.normalized()
}

func (c VPNConfig) ValidateUpstream() error {
	return c.validateUpstream(true)
}

func (c VPNConfig) validateUpstream(requirePassword bool) error {
	c = c.normalized()
	if c.UpstreamMode != vpntunnel.UpstreamSS && c.UpstreamMode != vpntunnel.UpstreamSOCKS5 && c.UpstreamMode != upstreamIPadSOCKS5 {
		return fmt.Errorf("VPN_UPSTREAM_MODE_INVALID")
	}
	if vpnLocalServicePort(c.Port) {
		return fmt.Errorf("VPN_PROXY_PORT_INVALID")
	}
	if requirePassword && c.UpstreamMode == vpntunnel.UpstreamSS && c.Password == "" {
		return fmt.Errorf("VPN_SS_PASSWORD_REQUIRED")
	}
	return nil
}

func vpnLocalServicePort(port uint16) bool {
	return port == 22 || port == 445 || port == 10690 ||
		port >= 47984 && port <= 47990 || port >= 47998 && port <= 48010
}

func (c VPNConfig) migrateStored() VPNConfig {
	// Old SOCKS-only receipts used a nonzero port without a mode.
	switch {
	case c.UpstreamMode == "gateway":
		c.UpstreamMode = vpntunnel.UpstreamSS
	case c.UpstreamMode == "" && c.Port != 0 && !vpnLocalServicePort(c.Port):
		c.UpstreamMode = vpntunnel.UpstreamSOCKS5
	}
	if vpnLocalServicePort(c.Port) {
		c.Port = 0
	}
	return c.normalized()
}

func (c VPNConfig) validateRules(stored bool) error {
	if len(c.Rules) > 128 {
		return fmt.Errorf("APP_NETWORK_APPLICATION_LIMIT")
	}
	seen := make(map[string]bool)
	for _, r := range c.Rules {
		key := strings.ToLower(r.Path)
		digest, err := hex.DecodeString(r.SHA256)
		if !appfirewall.ValidProgramPath(r.Path) || seen[key] ||
			(r.Mode != vpntunnel.ModeVPN && r.Mode != vpntunnel.ModeBlock && r.Mode != vpntunnel.ModeDirect) ||
			(r.SHA256 != "" && (err != nil || len(digest) != 32)) ||
			(stored && r.Mode != vpntunnel.ModeBlock && len(digest) != 32) {
			return fmt.Errorf("APP_NETWORK_APPLICATION_INVALID")
		}
		seen[key] = true
	}
	return nil
}

func vpnFilter(ipv6 bool, permit bool, weight uint64, app string, prefix netip.Prefix, luid uint64, port uint16, protocol uint8) Specification {
	layer := applicationLayers[0]
	if ipv6 {
		layer = applicationLayers[2]
	}
	spec := Specification{Layer: layer, Permit: permit, Application: app, LUID: luid, vpn: vpnScope{weight: weight, prefix: prefix, port: port, protocol: protocol}}
	if luid != 0 {
		spec.InterfaceField = nextHopInterface
	}
	return spec
}

// Keep Mac-local traffic in the USB attachment policy, independent of
// Wintun, and prevent existing application USB grants from forwarding via Mac.
func macAttachmentVPNPolicy(luid uint64, shared bool, self string) []Specification {
	mac := netip.PrefixFrom(netip.MustParseAddr(vpntunnel.MacUSBIP), 32)
	var specs []Specification
	for _, layer := range applicationLayers[:2] {
		specs = append(specs, Specification{Layer: layer, LUID: luid, InterfaceField: localInterface, Permit: true,
			vpn: vpnScope{weight: 400, prefix: mac, attachment: true, sourceUSB: true}})
	}
	if shared {
		return specs
	}
	for _, field := range []string{nextHopInterface, arrivalInterface} {
		local := Specification{Layer: applicationLayers[0], LUID: luid, InterfaceField: field, Permit: true,
			vpn: vpnScope{weight: 400, prefix: mac, attachment: true, sourceUSB: true}}
		specs = append(specs, local,
			Specification{Layer: applicationLayers[0], LUID: luid, InterfaceField: field, Permit: true, Application: self,
				vpn: vpnScope{weight: 350, attachment: true, sourceUSB: true}},
			Specification{Layer: applicationLayers[0], LUID: luid, InterfaceField: field,
				vpn: vpnScope{weight: 325, attachment: true}})
	}
	return specs
}
