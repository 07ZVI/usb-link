package usbgateway

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
)

func TestVPNPolicyAcceptsThreeModesAndRequiresSavedFingerprints(t *testing.T) {
	path := `C:\Programs\Example.exe`
	for _, mode := range []string{"vpn-allow", "direct", "block"} {
		c := VPNConfig{Port: 1080, Rules: []VPNRule{{Path: path, Mode: mode}}}
		if err := c.validateRules(false); err != nil {
			t.Fatalf("%s draft: %v", mode, err)
		}
		if err := c.validateRules(true); (err != nil) != (mode != "block") {
			t.Fatalf("%s stored rule without fingerprint: %v", mode, err)
		}
		c.Rules[0].SHA256 = strings.Repeat("ab", 32)
		if err := c.validateRules(true); err != nil {
			t.Fatalf("%s stored rule: %v", mode, err)
		}
		c.Rules = append(c.Rules, VPNRule{Path: strings.ToUpper(path), Mode: "block"})
		if c.validateRules(false) == nil {
			t.Fatal("accepted two rules for the same Windows path")
		}
	}
}

func TestVPNUpstreamMigrationAndValidation(t *testing.T) {
	for _, tc := range []struct {
		in      VPNConfig
		mode    string
		port    uint16
		problem string
	}{
		{VPNConfig{}, "ss", 8889, "VPN_SS_PASSWORD_REQUIRED"},
		{VPNConfig{Port: 9000, Password: "fixture"}, "ss", 9000, ""},
		{VPNConfig{UpstreamMode: "ipad-socks5"}, "ipad-socks5", 1096, ""},
		{VPNConfig{UpstreamMode: "ipad-socks5", Port: 18083}, "ipad-socks5", 18083, ""},
		{VPNConfig{UpstreamMode: "socks5"}, "socks5", 1080, ""},
		{VPNConfig{UpstreamMode: "automatic"}, "automatic", 8889, "VPN_UPSTREAM_MODE_INVALID"},
	} {
		got := tc.in.normalized()
		err := got.ValidateUpstream()
		if got.UpstreamMode != tc.mode || got.Port != tc.port ||
			(err == nil) != (tc.problem == "") || err != nil && err.Error() != tc.problem {
			t.Fatalf("%+v normalized to %+v with %v", tc.in, got, err)
		}
	}
	for _, mode := range []string{"ss", "socks5"} {
		for _, port := range []uint16{22, 445, 10690, 47984, 47990, 47998, 48010} {
			if (VPNConfig{UpstreamMode: mode, Port: port, Password: "fixture"}).ValidateUpstream() == nil {
				t.Fatalf("%s accepted reserved port %d", mode, port)
			}
		}
	}
	for _, tc := range []struct {
		data string
		mode string
		port uint16
	}{
		{`{"upstream_mode":"gateway"}`, "ss", 8889},
		{`{"upstream_mode":"gateway","port":22}`, "ss", 8889},
		{`{"upstream_mode":"gateway","port":65536}`, "ss", 8889},
		{`{"upstream_mode":"socks5","port":-1}`, "socks5", 1080},
		{`{"upstream_mode":"gateway","port":9000}`, "ss", 9000},
		{`{"port":1080}`, "socks5", 1080},
		{`{"port":22}`, "ss", 8889},
	} {
		c := VPNConfig{Rules: []VPNRule{{Path: `C:\Tools\stream.exe`, Mode: "block"}}}
		if err := json.Unmarshal([]byte(tc.data), &c); err != nil {
			t.Fatal(err)
		}
		got := c.migrateStored()
		if got.UpstreamMode != tc.mode || got.Port != tc.port || len(got.Rules) != 1 || got.Rules[0] != c.Rules[0] {
			t.Fatalf("legacy config migrated incorrectly: %+v", got)
		}
	}
}

func TestVPNStatusRedactionAndPasswordPreservation(t *testing.T) {
	const password = "password-never-on-status"
	saved := VPNConfig{UpstreamMode: "ss", Port: 9000, Password: password}
	for _, update := range []VPNConfig{
		{Rules: []VPNRule{{Path: `C:\Tools	est.exe`, Mode: "block"}}},
		{UpstreamMode: "ss", Port: 9001},
		{UpstreamMode: "socks5"},
	} {
		config := update.withSavedUpstream(saved)
		if config.Password != password || config.ValidateUpstream() != nil {
			t.Fatal("blank update lost stored password")
		}
		wire, err := json.Marshal(config.status())
		var fields map[string]json.RawMessage
		if err != nil || json.Unmarshal(wire, &fields) != nil || string(fields["has_password"]) != "true" ||
			fields["password"] != nil || strings.Contains(string(wire), password) {
			t.Fatal("status disclosed password or omitted presence")
		}
	}
	if (VPNConfig{Password: "replacement"}).withSavedUpstream(saved).Password != "replacement" {
		t.Fatal("explicit password update was discarded")
	}
	if config := (VPNConfig{}).withSavedUpstream(saved); config.Port != 9000 || config.UpstreamMode != "ss" {
		t.Fatal("rules-only update replaced saved upstream")
	}
}

func TestMacLocalPolicyIsIndependentOfVPNAndUSBUplinkIsCoreOnly(t *testing.T) {
	if specs := macAttachmentVPNPolicy(42, true, "core.exe"); len(specs) != 0 {
		t.Fatalf("shared host should not install attachment guard permits: %+v", specs)
	}
	guards, local := 0, 0
	for _, s := range macAttachmentVPNPolicy(42, false, "core.exe") {
		if s.LUID != 42 || !s.vpn.attachment {
			t.Fatalf("unscoped attachment filter: %+v", s)
		}
		if s.InterfaceField == localInterface {
			t.Fatalf("attachment guard must not use localInterface (would bypass BasePolicy): %+v", s)
		}
		switch {
		case !s.Permit:
			guards++
		case s.vpn.prefix.IsValid():
			local++
			if s.vpn.prefix.String() != "10.6.9.2/32" || s.Application != "" || !s.vpn.sourceUSB {
				t.Fatalf("local bypass is wider than the Mac peer: %+v", s)
			}
		default:
			if s.Application != "core.exe" || !s.vpn.sourceUSB {
				t.Fatalf("non-core USB uplink permit: %+v", s)
			}
		}
	}
	if local != 2 || guards != 2 {
		t.Fatalf("missing local or USB guard filters: local=%d guards=%d", local, guards)
	}
	if s := vpnFilter(true, false, 100, "", netip.Prefix{}, 0, 53, 17); s.Layer != applicationLayers[2] {
		t.Fatalf("IPv6 DNS block attached to the wrong WFP layer: %+v", s)
	}
}
