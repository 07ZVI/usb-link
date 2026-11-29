//go:build windows && amd64

package ipadncm

import (
	"encoding/json"
	"testing"

	"suhang/usbnet/internal/security/usbgateway"
)

func TestVPNDesktopProxyActions(t *testing.T) {
	id := "1234567890abcdef1234567890abcdef"
	var decoded desktopRequest
	if err := json.Unmarshal([]byte(`{"action":"vpn-probe","request_id":"`+id+`","upstream_mode":"ss","port":8889,"password":"fixture"}`), &decoded); err != nil {
		t.Fatalf("unmarshal vpn-probe: %v", err)
	}
	if decoded.Password != "fixture" {
		t.Fatalf("expected decoded password, got %q", decoded.Password)
	}
	for _, mode := range []string{"ss", "socks5"} {
		probe := desktopRequest{Action: "vpn-probe", RequestID: id, UpstreamMode: mode}
		if mode == "ss" {
			probe.Password = "fixture"
		}
		if !vpnDesktopAction(probe.Action) || !validVPNAction(probe) {
			t.Fatalf("%s probe was rejected", mode)
		}
		probe.Enabled = true
		if validVPNAction(probe) {
			t.Fatal("probe may not mutate the switch")
		}
		toggle := desktopRequest{Action: "vpn-apply", RequestID: id, UpstreamMode: mode, VPNToggle: true, Enabled: true}
		if !validVPNAction(toggle) {
			t.Fatalf("%s switch using saved settings was rejected", mode)
		}
		toggle.VPNRules = []usbgateway.VPNRule{{Path: `C:\Program.exe`, Mode: "vpn-allow"}}
		if validVPNAction(toggle) {
			t.Fatal("switch must preserve saved rules and reject rule edits")
		}
	}
	if validVPNAction(desktopRequest{Action: "vpn-refresh", RequestID: id, Password: "fixture"}) {
		t.Fatal("read-only status request accepted a credential")
	}
	if !vpnDesktopAction("vpn-password-read") || !validVPNAction(desktopRequest{Action: "vpn-password-read", RequestID: id}) {
		t.Fatal("explicit password read request was rejected")
	}
	if validVPNAction(desktopRequest{Action: "vpn-password-read", RequestID: id, Password: "fixture"}) ||
		validVPNAction(desktopRequest{Action: "vpn-password-read", RequestID: id, Port: 8889}) {
		t.Fatal("explicit password read accepted unexpected parameters")
	}
}
