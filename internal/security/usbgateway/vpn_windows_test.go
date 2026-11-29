//go:build windows && amd64

package usbgateway

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
	"suhang/usbnet/internal/transport/vpntunnel"
)

func TestVPNProxyFiltersLeaveMacLocalServicesIndependent(t *testing.T) {
	const core = `C:\Tools\suhang-usbnet.exe`
	const blocked = `C:\Tools\example.exe`
	for _, config := range []VPNConfig{
		{UpstreamMode: "ss", Port: 8889, Password: "fixture"},
		{UpstreamMode: "socks5", Port: 1080},
		{UpstreamMode: upstreamIPadSOCKS5, Port: 1096},
	} {
		config.Rules = []VPNRule{{Path: blocked, Mode: "block"}}
		specs, err := vpnSpecifications(config, core, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, protocol := range []uint8{6, 17} {
			permits, blocks := 0, 0
			for _, spec := range specs {
				if spec.vpn.protocol != protocol || spec.vpn.port != config.Port || spec.vpn.prefix.String() != config.proxyHost()+"/32" {
					continue
				}
				if spec.Permit && spec.Application == core && spec.vpn.weight > 750 {
					permits++
				}
				if !spec.Permit && spec.Application == "" && spec.vpn.weight > 700 {
					blocks++
				}
			}
			if permits != 1 || blocks != 1 {
				t.Fatalf("%s protocol %d proxy access: %d permits, %d guards", config.UpstreamMode, protocol, permits, blocks)
			}
		}
		local := 0
		for _, spec := range specs {
			if spec.Permit && spec.vpn.prefix == usbSubnet && spec.vpn.port == 0 && spec.vpn.weight > 650 {
				local++
			}
		}
		if local != 1 {
			t.Fatal("USB direct traffic must be exempt from offline application blocks")
		}
	}
}

func TestClearVPNForExitPreservesSavedSettings(t *testing.T) {
	dir := t.TempDir()
	config := VPNConfig{UpstreamMode: "ss", Port: 9000, Password: "fixture", Rules: []VPNRule{{Path: `C:\Tools\example.exe`, Mode: "block"}}}
	manager := &Manager{path: filepath.Join(dir, "usb-gateway.json"), conf: configuration{Version: 1, VPN: config}}
	if err := manager.ClearVPNForExit(); err != nil {
		t.Fatal(err)
	}
	reloaded := &Manager{path: manager.path}
	if err := reloaded.load(); err != nil {
		t.Fatal(err)
	}
	saved := reloaded.conf.VPN
	if saved.UpstreamMode != config.UpstreamMode || saved.Port != config.Port || saved.Password != config.Password ||
		len(saved.Rules) != 1 || saved.Rules[0] != config.Rules[0] || reloaded.conf.VPNRoutes != nil || reloaded.VPNStatus().Enabled {
		t.Fatal("exit should leave the saved configuration available with the tunnel off")
	}
}

func TestRecoverVPNAtStartupValidatesReceiptsBeforeNativeWork(t *testing.T) {
	dir := t.TempDir()
	if err := RecoverVPNAtStartup(dir); err != nil {
		t.Fatalf("empty startup should need no native recovery: %v", err)
	}
	path := filepath.Join(dir, "usb-gateway.json")
	receipt := []byte(`{"version":1,"vpn_routes":{"luid":123},"vpn":{"upstream_mode":"ss","port":8889}}`)
	if err := os.WriteFile(path, receipt, 0600); err != nil {
		t.Fatal(err)
	}
	if err := RecoverVPNAtStartup(dir); err == nil || err.Error() != "VPN_ROUTE_IDENTITY" {
		t.Fatalf("inconsistent adapter identity admitted: %v", err)
	}
	receipt = []byte(`{"version":1,"vpn":{"upstream_mode":"gateway"}}`)
	if err := os.WriteFile(path, receipt, 0600); err != nil {
		t.Fatal(err)
	}
	manager := &Manager{path: path}
	if err := manager.load(); err != nil {
		t.Fatal(err)
	}
	status, err := json.Marshal(manager.VPNStatus())
	if err != nil || manager.VPNStatus().Enabled || manager.VPNStatus().UpstreamMode != "ss" || manager.VPNStatus().Port != 8889 || manager.VPNStatus().HasPassword {
		t.Fatalf("old receipt did not produce an off, unconfigured SS status: %s (%v)", status, err)
	}
}

func TestVPNStartRecoversOldRouteJournalBeforeReservingNewOne(t *testing.T) {
	previous := &vpntunnel.RouteJournal{LUID: 123, Index: 31}
	manager := &Manager{path: filepath.Join(t.TempDir(), "usb-gateway.json"), conf: configuration{Version: 1, VPNRoutes: previous}}
	block := errors.New("adapter still in use")
	if err := manager.reserveVPNRoutes(func(vpntunnel.RouteJournal) error { return block }, func() error {
		t.Fatal("adapter check ran after recovery failed")
		return nil
	}); !errors.Is(err, block) || manager.conf.VPNRoutes != previous {
		t.Fatalf("failed recovery must preserve the old journal: %v", err)
	}
	recovered := false
	if err := manager.reserveVPNRoutes(func(journal vpntunnel.RouteJournal) error {
		if journal != *previous {
			t.Fatalf("unexpected recovery journal: %+v", journal)
		}
		recovered = true
		return nil
	}, func() error {
		if !recovered {
			t.Fatal("adapter absence checked before recovery")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	reloaded := &Manager{path: manager.path}
	if err := reloaded.load(); err != nil || reloaded.conf.VPNRoutes == nil || *reloaded.conf.VPNRoutes != (vpntunnel.RouteJournal{}) {
		t.Fatalf("new reservation was not persisted: %+v (%v)", reloaded.conf.VPNRoutes, err)
	}
}

func TestVPNSystemDNSExceptionIsLimitedToTunnel(t *testing.T) {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	client := filepath.Join(dir, "svchost.exe")
	const tunnelLUID = 31
	config := VPNConfig{Rules: []VPNRule{{Path: client, Mode: "block"}}}
	specs, err := vpnSpecifications(config, `C:\Tools\USB-Link.exe`, tunnelLUID)
	if err != nil {
		t.Fatal(err)
	}
	want := netip.MustParsePrefix("10.6.11.2/32")
	protocols := make(map[uint8]bool)
	blocked := false
	for _, spec := range specs {
		if spec.Application != client {
			continue
		}
		if !spec.Permit {
			blocked = true
			continue
		}
		if spec.LUID != tunnelLUID || spec.InterfaceField != nextHopInterface || spec.vpn.prefix != want || spec.vpn.port != 53 || spec.vpn.weight <= 650 {
			t.Fatalf("DNS exception exceeded its scope: %+v", spec)
		}
		protocols[spec.vpn.protocol] = true
	}
	if !blocked || len(protocols) != 2 || !protocols[6] || !protocols[17] {
		t.Fatalf("expected a limited TCP/UDP DNS exception alongside the block: %v (block %t)", protocols, blocked)
	}
}

func TestVPNNewUpstreamWaitsForItsOwnHealthCheck(t *testing.T) {
	session := &vpnSession{}
	first := VPNConfig{UpstreamMode: "socks5", Port: 1080}
	session.setRules(first)
	t.Cleanup(func() { session.cancel() })
	session.disconnected = false
	session.setRules(first)
	if session.disconnected {
		t.Fatal("unchanged upstream lost its known health")
	}
	second := VPNConfig{UpstreamMode: "ss", Port: 8890, Password: "fixture"}
	session.setRules(second)
	if !session.disconnected || session.config.UpstreamMode != "ss" {
		t.Fatal("replacement SS upstream inherited the previous connection status")
	}
	manager := &Manager{path: filepath.Join(t.TempDir(), "usb-gateway.json"), conf: configuration{Version: 1, VPN: first}}
	if err := manager.commitVPNConfig(second, nil); err != nil {
		t.Fatal(err)
	}
	restarted := &Manager{path: manager.path}
	if err := restarted.load(); err != nil || restarted.conf.VPN.UpstreamMode != "ss" || restarted.conf.VPN.Port != 8890 {
		t.Fatalf("restarted manager did not read the saved SS mode and port: %v", err)
	}
}
