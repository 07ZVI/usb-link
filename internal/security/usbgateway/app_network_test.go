package usbgateway

import "testing"

func TestAppNetworkPolicyLimitsProxyToSelectedAppAndUSBEndpoint(t *testing.T) {
	const browser = `C:\Program Files\Browser\browser.exe`
	const other = `C:\Tools\other.exe`
	config := AppNetworkConfiguration{Port: 8080, Applications: []AppNetworkApplication{
		{Path: browser, Mode: "proxy"}, {Path: other, Mode: "block"},
	}}
	if err := config.validate(); err != nil {
		t.Fatal(err)
	}
	global, usb := appNetworkPolicies(config, 19)
	if len(global) != 11 || len(usb) != 2 {
		t.Fatalf("unexpected filters: global=%+v usb=%+v", global, usb)
	}
	for i, want := range []string{browser, other} {
		start := i * (len(applicationLayers) + len(usb))
		for j, layer := range applicationLayers {
			got := global[start+j]
			if got.Application != want || got.Layer != layer || got.Permit || got.LUID != 0 || got.appNetwork.kind != "application-block" {
				t.Fatalf("application block does not cover %s: %+v", layer, got)
			}
		}
	}
	for i, field := range []string{nextHopInterface, arrivalInterface} {
		permit := usb[i]
		if permit != global[4+i] || !permit.Permit || permit.Application != browser || permit.LUID != 19 || permit.InterfaceField != field ||
			permit.Layer != applicationLayers[0] || permit.appNetwork.port != config.Port {
			t.Fatalf("unexpected permit: %+v", permit)
		}
	}
	deny := global[len(global)-1]
	if deny.Permit || deny.Application != "" || deny.LUID != 0 || deny.appNetwork.port != config.Port {
		t.Fatalf("unapproved applications can reach the proxy: %+v", deny)
	}
	permitWeight, permitErr := appNetworkWeight(usb[0])
	for _, spec := range global {
		weight, err := appNetworkWeight(spec)
		if permitErr != nil || err != nil || (!spec.Permit && weight >= permitWeight) {
			t.Fatalf("invalid WFP priority or scope: %+v %d %v", spec, weight, err)
		}
	}

	global, usb = appNetworkPolicies(config, 0)
	if len(global) != 9 || len(usb) != 0 {
		t.Fatalf("disconnected policy: global=%+v usb=%+v", global, usb)
	}
	for _, spec := range global {
		if spec.Permit {
			t.Fatalf("permission survived disconnection: %+v", spec)
		}
	}
}

func TestAppNetworkRejectsInvalidPathsDuplicateProgramsAndReservedPorts(t *testing.T) {
	const program = `C:\Tools\app.exe`
	for _, config := range []AppNetworkConfiguration{
		{Port: 8080, Applications: []AppNetworkApplication{{Path: `\\Mac\file.exe`, Mode: "proxy"}}},
		{Port: 8080, Applications: []AppNetworkApplication{{Path: program, Mode: "proxy"}, {Path: `c:\Tools\APP.exe`, Mode: "block"}}},
		{Applications: []AppNetworkApplication{{Path: program, Mode: "proxy"}}},
		{Port: 10690, Applications: []AppNetworkApplication{{Path: program, Mode: "proxy"}}},
		{Applications: []AppNetworkApplication{{Path: program, Mode: "allow"}}},
	} {
		if err := config.validate(); err == nil {
			t.Fatalf("accepted invalid configuration: %+v", config)
		}
	}
}
