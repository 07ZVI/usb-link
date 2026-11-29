package usbgateway

import (
	"fmt"
	"strings"

	"suhang/usbnet/internal/security/appfirewall"
)

const (
	AppNetworkMacIP  = "10.6.9.2"
	nextHopInterface = "{93ae8f5b-7f6f-4719-98c8-14e97429ef04}"
	arrivalInterface = "{618a9b6d-386b-4136-ad6e-b51587cfb1cd}"
)

type AppNetworkApplication struct {
	Path string `json:"path"`
	Mode string `json:"mode"`
}

type AppNetworkConfiguration struct {
	Port         uint16                  `json:"proxy_port"`
	Applications []AppNetworkApplication `json:"applications"`
}

type AppNetworkStatus struct {
	AppNetworkConfiguration
	State   string `json:"state"`
	Problem string `json:"problem,omitempty"`
}

type appNetworkScope struct {
	kind string
	port uint16
}

func (c AppNetworkConfiguration) validate() error {
	// A policy replacement journals both sets before committing in WFP.
	if len(c.Applications) > 128 {
		return fmt.Errorf("APP_NETWORK_APPLICATION_LIMIT")
	}
	seen := make(map[string]bool, len(c.Applications))
	for _, app := range c.Applications {
		path := strings.ToLower(app.Path)
		if !appfirewall.ValidProgramPath(app.Path) || seen[path] || (app.Mode != "proxy" && app.Mode != "block") {
			return fmt.Errorf("APP_NETWORK_APPLICATION_INVALID")
		}
		seen[path] = true
	}
	if (c.Port == 0 && c.hasProxyApps()) || c.Port == 445 || c.Port == 10690 {
		return fmt.Errorf("APP_NETWORK_PROXY_PORT_INVALID")
	}
	return nil
}

func (c AppNetworkConfiguration) hasProxyApps() bool {
	for _, app := range c.Applications {
		if app.Mode == "proxy" {
			return true
		}
	}
	return false
}

// First-match within each sublayer: an exact proxy permit comes before both
// denies. A separate copy of the permit satisfies the existing USB gate.
// BFE keeps the two sets independent of other Windows firewall policy.
func appNetworkPolicies(c AppNetworkConfiguration, luid uint64) (global, usb []Specification) {
	for _, app := range c.Applications {
		for _, layer := range applicationLayers {
			global = append(global, Specification{Layer: layer, Application: app.Path, appNetwork: appNetworkScope{kind: "application-block"}})
		}
		if app.Mode == "proxy" && luid != 0 {
			// Windows can source .1 from its shared host interface while the
			// packet leaves through the Mac Wintun. Reauthorization of
			// inbound replies has an arrival interface instead of a next hop.
			for _, field := range []string{nextHopInterface, arrivalInterface} {
				spec := Specification{Layer: applicationLayers[0], InterfaceField: field, LUID: luid, Application: app.Path, Permit: true, appNetwork: appNetworkScope{kind: "proxy-permit", port: c.Port}}
				global = append(global, spec)
				usb = append(usb, spec)
			}
		}
	}
	if c.Port != 0 {
		// Even applications with previously granted USB access need an explicit
		// proxy permit. This block also covers a competing route to the same IP.
		global = append(global, Specification{Layer: applicationLayers[0], appNetwork: appNetworkScope{kind: "proxy-block", port: c.Port}})
	}
	return global, usb
}

func appNetworkWeight(s Specification) (uint64, error) {
	switch s.appNetwork.kind {
	case "application-block":
		for _, layer := range applicationLayers {
			if s.Layer == layer && s.Application != "" && !s.Permit && s.LUID == 0 && s.InterfaceField == "" && s.appNetwork.port == 0 {
				return 200, nil
			}
		}
	case "proxy-block":
		if s.Layer == applicationLayers[0] && s.Application == "" && !s.Permit && s.LUID == 0 && s.InterfaceField == "" && s.appNetwork.port != 0 {
			return 200, nil
		}
	case "proxy-permit":
		if s.Layer == applicationLayers[0] && s.Application != "" && s.Permit && s.LUID != 0 && (s.InterfaceField == nextHopInterface || s.InterfaceField == arrivalInterface) && s.appNetwork.port != 0 {
			return 300, nil
		}
	}
	return 0, fmt.Errorf("APP_NETWORK_FILTER_INVALID")
}
