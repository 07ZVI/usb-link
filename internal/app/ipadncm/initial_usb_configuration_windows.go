//go:build windows && amd64

package ipadncm

import (
	"context"
	"strings"
	"suhang/usbnet/internal/security/deviceguard"
	"suhang/usbnet/internal/transport/ipadsession"
	"time"
)

func initialUSBConfigurationIdentity(s Snapshot) (initialUSBConfigurationTarget, bool) {
	if s.Error != "" || s.HubErrors != 0 || s.ConnectionReadErrors != 0 || len(s.ConnectionReadErrorCodes) != 0 || len(s.Devices) != 1 {
		return initialUSBConfigurationTarget{}, false
	}
	d := s.Devices[0]
	t := initialUSBConfigurationTarget{root: exactIPadRoot(s), hub: d.hub, port: d.port, pid: d.pid, bcd: d.usbBCDDevice, serial: d.usbSerial, product: d.USBProduct}
	return t, len(d.Errors) == 0 && d.PID == "12AB" && d.USBDescriptorIdentityVerified && d.usbIdentityPortStable && ipadsession.ValidUSBDescriptorIdentity(t.serial, t.product) && t.same(t)
}

func initialUSBConfigurationWaitTarget(s Snapshot) (initialUSBConfigurationTarget, bool) {
	t, ok := initialUSBConfigurationIdentity(s)
	return t, ok && s.Devices[0].CurrentConfiguration == 0 && networkUSBPreflight(s.Devices[0].Configurations, 3)
}

func iPadMediaDriverTarget(s Snapshot) (initialUSBConfigurationTarget, bool) {
	target, ok := initialUSBConfigurationIdentity(s)
	if !ok || s.Devices[0].CurrentConfiguration != 1 {
		return initialUSBConfigurationTarget{}, false
	}
	for _, node := range s.Nodes {
		if strings.EqualFold(node.instanceID, target.root) && strings.EqualFold(node.Service, "WUDFWpdMtp") && node.Problem == 0 && node.StateError == "" {
			return target, true
		}
	}
	return initialUSBConfigurationTarget{}, false
}

// Driver setup and readback are scoped to the same physical attachment.
// Network authorization runs independently after the new binding is observed.
func IPadMediaDriverPreparation(ctx context.Context) (before Snapshot, verify func() bool, waitForBinding func() string) {
	read := func() Snapshot { return readIPadDriverSnapshot(ctx) }
	s := read()
	target, ok := iPadMediaDriverTarget(s)
	if !ok || ctx.Err() != nil {
		return Snapshot{}, nil, nil
	}
	verify = func() bool {
		if ctx.Err() != nil || !deviceguard.CheckUSBForAdmission(ctx, target.root).Admit {
			return false
		}
		fresh, ok := iPadMediaDriverTarget(read())
		return ok && target.same(fresh) && ctx.Err() == nil
	}
	return s, verify, func() string { return waitForIPadDriverBinding(ctx, target, read) }
}

func readIPadDriverSnapshot(ctx context.Context) Snapshot {
	readCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	return inventory(readCtx)
}

// Preserve the authorized attachment across Plug and Play re-enumeration.
// The normal connection flow still owns USB authorization and mode switching.
func IPadDriverBindingReadback(ctx context.Context, before Snapshot) func() string {
	target, ok := initialUSBConfigurationIdentity(before)
	if !ok || ctx.Err() != nil {
		return nil
	}
	return func() string {
		return waitForIPadDriverBinding(ctx, target, func() Snapshot { return readIPadDriverSnapshot(ctx) })
	}
}

func IPadOfficialDriverBound(s Snapshot) bool {
	root := exactIPadRoot(s)
	if root == "" {
		return false
	}
	for _, node := range s.Nodes {
		if strings.EqualFold(node.instanceID, root) && strings.EqualFold(node.Service, "usbccgp") && node.Problem == 0 && node.StateError == "" {
			for _, filter := range node.LowerFilters {
				if strings.EqualFold(filter, "AppleLowerFilter") {
					return true
				}
			}
		}
	}
	return false
}

func waitForIPadDriverBinding(ctx context.Context, target initialUSBConfigurationTarget, read func() Snapshot) string {
	var notices <-chan struct{}
	if changes, unsubscribe, err := deviceguard.SubscribeChanges(); err == nil {
		notices = changes
		defer unsubscribe()
	}
	state := awaitInitialUSBConfiguration(ctx, notices, 10*time.Second, 500*time.Millisecond, func(cacheCtx context.Context) string {
		_, presence := idleUSBPresence(cacheCtx)
		if presence.readable && !presence.absent && (!presence.candidate || !strings.EqualFold(presence.identity, target.root)) {
			return "INITIAL_CONFIGURATION_TARGET_CHANGED_OR_UNREADABLE"
		}
		if !presence.candidate {
			return initialConfigurationPending
		}
		cached := inventoryProduct(cacheCtx, target.pid)
		if cached.Error != "" || cached.HubErrors != 0 || cached.ConnectionReadErrors != 0 || len(cached.Devices) == 0 {
			return initialConfigurationPending
		}
		if len(cached.Devices) != 1 {
			return "INITIAL_CONFIGURATION_TARGET_CHANGED_OR_UNREADABLE"
		}
		d := cached.Devices[0]
		if !strings.EqualFold(d.hub, target.hub) || d.port != target.port || d.pid != target.pid || d.usbBCDDevice != target.bcd {
			return "INITIAL_CONFIGURATION_TARGET_CHANGED_OR_UNREADABLE"
		}
		switch d.CurrentConfiguration {
		case 3, 5:
			pnp := inventoryPnP(cacheCtx)
			pnp.Devices = cached.Devices
			if pnp.Error != "" || !IPadOfficialDriverBound(pnp) {
				return initialConfigurationPending
			}
			return "INITIAL_CONFIGURATION_CACHE_READY"
		case 0, 1, 2:
			return initialConfigurationPending
		default:
			return "INITIAL_CONFIGURATION_UNSUPPORTED"
		}
	}, func() bool {
		s := read()
		fresh, ok := initialUSBConfigurationIdentity(s)
		return ok && target.same(fresh) && IPadOfficialDriverBound(s) && networkOnlyUSBEligible(s)
	})
	switch state {
	case "INITIAL_CONFIGURATION_VERIFIED_NOT_AUTHORIZED":
		return ""
	case "INITIAL_CONFIGURATION_CANCELLED", "INITIAL_CONFIGURATION_TARGET_CHANGED_OR_UNREADABLE":
		return "DRIVER_CURRENT_USB_AUTHORIZATION_LOST"
	default:
		return "IPAD_OFFICIAL_DRIVER_BINDING_NOT_READY"
	}
}

func waitInitialUSBConfiguration(ctx context.Context, initial Snapshot, inspect func() Snapshot) (Snapshot, bool, string) {
	target, applicable := initialUSBConfigurationWaitTarget(initial)
	if !applicable {
		return initial, false, ""
	}
	var notices <-chan struct{}
	if changes, unsubscribe, err := deviceguard.SubscribeChanges(); err == nil {
		notices = changes
		defer unsubscribe()
	}
	result := initial
	state := awaitInitialUSBConfiguration(ctx, notices, 2*time.Second, 250*time.Millisecond, func(cacheCtx context.Context) string {
		cfg := byte(0)
		state := "INITIAL_CONFIGURATION_TARGET_CHANGED_OR_UNREADABLE"
		if ready, _ := idleExactRootReadiness(cacheCtx, target.root); ready != "root_started_not_authorization" {
			return state
		}
		cached := inventoryProduct(cacheCtx, target.pid)
		if cacheCtx.Err() != nil || cached.Error != "" || cached.HubErrors != 0 || cached.ConnectionReadErrors != 0 || len(cached.ConnectionReadErrorCodes) != 0 || len(cached.Devices) != 1 {
			return state
		}
		d := cached.Devices[0]
		if !strings.EqualFold(d.hub, target.hub) || d.port != target.port || d.pid != target.pid || d.usbBCDDevice != target.bcd {
			return state
		}
		if ready, _ := idleExactRootReadiness(cacheCtx, target.root); ready != "root_started_not_authorization" {
			return state
		}
		cfg = d.CurrentConfiguration
		state = "INITIAL_CONFIGURATION_UNSUPPORTED"
		if cfg == 0 {
			state = initialConfigurationPending
		} else if (cfg == 3 || cfg == 5) && networkUSBPreflight(initial.Devices[0].Configurations, cfg) {
			state = "INITIAL_CONFIGURATION_CACHE_READY"
		}
		return state
	}, func() bool {
		if ctx.Err() != nil {
			return false
		}
		result = inspect()
		fresh, ok := initialUSBConfigurationIdentity(result)
		return ctx.Err() == nil && ok && target.same(fresh) && networkOnlyUSBEligible(result)
	})
	return result, true, state
}
