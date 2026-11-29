//go:build windows && amd64

package ipadncm

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"suhang/usbnet/internal/security/usbgateway"
)

var appNetworkBusy sync.Mutex

// ClearApplicationNetworkForExit runs after the desktop action context has
// been cancelled. Serialize restoration with any apply already in progress.
func ClearApplicationNetworkForExit() error {
	appNetworkBusy.Lock()
	defer appNetworkBusy.Unlock()
	if manager := usbgateway.Current(); manager != nil {
		return errors.Join(manager.ClearVPNForExit(), manager.ClearAppNetwork())
	}
	return nil
}

func (u *modernUI) appNetworkAction(v desktopRequest) bool {
	if !appNetworkDesktopAction(v.Action) {
		return false
	}
	go func() {
		ctx, cancel := context.WithTimeout(u.lifetime, 30*time.Second)
		defer cancel()
		status := usbgateway.AppNetworkStatus{
			State: "off",
			AppNetworkConfiguration: usbgateway.AppNetworkConfiguration{
				Applications: []usbgateway.AppNetworkApplication{},
			},
		}
		manager := usbgateway.Current()
		var err error
		if !appNetworkBusy.TryLock() {
			err = fmt.Errorf("APP_NETWORK_OPERATION_BUSY")
		} else {
			defer appNetworkBusy.Unlock()
			if err = ctx.Err(); err != nil {
				return
			}
			if v.Action == "app-network-probe" && !validStartupDisplayRequestID(v.RequestID) {
				err = fmt.Errorf("APP_NETWORK_REQUEST_INVALID")
			} else if v.Action != "app-network-apply" && (len(v.Applications) != 0 || (v.Action != "app-network-probe" && v.Port != 0)) {
				err = fmt.Errorf("APP_NETWORK_REQUEST_INVALID")
			} else if manager, err = gatewayManager(); err != nil {
				status.State = "error"
			} else if v.Action == "app-network-apply" {
				err = manager.ApplyAppNetwork(ctx, usbgateway.AppNetworkConfiguration{Port: v.Port, Applications: v.Applications})
			} else if v.Action == "app-network-probe" {
				err = manager.ProbeMacSOCKS5(ctx, v.Port)
			} else if v.Action == "app-network-clear" {
				err = manager.ClearAppNetwork()
			}
		}
		if manager != nil && v.Action != "app-network-probe" {
			status = manager.AppNetworkStatus()
		}
		problem := status.Problem
		if err != nil {
			problem = err.Error()
		}
		u.sendEvent(map[string]any{
			"event": "app-network", "action": v.Action, "request_id": v.RequestID,
			"proxy_host": usbgateway.AppNetworkMacIP, "proxy_protocol": "http",
			"status": status, "problem": problem,
		})
	}()
	return true
}
