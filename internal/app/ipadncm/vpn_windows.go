//go:build windows && amd64

package ipadncm

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"suhang/usbnet/internal/app/connectioninstall"
	"suhang/usbnet/internal/dependencies"
	"suhang/usbnet/internal/security/usbgateway"
)

var vpnActionBusy sync.Mutex

func (u *modernUI) vpnAction(v desktopRequest) bool {
	if !vpnDesktopAction(v.Action) {
		return false
	}
	go func() {
		ctx, cancel := context.WithTimeout(u.lifetime, 25*time.Second)
		defer cancel()
		m, err := gatewayManager()
		password := ""
		if err == nil {
			if !validVPNAction(v) {
				err = fmt.Errorf("APP_NETWORK_REQUEST_INVALID")
			} else if v.Action == "vpn-password-read" {
				password = m.VPNPassword()
			} else if v.Action != "vpn-refresh" {
				err = runVPNAction(ctx, m, v)
			}
		}
		status := usbgateway.VPNStatus{State: "error"}
		if m != nil {
			status = m.VPNStatus()
		}
		problem := ""
		if err != nil {
			problem = err.Error()
		}
		log.Printf("VPN_ACTION action=%s enabled=%t mode=%s port=%d state=%s problem=%q", v.Action, v.Enabled, status.UpstreamMode, status.Port, status.State, problem)
		payload := map[string]any{"event": "vpn", "action": v.Action, "request_id": v.RequestID, "status": status, "problem": problem}
		if v.Action == "vpn-password-read" && err == nil {
			payload["password"] = password
		}
		u.sendEvent(payload)
	}()
	return true
}

func localVPNDiagnostics() any {
	m := usbgateway.Current()
	if m == nil {
		return map[string]any{"initialized": false}
	}
	return map[string]any{"vpn": m.VPNStatus(), "ssh": m.SSHDiagnostics()}
}

func localVPNTestHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Op           string `json:"op"`
			UpstreamMode string `json:"upstream_mode,omitempty"`
			Port         uint16 `json:"port,omitempty"`
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, 513))
		if err == nil && len(raw) > 512 {
			err = fmt.Errorf("request too large")
		}
		if err == nil {
			d := json.NewDecoder(bytes.NewReader(raw))
			d.DisallowUnknownFields()
			var extra any
			if e := d.Decode(&req); e != nil || d.Decode(&extra) != io.EOF {
				err = fmt.Errorf("invalid json")
			}
		}
		if err != nil || (req.Op != "status" && req.Op != "probe" && req.Op != "enable" && req.Op != "disable") {
			http.Error(w, "invalid vpn test request", http.StatusBadRequest)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
		defer cancel()
		m, err := gatewayManager()
		if err == nil && req.Op != "status" {
			var nonce [16]byte
			_, _ = rand.Read(nonce[:])
			v := desktopRequest{RequestID: hex.EncodeToString(nonce[:]), UpstreamMode: req.UpstreamMode, Port: req.Port}
			switch req.Op {
			case "probe":
				v.Action = "vpn-probe"
			case "enable":
				v.Action = "vpn-apply"
				v.Enabled = true
				v.VPNToggle = true
			case "disable":
				v.Action = "vpn-apply"
				v.Enabled = false
				v.VPNToggle = true
			}
			if !validVPNAction(v) {
				err = fmt.Errorf("APP_NETWORK_REQUEST_INVALID")
			} else {
				err = runVPNAction(ctx, m, v)
			}
		}
		status := usbgateway.VPNStatus{State: "error"}
		if m != nil {
			status = m.VPNStatus()
		}
		problem := ""
		if err != nil {
			problem = err.Error()
		}
		log.Printf("VPN_TEST op=%s mode=%s port=%d enabled=%t state=%s problem=%q", req.Op, status.UpstreamMode, status.Port, status.Enabled, status.State, problem)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"status": status, "problem": problem})
	})
}

func validVPNAction(v desktopRequest) bool {
	if !validStartupDisplayRequestID(v.RequestID) || v.Path != "" || len(v.Applications) != 0 {
		return false
	}
	if v.Action != "vpn-apply" && v.VPNToggle {
		return false
	}
	if v.Action != "vpn-apply" && v.Action != "vpn-probe" && (v.UpstreamMode != "" || v.Password != "") {
		return false
	}
	switch v.Action {
	case "vpn-decide":
		parsed, err := windows.GUIDFromString(v.ID)
		return err == nil && parsed.String() == v.ID && v.Port == 0 && !v.Enabled && len(v.VPNRules) == 0
	case "vpn-apply":
		return v.ID == "" && v.Decision == "" && !v.Remember && len(v.VPNRules) <= 128 && (!v.VPNToggle || len(v.VPNRules) == 0)
	case "vpn-probe":
		return v.ID == "" && v.Decision == "" && !v.Remember && !v.Enabled && len(v.VPNRules) == 0
	case "vpn-clear", "vpn-refresh", "vpn-password-read":
		return v.ID == "" && v.Decision == "" && !v.Remember && v.Port == 0 && !v.Enabled && len(v.VPNRules) == 0
	}
	return false
}

func runVPNAction(ctx context.Context, m *usbgateway.Manager, v desktopRequest) error {
	if !vpnActionBusy.TryLock() {
		return fmt.Errorf("APP_NETWORK_OPERATION_BUSY")
	}
	defer vpnActionBusy.Unlock()
	switch v.Action {
	case "vpn-decide":
		return m.DecideVPN(ctx, v.ID, v.Decision, v.Remember)
	case "vpn-clear":
		return m.ApplyVPN(ctx, usbgateway.VPNConfig{}, false, "", false)
	case "vpn-probe":
		return m.ProbeVPN(ctx, usbgateway.VPNConfig{UpstreamMode: v.UpstreamMode, Port: v.Port, Password: v.Password})
	case "vpn-apply":
		config := usbgateway.VPNConfig{UpstreamMode: v.UpstreamMode, Port: v.Port, Password: v.Password, Rules: v.VPNRules}
		if v.Enabled {
			if err := m.VPNUpstreamError(config); err != nil {
				return err
			}
		}
		var dll string
		if v.Enabled && !m.VPNStatus().Enabled {
			path, err := dependencies.Ensure(ctx, "wintun")
			if err != nil {
				return fmt.Errorf("VPN_ADAPTER_FAILED: %w", err)
			}
			dll = path
		}
		return m.ApplyVPN(ctx, config, v.Enabled, dll, v.VPNToggle)
	}
	return nil
}

func (u *modernUI) sendNewVPNRequests(m *usbgateway.Manager, sent map[string]time.Time) {
	now := time.Now()
	for id, exp := range sent {
		if !now.Before(exp) {
			delete(sent, id)
		}
	}
	for _, request := range m.VPNRequests() {
		if _, ok := sent[request.ID]; ok {
			continue
		}
		sent[request.ID] = request.Expires
		u.sendEvent(map[string]any{"event": "vpn-permission-request", "request": request})
	}
}

func (u *modernUI) sendVPNRequests(m *usbgateway.Manager) {
	for _, request := range m.VPNRequests() {
		u.sendEvent(map[string]any{"event": "vpn-permission-request", "request": request})
	}
}

func RecoverVPNAtStartup() error {
	dir, err := connectioninstall.SecurityDirectory()
	if err != nil {
		return err
	}
	return usbgateway.RecoverVPNAtStartup(dir)
}
