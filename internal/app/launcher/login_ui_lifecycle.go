package launcher

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"suhang/usbnet/internal/contracts/coreipc"
)

// Registration precedes creating either a renderer or a tray. Missing or
// malformed admission never creates a second interface.
func loginUIAdmission(data []byte) (admitted, confirmed bool) {
	var result struct {
		Admitted *bool `json:"admitted"`
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if len(data) > 1024 || d.Decode(&result) != nil || d.Decode(new(any)) != io.EOF || result.Admitted == nil {
		return false, false
	}
	return *result.Admitted, true
}

func registerLoginUI(ctx context.Context, delay time.Duration, call func(context.Context) (json.RawMessage, error)) (bool, error) {
	for ctx.Err() == nil {
		b, err := call(ctx)
		if err == nil {
			admitted, confirmed := loginUIAdmission(b)
			if !confirmed {
				return false, fmt.Errorf("CORE_UI_REGISTRATION_UNCONFIRMED")
			}
			return admitted, nil
		}
		if !retryLoginUIRegistration(err) {
			return false, err
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return false, err
		case <-timer.C:
		}
		if ctx.Err() != nil {
			return false, err
		}
	}
	return false, ctx.Err()
}

func retryLoginUIRegistration(err error) bool {
	if err.Error() == "CORE_INITIALIZING" {
		return true
	}
	var failure *coreipc.CallError
	if !errors.As(err, &failure) {
		return false
	}
	switch failure.Code {
	case "CORE_IPC_PIPE_ABSENT", "CORE_IPC_BUSY_TIMEOUT", "CORE_IPC_WRITE_TIMEOUT", "CORE_IPC_READ_TIMEOUT", "CORE_IPC_ACK_TIMEOUT":
		return true
	}
	// A reply can drop after the core admitted this PID. Registration is
	// idempotent for that same verified UI; never retry a rejected server proof.
	if failure.Win32 == 109 || failure.Win32 == 232 || failure.Win32 == 233 {
		switch failure.Stage {
		case "connect", "write", "read", "ack":
			return true
		}
	}
	return false
}

// Both registration and snapshot failures preserve the verified installer
// drain/handoff path. Communication loss alone never closes a login UI.
func stopLoginUIForVerifiedReplacement(draining, handoff func() bool, stop func()) bool {
	if !draining() && !handoff() {
		return false
	}
	stop()
	return true
}

// A duplicate window does not complete migration. Keep the original
// bootstrap verifier until it reports completion, or cancellation preserves
// the caller's existing failure cleanup.
func confirmLoginUIBootstrap(ctx context.Context, ticks <-chan time.Time, pending func() (bool, error), confirm func()) bool {
	for {
		select {
		case <-ctx.Done():
			return false
		case <-ticks:
			p, err := pending()
			if err == nil && !p {
				return true
			}
			if p {
				confirm()
			}
		}
	}
}

// Only an authenticated, version-matched snapshot can supply this display.
// Pipe loss, a pending restoration, or another UI's ordinary quit is not exit
// authority for this login process.
func loginUIFollowExit(display json.RawMessage) bool {
	var result struct {
		Desktop struct {
			Exit struct {
				ID             string `json:"request_id"`
				Phase          string `json:"phase"`
				CloseFollowers bool   `json:"close_followers"`
			} `json:"program_exit"`
		} `json:"desktop"`
	}
	if json.Unmarshal(display, &result) != nil {
		return false
	}
	exit := result.Desktop.Exit
	return validProgramExitID(exit.ID) && exit.Phase == "ready" && exit.CloseFollowers
}
