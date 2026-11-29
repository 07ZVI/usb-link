package macconnection

import (
	"context"
	"errors"
	"time"
)

const MacDriverRestartRequired = "MAC_WINUSB_RESTART_REQUIRED"

var errMacBindingTargetChanged = errors.New("MAC_TARGET_CHANGED_BEFORE_BINDING")

func waitMacBindingReadback(ctx context.Context, poll time.Duration, check func() (bool, error)) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		ready, err := check()
		if err != nil {
			return err
		}
		if ready {
			return ctx.Err()
		}
		timer := time.NewTimer(poll)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}
