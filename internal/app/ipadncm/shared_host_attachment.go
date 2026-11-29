package ipadncm

import (
	"context"
	"errors"
	"strings"
	"time"
)

var ErrSharedHostAttachmentChanged = errors.New("USB_HOST_WAIT_DEVICE_CHANGED")

func sharedHostAttachmentChanged(expected string, p idlePresence) bool {
	return expected != "" && p.readable && (p.absent || p.candidate && !strings.EqualFold(expected, p.identity))
}

// Device removal can occur while the shared host is still being built. Two
// consecutive complete cache observations avoid acting on a temporary gap.
func waitForSharedHostDetach(ctx context.Context, expected string, ticks <-chan time.Time, observe func(context.Context) idlePresence) bool {
	previous := false
	for {
		select {
		case <-ctx.Done():
			return false
		case _, open := <-ticks:
			if !open || ctx.Err() != nil {
				return false
			}
			changed := sharedHostAttachmentChanged(expected, observe(ctx))
			if changed && previous && ctx.Err() == nil {
				return true
			}
			previous = changed
		}
	}
}
