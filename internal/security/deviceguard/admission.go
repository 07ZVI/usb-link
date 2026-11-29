package deviceguard

import (
	"context"
	"suhang/usbnet/internal/security/securitypolicy"
	"time"
)

// A device arrival can invalidate a node during enumeration. Retry the entire
// read before asking for consent. Partial scans and prior verdicts grant nothing.
func confirmUSBInventory(ctx context.Context, root string, observe USBObserver, delay time.Duration) securitypolicy.DeviceVerdict {
	verdict := observe(ctx, root)
	for attempt := 1; attempt <= 2 && verdict.Code == securitypolicy.USBInventoryUnavailable; attempt++ {
		timer := time.NewTimer(time.Duration(attempt) * delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return verdict
		case <-timer.C:
		}
		if ctx.Err() != nil {
			return verdict
		}
		verdict = observe(ctx, root)
	}
	return verdict
}
