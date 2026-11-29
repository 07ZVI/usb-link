package deviceguard

import (
	"context"
	"suhang/usbnet/internal/security/securitypolicy"
	"testing"
)

func TestConfirmUSBInventoryRequiresCompleteReadback(t *testing.T) {
	unavailable := securitypolicy.DeviceVerdict{Code: securitypolicy.USBInventoryUnavailable}
	for _, tc := range []struct {
		name    string
		results []securitypolicy.DeviceVerdict
		want    securitypolicy.DeviceVerdict
		reads   int
	}{
		{"ready", []securitypolicy.DeviceVerdict{unavailable, {Admit: true}}, securitypolicy.DeviceVerdict{Admit: true}, 2},
		{"persistent failure", []securitypolicy.DeviceVerdict{unavailable, unavailable, unavailable}, unavailable, 3},
		{"input detected", []securitypolicy.DeviceVerdict{unavailable, {Code: "USB_UNEXPECTED_HID_INTERFACE"}}, securitypolicy.DeviceVerdict{Code: "USB_UNEXPECTED_HID_INTERFACE"}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads := 0
			got := confirmUSBInventory(context.Background(), "root", func(_ context.Context, root string) securitypolicy.DeviceVerdict {
				if root != "root" || reads >= tc.reads {
					t.Fatalf("unexpected observation %d for %q", reads+1, root)
				}
				result := tc.results[reads]
				reads++
				return result
			}, 0)
			if got != tc.want || reads != tc.reads {
				t.Fatalf("got %+v after %d reads", got, reads)
			}
		})
	}
}
