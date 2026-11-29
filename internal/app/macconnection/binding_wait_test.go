package macconnection

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestMacBindingReadbackWaitsThroughReenumeration(t *testing.T) {
	reads := 0
	if err := waitMacBindingReadback(context.Background(), 0, func() (bool, error) {
		reads++
		return reads == 3, nil
	}); err != nil || reads != 3 {
		t.Fatalf("readback did not survive temporary absence: %v, reads=%d", err, reads)
	}
}

func TestMacBindingReadbackStopsOnReplacementOrCancellation(t *testing.T) {
	reads := 0
	if err := waitMacBindingReadback(context.Background(), 0, func() (bool, error) {
		reads++
		return false, errMacBindingTargetChanged
	}); !errors.Is(err, errMacBindingTargetChanged) || reads != 1 {
		t.Fatalf("replacement should stop binding immediately: %v, reads=%d", err, reads)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := waitMacBindingReadback(ctx, time.Hour, func() (bool, error) {
		cancel()
		return true, nil
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled attempt accepted a late readback: %v", err)
	}
}
