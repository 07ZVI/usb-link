package ipadncm

import (
	"context"
	"testing"
	"time"
)

func TestSharedHostWaitIgnoresUnconfirmedDisconnect(t *testing.T) {
	current := idlePresence{readable: true, candidate: true, identity: "root"}
	missing := idlePresence{readable: true, absent: true}
	replacement := idlePresence{readable: true, candidate: true, identity: "another root"}
	for _, scenario := range []struct {
		samples []idlePresence
		changed bool
	}{
		{[]idlePresence{missing, {}, current, missing}, false},
		{[]idlePresence{missing, current, missing, missing}, true},
		{[]idlePresence{replacement, replacement}, true},
		{[]idlePresence{{readable: true}, {readable: true}}, false},
	} {
		ticks := make(chan time.Time, len(scenario.samples))
		for range scenario.samples {
			ticks <- time.Time{}
		}
		close(ticks)
		reads := 0
		changed := waitForSharedHostDetach(context.Background(), "ROOT", ticks, func(context.Context) idlePresence {
			p := scenario.samples[reads]
			reads++
			return p
		})
		if changed != scenario.changed || reads != len(scenario.samples) {
			t.Fatalf("detached=%v, reads=%d, samples=%+v", changed, reads, scenario.samples)
		}
	}
}

func TestSharedHostWaitCancellationDoesNotPollDevice(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	ticks := make(chan time.Time, 1)
	ticks <- time.Time{}
	if waitForSharedHostDetach(ctx, "root", ticks, func(context.Context) idlePresence {
		t.Fatal("cancelled wait read USB presence")
		return idlePresence{}
	}) {
		t.Fatal("shutdown was reported as a device replacement")
	}
}
