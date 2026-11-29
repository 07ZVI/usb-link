//go:build windows && amd64

package ipadncm

import (
	"context"
	"fmt"
	"suhang/usbnet/internal/app/usbhost"
	"sync"
	"time"
)

func JoinIPadSharedHost(lease *usbhost.AttemptLease) error {
	root, _ := lastAttemptIdentity.Load().(string)
	return joinSharedHostWhileAttached(lease, root, onlyIPadIDs)
}

// Only used before any USB preparation starts. Mode changes on a running
// attempt can remove the root temporarily and remain the bridge's concern.
func joinSharedHostWhileAttached(lease *usbhost.AttemptLease, root string, filter func([]string) []string) error {
	if root == "" {
		return ErrSharedHostAttachmentChanged
	}
	ctx, stop := context.WithCancel(lease.Context())
	observe := func(ctx context.Context) idlePresence {
		ids, complete := idlePnPIDs(ctx)
		_, p := idleUSBPresenceFromIDs(filter(ids), complete)
		return p
	}
	done := make(chan bool, 1)
	go func() {
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		detached := waitForSharedHostDetach(ctx, root, ticker.C, observe)
		if detached {
			lease.Cancel()
		}
		done <- detached
	}()
	err := lease.Join()
	stop()
	if <-done || err == nil && sharedHostAttachmentChanged(root, observe(lease.Context())) {
		lease.Cancel()
		return ErrSharedHostAttachmentChanged
	}
	return err
}

type sharedHostJoinOwner struct {
	ctx  context.Context
	join func() error
}

var sharedHostJoin struct {
	sync.Mutex
	owner *sharedHostJoinOwner
}

// SetSharedHostJoin is private process wiring, not a remote permission. The
// callback borrows the actual supervisor generation at the late network join.
func SetSharedHostJoin(ctx context.Context, join func() error) func() {
	o := &sharedHostJoinOwner{ctx, join}
	sharedHostJoin.Lock()
	sharedHostJoin.owner = o
	sharedHostJoin.Unlock()
	return func() {
		sharedHostJoin.Lock()
		if sharedHostJoin.owner == o {
			sharedHostJoin.owner = nil
		}
		sharedHostJoin.Unlock()
	}
}
func joinPreparedSharedHost() error {
	sharedHostJoin.Lock()
	o := sharedHostJoin.owner
	sharedHostJoin.Unlock()
	if o == nil {
		return nil
	}
	if o.ctx.Err() != nil || o.join == nil {
		return fmt.Errorf("APPLICATION_HOST_JOIN_CANCELLED")
	}
	if err := o.join(); err != nil {
		return err
	}
	RecordSharedHostTiming()
	return nil
}
