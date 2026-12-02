//go:build windows && amd64

package bridgeworker

import (
	"context"
	"encoding/json"
	"golang.org/x/sys/windows"
	"net/netip"
	"os"
	"path/filepath"
	"suhang/usbnet/internal/app/connectioninstall"
	"suhang/usbnet/internal/transport/routing"
	"sync"
	"time"
)

// A short-lived protected core lease never replaces USB/parent authorization.
// Packet admission checks its deadline on every packet, including core crashes.
type internetPolicy struct {
	mu             sync.Mutex
	lease          routing.Lease
	observation    routing.Observation
	lastWrittenObs routing.Observation
	hasWrittenObs  bool
	root           string
	dir            string
}

func newInternetPolicy(ctx context.Context, root string) *internetPolicy {
	p := &internetPolicy{root: root}
	if root == "" {
		return p
	}
	dir, e := connectioninstall.DependencyDirectory()
	if e != nil {
		return p
	}
	p.dir = dir
	p.refresh()
	go func() {
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				p.refresh()
			}
		}
	}()
	return p
}
func (p *internetPolicy) refresh() {
	if connectioninstall.VerifyDependencyPath(p.dir) != nil {
		p.mu.Lock()
		p.lease = routing.Lease{}
		p.hasWrittenObs = false
		p.mu.Unlock()
		return
	}
	sessionPath := filepath.Join(p.dir, "internet-session.json")
	var lease routing.Lease
	if connectioninstall.VerifyDependencyPath(sessionPath) == nil {
		data, e := os.ReadFile(sessionPath)
		if e == nil && len(data) < 64<<10 {
			_ = json.Unmarshal(data, &lease)
		}
	}

	p.mu.Lock()
	if lease.Epoch != p.lease.Epoch {
		p.observation = routing.Observation{Epoch: lease.Epoch}
		p.hasWrittenObs = false
	}
	p.lease = lease
	valid := lease.Valid(p.root, time.Now())
	obs := p.observation
	needWrite := valid && (!p.hasWrittenObs || obs != p.lastWrittenObs)
	p.mu.Unlock()

	if !needWrite {
		return
	}
	out, _ := json.Marshal(obs)
	obsPath := filepath.Join(p.dir, "internet-observation.json")
	if _, e := os.Lstat(obsPath); e == nil && connectioninstall.VerifyDependencyPath(obsPath) != nil {
		return
	}
	f, e := os.CreateTemp(p.dir, "internet-obs-")
	if e != nil {
		return
	}
	temp := f.Name()
	defer os.Remove(temp)
	if _, e = f.Write(out); e != nil || f.Sync() != nil || f.Close() != nil {
		f.Close()
		return
	}
	from, _ := windows.UTF16PtrFromString(temp)
	to, _ := windows.UTF16PtrFromString(obsPath)
	if windows.MoveFileEx(from, to, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH) == nil {
		p.mu.Lock()
		if p.lease.Epoch == obs.Epoch {
			p.lastWrittenObs = obs
			p.hasWrittenObs = true
		}
		p.mu.Unlock()
	}
}
func (p *internetPolicy) allow(a netip.Addr) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lease.Allow(a, p.root, time.Now())
}
func (p *internetPolicy) enabled() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lease.Valid(p.root, time.Now())
}
func (p *internetPolicy) packet(inbound bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if inbound {
		p.observation.Inbound = true
	} else {
		p.observation.Outbound = true
	}
}
func (p *internetPolicy) ack() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.lease.Valid(p.root, time.Now()) {
		p.observation.DHCPACK = true
	}
}
