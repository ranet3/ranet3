// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package client

import (
	"net/netip"
	"reflect"
	"testing"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

// reloadOverSession reloads p onto the far path over a session that ends only once inside has returned. By then the
// reconciler has settled the reload's table.
func reloadOverSession(t *testing.T, p *aheadCase, inside func()) {
	t.Helper()
	ended := make(chan struct{})
	p.c.dialersMu.Lock()
	p.c.dialers = map[string]*dialer{"example/gone": {done: ended, cancel: func() {
		go func() {
			defer close(ended)
			// the reload holds the lock p.stamp takes
			p.leaf.mu.Lock()
			change := p.leaf.tables[len(p.leaf.tables)-1].ExitChange()
			p.leaf.mu.Unlock()
			p.settle(change, nil)
			inside()
		}()
	}}}
	p.c.dialersMu.Unlock()
	p.reload(t, publishFar)
	select {
	case <-ended:
	default:
		t.Fatal("the reload waited for no session")
	}
}

// A reload's pass can end while the reload still waits for the sessions it ends. The status then waits for the reload, since
// no further pass is owed.
func TestExitStatusWaitsForTheReloadBehindItsPass(t *testing.T) {
	p := aheadFrom(t, publishExitOf("near", "none", "near", "far"))
	p.publish()
	var pending *control.ExitPending
	reloadOverSession(t, p, func() { pending = p.c.requestedExit(nil).Pending })
	if want := (&control.ExitPending{Step: "reload or command"}); !reflect.DeepEqual(pending, want) {
		t.Errorf("inside the reload the status waits for %+v, want %+v", pending, want)
	}
}

// A command has the tun refuse the exit that is in before it hands its table over, and no reload runs then.
func TestExitStatusWaitsForTheCommandAheadOfItsTable(t *testing.T) {
	v := verbOf(t, publishExitOf("near", "none", "near", "far"))
	adapter := v.c.reconcilerNow()
	prepare := adapter.PrepareFinal
	var pending *control.ExitPending
	adapter.PrepareFinal = func(table kernel.Table, overlay []schema.Prefix, announced []netip.Prefix) (func() (<-chan error, error), error) {
		offer, err := prepare(table, overlay, announced)
		return func() (<-chan error, error) {
			pending = v.c.requestedExit(nil).Pending
			return offer()
		}, err
	}
	v.c.SetReconciler(adapter)
	answer := v.use("far")
	table := v.taken(t)
	v.settle(table.ExitChange(), verifies(table))
	v.publish()
	v.answered(t, answer, control.ExitApplied, "saved")
	if want := (&control.ExitPending{Step: "reload or command"}); !reflect.DeepEqual(pending, want) {
		t.Errorf("inside the command the status waits for %+v, want %+v", pending, want)
	}
}
