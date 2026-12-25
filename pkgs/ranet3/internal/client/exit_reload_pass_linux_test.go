// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package client

import (
	"context"
	"net/netip"
	"reflect"
	"testing"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

// duringFilter is an antispoof filter whose host reads a request back only once during has returned.
type duringFilter struct {
	*borderRecord
	during func()
}

func (f duringFilter) Apply(ctx context.Context, cfg egress.Border) error {
	f.during()
	return f.borderRecord.Apply(ctx, cfg)
}

// A reload's pass can end while the reload still waits for the antispoof filter, which can refuse the reload until then. The status then
// waits for the reload, since no further pass is owed.
func TestExitStatusWaitsForTheReloadBehindItsPass(t *testing.T) {
	p := aheadFrom(t, publishExitOf("near", "none", "near", "far"))
	p.publish()
	var pending *control.ExitPending
	p.c.SetBorder(duringFilter{&borderRecord{border: *p.c.config().Border()}, func() {
		p.settle(p.handedChange(), nil)
		pending = p.c.requestedExit(nil).Pending
	}})
	p.reload(t, func(next *config.Config) {
		publishFar(next)
		next.Cap.Antispoof = &egress.Antispoof{Exempt: overlayOf("192.0.2.128/25")}
	})
	if want := (&control.ExitPending{Step: "reload or command"}); !reflect.DeepEqual(pending, want) {
		t.Errorf("inside the reload the status waits for %+v, want %+v", pending, want)
	}
}

// A reload that takes cap.exit out hands a first table over that carries no change. The status waits for the reload behind that one's pass as
// well, and for a pass where none has been judged.
func TestExitStatusWaitsForTheReloadBehindItsFirstTable(t *testing.T) {
	p := aheadFrom(t, publishExitOf("near", "none", "near", "far"))
	p.publish()
	var first uint64
	var ahead, behind *control.ExitPending
	p.c.SetBorder(duringFilter{&borderRecord{border: *p.c.config().Border()}, func() {
		first = p.handedChange()
		p.settle(first, func(r *kernel.ExitReport) { *r = kernel.ExitReport{} })
		ahead = p.c.requestedExit(nil).Pending
		p.settle(first, nil)
		behind = p.c.requestedExit(nil).Pending
	}})
	p.reload(t, func(next *config.Config) {
		next.Cap.Exit = nil
		next.Cap.Antispoof = &egress.Antispoof{Exempt: overlayOf("192.0.2.128/25")}
	})
	if first != 0 || ahead == nil {
		t.Fatalf("setup: the filter was asked for behind a table of change %d, with the status waiting for %+v", first, ahead)
	}
	if want := (&control.ExitPending{Step: "reconciler's next pass"}); !reflect.DeepEqual(ahead, want) {
		t.Errorf("ahead of any pass the status waits for %+v, want %+v", ahead, want)
	}
	if want := (&control.ExitPending{Step: "reload or command"}); !reflect.DeepEqual(behind, want) {
		t.Errorf("behind the first table's pass the status waits for %+v, want %+v", behind, want)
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
