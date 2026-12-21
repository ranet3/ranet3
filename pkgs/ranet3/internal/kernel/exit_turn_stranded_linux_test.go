// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"
)

type turnStrandedCase struct {
	name               string
	stand, route, read error
}

func TestExitTurnStranded(t *testing.T) {
	for _, tc := range []turnStrandedCase{
		{name: "route failure", route: errors.New("restored route listing failed")},
		{name: "stand and readback failures", stand: errors.New("restored stand failed"), read: errors.New("snapshot listing failed")},
		{name: "already named"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { turnStranded(t, tc) })
		})
	}
}

func turnStranded(t *testing.T, tc turnStrandedCase) {
	r, ordinary, _, stop := sourcedTransactionHarness(t)
	t.Cleanup(stop)
	synctest.Wait()
	r.now = time.Now
	p := r.plat.(*sourcedTransactionPlatform)
	a := r.Table()
	a.change = 11
	_, _, changed, _ := r.ExitReports()
	settled := func(answer <-chan error) (ExitReport, error) {
		t.Helper()
		var err error
		select {
		case err = <-answer:
		case <-time.After(harnessBudget):
			t.Fatal("no reload reply")
		}
		synctest.Wait()
		select {
		case <-changed:
		default:
			t.Fatal("no settled report")
		}
		got, last, next, _ := r.ExitReports()
		if got.Change != a.change || last != a.change || r.Table().change != a.change || next == changed {
			t.Fatalf("settled report %+v, last applied %d, table %d, want change %d", got, last, r.Table().change, a.change)
		}
		changed = next
		return got, err
	}

	restored := ExitReport{
		Change: a.change, Judged: true, RoutesJudged: true, RulesJudged: true,
		AskedKnown: true, Switch: ExitSwitchNotAttempted,
	}
	clean := restored
	canClear := r.sw != nil
	if canClear {
		clean.Switch = ExitSwitchDeleted
	}
	if got, err := settled(owedTable(t, r, a)); err != nil || got != clean || got.Verified(a.change, false) != canClear {
		t.Fatalf("initial confirmation returned %v and %+v, want %+v with verification %t", err, got, clean, canClear)
	}
	extra := netip.MustParsePrefix("2001:db8:bb::1/128")
	b := a
	b.change = 12
	b.Addresses = append(slices.Clone(a.Addresses), prefixes(extra)...)
	p.strands.Store(&extra)
	seed, err := settled(owedTable(t, r, b))
	p.strands.Store(nil)
	var named *strandedError
	if !errors.Is(err, unix.EIO) || !errors.As(err, &named) || named.address != extra {
		t.Fatalf("change %d did not strand %s: %v", b.change, extra, err)
	}
	if !seed.AskedKnown || seed.Asked || seed.Switch != ExitSwitchNotAttempted ||
		seed.SwitchError != "" || seed.Verified(a.change, false) {
		t.Fatalf("restoring change %d gave unexpected switch evidence in %+v", a.change, seed)
	}
	reason := named.Error()
	prior := r.sourcedUnverified
	if prior == nil || slices.Contains(prior.addresses, extra) || r.owned[extra] ||
		!slices.Contains(ordinary.heldAddresses(), extra) || !strings.Contains(reason, extra.String()) ||
		seed.OtherError != "owned routes, rules, mirror or tun addresses differ from the old policy\n"+reason {
		t.Fatalf("change %d did not leave %s unverified: %+v", b.change, extra, seed)
	}

	c := a
	c.change = 13
	refusal := errors.New("trial stand failed")
	stand := func() error {
		if r.table.change == c.change {
			return refusal
		}
		return tc.stand
	}
	p.failStand.Store(&stand)
	setList := func(err error) {
		ordinary.mu.Lock()
		ordinary.failList = err
		ordinary.mu.Unlock()
	}
	t.Cleanup(func() {
		p.failStand.Store(nil)
		setList(nil)
	})

	// A failed stand skips the pass's route listing. The next listing reads back the new snapshot.
	listed := false
	readback := holdPass(t, r, func() bool {
		if r.trigger != "reload restore" {
			return false
		}
		if tc.stand != nil || listed {
			return true
		}
		listed = true
		setList(tc.route)
		return false
	})
	passes := p.passes.Load()
	answer := owedTable(t, r, c)
	select {
	case <-readback.entered:
	case <-time.After(harnessBudget):
		t.Fatal("restoration did not reach readback")
	}
	if r.activeReload != answer || r.table.change != a.change || r.reloadPrevious != nil ||
		r.sourcedUnverified != prior || r.reloadState == prior || r.reloadState == nil ||
		!slices.Contains(r.reloadState.addresses, extra) {
		t.Fatal("restoration did not retain both address snapshots")
	}
	select {
	case <-changed:
		t.Fatal("published before restoration readback")
	default:
	}
	reads := ordinary.listed
	setList(tc.read)
	close(readback.release)
	got, err := settled(answer)
	if p.passes.Load() != passes+2 || r.sourcedUnverified != prior {
		t.Fatal("expected one trial and one restoration retaining the original snapshot")
	}
	if !errors.Is(err, refusal) || !errors.As(err, &named) || named.address != extra ||
		!strings.Contains(err.Error(), "could not be restored") || strings.Count(err.Error(), reason) != 1 ||
		strings.Count(got.OtherError, reason) != 1 || got.Stopped || got.Switch != ExitSwitchNotAttempted ||
		got.Asked || got.Verified(a.change, false) ||
		strings.Contains(got.OtherError, refusal.Error()) || strings.Contains(got.RouteError, refusal.Error()) {
		t.Fatalf("change %d returned %v and published %+v", c.change, err, got)
	}
	wantReads := 1
	switch {
	case tc.route != nil:
		if !errors.Is(err, tc.route) || strings.Count(got.RouteError, tc.route.Error()) != 1 ||
			!strings.Contains(err.Error(), got.RouteError) || strings.Contains(got.RouteError, extra.String()) ||
			got.OtherError != reason || !got.Judged || !got.AskedKnown || got.RuleError != "" || got.SwitchError != "" {
			t.Fatalf("restored route failure in %v and %+v", err, got)
		}
	case tc.stand != nil:
		for _, fault := range []error{tc.stand, tc.read} {
			if !errors.Is(err, fault) || strings.Count(got.OtherError, fault.Error()) != 1 {
				t.Fatalf("missing or repeated %v in %v and %+v", fault, err, got)
			}
		}
		wantOther := appendFailure(tc.stand.Error(), named)
		wantOther = appendFailure(wantOther, errors.New("read ordinary routes before sourced reload: "+tc.read.Error()))
		want := ExitReport{
			Change: a.change, AskedKnown: a.Mode() == nil,
			Switch: ExitSwitchNotAttempted, OtherError: wantOther,
		}
		if got != want {
			t.Fatalf("failed stand reported %+v, want %+v", got, want)
		}
	default:
		wantReads = 0
		restored.OtherError = reason
		if got != restored {
			t.Fatalf("pass that named the address reported %+v, want %+v", got, restored)
		}
	}
	if n := ordinary.listed - reads; n != wantReads {
		t.Fatalf("got %d address reads after snapshot readback, want %d", n, wantReads)
	}
}
