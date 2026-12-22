// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"cmp"
	"errors"
	"fmt"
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
	if got, err := settled(owedTable(t, r, a)); err != nil || got != restored || got.Verified(a.change, false) {
		t.Fatalf("initial confirmation returned %v and %+v, want %+v without verification", err, got, restored)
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
		strings.Count(got.OtherError, reason) != 1 || strings.Count(got.Left, reason) != 1 || got.Stopped || got.Switch != ExitSwitchNotAttempted ||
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
			Switch: ExitSwitchNotAttempted, OtherError: wantOther, Left: wantOther,
		}
		if got != want {
			t.Fatalf("failed stand reported %+v, want %+v", got, want)
		}
	default:
		wantReads = 0
		restored.OtherError, restored.Left = reason, reason
		if got != restored {
			t.Fatalf("pass that named the address reported %+v, want %+v", got, restored)
		}
	}
	if n := ordinary.listed - reads; n != wantReads {
		t.Fatalf("got %d address reads after snapshot readback, want %d", n, wantReads)
	}
}

// unrestored runs a reconciler to a table refused with ErrUnrestored, which left extra on the tun, and has turn run one more pass on the
// table before it and report.
func unrestored(t *testing.T, extra netip.Prefix) (r *Reconciler, ordinary *fakeKernel, before Table, turn func() ExitReport) {
	t.Helper()
	r, ordinary, _, stop := sourcedTransactionHarness(t)
	t.Cleanup(stop)
	synctest.Wait()
	before = r.Table()
	before.change = 21
	if err := <-owedTable(t, r, before); err != nil {
		t.Fatal(err)
	}
	refusedWith(t, r, before, 22, extra)
	return r, ordinary, before, func() ExitReport {
		t.Helper()
		r.Outdate()
		synctest.Wait()
		report, _, _, _ := r.ExitReports()
		if report.Outdated || !report.Applied(before.change) || r.Table().change != before.change {
			t.Fatalf("the turn reports %+v on the table %d, want %d applied", report, r.Table().change, before.change)
		}
		return report
	}
}

// refusedWith hands over before with one more address, whose add fails and stays on the tun.
func refusedWith(t *testing.T, r *Reconciler, before Table, change uint64, extra netip.Prefix) {
	t.Helper()
	p := r.plat.(interface {
		strand(address *netip.Prefix)
	})
	refused := before
	refused.change = change
	refused.Addresses = append(slices.Clone(before.Addresses), prefixes(extra)...)
	p.strand(&extra)
	if err := <-owedTable(t, r, refused); !errors.Is(err, ErrUnrestored) {
		t.Fatalf("the refused table returned %v, want %v", err, ErrUnrestored)
	}
	p.strand(nil)
	synctest.Wait()
}

func (p *sourcedTransactionPlatform) strand(address *netip.Prefix) { p.strands.Store(address) }

// takenLookups has another program's table answer each lookup.
var takenLookups = &lookingKernel{answer: func(RouteRead) BatchAnswer {
	return BatchAnswer{Route: MatchedRoute{Table: 254, NextHops: []NextHop{{Device: "eth0"}}}}
}}

// What a refused table left behind keeps each later pass on the table before it
// from settling that, and the first pass once it is gone needs no other table,
// also where another program takes a lookup. The report of a pass that was under
// way as Outdate was called stays outdated.
func TestExitTurnStrandedUntilItIsGone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		extra := netip.MustParsePrefix("2001:db8:bb::1/128")
		r, ordinary, before, turn := unrestored(t, extra)
		for range 4 {
			if report := turn(); report.Settles(before.change, false) || !strings.Contains(report.Left, extra.String()) {
				t.Fatalf("with %s on the tun the turn reports %+v", extra, report)
			}
		}

		under := holdPass(t, r, func() bool { return r.trigger == "network" })
		networkWake(t, r)
		turnHaltReached(t, under, "a pass")
		_, _, changed, _ := r.ExitReports()
		ordinary.byHand(extra, false)
		r.look = takenLookups
		r.Outdate()
		next := holdPass(t, r, func() bool { return r.trigger != "network" })
		close(under.release)
		turnHaltReached(t, next, "the pass behind it")
		select {
		case <-changed:
		default:
			t.Fatal("the pass under way published nothing")
		}
		if report, _, _, _ := r.ExitReports(); !report.Outdated {
			t.Fatalf("the pass under way reports %+v, want it outdated", report)
		}
		close(next.release)
		synctest.Wait()
		report, _, _, _ := r.ExitReports()
		for range 3 {
			if report.Outdated || !strings.Contains(report.OtherError, "is taken by") || report.Left != "" || !report.Settles(before.change, false) || report.Verified(before.change, false) {
				t.Fatalf("with %s gone and a lookup taken the turn reports %+v", extra, report)
			}
			report = turn()
		}
		r.look = nil
		if report := turn(); report.OtherError != "" || report.Verified(before.change, false) {
			t.Fatalf("with %s gone the turn reports %+v", extra, report)
		}
	})
}

// leftPlatform fails the step of the mirror or that of the peers.
type leftPlatform struct {
	*sourcedTransactionPlatform
	mirror, arm error
}

func (p *leftPlatform) mirrorSourced(r *Reconciler, routes []Route) error {
	return cmp.Or(p.mirror, p.sourcedTransactionPlatform.mirrorSourced(r, routes))
}

func (p *leftPlatform) armSourced(r *Reconciler, routes []Route) error {
	return cmp.Or(p.arm, p.sourcedTransactionPlatform.armSourced(r, routes))
}

// A refused table can have left what carries traffic until one pass has written
// the mirror and found no address of it on the tun. No fault of a later step
// says so, and none of a later pass, until a table is refused like that again.
func TestExitLeftEndsWithTheFirstPassThatFindsNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		extra, other := netip.MustParsePrefix("2001:db8:bb::1/128"), netip.MustParsePrefix("2001:db8:cc::1/128")
		r, ordinary, before, turn := unrestored(t, extra)
		p := &leftPlatform{sourcedTransactionPlatform: r.plat.(*sourcedTransactionPlatform)}
		r.use(p)
		// A lookup that stays taken keeps the reconciler from verifying the restoration as a whole.
		r.look = takenLookups
		left := func(when, want string) {
			t.Helper()
			report := turn()
			if want == "" && report.Left != "" || !strings.Contains(report.Left, want) || report.Settles(before.change, false) != (want == "") || report.OtherError == "" {
				t.Fatalf("%s the turn reports %+v, want %q left", when, report, want)
			}
		}
		left("with the address on the tun", extra.String())
		ordinary.byHand(extra, false)
		p.mirror = errors.New("the mirror is not written")
		left("with the address gone and the mirror not written", p.mirror.Error())
		p.mirror, p.arm = nil, errors.New("no peer is armed")
		left("with the mirror written and no peer armed", "")
		p.mirror, p.arm = p.arm, nil
		left("with the mirror failing later", "")
		p.mirror = nil
		ordinary.byHand(other, true)
		left("with another program's address on the tun", "")
		ordinary.byHand(other, false)
		refusedWith(t, r, before, 23, extra)
		left("with the address of the next refused table on the tun", extra.String())

		stops := func(want bool) {
			t.Helper()
			_ = r.SetEnabled(t.Context(), false)
			synctest.Wait()
			if r.sourcedLeft != want {
				t.Fatalf("a stop counts the refused table as left %t, want %t", r.sourcedLeft, want)
			}
		}
		stops(true)
		ordinary.byHand(extra, false)
		stops(false)
	})
}

// A pass that could not read the tun's addresses as it asked what is left has the
// next one on the backoff, also where its own later read succeeds.
func TestExitLeftUnreadIsAskedAgainOnTheBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		extra := netip.MustParsePrefix("2001:db8:bb::1/128")
		r, ordinary, before, turn := unrestored(t, extra)
		ordinary.byHand(extra, false)
		unread := errors.New("addresses not read")
		reads := 0
		listing := func() {
			ordinary.mu.Lock()
			defer ordinary.mu.Unlock()
			// The pass has read them for its address step and ahead of the peers by then.
			reads++
			ordinary.failAddrs = nil
			if reads == 3 {
				ordinary.failAddrs = unread
			}
		}
		r.plat.(*sourcedTransactionPlatform).listingAddrs.Store(&listing)
		if report := turn(); !strings.Contains(report.Left, unread.Error()) || report.OtherError != "" || report.Settles(before.change, false) {
			t.Fatalf("with the addresses unread once the turn reports %+v", report)
		}
		_, _, changed, _ := r.ExitReports()
		start := time.Now()
		<-changed
		report, _, _, _ := r.ExitReports()
		// The refusal took the first step of the backoff.
		if waited := time.Since(start); waited != 2*minRetryInterval || report.Left != "" || !report.Settles(before.change, false) {
			t.Fatalf("%v later the turn reports %+v", waited, report)
		}
	})
}

// What a refused table left is asked for by the stop too, so a start behind it
// settles nothing while that is there, and a sourced one does not take place.
func TestExitLeftOutlastsAStopAndAStart(t *testing.T) {
	for _, keyed := range []bool{true, false} {
		t.Run(fmt.Sprintf("a sourced key before it %t", keyed), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				extra := netip.MustParsePrefix("2001:db8:bb::1/128")
				r, ordinary, _, stop := sourcedTransactionHarness(t)
				t.Cleanup(stop)
				synctest.Wait()
				refused := r.Table()
				before := refused
				before.change = 21
				if !keyed {
					before.Sourced = nil
				}
				if err := <-owedTable(t, r, before); err != nil {
					t.Fatal(err)
				}
				refused.change, refused.Addresses = 22, append(slices.Clone(refused.Addresses), prefixes(extra)...)
				p := r.plat.(*sourcedTransactionPlatform)
				p.strand(&extra)
				if err := <-owedTable(t, r, refused); !errors.Is(err, ErrUnrestored) {
					t.Fatalf("the refused table returned %v, want %v", err, ErrUnrestored)
				}
				p.strand(nil)
				reads := func(when string, stopped bool, left string) {
					t.Helper()
					synctest.Wait()
					report, _, _, _ := r.ExitReports()
					named := report.Left
					if stopped {
						named = report.OtherError
					}
					if report.Outdated || report.Stopped != stopped || (left == "") != (named == "") || !strings.Contains(named, left) ||
						report.Settles(before.change, false) != (!stopped && left == "") {
						t.Fatalf("%s the turn reports %+v, want it stopped %t with %q left", when, report, stopped, left)
					}
				}
				reads("behind the refusal", false, extra.String())
				if err := r.SetEnabled(t.Context(), false); err != nil {
					t.Fatal(err)
				}
				reads("behind the stop", true, extra.String())
				if err := r.SetEnabled(t.Context(), true); (err != nil) != keyed || keyed && !strings.Contains(err.Error(), extra.String()) {
					t.Fatalf("the start returned %v", err)
				}
				if keyed {
					// The report of a start that is refused is outdated, and the stop's retry gives the next.
					time.Sleep(time.Minute)
				}
				reads("behind the start", keyed, extra.String())
				ordinary.byHand(extra, false)
				if err := r.SetEnabled(t.Context(), true); err != nil {
					t.Fatal(err)
				}
				reads("with the address gone", false, "")
			})
		})
	}
}
