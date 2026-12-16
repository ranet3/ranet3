// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/schema"
)

// heldPass is one pass of a reconciler stopped at its listing of the routes
type heldPass struct {
	// entered is closed once the pass is there
	entered chan struct{}
	// release lets it go on once closed
	release chan struct{}
}

// holdPass stops the first pass of r from now on that when takes, which runs on the loop's goroutine and may read what the
// loop alone owns
func holdPass(r *Reconciler, when func() bool) *heldPass {
	hold := &heldPass{entered: make(chan struct{}), release: make(chan struct{})}
	var once sync.Once
	listing := func() {
		if !when() {
			return
		}
		once.Do(func() {
			close(hold.entered)
			<-hold.release
		})
	}
	r.plat.(*sourcedTransactionPlatform).listing.Store(&listing)
	return hold
}

// judging holds the pass that judges a capability handed with an answer owed
func judging(r *Reconciler) *heldPass {
	return holdPass(r, func() bool { return r.activeReload != nil })
}

// handoverOverlay is the overlay the sourced harness runs
var handoverOverlay = []schema.Prefix{schema.MustPrefix("fd5e:db8:10::/48")}

// enableAsks is how many enables TestEnableUnderAnEndedWaitIsNotHandedToTheLoop asks
const enableAsks = 64

// keylessOf is table without its key and with address assigned beside its own, so two of them differ
func keylessOf(table Table, address string) Table {
	table.Sourced = nil
	table.Addresses = append(slices.Clone(table.Addresses), schema.MustPrefix(address))
	return table
}

// assigns reports that the capability in force assigns address
func assigns(r *Reconciler, address string) bool {
	return slices.Contains(r.Table().Addresses, schema.MustPrefix(address))
}

// heldDown is how many rules of the down set of the harness's overlay the fake holds
func heldDown(k *fakeKernel) (n int) {
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, rule := range downRules(handoverOverlay) {
		if k.rules[rule] {
			n++
		}
	}
	return n
}

// stoppedSince waits for a pass of a stopped r that ended after at
func stoppedSince(t *testing.T, r *Reconciler, at time.Time) {
	t.Helper()
	waitFor(t, func() bool {
		stats := r.Stats()
		return stats.Stopped && stats.At.After(at)
	})
}

// A capability handed over is answered only where a sourced key judges it: the one handed, the one in force or the one the
// loop took and has not confirmed. Every other change is taken by the next pass with no answer owed.
func TestSetTableOwesAnAnswerOnlyUnderAKey(t *testing.T) {
	r, ordinary, _, stop := sourcedTransactionHarness(t)
	defer stop()
	keyed := r.Table()
	removal := keylessOf(keyed, "2001:db8:c1::1/128")
	answer, err := r.SetTable(removal, handoverOverlay, nil)
	if err != nil || answer == nil {
		t.Fatalf("the removal of the key in force was handed with the answer %v and %v, want an answer owed", answer, err)
	}
	if err := <-answer; err != nil || r.Table().Sourced != nil {
		t.Fatalf("the removal was answered %v and leaves the key %v", err, r.Table().Sourced)
	}
	// unjudged hands a change no key judges, which the next pass takes with no answer owed
	unjudged := func(after, address string) {
		t.Helper()
		answer, err := r.SetTable(keylessOf(keyed, address), handoverOverlay, nil)
		if err != nil || answer != nil {
			t.Fatalf("a change no key judges, handed after %s, got the answer %v and %v, want none owed", after, answer, err)
		}
		waitFor(t, func() bool { return assigns(r, address) })
	}
	unjudged("the removal", "2001:db8:c2::1/128")

	// a first key the loop refuses before it takes it
	occupied := errors.New("the key's rules are another program's")
	platform := r.plat.(*sourcedTransactionPlatform)
	platform.failOccupancy.Store(&occupied)
	answer, err = r.SetTable(keyed, handoverOverlay, nil)
	if err != nil || answer == nil {
		t.Fatalf("a first key was handed with the answer %v and %v, want an answer owed", answer, err)
	}
	if err := <-answer; !errors.Is(err, occupied) || r.Table().Sourced != nil {
		t.Fatalf("the first key the loop refused was answered %v and leaves the key %v", err, r.Table().Sourced)
	}
	platform.failOccupancy.Store(nil)
	unjudged("a first key the loop refused", "2001:db8:c3::1/128")

	// a first key whose pass fails
	failing := keyed
	other := netip.MustParsePrefix("2001:db8:c4::1/128")
	failing.Addresses = []schema.Prefix{schema.PrefixFrom(other)}
	ordinary.mu.Lock()
	ordinary.failAssign[other] = unix.EIO
	ordinary.mu.Unlock()
	answer, err = r.SetTable(failing, handoverOverlay, nil)
	if err != nil || answer == nil {
		t.Fatalf("a first key was handed with the answer %v and %v, want an answer owed", answer, err)
	}
	if err := <-answer; !errors.Is(err, unix.EIO) || r.Table().Sourced != nil {
		t.Fatalf("the first key whose pass failed was answered %v and leaves the key %v, want that pass's error and no key", err, r.Table().Sourced)
	}
	unjudged("a first key whose pass failed", "2001:db8:c5::1/128")

	answer, err = r.SetTable(keyed, handoverOverlay, nil)
	if err != nil || answer == nil {
		t.Fatalf("a first key was handed with the answer %v and %v, want an answer owed", answer, err)
	}
	if err := <-answer; err != nil || r.Table().Sourced == nil {
		t.Fatalf("the first key was answered %v and leaves the key %v", err, r.Table().Sourced)
	}
}

// An enable asked under a wait that has already ended never reaches the loop: it fails by the wait's end, and no pass runs for it
func TestEnableUnderAnEndedWaitIsNotHandedToTheLoop(t *testing.T) {
	r, _, _, stop := stoppedHarness(t)
	defer stop()
	platform := r.plat.(*sourcedTransactionPlatform)
	passes := platform.passes.Load()
	left := errors.New("the caller's wait ended")
	ended, end := context.WithCancelCause(context.Background())
	end(left)
	// often enough that a loop which may take the enable takes it in one of them
	for range enableAsks {
		if err := r.SetEnabled(ended, true); !errors.Is(err, left) || !strings.Contains(err.Error(), "did not take the enable") {
			t.Fatalf("the enable under an ended wait was answered %v, want that the reconciler did not take it", err)
		}
		if queued := len(r.wake); queued != 0 {
			t.Fatalf("the enable under an ended wait left %d requests for the loop", queued)
		}
	}
	passOnce(t, r)
	if got := platform.passes.Load(); got != passes || r.Enabled() {
		t.Errorf("after the enables under an ended wait %d passes ran under the key and enabled reads %t", got-passes, r.Enabled())
	}
}

// While the loop judges a first key, the capability in force carries none, and a keyless capability handed then is still
// judged against that key once it confirms. It is owed an answer, and so is one that replaces it in the queue. The loop then
// holds what a removal that fails puts back.
func TestKeylessTableHandedWhileAFirstKeyIsJudgedOwesAnAnswer(t *testing.T) {
	for _, test := range []struct {
		name string
		// failing fails the removal the last capability asks for
		failing error
	}{
		{"its removal passes", nil},
		{"its removal fails", unix.EIO},
	} {
		t.Run(test.name, func(t *testing.T) {
			r, _, _, stop := sourcedTransactionHarness(t)
			defer stop()
			keyed := r.Table()
			if err := r.setTable(keylessOf(keyed, "2001:db8:c1::1/128"), handoverOverlay, nil); err != nil {
				t.Fatal(err)
			}
			hold := judging(r)
			first, err := r.SetTable(keyed, handoverOverlay, nil)
			if err != nil || first == nil {
				t.Fatalf("the first key was handed with the answer %v and %v", first, err)
			}
			<-hold.entered
			second, err := r.SetTable(keylessOf(keyed, "2001:db8:c2::1/128"), handoverOverlay, nil)
			if err != nil || second == nil {
				t.Fatalf("a keyless capability handed while the first key is judged got the answer %v and %v, want one owed", second, err)
			}
			third, err := r.SetTable(keylessOf(keyed, "2001:db8:c3::1/128"), handoverOverlay, nil)
			if err != nil || third == nil {
				t.Fatalf("the keyless capability that replaced it got the answer %v and %v, want one owed", third, err)
			}
			if err := <-second; err == nil || !strings.Contains(err.Error(), "superseded") {
				t.Errorf("the replaced capability was answered %v, want that a newer one superseded it", err)
			}
			if test.failing != nil {
				r.plat.(*sourcedTransactionPlatform).failRemoval.Store(&test.failing)
			}
			close(hold.release)
			if err := <-first; err != nil {
				t.Fatalf("the first key was answered %v", err)
			}
			err = <-third
			if test.failing != nil {
				if !errors.Is(err, test.failing) || r.Table().Sourced == nil || assigns(r, "2001:db8:c3::1/128") {
					t.Errorf("the removal that fails was answered %v and leaves %+v in force, want its error and the key", err, r.Table())
				}
				return
			}
			if err != nil || r.Table().Sourced != nil || !assigns(r, "2001:db8:c3::1/128") {
				t.Errorf("the last capability was answered %v and leaves %+v in force, want it there", err, r.Table())
			}
		})
	}
}

// A keyless capability handed while the loop judges the removal of the key in force is owed an answer for that key. Once
// the removal has confirmed no key judges it, so the loop answers as it takes it and the next pass applies it.
func TestKeylessTableBehindARemovalIsAnsweredAsItIsTaken(t *testing.T) {
	r, _, _, stop := sourcedTransactionHarness(t)
	defer stop()
	keyed := r.Table()
	hold := judging(r)
	first, err := r.SetTable(keylessOf(keyed, "2001:db8:c1::1/128"), handoverOverlay, nil)
	if err != nil || first == nil {
		t.Fatalf("the removal was handed with the answer %v and %v", first, err)
	}
	<-hold.entered
	second, err := r.SetTable(keylessOf(keyed, "2001:db8:c2::1/128"), handoverOverlay, nil)
	if err != nil || second == nil {
		t.Fatalf("a keyless capability handed under the key in force got the answer %v and %v, want one owed", second, err)
	}
	close(hold.release)
	if err := <-first; err != nil {
		t.Fatalf("the removal was answered %v", err)
	}
	if err := <-second; err != nil {
		t.Fatalf("the capability behind the removal was answered %v", err)
	}
	waitFor(t, func() bool { return assigns(r, "2001:db8:c2::1/128") })
	if r.Table().Sourced != nil {
		t.Errorf("the capability in force carries the key %v", r.Table().Sourced)
	}
}

// The loop answers every capability it owes an answer as it stops, the one it judges with that pass's answer and one still
// queued with ErrStopping, so no caller waits on a reconciler that has ended
func TestStopAnswersEveryTableOwedAnAnswer(t *testing.T) {
	r, _, _, stop := sourcedTransactionHarness(t)
	defer stop()
	keyed := r.Table()
	hold := judging(r)
	next := keyed
	next.Sourced = &Sourced{To: []schema.Prefix{schema.MustPrefix("fd5e:db8:10:3::/96")}, ID: 201}
	first, err := r.SetTable(next, handoverOverlay, nil)
	if err != nil || first == nil {
		t.Fatalf("the keyed change was handed with the answer %v and %v", first, err)
	}
	<-hold.entered
	second, err := r.SetTable(keyed, handoverOverlay, nil)
	if err != nil || second == nil {
		t.Fatalf("the change behind it was handed with the answer %v and %v", second, err)
	}
	// the loop is in the first change's pass, so the wake the second left is still there: without it the loop reads only its
	// stop once that pass has ended
	<-r.reload
	r.plat.(*sourcedTransactionPlatform).cancel()
	close(hold.release)
	if err := <-first; err != nil {
		t.Errorf("the change the loop judged as it stopped was answered %v, want its pass's answer", err)
	}
	if err := <-second; !errors.Is(err, ErrStopping) {
		t.Errorf("the change still queued at the stop was answered %v, want ErrStopping", err)
	}
}

// enableResult starts a sourced enable of r under a context the returned cancel ends, and carries its answer
func enableResult(r *Reconciler) (<-chan error, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { result <- r.SetEnabled(ctx, true) }()
	return result, cancel
}

// stoppedHarness is the sourced harness stopped as a down stops it, holding the down set and its key's standing rules
func stoppedHarness(t *testing.T) (*Reconciler, *fakeKernel, *sourcedMirrorConn, func()) {
	t.Helper()
	r, ordinary, conn, stop := sourcedTransactionHarness(t)
	if err := r.setEnabled(false); err != nil {
		stop()
		t.Fatal(err)
	}
	waitFor(t, func() bool { return r.Stats().Stopped })
	if down, standing := heldDown(ordinary), sourcedRulesTo(conn, r.Table().Sourced.To[0].Prefix); down != len(downRules(handoverOverlay)) || standing == 0 {
		stop()
		t.Fatalf("the stopped reconciler holds %d rules of the down set and %d standing rules, so the row shows nothing", down, standing)
	}
	return r, ordinary, conn, stop
}

// An enable whose caller leaves before the loop takes it runs no pass under the key, and the reconciler stays stopped
func TestEnableWithdrawnBeforeTheLoopTakesItRunsNoPass(t *testing.T) {
	r, ordinary, _, stop := stoppedHarness(t)
	defer stop()
	platform := r.plat.(*sourcedTransactionPlatform)
	hold := holdPass(r, func() bool { return !r.enabled.Load() })
	// a wake that is no enable or disable, so the enable below finds room for its own
	r.network <- struct{}{}
	<-hold.entered
	passes := platform.passes.Load()
	result, cancel := enableResult(r)
	waitFor(t, func() bool { return len(r.wake) == 1 })
	cancel()
	if err := <-result; !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "withdrawn") {
		t.Fatalf("the enable whose caller left was answered %v, want that it was withdrawn", err)
	}
	close(hold.release)
	waitFor(t, func() bool { return len(r.wake) == 0 })
	passOnce(t, r)
	if got := platform.passes.Load(); got != passes || r.Enabled() || !r.Stats().Stopped {
		t.Errorf("after the withdrawn enable %d passes ran under the key, enabled reads %t and the last pass stopped %t",
			got-passes, r.Enabled(), r.Stats().Stopped)
	}
	if down := heldDown(ordinary); down != len(downRules(handoverOverlay)) {
		t.Errorf("after the withdrawn enable %d rules of the down set stand, want %d", down, len(downRules(handoverOverlay)))
	}
}

// An enable whose caller leaves before the loop takes it changes nothing, so a reconciler that runs goes on running
func TestEnableWithdrawnBeforeTheLoopTakesItStopsNoRunningReconciler(t *testing.T) {
	r, _, _, stop := sourcedTransactionHarness(t)
	defer stop()
	hold := holdPass(r, func() bool { return true })
	r.network <- struct{}{}
	<-hold.entered
	result, cancel := enableResult(r)
	waitFor(t, func() bool { return len(r.wake) == 1 })
	cancel()
	if err := <-result; !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "withdrawn") {
		t.Fatalf("the enable whose caller left was answered %v, want that it was withdrawn", err)
	}
	close(hold.release)
	waitFor(t, func() bool { return len(r.wake) == 0 })
	passOnce(t, r)
	if !r.Enabled() || r.Stats().Stopped {
		t.Errorf("after the withdrawn enable enabled reads %t and the last pass stopped %t, want the reconciler running as before", r.Enabled(), r.Stats().Stopped)
	}
}

// An enable whose caller leaves during its pass ends as one whose pass failed: the reconciler is stopped again, under the
// hold the last stop asked for
func TestEnableWithdrawnDuringItsPassLeavesTheReconcilerStopped(t *testing.T) {
	r, ordinary, conn, stop := stoppedHarness(t)
	defer stop()
	hold := holdPass(r, func() bool { return r.enabled.Load() })
	result, cancel := enableResult(r)
	<-hold.entered
	cancel()
	if err := <-result; !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "withdrawn") {
		t.Fatalf("the enable whose caller left was answered %v, want that it was withdrawn", err)
	}
	released := time.Now()
	close(hold.release)
	stoppedSince(t, r, released)
	if r.Enabled() {
		t.Error("the reconciler runs after an enable its caller withdrew")
	}
	if down, standing := heldDown(ordinary), sourcedRulesTo(conn, r.Table().Sourced.To[0].Prefix); down != len(downRules(handoverOverlay)) || standing == 0 {
		t.Errorf("after the withdrawn enable %d rules of the down set and %d standing rules stand, want the hold the stop before asked for", down, standing)
	}
}

// A disable that follows a withdrawn enable takes the down set and the key's standing rules, whatever the enable's pass
// then answers: the pass of an enable its caller left changes no hold
func TestDisableAfterAWithdrawnEnableTakesTheDownSet(t *testing.T) {
	r, ordinary, conn, stop := stoppedHarness(t)
	defer stop()
	destination := r.Table().Sourced.To[0].Prefix
	hold := holdPass(r, func() bool { return r.enabled.Load() })
	result, cancel := enableResult(r)
	<-hold.entered
	cancel()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatalf("the enable whose caller left was answered %v", err)
	}
	r.DropHold()
	if err := r.setEnabled(false); err != nil {
		t.Fatal(err)
	}
	released := time.Now()
	close(hold.release)
	stoppedSince(t, r, released)
	if r.Enabled() {
		t.Error("the reconciler runs after the disable")
	}
	if down, standing := heldDown(ordinary), sourcedRulesTo(conn, destination); down != 0 || standing != 0 {
		t.Errorf("after the disable %d rules of the down set and %d standing rules stand, want none", down, standing)
	}
}

// A judged pass that fails beside a down or a disable is answered with its own failure. The stop withdrew what the
// capability before held, as it asks, so the answer does not read that kernel state could not be restored, and the down
// set follows the stop.
func TestStopBesideAJudgedPassThatFailsIsNoFailedRestoration(t *testing.T) {
	held := len(downRules(handoverOverlay))
	for _, test := range []struct {
		name string
		stop func(*Reconciler) error
		// runs and down are the reconciler and its down set once the pass has answered
		runs bool
		down int
	}{
		{"no stop", func(*Reconciler) error { return nil }, true, 0},
		{"a down", func(r *Reconciler) error { return r.setEnabled(false) }, false, held},
		{"a disable", func(r *Reconciler) error { r.DropHold(); return r.setEnabled(false) }, false, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			r, ordinary, _, stop := sourcedTransactionHarness(t)
			defer stop()
			refused := netip.MustParsePrefix("2001:db8:bb::1/128")
			next := r.Table()
			next.Addresses = []schema.Prefix{schema.PrefixFrom(refused)}
			ordinary.mu.Lock()
			ordinary.failAssign[refused] = unix.EIO
			ordinary.mu.Unlock()
			hold := judging(r)
			answer, err := r.SetTable(next, handoverOverlay, nil)
			if err != nil || answer == nil {
				t.Fatalf("the capability was handed with an answer owed %t and %v", answer != nil, err)
			}
			<-hold.entered
			if err := test.stop(r); err != nil {
				t.Fatal(err)
			}
			close(hold.release)
			err = <-answer
			if !errors.Is(err, unix.EIO) || strings.Contains(err.Error(), "could not be restored") {
				t.Errorf("the pass that failed was answered %v, want its own failure and no failed restoration", err)
			}
			passOnce(t, r)
			status, _ := r.SourcedStatus()
			if strings.Contains(status.Error, "could not be restored") || r.Stats().Err != "" {
				t.Errorf("after the pass that failed the sourced state reads %q and the next pass %q, want no failed restoration and a clean pass", status.Error, r.Stats().Err)
			}
			if r.Enabled() != test.runs || heldDown(ordinary) != test.down {
				t.Errorf("after the pass that failed the reconciler runs %t with %d rules of the down set, want %t and %d",
					r.Enabled(), heldDown(ordinary), test.runs, test.down)
			}
		})
	}
}
