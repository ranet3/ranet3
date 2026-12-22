// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/schema"
)

// heldPass is one pass of a reconciler stopped at its listing of the routes
type heldPass struct {
	// entered is closed once the pass is there
	entered chan struct{}
	// release lets it go on once closed
	release chan struct{}
	// over is closed as the test ends, so one that failed before it let the pass go leaves no loop parked there
	over chan struct{}
}

// holdPass stops the first pass of r from now on that when takes, which runs on the loop's goroutine and may read what the
// loop alone owns. A test that holds a pass stops its reconciler by a call or by a cleanup registered ahead of this one, and
// by no defer: a defer runs ahead of every cleanup, so a test that failed early would wait there for a loop still parked.
func holdPass(t *testing.T, r *Reconciler, when func() bool) *heldPass {
	hold := &heldPass{entered: make(chan struct{}), release: make(chan struct{}), over: make(chan struct{})}
	t.Cleanup(func() { close(hold.over) })
	var once sync.Once
	listing := func() {
		if !when() {
			return
		}
		once.Do(func() {
			close(hold.entered)
			select {
			case <-hold.release:
			case <-hold.over:
			}
		})
	}
	r.plat.(*sourcedTransactionPlatform).listing.Store(&listing)
	return hold
}

// judging holds the pass that judges a capability handed with an answer owed
func judging(t *testing.T, r *Reconciler) *heldPass {
	return holdPass(t, r, func() bool { return r.activeReload != nil })
}

// networkWake wakes the loop of r as a change of the host's network does. The wake has one slot, which the loop empties as
// it takes it, so the test fails where an earlier wake is still there after waitBudget.
func networkWake(t *testing.T, r *Reconciler) {
	t.Helper()
	select {
	case r.network <- struct{}{}:
	case <-time.After(waitBudget):
		t.Fatalf("the loop left an earlier wake of the network untaken for %s", waitBudget)
	}
}

// handoverOverlay is the overlay the sourced harness runs
var handoverOverlay = []schema.Prefix{schema.MustPrefix("fd5e:db8:10::/48")}

// putBackFailed is the log line of a capability the reconciler could not put back
const putBackFailed = "kernel could not put back the cap.table before a refused reload"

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

// movedOverlay is the overlay a capability the harness is handed moves to
var movedOverlay = []schema.Prefix{schema.MustPrefix("fd5e:db8:20::/48")}

// heldDown is how many rules of the down set of the harness's overlay the fake holds
func heldDown(k *fakeKernel) int { return heldDownOf(k, handoverOverlay) }

// heldDownOf is how many rules of the down set of overlay the fake holds
func heldDownOf(k *fakeKernel, overlay []schema.Prefix) (n int) {
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, rule := range downRules(overlay) {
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
	answer, err := r.handTable(removal, handoverOverlay, nil)
	if err != nil || answer == nil {
		t.Fatalf("the removal of the key in force was handed with the answer %v and %v, want an answer owed", answer, err)
	}
	if err := answered(t, "the removal", answer); err != nil || r.Table().Sourced != nil {
		t.Fatalf("the removal was answered %v and leaves the key %v", err, r.Table().Sourced)
	}
	// unjudged hands a change no key judges, which the next pass takes with no answer owed
	unjudged := func(after, address string) {
		t.Helper()
		answer, err := r.handTable(keylessOf(keyed, address), handoverOverlay, nil)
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
	answer, err = r.handTable(keyed, handoverOverlay, nil)
	if err != nil || answer == nil {
		t.Fatalf("a first key was handed with the answer %v and %v, want an answer owed", answer, err)
	}
	if err := answered(t, "the first key it refuses", answer); !errors.Is(err, occupied) || r.Table().Sourced != nil {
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
	answer, err = r.handTable(failing, handoverOverlay, nil)
	if err != nil || answer == nil {
		t.Fatalf("a first key was handed with the answer %v and %v, want an answer owed", answer, err)
	}
	if err := answered(t, "the first key whose pass fails", answer); !errors.Is(err, unix.EIO) || r.Table().Sourced != nil {
		t.Fatalf("the first key whose pass failed was answered %v and leaves the key %v, want that pass's error and no key", err, r.Table().Sourced)
	}
	unjudged("a first key whose pass failed", "2001:db8:c5::1/128")

	answer, err = r.handTable(keyed, handoverOverlay, nil)
	if err != nil || answer == nil {
		t.Fatalf("a first key was handed with the answer %v and %v, want an answer owed", answer, err)
	}
	if err := answered(t, "the first key", answer); err != nil || r.Table().Sourced == nil {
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

func adoptedWithoutJudgment(t *testing.T, r *Reconciler) {
	t.Helper()
	if r.activeReload != nil || r.judgedReload != nil || r.reloadState != nil || r.reloadPrevious != nil {
		t.Error("keyless adoption left a judgment or a rollback snapshot, want neither")
	}
	if r.next.Load() != nil || r.unstood != nil {
		t.Error("keyless adoption left a table or switch to retry, want neither")
	}
}

// A buffered answer can hide a send that precedes publication.
func TestKeylessTablePublishedBeforeItsAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		source, _ := writePlatform(t)
		platform := &sourcedTransactionPlatform{ordinary: newFakeKernel(t), source: source}
		read := func() { t.Error("keyless adoption read addresses for a sourced snapshot") }
		platform.listingAddrs.Store(&read)
		before := (Table{ID: 200}).Normalized()
		r := newReconciler(before, Runtime{}, nil, nil, platform)
		state := &sourcedReloadState{table: 201}
		cleanup := &Sourced{ID: state.table, To: handoverOverlay}
		r.sourcedUnverified, r.sourcedCleanup, r.holdOwed = state, cleanup, true

		want := before
		want.Reconcile *= 2
		reply := make(chan error)
		next := &accepted{table: want, done: reply}
		r.next.Store(next)
		r.owed.Store(next)
		taken := make(chan bool, 1)
		go func() { taken <- r.adopt() }()
		synctest.Wait()
		if got := r.Table(); !reflect.DeepEqual(got, want) {
			t.Errorf("before receiving the answer Table returned %+v, want %+v", got, want)
		}
		select {
		case err, ok := <-reply:
			if !ok || err != nil {
				t.Errorf("keyless reply was (%v, %t), want (nil, true)", err, ok)
			}
		default:
			t.Error("keyless adoption had no answer ready at publication")
		}
		synctest.Wait()
		select {
		case err, ok := <-reply:
			if ok {
				t.Errorf("keyless adoption sent another answer %v, want exactly one", err)
			}
		default:
		}
		if ok := received(t, "the result of keyless adoption", taken); !ok || next.outcome.Load() != tableConfirmed {
			t.Errorf("adopt returned %t with outcome %d, want true and tableConfirmed", ok, next.outcome.Load())
		}
		adoptedWithoutJudgment(t, r)
		if r.sourcedUnverified != state || r.sourcedCleanup != cleanup || !r.holdOwed {
			t.Error("keyless adoption lost pending verification, key cleanup or standing protection")
		}
	})
}

// A standing key keeps the answer pending through the removal pass. Without a
// key, the answer must already be buffered before the first listing.
func adoptedPass(t *testing.T, r *Reconciler, hold *heldPass, answer <-chan error, standing *Table, unverified *sourcedReloadState) {
	t.Helper()
	next := r.next.Load()
	if next == nil || next.table.Sourced != nil || next.done != answer || cap(answer) != 1 || len(answer) != 0 {
		t.Fatal("want a queued keyless table with its empty buffered answer")
	}
	if _, ok := r.sw.(fallbackStager); ok {
		t.Fatal("want a platform without a fallback stager")
	}
	pass := holdPass(t, r, func() bool { return reflect.DeepEqual(r.table, next.table) })
	platform := r.plat.(*sourcedTransactionPlatform)
	platform.listingAddrs.Store(platform.listing.Load())
	close(hold.release)
	pass.reached(t)
	defer close(pass.release)
	if r.sourcedUnverified != unverified {
		t.Error("adoption changed the previous restoration check before the pass could verify it")
	}
	if standing == nil {
		if len(answer) != 1 || next.outcome.Load() != tableConfirmed || !reflect.DeepEqual(r.Table(), next.table) {
			t.Errorf("during the pass got %d answers, outcome %d and %+v in force, want one answer, tableConfirmed and %+v",
				len(answer), next.outcome.Load(), r.Table(), next.table)
		}
		adoptedWithoutJudgment(t, r)
		return
	}
	if len(answer) != 0 || next.outcome.Load() != tableTaken || r.activeReload != answer || r.judgedReload != next {
		t.Errorf("during removal got %d answers and outcome %d, want no answer and the queued table under judgment in tableTaken",
			len(answer), next.outcome.Load())
	}
	if !reflect.DeepEqual(r.Table(), *standing) || r.reloadState == nil || r.reloadState.table != standing.Sourced.ID ||
		r.reloadPrevious == nil || !reflect.DeepEqual(r.reloadPrevious.table, *standing) {
		t.Errorf("during removal got %+v in force, want %+v and its rollback snapshot", r.Table(), *standing)
	}
}

// The stranded address still needs verification under either restored table.
// Only a judged removal must wait for the pass that reports it again.
func TestKeylessTableBehindAFailedJudgment(t *testing.T) {
	for _, test := range []struct {
		name     string
		firstKey bool
	}{
		{"removal", false},
		{"first key", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			r, _, _, stop := sourcedTransactionHarness(t)
			t.Cleanup(stop)
			keyed := r.Table()
			keyless := keyed
			keyless.Sourced = nil
			change := keyless
			standing := &keyed
			if test.firstKey {
				if err := handed(t, r, "the initial removal", keyless, handoverOverlay, nil); err != nil || !reflect.DeepEqual(r.Table(), keyless) {
					t.Fatalf("initial removal answered %v and left %+v in force, want success and %+v", err, r.Table(), keyless)
				}
				change, standing = keyed, nil
			}
			extra := netip.PrefixFrom(keyed.Addresses[0].Prefix.Addr().Next(), 128)
			change.Addresses = append(slices.Clone(change.Addresses), schema.PrefixFrom(extra))
			platform := r.plat.(*sourcedTransactionPlatform)
			hold := judging(t, r)
			platform.listingAddrs.Store(platform.listing.Load())
			first, err := r.handTable(change, handoverOverlay, nil)
			if err != nil || first == nil {
				t.Fatalf("first change got %v and %v, want an answer owed", first, err)
			}
			hold.reached(t)
			if r.activeReload != first || r.reloadState == nil {
				t.Fatal("want the first change under judgment with its rollback snapshot")
			}
			next := keyless
			next.Reconcile *= 2
			second, err := r.handTable(next, handoverOverlay, nil)
			if err != nil || second == nil {
				t.Fatalf("queued keyless change got %v and %v, want an answer owed", second, err)
			}
			platform.strands.Store(&extra)
			adoptedPass(t, r, hold, second, standing, r.reloadState)
			err = answered(t, "the failed change", first)
			var stranded *strandedError
			if !errors.Is(err, unix.EIO) || !errors.As(err, &stranded) || stranded.address != extra {
				t.Fatalf("first change answered %v, want EIO and the stranded address %s", err, extra)
			}
			err = answered(t, "the queued keyless change", second)
			if test.firstKey {
				if err != nil || !reflect.DeepEqual(r.Table(), next) {
					t.Errorf("adoption answered %v with %+v in force, want success and %+v", err, r.Table(), next)
				}
			} else if !errors.As(err, &stranded) || stranded.address != extra || !reflect.DeepEqual(r.Table(), keyed) {
				t.Errorf("judged removal answered %v with %+v in force, want the stranded address %s and %+v", err, r.Table(), extra, keyed)
			}
		})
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
			t.Cleanup(stop)
			keyed := r.Table()
			if err := handed(t, r, "the removal that sets the row up", keylessOf(keyed, "2001:db8:c1::1/128"), handoverOverlay, nil); err != nil {
				t.Fatalf("initial removal answered %v, want success", err)
			}
			hold := judging(t, r)
			first, err := r.handTable(keyed, handoverOverlay, nil)
			if err != nil || first == nil {
				t.Fatalf("the first key was handed with the answer %v and %v, want one answer owed", first, err)
			}
			hold.reached(t)
			second, err := r.handTable(keylessOf(keyed, "2001:db8:c2::1/128"), handoverOverlay, nil)
			if err != nil || second == nil {
				t.Fatalf("a keyless capability handed while the first key is judged got the answer %v and %v, want one owed", second, err)
			}
			third, err := r.handTable(keylessOf(keyed, "2001:db8:c3::1/128"), handoverOverlay, nil)
			if err != nil || third == nil {
				t.Fatalf("the keyless capability that replaced it got the answer %v and %v, want one owed", third, err)
			}
			if err := answered(t, "the replaced capability", second); err == nil || !strings.Contains(err.Error(), "superseded") {
				t.Errorf("the replaced capability was answered %v, want that a newer one superseded it", err)
			}
			if test.failing != nil {
				r.plat.(*sourcedTransactionPlatform).failRemoval.Store(&test.failing)
				close(hold.release)
			} else {
				adoptedPass(t, r, hold, third, &keyed, nil)
			}
			if err := answered(t, "the first key", first); err != nil {
				t.Fatalf("the first key was answered %v, want success", err)
			}
			err = answered(t, "the last capability", third)
			if test.failing != nil {
				if !errors.Is(err, test.failing) || r.Table().Sourced == nil || assigns(r, "2001:db8:c3::1/128") {
					t.Errorf("the removal that fails was answered %v and leaves %+v in force, want its error and the key", err, r.Table())
				}
				return
			}
			if err != nil || r.Table().Sourced != nil || !assigns(r, "2001:db8:c3::1/128") {
				t.Errorf("the last capability was answered %v and leaves %+v in force, want success and the last keyless table", err, r.Table())
			}
		})
	}
}

// Only the test combines a sourced handover with a switch made of reject routes.
type stagedKernel struct {
	*rejectingKernel
	snapshot, written func()
	writeErr, readErr error
	stages            int
}

func (k *stagedKernel) Addrs() ([]netip.Prefix, error) {
	if k.snapshot != nil {
		k.snapshot()
		return nil, unix.EIO
	}
	return k.rejectingKernel.Addrs()
}

func (k *stagedKernel) stageFallback() error {
	k.stages++
	if err := k.rejectingKernel.stageFallback(); err != nil {
		return err
	}
	if k.written != nil {
		k.written()
		return k.writeErr
	}
	return nil
}

func (k *stagedKernel) Routes() ([]Route, error) {
	if err := k.readErr; err != nil {
		k.readErr = nil
		return nil, err
	}
	return k.rejectingKernel.Routes()
}

func stageAdopt(t *testing.T, r *Reconciler, at *func(), what string, during func()) (taken bool) {
	t.Helper()
	received(t, "the reload wake", r.reload)
	entered, release := make(chan struct{}), make(chan struct{})
	*at = func() {
		*at = nil
		close(entered)
		<-release
	}
	done := make(chan bool, 1)
	go func() { done <- r.adopt() }()
	defer func() {
		close(release)
		taken = received(t, "adoption after "+what, done)
	}()
	received(t, what, entered)
	if !r.ending.TryLock() {
		t.Fatalf("the reconciler held ending during %s, want SetTable free to queue a successor", what)
	}
	r.ending.Unlock()
	during()
	return
}

// A keyless change queued during a first key's snapshot still needs an answer if that snapshot fails.
func stageTable(t *testing.T) (*Reconciler, *stagedKernel, Table, <-chan error) {
	t.Helper()
	r, _, rejects := rejectingHarness(t, nil, coverAddresses...)
	k := &stagedKernel{rejectingKernel: rejects}
	r.use(k)
	r.rules = nil
	if _, err := r.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	close(r.firstPass)
	old := r.Table()
	keyed := old
	keyed.Sourced = &Sourced{ID: 201, To: handoverOverlay}
	if old.Normalized().ID == 201 {
		keyed.Sourced.ID = 202
	}
	first, err := r.handTable(keyed, r.rt.Overlay, nil)
	if err != nil || cap(first) != 1 {
		t.Fatalf("first key got an answer of capacity %d and %v, want one buffered answer", cap(first), err)
	}
	next := old.WithMode(&ExitMode{Fallback: FallbackNone}).Normalized()
	var answer <-chan error
	taken := stageAdopt(t, r, &k.snapshot, "the first key's snapshot", func() {
		answer, err = r.handTable(next, r.rt.Overlay, nil)
		if err != nil || cap(answer) != 1 {
			t.Fatalf("the keyless switch got an answer of capacity %d and %v, want one buffered answer", cap(answer), err)
		}
	})
	if err := answered(t, "the first key", first); taken || !errors.Is(err, unix.EIO) || !reflect.DeepEqual(r.Table(), old) {
		t.Fatalf("first key taken %t with %v, want the snapshot error and the prior table in force", taken, err)
	}
	if old.Sourced != nil || old.Mode() != nil || !r.Enabled() || r.switchAsked || !r.fallbackClear || k.stages != 0 {
		t.Fatal("want an enabled keyless table in mode off with no previous switch request or writes")
	}
	if b := r.next.Load(); b == nil || b.done != answer || !reflect.DeepEqual(b.table, next) || len(answer) != 0 || answer == first {
		t.Fatal("want the refusing keyless table queued with its answer still owed")
	}
	return r, k, keyed, answer
}

// A withdrawal before adoption must prevent even the first switch write.
func TestKeylessLeaveBeforeStaging(t *testing.T) {
	r, k, _, answer := stageTable(t)
	if !r.LeaveTable(answer) {
		t.Fatal("the queued switch could not be left")
	}
	received(t, "the keyless reload wake", r.reload)
	taken := r.adopt()
	if err := answered(t, "the switch left in the queue", answer); taken || !errors.Is(err, ErrTableLeft) || len(answer) != 0 {
		t.Fatalf("switch taken %t with %v, want only ErrTableLeft", taken, err)
	}
	if k.stages != 0 || !r.fallbackClear || r.Table().Mode() != nil || r.next.Load() != nil || r.unstood != nil {
		t.Error("a switch left before adoption must leave mode off without staging or retry")
	}
}

func stageCleanup(t *testing.T, r *Reconciler, k *stagedKernel, dirty []netip.Prefix, after string, confirmed bool) {
	t.Helper()
	if len(r.reload) != 0 || r.adopt() || k.stages != 1 {
		t.Fatal("want no extra wake or adoption of the staged switch on an empty queue")
	}
	var err error
	switch after {
	case "pass":
		_, err = r.reconcileTurn()
	case "stop":
		err = r.withdraw(context.Canceled)
	case "mesh failure":
		err = r.withdraw(ErrMeshFailed)
	}
	if err != nil {
		t.Fatal(err)
	}
	held, _ := k.held()
	if confirmed && (after == "mesh failure" || after == "pass") {
		if r.fallbackClear || !slices.Equal(held, dirty) {
			t.Errorf("after %s, %d rejects with fallbackClear %t, want all %d staged rejects held", after, len(held), r.fallbackClear, len(dirty))
		}
	} else if !r.fallbackClear || len(held) != 0 {
		t.Errorf("after %s, %d rejects with fallbackClear %t, want the unneeded switch removed", after, len(held), r.fallbackClear)
	}
}

// A keyless answer covers the switch write and its readback, even if the caller leaves during the write.
func TestKeylessTableWaitsForStagedSwitch(t *testing.T) {
	write := errors.New("stage failed after writing rejects")
	read := errors.New("could not list the staged rejects")
	open := errors.New("missing reject")
	for _, test := range []struct {
		name    string
		failure error
		leave   bool
		after   string
	}{
		{"confirmed at pass", nil, false, "pass"},
		{"confirmed at mesh failure", nil, false, "mesh failure"},
		{"confirmed at stop", nil, false, "stop"},
		{"left", nil, true, "pass"},
		{"write failed", write, false, "pass"},
		{"write failed after leave", write, true, "stop"},
		{"read failed", read, false, "mesh failure"},
		{"read failed after leave", read, true, "pass"},
		{"reject missing", open, false, "stop"},
		{"reject missing after leave", open, true, "pass"},
		{"confirmed ahead of ordinary table", nil, false, "ordinary"},
		{"left before ordinary table", nil, true, "ordinary"},
		{"write failed ahead of ordinary table", write, false, "ordinary"},
		{"confirmed ahead of first key", nil, false, "key"},
		{"read failed ahead of first key", read, false, "key"},
	} {
		t.Run(test.name, func(t *testing.T) {
			r, k, keyed, answer := stageTable(t)
			old, b := r.Table(), r.next.Load()
			var successor *accepted
			var newer <-chan error
			var dirty []netip.Prefix
			var writes []string
			if test.after == "key" {
				r.sourcedUnverified = &sourcedReloadState{table: keyed.Sourced.ID}
				r.sourcedCleanup, r.holdOwed = keyed.Sourced, true
			}
			unverified := r.sourcedUnverified
			taken := stageAdopt(t, r, &k.written, "the staged switch write", func() {
				dirty, writes = k.held()
				if len(dirty) == 0 || r.fallbackClear {
					t.Fatalf("staging holds %d rejects with fallbackClear %t, want a dirty write", len(dirty), r.fallbackClear)
				}
				if !reflect.DeepEqual(r.Table(), old) || !reflect.DeepEqual(r.table, old) {
					t.Error("want the previous table in force throughout staging")
				}
				if n, state := len(answer), b.outcome.Load(); n != 0 || state != tableTaken {
					t.Errorf("at the staged write got %d answers and outcome %d, want no answer and tableTaken", n, state)
				}
				switch test.failure {
				case write:
					k.writeErr = write
				case read:
					k.readErr = read
				case open:
					if len(dirty) < 2 {
						t.Fatal("need a reject to disappear and another to remain for cleanup")
					}
					k.smu.Lock()
					delete(k.rejects, dirty[0])
					k.smu.Unlock()
					dirty = dirty[1:]
				}
				if test.leave && !r.LeaveTable(answer) {
					t.Error("the caller could not leave the switch while its write was held")
				}
				if test.after == "ordinary" || test.after == "key" {
					next := b.table
					if test.after == "key" {
						next = keyed
					}
					var err error
					newer, err = r.handTable(next, movedOverlay, nil)
					if err != nil || (newer != nil) != (test.after == "key") || newer == answer {
						t.Fatalf("successor owed an answer %t with %v, want an answer only for a first key", newer != nil, err)
					}
					successor = r.next.Load()
					if successor == nil || successor.done != newer || r.LeaveTable(answer) || len(answer) != 0 {
						t.Fatal("want the successor queued and the earlier answer pending but no longer open to a fresh leave")
					}
				}
			})
			want := test.failure
			if want == nil && test.leave {
				want = ErrTableLeft
			}
			got := answered(t, "the staged switch", answer)
			if want == open {
				if got == nil || !strings.Contains(got.Error(), "neither a reject nor a route of ours") || errors.Is(got, ErrTableLeft) {
					t.Errorf("switch readback answered %v, want refusal for the uncovered key", got)
				}
			} else if !errors.Is(got, want) || want != ErrTableLeft && errors.Is(got, ErrTableLeft) {
				t.Errorf("staged switch answered %v, want %v", got, want)
			}
			inForce := old
			if want == nil {
				inForce = b.table
			}
			if taken != (want == nil) || !reflect.DeepEqual(r.Table(), inForce) || !reflect.DeepEqual(r.table, inForce) {
				t.Errorf("taken %t with mode %v in force, want taken %t with mode %v", taken, r.Table().Mode(), want == nil, inForce.Mode())
			}
			if r.activeReload != nil || r.judgedReload != nil || r.reloadState != nil || r.reloadPrevious != nil || r.judging {
				t.Error("a staged keyless answer left a judgment or sourced snapshot for a pass")
			}
			if r.LeaveTable(answer) || (b.outcome.Load() == tableConfirmed) != (want == nil) {
				t.Error("want the staged answer retired and only success confirmed")
			}
			if preserved := r.next.Load() == successor; !preserved || r.unstood != nil || k.stages != 1 {
				t.Fatalf("queue preserved %t, unstood %v, stages %d, want the queue preserved without retry", preserved, r.unstood, k.stages)
			}
			if held, ops := k.held(); r.fallbackClear || !slices.Equal(held, dirty) || slices.Contains(ops[len(writes):], "delete") {
				t.Fatalf("adoption left %d rejects and fallbackClear %t, want %d rejects pending a pass or stop", len(held), r.fallbackClear, len(dirty))
			}
			switch test.after {
			case "ordinary":
				received(t, "the ordinary successor wake", r.reload)
				if !r.adopt() || !reflect.DeepEqual(r.Table(), successor.table) || !slices.Equal(r.rt.Overlay, movedOverlay) {
					t.Error("the ordinary successor did not take effect with its own overlay")
				}
			case "key":
				if r.sourcedUnverified != unverified || r.sourcedCleanup != keyed.Sourced || !r.holdOwed {
					t.Error("the staged answer discarded pending restoration, key cleanup or standing protection")
				}
				if !r.LeaveTable(newer) {
					t.Fatal("completion of the staged switch retired the newer first key")
				}
				received(t, "the first key's wake", r.reload)
				adopted := r.adopt()
				if err := answered(t, "the newer first key", newer); adopted || !errors.Is(err, ErrTableLeft) || len(newer) != 0 {
					t.Errorf("newer first key taken %t with %v, want only ErrTableLeft", adopted, err)
				}
			default:
				stageCleanup(t, r, k, dirty, test.after, want == nil)
			}
			if n := len(answer); n != 0 {
				t.Errorf("the staged switch got %d extra answers, want exactly one answer", n)
			}
		})
	}
}

// A keyless capability handed while the loop judges the removal of the key in force is owed an answer for that key. Once
// the removal has confirmed no key judges it, so the loop answers as it takes it and the next pass applies it.
func TestKeylessTableBehindARemovalIsAnsweredAsItIsTaken(t *testing.T) {
	r, _, _, stop := sourcedTransactionHarness(t)
	t.Cleanup(stop)
	keyed := r.Table()
	hold := judging(t, r)
	first, err := r.handTable(keylessOf(keyed, "2001:db8:c1::1/128"), handoverOverlay, nil)
	if err != nil || first == nil {
		t.Fatalf("the removal was handed with the answer %v and %v, want one answer owed", first, err)
	}
	hold.reached(t)
	second, err := r.handTable(keylessOf(keyed, "2001:db8:c2::1/128"), handoverOverlay, nil)
	if err != nil || second == nil {
		t.Fatalf("a keyless capability handed under the key in force got the answer %v and %v, want one owed", second, err)
	}
	adoptedPass(t, r, hold, second, nil, nil)
	if err := answered(t, "the removal", first); err != nil {
		t.Fatalf("the removal was answered %v, want success", err)
	}
	if err := answered(t, "the capability behind the removal", second); err != nil {
		t.Fatalf("the capability behind the removal was answered %v, want success", err)
	}
	if r.LeaveTable(second) {
		t.Error("LeaveTable succeeded after confirmation, want false")
	}
	if r.Table().Sourced != nil || !assigns(r, "2001:db8:c2::1/128") {
		t.Errorf("after success got %+v in force, want the second keyless table", r.Table())
	}
}

func owedTable(t *testing.T, r *Reconciler, table Table) <-chan error {
	t.Helper()
	answer, err := r.handTable(table, handoverOverlay, nil)
	if err != nil || answer == nil {
		t.Fatalf("SetTable returned a channel %t and error %v, want a channel and no error", answer != nil, err)
	}
	return answer
}

func owedReply(t *testing.T, r *Reconciler, what string, answer <-chan error) error {
	t.Helper()
	err := answered(t, what, answer)
	if r.LeaveTable(answer) {
		t.Errorf("LeaveTable for %s returned true after the reply %v, want false", what, err)
	}
	return err
}

func TestLeaveTableForQueuedFirstKey(t *testing.T) {
	r, _, _, stop := sourcedTransactionHarness(t)
	var first <-chan error
	t.Cleanup(func() {
		stop()
		if n := len(first); n != 0 {
			t.Errorf("the superseded first key has %d extra replies after stop, want none", n)
		}
	})
	keyed := r.Table()
	keyless := keyed
	keyless.Sourced = nil
	if err := answered(t, "the removal", owedTable(t, r, keyless)); err != nil || r.Table().Sourced != nil {
		t.Fatalf("removal answered %v and left key %v, want success and no key", err, r.Table().Sourced)
	}
	hold := holdPass(t, r, func() bool { return true })
	networkWake(t, r)
	hold.reached(t)
	first = owedTable(t, r, keyed)
	extra := netip.PrefixFrom(keyed.Addresses[0].Prefix.Addr().Next(), 128).String()
	answer, err := r.handTable(keylessOf(keyed, extra), handoverOverlay, nil)
	if err != nil || answer != nil {
		t.Fatalf("the keyless replacement got a channel %t and error %v, want neither", answer != nil, err)
	}
	if err := owedReply(t, r, "the queued first key", first); err == nil || !strings.Contains(err.Error(), "superseded") {
		t.Errorf("the queued first key was answered %v, want superseded", err)
	}
	close(hold.release)
	waitFor(t, func() bool { return assigns(r, extra) })
}

func TestLeaveTableWithNewerOffer(t *testing.T) {
	for _, test := range []struct {
		name string
		want error
	}{
		{"leave after rejection", ErrTableLeft},
		{"leave after acceptance", nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			r, _, _, stop := sourcedTransactionHarness(t)
			t.Cleanup(stop)
			keyed := r.Table()
			hold := judging(t, r)
			first := owedTable(t, r, keyed)
			hold.reached(t)
			other := keyed
			other.Sourced = &Sourced{ID: 202, To: keyed.Sourced.To}
			answer, err := r.handTable(other, handoverOverlay, nil)
			if answer != nil || err == nil || !strings.Contains(err.Error(), "sourced id changed") {
				t.Fatalf("the changed sourced ID got a channel %t and error %v, want no channel and a restart error", answer != nil, err)
			}
			if test.want == ErrTableLeft && !r.LeaveTable(first) {
				t.Error("LeaveTable returned false after a rejected offer, want true")
			}
			second := owedTable(t, r, keyed)
			if r.LeaveTable(first) {
				t.Error("LeaveTable returned true for the earlier table after acceptance, want false")
			}
			next := holdPass(t, r, func() bool { return r.activeReload == second })
			close(hold.release)
			if err := answered(t, "the earlier table", first); !errors.Is(err, test.want) {
				t.Errorf("the earlier table was answered %v, want %v", err, test.want)
			}
			next.reached(t)
			if !r.LeaveTable(second) {
				t.Error("LeaveTable returned false for the newer table after the earlier reply, want true")
			}
			close(next.release)
			if err := answered(t, "the newer table", second); !errors.Is(err, ErrTableLeft) {
				t.Errorf("the newer table was answered %v, want ErrTableLeft", err)
			}
		})
	}
}

func TestLeaveTableAfterPreflightRefusal(t *testing.T) {
	r, _, _, stop := sourcedTransactionHarness(t)
	t.Cleanup(stop)
	occupied := errors.New("the key is occupied")
	r.plat.(*sourcedTransactionPlatform).failOccupancy.Store(&occupied)
	answer := owedTable(t, r, r.Table())
	if err := owedReply(t, r, "the table refused at preflight", answer); !errors.Is(err, occupied) {
		t.Errorf("preflight refusal answered %v, want %v", err, occupied)
	}
}

func TestLeaveTableDuringRestoration(t *testing.T) {
	for _, test := range []struct {
		name  string
		leave bool
	}{
		{"leave during restoration", true},
		{"leave after refusal", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			r, _, _, stop := sourcedTransactionHarness(t)
			t.Cleanup(stop)
			failure := errors.New("could not stand the key")
			fail := func() error {
				if r.activeReload != nil && r.reloadPrevious != nil {
					return failure
				}
				return nil
			}
			r.plat.(*sourcedTransactionPlatform).failStand.Store(&fail)
			hold := holdPass(t, r, func() bool { return r.activeReload != nil && r.reloadPrevious == nil })
			answer := owedTable(t, r, r.Table())
			hold.reached(t)
			if n := len(answer); n != 0 {
				t.Errorf("the failed pass sent %d replies during restoration, want none", n)
			}
			if test.leave && !r.LeaveTable(answer) {
				t.Error("LeaveTable returned false during restoration, want true")
			}
			close(hold.release)
			if err := owedReply(t, r, "the table whose pass failed", answer); !errors.Is(err, failure) || errors.Is(err, ErrTableLeft) {
				t.Errorf("the failed pass was answered %v, want %v", err, failure)
			}
		})
	}
}

func TestLeaveTableAfterStopBeforeJudgment(t *testing.T) {
	r, _, _, stop := sourcedTransactionHarness(t)
	t.Cleanup(stop)
	// The snapshot follows the take and precedes the pass that judges the table.
	hold := holdPass(t, r, func() bool { return r.judging && r.activeReload == nil })
	answer := owedTable(t, r, r.Table())
	hold.reached(t)
	r.plat.(*sourcedTransactionPlatform).cancel()
	close(hold.release)
	if err := owedReply(t, r, "the table taken before stop", answer); !errors.Is(err, ErrStopping) {
		t.Errorf("the table taken but unjudged at stop was answered %v, want ErrStopping", err)
	}
}

// The loop answers every capability it owes an answer as it stops, the one it judges with that pass's answer and one still
// queued with ErrStopping, so no caller waits on a reconciler that has ended
func TestStopAnswersEveryTableOwedAnAnswer(t *testing.T) {
	r, _, _, stop := sourcedTransactionHarness(t)
	t.Cleanup(stop)
	keyed := r.Table()
	hold := judging(t, r)
	next := keyed
	next.Sourced = &Sourced{To: []schema.Prefix{schema.MustPrefix("fd5e:db8:10:3::/96")}, ID: 201}
	first := owedTable(t, r, next)
	hold.reached(t)
	second := owedTable(t, r, keyed)
	// the loop is in the first change's pass, so the wake the second left is still there: without it the loop reads only its
	// stop once that pass has ended
	received(t, "the wake of the change behind it", r.reload)
	r.plat.(*sourcedTransactionPlatform).cancel()
	close(hold.release)
	if err := answered(t, "the change it judged as it stopped", first); err != nil {
		t.Errorf("the change the loop judged as it stopped was answered %v, want success", err)
	}
	if err := owedReply(t, r, "the change still queued at the stop", second); !errors.Is(err, ErrStopping) {
		t.Errorf("the change still queued at the stop was answered %v, want ErrStopping", err)
	}
}

// A first key may confirm while a different sourced ID is queued, so the loop must check the ID again at adoption.
func TestQueuedSourcedID(t *testing.T) {
	type offer func(Table, []schema.Prefix) <-chan error
	start := func(t *testing.T, buses ...*events.Bus) (*Reconciler, Table, *heldPass, <-chan error, offer) {
		t.Helper()
		r, _, _, stop := sourcedTransactionHarness(t, buses...)
		var answers []<-chan error
		t.Cleanup(func() {
			stop()
			for i, answer := range answers {
				if n := len(answer); n != 0 {
					t.Errorf("table %d has %d unread answers after stop, want none", i+1, n)
				}
			}
		})
		queue := func(table Table, overlay []schema.Prefix) <-chan error {
			t.Helper()
			answer, err := r.handTable(table, overlay, nil)
			if err != nil || answer == nil {
				t.Fatalf("table %d got a channel %t and error %v, want a channel and no error", len(answers)+1, answer != nil, err)
			}
			if slices.Contains(answers, answer) {
				t.Fatal("two tables share an answer channel, want a distinct channel for each table")
			}
			answers = append(answers, answer)
			return answer
		}
		keyed := r.Table()
		keyless := keyed
		keyless.Sourced = nil
		if err := answered(t, "the removal", queue(keyless, handoverOverlay)); err != nil || !reflect.DeepEqual(r.Table(), keyless) {
			t.Fatalf("removal answered %v and left %+v in force, want success with %+v in force", err, r.Table(), keyless)
		}
		if _, present := r.SourcedStatus(); present {
			t.Fatal("removal left a sourced status, want none")
		}
		hold := judging(t, r)
		first := queue(keyed, handoverOverlay)
		hold.reached(t)
		if r.Table().Sourced != nil || r.activeReload != first {
			t.Fatalf("key in force %v, first key under judgment %t, want no key in force and the first under judgment", r.Table().Sourced, r.activeReload == first)
		}
		return r, keyed, hold, first, queue
	}
	otherID := func(keyed Table) Table {
		next := keyed
		next.Sourced = &Sourced{ID: 202, To: keyed.Sourced.To}
		return next.Normalized()
	}

	t.Run("first key confirmed", func(t *testing.T) {
		bus := events.New()
		r, keyed, hold, first, queue := start(t, bus)
		emitted := len(sourcedEventAttrs(bus))
		next := otherID(keyed)
		if keyed.Sourced.ID != 201 || next.Sourced.ID != 202 || next.ID != keyed.ID || next.Proto != keyed.Proto {
			t.Fatalf("sourced IDs %v and %v, table IDs %v and %v, protocols %v and %v, want sourced IDs 201 and 202 with the same table ID and protocol",
				keyed.Sourced.ID, next.Sourced.ID, keyed.ID, next.ID, keyed.Proto, next.Proto)
		}
		extra := netip.PrefixFrom(keyed.Addresses[0].Prefix.Addr().Next(), 128)
		next.Addresses = []schema.Prefix{schema.PrefixFrom(extra)}
		second := queue(next, movedOverlay)
		platform := r.plat.(*sourcedTransactionPlatform)
		platform.strands.Store(&extra)
		occupied := errors.New("queued table reached occupancy preflight")
		platform.failOccupancy.Store(&occupied)
		var snapshot, judged atomic.Bool
		listing := func() {
			if r.judging && r.activeReload == nil {
				snapshot.Store(true)
			}
			if r.activeReload == second {
				judged.Store(true)
			}
		}
		platform.listingAddrs.Store(&listing)
		platform.listing.Store(&listing)
		stand := func() error {
			if r.activeReload == second || r.table.Sourced != nil && r.table.Sourced.ID == next.Sourced.ID {
				judged.Store(true)
			}
			return nil
		}
		platform.failStand.Store(&stand)
		close(hold.release)
		if err := answered(t, "the first key", first); err != nil {
			t.Fatalf("first key failed: %v", err)
		}
		const restart = "kernel: cap.table.sourced id changed, restart to apply"
		refusal := answered(t, "the queued id change", second)
		platform.listingAddrs.Store(nil)
		if errors.Is(refusal, occupied) {
			t.Fatal("queued id change reached occupancy preflight")
		}
		if refusal == nil || refusal.Error() != restart {
			t.Fatalf("queued id change answered %v, want %s", refusal, restart)
		}
		if snapshot.Load() {
			t.Fatal("queued id change read a reload snapshot")
		}
		platform.failOccupancy.Store(nil)
		if answer, err := r.handTable(next, movedOverlay, nil); answer != nil || err == nil || err.Error() != refusal.Error() {
			t.Fatalf("resubmission owed an answer %t and returned %v, want immediate %v", answer != nil, err, refusal)
		}

		check := holdPass(t, r, func() bool { return true })
		networkWake(t, r)
		check.reached(t)
		if judged.Load() || r.activeReload != nil || r.judging {
			t.Error("a pass judged the refused table")
		}
		if r.next.Load() != nil || r.unstood != nil || len(r.reload) != 0 {
			t.Error("refused table retained for retry")
		}
		if !reflect.DeepEqual(r.Table(), keyed) || !reflect.DeepEqual(r.table, keyed) {
			t.Errorf("refusal changed the confirmed or running table: %+v, %+v", r.Table(), r.table)
		}
		if !slices.Equal(r.rt.Overlay, handoverOverlay) || len(r.rt.Announced) != 0 ||
			!slices.Equal(r.addresses, keyed.Assigned(nil)) || r.liveness.grace != keyed.Grace.Duration() {
			t.Error("refusal changed the running overlay, announcements, addresses or grace")
		}
		if got, err := platform.Addrs(); err != nil || slices.Contains(got, extra) || !slices.Contains(got, keyed.Addresses[0].Prefix) {
			t.Errorf("tun addresses after refusal are %v with %v, want only the first table's assignment", got, err)
		}
		status, ok := r.SourcedStatus()
		if !ok || status.State != "active" || status.Error != "" || len(status.Answers) == 0 ||
			status.Answers[0].To != keyed.Sourced.To[0].Prefix || r.Stats().Err != "" {
			t.Errorf("refusal left sourced status %+v and pass error %q", status, r.Stats().Err)
		}
		if got := sourcedEventAttrs(bus); len(got) != emitted+1 || got[emitted]["state"] != "active" {
			t.Errorf("want one active event after removal, got %v", got)
		}
		close(check.release)
	})

	t.Run("first key left before submission", func(t *testing.T) {
		r, keyed, hold, first, queue := start(t)
		if !r.LeaveTable(first) {
			t.Fatal("could not leave the first key during its pass")
		}
		next := keyed
		next.Reconcile *= 2
		second := queue(next, movedOverlay)
		before := holdPass(t, r, func() bool { return r.judging && r.activeReload == nil })
		close(hold.release)
		if err := answered(t, "the withdrawn first key", first); err != ErrTableLeft {
			t.Fatalf("withdrawn first key answered %v, want ErrTableLeft", err)
		}
		before.reached(t)
		keyless := keyed
		keyless.Sourced = nil
		if _, present := r.SourcedStatus(); present || !reflect.DeepEqual(r.Table(), keyless) ||
			!reflect.DeepEqual(r.table, keyless) || !slices.Equal(r.rt.Overlay, handoverOverlay) {
			t.Fatal("the keyless table was not restored before the next snapshot")
		}
		close(before.release)
		if err := answered(t, "the next first key", second); err != nil || !reflect.DeepEqual(r.Table(), next) {
			t.Fatalf("first key after restoration answered %v and left %+v in force", err, r.Table())
		}
		if status, ok := r.SourcedStatus(); !ok || status.State != "active" || status.Error != "" {
			t.Errorf("first key after restoration left status %+v", status)
		}
	})

	t.Run("queued change left before take", func(t *testing.T) {
		r, keyed, hold, first, queue := start(t)
		second := queue(otherID(keyed), movedOverlay)
		if !r.LeaveTable(second) {
			t.Fatal("could not leave the queued id change")
		}
		close(hold.release)
		if err := answered(t, "the first key", first); err != nil {
			t.Fatalf("first key failed: %v", err)
		}
		if err := answered(t, "the withdrawn id change", second); err != ErrTableLeft {
			t.Fatalf("withdrawn id change answered %v, want ErrTableLeft", err)
		}
		if !reflect.DeepEqual(r.Table(), keyed) {
			t.Errorf("withdrawal changed the confirmed table: %+v", r.Table())
		}
	})

	t.Run("queued change superseded", func(t *testing.T) {
		r, keyed, hold, first, queue := start(t)
		second := queue(otherID(keyed), movedOverlay)
		replacement := keyed
		replacement.Reconcile *= 2
		third := queue(replacement, handoverOverlay)
		if err := answered(t, "the superseded id change", second); err == nil || err.Error() != "kernel: a newer cap.table superseded this reload" {
			t.Fatalf("superseded id change answered %v", err)
		}
		close(hold.release)
		if err := answered(t, "the first key", first); err != nil {
			t.Fatalf("first key failed: %v", err)
		}
		if err := answered(t, "the replacement", third); err != nil || !reflect.DeepEqual(r.Table(), replacement) {
			t.Fatalf("replacement answered %v and left %+v in force", err, r.Table())
		}
	})

	t.Run("stop with queued change", func(t *testing.T) {
		r, keyed, hold, first, queue := start(t)
		second := queue(otherID(keyed), movedOverlay)
		received(t, "the queued id change's wake", r.reload)
		r.plat.(*sourcedTransactionPlatform).cancel()
		close(hold.release)
		if err := answered(t, "the first key", first); err != nil {
			t.Fatalf("first key failed: %v", err)
		}
		if err := answered(t, "the id change at stop", second); err != ErrStopping {
			t.Fatalf("queued id change at stop answered %v, want ErrStopping", err)
		}
		if !reflect.DeepEqual(r.Table(), keyed) {
			t.Errorf("stop changed the confirmed table: %+v", r.Table())
		}
	})
}

func answered(t *testing.T, what string, answer <-chan error) error {
	t.Helper()
	select {
	case err, ok := <-answer:
		if !ok {
			t.Fatalf("the loop closed the answer channel for %s without an answer", what)
		}
		return err
	case <-time.After(waitBudget):
		t.Fatalf("the loop gave %s no answer within %s", what, waitBudget)
		return nil
	}
}

// handed hands r a capability and returns the answer the loop owes it, or SetTable's own where it owes none, and fails the
// test where an answer owed does not come within waitBudget
func handed(t *testing.T, r *Reconciler, what string, table Table, overlay []schema.Prefix, announced []netip.Prefix) error {
	t.Helper()
	answer, err := r.handTable(table, overlay, announced)
	if err != nil || answer == nil {
		return err
	}
	return answered(t, what, answer)
}

// reached waits until the pass h holds is at its listing, and fails the test where none comes there within waitBudget
func (h *heldPass) reached(t *testing.T) {
	t.Helper()
	received(t, "the pass the test holds at its listing", h.entered)
}

// standingOf is how many main rules, 5401, and refusals, 5404, to destination the fake holds, and whether its sourced filter
// stands for destination
func standingOf(r *Reconciler, conn *sourcedMirrorConn, destination netip.Prefix) (main, refused int, filtered bool) {
	conn.mu.Lock()
	for _, message := range conn.rules {
		rule, ok := decodeDumpedRule(message)
		if !ok || rule.To != destination {
			continue
		}
		switch rule.Priority {
		case prioritySourcedMain:
			main++
		case prioritySourcedRefused:
			refused++
		}
	}
	conn.mu.Unlock()
	if held := r.plat.(*sourcedTransactionPlatform).filtered.Load(); held != nil {
		filtered = slices.Contains(*held, destination)
	}
	return main, refused, filtered
}

// keyRemoval hands r the removal of its key and returns the answer owed, the key's destination and the clears of the filter so far
func keyRemoval(t *testing.T, r *Reconciler, conn *sourcedMirrorConn, stop func()) (<-chan error, netip.Prefix, int64) {
	t.Helper()
	keyed := r.Table()
	destination := keyed.Sourced.To[0].Prefix
	if main, refused, filtered := standingOf(r, conn, destination); main == 0 || refused == 0 || !filtered {
		stop()
		t.Fatalf("the key in force stands %d main rules, %d refusals and its filter %t, so the row shows nothing", main, refused, filtered)
	}
	cleared := r.plat.(*sourcedTransactionPlatform).cleared.Load()
	answer, err := r.handTable(keylessOf(keyed, "2001:db8:c1::1/128"), handoverOverlay, nil)
	if err != nil || answer == nil {
		stop()
		t.Fatalf("the removal was handed with an answer owed %t and %v", answer != nil, err)
	}
	return answer, destination, cleared
}

// keyStands holds that the key is in force again with its protection, and that the removal took the filter first
func keyStands(t *testing.T, r *Reconciler, conn *sourcedMirrorConn, destination netip.Prefix, cleared int64, when string) {
	t.Helper()
	if took := r.plat.(*sourcedTransactionPlatform).cleared.Load() - cleared; took == 0 {
		t.Errorf("%s the removal had cleared the filter %d times, so the row shows nothing", when, took)
	}
	main, refused, filtered := standingOf(r, conn, destination)
	if r.Table().Sourced == nil || main == 0 || refused == 0 || !filtered {
		t.Errorf("%s the key in force is %v with %d main rules, %d refusals and its filter standing %t, want the key and its protection",
			when, r.Table().Sourced, main, refused, filtered)
	}
}

// A stop holds the standing rules and the filter of the key in force, as it holds the down set. The removal of that key takes
// them as the loop takes its capability, so a stop that puts the capability before back stands them again: where the loop ran
// no pass for the removal, and where its node left the removal during a pass that succeeded while a down had the reconciler
// stopped. A disable holds neither, so the put-back under it stands none.
func TestStopThatPutsARemovedKeyBackStandsItsProtectionAgain(t *testing.T) {
	t.Run("a stop between the adoption and the pass", func(t *testing.T) {
		r, ordinary, conn, stop := sourcedTransactionHarness(t)
		halt := sync.OnceFunc(stop)
		t.Cleanup(halt)
		platform := r.plat.(*sourcedTransactionPlatform)
		// the loop lists the routes as it takes the removal, ahead of the key's removal, and reads its stop before any pass
		var once sync.Once
		stopping := func() { once.Do(platform.cancel) }
		platform.listing.Store(&stopping)
		answer, destination, cleared := keyRemoval(t, r, conn, halt)
		if err := answered(t, "the removal it took as it stopped", answer); !errors.Is(err, ErrStopping) {
			t.Errorf("the removal the loop took as it stopped was answered %v, want ErrStopping", err)
		}
		halt()
		keyStands(t, r, conn, destination, cleared, "after the stop")
		if down := heldDown(ordinary); down != len(downRules(handoverOverlay)) {
			t.Errorf("after the stop %d rules of the down set stand, want %d", down, len(downRules(handoverOverlay)))
		}
	})
	t.Run("a pass its node left beside a down", func(t *testing.T) {
		r, ordinary, conn, stop := sourcedTransactionHarness(t)
		halt := sync.OnceFunc(stop)
		t.Cleanup(halt)
		hold := judging(t, r)
		answer, destination, cleared := keyRemoval(t, r, conn, halt)
		hold.reached(t)
		if err := r.setEnabled(false); err != nil {
			t.Error(err)
		}
		if !r.LeaveTable(answer) {
			t.Error("the removal the loop was judging could not be left")
		}
		close(hold.release)
		if err := answered(t, "the removal its node left", answer); !errors.Is(err, ErrTableLeft) || strings.Contains(err.Error(), "could not be restored") {
			t.Errorf("the removal its node left was answered %v, want that its node left it and no failed restoration", err)
		}
		keyStands(t, r, conn, destination, cleared, "after the put-back under the down")
		halt()
		keyStands(t, r, conn, destination, cleared, "after the stop")
		if down := heldDown(ordinary); r.Enabled() || down != len(downRules(handoverOverlay)) {
			t.Errorf("after the stop the reconciler runs %t with %d rules of the down set, want it stopped with %d", r.Enabled(), down, len(downRules(handoverOverlay)))
		}
	})
	// a disable takes the key's protection with the down set, so the put-back under it stands none
	t.Run("a pass its node left beside a disable", func(t *testing.T) {
		r, ordinary, conn, stop := sourcedTransactionHarness(t)
		halt := sync.OnceFunc(stop)
		t.Cleanup(halt)
		platform := r.plat.(*sourcedTransactionPlatform)
		hold := judging(t, r)
		answer, destination, _ := keyRemoval(t, r, conn, halt)
		hold.reached(t)
		stood := platform.passes.Load()
		r.DropHold()
		if err := r.setEnabled(false); err != nil {
			t.Error(err)
		}
		if !r.LeaveTable(answer) {
			t.Error("the removal the loop was judging could not be left")
		}
		close(hold.release)
		if err := answered(t, "the removal its node left", answer); !errors.Is(err, ErrTableLeft) || strings.Contains(err.Error(), "could not be restored") {
			t.Errorf("the removal its node left was answered %v, want that its node left it and no failed restoration", err)
		}
		halt()
		main, refused, filtered := standingOf(r, conn, destination)
		if again, down := platform.passes.Load()-stood, heldDown(ordinary); again != 0 || main != 0 || refused != 0 || filtered || down != 0 {
			t.Errorf("the put-back under a disable stood the key's protection %d times and leaves %d main rules, %d refusals, its filter standing %t and %d rules of the down set, want none",
				again, main, refused, filtered, down)
		}
	})
}

// A stand that fails in a put-back under a down is owed until it succeeds. The next pass of the stopped reconciler tries it
// again, and so does the last withdrawal, where a daemon that stops has nobody left to read the answer of a capability its
// node left: the log carries that answer, and a stand that still fails is the error Run returns. A pass of the reconciler
// started again stands the protection itself, so nothing is owed after it and its stop stands nothing more.
func TestStandThatFailsInAStoppedPutBackIsOwedUntilItStands(t *testing.T) {
	unstood := errors.New("the rules of the key could not be listed")
	for _, test := range []struct {
		name string
		// fails is how many stands fail from the put-back's on, and stopping has the first of them end the loop, so no pass
		// of the stopped reconciler comes between the put-back and the last withdrawal
		fails    int64
		stopping bool
		// started starts the reconciler again after the put-back, where the pass before the stop is otherwise a stopped one
		started bool
		// stands is whether the key's protection stands in the end
		stands bool
	}{
		{"the last withdrawal stands it", 1, true, false, true},
		{"the last withdrawal fails as well", 2, true, false, false},
		{"the next pass of the stopped reconciler stands it", 1, false, false, true},
		// the down left a wake behind the pass it came during, so a stopped pass follows the put-back, and its stand fails too
		{"a pass of the reconciler started again stands it", 2, false, true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			r, ordinary, conn, stop := sourcedTransactionHarness(t)
			halt := sync.OnceFunc(stop)
			t.Cleanup(halt)
			platform := r.plat.(*sourcedTransactionPlatform)
			hold := judging(t, r)
			answer, destination, cleared := keyRemoval(t, r, conn, halt)
			hold.reached(t)
			logs := captureKernelLogs(t)
			var tried atomic.Int64
			failing := func() error {
				n := tried.Add(1)
				if n == 1 && test.stopping {
					platform.cancel()
				}
				if n > test.fails {
					return nil
				}
				return unstood
			}
			platform.failStand.Store(&failing)
			if err := r.setEnabled(false); err != nil {
				t.Error(err)
			}
			if !r.LeaveTable(answer) {
				t.Error("the removal the loop was judging could not be left")
			}
			close(hold.release)
			if err := answered(t, "the removal its node left", answer); !errors.Is(err, unstood) || !strings.Contains(err.Error(), "could not be restored") {
				t.Errorf("the removal whose put-back stood nothing was answered %v, want a restoration that failed for the stand", err)
			}
			switch {
			case test.started:
				start, leave := enableResult(r)
				defer leave()
				if err := received(t, "the answer of the start after the put-back", start); err != nil {
					t.Errorf("the start after the put-back was answered %v", err)
				}
				keyStands(t, r, conn, destination, cleared, "after the pass of the reconciler started again")
			case !test.stopping:
				passOnce(t, r)
				keyStands(t, r, conn, destination, cleared, "after the next pass of the stopped reconciler")
			}
			before := tried.Load()
			halt()
			returned := platform.returned.Load()
			if returned == nil {
				t.Fatal("the loop did not end")
			}
			if again := tried.Load() - before; test.started && again != 0 {
				t.Errorf("the stop of the reconciler started again stood the key's protection %d times, want none owed after its pass", again)
			}
			main, refused, filtered := standingOf(r, conn, destination)
			if test.stands {
				keyStands(t, r, conn, destination, cleared, "after the stop")
				if *returned != nil {
					t.Errorf("the stop that stood the key's protection returned %v", *returned)
				}
			} else if !errors.Is(*returned, unstood) || main != 0 || refused != 0 || filtered {
				t.Errorf("the stop whose stand failed returned %v with %d main rules, %d refusals and the filter standing %t, want the stand's error and none",
					*returned, main, refused, filtered)
			}
			if tried.Load() < 2 {
				t.Errorf("the stand was tried %d times, want it tried again after the put-back's", tried.Load())
			}
			if down := heldDown(ordinary); down != len(downRules(handoverOverlay)) {
				t.Errorf("after the stop %d rules of the down set stand, want %d", down, len(downRules(handoverOverlay)))
			}
			if record := logRecord(t, logs, putBackFailed); record["level"] != "WARN" || !strings.Contains(fmt.Sprint(record["err"]), unstood.Error()) {
				t.Errorf("the log carries %v of the put-back that failed, want a line at WARN with the stand's error", record)
			}
		})
	}
}

// A reconciler that runs stands the key it puts back in a pass of its own. Where that pass fails as the daemon stops, the
// loop ends with no pass after it, so the last withdrawal owes the stand, and one that still fails is the error Run returns.
// The loop puts back a removal its node left during a pass that succeeded. Adoption puts back one whose removal of the key
// failed with the key's standing rules and filter gone, and its node has not left it. The log carries the put-back that
// failed on both routes.
func TestStandThatFailsInARunningPutBackIsOwedToTheLastWithdrawal(t *testing.T) {
	unstood := errors.New("the rules of the key could not be listed")
	unremoved := errors.New("the removal failed with the rules of the key gone")
	for _, test := range []struct {
		name string
		// adopting has the removal fail as the loop takes it, where its node otherwise leaves it during its pass
		adopting bool
		// fails is how many stands fail from the put-back's on, the first of which ends the loop
		fails int64
	}{
		{"the last withdrawal stands the key of a removal its node left", false, 1},
		{"the last withdrawal fails as the pass behind a removal its node left did", false, 2},
		{"the last withdrawal stands the key of a removal that failed as the loop took it", true, 1},
		{"the last withdrawal fails as the pass behind a removal that failed did", true, 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			r, ordinary, conn, stop := sourcedTransactionHarness(t)
			halt := sync.OnceFunc(stop)
			t.Cleanup(halt)
			platform := r.plat.(*sourcedTransactionPlatform)
			logs := captureKernelLogs(t)
			var tried atomic.Int64
			failing := func() error {
				n := tried.Add(1)
				if n == 1 {
					platform.cancel()
				}
				if n > test.fails {
					return nil
				}
				return unstood
			}
			var answer <-chan error
			var destination netip.Prefix
			var cleared int64
			if test.adopting {
				platform.failRemoved.Store(&unremoved)
				platform.failStand.Store(&failing)
				answer, destination, cleared = keyRemoval(t, r, conn, halt)
			} else {
				hold := judging(t, r)
				answer, destination, cleared = keyRemoval(t, r, conn, halt)
				hold.reached(t)
				platform.failStand.Store(&failing)
				if !r.LeaveTable(answer) {
					t.Error("the removal the loop was judging could not be left")
				}
				close(hold.release)
			}
			err := answered(t, "the removal put back", answer)
			if !errors.Is(err, unstood) || !strings.Contains(err.Error(), "could not be restored") || errors.Is(err, unremoved) != test.adopting {
				t.Errorf("the removal whose put-back stood nothing was answered %v, want a restoration that failed for the stand", err)
			}
			if !r.Enabled() {
				t.Error("the reconciler reads stopped, so the row shows nothing of one that runs")
			}
			halt()
			returned := platform.returned.Load()
			if returned == nil {
				t.Fatal("the loop did not end")
			}
			main, refused, filtered := standingOf(r, conn, destination)
			if test.fails == 1 {
				keyStands(t, r, conn, destination, cleared, "after the stop")
				if *returned != nil {
					t.Errorf("the stop that stood the key's protection returned %v", *returned)
				}
			} else if !errors.Is(*returned, unstood) || main != 0 || refused != 0 || filtered {
				t.Errorf("the stop whose stand failed returned %v with %d main rules, %d refusals and the filter standing %t, want the stand's error and none",
					*returned, main, refused, filtered)
			}
			if got := tried.Load(); got != 2 {
				t.Errorf("the stand was tried %d times, want the put-back's and the last withdrawal's", got)
			}
			if down := heldDown(ordinary); down != len(downRules(handoverOverlay)) {
				t.Errorf("after the stop %d rules of the down set stand, want %d", down, len(downRules(handoverOverlay)))
			}
			if record := logRecord(t, logs, putBackFailed); record["level"] != "WARN" || !strings.Contains(fmt.Sprint(record["err"]), unstood.Error()) {
				t.Errorf("the log carries %v of the put-back that failed, want a line at WARN with the stand's error", record)
			}
		})
	}
}

// A put-back under a down whose retirement fails owes the retirement of what the key in force does not name. A start whose
// pass fails at that retirement as well has retired nothing, so the retirement stays owed: the down after it retires the
// standing rules and the filter lines of the destination the key does not name, and the stop after that returns no error
// with none of them standing.
func TestRetirementThatFailsInAStartedPassStaysOwed(t *testing.T) {
	unretired := errors.New("the rules of a destination the key does not name could not be deleted")
	r, _, conn, stop := sourcedTransactionHarness(t)
	halt := sync.OnceFunc(stop)
	t.Cleanup(halt)
	platform := r.plat.(*sourcedTransactionPlatform)
	keyed := r.Table()
	kept, added := keyed.Sourced.To[0].Prefix, netip.MustParsePrefix("fd5e:db8:10:4::/96")
	next := keyed
	next.Sourced = &Sourced{To: append(slices.Clone(keyed.Sourced.To), schema.PrefixFrom(added)), ID: keyed.Sourced.ID}
	hold := judging(t, r)
	answer, err := r.handTable(next, handoverOverlay, nil)
	if err != nil || answer == nil {
		t.Fatalf("the capability with one more destination was handed with an answer owed %t and %v", answer != nil, err)
	}
	hold.reached(t)
	if _, refused, filtered := standingOf(r, conn, added); refused == 0 || !filtered {
		t.Fatalf("the pass stood %d refusals of %s and its filter %t ahead of its listing, so the row shows nothing", refused, added, filtered)
	}
	// stopped and running count the retirements under the key put back, by whether the reconciler ran
	var failing atomic.Bool
	var stopped, running atomic.Int64
	failing.Store(true)
	retire := func() error {
		// the pass of the capability with one more destination retires under its own key, and is no retirement of the put-back
		if len(r.table.Sourced.To) != len(keyed.Sourced.To) {
			return nil
		}
		if r.enabled.Load() {
			running.Add(1)
		} else {
			stopped.Add(1)
		}
		if failing.Load() {
			return unretired
		}
		return nil
	}
	platform.failRetire.Store(&retire)
	if err := r.setEnabled(false); err != nil {
		t.Fatal(err)
	}
	if !r.LeaveTable(answer) {
		t.Fatal("the capability the loop was judging could not be left")
	}
	close(hold.release)
	err = answered(t, "the capability its node left", answer)
	if !errors.Is(err, unretired) || !strings.Contains(err.Error(), "could not be restored") || stopped.Load() == 0 {
		t.Fatalf("the capability whose put-back retired nothing was answered %v after %d retirements of the stopped reconciler, so the row shows nothing", err, stopped.Load())
	}
	// the down left a wake behind the pass it came during, so a stopped pass follows the put-back, and its retirement fails too
	waitFor(t, func() bool { return r.Stats().Stopped })
	start, leave := enableResult(r)
	defer leave()
	up := received(t, "the answer of the start after the put-back", start)
	if _, refused, filtered := standingOf(r, conn, added); !errors.Is(up, unretired) || running.Load() == 0 || r.Enabled() || refused == 0 || !filtered {
		t.Fatalf("the start was answered %v after %d retirements of a pass that ran, the reconciler runs %t, and %s keeps %d refusals and its filter %t, so the row shows nothing",
			up, running.Load(), r.Enabled(), added, refused, filtered)
	}
	failing.Store(false)
	if err := r.setEnabled(false); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		passOnce(t, r)
	}
	if stats := r.Stats(); r.Enabled() || !stats.Stopped || stats.Err != "" {
		t.Fatalf("the reconciler runs %t and its last pass reads stopped %t with %q, want clean passes of a stopped reconciler", r.Enabled(), stats.Stopped, stats.Err)
	}
	// holds reads what stands of the two destinations: the key's own always, and none of the added one
	holds := func(when string) {
		t.Helper()
		main, refused, filtered := standingOf(r, conn, added)
		keptMain, keptRefused, keptFiltered := standingOf(r, conn, kept)
		if keptMain == 0 || keptRefused == 0 || !keptFiltered {
			t.Errorf("%s %s keeps %d main rules, %d refusals and its filter %t, want all of them", when, kept, keptMain, keptRefused, keptFiltered)
		}
		if main != 0 || refused != 0 || filtered {
			t.Errorf("%s %s keeps %d main rules, %d refusals and its filter %t, which the key in force does not name, want none", when, added, main, refused, filtered)
		}
	}
	holds("after the down that follows the start whose retirement failed")
	halt()
	returned := platform.returned.Load()
	if returned == nil {
		t.Fatal("the loop did not end")
	}
	if *returned != nil {
		t.Errorf("the stop returned %v, want no error", *returned)
	}
	holds("after the stop")
}

// A key that a stopped reconciler takes is one no pass has stood, and the stop holds its protection. A reload that removes
// the key, confirms beside a down and then fails at a later step hands the keyed capability back to such a reconciler.
func TestKeyTakenByAStoppedReconcilerGetsItsProtection(t *testing.T) {
	r, ordinary, conn, stop := sourcedTransactionHarness(t)
	halt := sync.OnceFunc(stop)
	t.Cleanup(halt)
	keyed := r.Table()
	hold := judging(t, r)
	answer, destination, cleared := keyRemoval(t, r, conn, halt)
	hold.reached(t)
	if err := r.setEnabled(false); err != nil {
		t.Error(err)
	}
	released := time.Now()
	close(hold.release)
	if err := answered(t, "the removal beside a down", answer); err != nil {
		t.Fatalf("the removal beside a down was answered %v, want it confirmed", err)
	}
	stoppedSince(t, r, released)
	if main, refused, filtered := standingOf(r, conn, destination); r.Table().Sourced != nil || main != 0 || refused != 0 || filtered {
		halt()
		t.Fatalf("after the removal the key %v is in force with %d main rules, %d refusals and its filter standing %t, so the row shows nothing",
			r.Table().Sourced, main, refused, filtered)
	}
	back, err := r.handTable(keyed, handoverOverlay, nil)
	if err != nil || back == nil {
		halt()
		t.Fatalf("the keyed capability was handed back with an answer owed %t and %v", back != nil, err)
	}
	if err := answered(t, "the keyed capability handed back", back); err != nil {
		t.Errorf("the keyed capability handed back to the stopped reconciler was answered %v", err)
	}
	keyStands(t, r, conn, destination, cleared, "once the stopped reconciler has taken the key back")
	halt()
	keyStands(t, r, conn, destination, cleared, "after the stop")
	if down := heldDown(ordinary); r.Enabled() || down != len(downRules(handoverOverlay)) {
		t.Errorf("after the stop the reconciler runs %t with %d rules of the down set, want it stopped with %d", r.Enabled(), down, len(downRules(handoverOverlay)))
	}
}

// A capability that names one more destination under the key writes that destination's standing rules in its pass. Where
// its node leaves it beside a down, the put-back retires them once admission has left, as a pass of a running reconciler
// does, so the stop holds the protection of the key in force and of nothing else. A withdrawal that fails has not shown
// admission gone, so that destination keeps its refusals and its filter lines, and the stop fails. A retirement that fails
// is owed as a stand is: the next pass of the stopped reconciler and the last withdrawal try it again, and one that fails
// there too is the error Run returns.
func TestStoppedPutBackRetiresTheStandingRulesOfARejectedDestination(t *testing.T) {
	unretired := errors.New("the rules of a destination the key does not name could not be deleted")
	for _, test := range []struct {
		name string
		// unlisted has the tun's addresses fail to list from the put-back on, which fails each withdrawal
		unlisted bool
		// retirements is how many retirements fail from the put-back's on, and stopping has the first of them end the loop, so
		// no pass of the stopped reconciler comes between the put-back and the last withdrawal
		retirements int64
		stopping    bool
	}{
		{"once its withdrawal is done", false, 0, false},
		{"not while its withdrawal fails", true, 0, false},
		{"at the next pass of the stopped reconciler where its retirement failed", false, 1, false},
		{"at the last withdrawal where its retirement failed", false, 1, true},
		{"not where its retirement fails at the last withdrawal too", false, 2, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			r, ordinary, conn, stop := sourcedTransactionHarness(t)
			halt := sync.OnceFunc(stop)
			t.Cleanup(halt)
			platform := r.plat.(*sourcedTransactionPlatform)
			keyed := r.Table()
			kept, added := keyed.Sourced.To[0].Prefix, netip.MustParsePrefix("fd5e:db8:10:4::/96")
			next := keyed
			next.Sourced = &Sourced{To: append(slices.Clone(keyed.Sourced.To), schema.PrefixFrom(added)), ID: keyed.Sourced.ID}
			hold := judging(t, r)
			answer, err := r.handTable(next, handoverOverlay, nil)
			if err != nil || answer == nil {
				halt()
				t.Fatalf("the capability with one more destination was handed with an answer owed %t and %v", answer != nil, err)
			}
			hold.reached(t)
			if _, refused, filtered := standingOf(r, conn, added); refused == 0 || !filtered {
				close(hold.release)
				halt()
				t.Fatalf("the pass stood %d refusals of %s and its filter %t ahead of its listing, so the row shows nothing", refused, added, filtered)
			}
			if test.unlisted {
				ordinary.mu.Lock()
				ordinary.failAddrs = unix.EIO
				ordinary.mu.Unlock()
			}
			var tried atomic.Int64
			failing := func() error {
				// the pass of the capability with one more destination retires under its own key, and is no retirement of the put-back
				if len(r.table.Sourced.To) != len(keyed.Sourced.To) {
					return nil
				}
				n := tried.Add(1)
				if n == 1 && test.stopping {
					platform.cancel()
				}
				if n > test.retirements {
					return nil
				}
				return unretired
			}
			if test.retirements != 0 {
				platform.failRetire.Store(&failing)
			}
			if err := r.setEnabled(false); err != nil {
				t.Error(err)
			}
			if !r.LeaveTable(answer) {
				t.Error("the capability the loop was judging could not be left")
			}
			close(hold.release)
			err = answered(t, "the capability its node left", answer)
			unrestored := test.unlisted || test.retirements != 0
			if got := err != nil && strings.Contains(err.Error(), "could not be restored"); err == nil || got != unrestored {
				t.Errorf("the capability its node left was answered %v, want it refused and a failed restoration %t", err, unrestored)
			}
			if test.retirements != 0 && !errors.Is(err, unretired) {
				t.Errorf("the capability whose put-back retired nothing was answered %v, want the retirement's error", err)
			}
			// holds reads what stands of the two destinations: the key's own always, and the added one's refusals and filter lines
			// where it is not retired
			holds := func(when string, retired bool) {
				t.Helper()
				main, refused, filtered := standingOf(r, conn, added)
				keptMain, keptRefused, keptFiltered := standingOf(r, conn, kept)
				if keptMain == 0 || keptRefused == 0 || !keptFiltered {
					t.Errorf("%s %s keeps %d main rules, %d refusals and its filter %t, want all of them", when, kept, keptMain, keptRefused, keptFiltered)
				}
				if gone := main == 0 && refused == 0 && !filtered; retired && !gone {
					t.Errorf("%s %s keeps %d main rules, %d refusals and its filter %t, want none", when, added, main, refused, filtered)
				}
				if !retired && (refused == 0 || !filtered) {
					t.Errorf("%s %s keeps %d refusals and its filter %t, want both while it is not retired", when, added, refused, filtered)
				}
			}
			switch {
			case test.retirements == 0:
				holds("after the put-back under the down", !test.unlisted)
			case !test.stopping:
				passOnce(t, r)
				holds("after the next pass of the stopped reconciler", true)
			}
			halt()
			failed := test.unlisted || test.retirements > 1
			holds("after the stop", !failed)
			returned := platform.returned.Load()
			if returned == nil {
				t.Fatal("the loop did not end")
			}
			if (*returned != nil) != failed {
				t.Errorf("the stop returned %v, want a failure %t", *returned, failed)
			}
			if test.retirements > 1 && !errors.Is(*returned, unretired) {
				t.Errorf("the stop whose retirement failed returned %v, want the retirement's error", *returned)
			}
			if test.retirements != 0 && tried.Load() < 2 {
				t.Errorf("the retirement under the key put back was tried %d times, want it tried again after the put-back's", tried.Load())
			}
		})
	}
}

// holdsRule reports whether the fake holds a rule of the full shape of rule
func holdsRule(conn *sourcedMirrorConn, rule Rule) bool {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	return slices.ContainsFunc(conn.rules, func(message netlink.Message) bool {
		held, ok := decodeDumpedRule(message)
		return ok && sourcedExactShape(held, rule, DefaultProtocol)
	})
}

// A capability that names one more destination writes that destination's refusals and filter lines in its pass. Where its
// node leaves it while another program's lookalike of a pair of that destination stands, the guard of that pair keeps them
// through the put-back and through every pass while the lookalike stands. Once the lookalike has gone, the withdrawal of a
// reconciler a down stopped that takes the guard retires them too: its next pass, or the last withdrawal where none comes
// first. So it goes whether the reconciler was stopped at the put-back, or ran the put-back and a pass after it before the
// down. With no lookalike the put-back retires them at once.
func TestStoppedReconcilerRetiresTheRefusalsAGuardKeptOnceTheLookalikeGoes(t *testing.T) {
	for _, test := range []struct {
		name string
		// lookalike adds another program's lookalike of a pair of the added destination as the loop judges the capability,
		// running has the reconciler put the capability back and run a pass before a down stops it, and stopping has the
		// lookalike go right before the stop, so no pass of the stopped reconciler comes between
		lookalike, running, stopping bool
	}{
		{"no lookalike", false, false, false},
		{"put back stopped, then a pass of the stopped reconciler", true, false, false},
		{"put back stopped, then the last withdrawal", true, false, true},
		{"put back running, then a pass, a down and a pass of the stopped reconciler", true, true, false},
		{"put back running, then a pass, a down and the last withdrawal", true, true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			r, _, conn, stop := sourcedTransactionHarness(t)
			halt := sync.OnceFunc(stop)
			t.Cleanup(halt)
			platform := r.plat.(*sourcedTransactionPlatform)
			keyed := r.Table()
			added := netip.MustParsePrefix("fd5e:db8:10:4::/96")
			next := keyed
			next.Sourced = &Sourced{To: append(slices.Clone(keyed.Sourced.To), schema.PrefixFrom(added)), ID: keyed.Sourced.ID}
			from := keyed.Addresses[0].Prefix
			guard := sourcedGuardRule(schema.PrefixFrom(added), from)
			lookalike := sourcedPeerRule(schema.PrefixFrom(added), from, keyed.Sourced.ID)
			// a selector the peer rule does not carry, so a delete of the peer rule matches this one too
			lookalike.oif = r.rt.Interface
			hold := judging(t, r)
			answer, err := r.handTable(next, handoverOverlay, nil)
			if err != nil || answer == nil {
				t.Fatalf("the capability with one more destination was handed with an answer owed %t and %v", answer != nil, err)
			}
			hold.reached(t)
			if _, refused, filtered := standingOf(r, conn, added); refused == 0 || !filtered {
				t.Fatalf("the pass stood %d refusals of %s and its filter %t ahead of its listing, so the row shows nothing", refused, added, filtered)
			}
			if test.lookalike {
				// past the check a capability with the key meets before the loop takes it
				if err := platform.source.AddRule(lookalike); err != nil {
					t.Fatalf("the lookalike could not be added: %v", err)
				}
			}
			if !test.running {
				if err := r.setEnabled(false); err != nil {
					t.Fatal(err)
				}
			}
			if !r.LeaveTable(answer) {
				t.Fatal("the capability the loop was judging could not be left")
			}
			close(hold.release)
			if err := answered(t, "the capability its node left", answer); err == nil {
				t.Fatal("the capability its node left was confirmed")
			}
			if !test.lookalike {
				if main, refused, filtered := standingOf(r, conn, added); main != 0 || refused != 0 || filtered {
					t.Errorf("with no lookalike the put-back leaves %d main rules, %d refusals of %s and its filter %t, want none", main, refused, added, filtered)
				}
				return
			}
			if test.running {
				passOnce(t, r)
				if err := r.setEnabled(false); err != nil {
					t.Fatal(err)
				}
				waitFor(t, func() bool { return r.Stats().Stopped })
			}
			if _, refused, filtered := standingOf(r, conn, added); !holdsRule(conn, guard) || !holdsRule(conn, lookalike) || refused == 0 || !filtered {
				t.Fatalf("while the lookalike stands the guard stands %t and the lookalike %t, with %d refusals of %s and its filter %t, so the row shows nothing",
					holdsRule(conn, guard), holdsRule(conn, lookalike), refused, added, filtered)
			}
			gone := platform.source.ruleMessage(lookalike)
			conn.mu.Lock()
			before := len(conn.rules)
			conn.rules = slices.DeleteFunc(conn.rules, func(message netlink.Message) bool { return slices.Equal(message.Data, gone) })
			removed := before - len(conn.rules)
			conn.mu.Unlock()
			if removed != 1 {
				t.Fatalf("%d rules went with the lookalike, want it alone", removed)
			}
			if !test.stopping {
				for range 2 {
					passOnce(t, r)
				}
				if stats := r.Stats(); r.Enabled() || !stats.Stopped || stats.Err != "" {
					t.Fatalf("the reconciler runs %t and its last pass reads stopped %t with %q, want clean passes of a stopped reconciler", r.Enabled(), stats.Stopped, stats.Err)
				}
				if main, refused, filtered := standingOf(r, conn, added); holdsRule(conn, guard) || main != 0 || refused != 0 || filtered {
					t.Errorf("with the lookalike gone the passes of the stopped reconciler leave the guard %t, %d main rules, %d refusals of %s and its filter %t, which the key in force does not name, want none",
						holdsRule(conn, guard), main, refused, added, filtered)
				}
			}
			halt()
			returned := platform.returned.Load()
			if returned == nil {
				t.Fatal("the loop did not end")
			}
			if main, refused, filtered := standingOf(r, conn, added); *returned != nil || holdsRule(conn, guard) || main != 0 || refused != 0 || filtered {
				t.Errorf("the stop returned %v and leaves the guard %t, %d main rules, %d refusals of %s and its filter %t, want no error and none of them",
					*returned, holdsRule(conn, guard), main, refused, added, filtered)
			}
		})
	}
}

// A capability names one more destination. Another program's lookalike of a pair of that destination appears once the loop
// has taken the capability, a down comes, and the pass fails, so the pair gets its guard. The stopped reconciler puts the
// capability before back. Where the stand failed ahead of its writes, the pass wrote no refusal of that destination, and the
// guard alone keeps its filter lines. Once the lookalike has gone, the stopped reconciler's next pass, or its last
// withdrawal, takes the guard, and nothing of the destination the key in force does not name stands after it: no refusal and
// no filter line. Where the stand passed, the pass wrote the refusals and failed at its read of the status, and the guard
// keeps them with their lines.
func TestStoppedReconcilerRetiresTheFilterLinesAGuardKeptWithNoRefusal(t *testing.T) {
	unstood := errors.New("the rules of the key could not be listed")
	for _, test := range []struct {
		name string
		// unstood has the stand of the capability's pass fail ahead of its writes, and stopping has the lookalike go right
		// before the stop, so no pass of the stopped reconciler comes between
		unstood, stopping bool
	}{
		{"the stand fails, then a pass of the stopped reconciler", true, false},
		{"the stand fails, then the last withdrawal", true, true},
		{"the stand passes, then a pass of the stopped reconciler", false, false},
		{"the stand passes, then the last withdrawal", false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			r, _, conn, stop := sourcedTransactionHarness(t)
			halt := sync.OnceFunc(stop)
			t.Cleanup(halt)
			platform := r.plat.(*sourcedTransactionPlatform)
			keyed := r.Table()
			added := netip.MustParsePrefix("fd5e:db8:10:4::/96")
			next := keyed
			next.Sourced = &Sourced{To: append(slices.Clone(keyed.Sourced.To), schema.PrefixFrom(added)), ID: keyed.Sourced.ID}
			from := keyed.Addresses[0].Prefix
			guard := sourcedGuardRule(schema.PrefixFrom(added), from)
			lookalike := sourcedPeerRule(schema.PrefixFrom(added), from, keyed.Sourced.ID)
			// a selector the peer rule does not carry, so a delete of the peer rule matches this one too
			lookalike.oif = r.rt.Interface
			if _, refused, filtered := standingOf(r, conn, added); refused != 0 || filtered {
				t.Fatalf("ahead of the capability %d refusals of %s stand and its filter %t, so the row shows nothing", refused, added, filtered)
			}
			var stands atomic.Int64
			var setupErr atomic.Pointer[error]
			failing := func() error {
				// the first stand under the capability with one more destination is its pass's, past the check a capability
				// with the key meets before the loop takes it
				if len(r.table.Sourced.To) == len(keyed.Sourced.To) || stands.Add(1) != 1 {
					return nil
				}
				if err := platform.source.AddRule(lookalike); err != nil {
					setupErr.Store(&err)
				}
				if err := r.setEnabled(false); err != nil {
					setupErr.Store(&err)
				}
				if test.unstood {
					return unstood
				}
				return nil
			}
			platform.failStand.Store(&failing)
			if !test.unstood {
				// the pass stands the destination's refusals and fails at its last step, the read of the status
				platform.failStatusOnce = true
			}
			answer, err := r.handTable(next, handoverOverlay, nil)
			if err != nil || answer == nil {
				t.Fatalf("the capability with one more destination was handed with an answer owed %t and %v", answer != nil, err)
			}
			err = answered(t, "the capability whose pass failed", answer)
			if failed := setupErr.Load(); failed != nil {
				t.Fatalf("the lookalike or the down could not be set up: %v", *failed)
			}
			if err == nil || errors.Is(err, unstood) != test.unstood || stands.Load() == 0 {
				t.Fatalf("the capability was answered %v after %d stands of its pass, want it refused, for the stand %t", err, stands.Load(), test.unstood)
			}
			waitFor(t, func() bool { return r.Stats().Stopped })
			if _, refused, filtered := standingOf(r, conn, added); r.Enabled() || !holdsRule(conn, guard) || !holdsRule(conn, lookalike) || !filtered || (refused == 0) != test.unstood {
				t.Fatalf("while the lookalike stands the reconciler runs %t, the guard stands %t and the lookalike %t, with %d refusals of %s and its filter %t, so the row shows nothing",
					r.Enabled(), holdsRule(conn, guard), holdsRule(conn, lookalike), refused, added, filtered)
			}
			gone := platform.source.ruleMessage(lookalike)
			conn.mu.Lock()
			before := len(conn.rules)
			conn.rules = slices.DeleteFunc(conn.rules, func(message netlink.Message) bool { return slices.Equal(message.Data, gone) })
			removed := before - len(conn.rules)
			conn.mu.Unlock()
			if removed != 1 {
				t.Fatalf("%d rules went with the lookalike, want it alone", removed)
			}
			if !test.stopping {
				for range 2 {
					passOnce(t, r)
				}
				if stats := r.Stats(); r.Enabled() || !stats.Stopped || stats.Err != "" {
					t.Fatalf("the reconciler runs %t and its last pass reads stopped %t with %q, want clean passes of a stopped reconciler", r.Enabled(), stats.Stopped, stats.Err)
				}
				if main, refused, filtered := standingOf(r, conn, added); holdsRule(conn, guard) || main != 0 || refused != 0 || filtered {
					t.Errorf("with the lookalike gone the passes of the stopped reconciler leave the guard %t, %d main rules, %d refusals of %s and its filter %t, which the key in force does not name, want none",
						holdsRule(conn, guard), main, refused, added, filtered)
				}
			}
			halt()
			returned := platform.returned.Load()
			if returned == nil {
				t.Fatal("the loop did not end")
			}
			if main, refused, filtered := standingOf(r, conn, added); *returned != nil || holdsRule(conn, guard) || main != 0 || refused != 0 || filtered {
				t.Errorf("the stop returned %v and leaves the guard %t, %d main rules, %d refusals of %s and its filter %t, want no error and none of them",
					*returned, holdsRule(conn, guard), main, refused, added, filtered)
			}
		})
	}
}

// A first key whose pass succeeds and whose node then leaves it is put back as one whose pass failed. What that pass read is
// no answer of the keyless capability put back, so no sourced status is published and no change is signaled for it.
func TestFirstKeyLeftAfterItsPassSucceededPublishesNoStatus(t *testing.T) {
	bus := events.New()
	r, _, _, stop := sourcedTransactionHarness(t, bus)
	t.Cleanup(stop)
	keyed := r.Table()
	keyless := keyed
	keyless.Sourced = nil
	if err := handed(t, r, "the removal that sets the test up", keyless, handoverOverlay, nil); err != nil {
		t.Fatalf("remove the key: %v", err)
	}
	changed := r.SourcedChanges()
	select {
	case <-changed:
	default:
		t.Fatal("the key's removal signaled no change, so the row shows nothing")
	}
	if _, present := r.SourcedStatus(); present {
		t.Fatal("the key's removal left a sourced status")
	}
	emitted := len(sourcedEventAttrs(bus))
	hold := judging(t, r)
	passes := r.plat.(*sourcedTransactionPlatform).passes.Load()
	answer, err := r.handTable(keyed, handoverOverlay, nil)
	if err != nil || answer == nil {
		t.Fatalf("the first key was handed with an answer owed %t and %v", answer != nil, err)
	}
	hold.reached(t)
	if !r.LeaveTable(answer) {
		t.Error("the first key the loop was judging could not be left")
	}
	close(hold.release)
	if err := answered(t, "the first key its node left", answer); !errors.Is(err, ErrTableLeft) || strings.Contains(err.Error(), "could not be restored") {
		t.Errorf("the first key its node left was answered %v, want that its node left it and no failed restoration", err)
	}
	if r.plat.(*sourcedTransactionPlatform).passes.Load() == passes {
		t.Error("no pass ran under the first key, so the row shows nothing")
	}
	if status, present := r.SourcedStatus(); present || r.Table().Sourced != nil {
		t.Errorf("after the first key its node left the sourced status reads %+v, present %t, with the key %v in force, want none", status, present, r.Table().Sourced)
	}
	if got := sourcedEventAttrs(bus); len(got) != emitted {
		t.Errorf("the first key its node left emitted %v", got[emitted:])
	}
	select {
	case <-changed:
		t.Error("the first key its node left signaled a change of the sourced status")
	default:
	}
}

// downAfter stops the harness and holds that its last withdrawal left the down set of want and no rule of the down set of other
func downAfter(t *testing.T, stop func(), k *fakeKernel, want, other []schema.Prefix) {
	t.Helper()
	stop()
	if left, foreign := heldDownOf(k, want), heldDownOf(k, other); left != len(downRules(want)) || foreign != 0 {
		t.Errorf("the stop left %d rules of the down set of %v and %d of that of %v, want %d and none", left, want, foreign, other, len(downRules(want)))
	}
}

// A capability its node leaves before the loop takes it changes nothing: no pass judges it, the capability before stays in
// force, and the stop leaves the down set of the overlay the node still serves
func TestTableLeftBeforeTheLoopTakesItIsNotJudged(t *testing.T) {
	r, ordinary, _, stop := sourcedTransactionHarness(t)
	halt := sync.OnceFunc(stop)
	t.Cleanup(halt)
	before := r.Table()
	hold := holdPass(t, r, func() bool { return true })
	networkWake(t, r)
	hold.reached(t)
	answer, err := r.handTable(before, movedOverlay, nil)
	if err != nil || answer == nil {
		close(hold.release)
		halt()
		t.Fatalf("the capability was handed with an answer owed %t and %v", answer != nil, err)
	}
	if !r.LeaveTable(answer) {
		t.Error("the capability the loop had not taken could not be left")
	}
	var judged atomic.Bool
	watch := func() {
		if r.activeReload != nil {
			judged.Store(true)
		}
	}
	r.plat.(*sourcedTransactionPlatform).listing.Store(&watch)
	close(hold.release)
	if err := answered(t, "the capability its node left", answer); !errors.Is(err, ErrTableLeft) {
		t.Errorf("the capability its node left was answered %v, want that its node left it", err)
	}
	passOnce(t, r)
	if judged.Load() {
		t.Error("a pass judged the capability its node had left")
	}
	downAfter(t, halt, ordinary, handoverOverlay, movedOverlay)
}

// waiting is a running reconciler whose loop is held in a pass while two tables wait: the keyless one of an applied reload,
// which moves the overlay and is owed no answer, and a first key behind it, which is owed one
type waiting struct {
	r        *Reconciler
	ordinary *fakeKernel
	keyed    Table
	answer   <-chan error
	hold     *heldPass
	// halt stops the reconciler and fails the test where the key was answered twice
	halt func()
}

// applied is the address the applied reload's table assigns, and earlier the one of the table in force as both wait
const (
	earlier = "2001:db8:c1::1/128"
	applied = "2001:db8:c2::1/128"
)

// keyOverlay is the overlay of the first key of waiting
var keyOverlay = []schema.Prefix{schema.MustPrefix("fd5e:db8:30::/48")}

func appliedAheadOfAKey(t *testing.T) *waiting {
	t.Helper()
	r, ordinary, _, stop := sourcedTransactionHarness(t)
	w := &waiting{r: r, ordinary: ordinary, keyed: r.Table()}
	w.halt = sync.OnceFunc(func() {
		stop()
		if n := len(w.answer); n != 0 {
			t.Errorf("the key has %d answers left after the stop, want none", n)
		}
	})
	t.Cleanup(w.halt)
	if err := handed(t, r, "the removal that sets the test up", keylessOf(w.keyed, earlier), handoverOverlay, nil); err != nil || !assigns(r, earlier) {
		t.Fatalf("the removal was answered %v and left %+v in force", err, r.Table())
	}
	w.hold = holdPass(t, r, func() bool { return true })
	networkWake(t, r)
	w.hold.reached(t)
	if answer, err := r.SetTable(keylessOf(w.keyed, applied), movedOverlay, nil); answer != nil || err != nil {
		t.Fatalf("the applied reload's table got a channel %t and error %v, want neither", answer != nil, err)
	}
	answer, err := r.SetTable(w.keyed, keyOverlay, nil)
	if answer == nil || err != nil {
		t.Fatalf("the first key got a channel %t and error %v, want a channel and no error", answer != nil, err)
	}
	w.answer = answer
	return w
}

// inForce fails t unless the applied reload's table is in force and on the tun, and a stop leaves the down set of its overlay
func (w *waiting) inForce(t *testing.T) {
	t.Helper()
	if !assigns(w.r, applied) || w.r.Table().Sourced != nil {
		t.Errorf("the table in force is %+v, want the applied reload's", w.r.Table())
	}
	passOnce(t, w.r)
	if held, err := w.r.plat.Addrs(); err != nil || w.r.Enabled() != slices.Contains(held, netip.MustParsePrefix(applied)) {
		t.Errorf("the tun of a reconciler enabled %t holds %v with %v", w.r.Enabled(), held, err)
	}
	downAfter(t, w.halt, w.ordinary, movedOverlay, append(slices.Clone(handoverOverlay), keyOverlay...))
}

// A table an applied reload brought comes into force though a newer one, owed an answer, replaced it in the queue and ends
// refused, failed or left. It does so ahead of that answer, behind which the node serves it.
func TestAppliedTableOutlivesANewerOneThatEndsRefused(t *testing.T) {
	refusal := errors.New("the key was refused for the test")
	occupied := func(_ *testing.T, w *waiting) { w.r.plat.(*sourcedTransactionPlatform).failOccupancy.Store(&refusal) }
	fails := func(_ *testing.T, w *waiting) {
		fail := func() error {
			if w.r.activeReload != nil && w.r.reloadPrevious != nil {
				return refusal
			}
			return nil
		}
		w.r.plat.(*sourcedTransactionPlatform).failStand.Store(&fail)
	}
	left := func(t *testing.T, w *waiting) {
		if !w.r.LeaveTable(w.answer) {
			t.Error("the key could not be left")
		}
	}
	disabled := func(then func(*testing.T, *waiting)) func(*testing.T, *waiting) {
		return func(t *testing.T, w *waiting) {
			if err := w.r.setEnabled(false); err != nil {
				t.Errorf("the disable answered %v", err)
			}
			then(t, w)
		}
	}
	for _, test := range []struct {
		name string
		// ahead runs while both tables wait, and during in the pass that judges the key
		ahead, during func(*testing.T, *waiting)
		want          error
	}{
		{name: "refused before its pass", ahead: occupied, want: refusal},
		{name: "refused before its pass, the reconciler disabled", ahead: disabled(occupied), want: refusal},
		{name: "failed in its pass", ahead: fails, want: refusal},
		{name: "failed in its pass, the reconciler disabled", ahead: disabled(fails), want: refusal},
		{name: "left while it waits", ahead: left, want: ErrTableLeft},
		{name: "left during its pass", during: left, want: ErrTableLeft},
	} {
		t.Run(test.name, func(t *testing.T) {
			w := appliedAheadOfAKey(t)
			if test.ahead != nil {
				test.ahead(t, w)
			}
			if test.during != nil {
				judged := judging(t, w.r)
				close(w.hold.release)
				judged.reached(t)
				test.during(t, w)
				close(judged.release)
			} else {
				close(w.hold.release)
			}
			if err := answered(t, "the key", w.answer); !errors.Is(err, test.want) || errors.Is(err, ErrUnrestored) {
				t.Errorf("the key was answered %v, want %v and no failed restoration", err, test.want)
			}
			w.inForce(t)
		})
	}
}

// A newer table that is confirmed replaces the applied one, and so does one that is owed no answer, which the applied one is
// not taken ahead of
func TestAppliedTableGivesWayToANewerOneInForce(t *testing.T) {
	t.Run("a key confirmed", func(t *testing.T) {
		w := appliedAheadOfAKey(t)
		close(w.hold.release)
		if err := answered(t, "the key", w.answer); err != nil || !reflect.DeepEqual(w.r.Table(), w.keyed) {
			t.Errorf("the key was answered %v and left %+v in force, want it confirmed", err, w.r.Table())
		}
		passOnce(t, w.r)
		downAfter(t, w.halt, w.ordinary, keyOverlay, append(slices.Clone(handoverOverlay), movedOverlay...))
	})
	t.Run("a table owed no answer", func(t *testing.T) {
		const latest = "2001:db8:c3::1/128"
		w := appliedAheadOfAKey(t)
		if answer, err := w.r.SetTable(keylessOf(w.keyed, latest), handoverOverlay, nil); answer != nil || err != nil {
			t.Fatalf("the latest table got a channel %t and error %v, want neither", answer != nil, err)
		}
		if err := answered(t, "the key", w.answer); err == nil || !strings.Contains(err.Error(), "superseded") {
			t.Errorf("the key was answered %v, want superseded", err)
		}
		taken := false
		listing := func() { taken = taken || slices.Contains(w.r.addresses, netip.MustParsePrefix(applied)) }
		w.r.plat.(*sourcedTransactionPlatform).listing.Store(&listing)
		close(w.hold.release)
		waitFor(t, func() bool { return assigns(w.r, latest) })
		passOnce(t, w.r)
		downAfter(t, w.halt, w.ordinary, handoverOverlay, append(slices.Clone(movedOverlay), keyOverlay...))
		if taken {
			t.Error("a pass ran under the applied reload's table, which the latest one had replaced")
		}
	})
}

// A third table behind the applied one and a key is owed an answer too. The key is answered as superseded, and the applied
// table comes into force where the third is refused.
func TestAppliedTableOutlivesTwoNewerOnes(t *testing.T) {
	w := appliedAheadOfAKey(t)
	third := w.keyed
	third.Reconcile *= 2
	answer, err := w.r.SetTable(third, handoverOverlay, nil)
	if answer == nil || err != nil {
		t.Fatalf("the third table got a channel %t and error %v, want a channel and no error", answer != nil, err)
	}
	if err := answered(t, "the key", w.answer); err == nil || !strings.Contains(err.Error(), "superseded") {
		t.Errorf("the key was answered %v, want superseded", err)
	}
	refusal := errors.New("the third table was refused for the test")
	w.r.plat.(*sourcedTransactionPlatform).failOccupancy.Store(&refusal)
	close(w.hold.release)
	if err := answered(t, "the third table", answer); !errors.Is(err, refusal) {
		t.Errorf("the third table was answered %v, want %v", err, refusal)
	}
	w.inForce(t)
}

// A stop with both tables waiting answers the key once and leaves the down set of the applied reload's overlay, though its
// table never had a pass
func TestStopTakesTheAppliedTableAheadOfAKey(t *testing.T) {
	w := appliedAheadOfAKey(t)
	// without its wake the loop reads only its stop once the held pass has ended
	received(t, "the wake of both tables", w.r.reload)
	w.r.plat.(*sourcedTransactionPlatform).cancel()
	close(w.hold.release)
	if err := answered(t, "the key at the stop", w.answer); !errors.Is(err, ErrStopping) {
		t.Errorf("the key at the stop was answered %v, want ErrStopping", err)
	}
	downAfter(t, w.halt, w.ordinary, movedOverlay, append(slices.Clone(handoverOverlay), keyOverlay...))
}

// A capability its node leaves during its pass is put back as one whose pass failed, whatever that pass answers, so the stop
// leaves the down set of the overlay the node still serves. One the loop confirmed before its node left stands: the node is
// told so, and the stop leaves the down set of the overlay that capability brought.
func TestTableLeftDuringItsPassIsNeverConfirmed(t *testing.T) {
	t.Run("left during its pass", func(t *testing.T) {
		r, ordinary, _, stop := sourcedTransactionHarness(t)
		halt := sync.OnceFunc(stop)
		t.Cleanup(halt)
		before := r.Table()
		hold := judging(t, r)
		answer, err := r.handTable(before, movedOverlay, nil)
		if err != nil || answer == nil {
			halt()
			t.Fatalf("the capability was handed with an answer owed %t and %v", answer != nil, err)
		}
		hold.reached(t)
		if !r.LeaveTable(answer) {
			t.Error("the capability the loop was judging could not be left")
		}
		close(hold.release)
		if err := answered(t, "the capability its node left", answer); !errors.Is(err, ErrTableLeft) || strings.Contains(err.Error(), "could not be restored") {
			t.Errorf("the capability its node left was answered %v, want that its node left it and no failed restoration", err)
		}
		passOnce(t, r)
		if status, _ := r.SourcedStatus(); status.State == "failing" || r.Stats().Err != "" {
			t.Errorf("after the capability its node left the sourced state reads %q and the next pass %q, want the capability before restored", status.State, r.Stats().Err)
		}
		downAfter(t, halt, ordinary, handoverOverlay, movedOverlay)
	})
	t.Run("confirmed before its node left", func(t *testing.T) {
		r, ordinary, _, stop := sourcedTransactionHarness(t)
		halt := sync.OnceFunc(stop)
		t.Cleanup(halt)
		answer, err := r.handTable(r.Table(), movedOverlay, nil)
		if err != nil || answer == nil {
			halt()
			t.Fatalf("the capability was handed with an answer owed %t and %v", answer != nil, err)
		}
		waitFor(t, func() bool { return len(answer) == 1 })
		if r.LeaveTable(answer) {
			t.Error("the capability the loop had confirmed was left")
		}
		if err := answered(t, "the capability it confirmed", answer); err != nil {
			t.Errorf("the capability the loop confirmed was answered %v", err)
		}
		downAfter(t, halt, ordinary, movedOverlay, handoverOverlay)
	})
}

// A pass may put an address on the tun and fail before the reconciler owns it. A withdrawal takes only what the reconciler
// owns, so beside a down or a disable that address keeps the restoration unverified, and each pass names it until it is off
// the tun.
func TestStopBesideAJudgedPassThatStrandsAnAddressKeepsItNamed(t *testing.T) {
	for name, halt := range map[string]func(*Reconciler) error{
		"a down":    func(r *Reconciler) error { return r.setEnabled(false) },
		"a disable": func(r *Reconciler) error { r.DropHold(); return r.setEnabled(false) },
	} {
		t.Run(name, func(t *testing.T) {
			r, ordinary, _, stop := sourcedTransactionHarness(t)
			t.Cleanup(stop)
			stranded := netip.MustParsePrefix("2001:db8:bb::1/128")
			next := r.Table()
			next.Addresses = []schema.Prefix{schema.PrefixFrom(stranded)}
			r.plat.(*sourcedTransactionPlatform).strands.Store(&stranded)
			hold := judging(t, r)
			answer, err := r.handTable(next, handoverOverlay, nil)
			if err != nil || answer == nil {
				t.Fatalf("the capability was handed with an answer owed %t and %v", answer != nil, err)
			}
			hold.reached(t)
			if err := halt(r); err != nil {
				t.Fatal(err)
			}
			close(hold.release)
			err = answered(t, "the pass that stranded an address", answer)
			if !errors.Is(err, unix.EIO) || !strings.Contains(err.Error(), "could not be restored") || !strings.Contains(err.Error(), stranded.String()) {
				t.Errorf("the pass that stranded %s was answered %v, want its own failure and a restoration that names the address", stranded, err)
			}
			passOnce(t, r)
			if status, _ := r.SourcedStatus(); status.State != "failing" || !strings.Contains(r.Stats().Err, stranded.String()) {
				t.Errorf("with %s left on the tun the sourced state reads %q and the next pass %q, want the address named", stranded, status.State, r.Stats().Err)
			}
			ordinary.byHand(stranded, false)
			passClean(t, r)
			if status, _ := r.SourcedStatus(); strings.Contains(status.Error, "could not be restored") || strings.Contains(status.Error, stranded.String()) {
				t.Errorf("with %s off the tun and a pass that succeeded the sourced state still reads %q", stranded, status.Error)
			}
		})
	}
}

// strandedAnnounced is the source network the harness of a row that admits pairs announces
var strandedAnnounced = []netip.Prefix{netip.MustParsePrefix("2001:db8:40::/48")}

// strandedBeside has a capability that assigns stranded fail its pass beside a down, after the add of stranded reached the
// tun, so the stopped reconciler's put-back is unverified and names the address
func strandedBeside(t *testing.T, r *Reconciler, stranded netip.Prefix) {
	t.Helper()
	platform := r.plat.(*sourcedTransactionPlatform)
	first := r.Table()
	first.Addresses = []schema.Prefix{schema.PrefixFrom(stranded)}
	platform.strands.Store(&stranded)
	hold := judging(t, r)
	answer, err := r.handTable(first, handoverOverlay, nil)
	if err != nil || answer == nil {
		t.Fatalf("the capability that strands %s was handed with an answer owed %t and %v", stranded, answer != nil, err)
	}
	hold.reached(t)
	if err := r.setEnabled(false); err != nil {
		t.Fatal(err)
	}
	close(hold.release)
	if err := answered(t, "the pass that stranded an address", answer); err == nil || !strings.Contains(err.Error(), stranded.String()) {
		t.Fatalf("the pass that stranded %s was answered %v, want a put-back that names the address", stranded, err)
	}
	platform.strands.Store(nil)
}

// An address a refused reload left on the tun keeps the restoration unverified until a capability that lists it is
// confirmed. One that lists it and that its node leaves during its pass is put back as one whose pass failed, against the
// state before that refused reload: the put-back names the address, nothing is published for the capability left, and each
// pass after names the address with no pair admitted. So it goes with the reconciler running and stopped, and whether the
// capability removes the key or keeps it.
func TestTableLeftDuringItsPassKeepsAnEarlierStrandedAddressNamed(t *testing.T) {
	for _, test := range []struct {
		name             string
		stopped, keyless bool
	}{
		{"running, a capability that removes the key", false, true},
		{"running, a capability that keeps the key", false, false},
		{"stopped, a capability that removes the key", true, true},
		{"stopped, a capability that keeps the key", true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			bus := events.New()
			stranded := netip.MustParsePrefix("2001:db8:dd::1/128")
			announced := strandedAnnounced
			if test.stopped {
				announced = nil
			}
			r, ordinary, conn, stop := sourcedTransactionHarnessAnnouncing(t, announced, bus)
			t.Cleanup(stop)
			if test.stopped {
				strandedBeside(t, r, stranded)
			} else {
				if len(admittedSourcedPairs(conn)) == 0 {
					t.Fatal("the committed policy admitted no pair, so the row shows nothing")
				}
				refusedUnread(t, r, conn, handoverOverlay, func(p *sourcedTransactionPlatform) { p.unexpectedAddress = stranded })
			}
			for range 2 {
				passOnce(t, r)
			}
			if status, _ := r.SourcedStatus(); status.State != "failing" || !strings.Contains(r.Stats().Err, stranded.String()) || len(admittedSourcedPairs(conn)) != 0 {
				t.Fatalf("with %s left on the tun the state reads %q, the pass %q and %d pairs are admitted, so the row shows nothing",
					stranded, status.State, r.Stats().Err, len(admittedSourcedPairs(conn)))
			}
			next := r.Table()
			next.Addresses = append(slices.Clone(next.Addresses), schema.PrefixFrom(stranded))
			if test.keyless {
				next.Sourced = nil
			}
			emitted := len(sourcedEventAttrs(bus))
			hold := judging(t, r)
			answer, err := r.handTable(next, handoverOverlay, nil)
			if err != nil || answer == nil {
				t.Fatalf("the capability that lists %s was handed with an answer owed %t and %v", stranded, answer != nil, err)
			}
			hold.reached(t)
			if !r.LeaveTable(answer) {
				t.Fatal("the capability the loop was judging could not be left")
			}
			close(hold.release)
			err = answered(t, "the capability its node left", answer)
			if !errors.Is(err, ErrTableLeft) || !strings.Contains(err.Error(), "could not be restored") || !strings.Contains(err.Error(), stranded.String()) {
				t.Errorf("the capability its node left was answered %v, want that its node left it and a put-back that names %s", err, stranded)
			}
			for range 2 {
				passOnce(t, r)
			}
			if published := sourcedEventAttrs(bus)[emitted:]; len(published) != 0 {
				t.Errorf("the capability its node left and the passes after it published %v, want nothing while %s stays unverified", published, stranded)
			}
			held, listErr := ordinary.Addrs()
			if listErr != nil || !slices.Contains(held, stranded) || assigns(r, stranded.String()) || r.Table().Sourced == nil || r.Enabled() == test.stopped {
				t.Fatalf("the tun holds %v, read %v, the capability in force is %+v and the reconciler runs %t, so the row shows nothing",
					held, listErr, r.Table(), r.Enabled())
			}
			if status, _ := r.SourcedStatus(); status.State != "failing" || !strings.Contains(r.Stats().Err, stranded.String()) || len(admittedSourcedPairs(conn)) != 0 {
				t.Errorf("with %s on the tun and listed by no confirmed capability the state reads %q, the pass %q and %d pairs are admitted, want failing, the address named and none",
					stranded, status.State, r.Stats().Err, len(admittedSourcedPairs(conn)))
			}
		})
	}
}

// A capability that lists the address an earlier refused reload left on the tun, and that the loop confirms, ends the
// unverified state. One that removes the key publishes the key's withdrawal, and after one that keeps the key a pass that
// fails reads failing, as any pass that fails does.
func TestTableConfirmedOverAnEarlierStrandedAddressEndsTheUnverifiedState(t *testing.T) {
	for _, test := range []struct {
		name    string
		keyless bool
	}{
		{"a capability that removes the key", true},
		{"a capability that keeps the key", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			bus := events.New()
			stranded := netip.MustParsePrefix("2001:db8:dd::1/128")
			r, _, conn, stop := sourcedTransactionHarnessAnnouncing(t, strandedAnnounced, bus)
			t.Cleanup(stop)
			refusedUnread(t, r, conn, handoverOverlay, func(p *sourcedTransactionPlatform) { p.unexpectedAddress = stranded })
			next := r.Table()
			next.Addresses = append(slices.Clone(next.Addresses), schema.PrefixFrom(stranded))
			if test.keyless {
				next.Sourced = nil
			}
			emitted := len(sourcedEventAttrs(bus))
			if err := handed(t, r, "the capability that lists the address", next, handoverOverlay, nil); err != nil {
				t.Fatalf("the capability that lists %s was refused: %v", stranded, err)
			}
			published := sourcedEventAttrs(bus)[emitted:]
			if test.keyless {
				if status, present := r.SourcedStatus(); present || len(published) != 1 || published[0]["state"] != "off" {
					t.Errorf("the confirmed removal of the key published %v and leaves the status %+v, want its withdrawal alone", published, status)
				}
				return
			}
			if status, _ := r.SourcedStatus(); status.State == "failing" || len(admittedSourcedPairs(conn)) == 0 {
				t.Fatalf("after the confirmed capability the state reads %q with %d pairs admitted, so the row shows nothing", status.State, len(admittedSourcedPairs(conn)))
			}
			fails := func(failing bool) {
				conn.mu.Lock()
				defer conn.mu.Unlock()
				conn.failMain = failing
			}
			fails(true)
			t.Cleanup(func() { fails(false) })
			for range 2 {
				passOnce(t, r)
			}
			if status, _ := r.SourcedStatus(); status.State != "failing" || r.Stats().Err == "" {
				t.Errorf("after the confirmed capability a pass that fails reads %q with %q, want failing", status.State, r.Stats().Err)
			}
		})
	}
}

// putBackStand holds the loop's reading at the first stand of a put-back
type putBackStand struct {
	// admitted is the pairs the fake admits there
	admitted int
	// unverified says an earlier restoration is still unverified, listed that the capability in force assigns the address,
	// and running that the reconciler runs
	unverified, listed, running bool
}

// A capability that lists the address an earlier refused reload left on the tun arms its pairs in a pass that succeeds. Where
// its node leaves it during that pass, the loop puts the capability before back, which does not list the address, so the
// earlier restoration is still unverified and no pair is admitted from the put-back's first stand on. So it goes with the
// reconciler running and with it stopped at the put-back. With no earlier address the put-back admits the pairs again.
func TestTableLeftDuringItsPassAdmitsNoPairIntoThePutBack(t *testing.T) {
	for _, test := range []struct {
		name string
		// earlier has an earlier refused reload leave the address on the tun, and stopped has a down come during the pass
		// of the capability left, so the put-back is a stopped reconciler's
		earlier, stopped bool
	}{
		{"running, with an earlier stranded address", true, false},
		{"stopped at the put-back, with an earlier stranded address", true, true},
		{"running, with no earlier stranded address", false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			stranded := netip.MustParsePrefix("2001:db8:dd::1/128")
			r, _, conn, stop := sourcedTransactionHarnessAnnouncing(t, strandedAnnounced)
			t.Cleanup(stop)
			platform := r.plat.(*sourcedTransactionPlatform)
			committed := len(admittedSourcedPairs(conn))
			if committed == 0 {
				t.Fatal("the committed policy admitted no pair, so the row shows nothing")
			}
			if test.earlier {
				refusedUnread(t, r, conn, handoverOverlay, func(p *sourcedTransactionPlatform) { p.unexpectedAddress = stranded })
				for range 2 {
					passOnce(t, r)
				}
				if status, _ := r.SourcedStatus(); status.State != "failing" || !strings.Contains(r.Stats().Err, stranded.String()) || len(admittedSourcedPairs(conn)) != 0 {
					t.Fatalf("with %s left on the tun the state reads %q, the pass %q and %d pairs are admitted, so the row shows nothing",
						stranded, status.State, r.Stats().Err, len(admittedSourcedPairs(conn)))
				}
			}
			next := r.Table()
			next.Addresses = append(slices.Clone(next.Addresses), schema.PrefixFrom(stranded))
			hold := judging(t, r)
			answer, err := r.handTable(next, handoverOverlay, nil)
			if err != nil || answer == nil {
				t.Fatalf("the capability that lists %s was handed with an answer owed %t and %v", stranded, answer != nil, err)
			}
			hold.reached(t)
			// the pass of the capability stood ahead of its listing, so the first stand with an answer owed and no capability
			// put aside is the put-back's
			var first atomic.Pointer[putBackStand]
			watch := func() error {
				if r.activeReload != nil && r.reloadPrevious == nil && first.Load() == nil {
					first.Store(&putBackStand{admitted: len(admittedSourcedPairs(conn)), unverified: r.sourcedUnverified != nil,
						listed: slices.Contains(r.addresses, stranded), running: r.enabled.Load()})
				}
				return nil
			}
			platform.failStand.Store(&watch)
			if test.stopped {
				if err := r.setEnabled(false); err != nil {
					t.Fatal(err)
				}
			}
			if !r.LeaveTable(answer) {
				t.Fatal("the capability the loop was judging could not be left")
			}
			close(hold.release)
			err = answered(t, "the capability its node left", answer)
			seen := first.Load()
			if seen == nil {
				t.Fatalf("the put-back stood nothing before its answer %v, so the row shows nothing", err)
			}
			after := len(admittedSourcedPairs(conn))
			if seen.listed || seen.running == test.stopped || seen.unverified != test.earlier {
				t.Fatalf("the stand seen is under a capability that lists %s %t with the reconciler running %t and an earlier restoration unverified %t, so the row shows nothing",
					stranded, seen.listed, seen.running, seen.unverified)
			}
			if !test.earlier {
				if !errors.Is(err, ErrTableLeft) || after != committed {
					t.Errorf("with no earlier address the put-back was answered %v with %d pairs admitted after it, want that its node left it and %d", err, after, committed)
				}
				return
			}
			if seen.admitted != 0 {
				t.Errorf("the put-back begins with %d pairs admitted while %s is on the tun and the capability in force does not list it, want none", seen.admitted, stranded)
			}
			if after != 0 {
				t.Errorf("after the answer %v, %d pairs are admitted with %s on the tun, want none", err, after, stranded)
			}
		})
	}
}

// A later capability lists the address an earlier refused reload left on the tun, and its node leaves it during its pass,
// so the loop puts the capability before back. Where the put-back's stand of the key's protection fails ahead of its check of
// the tun, its answer still names the address, as where nothing fails. So does the sourced state's error after it, which
// keeps the earlier refused reload's, and the passes after it. So it goes with the reconciler stopped from the earlier
// refused reload on and with it running.
func TestPutBackThatFailsNamesTheEarlierStrandedAddress(t *testing.T) {
	unstood := errors.New("the rules of the key could not be listed")
	for _, test := range []struct {
		name string
		// stopped has a down stop the reconciler from the first refused reload on, and fails has the put-back's stand fail
		stopped, fails bool
	}{
		{"stopped, the stand of the put-back fails", true, true},
		{"stopped, nothing fails", true, false},
		{"running, the stand of the put-back fails", false, true},
		{"running, nothing fails", false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			stranded := netip.MustParsePrefix("2001:db8:dd::1/128")
			r, ordinary, conn, stop := sourcedTransactionHarness(t)
			t.Cleanup(stop)
			platform := r.plat.(*sourcedTransactionPlatform)
			if test.stopped {
				strandedBeside(t, r, stranded)
			} else {
				refusedUnread(t, r, conn, handoverOverlay, func(p *sourcedTransactionPlatform) { p.unexpectedAddress = stranded })
			}
			for range 2 {
				passOnce(t, r)
			}
			if status, _ := r.SourcedStatus(); status.State != "failing" || !strings.Contains(r.Stats().Err, stranded.String()) {
				t.Fatalf("with %s left on the tun the state reads %q and the pass %q, so the row shows nothing", stranded, status.State, r.Stats().Err)
			}
			next := r.Table()
			next.Addresses = append(slices.Clone(next.Addresses), schema.PrefixFrom(stranded))
			hold := judging(t, r)
			answer, err := r.handTable(next, handoverOverlay, nil)
			if err != nil || answer == nil {
				t.Fatalf("the capability that lists %s was handed with an answer owed %t and %v", stranded, answer != nil, err)
			}
			hold.reached(t)
			// the stand under the capability came ahead of its listing, so the first stand with an answer owed and no
			// capability put aside is the put-back's
			var failing atomic.Bool
			var tried atomic.Int64
			failing.Store(test.fails)
			stand := func() error {
				if r.activeReload == nil || r.reloadPrevious != nil {
					return nil
				}
				tried.Add(1)
				if failing.Load() {
					return unstood
				}
				return nil
			}
			platform.failStand.Store(&stand)
			if !r.LeaveTable(answer) {
				t.Fatal("the capability the loop was judging could not be left")
			}
			close(hold.release)
			err = answered(t, "the capability its node left", answer)
			held, listErr := ordinary.Addrs()
			if listErr != nil || !slices.Contains(held, stranded) || assigns(r, stranded.String()) || r.Table().Sourced == nil || r.Enabled() == test.stopped ||
				tried.Load() == 0 || errors.Is(err, unstood) != test.fails {
				t.Fatalf("the tun holds %v, read %v, the capability in force is %+v, the reconciler runs %t, and the put-back stood %d times with the stand's error %t, so the row shows nothing",
					held, listErr, r.Table(), r.Enabled(), tried.Load(), errors.Is(err, unstood))
			}
			if !errors.Is(err, ErrTableLeft) || !strings.Contains(err.Error(), "could not be restored") || !strings.Contains(err.Error(), stranded.String()) {
				t.Errorf("the capability its node left was answered %v, want that its node left it and a put-back that names %s", err, stranded)
			}
			if status, _ := r.SourcedStatus(); status.State != "failing" || !strings.Contains(status.Error, stranded.String()) {
				t.Errorf("after the answer the sourced state reads %q with %q, want failing with %s named", status.State, status.Error, stranded)
			}
			failing.Store(false)
			for range 2 {
				passOnce(t, r)
			}
			if !strings.Contains(r.Stats().Err, stranded.String()) {
				t.Errorf("the pass after the put-back reads %q, want %s named", r.Stats().Err, stranded)
			}
		})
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
	t.Cleanup(stop)
	platform := r.plat.(*sourcedTransactionPlatform)
	hold := holdPass(t, r, func() bool { return !r.enabled.Load() })
	// a wake that is no enable or disable, so the enable below finds room for its own
	networkWake(t, r)
	hold.reached(t)
	passes := platform.passes.Load()
	result, cancel := enableResult(r)
	waitFor(t, func() bool { return len(r.wake) == 1 })
	cancel()
	want := "kernel: the enable was withdrawn: " + context.Canceled.Error()
	if err := received(t, "the answer of the enable whose caller left", result); !errors.Is(err, context.Canceled) || err.Error() != want {
		t.Errorf("the enable returned %v, want %q wrapping context.Canceled", err, want)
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
	t.Cleanup(stop)
	hold := holdPass(t, r, func() bool { return true })
	networkWake(t, r)
	hold.reached(t)
	result, cancel := enableResult(r)
	waitFor(t, func() bool { return len(r.wake) == 1 })
	cancel()
	if err := received(t, "the answer of the enable whose caller left", result); !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "withdrawn") {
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
	t.Cleanup(stop)
	hold := holdPass(t, r, func() bool { return r.enabled.Load() })
	result, cancel := enableResult(r)
	hold.reached(t)
	cancel()
	want := "kernel: the enable was withdrawn: " + context.Canceled.Error()
	if err := received(t, "the answer of the enable whose caller left", result); !errors.Is(err, context.Canceled) || err.Error() != want {
		t.Errorf("the enable returned %v, want %q wrapping context.Canceled", err, want)
	}
	if !r.Enabled() {
		t.Error("Enabled returned false after withdrawal while the enable pass was still held")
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
	t.Cleanup(stop)
	destination := r.Table().Sourced.To[0].Prefix
	hold := holdPass(t, r, func() bool { return r.enabled.Load() })
	result, cancel := enableResult(r)
	hold.reached(t)
	cancel()
	if err := received(t, "the answer of the enable whose caller left", result); !errors.Is(err, context.Canceled) {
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
			t.Cleanup(stop)
			refused := netip.MustParsePrefix("2001:db8:bb::1/128")
			next := r.Table()
			next.Addresses = []schema.Prefix{schema.PrefixFrom(refused)}
			ordinary.mu.Lock()
			ordinary.failAssign[refused] = unix.EIO
			ordinary.mu.Unlock()
			hold := judging(t, r)
			answer, err := r.handTable(next, handoverOverlay, nil)
			if err != nil || answer == nil {
				t.Fatalf("the capability was handed with an answer owed %t and %v", answer != nil, err)
			}
			hold.reached(t)
			if err := test.stop(r); err != nil {
				t.Fatal(err)
			}
			close(hold.release)
			err = answered(t, "the pass that failed", answer)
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

// A first key that is refused leaves the change of the keyless table queued
// before it in force, and the report behind an Outdate counts and is of that one.
func TestRefusedFirstKeyLeavesTheChangeQueuedBeforeIt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, _, _, stop := sourcedTransactionHarness(t)
		t.Cleanup(stop)
		synctest.Wait()
		keyed := r.Table()
		keyless := func(change uint64) Table {
			table := keyed
			table.Sourced, table.change = nil, change
			return table
		}
		if err := handed(t, r, "the removal", keyless(1), handoverOverlay, nil); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()

		hold := holdPass(t, r, func() bool { return r.trigger == "network" })
		networkWake(t, r)
		hold.reached(t)
		if answer, err := r.handTable(keyless(2), handoverOverlay, nil); err != nil || answer != nil {
			t.Fatalf("the keyless table owes an answer %t with error %v, want neither", answer != nil, err)
		}
		refusal := errors.New("the trial fails")
		stand := func() error {
			if r.table.change == 3 {
				return refusal
			}
			return nil
		}
		r.plat.(*sourcedTransactionPlatform).failStand.Store(&stand)
		first := keyed
		first.change = 3
		answer, err := r.handTable(first, handoverOverlay, nil)
		if err != nil || answer == nil {
			t.Fatalf("the first key got %v and %v, want an answer owed", answer, err)
		}
		close(hold.release)
		if err := answered(t, "the first key", answer); !errors.Is(err, refusal) || errors.Is(err, ErrUnrestored) {
			t.Fatalf("the first key was answered %v, want %v with the table before it restored", err, refusal)
		}
		synctest.Wait()
		r.Outdate()
		synctest.Wait()
		for range 3 {
			networkWake(t, r)
			synctest.Wait()
			if report, last, _, _ := r.ExitReports(); report.Outdated || !report.Applied(2) || last != 2 || r.Table().change != 2 {
				t.Fatalf("the report is %+v with %d applied last and table %d in force, want one of table 2 that counts", report, last, r.Table().change)
			}
		}
	})
}
