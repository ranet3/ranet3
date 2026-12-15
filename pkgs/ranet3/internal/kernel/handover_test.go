// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"context"
	"net/netip"
	"testing"
	"testing/synctest"

	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/schema"
)

// setTable hands r a capability and waits for the answer of a change judged against a sourced key, as a caller with no
// bound on its wait does
func (r *Reconciler) setTable(t Table, overlay []schema.Prefix, announced []netip.Prefix) error {
	answer, err := r.SetTable(t, overlay, announced)
	if err != nil || answer == nil {
		return err
	}
	select {
	case err := <-answer:
		return err
	case <-r.finished:
		select {
		case err := <-answer:
			return err
		default:
			return ErrStopping
		}
	}
}

// setEnabled is SetEnabled for a caller that never leaves a sourced enable's wait
func (r *Reconciler) setEnabled(on bool) error { return r.SetEnabled(context.Background(), on) }

// An enable the loop commits as its caller's wait ends has happened, so its caller waits on for the answer of the pass that
// committed it and reads no withdrawal the loop never saw. The test plays the loop: it takes the enable, commits it, and
// answers only once the caller has left its wait.
func TestEnableCommittedAsItsCallerLeavesIsAnsweredByItsPass(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		table := Table{Sourced: &Sourced{}}
		r := &Reconciler{wake: make(chan *enabling, 1), firstPass: make(chan struct{}), finished: make(chan struct{})}
		r.inForce.Store(&table)
		close(r.firstPass)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		result := make(chan error, 1)
		go func() { result <- r.SetEnabled(ctx, true) }()
		request := <-r.wake
		request.outcome.Store(enableCommitted)
		cancel()
		synctest.Wait()
		select {
		case err := <-result:
			t.Fatalf("the enable was answered %v as its caller left, want it to wait for the pass that committed it", err)
		default:
		}
		request.done <- nil
		if err := <-result; err != nil {
			t.Errorf("the committed enable was answered %v, want the answer of its pass", err)
		}
	})(t)
}

// heldWait is a wait whose second read of Done holds its reader until release closes
// SetEnabled reads Done once as it hands its request to the loop and once as it waits for the answer, so the hold keeps an
// enable between the two
type heldWait struct {
	context.Context
	reads            int
	reached, release chan struct{}
}

func (h *heldWait) Done() <-chan struct{} {
	if h.reads++; h.reads == 2 {
		close(h.reached)
		<-h.release
	}
	return h.Context.Done()
}

// An enable the loop answered before the reconciler ended keeps that answer: the loop answers first and ends after, so a
// caller that finds both there reads the answer, and its start stands. The test plays the loop, and holds the caller until
// the answer is there and the reconciler has ended. A caller that took either of the two as it came would read the stop in
// about half of the tries.
func TestEnableAnsweredBeforeTheReconcilerEndedKeepsItsAnswer(t *testing.T) {
	const tries = 64
	bubble.Run(func(t *testing.T) {
		table := Table{Sourced: &Sourced{}}
		for try := range tries {
			r := &Reconciler{wake: make(chan *enabling, 1), firstPass: make(chan struct{}), finished: make(chan struct{})}
			r.inForce.Store(&table)
			close(r.firstPass)
			wait := &heldWait{Context: context.Background(), reached: make(chan struct{}), release: make(chan struct{})}
			result := make(chan error, 1)
			go func() { result <- r.SetEnabled(wait, true) }()
			request := <-r.wake
			<-wait.reached
			if !request.outcome.CompareAndSwap(enablePending, enableTaken) || !request.outcome.CompareAndSwap(enableTaken, enableCommitted) {
				t.Fatalf("try %d: the enable read %d as the loop took it, want it pending", try, request.outcome.Load())
			}
			request.done <- nil
			close(r.finished)
			close(wait.release)
			if err := <-result; err != nil {
				t.Fatalf("try %d: the enable answered before the reconciler ended was answered %v, want the answer of its pass", try, err)
			}
		}
	})(t)
}
