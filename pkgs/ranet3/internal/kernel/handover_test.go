// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/schema"
)

// A missing answer cannot count as a refusal, even when the caller expects an error.
func (r *Reconciler) setTable(t Table, overlay []schema.Prefix, announced []netip.Prefix) error {
	answer, err := r.handTable(t, overlay, announced)
	if err != nil || answer == nil {
		return err
	}
	select {
	case err, ok := <-answer:
		if !ok {
			panic("cap.table answer channel closed without an answer")
		}
		return err
	case <-time.After(waitBudget):
		panic("no cap.table answer within " + waitBudget.String())
	}
}

// handTable is SetTable behind a deletion of the kill switch, which the client waits for too. The loop deletes past the record and the answer
// of a pass, so a test that read either can hand the next table over in between.
func (r *Reconciler) handTable(t Table, overlay []schema.Prefix, announced []netip.Prefix) (<-chan error, error) {
	for {
		answer, err := r.SetTable(t, overlay, announced)
		if err == nil || err.Error() != finalAdmissionDeleting {
			return answer, err
		}
		r.ending.Lock()
		deleted := r.clearDone
		r.ending.Unlock()
		if deleted != nil {
			<-deleted
		}
	}
}

func TestSetTableWaitsForItsAnswerAfterFinish(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		r := &Reconciler{reload: make(chan struct{}, 1), firstPass: make(chan struct{}), finished: make(chan struct{})}
		r.inForce.Store(&Table{Sourced: &Sourced{}})
		close(r.firstPass)
		result := make(chan error, 1)
		go func() { result <- r.setTable(Table{}, nil, nil) }()
		synctest.Wait()
		pending := r.next.Load()
		if pending == nil || pending.done == nil {
			t.Fatal("the removal did not queue an answer")
		}
		close(r.finished)
		synctest.Wait()
		want := errors.New("delayed removal error")
		pending.done <- want
		select {
		case got := <-result:
			if got != want {
				t.Fatalf("setTable returned %v after finish, want %v", got, want)
			}
		case <-time.After(waitBudget):
			t.Fatal("setTable did not return the delayed answer")
		}
	})(t)
}

// setEnabled is SetEnabled for a caller that never leaves a sourced enable's wait
func (r *Reconciler) setEnabled(on bool) error { return r.SetEnabled(context.Background(), on) }

func TestSetEnabledRefusesQueuedAndLateEnables(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		r := &Reconciler{wake: make(chan *enabling, 1), firstPass: make(chan struct{}), finished: make(chan struct{})}
		r.inForce.Store(&Table{Sourced: &Sourced{}})
		close(r.firstPass)
		// The queued request fills wake so the late caller can only see finished.
		for _, when := range []string{"queued", "late"} {
			ctx, cancel := context.WithCancel(context.Background())
			result := make(chan error, 1)
			go func() { result <- r.SetEnabled(ctx, true) }()
			synctest.Wait()
			if when == "queued" {
				if len(r.wake) != 1 || len(result) != 0 {
					t.Error("want one queued enable still waiting for its answer")
				}
				close(r.finished)
				synctest.Wait()
			}
			if len(result) != 1 {
				t.Errorf("%s enable did not return on shutdown", when)
			}
			cancel()
			if got := received(t, "the result of the "+when+" enable on shutdown", result); got != ErrStopping {
				t.Errorf("%s enable got %v, want ErrStopping", when, got)
			}
		}
	})(t)
}

// Once the loop claims the answer, cancellation cannot withdraw the enable.
func TestEnableWaitsForClaimedAnswerOnCancellation(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		table := Table{Sourced: &Sourced{}}
		r := &Reconciler{wake: make(chan *enabling, 1), firstPass: make(chan struct{}), finished: make(chan struct{})}
		r.inForce.Store(&table)
		close(r.firstPass)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		result := make(chan error, 1)
		go func() { result <- r.SetEnabled(ctx, true) }()
		request := received(t, "the enable request before cancellation", r.wake)
		request.outcome.Store(enableAnswered)
		cancel()
		synctest.Wait()
		select {
		case err := <-result:
			t.Fatalf("SetEnabled returned %v before the loop sent its claimed answer", err)
		default:
		}
		request.done <- nil
		if err := received(t, "the claimed answer from SetEnabled after cancellation", result); err != nil {
			t.Errorf("SetEnabled returned %v, want the loop's claimed answer (nil)", err)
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

func received[T any](t *testing.T, what string, from <-chan T) (value T) {
	t.Helper()
	select {
	case value = <-from:
	case <-time.After(waitBudget):
		t.Fatalf("%s did not come within %s", what, waitBudget)
	}
	return value
}

func takeHeldEnable(t *testing.T, ctx context.Context, dropHold bool) (*Reconciler, *enabling, chan struct{}, <-chan error) {
	t.Helper()
	r := &Reconciler{wake: make(chan *enabling, 1), firstPass: make(chan struct{}), finished: make(chan struct{})}
	r.inForce.Store(&Table{Sourced: &Sourced{}})
	r.dropHold.Store(dropHold)
	close(r.firstPass)
	wait := &heldWait{Context: ctx, reached: make(chan struct{}), release: make(chan struct{})}
	result := make(chan error, 1)
	go func() { result <- r.SetEnabled(wait, true) }()
	request := received(t, "the enable request from the held caller", r.wake)
	received(t, "the second call to Done by SetEnabled", wait.reached)
	if request == nil || !request.outcome.CompareAndSwap(enablePending, enableTaken) {
		t.Fatal("the loop did not get a pending enable")
	}
	r.enabled.Store(true)
	return r, request, wait.release, result
}

func finishBufferedEnable(t *testing.T, r *Reconciler, request *enabling, passErr error) {
	t.Helper()
	sent := make(chan struct{})
	go func() {
		r.finishEnable(request, passErr)
		close(sent)
	}()
	received(t, "the return from finishEnable after buffering the answer", sent)
	if len(request.done) != 1 || cap(request.done) != 1 {
		t.Fatalf("enable has %d replies in a buffer of %d, want one in a buffer of one", len(request.done), cap(request.done))
	}
}

func TestFinishEnable(t *testing.T) {
	failure := errors.New("enable pass failed")
	cause := errors.New("caller canceled the enable")
	for _, tc := range []struct {
		name    string
		passErr error
		outcome int32
		enabled bool
		wake    bool
	}{
		{"success", nil, enableAnswered, true, false},
		{"failure", failure, enableAnswered, false, false},
		{"withdrawnSuccess", nil, enableWithdrawn, false, true},
		{"withdrawnFailure", failure, enableWithdrawn, false, false},
	} {
		for _, dropHold := range []bool{false, true} {
			name := tc.name
			if dropHold {
				name += "/dropHold"
			}
			t.Run(name, bubble.Run(func(t *testing.T) {
				ctx, cancel := context.WithCancelCause(context.Background())
				defer cancel(nil)
				r, request, release, result := takeHeldEnable(t, ctx, dropHold)
				if tc.outcome == enableWithdrawn {
					cancel(cause)
					close(release)
					if got := received(t, "the cancellation error from SetEnabled", result); got == cause || !errors.Is(got, cause) {
						t.Errorf("SetEnabled returned %v, want the wrapped cancellation cause", got)
					}
					if got := request.outcome.Load(); got != enableWithdrawn {
						t.Errorf("outcome before completion is %d, want withdrawn", got)
					}
				}

				finishBufferedEnable(t, r, request, tc.passErr)
				if got := request.outcome.Load(); got != tc.outcome {
					t.Errorf("enable outcome is %d, want %d", got, tc.outcome)
				}
				if got := r.Enabled(); got != tc.enabled {
					t.Errorf("enabled is %t, want %t", got, tc.enabled)
				}
				if got, want := r.dropHold.Load(), dropHold && !tc.enabled; got != want {
					t.Errorf("dropHold is %t, want %t", got, want)
				}
				if tc.wake && (len(r.wake) != 1 || received(t, "the nil wake after a withdrawn success", r.wake) != nil) {
					t.Error("a withdrawn success must queue one nil wake")
				}

				if tc.outcome == enableAnswered {
					cancel(cause)
					close(release)
					if got := received(t, "the pass result from SetEnabled", result); got != tc.passErr {
						t.Errorf("SetEnabled returned %v, want %v", got, tc.passErr)
					}
				} else if got := received(t, "the pass answer after withdrawal", request.done); got != tc.passErr {
					t.Errorf("pass sent %v after withdrawal, want %v", got, tc.passErr)
				}
				select {
				case <-request.done:
					t.Error("extra enable answer")
				case <-r.wake:
					t.Error("unexpected wake after enable")
				default:
				}
			}))
		}
	}
}

type stopOnTakenEnable struct {
	context.Context
	cancel   context.CancelFunc
	r        *Reconciler
	request  *enabling
	withdraw bool
}

func (c *stopOnTakenEnable) Err() error {
	if c.Context.Err() == nil && c.request.outcome.Load() == enableTaken && c.r.Enabled() {
		if c.withdraw {
			c.request.outcome.CompareAndSwap(enableTaken, enableWithdrawn)
		}
		c.cancel()
	}
	return c.Context.Err()
}

// Only a sourced enable puts a non-nil request on wake. An empty table
// keeps both withdrawals idle while Run handles that request.
func TestRunAnswersTakenEnableBeforeFinishing(t *testing.T) {
	for _, tc := range []struct {
		name     string
		dropHold bool
		want     int32
	}{
		{"taken", false, enableAnswered},
		{"withdrawn", false, enableWithdrawn},
		{"taken/dropHold", true, enableAnswered},
		{"withdrawn/dropHold", true, enableWithdrawn},
	} {
		t.Run(tc.name, bubble.Run(func(t *testing.T) {
			r, _, _ := harness(t, Table{})
			r.enabled.Store(false)
			if tc.dropHold {
				r.DropHold()
			}
			request := &enabling{done: make(chan error)}
			ctx, cancel := context.WithCancel(context.Background())
			loop := &stopOnTakenEnable{
				Context: ctx, cancel: cancel, r: r, request: request,
				withdraw: tc.want == enableWithdrawn,
			}
			checkEnable := func(when string) {
				t.Helper()
				if got := request.outcome.Load(); got != tc.want {
					t.Errorf("%s enable outcome is %d, want %d", when, got, tc.want)
				}
				if r.Enabled() || r.dropHold.Load() != tc.dropHold {
					t.Errorf("%s enabled is %t and dropHold is %t, want false and %t", when, r.Enabled(), r.dropHold.Load(), tc.dropHold)
				}
			}
			result := make(chan error, 1)
			go func() { result <- r.Run(loop) }()
			defer func() {
				cancel()
				synctest.Wait()
				select {
				case <-request.done:
					t.Error("extra reply to the taken enable")
				default:
				}
				if err := received(t, "the result of Run after cancellation", result); err != nil {
					t.Errorf("Run returned %v, want nil", err)
				}
				select {
				case <-r.finished:
				default:
					t.Error("Run returned without closing finished")
				}
				checkEnable("after Run")
				if len(r.wake) != 0 {
					t.Error("stopping the taken enable queued another wake")
				}
			}()

			received(t, "the end of the first withdrawal", r.FirstPass())
			synctest.Wait()
			if !r.stopped || r.Enabled() || ctx.Err() != nil {
				t.Fatal("want an idle loop after a successful first withdrawal")
			}
			select {
			case r.wake <- request:
			default:
				t.Fatal("the first withdrawal left a wake queued")
			}
			synctest.Wait()
			if ctx.Err() != context.Canceled {
				t.Error("Run did not reach the loop guard with the enable taken and enabled")
			}
			select {
			case <-r.finished:
				t.Error("finished closed before the taken enable was answered")
			default:
			}
			checkEnable("before reply")
			if !r.Stats().Stopped {
				t.Error("the taken enable ran a pass before shutdown")
			}
			select {
			case got := <-request.done:
				if got != ErrStopping {
					t.Errorf("taken enable got %v, want ErrStopping", got)
				}
			default:
				t.Error("taken enable has no reply, want ErrStopping")
			}
		}))
	}
}

// With the pass error out of the buffer, only cancellation can wake the caller.
func TestSetEnabledWaitsForClaimedFailureOnCancellation(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(context.Background())
		defer cancel(nil)
		r, request, release, result := takeHeldEnable(t, ctx, true)
		failure := errors.New("enable pass failed")
		finishBufferedEnable(t, r, request, failure)
		cancel(errors.New("caller canceled the enable"))
		answer := received(t, "the buffered failure from the enable pass", request.done)
		if answer != failure {
			t.Errorf("pass sent %v, want %v", answer, failure)
		}
		close(release)
		synctest.Wait()
		select {
		case got := <-result:
			t.Fatalf("SetEnabled returned %v before receiving the claimed failure", got)
		default:
		}
		request.done <- answer
		if got := received(t, "the claimed failure from SetEnabled", result); got != failure {
			t.Errorf("SetEnabled returned %v, want %v", got, failure)
		}
	})(t)
}

func TestFinishEnableClaimsFailureBeforeSending(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		r := &Reconciler{}
		r.enabled.Store(true)
		r.dropHold.Store(true)
		request := &enabling{done: make(chan error)}
		request.outcome.Store(enableTaken)
		failure := errors.New("enable pass failed")
		sent := make(chan struct{})
		go func() {
			r.finishEnable(request, failure)
			close(sent)
		}()
		synctest.Wait()
		if got := request.outcome.Load(); got != enableAnswered {
			t.Errorf("outcome before send is %d, want answered", got)
		}
		if r.Enabled() || !r.dropHold.Load() {
			t.Errorf("before send enabled is %t and dropHold is %t, want false and true", r.Enabled(), r.dropHold.Load())
		}
		if got := received(t, "the failure on the unbuffered enable channel", request.done); got != failure {
			t.Errorf("pass sent %v, want %v", got, failure)
		}
		received(t, "the return from finishEnable after sending the failure", sent)
	})(t)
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
			if !request.outcome.CompareAndSwap(enablePending, enableTaken) || !request.outcome.CompareAndSwap(enableTaken, enableAnswered) {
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
