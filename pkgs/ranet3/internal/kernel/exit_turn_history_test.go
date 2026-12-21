// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

const turnHistoryTimeout = 5 * minRetryInterval

type turnHistorySource struct {
	RouteSource
	reached chan struct{}
	resume  chan struct{}
	done    <-chan struct{}
}

// Installed runs after the route step and before the rule step.
func (s *turnHistorySource) Installed([]Route) {
	select {
	case s.reached <- struct{}{}:
		<-s.resume
	case <-s.done:
	}
}

type turnHistoryView struct {
	report            ExitReport
	last              uint64
	changed, finished <-chan struct{}
}

func TestExitTurnHistory(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const (
			high  = 1<<40 + 7
			low   = 7
			fresh = 11
		)
		listErr := errors.New("injected route listing failure")
		r, _, fake := harness(t, Table{})
		r.now = time.Now
		setListError := func(err error) {
			fake.mu.Lock()
			fake.failList = err
			fake.mu.Unlock()
		}
		read := func() turnHistoryView {
			report, last, changed, finished := r.ExitReports()
			return turnHistoryView{report, last, changed, finished}
		}
		checkOpen := func(v turnHistoryView) {
			t.Helper()
			if v.changed == nil || v.finished == nil || v.changed == v.finished {
				t.Fatalf("invalid report channels in %+v", v)
			}
			select {
			case <-v.changed:
				t.Fatalf("change already signaled for %+v", v)
			case <-v.finished:
				t.Fatal("finished signaled during a running turn")
			default:
			}
		}
		current := read()
		if current.report != (ExitReport{}) || current.last != 0 {
			t.Fatalf("initial snapshot = %+v", current)
		}
		checkOpen(current)

		ctx, cancel := context.WithCancel(t.Context())
		source := &turnHistorySource{
			RouteSource: r.src,
			reached:     make(chan struct{}, 1),
			resume:      make(chan struct{}),
			done:        ctx.Done(),
		}
		r.src = source
		run := make(chan error, 1)
		go func() { run <- r.Run(ctx) }()
		defer func() {
			setListError(nil)
			cancel()
			close(source.resume)
			select {
			case <-run:
			case <-time.After(turnHistoryTimeout):
				t.Error("Run did not return after cancellation")
			}
		}()

		watch := func(delay <-chan struct{}) *turnHistoryView {
			t.Helper()
			v := read()
			if v != current {
				t.Fatalf("reader got %+v, want %+v", v, current)
			}
			next := new(turnHistoryView)
			go func() {
				select {
				case <-v.changed:
				case <-ctx.Done():
					return
				}
				if delay != nil {
					select {
					case <-delay:
					case <-ctx.Done():
						return
					}
				}
				*next = read()
			}()
			return next
		}

		turn := func(change, last uint64, failed bool) {
			t.Helper()
			select {
			case <-source.reached:
			case <-time.After(turnHistoryTimeout):
				t.Fatalf("change %d did not reach Installed", change)
			}
			if got := r.Table().change; got != change {
				t.Fatalf("running change = %d, want %d", got, change)
			}
			one, two := watch(nil), watch(nil)
			synctest.Wait()
			checkOpen(current)
			source.resume <- struct{}{}
			synctest.Wait()

			select {
			case _, ok := <-current.changed:
				if ok {
					t.Fatal("change sent a value instead of closing the channel")
				}
			default:
				t.Fatalf("change %d left the previous channel open", change)
			}
			next := read()
			checkOpen(next)
			if next.changed == current.changed || next.finished != current.finished {
				t.Fatalf("report channels went from %+v to %+v", current, next)
			}
			if *one != next || *two != next {
				t.Fatalf("readers got %+v and %+v, want %+v", *one, *two, next)
			}
			select {
			case <-source.reached:
				t.Fatalf("extra pass after change %d", change)
			default:
			}

			got := next.report
			wantApplied := change != 0 && !failed
			if got.Change != change || next.last != last || got.Applied(change) != wantApplied {
				t.Fatalf("got %+v, want change %d, last applied %d, failed %t", next, change, last, failed)
			}
			if !got.AskedKnown || got.Asked || got.Switch != ExitSwitchDeleted || got.SwitchError != "" {
				t.Fatalf("want a known negative request and a cleared switch, got %+v", got)
			}
			if deletes := fake.fallbackDeletes; deletes != 1 {
				t.Fatalf("change %d saw %d switch deletions, want one across all turns", change, deletes)
			}
			if verified := got.Verified(change, false); verified != wantApplied {
				t.Fatalf("Verified(%d, false) = %t, want %t for %+v", change, verified, wantApplied, got)
			}
			if got.Verified(change, true) {
				t.Fatalf("verified the opposite switch request for %+v", got)
			}
			if failed {
				if !got.Judged || !strings.Contains(got.RouteError, listErr.Error()) {
					t.Fatalf("missing route failure in %+v", got)
				}
			} else {
				want := ExitReport{
					Change: change, Judged: true, RoutesJudged: true, RulesJudged: true,
					AskedKnown: true, Switch: ExitSwitchDeleted,
				}
				if got != want {
					t.Fatalf("report = %+v, want %+v", got, want)
				}
			}
			current = next
		}
		reload := func(change uint64) {
			t.Helper()
			if _, err := r.SetTable(Table{change: change}, nil, nil); err != nil {
				t.Fatalf("SetTable(%d) failed with %v", change, err)
			}
		}

		turn(0, 0, false)
		reload(high)
		turn(high, high, false)
		delay := make(chan struct{})
		late := watch(delay)
		reload(low)
		turn(low, low, false)
		for range 2 {
			r.wakeLoop()
			turn(low, low, false)
		}

		setListError(listErr)
		r.wakeLoop()
		turn(low, low, true)
		close(delay)
		synctest.Wait()
		if *late != current {
			t.Fatalf("delayed reader got %+v, want latest failure %+v", *late, current)
		}
		setListError(nil)
		turn(low, low, false)
		if r.trigger != "retry" {
			t.Fatalf("recovered on %q, want retry", r.trigger)
		}
		reload(0)
		turn(0, low, false)

		setListError(listErr)
		reload(fresh)
		turn(fresh, low, true)
	})
}
