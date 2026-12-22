// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package kernel

import (
	"context"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"hegel.dev/go/hegel"
	"ranet3.com/pkgs/ranet3/internal/pbt"
)

// Every stop, start and Outdate gives a word no turn before it read, and the
// word says what the last stop or start asked for.
func TestRunStateNeverRepeatsAWord(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		var s runState
		if !s.Load() {
			ht.Fatal("a new reconciler is stopped")
		}
		on, last := true, s.word.Load()
		for step := range hegel.Draw(ht, pbt.Spanning(1, 30)) {
			if hegel.Draw(ht, hegel.Booleans()) {
				s.word.Add(2)
			} else {
				on = hegel.Draw(ht, hegel.Booleans())
				s.Store(on)
			}
			word := s.word.Load()
			if word <= last || runs(word) != on || s.Load() != on {
				ht.Fatalf("step %d after %#x left %#x, want a later word that runs %t", step, last, word, on)
			}
			last = word
		}
	})
}

func TestRunStateLosesNoConcurrentStep(t *testing.T) {
	t.Parallel()
	const callers, each = 8, 1000
	var s runState
	var wait sync.WaitGroup
	for caller := range callers {
		wait.Go(func() {
			for range each {
				if caller%2 == 0 {
					s.Store(false)
				} else {
					s.word.Add(2)
				}
			}
		})
	}
	wait.Wait()
	if word := s.word.Load(); word != callers*each<<1|1 {
		t.Fatalf("the word is %#x after %d steps, want each counted and a stop", word, callers*each)
	}
}

// A report stays in place as Outdate counts, but it no longer speaks for the
// table in force. The turn that Outdate asks for does.
func TestOutdateAsksForANewReport(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const change = 5
		r, _, _ := harness(t, Table{change: change})
		r.now = time.Now
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- r.Run(ctx) }()
		synctest.Wait()

		first, applied, changed, _ := r.ExitReports()
		if first.Outdated || !first.Applied(change) || applied != change {
			t.Fatalf("the first pass reports %+v with last applied %d", first, applied)
		}
		r.enabled.word.Add(2)
		if got, _, next, _ := r.ExitReports(); !got.Outdated || next != changed || !r.Enabled() {
			t.Fatalf("the counted report is %+v, enabled %t", got, r.Enabled())
		}
		r.Outdate()
		synctest.Wait()
		select {
		case <-changed:
		default:
			t.Fatal("no turn followed")
		}
		if got, _, _, _ := r.ExitReports(); got != first || r.trigger != "reload" {
			t.Fatalf("the turn on %q reports %+v, want %+v on a reload", r.trigger, got, first)
		}

		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}
