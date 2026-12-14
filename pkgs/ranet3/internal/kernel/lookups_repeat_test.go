// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/internal/logtest"
)

// failedPasses is a log handler keeping the err of each warning of a failed pass
type failedPasses struct {
	slog.Handler
	mu   sync.Mutex
	errs []string
}

func (h *failedPasses) Enabled(context.Context, slog.Level) bool { return true }

func (h *failedPasses) Handle(_ context.Context, record slog.Record) error {
	if record.Message != "kernel reconcile failed, retrying" {
		return nil
	}
	record.Attrs(func(attr slog.Attr) bool {
		if attr.Key == "err" {
			h.mu.Lock()
			h.errs = append(h.errs, attr.Value.String())
			h.mu.Unlock()
		}
		return true
	})
	return nil
}

// since is the warnings after the first n
func (h *failedPasses) since(n int) []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.errs[n:]
}

// countedLooks answers a running reconciler's lookups by answer, or fails the
// batch with err, and counts the batches it was asked
type countedLooks struct {
	mu     sync.Mutex
	answer map[netip.Prefix]BatchAnswer
	err    error
	asked  int
}

func (l *countedLooks) lookups(reads []RouteRead) ([]BatchAnswer, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.asked++
	if l.err != nil {
		return nil, l.err
	}
	answers := make([]BatchAnswer, len(reads))
	for i, read := range reads {
		answers[i] = refused(syscall.EHOSTUNREACH)
		for overlay, answer := range l.answer {
			if overlay.Contains(read.Destination) {
				answers[i] = answer
			}
		}
	}
	return answers, nil
}

func (l *countedLooks) set(answer map[netip.Prefix]BatchAnswer, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.answer, l.err = answer, err
}

func (l *countedLooks) batches() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.asked
}

type countedKernel struct {
	*fakeKernel
	*countedLooks
}

// passes that fail at the same taken lookups with the same answers warn once
// and are retried as any failed pass is, and a changed answer, a lookup more or
// less, another failure and a pass after any of them each warn
func TestStandingTakenLookupsWarnOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		warned := &failedPasses{Handler: slog.DiscardHandler}
		logtest.SetDefault(t, slog.New(warned))
		overlay4, overlay6 := prefix("192.0.2.0/24"), prefix("3fff::/20")
		reconciler, _, fake := harness(t, Table{}, Runtime{Overlay: prefixes(overlay4, overlay6)})
		looks := &countedLooks{}
		reconciler.use(&countedKernel{fakeKernel: fake, countedLooks: looks})
		local := BatchAnswer{Route: MatchedRoute{Prefix: overlay4, Table: 255, Type: "local", NextHops: []NextHop{{Device: Loopback}}}}
		other4, other6 := unicastAnswer(300, overlay4, "other0"), unicastAnswer(300, overlay6, "other0")
		looks.set(map[netip.Prefix]BatchAnswer{overlay4: local}, nil)

		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- reconciler.Run(ctx) }()
		defer func() {
			cancel()
			if err := <-done; err != nil {
				t.Errorf("run: %v", err)
			}
		}()

		synctest.Wait()
		for i, delay := range []time.Duration{0, minRetryInterval, 2 * minRetryInterval, 4 * minRetryInterval} {
			time.Sleep(delay)
			synctest.Wait()
			if got := looks.batches(); got != i+1 {
				t.Fatalf("%d retries after the first failed pass %d passes ran, want %d", i, got, i+1)
			}
		}
		if got := warned.since(0); len(got) != 1 || !strings.Contains(got[0], "is taken by local 192.0.2.0/24 dev "+Loopback+" table local") {
			t.Fatalf("four passes failed at one taken lookup warned %q, want once", got)
		}

		batch := errors.New("netlink says no")
		for _, step := range []struct {
			name   string
			change func()
			// every says each pass of the step warns, and else first does alone
			every, first bool
		}{
			{"the same answer", func() {}, false, false},
			{"another answer", func() { looks.set(map[netip.Prefix]BatchAnswer{overlay4: other4}, nil) }, false, true},
			{"a second prefix taken", func() { looks.set(map[netip.Prefix]BatchAnswer{overlay4: other4, overlay6: other6}, nil) }, false, true},
			{"the second prefix's end", func() { looks.set(map[netip.Prefix]BatchAnswer{overlay4: other4}, nil) }, false, true},
			{"another failure", func() { looks.set(nil, batch) }, true, true},
			{"the taken lookup after another failure", func() { looks.set(map[netip.Prefix]BatchAnswer{overlay4: other4}, nil) }, false, true},
			{"every lookup in order", func() { looks.set(nil, nil) }, false, false},
			{"the taken lookup after a pass that stood", func() { looks.set(map[netip.Prefix]BatchAnswer{overlay4: other4}, nil) }, false, true},
			{"the taken lookup after a stop", func() {
				reconciler.SetEnabled(false)
				synctest.Wait()
				reconciler.SetEnabled(true)
			}, false, true},
		} {
			asked, before := looks.batches(), len(warned.since(0))
			step.change()
			time.Sleep(4 * DefaultReconcileInterval)
			synctest.Wait()
			passes, warnings := looks.batches()-asked, warned.since(before)
			want := 0
			switch {
			case step.every:
				want = passes
			case step.first:
				want = 1
			}
			if passes < 3 {
				t.Fatalf("%s: %d passes ran, so the step shows nothing", step.name, passes)
			}
			if len(warnings) != want {
				t.Errorf("%s: %d passes warned %q, want %d warnings", step.name, passes, warnings, want)
			}
			if reported := reconciler.Stats().Err != ""; reported != (step.name != "every lookup in order") {
				t.Errorf("%s: the last pass's error is %q", step.name, reconciler.Stats().Err)
			}
		}
	})
}
