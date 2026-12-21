// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package kernel

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

type clearCacheSwitch struct {
	*fakeKernel
	attempts int
}

func (s *clearCacheSwitch) deleteFallback() error {
	s.attempts++
	return s.fakeKernel.deleteFallback()
}

func TestExitClearCache(t *testing.T) {
	invalid := fmt.Errorf("delete switch: %w", syscall.EINVAL)
	unsupported := errors.Join(errors.New("delete failed"), syscall.EPROTONOSUPPORT)
	for _, c := range []struct {
		name string
		form fallbackForm
		err  error
		// none says that the refusal is a kernel's that can hold no switch
		none bool
	}{
		{"chains/no nf_tables", fakeTableForm, fmt.Errorf("%w: %w", errNoNFTables, syscall.EINVAL), true},
		{"chains/wrapped EINVAL", fakeTableForm, invalid, false},
		{"rejects/wrapped EINVAL", fakeRejectsForm, invalid, false},
		{"chains/joined EPROTONOSUPPORT", fakeTableForm, unsupported, false},
		{"rejects/joined EPROTONOSUPPORT", fakeRejectsForm, unsupported, false},
		{"chains/EBUSY", fakeTableForm, syscall.EBUSY, false},
		{"rejects/EBUSY", fakeRejectsForm, syscall.EBUSY, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			said := logged(t)
			sw := &clearCacheSwitch{fakeKernel: newFakeKernel(t)}
			sw.switchForm = c.form
			sw.fallback = &fallbackSets{}
			sw.failFallback = c.err
			r := &Reconciler{sw: sw, fallbackDropped: 7, fallbackBytes: 420, fallbackDropsRead: true}
			clearCacheCounts := func(attempts int, dropped, bytes uint64) {
				t.Helper()
				if sw.attempts != attempts {
					t.Errorf("got %d delete attempts, want %d", sw.attempts, attempts)
				}
				if r.fallbackDropped != dropped || r.fallbackBytes != bytes || !r.fallbackDropsRead {
					t.Errorf("got %d drops, %d bytes, read %v, want %d drops, %d bytes, read true",
						r.fallbackDropped, r.fallbackBytes, r.fallbackDropsRead, dropped, bytes)
				}
			}

			want, cause := ExitSwitchDeletionFailed, c.err.Error()
			if c.none {
				want, cause = ExitSwitchDeleted, ""
			}
			got, detail := r.clearFallback()
			if got != want || detail != cause || r.fallbackClear != c.none {
				t.Errorf("first clear returned (%q, %q), cached %v, want (%q, %q), cached %v",
					got, detail, r.fallbackClear, want, cause, c.none)
			}
			if warned := strings.Contains(said.String(), "could not delete a kill switch"); warned == c.none {
				t.Errorf("a kernel that can hold no switch is %t, and the log says %q", c.none, said)
			}
			if c.none {
				clearCacheCounts(1, 0, 0)
				// A cache hit must leave even nonzero counters alone.
				r.fallbackDropped, r.fallbackBytes = 3, 180
			} else {
				clearCacheCounts(1, 7, 420)
			}

			sw.failFallback = nil
			got, detail = r.clearFallback()
			if got != ExitSwitchDeleted || detail != "" || !r.fallbackClear {
				t.Errorf("second clear returned (%q, %q), cached %v, want (%q, %q), cached true",
					got, detail, r.fallbackClear, ExitSwitchDeleted, "")
			}
			if c.none {
				clearCacheCounts(1, 3, 180)
			} else {
				clearCacheCounts(2, 0, 0)
			}
		})
	}
}

// Without nf_tables no switch can stand, so the first turn is complete and the next one is the sweep's.
func TestExitClearWithoutNFTablesIsNotRetried(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, _, fake := harness(t, Table{}.WithMode(&ExitMode{Fallback: FallbackUplink}))
		r.now = time.Now
		fake.failFallback = errNoNFTables
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- r.Run(ctx) }()
		defer func() {
			cancel()
			if err := <-done; err != nil {
				t.Errorf("run: %v", err)
			}
		}()
		synctest.Wait()
		first, _, turned, _ := r.ExitReports()
		if want := (ExitReport{Judged: true, RoutesJudged: true, RulesJudged: true, AskedKnown: true, Switch: ExitSwitchDeleted}); first != want {
			t.Errorf("the first turn reports %+v, want %+v", first, want)
		}
		time.Sleep(DefaultReconcileInterval - time.Nanosecond)
		synctest.Wait()
		if later, _, next, _ := r.ExitReports(); next != turned {
			t.Errorf("another turn came ahead of the sweep and reports %+v", later)
		}
	})
}
