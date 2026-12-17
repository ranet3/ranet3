// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/internal/logtest"
	"ranet3.com/pkgs/ranet3/schema"
)

// under a sourced key every pass that fails at a taken lookup disarms the
// admission, and passes that fail at that alone warn once, where a disarm that
// fails beside it is another failure
func TestStandingTakenLookupWarnsOnceUnderSourcedKey(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		warned := &failedPasses{Handler: slog.DiscardHandler}
		logtest.SetDefault(t, slog.New(warned))
		overlay := exitPassOverlay[0].Prefix
		tbl := Table{Sourced: &Sourced{To: prefixes(prefix("2001:db8:80::/48"))}}
		reconciler, _, fake := sourcingHarness(t, tbl, ownedAddresses[0], prefix("3fff::1/128"))
		looks := &countedLooks{answer: map[netip.Prefix]BatchAnswer{overlay: unicastAnswer(300, overlay, "other0")}}
		kernel := &disarmedKernel{keyedKernel: &keyedKernel{sourcingKernel: fake, held: make(chan struct{})}, looker: looks}
		reconciler.use(kernel)

		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- reconciler.Run(ctx) }()
		defer func() {
			cancel()
			<-done
		}()

		time.Sleep(4 * DefaultReconcileInterval)
		synctest.Wait()
		passes := looks.batches()
		if got := warned.since(0); passes < 3 || len(got) != 1 {
			t.Errorf("%d passes failed at one taken lookup warned %q, want once", passes, got)
		}
		if got := kernel.disarmed.Load(); got < int64(passes) {
			t.Errorf("%d failed passes disarmed the admission %d times, want each", passes, got)
		}

		refused := errors.New("netlink says no")
		kernel.failDisarm.Store(&refused)
		before, asked := len(warned.since(0)), looks.batches()
		time.Sleep(4 * DefaultReconcileInterval)
		synctest.Wait()
		passes = looks.batches() - asked
		if got := warned.since(before); passes < 3 || len(got) != passes {
			t.Errorf("%d passes whose disarm failed too warned %q, want each", passes, got)
		}
		kernel.failDisarm.Store(nil)
	})
}

// a sourced reload that fails at a taken lookup warns, and the restoration
// that passes after it is the pass the next one is compared with, so the same
// reload failing at the same lookup warns again with no other pass between.
// The reload assigns one more address, so its pass asks the next one, which
// another program's table takes
func TestTakenLookupWarnsAgainAfterARestoredReload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		warned := &failedPasses{Handler: slog.DiscardHandler}
		logtest.SetDefault(t, slog.New(warned))
		tbl := Table{Sourced: &Sourced{To: prefixes(prefix("2001:db8:80::/48"))}}
		reconciler, _, fake := sourcingHarness(t, tbl, prefix("192.0.2.1/32"), prefix("3fff::1/128"))
		held := make(chan struct{})
		close(held)
		looks := &countedLooks{answer: map[netip.Prefix]BatchAnswer{prefix("192.0.2.3/32"): unicastAnswer(300, prefix("192.0.2.0/24"), "other0")}}
		reconciler.use(&disarmedKernel{keyedKernel: &keyedKernel{sourcingKernel: fake, held: held}, looker: looks})

		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- reconciler.Run(ctx) }()
		defer func() {
			cancel()
			<-done
		}()
		synctest.Wait()
		if got := reconciler.Stats().Err; got != "" {
			t.Fatalf("the first pass recorded %q", got)
		}

		reload := reconciler.Table()
		reload.Addresses = append(slices.Clone(reload.Addresses), schema.PrefixFrom(prefix("192.0.2.2/32")))
		for i := range 2 {
			before := len(warned.since(0))
			err := reconciler.SetTable(reload, exitPassOverlay, nil)
			if err == nil || !strings.Contains(err.Error(), "is taken by") || strings.Contains(err.Error(), "could not be restored") {
				t.Fatalf("reload %d returned %v with %+v asked, want the taken lookup alone", i+1, err, reconciler.Stats().Lookups)
			}
			if got := warned.since(before); len(got) != 1 {
				t.Errorf("reload %d failed at the taken lookup and warned %q, want once", i+1, got)
			}
			if got := reconciler.Stats().Err; got != "" {
				t.Errorf("after reload %d the restoration recorded %q", i+1, got)
			}
		}
	})
}
