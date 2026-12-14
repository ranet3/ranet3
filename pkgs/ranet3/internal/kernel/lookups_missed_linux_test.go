// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"context"
	"net/netip"
	"slices"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

// disarmedKernel is a sourced platform whose lookups looker answers, counting
// each disarm and failing it with failDisarm
type disarmedKernel struct {
	*keyedKernel
	looker
	disarmed   atomic.Int64
	failDisarm atomic.Pointer[error]
}

func (k *disarmedKernel) disarmSourcedPeers(*Reconciler) error {
	k.disarmed.Add(1)
	if err := k.failDisarm.Load(); err != nil {
		return *err
	}
	return nil
}

// local answers an address a link took since the watch's last reading, which
// lists it nowhere, so under a sourced key a start, a pass a mesh change wakes,
// a reload and an enable each ask the next address, stand, and disarm nothing
func TestSourcedPassesStandBesideAnAddressTheReadingMissed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		missed := []netip.Addr{addr("192.0.2.2"), addr("3fff::2")}
		tbl := Table{Sourced: &Sourced{To: prefixes(prefix("2001:db8:80::/48"))}}
		reconciler, table, fake := sourcingHarness(t, tbl, ownedAddresses...)
		held := make(chan struct{})
		close(held)
		kernel := &disarmedKernel{keyedKernel: &keyedKernel{sourcingKernel: fake, held: held}, looker: &lookingKernel{answer: func(read RouteRead) BatchAnswer {
			if slices.Contains(missed, read.Destination) {
				return deliveredBy(netip.PrefixFrom(read.Destination, read.Destination.BitLen()), "dummy0")
			}
			return refused(syscall.EHOSTUNREACH)
		}}}
		reconciler.use(kernel)

		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- reconciler.Run(ctx) }()
		defer func() {
			cancel()
			<-done
		}()

		var last time.Time
		stood := func(step string, err error) {
			t.Helper()
			synctest.Wait()
			stats := reconciler.Stats()
			if err != nil || stats.Err != "" || stats.Stopped || !stats.At.After(last) {
				t.Errorf("%s returned %v, and the pass at %s after %s recorded %q, stopped %v", step, err, stats.At, last, stats.Err, stats.Stopped)
			}
			if len(stats.Lookups) != 2 || stats.Lookups[0].Address != addr("192.0.2.3") || stats.Lookups[1].Address != addr("3fff::3") || stats.Lookups[0].Taken || stats.Lookups[1].Taken {
				t.Errorf("%s published %+v, want the address past each missed one, neither taken", step, stats.Lookups)
			}
			if got := kernel.disarmed.Load(); got != 0 {
				t.Errorf("%s disarmed the admission %d times", step, got)
			}
			last = stats.At
			time.Sleep(time.Second)
		}
		<-reconciler.FirstPass()
		stood("the start", reconciler.FirstPassError())

		table.Set(netip.Prefix{}, prefix("2001:db8:70::/48"), learned)
		time.Sleep(settleDelay)
		stood("a mesh pass", nil)

		reload := reconciler.Table()
		sourced := *reload.Sourced
		sourced.To = prefixes(prefix("2001:db8:81::/48"))
		reload.Sourced = &sourced
		stood("a reload", reconciler.SetTable(reload, exitPassOverlay, nil))
		if got := reconciler.Table().Sourced.To; !slices.Equal(got, sourced.To) {
			t.Errorf("after the reload the key names %v, want %v", got, sourced.To)
		}

		if err := reconciler.SetEnabled(false); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if !reconciler.Stats().Stopped {
			t.Fatal("the reconciler did not stop, so its enable shows nothing")
		}
		time.Sleep(time.Second)
		stood("an enable", reconciler.SetEnabled(true))
	})
}
