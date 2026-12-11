// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/schema"
)

// after a suspend longer than the grace with no session live, the first tick after the wake withdraws the capture
// the clocks are the host's: the monotonic one follows the time awake and stands still in the sleep, which the grace timer
// shares, and the boot one beside it jumps by the sleep, which the sessions' liveness already counts on
func TestRunWithdrawsCaptureAtFirstTickAfterSleep(t *testing.T) {
	var live, suspended atomic.Int64
	live.Store(1)
	r, table, fake := harness(t,
		Table{Reconcile: schema.Duration(time.Minute), CaptureGrace: schema.Duration(DefaultCaptureGrace)},
		Runtime{Sessions: func() int { return int(live.Load()) }})
	base := time.Now()
	r.clock.mono = func() time.Duration { return time.Since(base) }
	r.clock.boot = func() time.Duration { return time.Since(base) + time.Duration(suspended.Load()) }
	capture := Route{Destination: prefix("::/0"), Metric: defaultIPv6Metric}
	table.Set(netip.Prefix{}, capture.Destination, nil)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	<-r.FirstPass()
	if !fake.has(capture) {
		t.Fatal("the first pass did not install the capture")
	}

	// the host sleeps an hour: the sessions stop counting as live and the boot clock jumps, the monotonic clock does not
	live.Store(0)
	suspended.Store(int64(time.Hour))
	woke := time.Now()
	waitFor(t, func() bool { return !fake.has(capture) && r.Stats().Removed > 0 })
	if took := time.Since(woke); took > MinCaptureGrace+time.Second {
		t.Fatalf("the capture went %v after the wake, want the first tick, within %v", took, MinCaptureGrace)
	}
}

// the sleep clock counts a jump of the boot clock as time passed, and a later read whose lead comes out shorter, a delay
// between the two clock reads, never steps it back
func TestSleepClockCountsASuspendAndNeverStepsBack(t *testing.T) {
	var boot, mono time.Duration
	c := &sleepClock{boot: func() time.Duration { return boot }, mono: func() time.Duration { return mono }}
	before := c.now()
	boot += time.Hour
	after := c.now()
	if got := after.Sub(before); got < time.Hour || got > time.Hour+time.Second {
		t.Fatalf("an hour's suspend moved the clock %v", got)
	}
	mono += time.Minute
	if again := c.now(); again.Before(after) {
		t.Fatalf("a shorter lead stepped the clock back %v", after.Sub(again))
	}
}
