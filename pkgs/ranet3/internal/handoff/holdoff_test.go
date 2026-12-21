// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package handoff

import (
	"math"
	"testing"
	"time"
	"unsafe"
)

func checkRemaining(t *testing.T, h *Holdoff, now, want time.Duration) {
	t.Helper()
	if remaining := h.Remaining(now); remaining != want {
		t.Fatalf("at %v got Remaining %v, want %v", now, remaining, want)
	}
}

func TestHoldoffSteadyDemand(t *testing.T) {
	const attempt = 10 * time.Second
	starts := [...]int{0, 72, 206, 464, 970, 1972, 3182, 4392, 5602, 6812, 8022, 9232, 10442, 11652}
	var h Holdoff
	checkRemaining(t, &h, 0, 0)
	for n, seconds := range starts[1:] {
		end := time.Duration(starts[n])*time.Second + attempt
		next := time.Duration(seconds) * time.Second
		h.Fail(end)
		checkRemaining(t, &h, end, next-end)
		checkRemaining(t, &h, next-time.Nanosecond, time.Nanosecond)
		checkRemaining(t, &h, next, 0)
		checkRemaining(t, &h, next+time.Nanosecond, 0)
	}
}

func TestHoldoffEarlyFailure(t *testing.T) {
	const early = 10 * time.Second
	var h Holdoff
	h.Fail(0)
	checkRemaining(t, &h, 0, 62*time.Second)
	checkRemaining(t, &h, early, 52*time.Second)
	h.Fail(early)
	checkRemaining(t, &h, early, 124*time.Second)
}

func TestHoldoffForget(t *testing.T) {
	const last = 15*time.Minute + time.Nanosecond
	for _, tc := range []struct {
		age, afterFail time.Duration
	}{
		{time.Hour - time.Nanosecond, 248 * time.Second},
		{time.Hour, 62 * time.Second},
		{time.Hour + time.Nanosecond, 62 * time.Second},
		{48 * time.Hour, 62 * time.Second},
	} {
		var h Holdoff
		h.Fail(0)
		h.Fail(last)
		now := last + tc.age
		checkRemaining(t, &h, now, 0)
		h.Fail(now)
		checkRemaining(t, &h, now, tc.afterFail)
	}
}

func TestHoldoffEnd(t *testing.T) {
	const now = 20 * time.Minute
	for _, tc := range []struct {
		up          time.Duration
		payload     bool
		delay, next time.Duration
	}{
		{0, true, 124 * time.Second, 248 * time.Second},
		{10*time.Minute - time.Nanosecond, true, 124 * time.Second, 248 * time.Second},
		{10 * time.Minute, true, 0, 62 * time.Second},
		{10*time.Minute + time.Nanosecond, true, 0, 62 * time.Second},
		{10 * time.Minute, false, 124 * time.Second, 248 * time.Second},
		{20 * time.Minute, false, 124 * time.Second, 248 * time.Second},
	} {
		var h Holdoff
		h.Fail(0)
		checkRemaining(t, &h, now, 0)
		if cleared := h.End(now, tc.up, tc.payload); cleared != (tc.delay == 0) {
			t.Fatalf("a session of %v with payload %t cleared the delay: %t", tc.up, tc.payload, cleared)
		}
		checkRemaining(t, &h, now, tc.delay)
		h.Fail(now)
		checkRemaining(t, &h, now, tc.next)
	}
}

func TestHoldoffEndDuringDelay(t *testing.T) {
	const up = 10 * time.Minute
	h := Holdoff{delay: 1200 * time.Second}
	checkRemaining(t, &h, up, 600*time.Second)
	h.End(up, up, true)
	checkRemaining(t, &h, up, 0)
	h.End(up, 0, true)
	checkRemaining(t, &h, up, 62*time.Second)
}

func TestHoldoffMaxElapsed(t *testing.T) {
	const last = time.Duration(math.MaxInt64)
	var h Holdoff
	h.Fail(0)
	h.Fail(last - time.Nanosecond)
	checkRemaining(t, &h, last, 62*time.Second-time.Nanosecond)
	h.Fail(last)
	checkRemaining(t, &h, last, 124*time.Second)
}

func TestHoldoffStorage(t *testing.T) {
	if size := unsafe.Sizeof(Holdoff{}); size > 16 {
		t.Fatalf("Holdoff occupies %d bytes, want at most 16", size)
	}
}
