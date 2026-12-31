// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

// Package handoff decides when this node attempts a direct session with another node, on one link or between a public address of each,
// between which addresses, how many attempts it holds, and how many at a public address it makes with one node within an hour.
// One owner serializes the calls and supplies now
// as nonnegative, nondecreasing elapsed time from one monotonic origin.
package handoff

import "time"

// Holdoff tracks one node.
type Holdoff struct {
	since, delay time.Duration
}

func (h *Holdoff) Remaining(now time.Duration) time.Duration {
	return max(0, h.delay-(now-h.since))
}

func (h *Holdoff) Fail(now time.Duration) {
	delay := firstDelay
	if h.live(now) {
		delay = min(2*h.delay, maxDelay)
	}
	*h = Holdoff{since: now, delay: delay}
}

// live reports whether the next failure still counts on top of the last one.
func (h *Holdoff) live(now time.Duration) bool { return h.delay != 0 && now-h.since < forgetAfter }

// End takes how long a session was up and whether it carried payload, and reports whether it cleared the delay.
func (h *Holdoff) End(now, up time.Duration, payload bool) bool {
	if up >= stableAfter && payload {
		*h = Holdoff{}
		return true
	}
	h.Fail(now)
	return false
}
