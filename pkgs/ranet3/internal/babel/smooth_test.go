// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package babel

import (
	"math"
	"testing"
	"time"
)

// ms(R) must not depend on how often a route is weighed. selectRoute weighs a
// route whenever its prefix is reselected, which other neighbors' packets
// cause, so a route weighed only when its own cost moves and one weighed every
// 100 ms in between have to read the same ms(R) at every moment: here a cost
// that falls from 300 to 128 at 10 s and rises to 200 at 40 s, against the
// closed form of a decay from 300 toward 128 starting at 10 s.
func TestSmoothDoesNotDependOnHowOftenARouteIsWeighed(t *testing.T) {
	const tau = 12 * time.Second
	base := time.Now()
	costAt := func(at time.Duration) uint16 {
		switch {
		case at < 10*time.Second:
			return 300
		case at < 40*time.Second:
			return 128
		default:
			return 200
		}
	}
	var sparse, dense routeInfo
	for _, at := range []time.Duration{0, 10 * time.Second, 30 * time.Second, 40 * time.Second, 50 * time.Second} {
		sparse.smooth(costAt(at), base.Add(at), tau)
		for dense.smoothedAt.IsZero() || dense.smoothedAt.Before(base.Add(at)) {
			next := time.Duration(0)
			if !dense.smoothedAt.IsZero() {
				next = min(dense.smoothedAt.Sub(base)+100*time.Millisecond, at)
			}
			dense.smooth(costAt(next), base.Add(next), tau)
		}
		if diff := math.Abs(sparse.smoothed - dense.smoothed); diff > 1e-9 {
			t.Fatalf("at %s a route weighed when its cost moved reads ms(R) %v, one weighed every 100 ms %v", at, sparse.smoothed, dense.smoothed)
		}
	}
	sparse = routeInfo{}
	sparse.smooth(300, base, tau)
	sparse.smooth(128, base.Add(10*time.Second), tau)
	sparse.smooth(128, base.Add(30*time.Second), tau)
	if want := 128 + 172*math.Exp(-20.0/12); math.Abs(sparse.smoothed-want) > 1e-9 {
		t.Fatalf("20 s after the cost fell from 300 to 128, ms(R) is %v, want %v", sparse.smoothed, want)
	}
}
