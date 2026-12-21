// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package handoff

import (
	"fmt"
	"testing"
	"time"

	"hegel.dev/go/hegel"
	"ranet3.com/pkgs/ranet3/internal/pbt"
)

func TestLimitHoldsInEveryWindow(t *testing.T) {
	type grant struct {
		at        time.Duration
		requester int
	}
	pbt.Check(t, func(ht *hegel.T) {
		var l Limit
		var granted []grant
		// how many of the last grants fall into the window that ends now
		within := func(now, window time.Duration, requester int) int {
			n := 0
			for _, g := range granted {
				if now-g.at < window && (requester < 0 || g.requester == requester) {
					n++
				}
			}
			return n
		}
		nodes := hegel.Draw(ht, pbt.Spanning(1, 60))
		pace := hegel.Draw(ht, hegel.SampledFrom([]time.Duration{time.Millisecond, 50 * time.Millisecond, time.Second, 5 * time.Second}))
		var now time.Duration
		for range hegel.Draw(ht, pbt.Spanning(40, 120)) {
			now += hegel.Draw(ht, pbt.Spanning(time.Duration(0), pace))
			requester := hegel.Draw(ht, pbt.Spanning(0, nodes-1))
			want := within(now, 10*time.Second, requester) < 3 && within(now, time.Second, -1) < 32
			if got := l.Take(numbered(requester), now); got != want {
				ht.Fatal(fmt.Errorf("node %d at %v got %t, want %t after %v", requester, now, got, want, granted))
			}
			if want {
				granted = append(granted, grant{now, requester})
			}
		}
	})
}
