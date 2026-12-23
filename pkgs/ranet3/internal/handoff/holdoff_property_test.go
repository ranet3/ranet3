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

func TestHoldoffMatchesFailureLog(t *testing.T) {
	delays := [...]time.Duration{
		62 * time.Second, 124 * time.Second, 248 * time.Second,
		496 * time.Second, 992 * time.Second, 1200 * time.Second,
	}

	pbt.Check(t, func(ht *hegel.T) {
		var h Holdoff
		var log []time.Duration
		check := func(now time.Duration) {
			var remaining time.Duration
			if len(log) > 0 {
				// a chain can span hours if each gap is under an hour
				last := len(log) - 1
				first := last
				for first > 0 && log[first]-log[first-1] < time.Hour {
					first--
				}
				remaining = max(0, delays[min(last-first, len(delays)-1)]-(now-log[last]))
			}
			if got := h.Remaining(now); got != remaining {
				ht.Fatal(fmt.Errorf("at %v has remaining %v, want %v for log %v", now, got, remaining, log))
			}
		}

		var now time.Duration
		for range hegel.Draw(ht, pbt.Spanning(1, 20)) {
			now += hegel.Draw(ht, pbt.Spanning(time.Duration(0), time.Hour))
			check(now)
			if hegel.Draw(ht, hegel.Booleans()) {
				h.Fail(now)
				log = append(log, now)
				check(now)
				continue
			}
			up := hegel.Draw(ht, pbt.Spanning(time.Duration(0), 10*time.Minute))
			payload := hegel.Draw(ht, hegel.Booleans())
			now += up
			h.End(now, up, payload)
			if up == 10*time.Minute && payload {
				log = nil
			} else {
				log = append(log, now)
			}
			check(now)
		}
	})
}
