// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package handoff

import (
	"slices"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
)

// Limit bounds the key exchanges this end does for others, for each requester and in all.
type Limit struct {
	// taken holds the exchanges of the last requesterWindow, the oldest first
	// allExchanges in each allWindow bound its length
	taken []exchange
}

type exchange struct {
	at        time.Duration
	requester identity.Identity
}

// Take reports whether requester gets a key exchange now, and counts one that it gets.
func (l *Limit) Take(requester identity.Identity, now time.Duration) bool {
	requester = requester.Node()
	l.taken = slices.DeleteFunc(l.taken, func(e exchange) bool { return now-e.at >= requesterWindow })
	if n := len(l.taken); n >= allExchanges && now-l.taken[n-allExchanges].at < allWindow {
		return false
	}
	had := 0
	for _, e := range l.taken {
		if e.requester == requester {
			had++
		}
	}
	if had >= requesterExchanges {
		return false
	}
	l.taken = append(l.taken, exchange{now, requester})
	return true
}
