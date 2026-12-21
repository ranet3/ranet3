// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package handoff

import (
	"fmt"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
)

func numbered(n int) identity.Identity {
	return identity.MustParse(fmt.Sprintf("example/node-%04d", n))
}

func checkTake(t *testing.T, l *Limit, requester int, now time.Duration, want bool) {
	t.Helper()
	if got := l.Take(numbered(requester), now); got != want {
		t.Fatalf("node %d at %v got %t, want %t", requester, now, got, want)
	}
}

func TestLimitForOneRequester(t *testing.T) {
	var l Limit
	for _, at := range []time.Duration{0, 4 * time.Second, 9 * time.Second} {
		checkTake(t, &l, 1, at, true)
	}
	checkTake(t, &l, 1, 10*time.Second-time.Nanosecond, false)
	checkTake(t, &l, 2, 10*time.Second-time.Nanosecond, true)
	checkTake(t, &l, 1, 10*time.Second, true)
	checkTake(t, &l, 1, 10*time.Second, false)
	checkTake(t, &l, 1, 14*time.Second, true)
}

func TestLimitIsForTheNode(t *testing.T) {
	var l Limit
	for n, serial := range []string{"", "office", "home", "travel"} {
		if got := l.Take(numbered(1).At(serial), 0); got != (n < 3) {
			t.Fatalf("exchange %d of one node got %t", n, got)
		}
	}
}

func TestLimitInAll(t *testing.T) {
	var l Limit
	for n := range 32 {
		checkTake(t, &l, n, time.Duration(n)*time.Millisecond, true)
	}
	checkTake(t, &l, 32, time.Second-time.Nanosecond, false)
	checkTake(t, &l, 32, time.Second, true)
	checkTake(t, &l, 33, time.Second, false)
	checkTake(t, &l, 33, time.Second+time.Millisecond, true)
}

func TestLimitIsBounded(t *testing.T) {
	var l Limit
	most := 0
	for now := time.Duration(0); now < 30*time.Second; now += 10 * time.Millisecond {
		l.Take(numbered(int(now/(10*time.Millisecond))), now)
		most = max(most, len(l.taken))
	}
	if most != 320 {
		t.Fatalf("held %d exchanges at once, want 320", most)
	}
}
