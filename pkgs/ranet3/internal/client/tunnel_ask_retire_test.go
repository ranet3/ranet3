// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import "testing"

func TestDelayedAskDoesNotRekeySuccessor(t *testing.T) {
	tun, old, next := heldTunnel(t)
	if !tun.cancel(next.LocalSPI) {
		t.Fatal("could not remove the replacement before asking")
	}
	asked := 0
	tun.rekey = func() bool {
		asked++
		return true
	}
	var pending []func()
	tun.launchAsk = func(ask func()) { pending = append(pending, ask) }
	primed := tun.askedAt.Load()
	if !tun.requestRekey(nil) || len(pending) != 1 {
		t.Fatal("old SA did not queue a rekey")
	}
	if err := tun.hold(next); err != nil {
		t.Fatal(err)
	}
	tun.take(next.LocalSPI)
	if err := tun.retire(old.LocalSPI); err != nil {
		t.Fatal(err)
	}
	pending[0]()
	if asked != 0 || tun.askedAt.Load() != primed {
		t.Fatalf("delayed old-SA ask rekeyed the successor %d times and left the floor at %d, want no ask and %d", asked, tun.askedAt.Load(), primed)
	}
	if !tun.requestRekey(nil) || len(pending) != 2 {
		t.Fatal("the fresh SA could not ask for its own rekey")
	}
	pending[1]()
	if asked != 1 {
		t.Fatalf("fresh SA asked %d times, want one", asked)
	}
}
