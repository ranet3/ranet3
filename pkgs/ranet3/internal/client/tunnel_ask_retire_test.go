// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/esp"
)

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
	if !tun.requestRekey(tun.sas.Load().outbound, nil) || len(pending) != 1 {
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
	if !tun.requestRekey(tun.sas.Load().outbound, nil) || len(pending) != 2 {
		t.Fatal("the fresh SA could not ask for its own rekey")
	}
	pending[1]()
	if asked != 1 {
		t.Fatalf("fresh SA asked %d times, want one", asked)
	}
}

func TestSequenceMarkAskFromRetiredSARekeysNoSuccessor(t *testing.T) {
	tun, old, next := heldTunnel(t)
	tun.askJitter = func(time.Duration) time.Duration { return 0 }
	tun.launchAsk = func(ask func()) { ask() }
	asked := 0
	tun.rekey = func() bool {
		asked++
		return true
	}
	out := tun.sas.Load().outbound
	// three reservations of 2^30 and the rest up to the mark, each of which fits an int on a 32-bit build
	for range 3 {
		if _, err := out.ReserveSequenceRange(1 << 30); err != nil {
			t.Fatal(err)
		}
	}
	// the first reservation past the mark starts its jitter wait of zero, so the next one asks
	if _, err := out.ReserveSequenceRange(int(esp.ProactiveRekeySequence - 3<<30)); err != nil {
		t.Fatal(err)
	}
	if err := tun.retire(old.LocalSPI); err != nil {
		t.Fatal(err)
	}
	// a reservation that met the old SA before its retirement promoted the replacement runs the old SA's callback
	if _, err := out.ReserveSequenceRange(1); err != nil {
		t.Fatal(err)
	}
	if spi := tun.sas.Load().outboundSPI; spi != next.LocalSPI {
		t.Fatalf("outbound SPI is %08x, want the successor's %08x", spi, next.LocalSPI)
	}
	if asked != 0 {
		t.Fatalf("the retired SA's sequence mark ask rekeyed its successor %d times", asked)
	}
	if !tun.requestRekey(tun.sas.Load().outbound, nil) || asked != 1 {
		t.Fatalf("the successor's own ask rekeyed %d times, want one", asked)
	}
}
