// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package lan

import (
	"math/rand/v2"
	"testing"
	"time"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/pbt"
)

func TestLinkScheduleProperty(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		random := rand.New(rand.NewPCG(1, 2))
		var link Link
		link.Start(lanNow, random)
		last := lanNow
		for i := range 80 {
			if i > 3 {
				switch hegel.Draw(ht, pbt.Spanning(0, 15)) {
				case 0:
					link.Start(last, random)
				case 1:
					link.FailedDial(last, lanPeer, random)
				case 2:
					link.Session(last, lanPeer, random)
				case 3:
					link.Heard(last, lanPeer, Message{Source: lanSource, Port: 500}, random)
				}
			}
			next := link.Next()
			if next.Sub(last) > 2160*time.Second {
				ht.Fatalf("gap %v after %d sends", next.Sub(last), i)
			}
			if next.Before(last) {
				next = last
			}
			if !link.Send(next, random) {
				ht.Fatal("schedule stopped")
			}
			if link.burst == 0 && !link.Sparse() {
				if gap := link.Next().Sub(next); gap < ordinaryMin || gap > ordinaryMax {
					ht.Fatalf("ordinary gap %v", gap)
				}
			}
			last = next
		}
	})
}
