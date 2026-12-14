// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package transport

import (
	"testing"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/pbt"
)

// over any budget whose ceiling holds one whole receive buffer, any number of sessions sharing it, any storage the hub's other sessions hold, and any order of reads and releases of three sessions
// no session ever holds more than espHeldBytes, nor the hub more than its ceiling
// a session a whole receive buffer was read for has room for copies left, copyRoom of it wherever its share and the ceiling reach copyRoom past one buffer and its batch, and below that what the smaller of them has past it
// and a session that holds nothing takes a whole buffer wherever the hub has room for that and for copies under its ceiling, as a hub that holds nothing always has
func TestWholeBuffersKeepTheBoundAndTheRoomForCopies(t *testing.T) {
	copies := int64(loneCopies * (batchBytes + 2048))
	oneBuffer := int64(batchBytes + readBufferSize)
	pbt.Check(t, func(ht *hegel.T) {
		budget := hegel.Draw(ht, hegel.SampledFrom([]int64{2 * espHeldBytes, 1 << 20, oneBuffer + copies, oneBuffer, (oneBuffer + copies) / 2, (oneBuffer + copies/2) / 2, oneBuffer / 2}))
		ceiling := 2 * budget
		hub, loops, muxes, done := openGroHub(t, budget, 3, 1)
		defer done()
		// the sessions that share the budget, from fewer than those three to more than leave any its least share, and what those but the three hold
		hub.receiving.Store(hegel.Draw(ht, hegel.SampledFrom([]int64{3, 1, 8, max(1, budget/(oneBuffer+copies)), budget/(oneBuffer+copies) + 1, max(1, budget/(oneBuffer+copies/2)), max(1, budget/oneBuffer), 4*budget/oneBuffer + 1})))
		others := max(0, hegel.Draw(ht, hegel.SampledFrom([]int64{0, budget - 2*oneBuffer, budget, ceiling - 2*oneBuffer - copies, ceiling - oneBuffer, ceiling})))
		hub.held.Add(others)
		defer hub.held.Add(-others)
		share := hub.share()
		// what a whole buffer leaves free of the share and the ceiling, and of the ceiling alone
		left, ofCeiling := min(copies, share-oneBuffer, ceiling-oneBuffer), min(copies, ceiling-oneBuffer)
		for range hegel.Draw(ht, pbt.Spanning(1, 24)) {
			i := hegel.Draw(ht, hegel.SampledFrom([]int{0, 1, 2}))
			m := muxes[i]
			held, hubHeld, queued := m.espHeld.Load(), hub.held.Load(), queuedPackets(m)
			switch hegel.Draw(ht, hegel.SampledFrom([]string{"whole", "lone", "full", "release"})) {
			case "whole":
				buffers := hegel.Draw(ht, pbt.Spanning(1, 4))
				send(loops[0], groRead(uint32(boundSPI+i), buffers, 2))
				took := (queuedPackets(m) - queued) / 2
				if held == 0 && hubHeld+oneBuffer+ofCeiling <= ceiling && took == 0 {
					ht.Fatalf("a session holding nothing of a share of %d took none of %d buffers on a hub holding %d of %d", share, buffers, hubHeld, ceiling)
				}
				if room := int64(hub.room(m.standing(), false)); took != 0 && room < left {
					ht.Fatalf("a session of share %d that took %d buffers of a hub of ceiling %d has room for %d bytes of copies left, want %d", share, took, ceiling, room, left)
				}
			case "lone":
				send(loops[0], []groMessage{lone(i, 120)})
			case "full":
				for dropped := droppedTotal(hub); droppedTotal(hub) == dropped; {
					send(loops[0], groRead(uint32(boundSPI+i), 64, 2))
				}
			case "release":
				if len(m.espCh) != 0 {
					(<-m.espCh).Release()
				}
			}
			if got, all := m.espHeld.Load(), hub.held.Load(); got > espHeldBytes || all > ceiling {
				ht.Fatalf("the session holds %d bytes of at most %d and the hub %d of at most %d", got, espHeldBytes, all, ceiling)
			}
		}
	})
}
