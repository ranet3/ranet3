// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package transport

import (
	"fmt"
	"strings"
	"testing"
)

// lone is a read's datagram of size bytes to the mux of boundSPI plus i, alone in its receive buffer, which goes into a copy of copySize(size) bytes
func lone(i, size int) groMessage {
	return groMessage{spi: uint32(boundSPI + i), segments: 1, size: size}
}

// whole is a read's receive buffer to the mux of boundSPI plus i that GRO filled with two datagrams, which the mux is charged whole
func whole(i int) groMessage {
	return groMessage{spi: uint32(boundSPI + i), segments: 2, size: espDatagram}
}

// leave sends m, the mux of boundSPI plus i, reads of one whole buffer for as long as it takes one and then reads of one copy of the smallest class, until the room it has left is under hi,
// and fails the test if it refused any of them or if the room it has left is under lo
func leave(t *testing.T, reads chan<- []groMessage, hub *Hub, m *Mux, i, lo, hi int) {
	t.Helper()
	if hi-lo < batchBytes+smallestCopy {
		t.Fatalf("the room asked of session %d, from %d to under %d, is narrower than the read of one copy that steps it", i, lo, hi)
	}
	dropped := droppedTotal(hub)
	for buffer := batchBytes + readBufferSize; hub.room(m.standing(), true) >= buffer && hub.room(m.standing(), false)-buffer >= hi; {
		send(reads, []groMessage{whole(i)})
	}
	for hub.room(m.standing(), false) >= hi {
		send(reads, []groMessage{lone(i, smallestCopy)})
	}
	if got := droppedTotal(hub); got != dropped {
		t.Fatalf("filling session %d dropped %d datagrams, want none", i, got-dropped)
	}
	if room := hub.room(m.standing(), false); room < lo {
		t.Fatalf("session %d has %d bytes of room left, want from %d to under %d", i, room, lo, hi)
	}
}

// reported says whether one line of logs carries each of parts
func reported(logs string, parts ...string) bool {
	for line := range strings.Lines(logs) {
		all := true
		for _, p := range parts {
			all = all && strings.Contains(line, p)
		}
		if all {
			return true
		}
	}
	return false
}

// a mux takes each datagram of a read that fits the room it has left, also after a receive buffer of the read that the room refused, and reports each buffer it refused once
// the mux's room fits a copy of the smallest class and no whole buffer, and it is read whole buffers around a lone datagram of that class
// it refuses the buffers' datagrams and takes the lone one, and its report counts the datagrams and the buffers it refused, on both sides of the datagram it took
func TestReadTakesADatagramThatFitsAfterABufferItRefused(t *testing.T) {
	for _, read := range [][]groMessage{
		{whole(0), lone(0, smallestCopy)},
		{whole(0), lone(0, smallestCopy), whole(0)},
	} {
		buffers := len(read) - 1
		t.Run(fmt.Sprintf("%d buffers", buffers), func(t *testing.T) {
			logs := captureTransportLogs(t)
			hub, loops, muxes := groHub(t, 0, 1, 1)
			leave(t, loops[0], hub, muxes[0], 0, batchBytes+smallestCopy, batchBytes+readBufferSize)
			dropped, queued := droppedTotal(hub), queuedPackets(muxes[0])
			send(loops[0], read)
			refused := buffers * whole(0).segments
			if got, took := droppedTotal(hub)-dropped, queuedPackets(muxes[0])-queued; got != uint64(refused) || took != 1 {
				t.Fatalf("the read dropped %d datagrams and the mux took %d, want the buffers' %d dropped and the lone one taken", got, took, refused)
			}
			if counts := fmt.Sprintf("datagrams=%d buffers=%d", refused, buffers); !reported(logs.String(), counts) {
				t.Fatalf("no line carries %q:\n%s", counts, logs.String())
			}
		})
	}
}

// a mux that refused a datagram of a read works its room out again once another mux took a datagram of the read, whose charge the hub holds beside its own
// mux 0 borrows past its share, so its room is the hub's budget less what the hub holds, and it is read a copy of the largest class, a whole buffer, a datagram of mux 1 and another copy of the largest class
// the room fits both copies beside what the hub held before the read and not beside mux 1's charge as well, so mux 0 takes the first copy and refuses the buffer and the second copy, and mux 1 takes its datagram
// a second copy taken on the room as it stood before mux 1's datagram would leave mux 0's batch past the bound, which refuses it whole at dispatch, the first copy with it
func TestRefusingMuxWorksItsRoomOutAgainAfterAnotherTookADatagram(t *testing.T) {
	hub, loops, muxes := groHub(t, espHeldBytes/4, 2, 1)
	other := batchBytes + smallestCopy
	leave(t, loops[0], hub, muxes[0], 0, batchBytes+2*largestCopy, batchBytes+2*largestCopy+other)
	if held, share := muxes[0].espHeld.Load(), hub.share(); held <= share {
		t.Fatalf("mux 0 holds %d bytes, want it borrowing past its share of %d", held, share)
	}
	dropped, took0, took1 := droppedTotal(hub), queuedPackets(muxes[0]), queuedPackets(muxes[1])
	send(loops[0], []groMessage{lone(0, largestCopy), whole(0), lone(1, smallestCopy), lone(0, largestCopy)})
	got, got0, got1 := droppedTotal(hub)-dropped, queuedPackets(muxes[0])-took0, queuedPackets(muxes[1])-took1
	if want := uint64(whole(0).segments) + 1; got != want || got0 != 1 || got1 != 1 {
		t.Fatalf("the read dropped %d datagrams, mux 0 took %d and mux 1 %d, want %d dropped, the first copy taken by mux 0 and mux 1's datagram by mux 1", got, got0, got1, want)
	}
}

// the room a mux works out after a datagram of a read it refused counts the read's other muxes' charge once, beside the standing the refusal was judged at
// mux 0 borrows past its share and is read, after a copy of the largest class to mux 1, a whole buffer it refuses, then a datagram of the smallest class to mux 1 and one to itself
// the room fits mux 0's datagram beside both of mux 1's and not with mux 1's first copy counted twice, so mux 0 takes it and mux 1 takes both
// mux 0's report names the hub's storage as what it held before the read and mux 1's first copy, the read's other chain when mux 0 refused the buffer
func TestRoomAfterARefusalCountsTheOtherMuxesOnce(t *testing.T) {
	logs := captureTransportLogs(t)
	hub, loops, muxes := groHub(t, espHeldBytes/4, 2, 1)
	others, own := batchBytes+largestCopy+smallestCopy, batchBytes+smallestCopy
	leave(t, loops[0], hub, muxes[0], 0, others+own, others+own+batchBytes+smallestCopy)
	if held, share := muxes[0].espHeld.Load(), hub.share(); held <= share {
		t.Fatalf("mux 0 holds %d bytes, want it borrowing past its share of %d", held, share)
	}
	at := muxes[0].standing()
	dropped, took0, took1 := droppedTotal(hub), queuedPackets(muxes[0]), queuedPackets(muxes[1])
	send(loops[0], []groMessage{lone(1, largestCopy), whole(0), lone(1, smallestCopy), lone(0, smallestCopy)})
	got, got0, got1 := droppedTotal(hub)-dropped, queuedPackets(muxes[0])-took0, queuedPackets(muxes[1])-took1
	if want := uint64(whole(0).segments); got != want || got0 != 1 || got1 != 2 {
		t.Fatalf("the read dropped %d datagrams, mux 0 took %d and mux 1 %d, want the buffer's %d dropped, mux 0's datagram taken and both of mux 1's", got, got0, got1, want)
	}
	fields := fmt.Sprintf("peer=%s socket=shared held=%d share=%d hub_held=%d", muxes[0].peer(), at.held, at.share, at.hubHeld+int64(batchBytes+largestCopy))
	counts := fmt.Sprintf("datagrams=%d buffers=1", whole(0).segments)
	if !reported(logs.String(), fields, counts) {
		t.Fatalf("no line carries %q and %q:\n%s", fields, counts, logs.String())
	}
}

// a read whose refused datagrams are not the last of the read for its mux is reported by the last datagram refused, not by the datagram taken after it
// the mux's room fits a copy and no whole buffer, and it is read a buffer of two datagrams and then a datagram alone in its buffer
// it refuses the buffer's two and takes the lone one, and its report names the SPI and sequence number of the buffer's second
func TestDropReportNamesTheLastDatagramRefusedBeforeOneTaken(t *testing.T) {
	logs := captureTransportLogs(t)
	h, m := dropHub()
	taken := espTo(0, 9)
	m.espHeld.Store(espHeldBytes - int64(batchBytes+copySize(len(taken))))
	var blocks []*rxBlock
	h.receiveLoop(socketShared, laidRead([][]byte{espTo(0, 5), espTo(0, 6), taken}, 2, &blocks), func(error) {})
	if got := droppedTotal(h); got != 2 {
		t.Fatalf("the hub dropped %d of the read's 3 datagrams, want the buffer's 2", got)
	}
	batch := queued(t, m)
	if got := batch.Packets(); len(got) != 1 || string(got[0]) != string(taken) {
		t.Fatalf("the mux took %x, want the lone datagram %x alone", got, taken)
	}
	batch.Release()
	if counts, header := " datagrams=2 buffers=1 ", " spi=00000001 seq=6\n"; !reported(logs.String(), counts, header) {
		t.Fatalf("no line carries %q and %q:\n%s", counts, header, logs.String())
	}
}
