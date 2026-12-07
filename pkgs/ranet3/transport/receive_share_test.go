// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package transport

import (
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"testing"
)

const (
	// espDatagram is the largest ESP datagram a 1500 byte path carries in UDP, 1500 less 20 IPv4 and 8 UDP bytes
	espDatagram = 1472
	// burstSessions is how many sessions the share tests' hubs hold, each with an ESP SPI
	burstSessions = 155
)

// groMessage is one message a receive call hands out, segments datagrams of size bytes to spi in one receive buffer as UDP_GRO coalesces them
type groMessage struct {
	spi      uint32
	segments int
	size     int
}

// groRead is a read of messages messages of segments datagrams each to spi
func groRead(spi uint32, messages, segments int) []groMessage {
	read := make([]groMessage, messages)
	for i := range read {
		read[i] = groMessage{spi: spi, segments: segments, size: espDatagram}
	}
	return read
}

// groReceiver hands out each read sent on reads as one receive call, laying each message into a block of the pool, and an empty read hands out nothing
// it lets go of its hold on the blocks of a read at its next call, as the socket receivers' refill does, and a read past what one call takes goes over the calls after
func groReceiver(reads <-chan []groMessage) receiveFunc {
	type laid struct {
		raw   []byte
		block *rxBlock
	}
	var held []*rxBlock
	var pending []laid
	source := netip.MustParseAddrPort("198.51.100.1:4500")
	return func(pool *blockPool, bufs [][]byte, sizes []int, endpoints []Endpoint, records []receiveRecord, _ *refusals) (int, error) {
		if len(pending) == 0 {
			for _, b := range held {
				b.release()
			}
			held = held[:0]
			read, ok := <-reads
			if !ok {
				return 0, net.ErrClosed
			}
			for _, msg := range read {
				block := pool.get()
				held = append(held, block)
				for s := range msg.segments {
					raw := block.data[s*msg.size : (s+1)*msg.size]
					binary.BigEndian.PutUint32(raw, msg.spi)
					pending = append(pending, laid{raw, block})
				}
			}
		}
		n := min(len(pending), len(bufs))
		for i, d := range pending[:n] {
			bufs[i], sizes[i], endpoints[i], records[i] = d.raw, len(d.raw), nil, receiveRecord{source: source, block: d.block}
		}
		pending = pending[n:]
		return n, nil
	}
}

// groHub is a hub given budget whose receive loops, one for each channel it returns, hand out what the test sends on it, with sessions muxes that each took an ESP SPI, boundSPI plus its index
func groHub(t *testing.T, budget int64, sessions, loops int) (*Hub, []chan<- []groMessage, []*Mux) {
	t.Helper()
	network := NewMemoryNetwork()
	port := network.hold(netip.Addr{})
	channels := make([]chan<- []groMessage, loops)
	receivers := make([]receiveFunc, loops)
	for i := range loops {
		reads := make(chan []groMessage)
		channels[i], receivers[i] = reads, groReceiver(reads)
		t.Cleanup(func() { close(reads) })
	}
	hub := startHub(&memoryBind{network: network, port: port}, receivers, port.port, Runtime{ReceiveBudget: budget})
	t.Cleanup(func() { _ = hub.Close() })
	muxes := make([]*Mux, sessions)
	for i := range muxes {
		muxes[i] = groMux(t, hub, i)
	}
	return hub, channels, muxes
}

// groMux is a mux of hub that took the ESP SPI boundSPI plus i
func groMux(t *testing.T, hub *Hub, i int) *Mux {
	t.Helper()
	m, err := hub.NewMux(net.IPv4(198, 51, 100, byte(i)), 4500)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.RegisterESP(uint32(boundSPI + i)); err != nil {
		t.Fatal(err)
	}
	return m
}

// send hands the receive loop read and returns once the loop has dispatched it
func send(reads chan<- []groMessage, read []groMessage) {
	reads <- read
	reads <- nil
}

// denseRead is a read to the mux of boundSPI plus i of the most buffers GRO filled that one receive call hands out, and denseCharge what such a read charges
func denseRead(i int) []groMessage {
	segments := readBufferSize / espDatagram
	return groRead(uint32(boundSPI+i), espSendBatch/segments, segments)
}

func denseCharge() int64 {
	return int64(batchBytes + espSendBatch/(readBufferSize/espDatagram)*readBufferSize)
}

// fillSession sends the dense read of session i until the hub refuses one, and reports whether it did within what espHeldBytes holds and one more
func fillSession(reads chan<- []groMessage, hub *Hub, i int) bool {
	dropped := hub.Dropped()
	for range espHeldBytes/denseCharge() + 1 {
		send(reads, denseRead(i))
		if hub.Dropped() != dropped {
			return true
		}
	}
	return false
}

// queuedPackets is the datagrams m's queue holds, read without taking a batch
func queuedPackets(m *Mux) int {
	n := 0
	batches := make([]*Received, 0, len(m.espCh))
	for len(m.espCh) > 0 {
		b := <-m.espCh
		batches = append(batches, b)
		n += len(b.packets)
	}
	for _, b := range batches {
		m.espCh <- b
	}
	return n
}

// borrowed sums the storage each of muxes holds past share
func borrowed(muxes []*Mux, share int64) int64 {
	var total int64
	for _, m := range muxes {
		total += max(0, m.espHeld.Load()-share)
	}
	return total
}

// one session flooded on its SPI borrows up to espHeldBytes and no further, the sessions stalled after it borrow while the hub holds at most its budget and then keep to their shares,
// so the hub holds at most its ceiling and at most its budget past the shares, and a session under its share still takes a whole read
// without the borrow limit a flood on one SPI holds the budget, and without the budget's limit the stalled sessions hold the ceiling and starve the rest of their shares
func TestBorrowingKeepsTheBoundAndEveryShare(t *testing.T) {
	const budget = 5 * espHeldBytes / 2
	hub, loops, muxes := groHub(t, budget, burstSessions, 1)
	stalled, victim := muxes[:len(muxes)-1], muxes[len(muxes)-1]
	for i := range stalled {
		if !fillSession(loops[0], hub, i) {
			t.Fatalf("stalled session %d took every read it was sent", i)
		}
	}
	share := hub.share()
	for i, m := range stalled {
		if held := m.espHeld.Load(); held > espHeldBytes {
			t.Fatalf("stalled session %d holds %d bytes, past espHeldBytes", i, held)
		}
	}
	if held := stalled[0].espHeld.Load(); held <= espHeldBytes-denseCharge() {
		t.Fatalf("the flooded session holds %d bytes, want espHeldBytes less at most one read", held)
	}
	if held, lent := hub.held.Load(), borrowed(stalled, share); held > 2*budget || lent > budget {
		t.Fatalf("the hub holds %d bytes of ceiling %d, %d of them borrowed past shares of %d, past budget %d", held, 2*budget, lent, share, budget)
	}
	dropped := hub.Dropped()
	read := denseRead(len(muxes) - 1)
	send(loops[0], read)
	if got, want := queuedPackets(victim), len(read)*read[0].segments; hub.Dropped() != dropped || got != want {
		t.Fatalf("a session under its share took %d of %d datagrams and %d were refused while the others held their shares and what they borrowed", got, want, hub.Dropped()-dropped)
	}
}

// sessions whose reads come in turn borrow what the budget has free, all of it but less than one read, in parts that differ by at most one read
// so none of them takes the budget from the others, and none borrows past it
func TestBorrowersInTurnSplitTheBudget(t *testing.T) {
	const budget, borrowers = 5 * espHeldBytes / 2, 4
	hub, loops, muxes := groHub(t, budget, burstSessions, 1)
	for range espHeldBytes/denseCharge() + 1 {
		for i := range borrowers {
			send(loops[0], denseRead(i))
		}
	}
	least, most := int64(espHeldBytes), int64(0)
	for _, m := range muxes[:borrowers] {
		least, most = min(least, m.espHeld.Load()), max(most, m.espHeld.Load())
	}
	if held := hub.held.Load(); held > budget || held <= budget-denseCharge() {
		t.Fatalf("%d sessions borrowing in turn hold %d bytes, want all of the budget of %d but less than one read", borrowers, held, budget)
	}
	if most-least > denseCharge() {
		t.Fatalf("%d sessions borrowing in turn hold from %d to %d bytes, more than one read of %d apart", borrowers, least, most, denseCharge())
	}
}

// sessions whose reads come on receive loops of their own at once borrow no more than the budget together and none past espHeldBytes, while each keeps its share and all of the budget but less than one read is lent
// and a session under its share then takes a whole read
func TestBorrowersAtOnceKeepTheBound(t *testing.T) {
	const budget, borrowers = 5 * espHeldBytes / 2, 4
	hub, loops, muxes := groHub(t, budget, burstSessions, borrowers)
	var wg sync.WaitGroup
	for i := range borrowers {
		wg.Go(func() {
			for range espHeldBytes/denseCharge() + 1 {
				send(loops[i], denseRead(i))
			}
		})
	}
	wg.Wait()
	share := hub.share()
	for i, m := range muxes[:borrowers] {
		if held := m.espHeld.Load(); held > espHeldBytes || held <= share-denseCharge() {
			t.Fatalf("borrowing session %d holds %d bytes, want at least its share of %d less one read and at most espHeldBytes", i, held, share)
		}
	}
	if held, lent := hub.held.Load(), borrowed(muxes[:borrowers], share); lent > budget || held <= budget-denseCharge() || held > 2*budget {
		t.Fatalf("%d sessions borrowing at once hold %d bytes, %d of them past shares of %d, want at most the budget of %d borrowed and all of it but less than one read lent", borrowers, held, lent, share, budget)
	}
	dropped := hub.Dropped()
	victim := len(muxes) - 1
	read := denseRead(victim)
	send(loops[0], read)
	if got, want := queuedPackets(muxes[victim]), len(read)*read[0].segments; hub.Dropped() != dropped || got != want {
		t.Fatalf("a session under its share took %d of %d datagrams and %d were refused while %d others borrowed", got, want, hub.Dropped()-dropped, borrowers)
	}
}

// sessions that borrowed the budget and filled their shares, joined by more whose shares the fall leaves under them, hold all of the hub's ceiling but less than one read and never past it
// the shares of the sessions that came first fell under what they hold, so only the ceiling stops the sessions that joined
func TestCeilingBoundsBorrowedStorageAndFallenShares(t *testing.T) {
	const budget, first, joined = 2 * espHeldBytes, 4, 8
	hub, loops, muxes := groHub(t, budget, first, 1)
	for i := range muxes {
		fillSession(loops[0], hub, i)
	}
	for i := first; i < first+joined; i++ {
		groMux(t, hub, i)
	}
	for i := first; i < first+joined; i++ {
		fillSession(loops[0], hub, i)
	}
	if held := hub.held.Load(); held > 2*budget || held <= 2*budget-denseCharge() {
		t.Fatalf("the hub holds %d bytes, want all of its ceiling of %d but less than one read", held, 2*budget)
	}
}

// a session's close gives back at once what it held, what it borrowed past its share among it, and a session the budget stopped then borrows what came back
func TestClosedBorrowerGivesBackWhatItBorrowed(t *testing.T) {
	const budget = 5 * espHeldBytes / 2
	hub, loops, muxes := groHub(t, budget, burstSessions, 1)
	for i := range 3 {
		fillSession(loops[0], hub, i)
	}
	closing, stopped := muxes[0], muxes[2]
	gave, before := closing.espHeld.Load(), hub.held.Load()
	if gave <= hub.share() {
		t.Fatalf("the first session holds %d bytes, want past its share of %d", gave, hub.share())
	}
	if err := closing.Close(); err != nil {
		t.Fatal(err)
	}
	if held, now := closing.espHeld.Load(), hub.held.Load(); held != 0 || now != before-gave {
		t.Fatalf("once the session holding %d bytes closed it holds %d and the hub %d, want 0 and %d", gave, held, now, before-gave)
	}
	dropped, queued := hub.Dropped(), len(stopped.espCh)
	send(loops[0], denseRead(2))
	if hub.Dropped() != dropped || len(stopped.espCh) != queued+1 {
		t.Fatalf("the session the budget stopped was refused %d datagrams of what the closed one gave back", hub.Dropped()-dropped)
	}
}
