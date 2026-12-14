// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package transport

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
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
// it lets go of its hold on the blocks of a read at its next call, as the socket receivers' refill does, and a read past what one call takes goes over the calls after, each message whole in one call as walk hands it out
func groReceiver(reads <-chan []groMessage) receiveFunc {
	type laid struct {
		raw   []byte
		block *rxBlock
	}
	var held []*rxBlock
	var pending [][]laid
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
				var message []laid
				for s := range msg.segments {
					raw := block.data[s*msg.size : (s+1)*msg.size]
					binary.BigEndian.PutUint32(raw, msg.spi)
					message = append(message, laid{raw, block})
				}
				pending = append(pending, message)
			}
		}
		n := 0
		for len(pending) != 0 && (n == 0 || n+len(pending[0]) <= len(bufs)) {
			for _, d := range pending[0] {
				bufs[n], sizes[n], endpoints[n], records[n] = d.raw, len(d.raw), nil, receiveRecord{source: source, block: d.block}
				n++
			}
			pending = pending[1:]
		}
		return n, nil
	}
}

// groHub is openGroHub's hub, closed once the test is over
func groHub(t testing.TB, budget int64, sessions, loops int) (*Hub, []chan<- []groMessage, []*Mux) {
	t.Helper()
	hub, reads, muxes, done := openGroHub(t, budget, sessions, loops)
	t.Cleanup(done)
	return hub, reads, muxes
}

// openGroHub is a hub given budget whose receive loops, one for each channel it returns, hand out what the test sends on it, with sessions muxes that each took an ESP SPI, boundSPI plus its index
// done closes the hub and its channels, which a property calls at the end of each case, since a cleanup would keep the buffers of every case until the last is over
func openGroHub(t testing.TB, budget int64, sessions, loops int) (hub *Hub, reads []chan<- []groMessage, muxes []*Mux, done func()) {
	t.Helper()
	network := NewMemoryNetwork()
	port := network.hold(netip.Addr{})
	reads = make([]chan<- []groMessage, loops)
	receivers := make([]receiveFunc, loops)
	for i := range loops {
		read := make(chan []groMessage)
		reads[i], receivers[i] = read, groReceiver(read)
	}
	hub = startHub(&memoryBind{network: network, port: port}, receivers, port.port, Runtime{ReceiveBudget: budget})
	for i := range sessions {
		muxes = append(muxes, groMux(t, hub, i))
	}
	return hub, reads, muxes, func() {
		_ = hub.Close()
		for _, read := range reads {
			close(read)
		}
	}
}

// groMux is a mux of hub that took the ESP SPI boundSPI plus i
func groMux(t testing.TB, hub *Hub, i int) *Mux {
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
	dropped := droppedTotal(hub)
	for range espHeldBytes/denseCharge() + 1 {
		send(reads, denseRead(i))
		if droppedTotal(hub) != dropped {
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
	if d := hub.Dropped(); d.BorrowLimit == 0 || d.SessionShare == 0 || d.HubCeiling != 0 || d.QueueFull != 0 {
		t.Fatalf("the hub dropped %+v, want the flooded sessions at the borrow limit, the others at their shares and nothing at the ceiling or a full queue", d)
	}
	dropped := droppedTotal(hub)
	read := denseRead(len(muxes) - 1)
	send(loops[0], read)
	if got, want := queuedPackets(victim), len(read)*read[0].segments; droppedTotal(hub) != dropped || got != want {
		t.Fatalf("a session under its share took %d of %d datagrams and %d were refused while the others held their shares and what they borrowed", got, want, droppedTotal(hub)-dropped)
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
	dropped := droppedTotal(hub)
	victim := len(muxes) - 1
	read := denseRead(victim)
	send(loops[0], read)
	if got, want := queuedPackets(muxes[victim]), len(read)*read[0].segments; droppedTotal(hub) != dropped || got != want {
		t.Fatalf("a session under its share took %d of %d datagrams and %d were refused while %d others borrowed", got, want, droppedTotal(hub)-dropped, borrowers)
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
	if d := hub.Dropped(); d.HubCeiling == 0 {
		t.Fatalf("the hub dropped %+v, nothing at its ceiling", d)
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
	dropped, queued := droppedTotal(hub), len(stopped.espCh)
	send(loops[0], denseRead(2))
	if droppedTotal(hub) != dropped || len(stopped.espCh) != queued+1 {
		t.Fatalf("the session the budget stopped was refused %d datagrams of what the closed one gave back", droppedTotal(hub)-dropped)
	}
}

// the room a read gives a mux takes a charge exactly where the check before a batch takes its blocks and the dispatch take it, and the two name the same cause where they refuse it
// the room for a charge that ends in a whole receive buffer takes none the dispatch then refuses, and takes what refuses lets through as such a charge
// over the boundaries the bound branches on: a share at espHeldBytes, under it and at its least, a mux and a hub at and past the share, espHeldBytes, the budget and the ceiling
func TestRoomAgreesWithTheChecks(t *testing.T) {
	const budget = 4 * espHeldBytes
	var pool blockPool
	for _, receiving := range []int64{1, 8, 4 * budget / (readBufferSize + int64(batchBytes))} {
		h := &Hub{budget: budget, muxes: make(map[*Mux]struct{})}
		h.receiving.Store(receiving)
		m := &Mux{hub: h, espCh: make(chan *Received, espChanSize), done: make(chan struct{})}
		share := h.share()
		for _, held := range []int64{0, share - 1, share, share + 1, espHeldBytes - 1, espHeldBytes} {
			for _, hubHeld := range []int64{0, budget - 1, budget, budget + 1, 2*budget - 1, 2 * budget} {
				for _, charge := range []int64{1, readBufferSize, share - held, share - held + 1, espHeldBytes - held, budget - hubHeld, 2*budget - hubHeld, 2*budget - hubHeld + 1} {
					if charge <= 0 {
						continue
					}
					m.espHeld.Store(held)
					h.held.Store(hubHeld)
					at := m.standing()
					fits := charge <= int64(h.room(at, false))
					cause, refused := h.refuses(at, charge, false)
					if wholeFits, wholeCause, wholeRefused := wholeRoomOf(h, at, charge); wholeFits == wholeRefused || wholeFits && !fits {
						t.Fatalf("a mux holding %d of share %d on a hub holding %d of budget %d: a charge of %d that ends in a whole buffer fits its room %t, refuses says %t for %s, and the plain room takes it %t",
							held, share, hubHeld, budget, charge, wholeFits, wholeRefused, dropCauses[wholeCause], fits)
					}
					early, before := m.hasRoomForESP(int(charge))
					late, taken := m.dispatchESP(&Received{pool: &pool, charge: int(charge)})
					if taken {
						(<-m.espCh).Release()
					}
					if fits == refused || before != fits || taken != fits || (!fits && (early != cause || late != cause)) {
						t.Fatalf("a mux holding %d of share %d on a hub holding %d of budget %d: a charge of %d fits its room %t, refuses says %t for %s, the check before the blocks %t for %s, the dispatch %t for %s",
							held, share, hubHeld, budget, charge, fits, refused, dropCauses[cause], before, dropCauses[early], taken, dropCauses[late])
					}
				}
			}
		}
	}
}

// a session's receive storage filled with whole receive buffers, whatever number of them its reads held, still takes as many datagrams read alone as copyRoom holds, each the size a Hello or a path MTU probe arrives in
// at the most one session holds, at its share while the hub lends nothing, and under its share on a hub other sessions filled to its ceiling
// so a peer's Hellos are heard while its own flood fills what its session may hold, and a session within its share hears them while other sessions' floods fill the hub
func TestWholeBuffersLeaveRoomForLoneDatagrams(t *testing.T) {
	const hello = 120
	lones := func(t *testing.T, reads chan<- []groMessage, hub *Hub, m *Mux, i int, where string) {
		t.Helper()
		dropped, queued := droppedTotal(hub), queuedPackets(m)
		for range loneCopies {
			send(reads, []groMessage{lone(i, hello)})
		}
		if got, refused := queuedPackets(m)-queued, droppedTotal(hub)-dropped; got != loneCopies || refused != 0 {
			t.Errorf("%s: the session took %d of %d datagrams read alone and the hub dropped %d, with room for %d bytes left after them", where, got, loneCopies, refused, hub.room(m.standing(), false))
		}
	}
	// flood sends session i reads of buffers whole buffers until the hub refuses one
	flood := func(t *testing.T, reads chan<- []groMessage, hub *Hub, i, buffers int) {
		t.Helper()
		for dropped := droppedTotal(hub); droppedTotal(hub) == dropped; {
			send(reads, groRead(uint32(boundSPI+i), buffers, 2))
		}
	}
	for buffers := 1; buffers <= 8; buffers++ {
		t.Run(fmt.Sprintf("reads of %d buffers", buffers), func(t *testing.T) {
			hub, loops, muxes := groHub(t, receiveHeldBytes, 1, 1)
			flood(t, loops[0], hub, 0, buffers)
			lones(t, loops[0], hub, muxes[0], 0, "a session at the most one holds")

			const budget, first, joined = 2 * espHeldBytes, 4, 8
			hub, loops, muxes = groHub(t, budget, first, 1)
			for i := range muxes {
				flood(t, loops[0], hub, i, buffers)
			}
			lones(t, loops[0], hub, muxes[first-1], first-1, "a session at its share on a hub at its budget")
			// the shares of the sessions that came first fall under what they hold, so those that join fill the hub to its ceiling
			for i := first; i < first+joined; i++ {
				muxes = append(muxes, groMux(t, hub, i))
			}
			for i := first; i < first+joined-1; i++ {
				flood(t, loops[0], hub, i, buffers)
			}
			if hub.Dropped().HubCeiling == 0 {
				t.Fatalf("the hub dropped %+v, nothing at its ceiling", hub.Dropped())
			}
			quiet := first + joined - 1
			lones(t, loops[0], hub, muxes[quiet], quiet, "a session that holds nothing on a hub at its ceiling")
		})
	}
}

// a session past its share whose whole receive buffers the hub's budget stopped, whatever was left of the budget before them, still takes as many datagrams read alone as copyRoom holds
// each room left is some buffers with a batch of their own and less than copyRoom past them, so buffers that filled the budget would leave too little
func TestBudgetLeavesRoomForLoneDatagrams(t *testing.T) {
	for _, past := range []int64{0, 1, int64(batchBytes + smallestCopy), copyRoom - 1} {
		hub, loops, muxes := nearBudget(t, 3*leastShare+past)
		const borrower = 3
		for hub.Dropped().SessionShare == 0 {
			send(loops[0], []groMessage{whole(borrower)})
		}
		if held, share := muxes[borrower].espHeld.Load(), hub.share(); held != share+2*leastShare {
			t.Errorf("with %d bytes of the budget past 3 buffers: the session at its share of %d borrowed %d bytes, want two buffers, %d", past, share, held-share, 2*leastShare)
		}
		dropped, queued := droppedTotal(hub), queuedPackets(muxes[borrower])
		for range loneCopies {
			send(loops[0], []groMessage{lone(borrower, 120)})
		}
		if got, refused := queuedPackets(muxes[borrower])-queued, droppedTotal(hub)-dropped; got != loneCopies || refused != 0 {
			t.Errorf("with %d bytes of the budget past 3 buffers: the session took %d of %d datagrams read alone and the hub dropped %d", past, got, loneCopies, refused)
		}
		if held := hub.held.Load(); held > hub.receiveBudget() {
			t.Errorf("with %d bytes of the budget past 3 buffers: the hub holds %d bytes, past its budget of %d", past, held, hub.receiveBudget())
		}
	}
}

// a session that holds nothing takes a whole receive buffer however many sessions share the budget, also where its share is the least one, one buffer and its batch, and keeps nothing for copies
// from a share of one copyRoom more than the least on, it takes one and leaves copyRoom of the share free, and between the two what lies past the buffer
// a hub that holds nothing does the same of its ceiling, from one that holds one buffer and its batch on, however small the budget it was given, and takes no buffer past a smaller one
func TestEveryShareTakesOneWholeBuffer(t *testing.T) {
	for _, past := range []int64{-2, 0, 2, copyRoom - 2, copyRoom, copyRoom + 2} {
		h := &Hub{budget: (leastShare + past) / 2}
		at := standing{share: h.share()}
		if room := int64(h.room(at, true)); room != leastShare+min(past, 0) {
			t.Errorf("a hub of ceiling %d that holds nothing has room for %d bytes that end in a whole buffer, want one buffer and its batch, %d, or the ceiling where that is less", h.ceiling(), room, leastShare)
		}
		// another session's copies find what the first one's buffer left of the ceiling
		if room := int64(h.room(standing{hubHeld: leastShare, share: at.share}, false)); room != past {
			t.Errorf("a hub of ceiling %d that holds one buffer has room for %d bytes of copies, want %d", h.ceiling(), room, past)
		}
	}
	for _, c := range []struct{ past, left int64 }{{0, 0}, {1, 1}, {copyRoom - 1, copyRoom - 1}, {copyRoom, copyRoom}, {copyRoom + 1, copyRoom + 1}} {
		share := leastShare + c.past
		// a hub that lends nothing, since it holds its budget, and whose ceiling is far
		const sessions = 1 << 10
		h := &Hub{budget: share * sessions}
		h.receiving.Store(sessions)
		if got := h.share(); got != share {
			t.Fatalf("%d sessions sharing %d bytes have a share of %d, want %d", sessions, h.budget, got, share)
		}
		at := standing{hubHeld: h.budget, share: share}
		if room := int64(h.room(at, true)); room != leastShare+max(0, c.past-copyRoom) {
			t.Errorf("a session holding nothing of a share of %d has room for %d bytes that end in a whole buffer, want one buffer and its batch, %d, and what lies past %d of it", share, room, leastShare, copyRoom)
		}
		at.held, at.hubHeld = leastShare, at.hubHeld+leastShare
		if room := int64(h.room(at, false)); room != c.left {
			t.Errorf("a session holding one buffer of a share of %d has room for %d bytes of copies, want %d", share, room, c.left)
		}
	}
}

// two receive loops that take a whole receive buffer for one session at the same moment each find it fits beside copyRoom, and the dispatches that follow may leave less of that room than either saw
// the first is taken whatever the second does, the second only where it still fits, and neither the session's bound nor the hub's is ever passed
func TestLoopsAtOnceMayUseTheRoomForCopiesAndNeverPassTheBound(t *testing.T) {
	const budget = 2 * espHeldBytes
	var pool blockPool
	used := false
	for _, full := range []string{"session", "hub"} {
		for _, room := range []int64{leastShare + copyRoom, leastShare + copyRoom + 1, 2*leastShare - 1, 2 * leastShare, 2*leastShare + 1, 2*leastShare + copyRoom - 1, 2*leastShare + copyRoom} {
			h := &Hub{budget: budget, muxes: make(map[*Mux]struct{})}
			h.receiving.Store(1)
			m := &Mux{hub: h, espCh: make(chan *Received, espChanSize), done: make(chan struct{})}
			if full == "session" {
				m.espHeld.Store(espHeldBytes - room)
				h.held.Store(espHeldBytes - room)
			} else {
				h.held.Store(h.ceiling() - room)
			}
			// each loop judges its buffer by the standing both read before either dispatched
			if fits := int64(h.room(m.standing(), true)); fits < leastShare {
				t.Fatalf("%s with room for %d bytes: a loop finds room for %d of them to end in a whole buffer, want one buffer", full, room, fits)
			}
			_, first := m.dispatchESP(&Received{pool: &pool, charge: int(leastShare)})
			_, second := m.dispatchESP(&Received{pool: &pool, charge: int(leastShare)})
			if !first || second != (room >= 2*leastShare) {
				t.Errorf("%s with room for %d bytes: the first buffer was taken %t and the second %t, want the second where both fit", full, room, first, second)
			}
			left := int64(h.room(m.standing(), false))
			if held, all := m.espHeld.Load(), h.held.Load(); held > espHeldBytes || all > h.ceiling() || left < 0 {
				t.Errorf("%s with room for %d bytes: the session holds %d of %d, the hub %d of %d and %d bytes are left", full, room, held, espHeldBytes, all, h.ceiling(), left)
			}
			used = used || second && left < copyRoom
		}
	}
	if !used {
		t.Error("no case left less than copyRoom, so the test shows nothing of two loops at once")
	}
	// and with the loops truly at once, flooding one session until each was refused
	hub, loops, muxes := groHub(t, budget, 1, 2)
	var wg sync.WaitGroup
	for _, reads := range loops {
		wg.Go(func() {
			for range 2 * espHeldBytes / leastShare {
				send(reads, []groMessage{whole(0)})
			}
		})
	}
	wg.Wait()
	if held, peak := muxes[0].espHeld.Load(), hub.heldPeak.Load(); held > espHeldBytes || peak > espHeldBytes || held <= espHeldBytes-leastShare-copyRoom {
		t.Errorf("two loops flooding one session left it holding %d bytes, at most %d at once, want at most %d and all of it but one buffer and the room for copies", held, peak, espHeldBytes)
	}
}

// wholeRoomOf says whether the room at at takes charge as one that ends in a whole receive buffer, and what refuses says of it
func wholeRoomOf(h *Hub, at standing, charge int64) (fits bool, cause dropCause, refused bool) {
	cause, refused = h.refuses(at, charge, true)
	return charge <= int64(h.room(at, true)), cause, refused
}

// each check names the cause it refuses for, the same before a batch takes its blocks and at its dispatch
func TestEachCheckNamesItsCause(t *testing.T) {
	const budget = 4 * espHeldBytes
	var pool blockPool
	for _, c := range []struct {
		name          string
		receiving     int64
		held, hubHeld int64
		full, closed  bool
		early, late   dropCause
	}{
		{"a session within its share past the ceiling", 8, 0, 2 * budget, false, false, dropHubCeiling, dropHubCeiling},
		{"a session at its share on a hub past its budget", 8, budget / 8, budget, false, false, dropSessionShare, dropSessionShare},
		{"a session at espHeldBytes", 8, espHeldBytes, 0, false, false, dropBorrowLimit, dropBorrowLimit},
		{"a session whose share is espHeldBytes at it", 1, espHeldBytes, 0, false, false, dropBorrowLimit, dropBorrowLimit},
		{"a full queue", 8, 0, 0, true, false, dropQueueFull, dropQueueFull},
		{"a closed session", 8, 0, 0, false, true, dropHubCeiling, dropClosed},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := &Hub{budget: budget, muxes: make(map[*Mux]struct{})}
			h.receiving.Store(c.receiving)
			size := espChanSize
			if c.full {
				size = 0
			}
			m := &Mux{hub: h, espCh: make(chan *Received, size), done: make(chan struct{})}
			m.espHeld.Store(c.held)
			h.held.Store(c.hubHeld)
			m.closed.Store(c.closed)
			early, before := m.hasRoomForESP(1)
			late, taken := m.dispatchESP(&Received{pool: &pool, charge: 1})
			if taken || (!c.closed && before) || (!c.closed && early != c.early) || late != c.late {
				t.Fatalf("the check before the blocks took it %t, refusing for %s, and the dispatch %t, refusing for %s, want %s and %s", before, dropCauses[early], taken, dropCauses[late], dropCauses[c.early], dropCauses[c.late])
			}
		})
	}
}

// a read a session takes only part of is reported by the cause that refused the rest, the datagrams refused, the receive buffers among theirs, the charge the check was asked to take and the room it wanted left beside it, on the socket it came from
func TestDropReportNamesWhatTheReadRefused(t *testing.T) {
	logs := captureTransportLogs(t)
	const budget = 5 * espHeldBytes / 2
	hub, loops, muxes := groHub(t, budget, burstSessions, 1)
	for i := range 3 {
		fillSession(loops[0], hub, i)
	}
	if hub.held.Load() <= budget-denseCharge() {
		t.Fatalf("three sessions borrowing hold %d bytes, short of the budget of %d", hub.held.Load(), budget)
	}
	share := hub.share()
	// the buffers that fit the share less what they leave for copies, each charged whole, then the first buffer past it
	fit := (share - copyRoom - int64(batchBytes)) / readBufferSize
	asked := int64(batchBytes) + (fit+1)*readBufferSize
	before := hub.Dropped().SessionShare
	hub.reported[dropSessionShare].Store(-int64(dropReportInterval))
	const messages, segments = espSendBatch / 2, 2
	send(loops[0], groRead(boundSPI+3, messages, segments))
	refused := (messages - fit) * segments
	if got := hub.Dropped().SessionShare - before; int64(got) != refused || int64(queuedPackets(muxes[3])) != fit*segments {
		t.Fatalf("a session of share %d took %d datagrams and %d were dropped at its share, want %d and %d", share, queuedPackets(muxes[3]), got, fit*segments, refused)
	}
	fields := fmt.Sprintf("cause=session_share peer=198.51.100.3:4500 socket=shared held=0 share=%d", share)
	counts := fmt.Sprintf("budget=%d ceiling=%d datagrams=%d buffers=%d charge=%d kept=%d", budget, 2*budget, refused, messages-fit, asked, copyRoom)
	if !strings.Contains(logs.String(), fields) || !strings.Contains(logs.String(), counts) {
		t.Fatalf("no line carries %q and %q:\n%s", fields, counts, logs.String())
	}
}

// a hub reports the storage its sessions hold now and the most they held at once, a release lowering only the first, beside the budget, the ceiling and the sessions that share it
func TestReceiveStorageCountsWhatIsHeldAndItsPeak(t *testing.T) {
	const budget = 5 * espHeldBytes / 2
	hub, loops, muxes := groHub(t, budget, burstSessions, 1)
	for i := range 2 {
		fillSession(loops[0], hub, i)
	}
	var held int64
	for _, m := range muxes {
		held += m.espHeld.Load()
	}
	if got := hub.ReceiveStorage(); got != (ReceiveStorage{Held: held, HeldPeak: held, Budget: budget, Ceiling: 2 * budget, Sessions: burstSessions}) {
		t.Fatalf("a hub whose sessions hold %d bytes reports %+v", held, got)
	}
	gave := muxes[0].espHeld.Load()
	if err := muxes[0].Close(); err != nil {
		t.Fatal(err)
	}
	if got := hub.ReceiveStorage(); got != (ReceiveStorage{Held: held - gave, HeldPeak: held, Budget: budget, Ceiling: 2 * budget, Sessions: burstSessions - 1}) {
		t.Fatalf("once a session holding %d of %d bytes closed the hub reports %+v", gave, held, got)
	}
}

// shortRead is a read to the mux of boundSPI plus i of datagrams of 4 bytes, the SPI alone, which demultiplexing takes before any check of an ESP header
// coalesced lays them 2 to a receive buffer, so each 8 bytes charge a whole buffer, and otherwise 1 to a buffer, so each charges a copy of the least size
func shortRead(i int, coalesced bool) []groMessage {
	segments := 1
	if coalesced {
		segments = 2
	}
	read := make([]groMessage, espSendBatch/segments)
	for k := range read {
		read[k] = groMessage{spi: uint32(boundSPI + i), segments: segments, size: 4}
	}
	return read
}

// a sender who knows the SPIs of sessions and sends them datagrams of 4 bytes, each charged a whole receive buffer where 2 share one and a copy where 1 has one to itself,
// takes no session past espHeldBytes and the sessions it floods together no further past their shares than the budget, while each keeps its share and a session under its share still takes a whole read
func TestShortDatagramsOnKnownSPIsHoldAtMostTheBorrowLimit(t *testing.T) {
	const budget = 5 * espHeldBytes / 2
	const flooded = 4
	for _, c := range []struct {
		name      string
		coalesced bool
	}{{"two to a buffer", true}, {"one to a buffer", false}} {
		t.Run(c.name, func(t *testing.T) {
			hub, loops, muxes := groHub(t, budget, burstSessions, 1)
			share := hub.share()
			// the least a read of short datagrams charges, so a session at espHeldBytes refuses one within as many reads and one more
			least := int64(batchBytes + espSendBatch*smallestCopy)
			if c.coalesced {
				least = int64(batchBytes + espSendBatch/2*readBufferSize)
			}
			for pass := range 2 {
				for i := range flooded {
					dropped := droppedTotal(hub)
					for range espHeldBytes/least + 1 {
						send(loops[0], shortRead(i, c.coalesced))
						if droppedTotal(hub) != dropped {
							break
						}
					}
					if droppedTotal(hub) == dropped {
						t.Fatalf("pass %d: session %d took every short read the bound should refuse, holding %d bytes", pass, i, muxes[i].espHeld.Load())
					}
				}
			}
			for i, m := range muxes[:flooded] {
				if held := m.espHeld.Load(); held > espHeldBytes || held < share-least {
					t.Fatalf("flooded session %d holds %d bytes, want at least its share of %d less one read and at most espHeldBytes", i, held, share)
				}
			}
			if held, lent := hub.held.Load(), borrowed(muxes[:flooded], share); held > 2*budget || lent > budget || lent <= budget-flooded*share-least {
				t.Fatalf("the flooded sessions hold %d bytes of ceiling %d, %d of them past shares of %d, want all of the budget of %d lent but less than one read and no more", held, 2*budget, lent, share, budget)
			}
			if d := hub.Dropped(); d.BorrowLimit == 0 || d.SessionShare == 0 || d.HubCeiling != 0 || d.QueueFull != 0 {
				t.Fatalf("the hub dropped %+v, want the first flooded sessions at the borrow limit, the last at its share and nothing at the ceiling or a full queue", d)
			}
			dropped := droppedTotal(hub)
			victim := muxes[flooded]
			send(loops[0], denseRead(flooded))
			if got, want := queuedPackets(victim), espSendBatch/(readBufferSize/espDatagram)*(readBufferSize/espDatagram); got != want || droppedTotal(hub) != dropped {
				t.Fatalf("a session under its share took %d of %d datagrams and %d were dropped while %d sessions held what short datagrams took", got, want, droppedTotal(hub)-dropped, flooded)
			}
		})
	}
}

// nearBudget is a hub of budget 5 * espHeldBytes / 2 holding all of it but free, sessions 3 and 4 at their shares, so both borrow, and sessions 0, 1 and 2 the rest
func nearBudget(t *testing.T, free int64) (*Hub, []chan<- []groMessage, []*Mux) {
	t.Helper()
	const budget = 5 * espHeldBytes / 2
	hub, loops, muxes := groHub(t, budget, burstSessions, 1)
	share := hub.share()
	for _, c := range []struct {
		mux    int
		charge int64
	}{{3, share}, {4, share}, {0, espHeldBytes}, {1, espHeldBytes}, {2, budget - free - 2*share - 2*espHeldBytes}} {
		if !dispatched(muxes[c.mux], &Received{pool: &hub.pool, charge: int(c.charge)}) {
			t.Fatalf("session %d was refused a charge of %d setting the hub up", c.mux, c.charge)
		}
	}
	if got := hub.held.Load(); got != budget-free {
		t.Fatalf("the hub holds %d bytes, want %d", got, budget-free)
	}
	return hub, loops, muxes
}

// two sessions borrowing in one read, the first with one receive buffer and the second with four, on a hub with room for two batches and three buffers under its budget, beside what buffers leave for copies:
// the second takes the two buffers the first left room for and drops the rest at its share, so the read loses only what does not fit
func TestChainsOfOneReadBorrowTheBudgetInTurn(t *testing.T) {
	hub, loops, muxes := nearBudget(t, int64(2*batchBytes+3*readBufferSize)+copyRoom)
	read := append([]groMessage{{spi: boundSPI + 3, segments: 2, size: espDatagram}}, groRead(boundSPI+4, 4, 2)...)
	send(loops[0], read)
	if first, second, d := queuedPackets(muxes[3]), queuedPackets(muxes[4]), hub.Dropped(); first != 2 || second != 4 || d != (Dropped{SessionShare: 4}) {
		t.Fatalf("the first session queued %d of 2 datagrams and the second %d of 8, the hub dropped %+v, want 2, 4 and 4 at the share", first, second, d)
	}
	if held, budget := hub.held.Load(), hub.receiveBudget()-copyRoom; held > budget || budget-held >= int64(readBufferSize) {
		t.Fatalf("the hub holds %d bytes of the %d its budget has for whole buffers, want all of it but less than one buffer", held, budget)
	}
}

// the same with two buffers of 32 datagrams for each session on a hub with room for two batches and three buffers: the second session takes the one buffer left
func TestSecondBorrowingChainTakesTheBufferLeft(t *testing.T) {
	hub, loops, muxes := nearBudget(t, int64(2*batchBytes+3*readBufferSize)+copyRoom)
	send(loops[0], append(groRead(boundSPI+3, 2, 32), groRead(boundSPI+4, 2, 32)...))
	if first, second, d := queuedPackets(muxes[3]), queuedPackets(muxes[4]), hub.Dropped(); first != 64 || second != 32 || d != (Dropped{SessionShare: 32}) {
		t.Fatalf("the first session queued %d of 64 datagrams and the second %d of 64, the hub dropped %+v, want 64, 32 and 32 at the share", first, second, d)
	}
}

// a session under its share whose datagrams come before and after those of a session borrowing in one read: the borrowing session's chain, sized beside the first datagrams of the other,
// dispatches first, since its last datagram came first, so neither is dropped where the read fits under the budget in the order it came
func TestInterleavedChainsDispatchInTheOrderTheyEnded(t *testing.T) {
	hub, loops, muxes := nearBudget(t, int64(2*batchBytes+2*readBufferSize)+copyRoom)
	under := groMux(t, hub, burstSessions)
	send(loops[0], []groMessage{
		{spi: boundSPI + burstSessions, segments: 2, size: espDatagram},
		{spi: boundSPI + 4, segments: 2, size: espDatagram},
		{spi: boundSPI + burstSessions, segments: 2, size: espDatagram},
	})
	if got, borrowing, d := queuedPackets(under), queuedPackets(muxes[4]), hub.Dropped(); got != 4 || borrowing != 2 || d != (Dropped{}) {
		t.Fatalf("the session under its share queued %d of 4 datagrams and the borrowing one %d of 2, the hub dropped %+v, want all and nothing", got, borrowing, d)
	}
}

// two borrowing sessions alternating in one read on a hub with room for two batches and two buffers under its budget: the first takes a buffer, the second the buffer left,
// and the first's next buffer counts what the second took since, so it is dropped at the share where the room the first worked out at its first datagram would have taken it
// and left the whole chain to be refused at dispatch
func TestChainCountsWhatAnotherTookSinceItsLastDatagram(t *testing.T) {
	hub, loops, muxes := nearBudget(t, int64(2*batchBytes+2*readBufferSize)+copyRoom)
	send(loops[0], []groMessage{
		{spi: boundSPI + 3, segments: 2, size: espDatagram},
		{spi: boundSPI + 4, segments: 2, size: espDatagram},
		{spi: boundSPI + 3, segments: 2, size: espDatagram},
	})
	if first, second, d := queuedPackets(muxes[3]), queuedPackets(muxes[4]), hub.Dropped(); first != 2 || second != 2 || d != (Dropped{SessionShare: 2}) {
		t.Fatalf("the first session queued %d of 4 datagrams and the second %d of 2, the hub dropped %+v, want 2, 2 and 2 at the share", first, second, d)
	}
}

// two borrowing sessions taking turns twice in one read, A B A B, on a hub with room for two batches and three buffers under its budget: the first takes two buffers and the second one,
// and the second's next buffer counts the first's second, taken after the second's own first, so it is dropped at the share
// rather than let in against the room the second worked out before and leaving its whole chain to be refused at dispatch
func TestChainCountsWhatAnotherTookAfterItsOwnLastDatagram(t *testing.T) {
	hub, loops, muxes := nearBudget(t, int64(2*batchBytes+3*readBufferSize)+copyRoom)
	send(loops[0], []groMessage{
		{spi: boundSPI + 3, segments: 2, size: espDatagram},
		{spi: boundSPI + 4, segments: 2, size: espDatagram},
		{spi: boundSPI + 3, segments: 2, size: espDatagram},
		{spi: boundSPI + 4, segments: 2, size: espDatagram},
	})
	if first, second, d := queuedPackets(muxes[3]), queuedPackets(muxes[4]), hub.Dropped(); first != 4 || second != 2 || d != (Dropped{SessionShare: 2}) {
		t.Fatalf("the first session queued %d of 4 datagrams and the second %d of 4, the hub dropped %+v, want 4, 2 and 2 at the share", first, second, d)
	}
}

// a read whose datagrams for one mux name its two SPIs in turn, with another mux's and an SPI no mux holds between them, gives the mux one batch of all of its datagrams in the order they came,
// the other mux its own, and refuses the stranger's, however the read's SPIs follow one another
func TestSPIsOfOneMuxInTurnMakeOneChainInOrder(t *testing.T) {
	hub, loops, muxes := groHub(t, 4*espHeldBytes, 2, 1)
	const second, stranger = boundSPI + 0x100, boundSPI + 0x200
	if err := muxes[0].RegisterESP(second); err != nil {
		t.Fatal(err)
	}
	refused := hub.Refused()
	send(loops[0], []groMessage{
		{spi: boundSPI, segments: 2, size: espDatagram},
		{spi: second, segments: 2, size: espDatagram},
		{spi: boundSPI + 1, segments: 2, size: espDatagram},
		{spi: stranger, segments: 2, size: espDatagram},
		{spi: boundSPI, segments: 2, size: espDatagram},
		{spi: boundSPI, segments: 2, size: espDatagram},
	})
	if n := len(muxes[0].espCh); n != 1 {
		t.Fatalf("the mux of two SPIs queued %d batches, want 1", n)
	}
	b := <-muxes[0].espCh
	defer b.Release()
	var got []uint32
	for _, p := range b.Packets() {
		got = append(got, binary.BigEndian.Uint32(p))
	}
	if want := []uint32{boundSPI, boundSPI, second, second, boundSPI, boundSPI, boundSPI, boundSPI}; !slices.Equal(got, want) {
		t.Fatalf("the batch holds datagrams of SPIs %x, want %x", got, want)
	}
	if other, strangers := queuedPackets(muxes[1]), hub.Refused()-refused; other != 2 || strangers != 2 {
		t.Fatalf("the other mux queued %d of 2 datagrams and the hub refused %d of the stranger's 2", other, strangers)
	}
}

// the peak counts what a batch the queue took held and nothing of a batch a full queue backed out, which held no byte
func TestPeakCountsOnlyAKeptReservation(t *testing.T) {
	var pool blockPool
	h := &Hub{budget: 4 * espHeldBytes, muxes: make(map[*Mux]struct{})}
	h.receiving.Store(8)
	full := &Mux{hub: h, espCh: make(chan *Received), done: make(chan struct{})}
	if cause, ok := full.dispatchESP(&Received{pool: &pool, charge: 1 << 20}); ok || cause != dropQueueFull || h.held.Load() != 0 || h.heldPeak.Load() != 0 {
		t.Fatalf("a full queue took the batch %t for %s, leaving the hub holding %d and a peak of %d, want it refused at the full queue and both 0", ok, dropCauses[cause], h.held.Load(), h.heldPeak.Load())
	}
	open := &Mux{hub: h, espCh: make(chan *Received, 1), done: make(chan struct{})}
	if _, ok := open.dispatchESP(&Received{pool: &pool, charge: 1 << 19}); !ok || h.heldPeak.Load() != 1<<19 {
		t.Fatalf("a queue with room took the batch %t, the peak %d, want it taken and a peak of %d", ok, h.heldPeak.Load(), 1<<19)
	}
	(<-open.espCh).Release()
	if h.held.Load() != 0 || h.heldPeak.Load() != 1<<19 {
		t.Fatalf("once the batch is released the hub holds %d and its peak is %d, want 0 and %d", h.held.Load(), h.heldPeak.Load(), 1<<19)
	}
}
