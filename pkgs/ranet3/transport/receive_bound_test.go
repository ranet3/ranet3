// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package transport

import (
	"encoding/binary"
	"math"
	"net"
	"net/netip"
	"testing"
)

// boundSPI is the ESP SPI of the first mux the receive bound tests fill, each next mux taking the next SPI
const boundSPI = 0x40000

// fillStalled registers boundSPI plus its serial on each of muxes, all before the first datagram so every share is the same throughout, and sends each twice what espHeldBytes holds in datagrams alone in their receive buffers, which nothing reads
// it returns once the receive loop has dispatched every one of them, each queued on its mux or refused
func fillStalled(t *testing.T, hub *Hub, peer *MemoryConn, to *net.UDPAddr, muxes []*Mux) {
	t.Helper()
	keepalives := hub.Keepalives()
	payload := make([]byte, retainedDatagramBytes)
	for _, m := range muxes {
		if err := m.RegisterESP(uint32(boundSPI) + uint32(m.serial)); err != nil {
			t.Fatal(err)
		}
	}
	for _, m := range muxes {
		binary.BigEndian.PutUint32(payload, uint32(boundSPI)+uint32(m.serial))
		for range 2 * espHeldBytes / readBufferSize {
			if _, err := peer.WriteToUDP(payload, to); err != nil {
				t.Fatal(err)
			}
		}
	}
	// the loop counts a keepalive as it walks a read and dispatches the read's ESP datagrams once the walk is done, so a keepalive counted says only that its read was taken
	// a second keepalive sent once the first is counted lies in a later read, which the loop takes only once it has dispatched the first's, and so every datagram before the first
	for sent := range uint64(2) {
		if _, err := peer.WriteToUDP([]byte{natKeepaliveByte}, to); err != nil {
			t.Fatal(err)
		}
		waitClosedMux(t, "the receive loop to dispatch every datagram", func() bool { return hub.Keepalives() == keepalives+sent+1 })
	}
}

func newBoundHub(t *testing.T) (*Hub, *MemoryConn, *net.UDPAddr) {
	t.Helper()
	return newBudgetHub(t, receiveHeldBytes)
}

// newBudgetHub is a hub of a memory network given budget, a peer on the network and the hub's address there
func newBudgetHub(t *testing.T, budget int64) (*Hub, *MemoryConn, *net.UDPAddr) {
	t.Helper()
	network := NewMemoryNetwork()
	port := network.hold(netip.Addr{})
	bind := &memoryBind{network: network, port: port}
	hub := startHub(bind, []receiveFunc{bind.receiver(port.queues[0]), bind.receiver(port.queues[1])}, port.port, Runtime{ReceiveBudget: budget})
	t.Cleanup(func() { _ = hub.Close() })
	peer, err := network.ListenUDP(net.IPv4(198, 51, 100, 1))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = peer.Close() })
	return hub, peer, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: int(hub.port)}
}

func openBoundMuxes(t *testing.T, hub *Hub, n int) []*Mux {
	t.Helper()
	muxes := make([]*Mux, n)
	for i := range muxes {
		m, err := hub.NewMux(net.IPv4(198, 51, 100, byte(10+i)), 9)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.Close() })
		muxes[i] = m
	}
	return muxes
}

// four times as many muxes as the hub's budget holds at espHeldBytes each, every session behind with its queue never read,
// together hold no more receive storage than twice the budget, no more than the budget past their shares, and none past espHeldBytes
// a node holds a mux for each session, and with a bound on each alone the storage grows with the sessions past the host's memory
func TestHubBoundsTheReceiveStorageOfAllItsMuxes(t *testing.T) {
	const budget = 2 * espHeldBytes
	hub, peer, to := newBudgetHub(t, budget)
	muxes := openBoundMuxes(t, hub, 4*budget/espHeldBytes)
	fillStalled(t, hub, peer, to, muxes)
	share := hub.share()
	var held, borrowed int64
	for i, m := range muxes {
		mux := m.espHeld.Load()
		if mux > espHeldBytes {
			t.Fatalf("stalled mux %d holds %d bytes of receive storage, past espHeldBytes", i, mux)
		}
		held += mux
		borrowed += max(0, mux-share)
	}
	if held > 2*budget || borrowed > budget {
		t.Fatalf("%d muxes whose queues nobody reads hold %d bytes of receive storage, %d of them past shares of %d, past twice the hub's budget of %d or past the budget", len(muxes), held, borrowed, share, budget)
	}
	if droppedTotal(hub) == 0 {
		t.Fatal("the hub refused nothing, so no queue filled")
	}
}

// a mux under its share takes a datagram while every other mux of the hub holds at least its whole share, those that filled first what the budget lent them past it, and nothing reads them
// and the muxes' close gives back to the hub what their queues held, so a session's end leaves none of the bound taken
func TestReceiveBoundLeavesEachMuxItsShare(t *testing.T) {
	const budget = 2 * espHeldBytes
	hub, peer, to := newBudgetHub(t, budget)
	muxes := openBoundMuxes(t, hub, 4*budget/espHeldBytes+1)
	stalled, healthy := muxes[:len(muxes)-1], muxes[len(muxes)-1]
	// the healthy mux holds its SPI before the others fill, so every share is the same throughout
	if err := healthy.RegisterESP(boundSPI - 1); err != nil {
		t.Fatal(err)
	}
	fillStalled(t, hub, peer, to, stalled)
	share := hub.share()
	for i, m := range stalled {
		if held := m.espHeld.Load(); held > espHeldBytes || held <= share-copyRoom-leastShare {
			t.Fatalf("stalled mux %d holds %d bytes, want at least its share of %d less one batch and what it leaves for copies, and at most espHeldBytes", i, held, share)
		}
	}
	dropped := droppedTotal(hub)
	payload := make([]byte, retainedDatagramBytes)
	binary.BigEndian.PutUint32(payload, boundSPI-1)
	if _, err := peer.WriteToUDP(payload, to); err != nil {
		t.Fatal(err)
	}
	// the loop queues the datagram's batch or counts its refusal as it dispatches the read, so the test waits for one of the two
	waitClosedMux(t, "the receive loop to queue or refuse the datagram", func() bool { return len(healthy.espCh) != 0 || droppedTotal(hub) != dropped })
	if droppedTotal(hub) != dropped || len(healthy.espCh) != 1 {
		t.Fatalf("the mux under its share was refused while the others held theirs: %d refused, %d batches queued", droppedTotal(hub)-dropped, len(healthy.espCh))
	}
	for _, m := range muxes {
		if err := m.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if held := hub.held.Load(); held != 0 {
		t.Fatalf("the hub still counts %d bytes of receive storage once every mux closed", held)
	}
}

// a batch dispatched to a mux after its close is refused and freed, since the close gave back what the queue held and no worker reads it again
// a batch taken there would keep its charge from the hub until the hub closes, a part of the bound no open mux could use
func TestClosedMuxTakesNoBatch(t *testing.T) {
	hub, _, _ := newBoundHub(t)
	m := openBoundMuxes(t, hub, 1)[0]
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	var pool blockPool
	if dispatched(m, testBatch(&pool, make([]byte, 1))) {
		t.Fatal("a closed mux took a batch")
	}
	if held, queued := hub.held.Load(), len(m.espCh); held != 0 || queued != 0 || m.espHeld.Load() != 0 {
		t.Fatalf("after a dispatch to a closed mux the hub holds %d bytes, the mux %d bytes in %d batches, want none", held, m.espHeld.Load(), queued)
	}
}

// a mux's close gives its part of the hub's bound back to the muxes still open, so once every mux closed the share is espHeldBytes again
// a close that left its mux counted would cut every later session's share for the life of the hub
func TestClosedMuxesLeaveTheShare(t *testing.T) {
	hub, _, _ := newBoundHub(t)
	muxes := openBoundMuxes(t, hub, 2*receiveHeldBytes/espHeldBytes)
	for i, m := range muxes {
		if err := m.RegisterESP(uint32(boundSPI + i)); err != nil {
			t.Fatal(err)
		}
	}
	if got, want := hub.share(), int64(receiveHeldBytes/len(muxes)); got != want {
		t.Fatalf("%d muxes holding an ESP SPI each have a share of %d bytes, want %d", len(muxes), got, want)
	}
	for _, m := range muxes {
		if err := m.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if got := hub.share(); got != espHeldBytes {
		t.Fatalf("once every mux closed the share is %d bytes, want espHeldBytes, %d", got, espHeldBytes)
	}
}

// the share counts the muxes that took an ESP SPI and no others, so muxes opened for exchanges that never registered one, as a responder opens one for each IKE_SA_INIT, leave the shares of established sessions as they are
// a mux counts from its first SPI to its close, so one that let go of its last SPI while its queue still holds storage leaves the others' shares as they were
func TestShareCountsOnlyMuxesThatReceiveESP(t *testing.T) {
	hub, _, _ := newBoundHub(t)
	receiving := openBoundMuxes(t, hub, 2*receiveHeldBytes/espHeldBytes)
	for i, m := range receiving {
		if err := m.RegisterESP(uint32(boundSPI + i)); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 256 {
		m, err := hub.NewMux(net.IPv4(203, 0, 113, byte(i)), 500)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.Close() })
	}
	if got, want := hub.share(), int64(receiveHeldBytes/len(receiving)); got != want {
		t.Fatalf("%d muxes holding an ESP SPI beside 256 holding none each have a share of %d bytes, want %d", len(receiving), got, want)
	}
	receiving[0].UnregisterESP(boundSPI)
	if got, want := hub.share(), int64(receiveHeldBytes/len(receiving)); got != want {
		t.Fatalf("once a mux let go of its only SPI the share is %d bytes, want %d until it closes", got, want)
	}
	if err := receiving[0].Close(); err != nil {
		t.Fatal(err)
	}
	if got, want := hub.share(), int64(receiveHeldBytes/(len(receiving)-1)); got != want {
		t.Fatalf("once that mux closed the share is %d bytes, want %d", got, want)
	}
}

// a mux that registers its SPI after the others filled their shares takes its own share all the same, past receiveHeldBytes, and the hub holds at most twice receiveHeldBytes
// the older muxes hold the larger shares of a smaller count, which only their consumers give back, and those may not read for as long as they stall
func TestMuxThatJoinsAFullHubFindsItsShare(t *testing.T) {
	hub, peer, to := newBoundHub(t)
	muxes := openBoundMuxes(t, hub, receiveHeldBytes/espHeldBytes+1)
	stalled, late := muxes[:len(muxes)-1], muxes[len(muxes)-1:]
	fillStalled(t, hub, peer, to, stalled)
	// a batch that did not fit, and what a whole buffer leaves for copies
	least := leastShare + copyRoom
	if held := hub.held.Load(); held <= receiveHeldBytes-int64(len(stalled))*least {
		t.Fatalf("%d stalled muxes hold %d bytes, want receiveHeldBytes less at most %d each", len(stalled), held, least)
	}
	fillStalled(t, hub, peer, to, late)
	share := hub.share()
	if held := late[0].espHeld.Load(); held <= share-least || held > share {
		t.Fatalf("the mux that joined a full hub holds %d bytes, want its share of %d less at most %d", held, share, least)
	}
	if held := hub.held.Load(); held > 2*receiveHeldBytes {
		t.Fatalf("the hub holds %d bytes, past twice receiveHeldBytes", held)
	}
}

// a hub shares the budget its Runtime names among its muxes that hold an ESP SPI and holds at most twice it, and a budget of zero names receiveHeldBytes
func TestHubSharesTheBudgetItIsGiven(t *testing.T) {
	const budget = 32 << 20
	network := NewMemoryNetwork()
	port := network.hold(netip.Addr{})
	hub := startHub(&memoryBind{network: network, port: port}, nil, port.port, Runtime{ReceiveBudget: budget})
	t.Cleanup(func() { _ = hub.Close() })
	for i := range 4 {
		m, err := hub.NewMux(net.IPv4(198, 51, 100, byte(10+i)), 9)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.Close() })
		if err := m.RegisterESP(uint32(boundSPI + i)); err != nil {
			t.Fatal(err)
		}
	}
	if got, want := hub.share(), int64(budget/4); got != want {
		t.Fatalf("4 muxes of a hub given %d bytes each have a share of %d, want %d", budget, got, want)
	}
	if got, want := hub.ReceiveStorage().Ceiling, int64(2*budget); got != want {
		t.Fatalf("a hub given %d bytes holds at most %d, want %d", budget, got, want)
	}
	if got, want := (&Hub{}).ReceiveStorage().Ceiling, int64(2*receiveHeldBytes); got != want {
		t.Fatalf("a hub given no budget holds at most %d bytes, want %d", got, want)
	}
}

// a share never falls below one receive buffer and its batch, so a datagram GRO coalesced into a whole buffer is taken however many muxes share the budget
func TestShareKeepsOneReceiveBuffer(t *testing.T) {
	hub := &Hub{budget: 1 << 20}
	hub.receiving.Store(64)
	if got, want := hub.share(), int64(readBufferSize+batchBytes); got != want {
		t.Fatalf("64 muxes sharing %d bytes each have a share of %d, want one receive buffer and its batch, %d", hub.budget, got, want)
	}
}

// the budget of a host is a sixteenth of Go's memory limit where one is set, else of the physical memory, and receiveHeldBytes where neither is known
func TestReceiveBudgetOfTheHost(t *testing.T) {
	for _, c := range []struct {
		limit    int64
		physical uint64
		want     int64
	}{
		{1 << 30, 64 << 30, 64 << 20},
		{0, 2 << 30, 128 << 20},
		{math.MaxInt64, 2 << 30, 128 << 20},
		{-1, 0, receiveHeldBytes},
	} {
		if got := ReceiveBudget(c.limit, c.physical); got != c.want {
			t.Errorf("a host of Go limit %d and %d bytes of physical memory has a receive budget of %d, want %d", c.limit, c.physical, got, c.want)
		}
	}
}

// a hub's close gives back what every mux's queue held, as a mux's own close does, since no worker reads a queue once the hub has closed
// the close of a mux its hub already closed returns at once, so nothing else would release them
func TestHubCloseReleasesWhatItsMuxesQueued(t *testing.T) {
	hub, peer, to := newBoundHub(t)
	muxes := openBoundMuxes(t, hub, 2)
	fillStalled(t, hub, peer, to, muxes)
	if hub.held.Load() == 0 {
		t.Fatal("the muxes queued nothing")
	}
	if err := hub.Close(); err != nil {
		t.Fatal(err)
	}
	for i, m := range muxes {
		if err := m.Close(); err != nil {
			t.Fatal(err)
		}
		if held, queued := m.espHeld.Load(), len(m.espCh); held != 0 || queued != 0 {
			t.Fatalf("mux %d holds %d bytes in %d batches after its hub closed", i, held, queued)
		}
	}
	if held := hub.held.Load(); held != 0 {
		t.Fatalf("the hub counts %d bytes once it and every mux closed", held)
	}
}
