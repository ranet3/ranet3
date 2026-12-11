// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package netstack

import (
	"bytes"
	"errors"
	"fmt"
	"math/bits"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"
)

// passThrough seals a packet as itself, into the storage the pool hands back
func passThrough(raw [][]byte, _ []byte, out [][]byte) ([][]byte, error) {
	return append(out[:0], raw...), nil
}

// cloning seals each packet as a copy of its own
// for a peer whose plaintext is recycled before its sender transmits
func cloning(raw [][]byte, _ []byte, out [][]byte) ([][]byte, error) {
	out = out[:0]
	for _, packet := range raw {
		out = append(out, bytes.Clone(packet))
	}
	return out, nil
}

// waitForBudget waits until both budgets of p hold nothing
func waitForBudget(tb testing.TB, p *Peer) {
	tb.Helper()
	waitUntil(tb, "the peer to give back both of its budgets", func() bool {
		return p.dataBudget.used.Load() == 0 && p.controlBudget.used.Load() == 0
	})
}

// the data budget counts bytes rather than packets or reads, and a packet holds at least leastPacketBytes of it
// a read that fits is admitted however the rest of the budget is split
// and one that does not fit is refused whole and counted in packets, without taking a place or a sequence range
func TestDataBudgetAdmitsByBytes(t *testing.T) {
	var asked atomic.Int64
	peer := NewPeer("peer", func(count int) (BatchSealer, error) {
		asked.Add(int64(count))
		return passThrough, nil
	}, func([][]byte) error { return nil }, nil)
	defer peer.Close()

	const jumbo = transmitBatchSize * 8918
	if peer.reserveBatchNow(transmitBatchSize, jumbo) == nil {
		t.Fatal("an empty budget refused a full read of jumbo packets")
	}
	if peer.reserveBatchNow(1, 60) == nil {
		t.Fatal("the budget refused one small packet")
	}
	if got := peer.dataBudget.used.Load(); got != jumbo+leastPacketBytes {
		t.Fatalf("the budget holds %d bytes, want the jumbo read's %d and the least a packet holds, %d", got, jumbo, leastPacketBytes)
	}
	room := int(peerDataBudget - peer.dataBudget.used.Load())

	if peer.reserveBatchNow(2, room+1) != nil {
		t.Fatalf("a read of %d bytes was admitted with room for %d", room+1, room)
	}
	if got := peer.Dropped(); got != 2 {
		t.Errorf("the refused read counted %d drops, want its 2 packets", got)
	}
	// a place and its sequence range are taken in one step, so the SA not being asked says neither was
	if asked.Load() != transmitBatchSize+1 {
		t.Errorf("the refused read took a place and a sequence range: %d packets asked of the SA", asked.Load())
	}
	if peer.reserveBatchNow(3, room) == nil {
		t.Fatal("a read of exactly the room left was refused")
	}
	if peer.reserveBatchNow(1, 1) != nil {
		t.Fatal("a full budget admitted one more byte")
	}
	if got := peer.Dropped(); got != 3 {
		t.Errorf("the peer counted %d drops, want the 3 packets it refused", got)
	}
}

// a share larger than the whole data budget, as a full read at the largest link.mtu comes to, is admitted into an empty budget and holds all of it
// and refused while anything else is held
func TestShareLargerThanTheBudgetIsAdmittedOnlyAlone(t *testing.T) {
	peer := NewPeer("peer", func(int) (BatchSealer, error) { return passThrough, nil }, func([][]byte) error { return nil }, nil)
	defer peer.Close()
	const largest = transmitBatchSize * 65470
	small := filled(peer, 1)
	if peer.reserveBatchNow(transmitBatchSize, largest) != nil {
		t.Fatal("a budget holding one packet admitted a share larger than the whole of it")
	}
	if err := small.finish(); err != nil {
		t.Fatal(err)
	}
	waitForBudget(t, peer)
	if peer.reserveBatchNow(transmitBatchSize, largest) == nil {
		t.Fatal("an empty budget refused a share larger than the whole of it")
	}
	if got := peer.dataBudget.used.Load(); got != peerDataBudget {
		t.Errorf("the share holds %d bytes of the budget, want all %d", got, peerDataBudget)
	}
}

// a read holds of its peer's data budget the bytes it sends the peer, a packet cut into fragments by the fragments' own bytes
// and so does a batch of forwarded segments, a segment cut into fragments among them
// every packet here holds more than leastPacketBytes, so the bytes rather than the floor decide what each share holds
func TestReservationHoldsTheBytesItSends(t *testing.T) {
	const mtu = 3000
	handed, release := make(chan int, 1), make(chan struct{})
	peer := NewPeer("peer", func(int) (BatchSealer, error) { return passThrough, nil },
		func(sealed [][]byte) error { handed <- sealedBytes(sealed); <-release; return nil }, nil)
	defer peer.Close()
	defer close(release)
	peer.SetMTU(mtu)
	m := &Mesh{Name: "test0", Routes: NewRouteTable(), closed: make(chan struct{}), outboundJobs: make(chan *outboundBatch, 1)}
	m.startSegmentReports()
	m.Routes.Set(netip.Prefix{}, segPrefix("::/0"), peer)
	m.Routes.Set(netip.Prefix{}, segPrefix("0.0.0.0/0"), peer)
	ownHosts(m, tooBigSource)

	t.Run("read", func(t *testing.T) {
		b := newOutboundBatch(2)
		fill(b, udpPacket(tooBigSource[6], tooBigDestination[6], 2000, false), udpPacket(tooBigSource[4], tooBigDestination[4], 4000, false))
		m.classify(b)
		m.dispatchOutbound(b)
		<-m.outboundJobs
		batch, used := b.batches[peer], peer.dataBudget.used.Load()
		if batch == nil {
			t.Fatal("the budget refused the read")
		}
		// read before the batch goes to the sender, which owns it from then on
		size := batch.size
		// the place goes to the sender with nothing in it, or the forwarded segments behind it wait for it
		if err := batch.finish(); err != nil {
			t.Fatal(err)
		}
		if len(b.cut.fragments) != 2 {
			t.Fatalf("the read cut %d fragments, want the two of its IPv4 packet", len(b.cut.fragments))
		}
		want := 2000 + len(b.cut.bytes)
		if used != int64(want) || size != want {
			t.Errorf("the read holds %d bytes of the budget and is keyed by %d, want its %d", used, size, want)
		}
		waitUntil(t, "the peer to give back the read's bytes", func() bool { return peer.dataBudget.used.Load() == 0 })
	})

	t.Run("forwarded segments", func(t *testing.T) {
		// End sends a packet on to its destination by a route counting as no default alone
		m.Routes.Set(netip.Prefix{}, hostPrefix(tooBigDestination[6]), peer)
		m.Routes.Set(netip.Prefix{}, hostPrefix(thisWaypoint), peer)
		m.forwardSegments([]forwardedSegment{
			{raw: udpPacket(tooBigSource[6], tooBigDestination[6], 2000, false)},
			{raw: udpPacket(tooBigSource[6], tooBigDestination[6], 1900, false)},
			// the SRH Encapsulate writes is behind the fixed header
			{raw: steeredThrough(t, udpPacket(tooBigSource[4], tooBigDestination[4], 4000, false), segAddr("3fff:b:0:206::1")), srh: 40},
		}, nil, nil, nil)
		var sent int
		select {
		case sent = <-handed:
		case <-time.After(deliveryTimeout):
			t.Fatal("the segments never reached the transport")
		}
		if cut := int(m.SegmentCounters().Forwarded) - 2; cut < 2 {
			t.Fatalf("the waypoint forwarded %d fragments of the segment too large for its session, want at least two", cut)
		}
		if got := peer.dataBudget.used.Load(); got != int64(sent) {
			t.Errorf("the segments hold %d bytes of the budget, want the %d the transport was handed", got, sent)
		}
	})
}

// sealedBytes is the length of packets, summed
func sealedBytes(packets [][]byte) int {
	bytes := 0
	for _, packet := range packets {
		bytes += len(packet)
	}
	return bytes
}

// reservers racing for the last packet of one budget never hold more than it allows between them
// take checks the room and takes it in one atomic step
// or two reservers that both saw the last packet free would both take it
// and every packet taken comes back once
func TestBudgetHoldsItsLimitUnderConcurrentReservers(t *testing.T) {
	const reservers, takes = 16, 1000
	budget := peerBudget{limit: controlQueueSize}
	budget.used.Store(controlQueueSize - 1)
	var over atomic.Int64
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range reservers {
		wg.Go(func() {
			<-start
			for range takes {
				if !budget.take(1) {
					continue
				}
				if used := budget.used.Load(); used > budget.limit {
					over.Store(used)
				}
				budget.used.Add(-1)
			}
		})
	}
	close(start)
	wg.Wait()
	if got := over.Load(); got != 0 {
		t.Errorf("%d reservers held %d packets of a budget of %d between them", reservers, got, budget.limit)
	}
	if got := budget.used.Load(); got != controlQueueSize-1 {
		t.Errorf("the budget holds %d packets once every reserver gave back what it took, want the %d taken before", got, controlQueueSize-1)
	}
}

const (
	raceLosses = 50
	// raceTimeout bounds the race on a host where the reservers' swaps lose rarely
	raceTimeout = 30 * time.Second
)

// a budget with room for every reserver at once refuses none of them, however they race
// a reserver whose swap loses to another reserver taking or giving back its own charge loads the count again
// rather than dropping a read with room to spare
// the reservers take the charges of shares on each side of both edges of the charge
// each one's takes alternate with a load and a swap of its own that it never retries
// and they race until those swaps have lost raceLosses times or raceTimeout passes
// the test counts those losses, not take's, and skips when they are fewer, having seen no refusal
func TestBudgetNeverRefusesRoomThatIsThere(t *testing.T) {
	const reservers = 16
	shares := []struct{ count, bytes int }{
		{1, 1}, {4, 4*leastPacketBytes - 1}, {4, 4 * leastPacketBytes}, {transmitBatchSize, peerDataBudget / 2}, {1, peerDataBudget}, {transmitBatchSize, peerDataBudget + 1},
	}
	var budget peerBudget
	charges := make([]int, reservers)
	for r := range charges {
		share := shares[r%len(shares)]
		charges[r] = dataCharge(share.count, share.bytes)
		budget.limit += int64(charges[r])
	}
	var takes, lost, refused atomic.Int64
	var wg sync.WaitGroup
	start := make(chan struct{})
	deadline := time.Now().Add(raceTimeout)
	for _, n := range charges {
		wg.Go(func() {
			<-start
			for lost.Load() < raceLosses && time.Now().Before(deadline) {
				if used := budget.used.Load(); budget.used.CompareAndSwap(used, used+int64(n)) {
					budget.used.Add(-int64(n))
				} else {
					lost.Add(1)
				}
				takes.Add(1)
				if !budget.take(n) {
					refused.Add(1)
					continue
				}
				budget.used.Add(-int64(n))
			}
		})
	}
	close(start)
	wg.Wait()
	if got := refused.Load(); got != 0 {
		t.Fatalf("%d of %d takes were refused by a budget with room for every reserver", got, takes.Load())
	}
	if got := lost.Load(); got < raceLosses {
		t.Skipf("the reservers' own swaps lost %d of %d times in %s, too few to show the contention a lost swap in take needs, and no take was refused", got, raceLosses, raceTimeout)
	}
}

// every packet a budget gives out comes back once the transmit that carried it returns
// whether the transport took it or lost it, whether it sealed or not, and whether the peer closed before or after the batch was queued
// a packet that never comes back is room the peer has lost for good
func TestBudgetComesBackOnEveryPath(t *testing.T) {
	sendErr, sealErr, saErr := errors.New("sendto: no route"), errors.New("seal"), errors.New("no child sa")
	type path struct {
		name     string
		reserve  func(int) (BatchSealer, error)
		send     func([][]byte) error
		drive    func(t *testing.T, p *Peer)
		dropped  uint64
		failed   uint64
		graceful bool
	}
	sealing := func(int) (BatchSealer, error) { return passThrough, nil }
	sent := func([][]byte) error { return nil }
	sendThree := func(t *testing.T, p *Peer) {
		b := filled(p, 3)
		if b == nil {
			t.Fatal("an empty budget refused the batch")
		}
		_ = b.finish()
	}
	for _, test := range []path{
		{name: "sent", reserve: sealing, send: sent, drive: sendThree},
		{name: "lost in the transport", reserve: sealing, send: func([][]byte) error { return sendErr }, drive: sendThree, failed: 3},
		{name: "sealed nothing", reserve: func(int) (BatchSealer, error) {
			return func([][]byte, []byte, [][]byte) ([][]byte, error) { return nil, sealErr }, nil
		}, send: sent, drive: sendThree, dropped: 3},
		{name: "refused a sequence range", reserve: func(int) (BatchSealer, error) { return nil, saErr }, send: sent, drive: sendThree, dropped: 3},
		{name: "closed before the batch was queued", reserve: sealing, send: sent, dropped: 3, drive: func(t *testing.T, p *Peer) {
			b := filled(p, 3)
			p.Close()
			if b.finish() == nil {
				t.Error("a closed peer queued the batch")
			}
		}},
		{name: "closed with the batch queued behind an earlier place", reserve: sealing, send: sent, dropped: 5, drive: func(t *testing.T, p *Peer) {
			first, second := filled(p, 2), filled(p, 3)
			if err := second.finish(); err != nil {
				t.Fatalf("an open peer refused the batch: %v", err)
			}
			p.Close()
			_ = first.finish()
		}},
		{name: "closed with the batch inside a transport that returns later", reserve: sealing, graceful: true, drive: func(t *testing.T, p *Peer) {
			if err := filled(p, 3).finish(); err != nil {
				t.Fatalf("an open peer refused the batch: %v", err)
			}
		}},
		{name: "control sent", reserve: sealing, send: sent, drive: func(t *testing.T, p *Peer) {
			if err := sendOrDrop(p, []byte("hello"), 41); err != nil {
				t.Fatalf("an empty control budget refused the packet: %v", err)
			}
		}},
		{name: "control lost in the transport", reserve: sealing, send: func([][]byte) error { return sendErr }, failed: 1, drive: func(t *testing.T, p *Peer) {
			if err := sendOrDrop(p, []byte("hello"), 41); err != nil {
				t.Fatalf("an empty control budget refused the packet: %v", err)
			}
		}},
		{name: "control closed before the place was sent", reserve: sealing, send: sent, dropped: 1, drive: func(t *testing.T, p *Peer) {
			place, err := p.ReserveRawOrDrop([]byte("hello"), 41)
			if err != nil {
				t.Fatalf("an empty control budget refused the packet: %v", err)
			}
			p.Close()
			if place.Send() == nil {
				t.Error("a closed peer queued the place")
			}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			send := test.send
			entered, release := make(chan struct{}), make(chan struct{})
			if test.graceful {
				// the transport holds the batch past the grace Close waits for
				send = func([][]byte) error { close(entered); <-release; return nil }
			}
			p := NewPeer("peer", test.reserve, send, nil)
			defer p.Close()
			test.drive(t, p)
			if test.graceful {
				select {
				case <-entered:
				case <-time.After(deliveryTimeout):
					t.Fatal("the batch never reached the transport, so this proves nothing")
				}
				p.closeGrace = deliveryPoll
				p.Close()
				close(release)
			}
			waitForBudget(t, p)
			if got := p.Dropped(); got != test.dropped {
				t.Errorf("the peer counted %d drops, want %d", got, test.dropped)
			}
			if got := p.SendFailed(); got != test.failed {
				t.Errorf("the peer counted %d packets lost in the transport, want %d", got, test.failed)
			}
		})
	}
}

func TestBudgetTakenBeforeTheCloseComesBack(t *testing.T) {
	p := NewPeer("peer", func(int) (BatchSealer, error) { return passThrough, nil }, func([][]byte) error { return nil }, nil)
	p.Close()

	n := dataCharge(3, 3*leastPacketBytes)
	if !p.dataBudget.take(n) {
		t.Fatal("an empty data budget refused a charge")
	}
	if p.reservePlace(3, n, 3*leastPacketBytes, false) != nil {
		t.Error("a closed peer admitted a data batch")
	}
	if got := p.dataBudget.used.Load(); got != 0 {
		t.Errorf("the closed peer holds %d data bytes, want zero", got)
	}
	if got := p.Dropped(); got != 3 {
		t.Errorf("the closed peer counted %d drops, want 3", got)
	}

	if !p.controlBudget.take(2) {
		t.Fatal("an empty control budget refused two places")
	}
	if p.reservePlace(2, 2, 2, true) != nil {
		t.Error("a closed peer admitted control places")
	}
	if got := p.controlBudget.used.Load(); got != 0 {
		t.Errorf("the closed peer holds %d control places, want zero", got)
	}
	if got := p.Dropped(); got != 5 {
		t.Errorf("the closed peer counted %d drops, want 5", got)
	}
}

// every batch with a place holds at least leastPacketBytes of the data budget or one packet of the control one
// so the budgets admit peerDataBudget / leastPacketBytes single data packets and controlQueueSize control ones together, the data budget refusing the next
// and the queue carries every one they admit to the transport, or to the delay control's drops, however few bytes each carries
// the sender is held where it holds nothing of either budget, in the failure callback of a control packet the transport lost
// so both budgets fill to exactly their limits while it is held
func TestQueueCarriesEverythingTheBudgetsAdmit(t *testing.T) {
	var lose atomic.Bool
	lose.Store(true)
	var transmitted atomic.Int64
	peer := NewPeer("peer", func(int) (BatchSealer, error) { return passThrough, nil }, func(sealed [][]byte) error {
		if lose.Load() {
			return errors.New("sendto: network is unreachable")
		}
		transmitted.Add(int64(len(sealed)))
		return nil
	}, nil)
	entered, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer peer.Close()
	defer unblock()

	lost, err := peer.ReserveRawOrDrop([]byte{1}, 41)
	if err != nil {
		t.Fatalf("an empty control budget refused the packet: %v", err)
	}
	lost.OnFailure(func(error) { close(entered); <-release })
	if err := lost.Send(); err != nil {
		t.Fatalf("an open peer refused the place: %v", err)
	}
	select {
	case <-entered:
	case <-time.After(deliveryTimeout):
		t.Fatal("the sender never reported the lost packet, so this proves nothing")
	}
	lose.Store(false)
	if data, control := peer.dataBudget.used.Load(), peer.controlBudget.used.Load(); data != 0 || control != 0 {
		t.Fatalf("the sender reports a loss holding %d data and %d control packets of the budgets", data, control)
	}

	// the smallest batches the budgets can admit, as many as they admit
	queued := 0
	for {
		b := filled(peer, 1)
		if b == nil {
			break
		}
		if err := b.finish(); err != nil {
			t.Fatalf("batch %d of the data budget was given back rather than queued: %v", queued, err)
		}
		queued++
	}
	for i := range controlQueueSize {
		if err := sendOrDrop(peer, []byte{1}, 41); err != nil {
			t.Fatalf("control place %d was given back rather than queued: %v", i, err)
		}
		queued++
	}
	if want := peerDataBudget/leastPacketBytes + controlQueueSize; queued != want {
		t.Fatalf("the budgets admitted %d single packets, want %d", queued, want)
	}
	if got := peer.Dropped(); got != 1 {
		t.Errorf("the peer counted %d drops, want only the one packet past the data budget", got)
	}

	unblock()
	// the batches waited from the fill on, so a drain longer than codelInterval sheds their head packets
	waitUntil(t, "the peer to transmit every packet it queued or shed it for its delay", func() bool {
		return transmitted.Load()+int64(peer.DelayDropped()) == int64(queued)
	})
	waitForBudget(t, peer)
}

// a data batch pins at most twice its charge in sealed storage and a control place twice its packet
// each with the sealing overhead of as many packets as twice that holds at leastPacketBytes each
// single packets can stand by the thousand under the budget, and each one handed storage many small packets grew would pin all of it
// so would every babel place handed storage a path MTU probe grew
func TestSmallBatchIsNeverHandedStorageALargeOneGrew(t *testing.T) {
	// esp seals each packet with an 8 byte IV, a 16 byte ICV and up to 3 octets of padding, and puts a 12 byte nonce after them
	const espMostOverhead, espNonce = 8 + 8 + 3 + 2 + 16, 12
	espSealedLen := func(n int) int { return 8 + 8 + n + (4-(n+2)%4)%4 + 2 + 16 }
	slot := int(unsafe.Sizeof([]byte(nil)))
	limit := func(size int) int {
		return 2*size + max(2*size/leastPacketBytes, 1)*(espMostOverhead+slot) + espNonce
	}
	// payload backs every packet and backing every storage the sealer grows, so the sweep allocates neither per batch
	payload, backing := make([]byte, peerDataBudget), make([]byte, 2*peerDataBudget)
	// keeps the storage and the vector while they are large enough, as esp's SealBatchInto does
	sealer := func(raw [][]byte, _ []byte, reuse [][]byte) ([][]byte, error) {
		total := 0
		for _, packet := range raw {
			total += espSealedLen(len(packet))
		}
		var storage []byte
		if len(reuse) != 0 {
			storage = reuse[0][:0]
		}
		if cap(storage) < total+espNonce {
			storage = backing[: 0 : total+espNonce]
		}
		sealed := reuse
		if cap(sealed) < len(raw) {
			sealed = make([][]byte, len(raw))
		}
		sealed = sealed[:len(raw)]
		for i, packet := range raw {
			start := len(storage)
			storage = storage[:start+espSealedLen(len(packet))]
			sealed[i] = storage[start:]
		}
		return sealed, nil
	}
	type shape struct {
		control     bool
		count, size int
	}
	// many ACKs grow storage well past their bytes, and a probe or a read at a jumbo link.mtu past a babel packet's
	var shapes []shape
	for count := 1; count <= peerDataBudget/leastPacketBytes; count *= 2 {
		for _, size := range []int{20, 40, 700, leastPacketBytes} {
			shapes = append(shapes, shape{count: count, size: size})
		}
	}
	// a share just past each power of two, the least a pool takes, which a pool too few hands storage grown for more than twice its charge
	for power := 1 << bits.Len(leastPacketBytes); power < peerDataBudget; power *= 2 {
		shapes = append(shapes, shape{count: power/leastPacketBytes + 1, size: leastPacketBytes})
	}
	for _, size := range []int{1025, 2048, 8918, 65470} {
		shapes = append(shapes, shape{count: 1, size: size})
	}
	for _, size := range []int{60, 1280, 1400, 2048, 8918, 65470} {
		shapes = append(shapes, shape{control: true, count: 1, size: size})
	}
	describe := func(s shape) string {
		switch {
		case s.control:
			return fmt.Sprintf("a control place of %d bytes", s.size)
		case s.count == 1:
			return fmt.Sprintf("a data packet of %d bytes", s.size)
		}
		return fmt.Sprintf("%d data packets of %d bytes", s.count, s.size)
	}
	// seal seals a batch of s, gives it back and returns the storage it pinned and the size that storage is held to
	seal := func(p *Peer, s shape) (pinned, size int) {
		var b *peerBatch
		if s.control {
			place, err := p.ReserveRawOrDrop(payload[:s.size], 41)
			if err != nil {
				t.Fatalf("an empty control budget refused %s: %v", describe(s), err)
			}
			b, size = place.batch, s.size
		} else {
			if b = p.reserveBatchNow(s.count, s.count*s.size); b == nil {
				t.Fatalf("an empty data budget refused %s", describe(s))
			}
			for i := range s.count {
				b.append(payload[i*s.size:(i+1)*s.size], 0)
			}
			size = b.held
		}
		b.encrypt()
		pinned = cap(b.sealed[0]) + slot*cap(b.sealed)
		b.releaseStorage()
		b.releaseBudget()
		return pinned, size
	}
	// sync.Pool drops a quarter of what it is given under the race detector
	// so a single pass could miss the storage it must never hand over
	const passes, reported = 4, 8
	over := 0
	for _, grower := range shapes {
		for _, taker := range shapes {
			p := NewPeer("peer", func(int) (BatchSealer, error) { return sealer, nil }, func([][]byte) error { return nil }, nil)
			for range passes {
				seal(p, grower)
				if pinned, size := seal(p, taker); pinned > limit(size) {
					if over++; over <= reported {
						t.Errorf("%s pinned %d bytes of storage after %s, past the %d it may", describe(taker), pinned, describe(grower), limit(size))
					}
					break
				}
			}
			p.Close()
		}
	}
	if over != 0 {
		t.Errorf("%d of %d ordered pairs pinned more storage than they may", over, len(shapes)*len(shapes))
	}
}

// peerMeasuredRate is the most one peer was measured to carry, in bits a second
const peerMeasuredRate = 9.7e9

// a full data budget drains within codelTarget at peerMeasuredRate, so the budget holds no more than the fastest measured peer sends in the delay control's target
func TestPeerDataBudgetDrainsWithinTheDelayTarget(t *testing.T) {
	seconds := peerDataBudget * 8 / peerMeasuredRate
	if drain := time.Duration(seconds * float64(time.Second)); drain > codelTarget {
		t.Errorf("a full budget of %d bytes drains in %v at %g bit/s, past codelTarget's %v", peerDataBudget, drain, peerMeasuredRate, codelTarget)
	}
}
