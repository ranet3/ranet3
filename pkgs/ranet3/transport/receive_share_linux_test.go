// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package transport

import (
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

// burstHostMemory is the physical memory a host of 2 GiB reports, which a hub with no Go memory limit takes a sixteenth of as its budget
const burstHostMemory = 1962 << 20

// a host of burstHostMemory holding burstSessions sessions takes the burst of one session whose reads GRO filled with 2 datagrams a buffer whole while nothing reads its queue,
// on the socket every peer shares and on one connected to the peer, up to what espHeldBytes holds
// each such buffer is charged whole, so the session's share alone holds a few dozen of them while the hub holds next to nothing of its budget
func TestSparseBurstOfOneSessionIsTakenWhole(t *testing.T) {
	const segments = 2
	for _, shape := range []struct {
		name     string
		messages int
	}{{"shared", espSendBatch / segments}, {"pair", pairReadMessages}} {
		t.Run(shape.name, func(t *testing.T) {
			hub, loops, muxes := groHub(t, ReceiveBudget(0, burstHostMemory), burstSessions, 1)
			read := groRead(boundSPI, shape.messages, segments)
			sent := 0
			for range espHeldBytes / (batchBytes + shape.messages*readBufferSize) {
				send(loops[0], read)
				sent += shape.messages * segments
			}
			if got, dropped := queuedPackets(muxes[0]), hub.Dropped(); dropped != (Dropped{}) || got != sent {
				t.Fatalf("a session of %d took %d of a burst of %d datagrams and the hub dropped %+v, its share %d bytes, the hub holding %d of its budget of %d",
					burstSessions, got, sent, dropped, hub.share(), hub.held.Load(), hub.receiveBudget())
			}
		})
	}
}

// the sessions, rates and stalls of BenchmarkReceiveBurst
const (
	// burstBursting is how many sessions burst at once, each on a socket connected to its peer
	burstBursting = 3
	// burstRate is the datagrams a second each bursting session receives
	burstRate = 8000
	// burstWorkers is the workers that drain each session, as GOMAXPROCS gives on a host of 2 cores
	burstWorkers = 2
	// burstPerPacket is how long a worker takes over each datagram, decryption and its share of the tun write
	burstPerPacket = 20 * time.Microsecond
	// burstDuration is how long a burst lasts
	burstDuration = 1500 * time.Millisecond
)

// consume drains m as a session's receive does with workers workers: twice as many batches out of the queue at once, each worker taking perPacket a datagram,
// and an emitter in ticket order whose tun write takes tunWrite before it releases the batch
func consume(m *Mux, workers int, perPacket time.Duration, tunWrite func()) {
	tokens := make(chan struct{}, 2*workers)
	for range 2 * workers {
		tokens <- struct{}{}
	}
	completed := make(chan *Received, 2*workers)
	for range workers {
		go func() {
			for {
				<-tokens
				b, err := m.RecvESPBatchConcurrent()
				if err != nil {
					return
				}
				time.Sleep(perPacket * time.Duration(len(b.Packets())))
				completed <- b
			}
		}()
	}
	go func() {
		pending := map[uint64]*Received{}
		next := uint64(0)
		for {
			select {
			case b := <-completed:
				pending[b.Ticket()] = b
			case <-m.Done():
				return
			}
			for r := pending[next]; r != nil; r = pending[next] {
				delete(pending, next)
				next++
				tokens <- struct{}{}
				tunWrite()
				r.Release()
			}
		}
	}()
}

// stalls is a tun write that waits out the first stall of every period from start, as a collection or a busy tun queue holds every session's writer, and takes nothing otherwise
func stalls(start time.Time, period, stall time.Duration) func() {
	return func() {
		if into := time.Since(start) % period; into < stall {
			time.Sleep(stall - into)
		}
	}
}

// pace sends the reads of the bursting sessions in turn, reads of a socket connected to the peer of segments datagrams a buffer, at burstRate datagrams a second for each session, for burstDuration
// it returns the datagrams it sent
func pace(reads chan<- []groMessage, sessions, segments int) int {
	perRead := pairReadMessages * segments
	interval := time.Duration(int64(time.Second) * int64(perRead) / int64(burstRate*sessions))
	start, sent := time.Now(), 0
	for i := 0; time.Since(start) < burstDuration; i++ {
		if ahead := time.Duration(i)*interval - time.Since(start); ahead > 0 {
			time.Sleep(ahead)
		}
		reads <- groRead(uint32(boundSPI+i%sessions), pairReadMessages, segments)
		sent += perRead
	}
	reads <- nil
	return sent
}

// a burst of burstBursting of burstSessions sessions on a host of burstHostMemory, by stall and datagrams a buffer, timed
// it reports the datagrams the hub dropped as a percentage of those sent and the most receive storage the hub held, and logs the drops by cause
func BenchmarkReceiveBurst(b *testing.B) {
	for _, stall := range []struct{ period, stall time.Duration }{{50 * time.Millisecond, 5 * time.Millisecond}, {200 * time.Millisecond, 20 * time.Millisecond}, {400 * time.Millisecond, 40 * time.Millisecond}} {
		for _, segments := range []int{1, 2, 8, 44} {
			b.Run(fmt.Sprintf("stall%v/gro%d", stall.stall, segments), func(b *testing.B) {
				for range b.N {
					hub, loops, muxes := groHub(b, ReceiveBudget(0, burstHostMemory), burstSessions, 1)
					start := time.Now()
					for _, m := range muxes[:burstBursting] {
						consume(m, burstWorkers, burstPerPacket, stalls(start, stall.period, stall.stall))
					}
					sent := pace(loops[0], burstBursting, segments)
					dropped, peak := hub.Dropped(), hub.ReceiveStorage().HeldPeak
					b.ReportMetric(100*float64(droppedTotal(hub))/float64(sent), "dropped%")
					b.ReportMetric(float64(peak)/(1<<20), "peakMiB")
					b.Logf("%d sent, dropped %+v, the hub held at most %d bytes", sent, dropped, peak)
					_ = hub.Close()
				}
			})
		}
	}
}

// walkHub is a hub given budget whose one receive loop reads through walk what the test sends on the channel it returns, each message a coalesced read of its datagrams, with sessions muxes that each took an ESP SPI, boundSPI plus its index
func walkHub(t *testing.T, budget int64, sessions int) (*Hub, chan<- []groMessage, []*Mux) {
	t.Helper()
	reads := make(chan []groMessage)
	receive := scriptedReceiver(&udpSocket{}, func(messages []ipv4.Message) (int, error) {
		read, ok := <-reads
		if !ok {
			return 0, net.ErrClosed
		}
		for i, msg := range read {
			m := &messages[i]
			for s := range msg.segments {
				binary.BigEndian.PutUint32(m.Buffers[0][s*msg.size:], msg.spi)
			}
			m.N, m.Flags = msg.segments*msg.size, 0
			control := appendUDPSegment(m.OOB[:0], msg.size)
			(*unix.Cmsghdr)(unsafe.Pointer(&control[0])).Type = unix.UDP_GRO
			m.NN = len(control)
		}
		return len(read), nil
	})
	network := NewMemoryNetwork()
	port := network.hold(netip.Addr{})
	hub := startHub(&memoryBind{network: network, port: port}, []receiveFunc{receive}, port.port, Runtime{ReceiveBudget: budget})
	t.Cleanup(func() {
		close(reads)
		_ = hub.Close()
	})
	muxes := make([]*Mux, sessions)
	for i := range muxes {
		muxes[i] = groMux(t, hub, i)
	}
	return hub, reads, muxes
}

// taken takes every batch queued for muxes and checks that no receive buffer lies in two of them, nor in one of held, and that each is charged itself and each buffer it holds once
func taken(t *testing.T, held []*Received, muxes ...*Mux) []*Received {
	t.Helper()
	owner := make(map[*rxBlock]*Received)
	for _, b := range held {
		for _, block := range b.blocks {
			owner[block] = b
		}
	}
	for _, m := range muxes {
		for len(m.espCh) != 0 {
			b := <-m.espCh
			for _, block := range b.blocks {
				if owner[block] != nil {
					t.Fatalf("a receive buffer lies in two batches held at once, charged %d and %d", owner[block].charge, b.charge)
				}
				owner[block] = b
			}
			if want := batchBytes + len(b.blocks)*readBufferSize; b.charge != want {
				t.Fatalf("a batch of %d datagrams holding %d buffers is charged %d, want %d", len(b.packets), len(b.blocks), b.charge, want)
			}
			held = append(held, b)
		}
	}
	return held
}

// one read of four coalesced buffers of 44 datagrams for one session is more than one receive call hands out, and each buffer goes out whole in one call,
// so the two batches hold the four buffers between them once each and the session and the hub are charged the two batches and the four buffers, what they retain
func TestBufferPastOneCallIsChargedOnce(t *testing.T) {
	hub, reads, muxes := walkHub(t, ReceiveBudget(0, burstHostMemory), 1)
	send(reads, groRead(boundSPI, 4, 44))
	var held []*Received
	datagrams, buffers := 0, make(map[*rxBlock]bool)
	for len(muxes[0].espCh) != 0 {
		b := <-muxes[0].espCh
		held, datagrams = append(held, b), datagrams+len(b.packets)
		for _, block := range b.blocks {
			buffers[block] = true
		}
	}
	retained := int64(len(held)*batchBytes + len(buffers)*readBufferSize)
	if datagrams != 4*44 || len(held) != 2 || len(buffers) != 4 || muxes[0].espHeld.Load() != retained || hub.held.Load() != retained {
		t.Fatalf("%d batches hold %d of %d datagrams in %d buffers, the session is charged %d and the hub %d, want 2 batches holding the 4 buffers and charged what they retain, %d",
			len(held), datagrams, 4*44, len(buffers), muxes[0].espHeld.Load(), hub.held.Load(), retained)
	}
	for _, b := range held {
		b.Release()
	}
	if muxes[0].espHeld.Load() != 0 || hub.held.Load() != 0 {
		t.Fatalf("once both batches are released the session holds %d bytes and the hub %d", muxes[0].espHeld.Load(), hub.held.Load())
	}
}

// reads of drawn coalesced buffers for drawn sessions, the batches of several reads held at once and then released together from as many goroutines while the next read dispatches:
// no receive buffer lies in two batches held at once, the hub holds what the batches it queued retain, and once every batch is released nothing is held
func TestEachBufferIsChargedOnceUnderConcurrentRelease(t *testing.T) {
	hub, reads, muxes := walkHub(t, ReceiveBudget(0, burstHostMemory), 4)
	draw := rand.New(rand.NewPCG(7, 11))
	var held []*Received
	for turn := range 64 {
		read := make([]groMessage, 1+draw.IntN(4))
		for i := range read {
			read[i] = groMessage{spi: uint32(boundSPI + draw.IntN(len(muxes))), segments: 2 + draw.IntN(43), size: espDatagram}
		}
		var releasing sync.WaitGroup
		if turn%4 == 3 {
			for _, b := range held {
				releasing.Go(b.Release)
			}
			held = nil
		}
		send(reads, read)
		releasing.Wait()
		held = taken(t, held, muxes...)
		var charged int64
		for _, b := range held {
			charged += int64(b.charge)
		}
		if got := hub.held.Load(); got != charged || droppedTotal(hub) != 0 {
			t.Fatalf("turn %d: the hub holds %d bytes and dropped %d datagrams, want the %d its held batches retain and none", turn, got, droppedTotal(hub), charged)
		}
	}
	var releasing sync.WaitGroup
	for _, b := range held {
		releasing.Go(b.Release)
	}
	releasing.Wait()
	for i, m := range muxes {
		if got := m.espHeld.Load(); got != 0 {
			t.Fatalf("session %d holds %d bytes once every batch is released", i, got)
		}
	}
	if got := hub.held.Load(); got != 0 {
		t.Fatalf("the hub holds %d bytes once every batch is released", got)
	}
}
