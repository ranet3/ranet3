// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package transport

import (
	"fmt"
	"testing"
	"time"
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
