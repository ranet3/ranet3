// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"encoding/binary"
	"errors"
	"net"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/transport"
)

// receivedSPI is the SPI the datagrams receivedBatches reads carry
const receivedSPI = 0x1000

// receivedBatches is count batches of one datagram each read off a memory hub, which a test hands the emitter as a worker would, each datagram's fifth byte its index
// a datagram past them is read too, so every block the batches lie in is one the reader read past, which a release puts back in the pool and the memory hub overwrites
func receivedBatches(t *testing.T, count int) []*transport.Received {
	t.Helper()
	read := memoryReader(t, receivedSPI)
	batches := make([]*transport.Received, 0, count)
	for i := range count + 1 {
		datagram := binary.BigEndian.AppendUint32(nil, receivedSPI)
		batches = append(batches, read(append(datagram, byte(i), 0, 0, 0)))
	}
	batches[count].Release()
	return batches[:count]
}

// memoryPeer is a memory hub and the socket of one peer on its network
type memoryPeer struct {
	hub    *transport.Hub
	socket *transport.MemoryConn
}

func newMemoryPeer(t *testing.T) memoryPeer {
	t.Helper()
	network := transport.NewMemoryNetwork()
	hub, err := network.NewHub()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hub.Close() })
	socket, err := network.ListenUDP(net.IPv4(127, 0, 0, 1))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = socket.Close() })
	return memoryPeer{hub: hub, socket: socket}
}

// mux is a mux of the hub to the peer that took the ESP SPI spi
func (p memoryPeer) mux(t *testing.T, spi uint32) *transport.Mux {
	t.Helper()
	at := p.socket.LocalAddr().(*net.UDPAddr)
	mux, err := p.hub.NewMux(at.IP, at.Port)
	if err != nil {
		t.Fatal(err)
	}
	if err := mux.RegisterESP(spi); err != nil {
		t.Fatal(err)
	}
	return mux
}

func (p memoryPeer) send(t *testing.T, datagram []byte) {
	t.Helper()
	to := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: p.hub.LocalAddr().(*net.UDPAddr).Port}
	if _, err := p.socket.WriteToUDP(datagram, to); err != nil {
		t.Fatal(err)
	}
}

// memoryReader sends each datagram it is handed to a mux of a memory hub that took the ESP SPI spi, and returns the batch the mux reads of it
func memoryReader(t *testing.T, spi uint32) func(datagram []byte) *transport.Received {
	t.Helper()
	peer := newMemoryPeer(t)
	mux := peer.mux(t, spi)
	return func(datagram []byte) *transport.Received {
		t.Helper()
		peer.send(t, datagram)
		batch, err := mux.RecvESPBatchConcurrent()
		if err != nil {
			t.Fatal(err)
		}
		return batch
	}
}

// datagramBatch is a batch of n datagrams, as a mux hands one to the emitter
type datagramBatch struct{ n int }

func (b *datagramBatch) Packets() [][]byte { return make([][]byte, b.n) }

// one emit merges batches of different lengths, read off the shared socket and a peer's own alike,
// and each result is found in the batch its datagram came in, so a drop warning names that batch's socket and not a neighbour's
func TestEachResultIsFoundInTheBatchItsDatagramCameIn(t *testing.T) {
	batches := []*datagramBatch{{n: 2}, {n: 1}, {n: 3}}
	for i, want := range []int{0, 0, 1, 2, 2, 2} {
		if got, ok := batchOf(batches, i); !ok || got != batches[want] {
			t.Errorf("result %d is found in batch %d, want %d", i, slices.Index(batches, got), want)
		}
	}
	if got, ok := batchOf(batches, 6); ok {
		t.Errorf("a result past the batches is found in batch %d", slices.Index(batches, got))
	}
}

const (
	receiveShutdownWait = time.Second
	receiveEmitterWait  = 20 * time.Millisecond
	// receiveCloseWait bounds the wait for a receive to end after its mux closed, for the hub to read a datagram, and for a worker to reach the batch a close waits for
	receiveCloseWait = 10 * time.Second
	// receiveWork is how long a worker is busy with a batch where a test closes the mux under it, which makes it likely that the queue still holds batches then
	receiveWork = 5 * time.Microsecond
)

type failingReceiveMux struct {
	batches    []*transport.Received
	next       atomic.Uint32
	secondDone chan struct{}
	closed     chan struct{}
	closeOnce  sync.Once
	err        error
}

func (m *failingReceiveMux) RecvESPBatchConcurrent() (*transport.Received, error) {
	switch m.next.Add(1) {
	case 1:
		return m.batches[0], nil
	case 2:
		return m.batches[1], nil
	case 3:
		select {
		case <-m.secondDone:
			return nil, m.err
		case <-m.closed:
			return nil, transport.ErrClosed
		}
	default:
		<-m.closed
		return nil, transport.ErrClosed
	}
}

func (m *failingReceiveMux) Close() error {
	m.closeOnce.Do(func() { close(m.closed) })
	return nil
}

func TestReceiveErrorClosesWorkersAfterOutOfOrderCompletion(t *testing.T) {
	batches := receivedBatches(t, 2)
	raw := [2][]byte{batches[0].Packets()[0], batches[1].Packets()[0]}
	shutdownErr := errors.New("receive failed")
	mux := &failingReceiveMux{
		batches: batches, secondDone: make(chan struct{}),
		closed: make(chan struct{}), err: shutdownErr,
	}
	firstStarted := make(chan struct{})
	releaseFirst := make(chan struct{})
	emitterStarted := make(chan struct{})
	releaseEmitter := make(chan struct{})
	var release, unblockEmitter sync.Once
	done := make(chan error, 1)
	finished := make(chan struct{})
	var returned, emittedAfterReturn atomic.Bool
	var emitted atomic.Int32
	emittedIDs := make(chan error, 2)
	ticketErrors := [2]error{errors.New("ticket 0"), errors.New("ticket 1")}
	t.Cleanup(func() {
		release.Do(func() { close(releaseFirst) })
		unblockEmitter.Do(func() { close(releaseEmitter) })
		_ = mux.Close()
		select {
		case <-finished:
		case <-time.After(receiveShutdownWait):
			t.Error("receive workers did not end during cleanup")
		}
	})
	go func() {
		err := receiveESP(mux, 2, func(packets [][]byte, results []inboundDecrypted) []inboundDecrypted {
			if packets[0][4] == 0 {
				close(firstStarted)
				<-releaseFirst
			} else {
				<-firstStarted
				close(mux.secondDone)
			}
			return append(results[:0], inboundDecrypted{Err: ticketErrors[packets[0][4]]})
		}, func(results []inboundDecrypted, _ []inboundECN, _ netstack.Hold) {
			if returned.Load() {
				emittedAfterReturn.Store(true)
			}
			for _, result := range results {
				emittedIDs <- result.Err
				if emitted.Add(1) == 1 {
					close(emitterStarted)
					<-releaseEmitter
				}
			}
		})
		returned.Store(true)
		done <- err
		close(finished)
	}()

	select {
	case <-mux.secondDone:
	case <-time.After(receiveShutdownWait):
		t.Fatal("ticket 1 did not finish before ticket 0")
	}
	select {
	case <-mux.closed:
	case <-time.After(receiveShutdownWait):
		t.Fatal("the first receive error did not close the mux")
	}
	release.Do(func() { close(releaseFirst) })
	select {
	case <-emitterStarted:
	case <-time.After(receiveShutdownWait):
		t.Fatal("the emitter did not reach ticket 0")
	}
	select {
	case <-done:
		t.Fatal("receive returned while its emitter was still running")
	case <-time.After(receiveEmitterWait):
	}
	unblockEmitter.Do(func() { close(releaseEmitter) })
	select {
	case err := <-done:
		if !errors.Is(err, shutdownErr) {
			t.Errorf("receive returned %v, want the first worker error", err)
		}
	case <-time.After(receiveShutdownWait):
		t.Fatal("the workers or emitter did not end after mux close")
	}
	if emittedAfterReturn.Load() || emitted.Load() != 2 {
		t.Errorf("emitted %d results, after return %t", emitted.Load(), emittedAfterReturn.Load())
	}
	for i, want := range ticketErrors {
		select {
		case got := <-emittedIDs:
			if got != want {
				t.Errorf("emission %d = %v, want %v", i, got, want)
			}
		default:
			t.Errorf("emission %d missing", i)
		}
	}
	for i, packet := range raw {
		for _, b := range packet {
			if b != 0xa5 {
				t.Errorf("batch %d was not released to the poisoned pool", i)
				break
			}
		}
	}
}

// the close of a mux draws what the queue still holds while the workers draw from it too, and the receive ends whatever the moment of the close
// a worker that took a batch behind one the close drew would leave it with the emitter for good, and once the emitter holds every batch no worker reads the mux again
func TestReceiveEndsWheneverItsMuxCloses(t *testing.T) {
	const workers, queued, closes = 2, 64, 500
	peer := newMemoryPeer(t)
	for n := range closes {
		spi := receivedSPI + uint32(n)
		mux := peer.mux(t, spi)
		for i := range queued {
			held := peer.hub.ReceiveStorage().Held
			peer.send(t, append(binary.BigEndian.AppendUint32(nil, spi), byte(i), 0, 0, 0))
			// the hub read each datagram before the next is sent, so each is a batch of its own
			for began := time.Now(); peer.hub.ReceiveStorage().Held == held; runtime.Gosched() {
				if time.Since(began) > receiveCloseWait {
					t.Fatalf("close %d: the hub did not read datagram %d", n, i)
				}
			}
		}
		closing := make(chan struct{})
		done := make(chan error, 1)
		go func() {
			done <- receiveESP(mux, workers, func(packets [][]byte, results []inboundDecrypted) []inboundDecrypted {
				if int(packets[0][4]) == n%(queued/2) {
					close(closing)
				}
				for began := time.Now(); time.Since(began) < receiveWork; {
				}
				return append(results[:0], make([]inboundDecrypted, len(packets))...)
			}, func([]inboundDecrypted, []inboundECN, netstack.Hold) {})
		}()
		select {
		case <-closing:
		case <-time.After(receiveCloseWait):
			t.Fatalf("close %d: no worker reached the batch the close waits for", n)
		}
		_ = mux.Close()
		select {
		case err := <-done:
			if !errors.Is(err, transport.ErrClosed) {
				t.Fatalf("close %d: the receive ended with %v, want ErrClosed", n, err)
			}
		case <-time.After(receiveCloseWait):
			t.Fatalf("close %d: the receive did not end", n)
		}
	}
	if held := peer.hub.ReceiveStorage().Held; held != 0 {
		t.Errorf("the hub still counts %d bytes of receive storage after every receive ended", held)
	}
}
