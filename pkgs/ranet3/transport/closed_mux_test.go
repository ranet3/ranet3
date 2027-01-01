// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package transport

import (
	"encoding/binary"
	"errors"
	"net"
	"runtime"
	"testing"
	"time"
	"weak"
)

const (
	// closedMuxes is how many muxes the test fills and closes, each with the ESP SPI closedMuxSPI plus its index
	// and each retires closedMuxReplacedSPI plus its index on the way, as a rekey retires the SA it replaced
	closedMuxes          = 4
	closedMuxSPI         = 0x10000
	closedMuxReplacedSPI = 0x20000
	// retainedDatagramBytes puts each datagram alone in its receive buffer, which its batch then holds whole
	retainedDatagramBytes = 40000
	// closedMuxWait bounds each wait for the receive loop to take what was sent, and closedMuxPoll spaces its looks
	closedMuxWait = 20 * time.Second
	closedMuxPoll = time.Millisecond
	// closedMuxIKESPI is the IKE SPI of the mux whose IKE SA takes a datagram before it closes
	closedMuxIKESPI = 0x0102030405060708
	// openReleaseSPI is the ESP SPI of the mux released while still open
	openReleaseSPI = 0x30000
)

// a mux that closes as a session's end closes it, its ESP SPI still registered and its receive queue full and undrained, keeps its SPI reserved
// the hub holds nothing of the mux for it, so once the session lets go of the mux neither it nor the receive buffers its queue holds is reachable
// an SPI a rekey retired while the mux was open is reserved by nothing
func TestHubKeepsNoClosedMuxOrItsQueue(t *testing.T) {
	network := NewMemoryNetwork()
	hub, err := network.NewHub()
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()
	peer, err := network.ListenUDP(net.IPv4(198, 51, 100, 1))
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	to := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: int(hub.port)}
	closed := make([]weak.Pointer[Mux], closedMuxes)
	for i := range closed {
		closed[i] = fillAndClose(t, hub, peer, to, uint32(closedMuxReplacedSPI+i), uint32(closedMuxSPI+i))
	}
	// the receive loop holds the muxes of its last read until its next, so one more read lets go of the last
	if _, err := peer.WriteToUDP([]byte{natKeepaliveByte}, to); err != nil {
		t.Fatal(err)
	}
	waitClosedMux(t, "the receive loop to read a keepalive", func() bool { return hub.Keepalives() == 1 })
	runtime.GC()
	runtime.GC()
	kept := 0
	for _, m := range closed {
		if m.Value() != nil {
			kept++
		}
	}
	if kept != 0 {
		t.Fatalf("%d of %d closed muxes with a full receive queue are still reachable", kept, closedMuxes)
	}
	next, err := hub.NewMux(net.IPv4(198, 51, 100, 2), 9)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	for i := range closed {
		if err := next.RegisterESP(uint32(closedMuxSPI + i)); err == nil {
			t.Errorf("ESP SPI %08x was taken while its keys were not confirmed removed", closedMuxSPI+i)
		}
		if err := next.RegisterESP(uint32(closedMuxReplacedSPI + i)); err != nil {
			t.Errorf("ESP SPI %08x a rekey retired on an open mux stayed reserved: %v", closedMuxReplacedSPI+i, err)
		}
	}
}

// fillAndClose registers replaced and spi on a new mux of hub and retires replaced, as a rekey does, sends spi ESP from peer until the queue refuses, and closes the mux undrained with spi registered
// it hands back a weak pointer alone, so nothing of the test holds the mux
func fillAndClose(t *testing.T, hub *Hub, peer *MemoryConn, to *net.UDPAddr, replaced, spi uint32) weak.Pointer[Mux] {
	t.Helper()
	at := peer.LocalAddr().(*net.UDPAddr)
	m, err := hub.NewMux(at.IP, at.Port)
	if err != nil {
		t.Fatal(err)
	}
	for _, held := range []uint32{replaced, spi} {
		if err := m.RegisterESP(held); err != nil {
			t.Fatal(err)
		}
	}
	m.UnregisterESP(replaced)
	payload := make([]byte, retainedDatagramBytes)
	binary.BigEndian.PutUint32(payload, spi)
	// twice what the byte bound holds, each datagram charged its whole receive buffer
	const sent = 2 * espHeldBytes / readBufferSize
	dropped := droppedTotal(hub)
	for range sent {
		if _, err := peer.WriteToUDP(payload, to); err != nil {
			t.Fatal(err)
		}
	}
	// each datagram is either charged to the queue or refused, and each batch the queue holds charged its own size too
	waitClosedMux(t, "the receive loop to take every datagram", func() bool {
		return m.espHeld.Load()-int64(len(m.espCh)*batchBytes)+int64(droppedTotal(hub)-dropped)*readBufferSize == sent*readBufferSize
	})
	if droppedTotal(hub) == dropped {
		t.Fatal("the queue took every datagram, so it never filled")
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	return weak.Make(m)
}

func waitClosedMux(t *testing.T, what string, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(closedMuxWait); !done(); time.Sleep(closedMuxPoll) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// a mux whose IKE SA took a datagram and that then closes and is released as a session's end does is not reachable once the receive loop read again
// the receive loop clears the IKE datagrams of a read with its next read, as it clears its chains
func TestReceiveLoopKeepsNoClosedMuxOfAnIKEDatagram(t *testing.T) {
	network := NewMemoryNetwork()
	hub, err := network.NewHub()
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()
	peer, err := network.ListenUDP(net.IPv4(198, 51, 100, 1))
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	to := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: int(hub.port)}
	closed := takeIKEAndClose(t, hub, peer, to, closedMuxIKESPI)
	if _, err := peer.WriteToUDP([]byte{natKeepaliveByte}, to); err != nil {
		t.Fatal(err)
	}
	waitClosedMux(t, "the receive loop to read a keepalive", func() bool { return hub.Keepalives() == 1 })
	runtime.GC()
	runtime.GC()
	if closed.Value() != nil {
		t.Fatal("a closed mux whose IKE SA took a datagram is still reachable after the receive loop read again")
	}
}

// takeIKEAndClose registers spi as the IKE SPI of a new mux of hub, sends it one IKE datagram from peer, waits for the mux's queue to hold it, and closes and releases the mux
// it hands back a weak pointer alone, so nothing of the test holds the mux
func takeIKEAndClose(t *testing.T, hub *Hub, peer *MemoryConn, to *net.UDPAddr, spi uint64) weak.Pointer[Mux] {
	t.Helper()
	at := peer.LocalAddr().(*net.UDPAddr)
	m, err := hub.NewMux(at.IP, at.Port)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.RegisterIKE(spi); err != nil {
		t.Fatal(err)
	}
	// the non-ESP marker and the 28 octets of an IKE header, which opens with the initiator's SPI
	datagram := make([]byte, nonESPMarkerLen+28)
	binary.BigEndian.PutUint64(datagram[nonESPMarkerLen:], spi)
	if _, err := peer.WriteToUDP(datagram, to); err != nil {
		t.Fatal(err)
	}
	waitClosedMux(t, "the mux's IKE SA to take the datagram", func() bool { return len(m.ikeCh) == 1 })
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	m.ReleaseESP()
	return weak.Make(m)
}

// ReleaseESP on a mux still open releases nothing, so the Close after it reserves the ESP SPI the mux holds, and a release after that Close frees it
func TestReleaseOfOpenMuxLeavesItsCloseReserving(t *testing.T) {
	network := NewMemoryNetwork()
	hub, err := network.NewHub()
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()
	m, err := hub.NewMux(net.IPv4(198, 51, 100, 1), 9)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.RegisterESP(openReleaseSPI); err != nil {
		t.Fatal(err)
	}
	m.ReleaseESP()
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	next, err := hub.NewMux(net.IPv4(198, 51, 100, 2), 9)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if err := next.RegisterESP(openReleaseSPI); err == nil {
		t.Fatalf("ESP SPI %08x was taken after a release that ran before its mux closed", openReleaseSPI)
	}
	m.ReleaseESP()
	if err := next.RegisterESP(openReleaseSPI); err != nil {
		t.Fatalf("ESP SPI %08x stayed reserved after a release of its closed mux: %v", openReleaseSPI, err)
	}
}

// the end of a mux marks it done before it draws the queue, so a worker that reads in between gets the cause of that end and no batch, and each batch gives its charge back
func TestDoneMuxHandsOutNoQueuedBatch(t *testing.T) {
	const queued = 64
	broken := errors.New("receive failed")
	for _, end := range []struct {
		name string
		by   func(*testing.T, *Hub, *Mux)
		want error
	}{
		{"its own close", func(t *testing.T, _ *Hub, m *Mux) {
			if err := m.Close(); err != nil {
				t.Error(err)
			}
		}, ErrClosed},
		{"its hub's failed read", func(_ *testing.T, h *Hub, _ *Mux) { h.readFailed(broken) }, broken},
	} {
		t.Run(end.name, func(t *testing.T) {
			hub, err := NewMemoryNetwork().NewHub()
			if err != nil {
				t.Fatal(err)
			}
			defer hub.Close()
			m, err := hub.NewMux(net.IPv4(198, 51, 100, 1), 9)
			if err != nil {
				t.Fatal(err)
			}
			var pool blockPool
			for range queued {
				if !dispatched(m, testBatch(&pool, []byte("queued"))) {
					t.Fatal("the queue refused a batch")
				}
			}
			reads, handed := 0, 0
			// the end calls these once the mux is done and before it draws the queue
			m.OnClose(func() {
				for range queued {
					reads++
					batch, err := m.RecvESPBatchConcurrent()
					if batch != nil {
						handed++
						batch.Release()
					} else if !errors.Is(err, end.want) {
						t.Errorf("a mux that is done answered %v, want %v", err, end.want)
					}
				}
			})
			end.by(t, hub, m)
			if reads != queued || handed != 0 {
				t.Errorf("%d reads of a mux that is done got %d batches, want %d reads and none", reads, handed, queued)
			}
			if held, all := m.espHeld.Load(), hub.ReceiveStorage().Held; held != 0 || all != 0 {
				t.Errorf("%d bytes are still charged to the mux and %d to the hub after the end", held, all)
			}
		})
	}
}
