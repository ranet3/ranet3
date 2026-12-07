// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package transport

import (
	"encoding/binary"
	"net"
	"testing"
)

// boundSPI is the ESP SPI of the first mux the receive bound tests fill, each next mux taking the next SPI
const boundSPI = 0x40000

// fillStalled registers boundSPI plus its index on each of muxes and sends each twice what espHeldBytes holds in datagrams alone in their receive buffers, which nothing reads
// it returns once the receive loop has read the keepalive sent after the last of them, and so every one before it
func fillStalled(t *testing.T, hub *Hub, peer *MemoryConn, to *net.UDPAddr, muxes []*Mux) {
	t.Helper()
	keepalives := hub.Keepalives()
	payload := make([]byte, retainedDatagramBytes)
	for i, m := range muxes {
		if err := m.RegisterESP(uint32(boundSPI + i)); err != nil {
			t.Fatal(err)
		}
		binary.BigEndian.PutUint32(payload, uint32(boundSPI+i))
		for range 2 * espHeldBytes / readBufferSize {
			if _, err := peer.WriteToUDP(payload, to); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := peer.WriteToUDP([]byte{natKeepaliveByte}, to); err != nil {
		t.Fatal(err)
	}
	waitClosedMux(t, "the receive loop to read every datagram", func() bool { return hub.Keepalives() == keepalives+1 })
}

func newBoundHub(t *testing.T) (*Hub, *MemoryConn, *net.UDPAddr) {
	t.Helper()
	network := NewMemoryNetwork()
	hub, err := network.NewHub()
	if err != nil {
		t.Fatal(err)
	}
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

// twice as many muxes as receiveHeldBytes holds at espHeldBytes each, every session behind with its queue never read, together hold no more receive storage than receiveHeldBytes
// a node holds a mux for each session, and with a bound on each alone the storage grows with the sessions past the host's memory
func TestHubBoundsTheReceiveStorageOfAllItsMuxes(t *testing.T) {
	hub, peer, to := newBoundHub(t)
	muxes := openBoundMuxes(t, hub, 2*receiveHeldBytes/espHeldBytes)
	fillStalled(t, hub, peer, to, muxes)
	var held int64
	for _, m := range muxes {
		held += m.espHeld.Load()
	}
	if held > receiveHeldBytes {
		t.Fatalf("%d muxes whose queues nobody reads hold %d bytes of receive storage, past the hub's bound of %d", len(muxes), held, receiveHeldBytes)
	}
	if hub.Dropped() == 0 {
		t.Fatal("the hub refused nothing, so no queue filled")
	}
}

// a mux under its share takes a datagram while every other mux of the hub holds its whole share and nothing reads them
// and the muxes' close gives back to the hub what their queues held, so a session's end leaves none of the bound taken
func TestReceiveBoundLeavesEachMuxItsShare(t *testing.T) {
	hub, peer, to := newBoundHub(t)
	muxes := openBoundMuxes(t, hub, 2*receiveHeldBytes/espHeldBytes+1)
	stalled, healthy := muxes[:len(muxes)-1], muxes[len(muxes)-1]
	fillStalled(t, hub, peer, to, stalled)
	share := hub.share()
	for i, m := range stalled {
		if held := m.espHeld.Load(); held > share || held <= share-readBufferSize-int64(batchBytes) {
			t.Fatalf("stalled mux %d holds %d bytes, want its share of %d less at most one batch", i, held, share)
		}
	}
	if err := healthy.RegisterESP(boundSPI - 1); err != nil {
		t.Fatal(err)
	}
	dropped, keepalives := hub.Dropped(), hub.Keepalives()
	payload := make([]byte, retainedDatagramBytes)
	binary.BigEndian.PutUint32(payload, boundSPI-1)
	if _, err := peer.WriteToUDP(payload, to); err != nil {
		t.Fatal(err)
	}
	if _, err := peer.WriteToUDP([]byte{natKeepaliveByte}, to); err != nil {
		t.Fatal(err)
	}
	waitClosedMux(t, "the receive loop to read the datagram", func() bool { return hub.Keepalives() == keepalives+1 })
	if hub.Dropped() != dropped || len(healthy.espCh) != 1 {
		t.Fatalf("the mux under its share was refused while the others held theirs: %d refused, %d batches queued", hub.Dropped()-dropped, len(healthy.espCh))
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
