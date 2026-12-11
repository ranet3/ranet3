// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package transport

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/esp"
)

func newEncapNarrowingHub(t *testing.T) *Hub {
	t.Helper()
	hub, err := NewHub(0, Runtime{Prepare: testPrepare()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := hub.Close(); err != nil {
			t.Errorf("close hub: %v", err)
		}
	})
	return hub
}

func newEncapNarrowingMux(t *testing.T, hub *Hub) *Mux {
	t.Helper()
	mux, err := hub.NewMux(net.IPv4(127, 0, 0, 1), 4500)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := mux.Close(); err != nil {
			t.Errorf("close mux: %v", err)
		}
	})
	return mux
}

func sendEncapNarrowingDatagram(t *testing.T, hub *Hub, datagram []byte) {
	t.Helper()
	dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: hub.LocalAddr().(*net.UDPAddr).Port}
	peer, err := net.DialUDP("udp4", nil, dst)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	if _, err := peer.Write(datagram); err != nil {
		t.Fatal(err)
	}
}

func receiveEncapNarrowingESP(t *testing.T, mux *Mux) []byte {
	t.Helper()
	var batch *Received
	select {
	case batch = <-mux.espCh:
	case <-time.After(arrivalBudget):
		t.Fatal("ESP batch not queued within arrival budget")
	}
	defer batch.Release()
	packets := batch.Packets()
	if len(packets) != 1 {
		t.Fatalf("queued %d ESP packets, want 1", len(packets))
	}
	return bytes.Clone(packets[0])
}

func TestRegisteredSPIsQueueEncapsulationShortDatagrams(t *testing.T) {
	hub := newEncapNarrowingHub(t)
	mux := newEncapNarrowingMux(t, hub)

	const espSPI = uint32(0x11223344)
	key := bytes.Repeat([]byte{0x42}, 36)
	child := esp.ChildSA{
		EncrID:      esp.ENCRChaCha20Poly1305,
		LocalSPI:    espSPI,
		RemoteSPI:   espSPI,
		InboundKey:  key,
		OutboundKey: key,
	}
	inbound, err := esp.NewInbound(child)
	if err != nil {
		t.Fatal(err)
	}
	outbound, err := esp.NewOutbound(child)
	if err != nil {
		t.Fatal(err)
	}
	if err := mux.RegisterESP(espSPI); err != nil {
		t.Fatal(err)
	}

	shortESP := make([]byte, 4)
	binary.BigEndian.PutUint32(shortESP, espSPI)
	sendEncapNarrowingDatagram(t, hub, shortESP)
	queuedESP := receiveEncapNarrowingESP(t, mux)
	if !bytes.Equal(queuedESP, shortESP) {
		t.Fatalf("queued ESP = %x, want %x", queuedESP, shortESP)
	}
	if _, _, err := inbound.Open(queuedESP); err == nil {
		t.Fatal("ESP parser accepted a four-byte SPI-only datagram")
	}

	validESP, err := outbound.Seal([]byte("valid"), esp.NextHeaderIPv4)
	if err != nil {
		t.Fatal(err)
	}
	sendEncapNarrowingDatagram(t, hub, validESP)
	queuedESP = receiveEncapNarrowingESP(t, mux)
	plain, _, err := inbound.Open(queuedESP)
	if err != nil {
		t.Fatalf("valid ESP after the short datagram: %v", err)
	}
	if !bytes.Equal(plain, []byte("valid")) {
		t.Fatalf("opened ESP payload = %q, want %q", plain, "valid")
	}

	const ikeSPI = uint64(0x1122334455667788)
	if err := mux.RegisterIKE(ikeSPI); err != nil {
		t.Fatal(err)
	}
	markedIKE := make([]byte, 12)
	binary.BigEndian.PutUint64(markedIKE[4:], ikeSPI)
	sendEncapNarrowingDatagram(t, hub, markedIKE)
	queuedIKE, _, err := mux.RecvIKEFromUntil(time.Now().Add(arrivalBudget))
	if err != nil {
		t.Fatal(err)
	}
	if len(queuedIKE) != 8 || binary.BigEndian.Uint64(queuedIKE) != ikeSPI {
		t.Fatalf("queued IKE payload = %x, want the eight-byte SPI", queuedIKE)
	}
}

func TestMuxRetireDoesNotRouteInFlightESPToReplacementQueue(t *testing.T) {
	hub := newEncapNarrowingHub(t)
	const spi = uint32(0x55667788)

	retired := newEncapNarrowingMux(t, hub)
	if err := retired.RegisterESP(spi); err != nil {
		t.Fatal(err)
	}
	if err := retired.Close(); err != nil {
		t.Fatal(err)
	}
	// the hub holds spi back after Close until the retired mux confirms its old keys are removed
	retired.UnregisterESP(spi)
	inFlightTables := hub.tables.Load()

	replacement := newEncapNarrowingMux(t, hub)
	if err := replacement.RegisterESP(spi); err != nil {
		t.Fatal(err)
	}
	packet := make([]byte, 4)
	binary.BigEndian.PutUint32(packet, spi)
	if owner := inFlightTables.esp[spi]; owner != nil {
		if !dispatched(owner, testBatch(&hub.pool, packet)) {
			t.Fatal("in-flight ESP packet was not queued")
		}
	}
	select {
	case batch := <-replacement.espCh:
		batch.Release()
		t.Fatal("in-flight ESP packet reached the replacement mux")
	default:
	}
}
