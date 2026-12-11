// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package transport

import (
	"encoding/binary"
	"slices"
	"strings"
	"testing"
)

// dropHub is a hub whose one mux, named example/gateway, took the SPI espTo names for mux 0, with each cause's report due
func dropHub() (*Hub, *Mux) {
	h, muxes := ecnHub(1)
	for i := range h.reported {
		h.reported[i].Store(-int64(dropReportInterval))
	}
	muxes[0].SetPeer("example/gateway")
	return h, muxes[0]
}

// a read a session drops is reported with the socket it came on and, last, the SPI and sequence number of the last datagram dropped,
// whether the session's room refused the datagrams before a batch held them, its queue had no slot for their batch, or it closed once their batch held them,
// and a datagram too short for a sequence number reports 0 for it, though the next datagram of its buffer lies right behind it
func TestDropReportNamesTheLastDatagramDroppedAndItsSocket(t *testing.T) {
	short := binary.BigEndian.AppendUint32(nil, 1)
	for _, c := range []struct {
		name      string
		socket    socketKind
		prepare   func(*Mux)
		datagrams [][]byte
		dropped   int
		socketed  string
		header    string
	}{
		{"past the session's room", socketShared, func(m *Mux) { m.espHeld.Store(espHeldBytes) },
			[][]byte{espTo(0, 5), espTo(0, 6), espTo(0, 9)}, 3, "cause=borrow_limit peer=example/gateway socket=shared ", " spi=00000001 seq=9\n"},
		{"a full queue", socketPair, func(m *Mux) { m.espCh = make(chan *Received) },
			[][]byte{espTo(0, 7), espTo(0, 8)}, 2, "cause=queue_full peer=example/gateway socket=pair ", " spi=00000001 seq=8\n"},
		{"a session closed once their batch held them", socketPair, func(m *Mux) { m.closed.Store(true) },
			[][]byte{espTo(0, 3), espTo(0, 4)}, 2, "cause=closed peer=example/gateway socket=pair ", " spi=00000001 seq=4\n"},
		// the datagram behind the short one is of an SPI no mux holds, which the hub refuses rather than drops
		{"a datagram too short for a sequence number", socketShared, func(m *Mux) { m.espCh = make(chan *Received) },
			[][]byte{espTo(0, 2), short, espTo(5, 9)}, 2, "cause=queue_full peer=example/gateway socket=shared ", " spi=00000001 seq=0\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			logs := captureTransportLogs(t)
			h, m := dropHub()
			c.prepare(m)
			var blocks []*rxBlock
			h.receiveLoop(c.socket, laidRead(c.datagrams, len(c.datagrams), &blocks), func(error) {})
			if got := droppedTotal(h); got != uint64(c.dropped) {
				t.Fatalf("the hub dropped %d of the read's %d datagrams, want %d", got, len(c.datagrams), c.dropped)
			}
			if lines := strings.SplitAfter(logs.String(), "\n"); !slices.ContainsFunc(lines, func(line string) bool {
				return strings.Contains(line, c.socketed) && strings.HasSuffix(line, c.header)
			}) {
				t.Errorf("no line carries %q and ends in %q:\n%s", c.socketed, c.header, logs.String())
			}
		})
	}
}

// an IKE datagram's drop names no SPI or sequence number, which IKE does not carry where ESP does
func TestIKEDropReportNamesNoESPHeader(t *testing.T) {
	logs := captureTransportLogs(t)
	h, m := dropHub()
	h.noteDrop(drop{cause: dropIKEQueue, mux: m, socket: socketShared, datagrams: 1})
	if line := logs.String(); !strings.Contains(line, "cause=ike_queue ") || strings.Contains(line, " spi=") || strings.Contains(line, " seq=") {
		t.Errorf("the IKE drop drew %q, want its cause and no SPI or sequence number", line)
	}
}

// a batch names the socket it was read from, the one every peer shares or one connected to its peer
func TestBatchNamesTheSocketItWasReadFrom(t *testing.T) {
	for _, socket := range []socketKind{socketShared, socketPair} {
		h, muxes := ecnHub(1)
		var blocks []*rxBlock
		h.receiveLoop(socket, laidRead([][]byte{espTo(0, 1)}, 1, &blocks), func(error) {})
		batch := queued(t, muxes[0])
		if got := batch.Socket(); got != string(socket) {
			t.Errorf("a batch read from the %s socket names %q", socket, got)
		}
		batch.Release()
	}
}
