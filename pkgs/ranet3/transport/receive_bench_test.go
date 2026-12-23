// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package transport

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/packet"
)

const (
	// benchDatagramSize is the size of each ESP datagram the hub benchmark hands the receive loop
	benchDatagramSize = 1400
	// benchGROSegments is the datagrams of one GRO message of the benchmark, which spreads a vector over 3 blocks
	benchGROSegments = 43
)

// BenchmarkHubReceivesESP runs the hub's receive loop on the benchmark's goroutine over vectors of ESP datagrams from a stranger's address, one vector an op
// on the SPI of the hub's one mux, with every outer ECN field Not-ECT, ECT(0) or CE, and on an SPI no mux holds, as a flood is
// the receive function takes the batch of the vector before and releases it only once it has refilled the blocks for the next
// each vector lies in blocks of the hub's pool as a reader leaves them, espSendBatch datagrams in GRO messages of benchGROSegments, espSendBatch in a block each as a shared socket without GRO reads them, or one a call as darwin reads
// in the GRO arms of a mux's SPI the batch holds the blocks its datagrams share, so each refill finds them held and takes fresh ones from the pool, as a reader does whose last batch is still on its way to the tun
// in the arms of a datagram a block each datagram is alone in its block and the batch takes a copy of it from the pool instead, and the arm of an unknown SPI makes no batch, so each refill of these keeps every block
// a block is laid out only when the pool makes it, since the kernel's write into it is no cost of the loop's, and goes back to the pool unpoisoned, as a hub on a socket puts it back
func BenchmarkHubReceivesESP(b *testing.B) {
	for _, bench := range []struct {
		name             string
		spi              uint32
		ecn              packet.ECN
		vector, perBlock int
	}{
		{"a mux's SPI", knownSPI, packet.NotECT, espSendBatch, benchGROSegments},
		{"a mux's SPI under ECT(0)", knownSPI, packet.ECT0, espSendBatch, benchGROSegments},
		{"a mux's SPI under CE", knownSPI, packet.CE, espSendBatch, benchGROSegments},
		{"an unknown SPI", strayedSPI, packet.NotECT, espSendBatch, benchGROSegments},
		{"a mux's SPI a block each", knownSPI, packet.NotECT, espSendBatch, 1},
		{"a mux's SPI one a call", knownSPI, packet.NotECT, 1, 1},
	} {
		b.Run(bench.name, func(b *testing.B) {
			network := NewMemoryNetwork()
			p := network.hold(netip.Addr{})
			hub := startHub(&memoryBind{network: network, port: p}, nil, p.port, Runtime{})
			defer hub.Close()
			hub.pool.poison = nil
			mux, err := hub.NewMux(net.ParseIP("192.0.2.1"), 4500)
			if err != nil {
				b.Fatal(err)
			}
			if err := mux.RegisterESP(knownSPI); err != nil {
				b.Fatal(err)
			}
			datagram := binary.BigEndian.AppendUint32(nil, bench.spi)
			datagram = append(datagram, make([]byte, benchDatagramSize-len(datagram))...)
			source := netip.MustParseAddrPort("198.51.100.7:4500")
			slots := make([]*rxBlock, (bench.vector+bench.perBlock-1)/bench.perBlock)
			vectors, taken := 0, 0
			receive := func(pool *blockPool, bufs [][]byte, sizes []int, endpoints []Endpoint, records []receiveRecord, _ *refusals) (int, error) {
				var held *Received
				select {
				case held = <-mux.espCh:
					if (held.ECN() != nil) != (bench.ecn != packet.NotECT) {
						b.Fatalf("the batch under %v holds %d outer ECN fields", bench.ecn, len(held.ECN()))
					}
					if packets := held.Packets(); len(packets) != bench.vector {
						b.Fatalf("the session took %d datagrams, want the vector of %d", len(packets), bench.vector)
					}
					taken++
				default:
				}
				if vectors == b.N {
					if held != nil {
						held.Release()
					}
					return 0, net.ErrClosed
				}
				vectors++
				for k := range slots {
					// a block the pool hands again still holds the datagrams laid in it
					if pool.refill(&slots[k]) && binary.BigEndian.Uint32(slots[k].data) != bench.spi {
						for offset := 0; offset+len(datagram) <= len(slots[k].data); offset += len(datagram) {
							copy(slots[k].data[offset:], datagram)
						}
					}
				}
				if held != nil {
					held.Release()
				}
				for i := range bench.vector {
					block, offset := slots[i/bench.perBlock], i%bench.perBlock*len(datagram)
					bufs[i], sizes[i], endpoints[i] = block.data[offset:offset+len(datagram)], len(datagram), nil
					records[i] = receiveRecord{source: source, ecn: bench.ecn, block: block}
				}
				return bench.vector, nil
			}
			b.SetBytes(int64(bench.vector * benchDatagramSize))
			b.ReportAllocs()
			b.ResetTimer()
			hub.receiveLoop(socketShared, receive, func(error) {})
			if bench.spi == knownSPI && taken != vectors {
				b.Fatalf("the session took %d of %d vectors", taken, vectors)
			}
		})
	}
}

// BenchmarkHubReceivesESPOfMuxes runs the hub's receive loop on the benchmark's goroutine over vectors of ESP datagrams of several muxes' SPIs in turn, one vector an op, as a shared socket reads many sessions at once
// each vector holds espSendBatch datagrams in as many GRO messages as the hub has muxes, each message of the next mux's SPI in a block of its own, so the loop makes a chain for each mux and dispatches them in the order they ended
// the receive function takes each mux's batch of the vector before and releases them only once it has refilled the blocks for the next, as BenchmarkHubReceivesESP does
func BenchmarkHubReceivesESPOfMuxes(b *testing.B) {
	for _, bench := range []struct {
		name  string
		muxes int
	}{
		{"4 muxes' SPIs", 4},
		{"16 muxes' SPIs", 16},
	} {
		b.Run(bench.name, func(b *testing.B) {
			network := NewMemoryNetwork()
			p := network.hold(netip.Addr{})
			hub := startHub(&memoryBind{network: network, port: p}, nil, p.port, Runtime{})
			defer hub.Close()
			hub.pool.poison = nil
			muxes := make([]*Mux, bench.muxes)
			for k := range muxes {
				m, err := hub.NewMux(net.IPv4(192, 0, 2, byte(1+k)), 4500)
				if err != nil {
					b.Fatal(err)
				}
				if err := m.RegisterESP(knownSPI + uint32(k)); err != nil {
					b.Fatal(err)
				}
				muxes[k] = m
			}
			perBlock := espSendBatch / bench.muxes
			source := netip.MustParseAddrPort("198.51.100.7:4500")
			slots := make([]*rxBlock, bench.muxes)
			held := make([]*Received, 0, bench.muxes)
			vectors, taken := 0, 0
			receive := func(pool *blockPool, bufs [][]byte, sizes []int, endpoints []Endpoint, records []receiveRecord, _ *refusals) (int, error) {
				held = held[:0]
				for _, m := range muxes {
					select {
					case r := <-m.espCh:
						if packets := r.Packets(); len(packets) != perBlock {
							b.Fatalf("a session took %d datagrams, want its message of %d", len(packets), perBlock)
						}
						held = append(held, r)
						taken++
					default:
					}
				}
				if vectors == b.N {
					for _, r := range held {
						r.Release()
					}
					return 0, net.ErrClosed
				}
				vectors++
				for k := range slots {
					// a block the pool hands again may hold another mux's datagrams
					if spi := knownSPI + uint32(k); pool.refill(&slots[k]) && binary.BigEndian.Uint32(slots[k].data) != spi {
						for offset := 0; offset+benchDatagramSize <= len(slots[k].data); offset += benchDatagramSize {
							binary.BigEndian.PutUint32(slots[k].data[offset:], spi)
						}
					}
				}
				for _, r := range held {
					r.Release()
				}
				for i := range espSendBatch {
					block, offset := slots[i/perBlock], i%perBlock*benchDatagramSize
					bufs[i], sizes[i], endpoints[i] = block.data[offset:offset+benchDatagramSize], benchDatagramSize, nil
					records[i] = receiveRecord{source: source, ecn: packet.NotECT, block: block}
				}
				return espSendBatch, nil
			}
			b.SetBytes(int64(espSendBatch * benchDatagramSize))
			b.ReportAllocs()
			b.ResetTimer()
			hub.receiveLoop(socketShared, receive, func(error) {})
			if taken != vectors*bench.muxes {
				b.Fatalf("the sessions took %d of %d batches", taken, vectors*bench.muxes)
			}
		})
	}
}

// BenchmarkHubReceivesUnclaimedIKE runs the hub's receive loop on the benchmark's goroutine over vectors of IKE datagrams that no mux claimed, one vector an op, as peers that dial or a flood send them
// to a hub that listens, whose queue is read empty before each vector, and to one that refuses them
func BenchmarkHubReceivesUnclaimedIKE(b *testing.B) {
	for _, listening := range []bool{true, false} {
		b.Run(map[bool]string{true: "listening", false: "not listening"}[listening], func(b *testing.B) {
			network := NewMemoryNetwork()
			p := network.hold(netip.Addr{})
			hub := startHub(&memoryBind{network: network, port: p}, nil, p.port, Runtime{})
			defer hub.Close()
			var unclaimed <-chan Unclaimed
			if listening {
				unclaimed = hub.Listen()
			}
			datagram := make([]byte, benchDatagramSize)
			binary.BigEndian.PutUint64(datagram[nonESPMarkerLen:], 1)
			endpoint := newMemoryEndpoint(netip.MustParseAddrPort("198.51.100.7:4500"))
			vectors, taken := 0, 0
			receive := func(_ *blockPool, bufs [][]byte, sizes []int, endpoints []Endpoint, _ []receiveRecord, _ *refusals) (int, error) {
				for len(unclaimed) != 0 {
					<-unclaimed
					taken++
				}
				if vectors == b.N {
					return 0, net.ErrClosed
				}
				vectors++
				for i := range unclaimedQueueSize {
					bufs[i], sizes[i], endpoints[i] = datagram, len(datagram), endpoint
				}
				return unclaimedQueueSize, nil
			}
			b.ReportAllocs()
			b.ResetTimer()
			hub.receiveLoop(socketShared, receive, func(error) {})
			if all := vectors * unclaimedQueueSize; taken+int(hub.Refused()) != all || listening != (taken == all) {
				b.Fatalf("the responder took %d and the hub refused %d of %d datagrams", taken, hub.Refused(), all)
			}
		})
	}
}
