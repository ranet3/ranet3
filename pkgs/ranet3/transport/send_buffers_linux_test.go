// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package transport

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"slices"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
)

// linux cuts a message of several buffers into the datagrams they hold, on the socket every peer shares and on one connected to its peer
// the batch holds datagrams next to each other and apart, a shorter one that adjoins its run and one that does not, an empty one, one buffer twice, a longer one and more than one message takes
func TestKernelCutsSegmentsAcrossBuffers(t *testing.T) {
	twice := make([]byte, 100)
	packets := slices.Concat(numbered(3, 100), apart(numbered(3, 100)), sized(100, 40), apart(numbered(2, 100)), numbered(1, 40), [][]byte{{}, twice, twice},
		numbered(1, 1400), apart(numbered(gsoMaxSegments+2, 60)))
	for i, packet := range packets {
		if len(packet) != 0 {
			binary.BigEndian.PutUint32(packet, uint32(i))
		}
	}
	want := []triedMessage{{segment: 100, size: 7*100 + 40}, {segment: 100, size: 200}, {size: 40}, {}, {segment: 100, size: 200},
		{size: 1400}, {segment: 60, size: gsoMaxSegments * 60}, {segment: 60, size: 120}}
	for _, family := range []struct{ network, loopback string }{{"udp4", "127.0.0.1"}, {"udp6", "::1"}} {
		for _, connected := range []bool{false, true} {
			name := family.network + "/shared"
			if connected {
				name = family.network + "/connected"
			}
			t.Run(name, func(t *testing.T) {
				peer := listenPeer(t, family.network, family.loopback)
				bind, logs := listenHanded(t, testPrepare(), &eventLog{})
				ep := &udpEndpoint{addr: peer.LocalAddr().(*net.UDPAddr)}
				log := logs[0]
				if family.network == "udp6" {
					log = logs[1]
				}
				if connected {
					pair, _, err := bind.connectPair(bind.pairOf(ep))
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { _ = pair.Close() })
					socket := pair.(*udpPair).socket
					log = &handedConn{conn: socket.pc}
					socket.pc = log
					if sent, _, err := pair.transmit(packets, ep); sent != len(packets) || err != nil {
						t.Fatalf("the send answered %d of %d datagrams and %v", sent, len(packets), err)
					}
				} else if err := bind.Send(packets, ep); err != nil {
					t.Fatal(err)
				}
				if !slices.Equal(log.handed, want) {
					t.Errorf("linux was handed %+v, want %+v", log.handed, want)
				}
				if err := peer.SetReadDeadline(time.Now().Add(arrivalBudget)); err != nil {
					t.Fatal(err)
				}
				buf := make([]byte, readBufferSize)
				for i, packet := range packets {
					n, err := peer.Read(buf)
					if err != nil {
						t.Fatalf("%d of %d datagrams arrived: %v", i, len(packets), err)
					}
					if !bytes.Equal(buf[:n], packet) {
						t.Fatalf("datagram %d arrived as %d bytes %x, want %d bytes %x", i, n, buf[:min(n, 8)], len(packet), packet[:min(len(packet), 8)])
					}
				}
			})
		}
	}
}

// a write of a full batch of datagrams apart in memory allocates nothing, and the batch its pool takes back holds none of them, whether the kernel took them or not
func TestWriteAllocatesNothingAndLetsGoOfItsDatagrams(t *testing.T) {
	packets := apart(numbered(espSendBatch, 100))
	for _, refusal := range []error{nil, errors.New("refused by the test")} {
		socket := &udpSocket{pc: scriptedUDP{write: func(messages []ipv4.Message) (int, error) {
			if refusal != nil {
				return 0, refusal
			}
			return len(messages), nil
		}}}
		batch, to := newUDPSendBatch(), &net.UDPAddr{}
		if allocated := testing.AllocsPerRun(100, func() {
			if _, _, err := socket.write(batch, packets, to, nil, true); err != refusal {
				t.Fatalf("the write answered %v, want %v", err, refusal)
			}
		}); allocated != 0 {
			t.Errorf("a write that answers %v allocated %v times", refusal, allocated)
		}
		if i := slices.IndexFunc(batch.buffers[:], func(b []byte) bool { return b != nil }); i != -1 {
			t.Errorf("buffer %d of the batch still holds its datagram after a write that answers %v", i, refusal)
		}
		if i := slices.IndexFunc(batch.messages[:], func(m ipv4.Message) bool { return m.Addr != nil }); i != -1 {
			t.Errorf("message %d of the batch still holds its address after a write that answers %v", i, refusal)
		}
	}
}
