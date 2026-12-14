// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package transport

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"net"
	"slices"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
)

// linux cuts a message of several buffers into the datagrams they hold, on the socket every peer shares and on one connected to its peer
// the batch holds datagrams next to each other and apart, a shorter one that adjoins its run and one that does not, an empty one, one buffer several times, a longer one and more than one message takes
func TestKernelCutsSegmentsAcrossBuffers(t *testing.T) {
	const run = leastIPv4Segments
	packets := slices.Concat(numbered(3, 100), apart(numbered(run, 100)), sized(100, 40), apart(numbered(run, 100)), numbered(1, 40), [][]byte{{}},
		slices.Repeat([][]byte{make([]byte, 100)}, run), numbered(1, 1400), apart(numbered(gsoMaxSegments+run, 60)))
	for i, packet := range packets {
		if len(packet) != 0 {
			binary.BigEndian.PutUint32(packet, uint32(i))
		}
	}
	want := []triedMessage{{segment: 100, size: (3+run+1)*100 + 40}, {segment: 100, size: run * 100}, {size: 40}, {}, {segment: 100, size: run * 100},
		{size: 1400}, {segment: 60, size: gsoMaxSegments * 60}, {segment: 60, size: run * 60}}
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

// datagrams next to each other, as one read of a tun leaves them, go in one message however few they are
// over IPv4 a message joins several buffers from leastIPv4Segments datagrams on, and fewer go one buffer to a message, while over IPv6 it joins any
// a socket connected to one peer does as the shared one does
func TestFewDatagramsInSeveralBuffersGoOneBufferToAMessageOverIPv4(t *testing.T) {
	const least = leastIPv4Segments
	// read is the sizes of one read, and lone count reads of one datagram
	read := func(count, size int) [][]int { return [][]int{slices.Repeat([]int{size}, count)} }
	lone := func(count, size int) [][]int { return slices.Repeat(read(1, size), count) }
	// cut is messages of counts datagrams of size
	cut := func(size int, counts ...int) (messages []triedMessage) {
		for _, count := range counts {
			message := triedMessage{size: count * size}
			if count > 1 {
				message.segment = size
			}
			messages = append(messages, message)
		}
		return messages
	}
	for _, test := range []struct {
		name       string
		reads      [][]int
		ipv4, ipv6 []triedMessage
	}{
		{"a read of 3", read(3, 1436), cut(1436, 3), cut(1436, 3)},
		{"a read of 5", read(5, 1436), cut(1436, 5), cut(1436, 5)},
		{"a read of 7", read(7, 1436), cut(1436, 7), cut(1436, 7)},
		{"3 apart", lone(3, 1436), cut(1436, 1, 1, 1), cut(1436, 3)},
		{"5 apart", lone(5, 1436), cut(1436, 1, 1, 1, 1, 1), cut(1436, 5)},
		{"one under the least apart", lone(least-1, 1436), cut(1436, slices.Repeat([]int{1}, least-1)...), cut(1436, least-1)},
		{"the least apart", lone(least, 1436), cut(1436, least), cut(1436, least)},
		{"one past the least apart", lone(least+1, 1436), cut(1436, least+1), cut(1436, least+1)},
		{"two reads of half the least", slices.Concat(read(least/2, 1436), read(least/2, 1436)), cut(1436, least), cut(1436, least)},
		{"two reads of 3", slices.Concat(read(3, 1436), read(3, 1436)), cut(1436, 3, 3), cut(1436, 6)},
		{"a read of 3 between lone ones", slices.Concat(lone(2, 1436), read(3, 1436), lone(2, 1436)), cut(1436, 1, 1, 3, 1, 1), cut(1436, 7)},
		{"2 apart ahead of a read with a shorter end", slices.Concat(lone(2, 100), [][]int{{100, 100, 40}}),
			append(cut(100, 1, 1), triedMessage{segment: 100, size: 240}), []triedMessage{{segment: 100, size: 440}}},
		{"few apart around many of another size", slices.Concat(lone(2, 100), lone(least, 200), lone(3, 300)),
			slices.Concat(cut(100, 1, 1), cut(200, least), cut(300, 1, 1, 1)), slices.Concat(cut(100, 2), cut(200, least), cut(300, 3))},
		{"a read of which 45 fit a message", read(47, 1436), cut(1436, 45, 2), cut(1436, 45, 2)},
		{"three reads past a batch", slices.Concat(read(47, 1436), read(47, 1436), read(47, 1436)), cut(1436, 45, 45, 38, 13), cut(1436, 45, 45, 38, 13)},
		{"96 apart of which 45 fit a message", lone(96, 1436), cut(1436, 45, 45, 1, 1, 1, 1, 1, 1), cut(1436, 45, 45, 6)},
	} {
		for _, to := range []string{"198.51.100.1:4500", "[2001:db8:7::1]:4500"} {
			kernel := newFakeKernel()
			kernel.hold("192.0.2.10", 2)
			kernel.hold("2001:db8::10", 2)
			ep, packets := dialed(to), sized(slices.Concat(test.reads...)...)
			// each read lies in memory of its own
			for first, i := 0, 0; i < len(test.reads); i++ {
				block := slices.Concat(packets[first : first+len(test.reads[i])]...)
				for _, size := range test.reads[i] {
					packets[first], block = block[:size], block[size:]
					first++
				}
			}
			bind := kernelBind(kernel, &eventLog{})
			socket := &udpSocket{pc: connectedKernel{kernel, ep.addr}, ipv6: ep.AddrPort().Addr().Is6()}
			socket.send.New = func() any { return newUDPSendBatch() }
			pair := &udpPair{socket: socket, bind: bind}
			want := test.ipv6
			if ep.AddrPort().Addr().Is4() {
				want = test.ipv4
			}
			for _, way := range []struct {
				name string
				send func() error
			}{
				{"the shared socket", func() error { return bind.Send(packets, ep) }},
				{"a connected one", func() error {
					_, _, err := pair.transmit(packets, ep)
					return err
				}},
			} {
				messages, datagrams := len(kernel.messages()), len(kernel.datagrams())
				if err := way.send(); err != nil {
					t.Fatal(err)
				}
				var got []triedMessage
				for _, m := range kernel.messages()[messages:] {
					got = append(got, triedMessage{segment: m.segment, size: m.size})
				}
				if !slices.Equal(got, want) {
					t.Errorf("%s to %s through %s: linux was handed %+v, want %+v", test.name, to, way.name, got, want)
				}
				if got := numbers(kernel.datagrams()[datagrams:]); !slices.Equal(got, sequence(len(packets))) {
					t.Errorf("%s to %s through %s: the datagrams went as %v, want each once in order", test.name, to, way.name, got)
				}
			}
		}
	}
}

// a mux told not to join buffers sends each in a message of its own, over either family and through the shared socket and a connected one, and joins them again once told to
// an endpoint that stopped segmenting, or whose mux fragments, segments nothing whatever the mux is told
func TestMuxToldNotToJoinBuffersSendsEachByItself(t *testing.T) {
	for _, address := range []string{"198.51.100.1", "2001:db8:7::1"} {
		kernel := newFakeKernel()
		kernel.hold("192.0.2.10", 2)
		kernel.hold("2001:db8::10", 2)
		hub := kernelHub(kernel, &eventLog{})
		mux, err := hub.NewMux(net.ParseIP(address), 4500)
		if err != nil {
			t.Fatal(err)
		}
		ep := mux.Endpoint().(*udpEndpoint)
		socket := &udpSocket{pc: connectedKernel{kernel, ep.addr}, ipv6: ep.AddrPort().Addr().Is6()}
		socket.send.New = func() any { return newUDPSendBatch() }
		pair := &udpPair{socket: socket, bind: hub.bind.(*udpBind)}
		// as many lone datagrams as fill a message for either family, ahead of a read of 5
		packets := slices.Concat(apart(numbered(leastIPv4Segments, 100)), numbered(5, 100))
		each := append(slices.Repeat([]triedMessage{{size: 100}}, leastIPv4Segments), triedMessage{segment: 100, size: 500})
		joined := []triedMessage{{segment: 100, size: (leastIPv4Segments + 5) * 100}}
		single := slices.Repeat([]triedMessage{{size: 100}}, leastIPv4Segments+5)
		for _, turn := range []struct {
			join, stopped, fragments bool
			want                     []triedMessage
		}{
			{join: true, want: joined}, {join: false, want: each}, {join: true, want: joined},
			{join: false, stopped: true, want: single}, {join: true, stopped: true, want: single},
			{join: false, fragments: true, want: single}, {join: true, fragments: true, want: single},
		} {
			ep.unsegmentedUntil.Store(0)
			if turn.stopped {
				ep.unsegmentedUntil.Store(math.MaxInt64)
			}
			ep.fragmenting.Store(turn.fragments)
			mux.JoinBuffers(turn.join)
			for name, send := range map[string]func() error{
				"the shared socket": func() error { return mux.SendESPBatch(packets) },
				"a connected one": func() error {
					_, _, err := pair.transmit(packets, ep)
					return err
				},
			} {
				before := len(kernel.messages())
				if err := send(); err != nil {
					t.Fatal(err)
				}
				var got []triedMessage
				for _, m := range kernel.messages()[before:] {
					got = append(got, triedMessage{segment: m.segment, size: m.size})
				}
				if !slices.Equal(got, turn.want) {
					t.Errorf("a mux to %s told to join buffers %v, its segments stopped %v and fragmenting %v, handed linux %+v through %s, want %+v", address, turn.join, turn.stopped, turn.fragments, got, name, turn.want)
				}
			}
		}
	}
}

// a write of datagrams apart in memory, a full batch or runs too short to join, allocates nothing, and the batch its pool takes back holds none of them, whether the kernel took them or not
func TestWriteAllocatesNothingAndLetsGoOfItsDatagrams(t *testing.T) {
	for _, test := range []struct {
		packets [][]byte
		refusal error
	}{
		{apart(numbered(espSendBatch, 100)), nil},
		{apart(numbered(espSendBatch, 100)), errors.New("refused by the test")},
		// runs too short to join, whose buffers past the first the batch takes back
		{slices.Concat(apart(numbered(5, 100)), apart(numbered(leastIPv4Segments-1, 200)), numbered(3, 300), apart(numbered(2, 300))), nil},
	} {
		packets, refusal := test.packets, test.refusal
		socket := &udpSocket{pc: scriptedUDP{write: func(messages []ipv4.Message) (int, error) {
			if refusal != nil {
				return 0, refusal
			}
			return len(messages), nil
		}}}
		batch, to := newUDPSendBatch(), &net.UDPAddr{}
		if allocated := testing.AllocsPerRun(100, func() {
			if _, _, err := socket.write(batch, packets, to, nil, leastIPv4Segments); err != refusal {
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
