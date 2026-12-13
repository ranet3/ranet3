// SPDX-FileCopyrightText: 2026 Nick Cao
// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: MIT AND FSL-1.1-ALv2

package transport

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/underlay"
	"ranet3.com/pkgs/ranet3/schema"
)

type scriptedUDP struct {
	write func([]ipv4.Message) (int, error)
}

func (s scriptedUDP) WriteBatch(messages []ipv4.Message, _ int) (int, error) {
	return s.write(messages)
}

// scriptedReceiver hands out what read leaves in the socket's receive vector, in place of a recvmmsg
func scriptedReceiver(socket *udpSocket, read func([]ipv4.Message) (int, error)) receiveFunc {
	messages := receiveVector(espSendBatch)
	return socket.walk(messages, func() (int, error) { return read(messages) })
}

func TestUDPReceivePreservesGROOverflowAndFullBatchReads(t *testing.T) {
	reads := 0
	receive := scriptedReceiver(&udpSocket{}, func(messages []ipv4.Message) (int, error) {
		reads++
		if len(messages) != espSendBatch {
			t.Fatalf("receive vector has %d messages, want %d", len(messages), espSendBatch)
		}
		// Four 64-packet GRO messages exceed the caller's 128-packet vector.
		for i := range 4 {
			m := &messages[i]
			m.N = 64 * 16
			for j := range 64 {
				binary.BigEndian.PutUint32(m.Buffers[0][j*16:], 123) // ESP SPI
				binary.BigEndian.PutUint32(m.Buffers[0][j*16+4:], uint32(i*64+j))
			}
			control := appendUDPSegment(m.OOB[:0], 16)
			(*unix.Cmsghdr)(unsafe.Pointer(&control[0])).Type = unix.UDP_GRO
			m.NN = len(control)
		}
		return 4, nil
	})
	packets, sizes, endpoints, records := make([][]byte, 128), make([]int, 128), make([]Endpoint, 128), make([]receiveRecord, 128)
	for batch := range 2 {
		n, err := receive(new(blockPool), packets, sizes, endpoints, records, new(refusals))
		if err != nil || n != 128 || reads != 1 {
			t.Fatalf("batch %d: n=%d err=%v reads=%d", batch, n, err, reads)
		}
		for i := range n {
			if sizes[i] != 16 || binary.BigEndian.Uint32(packets[i][4:8]) != uint32(batch*128+i) {
				t.Fatalf("GRO segment %d in batch %d was lost or reordered", i, batch)
			}
			if endpoints[i] != nil {
				t.Fatal("ESP receive allocated an unused source endpoint")
			}
		}
	}
}

// datagrams next to each other in memory and apart leave once each and in order where the device takes the first segmented message and refuses the next
func TestUDPSendPartialGSOFallbackDoesNotDuplicatePackets(t *testing.T) {
	const count, size = 128, 20
	for _, packets := range [][][]byte{numbered(count, size), apart(numbered(count, size))} {
		var got []uint32
		calls := 0
		socket := &udpSocket{pc: scriptedUDP{write: func(messages []ipv4.Message) (int, error) {
			calls++
			if calls == 1 {
				for datagram := range slices.Chunk(carriedBytes(&messages[0]), size) {
					got = append(got, binary.BigEndian.Uint32(datagram))
				}
				return 1, unix.EIO
			}
			for i := range messages {
				datagram := carriedBytes(&messages[i])
				if len(messages[i].OOB) != 0 || len(datagram) != size {
					t.Fatal("GSO fallback did not restore individual datagrams")
				}
				got = append(got, binary.BigEndian.Uint32(datagram))
			}
			return len(messages), nil
		}}}
		socket.send.New = func() any { return newUDPSendBatch() }
		b := &udpBind{v4: socket, started: time.Now()}
		ep := &udpEndpoint{addr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4500}}
		if err := b.Send(packets, ep); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got, sequence(count)) || ep.unsegmentedUntil.Load() == 0 {
			t.Fatalf("partial fallback changed datagram order/count: %v", got)
		}
	}
}

func TestUDPSendKeepsEmptyDatagramSeparate(t *testing.T) {
	b := newUDPSendBatch()
	first := make([]byte, 16, 64)
	packets := [][]byte{first, {}, []byte("last")}
	if got := b.prepare(packets, &net.UDPAddr{}, nil, true); got != 3 {
		t.Fatalf("got %d messages, want the empty datagram preserved", got)
	}
}

func TestUDPSendDoesNotOverwriteNonadjacentPackets(t *testing.T) {
	storage := bytes.Repeat([]byte{3}, 32)
	first, last := storage[:16], storage[16:]
	clear(first)
	middle := bytes.Repeat([]byte{2}, 8)
	packets := [][]byte{first, middle, last}
	b := newUDPSendBatch()
	if got := b.prepare(packets, &net.UDPAddr{}, nil, true); got != 3 {
		t.Fatalf("got %d messages, want three nonadjacent datagrams", got)
	}
	if !bytes.Equal(last, bytes.Repeat([]byte{3}, 16)) {
		t.Fatalf("coalescing overwrote an unsent datagram: %v", last)
	}
}

func TestUDPReceiveSkipsTruncatedMessagesAndPreservesGROTail(t *testing.T) {
	receive := scriptedReceiver(&udpSocket{}, func(messages []ipv4.Message) (int, error) {
		for i, flags := range []int{unix.MSG_TRUNC, unix.MSG_CTRUNC, 0} {
			m := &messages[i]
			m.N, m.Flags = 20, flags
			copy(m.Buffers[0], bytes.Repeat([]byte{1}, m.N))
		}
		control := appendUDPSegment(messages[2].OOB[:0], 8)
		(*unix.Cmsghdr)(unsafe.Pointer(&control[0])).Type = unix.UDP_GRO
		messages[2].NN = len(control)
		return 3, nil
	})
	packets, sizes, endpoints, records := make([][]byte, 128), make([]int, 128), make([]Endpoint, 128), make([]receiveRecord, 128)
	var refused refusals
	n, err := receive(new(blockPool), packets, sizes, endpoints, records, &refused)
	if err != nil || n != 3 {
		t.Fatalf("receive: n=%d err=%v, want three intact GRO segments", n, err)
	}
	// The two the kernel truncated went nowhere, and an operator tells that
	// from an idle socket only by the hub's counter. Each carries one datagram
	// here, while a coalesced one carries as many as it was cut into, which is the
	// unit the third arm and the help text both use.
	if refused != refusedAs(refusedTruncated, 2) {
		t.Errorf("the receiver reported %v refused, want the two truncated messages", refused)
	}
	for i, want := range []int{8, 8, 4} {
		if sizes[i] != want || len(packets[i]) != want {
			t.Fatalf("segment %d length=%d, want %d", i, sizes[i], want)
		}
	}
}

func TestUDPKernelGSORoundTrip(t *testing.T) {
	for _, address := range []string{"127.0.0.1", "::1"} {
		t.Run(address, func(t *testing.T) {
			receiver, receivers, port, err := openPacketBind(0, testPrepare(), nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer receiver.Close()
			index, socket := 0, receiver.(*udpBind).v4
			if address == "::1" {
				index, socket = 1, receiver.(*udpBind).v6
			}
			if socket == nil {
				t.Skip("address family unavailable")
			}
			if receiver.(*udpBind).v4 == nil {
				index = 0
			}
			if err := socket.conn.SetReadDeadline(time.Now().Add(arrivalBudget)); err != nil {
				t.Fatal(err)
			}
			sender, _, _, err := openPacketBind(0, testPrepare(), nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer sender.Close()
			ep, err := sender.ParseEndpoint(net.JoinHostPort(address, fmt.Sprint(port)))
			if err != nil {
				t.Fatal(err)
			}
			// More than one send/receive vector, including a short final segment.
			const count, size = 200, 64
			storage := make([]byte, count*size)
			packets := make([][]byte, count)
			for i := range packets {
				packets[i] = storage[i*size : (i+1)*size]
				binary.BigEndian.PutUint32(packets[i], 1)
				binary.BigEndian.PutUint32(packets[i][4:], uint32(i))
			}
			packets[count-1] = packets[count-1][:size/2]
			if err := sender.Send(packets, ep); err != nil {
				t.Fatal(err)
			}
			bufs, sizes, endpoints, records := make([][]byte, 128), make([]int, 128), make([]Endpoint, 128), make([]receiveRecord, 128)
			seen := 0
			for seen < count {
				n, err := receivers[index](new(blockPool), bufs, sizes, endpoints, records, new(refusals))
				if err != nil {
					t.Fatalf("received %d/%d packets: %v", seen, count, err)
				}
				for _, packet := range bufs[:n] {
					if seen >= count || !bytes.Equal(packet, packets[seen]) {
						t.Fatalf("packet %d was lost, reordered, or reframed", seen)
					}
					seen++
				}
			}
		})
	}
}

// A datagram whose control message will not parse is dropped, not reported:
// the error used to propagate out of the receive function into receiveLoop,
// which fails the whole hub and closes every session on the node. The GRO
// sizing two branches up already skips the same class of failure, and without
// a reply endpoint the responder could not answer this datagram anyway.
func TestUDPReceiveDropsDatagramWithNoUsableSource(t *testing.T) {
	receive := scriptedReceiver(&udpSocket{ipv6: true}, func(messages []ipv4.Message) (int, error) {
		for i := range 3 {
			m := &messages[i]
			m.N = 8
			// The non-ESP marker, which makes this an IKE datagram and sends
			// it looking for a reply endpoint.
			binary.BigEndian.PutUint32(m.Buffers[0][:4], 0)
			m.Buffers[0][4] = byte(i)
			m.NN = 0
			// A raw sockaddr, which the native receive path hands back. The middle one names a family neither branch of
			// udpSource.endpoint knows, so it has no reply address at all.
			var source udpSource
			family := uint16(unix.AF_INET6)
			if i == 1 {
				family = 0xffff
			}
			binary.NativeEndian.PutUint16(source[:2], family)
			binary.BigEndian.PutUint16(source[2:4], 500)
			copy(source[8:24], net.ParseIP("2001:db8::1").To16())
			m.Addr = &source
		}
		return 3, nil
	})
	packets, sizes, endpoints, records := make([][]byte, 8), make([]int, 8), make([]Endpoint, 8), make([]receiveRecord, 8)
	var refused refusals
	n, err := receive(new(blockPool), packets, sizes, endpoints, records, &refused)
	if err != nil {
		t.Fatalf("one unparseable control message failed the whole receive: %v", err)
	}
	if n != 2 {
		t.Fatalf("the receive returned %d datagrams, want the two whose source could be read", n)
	}
	if refused != refusedAs(refusedEndpoint, 1) {
		t.Errorf("the receiver reported %v refused, want the one whose source it could not read", refused)
	}
	for i := range n {
		if endpoints[i] == nil {
			t.Errorf("datagram %d came back with no reply endpoint", i)
		}
	}
	if packets[0][4] == packets[1][4] {
		t.Error("the same datagram was returned twice, so the drop lost the loop's place")
	}
}

// walkAllocRuns is how many reads the allocation test averages over
const walkAllocRuns = 100

// the record of each ESP datagram a read hands out holds the source and the outer ECN field of its message, a link-local source with its interface as the zone
// and reading them allocates nothing, for link-local peers on one interface as for any other
func TestWalkRecordsESPSourcesWithoutAllocating(t *testing.T) {
	sources := []netip.AddrPort{
		netip.MustParseAddrPort("192.0.2.1:4500"),
		netip.MustParseAddrPort("192.0.2.1:4501"),
		netip.MustParseAddrPort("[2001:db8::1]:4500"),
		netip.MustParseAddrPort("[fe80::1%300]:4500"),
		netip.MustParseAddrPort("[fe80::2%300]:4500"),
	}
	const segments, size = 8, 16
	kernel := make([]udpSource, len(sources))
	for i, source := range sources {
		putSource(&kernel[i], source)
	}
	receive := scriptedReceiver(&udpSocket{}, func(messages []ipv4.Message) (int, error) {
		for i := range sources {
			m := &messages[i]
			m.N, m.Flags, m.Addr = segments*size, 0, &kernel[i]
			for j := range segments {
				binary.BigEndian.PutUint32(m.Buffers[0][j*size:], pairTestSPI)
			}
			control := appendUDPSegment(m.OOB[:0], size)
			(*unix.Cmsghdr)(unsafe.Pointer(&control[0])).Type = unix.UDP_GRO
			control = appendTrafficClass(control, sources[i].Addr().Is6(), ecnDSCP|uint8(codepoints[i%len(codepoints)]))
			m.NN = len(control)
		}
		return len(sources), nil
	})
	packets, sizes, endpoints, records := make([][]byte, 128), make([]int, 128), make([]Endpoint, 128), make([]receiveRecord, 128)
	var refused refusals
	var pool blockPool
	n, err := receive(&pool, packets, sizes, endpoints, records, &refused)
	if err != nil || n != segments*len(sources) {
		t.Fatalf("receive: n=%d err=%v, want %d datagrams", n, err, segments*len(sources))
	}
	for i := range n {
		if want := sources[i/segments]; records[i].source != want {
			t.Errorf("datagram %d of a message from %s came with the source %v", i, want, records[i].source)
		}
		if want := codepoints[i/segments%len(codepoints)]; records[i].ecn != want {
			t.Errorf("datagram %d of a message with the ECN field %d came with %d", i, want, records[i].ecn)
		}
	}
	if allocs := testing.AllocsPerRun(walkAllocRuns, func() { _, _ = receive(&pool, packets, sizes, endpoints, records, &refused) }); allocs != 0 {
		t.Errorf("a read of %d ESP datagrams allocated %v times", n, allocs)
	}
}

// putSource writes addr into s as recvmmsg leaves a sender's address, its zone the interface index of a scoped one
func putSource(s *udpSource, addr netip.AddrPort) {
	clear(s[:])
	binary.BigEndian.PutUint16(s[2:4], addr.Port())
	if addr.Addr().Is4() {
		binary.NativeEndian.PutUint16(s[:2], unix.AF_INET)
		ip := addr.Addr().As4()
		copy(s[4:8], ip[:])
		return
	}
	binary.NativeEndian.PutUint16(s[:2], unix.AF_INET6)
	ip := addr.Addr().As16()
	copy(s[8:24], ip[:])
	if zone := addr.Addr().Zone(); zone != "" {
		index, _ := strconv.ParseUint(zone, 10, 32)
		binary.NativeEndian.PutUint32(s[24:28], uint32(index))
	}
}

// appendTrafficClass appends the control message linux hands a socket that asked for the outer TOS or traffic class
func appendTrafficClass(control []byte, ipv6 bool, class uint8) []byte {
	level, kind, size := unix.IPPROTO_IP, unix.IP_TOS, 1
	if ipv6 {
		level, kind, size = unix.IPPROTO_IPV6, unix.IPV6_TCLASS, 4
	}
	start := len(control)
	control = append(control, make([]byte, unix.CmsgSpace(size))...)
	header := (*unix.Cmsghdr)(unsafe.Pointer(&control[start]))
	header.Level, header.Type = int32(level), int32(kind)
	header.SetLen(unix.CmsgLen(size))
	if ipv6 {
		binary.NativeEndian.PutUint32(control[start+unix.CmsgLen(0):], uint32(class))
	} else {
		control[start+unix.CmsgLen(0)] = class
	}
	return control
}

// the control buffer of each received message holds the packet info message, UDP_GRO's int and the outer TOS or traffic class of either family
func TestControlMessageSizeHoldsEveryMessage(t *testing.T) {
	for _, family := range []struct {
		name        string
		info, class int
	}{
		{"IPv4", unix.SizeofInet4Pktinfo, 1},
		{"IPv6", unix.SizeofInet6Pktinfo, 4},
	} {
		if need := unix.CmsgSpace(family.info) + unix.CmsgSpace(4) + unix.CmsgSpace(family.class); controlMessageSize < need {
			t.Errorf("%s needs %d bytes of control messages, a message holds %d", family.name, need, controlMessageSize)
		}
	}
}

// One GRO buffer is up to forty datagrams, and the counter says datagrams.
// Counting the message instead undercounts a truncated coalesced read by that
// much, from an arm adjacent to one that counts them individually.
func TestTruncatedGROReadIsCountedInDatagrams(t *testing.T) {
	const segment, total = 8, 40
	receive := scriptedReceiver(&udpSocket{}, func(messages []ipv4.Message) (int, error) {
		m := &messages[0]
		m.N, m.Flags = segment*total, unix.MSG_TRUNC
		control := appendUDPSegment(m.OOB[:0], segment)
		(*unix.Cmsghdr)(unsafe.Pointer(&control[0])).Type = unix.UDP_GRO
		m.NN = len(control)
		return 1, nil
	})
	packets, sizes, endpoints, records := make([][]byte, 128), make([]int, 128), make([]Endpoint, 128), make([]receiveRecord, 128)
	var refused refusals
	n, err := receive(new(blockPool), packets, sizes, endpoints, records, &refused)
	if err != nil || n != 0 {
		t.Fatalf("receive: n=%d err=%v, want the whole truncated read discarded", n, err)
	}
	if refused != refusedAs(refusedTruncated, total) {
		t.Errorf("a truncated read of %d datagrams counted %v", total, refused)
	}
}

// a message whose control message would not parse is refused once for its control message, which holds its segment size
// and the message after it is handed out
func TestUDPReceiveRefusesAMessageWhoseControlWillNotParse(t *testing.T) {
	receive := scriptedReceiver(&udpSocket{}, func(messages []ipv4.Message) (int, error) {
		for i := range 2 {
			m := &messages[i]
			m.N, m.Flags = 8, 0
			binary.BigEndian.PutUint32(m.Buffers[0], pairTestSPI)
		}
		// a header claiming more than the buffer holds
		control := appendUDPSegment(messages[0].OOB[:0], 8)
		(*unix.Cmsghdr)(unsafe.Pointer(&control[0])).SetLen(len(control) + 64)
		messages[0].NN = len(control)
		messages[1].NN = 0
		return 2, nil
	})
	packets, sizes, endpoints, records := make([][]byte, 8), make([]int, 8), make([]Endpoint, 8), make([]receiveRecord, 8)
	var refused refusals
	n, err := receive(new(blockPool), packets, sizes, endpoints, records, &refused)
	if err != nil || n != 1 {
		t.Fatalf("receive: n=%d err=%v, want the message after the unparseable one", n, err)
	}
	if refused != refusedAs(refusedControl, 1) {
		t.Errorf("the receiver reported %v refused, want the one whose control message would not parse", refused)
	}
}

// The listener's sockets carry the underlay's mark wherever the process may
// set one, root among them, and none where it may not, as underlay.Marked
// readies them. SO_MARK needs CAP_NET_ADMIN or CAP_NET_RAW, which the sandbox
// does not grant and the root tests' namespace does, so both outcomes are
// asserted rather than one skipped.
func TestListenerCarriesTheUnderlayMarkWhereTheProcessMaySetOne(t *testing.T) {
	want := schema.UnderlayMark
	if underlay.Mark() == 0 {
		if os.Geteuid() == 0 {
			t.Fatal("root could not set the underlay's mark")
		}
		want = 0
	}
	bind, _, _, err := openPacketBind(0, underlay.Marked(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bind.Close() })
	checked := 0
	for name, socket := range map[string]*udpSocket{"udp4": bind.(*udpBind).v4, "udp6": bind.(*udpBind).v6} {
		if socket == nil {
			continue
		}
		checked++
		var got int
		var readErr error
		if err := socket.raw.Control(func(fd uintptr) {
			got, readErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK)
		}); err != nil {
			t.Fatal(err)
		}
		if readErr != nil {
			t.Fatal(readErr)
		}
		if uint32(got) != want {
			t.Errorf("%s carries mark %#x, want %#x", name, got, want)
		}
	}
	if checked == 0 {
		t.Fatal("the bind produced no socket of either family")
	}
}

// Unchanged asks for nothing and must not touch the socket.
func TestUnchangedLeavesTheSocketUnmarked(t *testing.T) {
	bind, _, _, err := openPacketBind(0, underlay.Unchanged, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bind.Close() })
	sockets := bind.(*udpBind)
	checked := 0
	for name, socket := range map[string]*udpSocket{"udp4": sockets.v4, "udp6": sockets.v6} {
		if socket == nil {
			continue
		}
		checked++
		var got int
		if err := socket.raw.Control(func(fd uintptr) {
			got, _ = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK)
		}); err != nil {
			t.Fatal(err)
		}
		if got != 0 {
			t.Errorf("an unmarked %s socket carries mark %#x", name, got)
		}
	}
	// Skipping when neither family bound would pass on a host where the bind
	// itself is broken, which is the failure this is closest to noticing.
	if checked == 0 {
		t.Fatal("the bind produced no socket of either family")
	}
}
