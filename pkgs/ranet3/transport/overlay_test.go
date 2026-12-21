// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package transport

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"maps"
	"net"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/internal/packet"
)

// overlayPair is two hubs over a mesh that hands every packet of one to the other, as a session of each would
// carried holds each packet that crossed, and lost, where it is set, drops one
type overlayPair struct {
	near, far *OverlayHub
	carried   chan []byte
	lost      func(raw []byte) bool
}

// the two ends' overlay addresses of each family
var overlayNear, overlayFar = [2]netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")},
	[2]netip.Addr{netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("2001:db8::2")}

func newOverlayPair(t *testing.T) *overlayPair {
	t.Helper()
	p := &overlayPair{carried: make(chan []byte, overlayQueueSize)}
	hub := func(own [2]netip.Addr, to **OverlayHub) *OverlayHub {
		h := NewOverlayHub(Overlay{
			Own: func(addr netip.Addr) bool { return slices.Contains(own[:], addr) },
			Send: func(addr netip.Addr, raw []byte) error {
				if _, dst, _ := packet.Addrs(raw); dst != addr {
					t.Errorf("a packet to %s was sent toward %s", dst, addr)
				}
				p.carried <- bytes.Clone(raw)
				if (p.lost == nil || !p.lost(raw)) && !(*to).Deliver(raw) {
					t.Errorf("the other end took no part of %x", raw)
				}
				// the session's buffer is written again once Deliver returned
				clear(raw)
				return nil
			},
		})
		t.Cleanup(func() { _ = h.Close() })
		return h
	}
	p.near, p.far = hub(overlayNear, &p.far), hub(overlayFar, &p.near)
	return p
}

func overlayMux(t *testing.T, h *OverlayHub, local, remote netip.Addr) *Mux {
	t.Helper()
	mux, err := h.NewMuxFrom(Pair{Local: local, Remote: netip.AddrPortFrom(remote, OverlayPort)})
	if err != nil {
		t.Fatal(err)
	}
	return mux
}

// ikeMessage is an IKE message of initiator SPI spi and size octets, at least the SPI's
func ikeMessage(spi uint64, size int) []byte {
	message := make([]byte, max(size, 8))
	binary.BigEndian.PutUint64(message, spi)
	for i := 8; i < len(message); i++ {
		message[i] = byte(i)
	}
	return message
}

// a request that no mux owns reaches the other end's responder with both overlay addresses, whose answer reaches the mux that dialed, in each family
// the largest message fills an IP packet of 1280 octets
func TestIKECrossesTheMesh(t *testing.T) {
	p := newOverlayPair(t)
	unclaimed := p.far.Listen()
	for i := range overlayNear {
		dialed := overlayMux(t, p.near, overlayNear[i], overlayFar[i])
		if mtu, err := dialed.PathMTU(); err != nil || mtu != 1280 || !dialed.DontFragment() {
			t.Fatalf("the path MTU reads %d, %v and DF %v, want 1280 with DF", mtu, err, dialed.DontFragment())
		}
		spi := uint64(i + 1)
		if err := dialed.RegisterIKE(spi); err != nil {
			t.Fatal(err)
		}
		largest := (&PathMTUError{Endpoint: dialed.Endpoint(), MTU: 1280}).Largest() - nonESPMarkerLen
		request := ikeMessage(spi, largest)
		if err := dialed.SendIKE(request); err != nil {
			t.Fatal(err)
		}
		if raw := <-p.carried; len(raw) != 1280 {
			t.Errorf("the largest message made an IP packet of %d octets", len(raw))
		}
		var got Unclaimed
		select {
		case got = <-unclaimed:
		case <-time.After(arrivalBudget):
			t.Fatal("the request never arrived")
		}
		if !bytes.Equal(got.Raw, request) || got.Endpoint.Local() != overlayFar[i] || got.Endpoint.AddrPort() != netip.AddrPortFrom(overlayNear[i], OverlayPort) {
			t.Errorf("%d octets arrived at %s from %s", len(got.Raw), got.Endpoint.Local(), got.Endpoint.AddrPort())
		}
		answering, err := p.far.NewMuxTo(got.Endpoint)
		if err != nil {
			t.Fatal(err)
		}
		answer := ikeMessage(spi, 100)
		if err := answering.SendIKE(answer); err != nil {
			t.Fatal(err)
		}
		raw, from, err := dialed.RecvIKEFromUntil(time.Now().Add(arrivalBudget))
		if err != nil || !bytes.Equal(raw, answer) || from.AddrPort() != netip.AddrPortFrom(overlayFar[i], OverlayPort) {
			t.Errorf("the answer is %d octets from %v, %v", len(raw), from, err)
		}
		if dialed.AdoptEndpoint(from) {
			t.Error("the answer of the end the mux dialed moved it")
		}
		<-p.carried

		var past *PathMTUError
		if err := dialed.SendIKE(ikeMessage(spi, largest+1)); !errors.As(err, &past) || past.MTU != 1280 {
			t.Errorf("a message past the path answered %v", err)
		}
		if len(p.carried) != 0 {
			t.Error("a message past the path left")
		}
	}
}

// the packets a hub sends, each built apart from it by the rules of RFC 791, RFC 768 and RFC 8200
// the second of each family computes a checksum of zero, which is sent as all ones
func TestOverlayPacketsOnTheWire(t *testing.T) {
	odd, zero := append(ikeMessage(0x0102030405060708, 8), "odd"...), make([]byte, 8)
	for _, test := range []struct {
		family  int
		message []byte
		want    string
	}{
		{0, odd, "4500002b000040004011b6bec0000201c0000202739073900017b1220000000001020304050607086f6464"},
		{1, odd, "600000000017114020010db800000000000000000000000120010db8000000000000000000000002739073900017d9b10000000001020304050607086f6464"},
		{0, append(bytes.Clone(zero), 0x94, 0x9d), "4500002a000040004011b6bfc0000201c0000202739073900016ffff000000000000000000000000949d"},
		{1, append(bytes.Clone(zero), 0xbd, 0x2c), "600000000016114020010db800000000000000000000000120010db8000000000000000000000002739073900016ffff000000000000000000000000bd2c"},
	} {
		p := newOverlayPair(t)
		if err := overlayMux(t, p.near, overlayNear[test.family], overlayFar[test.family]).SendIKE(test.message); err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(<-p.carried); got != test.want {
			t.Errorf("the packet reads\n%s, want\n%s", got, test.want)
		}
	}
}

// what carries no non-ESP marker leaves no hub over the mesh and reaches no mux of one, whose Child SA holds an SPI all the same
// it draws no look for the mux whose peer sent an unknown SPI, since that would tell the peer
func TestNoESPCrossesTheMesh(t *testing.T) {
	p := newOverlayPair(t)
	near, far := overlayMux(t, p.near, overlayNear[1], overlayFar[1]), overlayMux(t, p.far, overlayFar[1], overlayNear[1])
	if err := far.RegisterESP(knownSPI); err != nil {
		t.Fatal(err)
	}
	esp := binary.BigEndian.AppendUint64(nil, knownSPI<<32|1)
	if err := near.SendESPBatch([][]byte{esp}); !errors.Is(err, errOverlayESP) || len(p.carried) != 0 {
		t.Errorf("ESP into the mesh answered %v and %d packets left", err, len(p.carried))
	}
	// nor does a datagram too short to hold the marker, as a NAT keepalive is
	if err := p.near.bind.Send([][]byte{{natKeepaliveByte}}, near.Endpoint()); !errors.Is(err, errOverlayESP) || len(p.carried) != 0 {
		t.Errorf("a keepalive into the mesh answered %v and %d packets left", err, len(p.carried))
	}
	from := near.Endpoint().(*overlayEndpoint)
	stray := binary.BigEndian.AppendUint64(nil, uint64(strayedSPI)<<32|1)
	for _, datagram := range [][]byte{esp, stray} {
		if !p.far.Deliver(from.wrap(datagram)) {
			t.Error("ESP to the hub's port was left to the tun")
		}
	}
	// a request behind them says that the loop would have read them
	unclaimed := p.far.Listen()
	if err := near.SendIKE(ikeMessage(1, 28)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-unclaimed:
	case <-time.After(arrivalBudget):
		t.Fatal("the request never arrived")
	}
	if len(far.espCh) != 0 || len(far.InvalidSPI()) != 0 {
		t.Errorf("the mux holds %d batches of ESP and %d SPIs to tell its peer of", len(far.espCh), len(far.InvalidSPI()))
	}
	if got, want := refusedByLabel(p.far.Hub), map[string]uint64{"unknown_esp": 2}; !maps.Equal(got, want) {
		t.Errorf("the hub counted %v, want %v", got, want)
	}
}

// optionsAsPorts is an IPv4 packet between the addresses of whole and two other ports, with 4 octets of options
// a reader that took its header for 20 octets would find the hub's two ports, a right length and a right checksum there
func optionsAsPorts(whole []byte) []byte {
	const header = overlayIPv4Header + 4
	raw := make([]byte, header+overlayUDPHeader+8)
	copy(raw, whole[:overlayIPv4Header])
	raw[0] = 0x46
	binary.BigEndian.PutUint16(raw[2:], uint16(len(raw)))
	binary.BigEndian.PutUint32(raw[overlayIPv4Header:], OverlayPort<<16|OverlayPort)
	binary.BigEndian.PutUint16(raw[header:], uint16(len(raw)-overlayIPv4Header))
	binary.BigEndian.PutUint16(raw[header+4:], uint16(len(raw)-header))
	// RFC 768: "An all zero transmitted checksum value means that the transmitter generated no checksum"
	binary.BigEndian.PutUint16(raw[header+2:], ^uint16(overlaySum(raw[12:20], raw[overlayIPv4Header:])))
	binary.BigEndian.PutUint16(raw[10:], 0)
	binary.BigEndian.PutUint16(raw[10:], ^uint16(packet.Sum(0, raw[:header])))
	return raw
}

// the hub takes a whole datagram between the two ports to an address of its own, and leaves every other packet to the tun
func TestDeliverLeavesTheRestToTheTun(t *testing.T) {
	p := newOverlayPair(t)
	for i, family := range []string{"IPv4", "IPv6"} {
		header := []int{overlayIPv4Header, overlayIPv6Header}[i]
		from := &overlayEndpoint{local: overlayNear[i], remote: netip.AddrPortFrom(overlayFar[i], OverlayPort)}
		whole := from.wrap(withMarker(ikeMessage(1, 100)))
		// edited is whole with edit made and both checksums right again
		edited := func(edit func(raw []byte)) []byte {
			raw := bytes.Clone(whole)
			edit(raw)
			if i == 0 {
				binary.BigEndian.PutUint16(raw[10:], 0)
				binary.BigEndian.PutUint16(raw[10:], ^uint16(packet.Sum(0, raw[:header])))
			}
			addresses, udp := raw[header-[]int{8, 32}[i]:header], raw[header:]
			binary.BigEndian.PutUint16(udp[6:], 0)
			binary.BigEndian.PutUint16(udp[6:], ^uint16(overlaySum(addresses, udp)))
			return raw
		}
		corrupt := func(at int) []byte {
			raw := bytes.Clone(whole)
			raw[at] ^= 0x10
			return raw
		}
		left := map[string][]byte{
			"from another port":   edited(func(raw []byte) { binary.BigEndian.PutUint16(raw[header:], OverlayPort+1) }),
			"to another port":     edited(func(raw []byte) { binary.BigEndian.PutUint16(raw[header+2:], OverlayPort+1) }),
			"to another address":  edited(func(raw []byte) { raw[header-1]++ }),
			"of a shorter length": edited(func(raw []byte) { binary.BigEndian.PutUint16(raw[header+4:], uint16(len(raw)-header-1)) }),
			"of another protocol": edited(func(raw []byte) { raw[[]int{9, 6}[i]] = 6 }),
			"cut short":           whole[:len(whole)-1],
			"of a header alone":   whole[:header],
			"with a wrong octet":  corrupt(len(whole) - 1),
			"without a checksum": func() []byte {
				raw := bytes.Clone(whole)
				binary.BigEndian.PutUint16(raw[header+6:], 0)
				return raw
			}(),
			"empty": nil,
		}
		if i == 0 {
			left["a first fragment"] = edited(func(raw []byte) { binary.BigEndian.PutUint16(raw[6:], 0x2000) })
			left["a later fragment"] = edited(func(raw []byte) { binary.BigEndian.PutUint16(raw[6:], 1) })
			left["with options that read as the ports"] = optionsAsPorts(whole)
		} else {
			fragment := edited(func(raw []byte) { raw[6] = 44 })
			left["a fragment"] = fragment
		}
		for name, raw := range left {
			before := bytes.Clone(raw)
			if p.far.Deliver(raw) {
				t.Errorf("%s: the hub took a packet %s", family, name)
			}
			if !bytes.Equal(raw, before) {
				t.Errorf("%s: the hub wrote into a packet %s", family, name)
			}
		}
		if !p.far.Deliver(edited(func([]byte) {})) {
			t.Errorf("%s: the hub left its own datagram to the tun", family)
		}
		if p.near.Deliver(whole) {
			t.Errorf("%s: the sender's hub took a datagram to the other end", family)
		}
	}
	if err := p.far.Close(); err != nil {
		t.Fatal(err)
	}
	from := &overlayEndpoint{local: overlayNear[1], remote: netip.AddrPortFrom(overlayFar[1], OverlayPort)}
	if p.far.Deliver(from.wrap(withMarker(ikeMessage(1, 100)))) {
		t.Error("a closed hub took a datagram")
	}
}

// a queue nobody reads takes no more than its size and never holds the session that delivers
// and each datagram past it is counted
func TestDeliverNeverWaits(t *testing.T) {
	b := &overlayBind{Overlay: Overlay{Own: func(netip.Addr) bool { return true }}, arrived: make(chan overlayArrival, overlayQueueSize), closed: make(chan struct{})}
	h := &OverlayHub{Hub: startHub(b, nil, OverlayPort, Runtime{}), mesh: b}
	defer h.Close()
	from := &overlayEndpoint{local: overlayNear[1], remote: netip.AddrPortFrom(overlayFar[1], OverlayPort)}
	raw := from.wrap(withMarker(ikeMessage(1, 100)))
	for range overlayQueueSize + 3 {
		if !h.Deliver(raw) {
			t.Fatal("a full hub left its datagram to the tun")
		}
	}
	if allocs := testing.AllocsPerRun(100, func() { h.Deliver(raw) }); allocs != 0 {
		t.Errorf("a datagram a full hub refuses allocates %v times", allocs)
	}
	if got := refusedByLabel(h.Hub)["unclaimed_full"]; len(b.arrived) != overlayQueueSize || got != 3+101 {
		t.Errorf("the queue holds %d and %d were refused, want %d and 104", len(b.arrived), got, overlayQueueSize)
	}
}

// a mesh that takes no packet answers the send with its own error, and a hub over the mesh dials from no address it was not told
func TestOverlaySendAnswersTheMesh(t *testing.T) {
	full := errors.New("the mesh's queue is full")
	h := NewOverlayHub(Overlay{Own: func(netip.Addr) bool { return true }, Send: func(netip.Addr, []byte) error { return full }})
	t.Cleanup(func() { _ = h.Close() })
	if err := overlayMux(t, h, overlayNear[0], overlayFar[0]).SendIKE(ikeMessage(1, 28)); !errors.Is(err, full) {
		t.Errorf("the send answered %v, want %v", err, full)
	}
	if _, err := h.NewMux(net.IP(overlayFar[0].AsSlice()), OverlayPort); !errors.Is(err, errOverlayDial) {
		t.Errorf("a dial without a source answered %v, want %v", err, errOverlayDial)
	}
}

// a hub that closed hands the mesh nothing more, not even a message that names its endpoint, as the last copy of a Delete does
func TestClosedOverlayHubSendsNothing(t *testing.T) {
	sent := 0
	h := NewOverlayHub(Overlay{Own: func(netip.Addr) bool { return true }, Send: func(netip.Addr, []byte) error {
		sent++
		return nil
	}})
	to := overlayMux(t, h, overlayNear[0], overlayFar[0]).Endpoint()
	if err := h.SendIKETo(ikeMessage(1, 28), to); err != nil || sent != 1 {
		t.Fatalf("an open hub answered %v and handed on %d packets, want 1", err, sent)
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	if err := h.SendIKETo(ikeMessage(1, 28), to); !errors.Is(err, net.ErrClosed) || sent != 1 {
		t.Errorf("a closed hub answered %v and handed on %d packets more, want %v and none", err, sent-1, net.ErrClosed)
	}
}

// RFC 1122 section 3.2.1.2: "A host MUST verify the IP header checksum on every received datagram and silently discard every datagram that has a bad checksum."
// the hub takes a datagram ahead of the host's own check, so one with any bit of its IPv4 header damaged stays the tun's
func TestDeliverLeavesADamagedIPv4HeaderToTheTun(t *testing.T) {
	p := newOverlayPair(t)
	from := &overlayEndpoint{local: overlayNear[0], remote: netip.AddrPortFrom(overlayFar[0], OverlayPort)}
	whole := from.wrap(withMarker(ikeMessage(1, 100)))
	taken := map[int]int{}
	for bit := range 8 * overlayIPv4Header {
		raw := bytes.Clone(whole)
		raw[bit/8] ^= 1 << (bit % 8)
		if p.far.Deliver(raw) {
			taken[bit/8]++
		}
	}
	if len(taken) != 0 {
		t.Errorf("the hub took packets with a damaged header, by the octet damaged and the count of its bits: %v", taken)
	}
	if !p.far.Deliver(whole) {
		t.Error("the hub left the whole packet to the tun")
	}
}

// closing a hub over the mesh ends its receive loop
// the bubble fails where a goroutine it started is left
func TestClosedOverlayHubEndsItsLoop(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		h := NewOverlayHub(Overlay{Own: func(netip.Addr) bool { return true }, Send: func(netip.Addr, []byte) error { return nil }})
		synctest.Wait()
		if err := h.Close(); err != nil {
			t.Error(err)
		}
	})(t)
}

// a queue of packets of overlayMTU holds a bounded number of octets, so a larger one is refused before it is copied, and counted
func TestDeliverRefusesPacketsPastTheMTU(t *testing.T) {
	b := &overlayBind{Overlay: Overlay{Own: func(netip.Addr) bool { return true }}, arrived: make(chan overlayArrival, overlayQueueSize), closed: make(chan struct{})}
	h := &OverlayHub{Hub: startHub(b, nil, OverlayPort, Runtime{}), mesh: b}
	defer h.Close()
	for i, header := range []int{overlayIPv4Header, overlayIPv6Header} {
		from := &overlayEndpoint{local: overlayNear[i], remote: netip.AddrPortFrom(overlayFar[i], OverlayPort)}
		largest := overlayMTU - header - overlayUDPHeader - nonESPMarkerLen
		if !h.Deliver(from.wrap(withMarker(ikeMessage(1, largest)))) || len(b.arrived) != 1 {
			t.Fatalf("a packet of %d octets left %d in the queue", overlayMTU, len(b.arrived))
		}
		<-b.arrived
		for _, size := range []int{largest + 1, 0xffff - header - overlayUDPHeader - nonESPMarkerLen} {
			before := refusedByLabel(h.Hub)["oversize"]
			if !h.Deliver(from.wrap(withMarker(ikeMessage(1, size)))) || len(b.arrived) != 0 {
				t.Errorf("a message of %d octets left %d in the queue", size, len(b.arrived))
			}
			if got := refusedByLabel(h.Hub)["oversize"] - before; got != 1 {
				t.Errorf("the hub counted %d refusals of a message of %d octets, want 1", got, size)
			}
		}
	}
}

// a mux over the mesh keeps the address of this node it dialed from, whichever other one a message of the peer reached and wherever the peer moved
func TestMuxOverTheMeshKeepsItsSource(t *testing.T) {
	var from, to netip.Addr
	h := NewOverlayHub(Overlay{Own: func(netip.Addr) bool { return true }, Send: func(_ netip.Addr, raw []byte) error {
		from, to, _ = packet.Addrs(raw)
		return nil
	}})
	t.Cleanup(func() { _ = h.Close() })
	mux := overlayMux(t, h, overlayNear[0], overlayFar[0])
	other, elsewhere := netip.MustParseAddr("192.0.2.3"), netip.MustParseAddr("192.0.2.4")
	for _, test := range []struct {
		name  string
		peer  netip.Addr
		moved bool
	}{
		{"the peer at another address of this node", overlayFar[0], false},
		{"the peer from another address there", elsewhere, true},
	} {
		arrived := &overlayEndpoint{local: other, remote: netip.AddrPortFrom(test.peer, OverlayPort)}
		if moved := mux.AdoptEndpoint(arrived); moved != test.moved {
			t.Errorf("%s: the adoption reported moved %v, want %v", test.name, moved, test.moved)
		}
		if err := mux.SendIKE(ikeMessage(1, 28)); err != nil {
			t.Fatal(err)
		}
		if from != overlayNear[0] || to != test.peer {
			t.Errorf("%s: a message left from %s to %s, want %s to %s", test.name, from, to, overlayNear[0], test.peer)
		}
		if err := mux.SendIKETo(ikeMessage(1, 28), arrived); err != nil {
			t.Fatal(err)
		}
		if from != other || to != test.peer {
			t.Errorf("%s: an answer left from %s to %s, want %s to %s", test.name, from, to, other, test.peer)
		}
	}
}
