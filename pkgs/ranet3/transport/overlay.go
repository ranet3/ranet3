// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package transport

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"

	"ranet3.com/pkgs/ranet3/internal/packet"
)

const (
	overlayIPv4Header = 20
	overlayIPv6Header = 40
	overlayUDPHeader  = 8
	protocolUDP       = 17
)

var (
	errOverlayDial = errors.New("transport: a hub over the mesh dials from a pair alone")
	errOverlayESP  = errors.New("transport: a hub over the mesh carries IKE alone")
)

// Overlay holds the calls a hub over the mesh makes into the node, each from any goroutine
type Overlay struct {
	// Own reports whether addr is an address of this node that takes IKE from the mesh
	Own func(addr netip.Addr) bool
	// Send hands the mesh one IP packet to an address of it, which owns the packet from then on
	Send func(to netip.Addr, packet []byte) error
}

// OverlayHub is a hub without a socket, whose datagrams travel in the mesh from OverlayPort of one node to OverlayPort of another
// its IKE is the peer's as on any hub, and no ESP crosses it in either direction
// a mux of it comes from NewMuxFrom, with an address Own names as the pair's local one, or from NewMuxTo
type OverlayHub struct {
	*Hub
	mesh *overlayBind
}

func NewOverlayHub(o Overlay) *OverlayHub {
	b := &overlayBind{Overlay: o, arrived: make(chan overlayArrival, overlayQueueSize), closed: make(chan struct{})}
	return &OverlayHub{Hub: startHub(b, []receiveFunc{b.receive}, OverlayPort, Runtime{}), mesh: b}
}

// Deliver takes a decrypted IP packet that is whole, goes from OverlayPort to OverlayPort of an address Own names and verifies, and reports whether it did
// one past overlayMTU is taken too, and refused
// the caller treats any other as if the hub were not there, and may write over packet in either case
func (h *OverlayHub) Deliver(raw []byte) bool {
	var udp, addresses []byte
	switch {
	case len(raw) >= overlayIPv6Header+overlayUDPHeader && raw[0]>>4 == 6 && raw[6] == protocolUDP:
		udp, addresses = raw[overlayIPv6Header:], raw[8:40]
	// a header without options, of a datagram that is no fragment
	case len(raw) >= overlayIPv4Header+overlayUDPHeader && raw[0] == 0x45 && raw[9] == protocolUDP && binary.BigEndian.Uint16(raw[6:])&0x3fff == 0:
		udp, addresses = raw[overlayIPv4Header:], raw[12:20]
	default:
		return false
	}
	if binary.BigEndian.Uint32(udp) != OverlayPort<<16|OverlayPort {
		return false
	}
	from, to, version := packet.Addrs(raw)
	if version == 0 || !h.mesh.Own(to) || h.closed.Load() {
		return false
	}
	// RFC 1122 section 3.2.1.2: "A host MUST verify the IP header checksum on every received datagram and silently discard every datagram that has a bad checksum."
	if version == 4 && !packet.HeaderValid(raw) {
		return false
	}
	if len(raw) > overlayMTU {
		h.refused[refusedOversize].Add(1)
		return true
	}
	// RFC 8200 section 8.1: "IPv6 receivers must discard UDP packets containing a zero checksum"
	if int(binary.BigEndian.Uint16(udp[4:])) != len(udp) || binary.BigEndian.Uint16(udp[6:]) == 0 || overlaySum(addresses, udp) != 0xffff {
		return false
	}
	datagram := udp[overlayUDPHeader:]
	if len(datagram) >= nonESPMarkerLen && binary.BigEndian.Uint32(datagram) != 0 {
		h.refused[refusedUnknownESP].Add(1)
		return true
	}
	// tested before the copy, so a flood is refused without allocating for it
	if len(h.mesh.arrived) == cap(h.mesh.arrived) {
		h.refused[refusedUnclaimedFull].Add(1)
		return true
	}
	select {
	case h.mesh.arrived <- overlayArrival{append([]byte(nil), datagram...), &overlayEndpoint{local: to, remote: netip.AddrPortFrom(from, OverlayPort)}}:
	default:
		h.refused[refusedUnclaimedFull].Add(1)
	}
	return true
}

// overlaySum is the sum a UDP checksum is the complement of, over the pseudo header of addresses and udp
func overlaySum(addresses, udp []byte) uint32 {
	return packet.Sum(packet.Sum(protocolUDP+uint32(len(udp)), addresses), udp)
}

type overlayArrival struct {
	datagram []byte
	endpoint *overlayEndpoint
}

// overlayEndpoint always names both ends, since no kernel chooses a source for it
type overlayEndpoint struct {
	local  netip.Addr
	remote netip.AddrPort
}

func (e *overlayEndpoint) keeps() (Pair, bool)      { return Pair{Local: e.local}, true }
func (*overlayEndpoint) transportEndpoint()         {}
func (e *overlayEndpoint) String() string           { return e.remote.String() }
func (e *overlayEndpoint) AddrPort() netip.AddrPort { return e.remote }
func (e *overlayEndpoint) Local() netip.Addr        { return e.local }
func (*overlayEndpoint) zone() string               { return "" }
func (e *overlayEndpoint) withoutSource() Endpoint  { return e }

func (e *overlayEndpoint) sameDestination(other Endpoint) bool {
	o, ok := other.(*overlayEndpoint)
	return ok && *e == *o
}

// wrap is datagram as an IP packet from e's local address, which nothing on the way fragments
func (e *overlayEndpoint) wrap(datagram []byte) []byte {
	local, remote := e.local.AsSlice(), e.remote.Addr().AsSlice()
	header := overlayIPv6Header
	if e.local.Is4() {
		header = overlayIPv4Header
	}
	raw := make([]byte, header+overlayUDPHeader+len(datagram))
	addresses, udp := raw[header-2*len(local):header], raw[header:]
	copy(addresses, local)
	copy(addresses[len(local):], remote)
	if e.local.Is4() {
		raw[0], raw[8], raw[9] = 0x45, overlayHopLimit, protocolUDP
		binary.BigEndian.PutUint16(raw[2:], uint16(len(raw)))
		binary.BigEndian.PutUint16(raw[6:], 0x4000)
		binary.BigEndian.PutUint16(raw[10:], ^uint16(packet.Sum(0, raw[:header])))
	} else {
		raw[0], raw[6], raw[7] = 0x60, protocolUDP, overlayHopLimit
		binary.BigEndian.PutUint16(raw[4:], uint16(len(udp)))
	}
	binary.BigEndian.PutUint16(udp, OverlayPort)
	binary.BigEndian.PutUint16(udp[2:], e.remote.Port())
	binary.BigEndian.PutUint16(udp[4:], uint16(len(udp)))
	copy(udp[overlayUDPHeader:], datagram)
	checksum := ^uint16(overlaySum(addresses, udp))
	// RFC 8200 section 8.1: "if that computation yields a result of zero, it must be changed to hex FFFF"
	if checksum == 0 {
		checksum = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:], checksum)
	return raw
}

type overlayBind struct {
	Overlay
	arrived chan overlayArrival
	closed  chan struct{}
}

func (b *overlayBind) ParseEndpoint(string) (Endpoint, error) { return nil, errOverlayDial }

func (b *overlayBind) keep(p Pair) Endpoint {
	return &overlayEndpoint{local: p.Local, remote: p.Remote}
}

func (b *overlayBind) Send(datagrams [][]byte, endpoint Endpoint) error {
	select {
	case <-b.closed:
		return net.ErrClosed
	default:
	}
	e := endpoint.(*overlayEndpoint)
	path := &PathMTUError{Endpoint: e, MTU: overlayMTU}
	// a send of IKE holds one datagram
	for _, datagram := range datagrams {
		if len(datagram) < nonESPMarkerLen || binary.BigEndian.Uint32(datagram) != 0 {
			return errOverlayESP
		}
		if len(datagram) > path.Largest() {
			return path
		}
		if err := b.Overlay.Send(e.remote.Addr(), e.wrap(datagram)); err != nil {
			return err
		}
	}
	return nil
}

func (b *overlayBind) Close() error {
	close(b.closed)
	return nil
}

func (*overlayBind) readPathMTU(Endpoint) (int, error) { return overlayMTU, nil }
func (*overlayBind) fragment(Endpoint, bool) error     { return nil }
func (*overlayBind) dontFragment(Endpoint) bool        { return true }

// receive hands out no block, which the hub reads for ESP alone
func (b *overlayBind) receive(_ *blockPool, bufs [][]byte, sizes []int, endpoints []Endpoint, records []receiveRecord, _ *refusals) (int, error) {
	select {
	case a := <-b.arrived:
		bufs[0], sizes[0], endpoints[0], records[0] = a.datagram, len(a.datagram), a.endpoint, receiveRecord{source: a.endpoint.remote}
		return 1, nil
	case <-b.closed:
		return 0, net.ErrClosed
	}
}
