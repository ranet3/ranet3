// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"bytes"
	"net"
	"net/netip"

	"ranet3.com/pkgs/ranet3/transport"
)

// NAT says whether this end is behind a NAT. It cannot tell whether the peer is behind one.
type NAT uint32

func (n NAT) String() string {
	switch n {
	case NATNone:
		return "none"
	case NATBehind:
		return "behind"
	}
	return "unknown"
}

// arrivedAt is this end's address and port a datagram from endpoint arrived at, the zero AddrPort where the transport does not tell
func arrivedAt(mux *transport.Mux, endpoint transport.Endpoint) netip.AddrPort {
	local := endpoint.Local()
	if !local.IsValid() {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(local, uint16(mux.LocalAddr().(*net.UDPAddr).Port))
}

// natOf compares only the peer's NAT_DETECTION_DESTINATION_IP with the hash of the local address and port where the message arrived, using spiI and spiR.
// This end's source hash covers a random address.
// RFC 7296 section 2.23: "In the case of a mismatching NAT_DETECTION_DESTINATION_IP hash, it means that the system receiving the NAT_DETECTION_DESTINATION_IP payload is behind a NAT"
// Without a destination hash or a local address and port, the result is NATUnknown.
func natOf(payloads []RawPayload, spiI, spiR uint64, local netip.AddrPort) NAT {
	if !local.IsValid() {
		return NATUnknown
	}
	want := natDetectionHash(spiI, spiR, net.IP(local.Addr().AsSlice()), local.Port())
	nat := NATUnknown
	for _, p := range payloads {
		if p.Type != PayloadN {
			continue
		}
		if notify, err := DecodeNotify(p.Body); err == nil && notify.Type == N_NAT_DETECTION_DESTINATION_IP {
			if bytes.Equal(notify.Data, want) {
				return NATNone
			}
			nat = NATBehind
		}
	}
	return nat
}

// NAT returns NATUnknown as soon as the hub counts a change
// the IKE_SA_INIT hashes and an answer describe only the path before it (RFC 7296 section 2.23)
func (s *Session) NAT() NAT {
	s.seenMu.Lock()
	defer s.seenMu.Unlock()
	return s.natLocked()
}

func (s *Session) natLocked() NAT {
	if s.natGen != s.hub.Network() {
		return NATUnknown
	}
	return s.nat
}

// The dialing end takes a validated source, as an address to check or as a change of the local address alone, only with local NATNone, read before accepting an observation in the answer.
// The responder follows even behind a NAT, an exception to the SHOULD NOT in RFC 7296 section 2.23.
// A pinned session stays at the address its attempt or its exchange is with.
func (s *Session) follows() bool { return !s.pinned && (!s.dialed || s.NAT() == NATNone) }
