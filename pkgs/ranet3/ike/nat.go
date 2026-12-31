// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"bytes"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"time"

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

// Doubt is a session's open question whether the address it sends to still reaches its peer, as a view reads it
type Doubt struct {
	// At is the address the session sends to while the doubt is open
	// a move publishes the mux's new endpoint before it ends the doubt, so a view that reads both pairs the doubt with this one
	At netip.AddrPort
	// From is where the peer's last request from another address came from
	From netip.AddrPort
	// Since is when the first one came
	Since time.Time
}

// OpenDoubt reads the doubt the session has open, the zero Doubt for none and once Run has returned
func (s *Session) OpenDoubt() Doubt {
	s.seenMu.Lock()
	defer s.seenMu.Unlock()
	return s.doubted
}

// doubt is an open question whether the address this end sends to still reaches its peer, which opens at an end that does not follow
type doubt struct {
	// from is where the peer's last request from another address came from
	from transport.Endpoint
	// since is when the first one came
	since time.Time
	// asked is when this end's first request since the doubt opened started
	asked time.Time
}

// doubtEndpoint opens a doubt where source, which a fresh request on the current IKE SA came from, is another address of the peer's than the one the session keeps
// an end that follows has source checked instead, and goes on at the address it sends to until that check is answered
// a doubt that was open before the end followed still tells the last such source
// a pinned session follows nobody either and opens none, since such a request is no sign that its peer moved
// RFC 7296 section 2.23: "A host behind a NAT SHOULD NOT do this type of dynamic address update if a validated packet has different port and/or address values because it opens a possible DoS attack"
// so the source of a request alone moves nothing, and Run asks the peer at the address it keeps
// a request of this end's on the current IKE SA that is no liveness check and has had the maxRetransmits sends of its current cut is past a silent peer's sends
// so with a doubt open it ends the session at its next deadline, with no check sent, unless its answer comes first
func (s *Session) doubtEndpoint(source transport.Endpoint) {
	if s.pinned || s.doubt == nil && s.follows() || transport.SamePeer(source, s.mux.Endpoint()) {
		return
	}
	opens := s.doubt == nil
	if opens {
		s.doubt = &doubt{since: time.Now()}
	}
	s.doubt.from = source
	kept := s.mux.Endpoint()
	// told before the event goes out, so a reader who acts on the event finds the doubt
	s.tellDoubt(Doubt{At: kept.AddrPort(), From: source.AddrPort(), Since: s.doubt.since})
	if opens {
		s.emit("ike.endpoint.doubted", slog.String("endpoint", kept.String()), slog.String("from", source.String()))
	}
}

// endDoubt ends the doubt that is open, if one is
func (s *Session) endDoubt() {
	s.doubt = nil
	s.tellDoubt(Doubt{})
}

// tellDoubt hands the views the doubt that is open, which Run's goroutine alone keeps
func (s *Session) tellDoubt(open Doubt) {
	s.seenMu.Lock()
	defer s.seenMu.Unlock()
	s.doubted = open
}

// spent reports whether a request's budget has passed since the first request in the doubt, first being the first retransmission timeout
// each rekey of the IKE SA by the peer ends the check outstanding on the SA it replaces, so the budget of one check does not bound the doubt
func (d *doubt) spent(first time.Duration) bool {
	return !d.asked.IsZero() && time.Since(d.asked) >= first*(requestBudget/requestTimeout)
}

// doubtSpent reports whether the open doubt ends the session, which then starts no further request
// a session that is closing or past its IKE SA's lifetime has an end of its own, whose Delete still goes
// quiet does not count here, since a rekey of this end's sets it before its first request has the window
func (s *Session) doubtSpent() bool {
	return s.doubt != nil && s.doubt.spent(s.retransmitAfter) && !s.closing.Load() && !s.ikeExpired(s.currentContext())
}

// unresponsive is why Run ends a session whose peer answered none of sent sends, or no request in a doubt
func (s *Session) unresponsive(sent int) error {
	if s.doubt != nil {
		return fmt.Errorf("ike: peer unresponsive at %s, last heard from %s", s.mux.Endpoint(), s.doubt.from)
	}
	return fmt.Errorf("ike: peer unresponsive after %d attempts", sent)
}
