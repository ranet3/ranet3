// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"time"

	"ranet3.com/pkgs/ranet3/transport"
)

// SeenAddress is a peer's answer to where this end's packets come from
type SeenAddress struct {
	// Address is the source the peer saw the question come from
	Address netip.AddrPort
	// Local is this end's address and port the answer arrived at, the zero AddrPort where the transport does not tell
	Local netip.AddrPort
	At    time.Time
}

const (
	seenIPv4 byte = 3
	seenIPv6 byte = 4
)

const seenEntryLen = 1 + 16 + 2

// encodeSeen is the entry of an address and port a peer saw, an IPv4 address in RFC 4291 section 2.5.5.2's mapped form
func encodeSeen(seen netip.AddrPort) []byte {
	kind := seenIPv6
	if seen.Addr().Unmap().Is4() {
		kind = seenIPv4
	}
	address := seen.Addr().As16()
	entry := append(make([]byte, 0, seenEntryLen), kind)
	entry = append(entry, address[:]...)
	return binary.BigEndian.AppendUint16(entry, seen.Port())
}

func decodeSeen(entry []byte) (netip.AddrPort, error) {
	if len(entry) != seenEntryLen {
		return netip.AddrPort{}, fmt.Errorf("ike: an address entry of %d octets, want %d", len(entry), seenEntryLen)
	}
	address := netip.AddrFrom16([16]byte(entry[1:17]))
	switch {
	case entry[0] == seenIPv4 && address.Is4In6():
		address = address.Unmap()
	case entry[0] == seenIPv6 && !address.Is4In6():
	default:
		return netip.AddrPort{}, fmt.Errorf("ike: an address entry of kind %d holds %s", entry[0], address)
	}
	return netip.AddrPortFrom(address, binary.BigEndian.Uint16(entry[17:])), nil
}

// vendor reports whether payloads carry a Vendor ID payload whose data is id
// RFC 7296 section 3.12: "Unfamiliar Vendor IDs MUST be ignored."
func vendor(payloads []RawPayload, id string) bool {
	return slices.ContainsFunc(payloads, func(p RawPayload) bool { return p.Type == PayloadV && string(p.Body) == id })
}

// Without negotiated fragmentation, IKE_AUTH must fit whole without the extra Vendor ID.
func (s *Session) announcement() []RawPayload {
	if !s.fragments {
		return nil
	}
	// RFC 7296 section 3.12: "MUST define a Vendor ID payload to announce the ability to implement the extension"
	return []RawPayload{{Type: PayloadV, Body: []byte(s.vendorID())}}
}

func (s *Session) vendorID() string {
	if s.link != nil {
		return linkAddressVendor
	}
	return peerAddressVendor
}

// noteAnnounced keeps whether the peer's IKE_AUTH announces the one extension this end announced, which on a link exchange says nothing of address observations
func (s *Session) noteAnnounced(inner []RawPayload) {
	announced := s.fragments && vendor(inner, s.vendorID())
	if s.link != nil {
		s.link.announced = announced
		return
	}
	s.announced = announced
}

// Announced reports whether both ends announced in IKE_AUTH that they answer address observations and copy COOKIE2.
// Without mutual announcement, a question gets an INFORMATIONAL response without an observation.
func (s *Session) Announced() bool { return s.announced }

// Seen returns the last accepted observation, or the zero SeenAddress before the first, and a channel that closes on the next accepted observation
func (s *Session) Seen() (SeenAddress, <-chan struct{}) {
	s.seenMu.Lock()
	defer s.seenMu.Unlock()
	return s.seen, s.seenNext
}

// SeenState reads the NAT and the last accepted observation together
// a network change leaves the NAT unknown and the observation in place
func (s *Session) SeenState() (NAT, SeenAddress) {
	s.seenMu.Lock()
	defer s.seenMu.Unlock()
	return s.natLocked(), s.seen
}

type SeenNotAsked string

type SeenAsk struct {
	// Answered is nil if no question started. Without a response it can stay open.
	// It closes when Run handles the matching authenticated response, even on refusal or malformed observation.
	Answered <-chan struct{}
	// NotAsked is empty once the question owns a Message ID, even if its first send fails.
	NotAsked SeenNotAsked
}

func (a SeenAsk) Started() bool { return a.Answered != nil }

// Run needs the caller's deadline and Done because cancellation can race with handoff.
type seenAsk struct {
	reply    chan SeenAsk
	deadline time.Time
	done     <-chan struct{}
}

// An ask is late if Done is closed or the clock has reached a nonzero deadline.
// The deadline can arrive before Done closes.
func (a seenAsk) late() bool {
	if !a.deadline.IsZero() && !time.Now().Before(a.deadline) {
		return true
	}
	select {
	case <-a.done:
		return true
	default:
		return false
	}
}

// The context bounds handoff. Once Run takes the ask, AskSeen waits for its decision even after cancellation.
func (s *Session) AskSeen(ctx context.Context) SeenAsk {
	if !s.announced {
		return SeenAsk{NotAsked: SeenUnannounced}
	}
	ask := seenAsk{reply: make(chan SeenAsk, 1), done: ctx.Done()}
	ask.deadline, _ = ctx.Deadline()
	select {
	case s.seenAsks <- ask:
	case <-ctx.Done():
		return SeenAsk{NotAsked: SeenLate}
	case <-s.mux.Done():
		return SeenAsk{NotAsked: SeenEnded}
	}
	// Run answers every ask it takes before it sends anything or ends
	return <-ask.reply
}

func (s *Session) questionHeld(outstanding, held bool) SeenNotAsked {
	switch {
	case outstanding:
		return SeenOutstanding
	case held:
		return SeenHeld
	case s.askedWithin():
		return SeenInterval
	}
	return ""
}

// askedWithin reports whether the last question first went out within seenAskInterval
func (s *Session) askedWithin() bool {
	s.seenMu.Lock()
	defer s.seenMu.Unlock()
	return !s.seenAsked.IsZero() && time.Since(s.seenAsked) < seenAskInterval
}

// The IKE_SA_INIT hashes describe only the original path (RFC 7296 section 2.23).
// A network change invalidates the NAT comparison but preserves the last accepted observation.
func (s *Session) NetworkChanged() {
	s.seenMu.Lock()
	defer s.seenMu.Unlock()
	s.seenGen++
	s.nat = NATUnknown
}

// Run reports the claim before the first send, which can block.
// The interval starts at firstOut, possibly on a retry, and expires at equality.
func (s *Session) startQuestion(told func(SeenAsk)) (*pendingRequest, error) {
	question := []RawPayload{{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_SEEN_ADDRESS})}}
	answered := make(chan struct{})
	// With fragmentation negotiated, this small request fits the floor and needs no path lookup before the claim.
	pending, err := s.startRequest(&localRequest{exchange: INFORMATIONAL, inner: question, result: make(chan requestResult, 1), dpd: true, seen: true,
		answered: answered, wentOut: s.markAsked, claimed: func() { told(SeenAsk{Answered: answered}) }, floor: true})
	if err != nil {
		return nil, fmt.Errorf("ike: ask where this end's packets come from: %w", err)
	}
	return pending, nil
}

// markAsked charges the interval from at, the first send of a question that went out
func (s *Session) markAsked(at time.Time) {
	s.seenMu.Lock()
	defer s.seenMu.Unlock()
	s.seenAsked = at
}

// The session and hub generations must still match those of the first successful send.
// A network change can share the send's timestamp, so timestamps alone cannot establish freshness.
func (s *Session) noteSeen(question *pendingRequest, inner []RawPayload, endpoint transport.Endpoint, arrived time.Time) {
	if question.firstOut.IsZero() {
		slog.Debug("ike dropped an answer to a question that did not go out", "peer", s.mux.Endpoint())
		return
	}
	var seen netip.AddrPort
	err := fmt.Errorf("ike: the answer carries no SEEN_ADDRESS")
	for _, p := range inner {
		if p.Type != PayloadN {
			continue
		}
		if notify, decodeErr := DecodeNotify(p.Body); decodeErr == nil && notify.Type == N_SEEN_ADDRESS {
			if len(notify.SPI) != 0 {
				err = fmt.Errorf("ike: SEEN_ADDRESS answer has a nonempty SPI")
				break
			}
			seen, err = decodeSeen(notify.Data)
			break
		}
	}
	if err != nil {
		slog.Warn("ike the peer's answer to where this end's packets come from does not read", "peer", s.mux.Endpoint(), "err", err)
		return
	}
	local, localText := arrivedAt(s.mux, endpoint), ""
	nat := NATUnknown
	if local.IsValid() {
		localText, nat = local.String(), NATBehind
		if seen == local {
			nat = NATNone
		}
	}
	s.seenMu.Lock()
	stale := question.seenGen != s.seenGen || question.hubGen != s.hub.Network()
	taken := s.seenNext
	if !stale {
		s.seen = SeenAddress{Address: seen, Local: local, At: arrived}
		s.nat, s.natGen = nat, question.hubGen
		s.seenNext = make(chan struct{})
	}
	s.seenMu.Unlock()
	if stale {
		slog.Debug("ike dropped an answer to a question sent before the host's network changed", "peer", s.mux.Endpoint(), "address", seen)
		return
	}
	// the event goes before the channel closes, so whoever waits on it finds the answer recorded
	s.emit("ike.seen", slog.String("address", seen.String()), slog.String("local", localText), slog.String("nat", nat.String()))
	close(taken)
}

// seenAnswer answers a question inner carries with the source of the datagram that carried it, and is empty where inner asks none or the peer did not announce the ability
func (s *Session) seenAnswer(inner []RawPayload, source transport.Endpoint) []RawPayload {
	if !s.announced {
		return nil
	}
	for _, p := range inner {
		if p.Type != PayloadN {
			continue
		}
		if notify, err := DecodeNotify(p.Body); err == nil && notify.Type == N_SEEN_ADDRESS && len(notify.Data) == 0 && len(notify.SPI) == 0 {
			return []RawPayload{{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_SEEN_ADDRESS, Data: encodeSeen(source.AddrPort())})}}
		}
	}
	return nil
}
