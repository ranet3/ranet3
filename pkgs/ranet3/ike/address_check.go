// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"ranet3.com/pkgs/ranet3/transport"
)

// candidate is an address of the peer's that a fresh request came from, where data goes only once the peer answered a check there
// seenGen and hubGen are the network generations of the session and of its hub as the request came, and a change of either since drops the candidate
type candidate struct {
	endpoint        transport.Endpoint
	seenGen, hubGen uint64
}

// addressCheck is the state of a request that checks a candidate
type addressCheck struct {
	// endpoint is the candidate's, the one address the sends go to while an answer from there can move the session, which moves says
	endpoint transport.Endpoint
	moves    bool
	// own is the candidate the check drops as it ends, nil once a rekey of the peer's left it to a check on the IKE SA that rekey made
	own *candidate
	// cookie is the data of the check's COOKIE2, nil toward a peer that did not announce it copies one
	cookie []byte
}

// checkOutcome is how a check ends
type checkOutcome uint8

// errForgedCheck is an answer to a check without the COOKIE2 the check carried
var errForgedCheck = errors.New("ike: the peer answered the check of its new address without the check's COOKIE2")

// cookie2 is a COOKIE2 notify of data
// RFC 4555 section 4.2.5: "The Protocol ID and SPI Size fields are set to zero."
func cookie2(data []byte) RawPayload {
	return RawPayload{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_COOKIE2, Data: data})}
}

// copiedCookies is the COOKIE2 notifies the answer to an INFORMATIONAL request of inner carries, one with the data of each the request holds
// RFC 4555 section 3.7: "the recipient of an INFORMATIONAL request MUST copy the notification as-is to the response."
// section 4.2.5: "The data associated with this notification MUST be between 8 and 64 octets in length (inclusive)"
// RFC 7296 section 3.10 on the Protocol ID: "If the SPI field is empty, this field MUST be sent as zero and MUST be ignored on receipt."
// so a COOKIE2 of another length or with an SPI is passed over as an unknown status notify is
func copiedCookies(inner []RawPayload) []RawPayload {
	var copied []RawPayload
	for _, p := range inner {
		if p.Type != PayloadN {
			continue
		}
		notify, err := DecodeNotify(p.Body)
		if err != nil || notify.Type != N_COOKIE2 || len(notify.SPI) != 0 || len(notify.Data) < minCookie2Len || len(notify.Data) > maxCookie2Len {
			continue
		}
		copied = append(copied, cookie2(notify.Data))
	}
	return copied
}

// checking is the check p is, nil for no request and for one of another kind
func (p *pendingRequest) checking() *addressCheck {
	if p == nil {
		return nil
	}
	return p.check
}

// adopt moves the session to endpoint and records what packet moved it
func (s *Session) adopt(endpoint transport.Endpoint, packet string) {
	if s.mux.AdoptEndpoint(endpoint) {
		s.emit("ike.endpoint.moved", slog.String("endpoint", endpoint.String()), slog.String("packet", packet))
	}
}

// followRequest takes source, where a fresh request of the peer's on ctx came from, and pending is this end's own request outstanding
// RFC 7296 section 2.23: "SHOULD send all packets (including retransmission packets) to the IP address and port in the validated packet, and SHOULD store this as the new address and port combination for the SA"
// and: "dynamic address update should only be done in response to a new packet"
// a copy of the peer's request that comes ahead of it is such a packet and comes from an address the peer may not be at, so a new address waits for a check
// RFC 4555 section 3.7: "By default, the return routability check SHOULD be done before updating the IPsec SAs"
// a request from the stored address that reached another address or interface of this host's names no new address of the peer's, so the session answers from there at once
// nor does one from an address of the family a mux that keeps its source cannot send to, and such a mux names its own endpoint for it
// Message IDs order the requests of one IKE SA alone, so one on a replaced IKE SA names a candidate only where none waits and drops none
func (s *Session) followRequest(ctx *ikeContext, source transport.Endpoint, pending *pendingRequest) {
	if !s.follows() {
		return
	}
	current := ctx == s.currentContext()
	if transport.SamePeer(source, s.mux.Endpoint()) {
		s.adopt(source, "request")
		if current {
			s.dropCandidate(pending)
		}
		return
	}
	endpoint := s.mux.EndpointFor(source)
	if transport.SamePeer(endpoint, s.mux.Endpoint()) {
		return
	}
	waiting, check := s.candidate, pending.checking()
	if waiting != nil && !current {
		return
	}
	named := waiting != nil && transport.SamePeer(source, waiting.endpoint)
	if named && check != nil && check.moves {
		return
	}
	seenGen, hubGen := s.networkGenerations()
	s.candidate = &candidate{endpoint: endpoint, seenGen: seenGen, hubGen: hubGen}
	if named {
		return
	}
	s.endRight(check, "dropped")
	if pending != nil && pending.copies < candidateCopies {
		// a peer that moved is not at the stored address to take the request, and the copy counts toward neither the request's sends nor its end
		// where the peer's request is the Delete of the IKE SA pending goes on, this one copy still goes there, and the peer drops it
		pending.copies++
		pending.lastCopied = time.Now()
		s.sendToCandidate(pending)
	}
}

// followAnswer takes source, where the answer to a request of this end's came from, unless that answer moved the session as a check's does
// a request can go to two addresses, and its answer does not say which it reached, so an answer names no candidate
// one from the stored address to a request that is no check says the peer is there, and drops the candidate
func (s *Session) followAnswer(source transport.Endpoint, check *addressCheck) {
	if !s.follows() || !transport.SamePeer(source, s.mux.Endpoint()) {
		return
	}
	s.adopt(source, "response")
	if check == nil {
		s.candidate = nil
	}
}

func (s *Session) networkGenerations() (seenGen, hubGen uint64) {
	s.seenMu.Lock()
	defer s.seenMu.Unlock()
	return s.seenGen, s.hub.Network()
}

// sweepCandidate drops the candidate once the session follows its peer no more or a network changed since a request named it
// and it takes the right to move from a check on an IKE SA a rekey of the peer's replaced, whose candidate stays for a check on the current one
func (s *Session) sweepCandidate(pending *pendingRequest) {
	if waiting := s.candidate; waiting != nil {
		seenGen, hubGen := s.networkGenerations()
		if waiting.seenGen != seenGen || waiting.hubGen != hubGen || !s.follows() {
			s.dropCandidate(pending)
		}
	}
	if check := pending.checking(); check != nil && pending.context != s.currentContext() {
		s.endRight(check, "dropped")
		check.own = nil
	}
}

func (s *Session) dropCandidate(pending *pendingRequest) {
	s.candidate = nil
	s.endRight(pending.checking(), "dropped")
}

// endRight takes the right to move the session from check, nil for a request that is none, and records how it lost it
// the request goes on as any liveness check does
func (s *Session) endRight(check *addressCheck, how string) {
	if check == nil || !check.moves {
		return
	}
	check.moves = false
	s.tellCheck(check, how)
}

func (s *Session) tellCheck(check *addressCheck, action string) {
	s.emit("ike.endpoint.check", slog.String("endpoint", check.endpoint.String()), slog.String("action", action))
}

// checkDue reports whether the candidate may be checked now, as far as the candidate and its peer go
// RFC 7296 section 2.25: "When a peer receives a TEMPORARY_FAILURE notification, it MUST NOT immediately retry the operation"
// so no check goes before checkOpens, whatever address it would go to
func (s *Session) checkDue(now time.Time) bool {
	return s.candidate != nil && !now.Before(s.checkOpens) && s.peerHoldsCurrent()
}

// rekeyRuns reports whether a rekey of this end's is under way
func (s *Session) rekeyRuns() bool {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	return s.childRekeying.Load() || s.localRekey != nil
}

// peerHoldsCurrent reports whether nothing speaks against the peer holding the current IKE SA
// one a rekey of the peer's made may be unknown to it until this end's answer to that rekey arrives, which the record of the answer waits for, and the peer's Delete of the replaced IKE SA ends the record
// a message of the peer's on the current IKE SA shows it too, an answer as well as a request
func (s *Session) peerHoldsCurrent() bool {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	record := s.liveRecordLocked()
	return !s.current.unconfirmed || s.current.answered || record == nil || record.replacement != s.current
}

// startCheck sends the candidate a liveness check that no other address gets, whose answer from there moves the session
// RFC 4555 section 4.2.5 on the data of COOKIE2: "MUST be chosen by the exchange initiator in a way that is unpredictable to the exchange responder"
func (s *Session) startCheck() (*pendingRequest, error) {
	check := &addressCheck{endpoint: s.candidate.endpoint, moves: true, own: s.candidate}
	var inner []RawPayload
	if s.announced {
		check.cookie = make([]byte, checkCookieLen)
		if _, err := rand.Read(check.cookie); err != nil {
			return nil, fmt.Errorf("ike: draw the COOKIE2 of a check: %w", err)
		}
		inner = []RawPayload{cookie2(check.cookie)}
	}
	pending, err := s.startRequest(&localRequest{exchange: INFORMATIONAL, inner: inner, result: make(chan requestResult, 1), dpd: true, floor: true,
		check: check, claimed: func() { s.tellCheck(check, "sent") }})
	if err != nil {
		return nil, fmt.Errorf("ike: check the peer's new address: %w", err)
	}
	return pending, nil
}

// sendOut hands send the function pending goes out by, and reports send's error and whether that says anything of the stored address
// a check that can move the session goes to its own address alone
// RFC 4555 section 3.7: "If the same INFORMATIONAL request has been sent to several different addresses (i.e., the destination address in the IKE_SA has been updated after the request was first sent), receiving the INFORMATIONAL response does not tell which address is the working one."
// every other request goes to the stored address, and beside it to the candidate, where a peer that moved is
func (s *Session) sendOut(pending *pendingRequest, send func(func([]byte) error) error) (stored bool, err error) {
	if check := pending.checking(); check != nil && check.moves {
		if err := send(pending.beginSend(s, s.to(check.endpoint))); err != nil {
			slog.Debug("ike cannot send a check to the peer's new address", "peer", check.endpoint, "err", err)
		}
		return false, nil
	}
	err = send(pending.beginSend(s, s.mux.SendIKE))
	if s.candidate != nil {
		s.sendToCandidate(pending)
	}
	return true, err
}

// sendToCandidate sends pending to the candidate as it is cut now
func (s *Session) sendToCandidate(pending *pendingRequest) {
	if err := sendEach(pending.beginSend(s, s.to(s.candidate.endpoint)), pending.datagrams); err != nil {
		slog.Debug("ike cannot send a request to the peer's new address", "peer", s.candidate.endpoint, "err", err)
	}
}

// judge is how the answer of cleartext and inner from source ends c
// RFC 4555 section 3.7: "When processing the response, the original sender MUST verify that the value is the same one as sent. If the values do not match, the IKE_SA MUST be closed."
// RFC 7296 section 3.10.1: "An implementation receiving a Notify payload with one of these types that it does not recognize in a response MUST assume that the corresponding request has failed entirely."
// a peer that cannot take the request answers an error and need not copy the COOKIE2, so only a success without it counts as another value
func (c *addressCheck) judge(cleartext, inner []RawPayload, source transport.Endpoint) checkOutcome {
	_, critical := firstUnsupportedCritical(cleartext, inner)
	if _, fatal := findNotify(inner, N_INVALID_SYNTAX); fatal && !critical {
		return checkFatal
	}
	copied, differs := c.cookieIn(inner)
	switch {
	case differs:
		return checkForged
	case critical || refusal("INFORMATIONAL", inner) != nil:
		return checkRefused
	case c.cookie != nil && !copied:
		return checkForged
	case c.moves && !transport.SamePeer(source, c.endpoint):
		return checkElsewhere
	}
	return checkAnswered
}

// cookieIn reports whether inner holds the check's COOKIE2 and whether it holds one that differs, by its data or by an SPI, neither where the check carried none
func (c *addressCheck) cookieIn(inner []RawPayload) (copied, differs bool) {
	if c.cookie == nil {
		return false, false
	}
	for _, p := range inner {
		if p.Type != PayloadN {
			continue
		}
		notify, err := DecodeNotify(p.Body)
		if err != nil || notify.Type != N_COOKIE2 {
			continue
		}
		if len(notify.SPI) != 0 || !bytes.Equal(notify.Data, c.cookie) {
			return copied, true
		}
		copied = true
	}
	return copied, false
}

// endCheck settles check as it ends, where inner is its answer
// a check that moves nothing drops its own candidate and no newer one, so another check waits for a fresh request that came once this one could move nothing any more
// and it leaves the next turn to a request that waits
// each answer with TEMPORARY_FAILURE in a row holds the next check back for longer, as the peer's refusals of a rekey do, whatever else it holds that ends the check, and any other end starts the count over
func (s *Session) endCheck(check *addressCheck, end checkOutcome, inner []RawPayload) {
	moves := end == checkAnswered && check.moves
	if moves {
		check.moves = false
		s.adopt(check.endpoint, "check")
	}
	s.endRight(check, "dropped")
	if check.own != nil && s.candidate == check.own {
		s.candidate = nil
	}
	s.checkYields = !moves
	if _, busy := findNotify(inner, N_TEMPORARY_FAILURE); !busy {
		s.checkRefusals = 0
		return
	}
	s.checkRefusals++
	s.checkOpens = time.Now().Add(s.rekeyRetryDelay(s.checkRefusals))
}

// abandonCheck settles the check pending may be, whose IKE SA went before its answer came
// the peer's Delete can put the IKE SA its rekey made in place and end the check's in one step, so the sweep that leaves the candidate to a check on the new one comes first
func (s *Session) abandonCheck(pending *pendingRequest) {
	if check := pending.checking(); check != nil {
		s.sweepCandidate(pending)
		s.endCheck(check, checkUnanswered, nil)
	}
}

// closeForged closes the IKE SA ctx, on which the peer answered the check pending is without its COOKIE2
// a replaced IKE SA goes alone, and Run ends the current one with a Delete, for which forged keeps why
func (s *Session) closeForged(ctx *ikeContext, pending *pendingRequest) {
	slog.Warn("ike the peer answered a check of its new address without the check's COOKIE2, which ends the IKE SA", "peer", pending.check.endpoint, "spi", ctx.spiI)
	pending.result <- requestResult{err: errForgedCheck}
	if !s.retire(ctx, retiredFailed, failedCookie) {
		s.forged = &saEnding{reason: "cookie mismatch", err: errForgedCheck}
	}
}
