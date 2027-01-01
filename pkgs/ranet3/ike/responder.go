// SPDX-FileCopyrightText: 2026 Nick Cao
// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: MIT AND FSL-1.1-ALv2

package ike

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/transport"
	"ranet3.com/pkgs/ranet3/trust"
)

// encodeID is the IDi or IDr payload body naming the endpoint id by its DN
func encodeID(id identity.Identity) ([]byte, error) {
	dn, err := id.DN()
	if err != nil {
		return nil, err
	}
	return EncodeID(ID_DER_ASN1_DN, dn), nil
}

// Family is the address family an endpoint dials and is dialed in
// an endpoint dials only endpoints of its own family
type Family uint8

const (
	IPv4 Family = 4
	IPv6 Family = 6
)

func (f Family) String() string {
	switch f {
	case IPv4:
		return "IPv4"
	case IPv6:
		return "IPv6"
	}
	return "none"
}

// familyOf reads an IPv4-mapped address as IPv4, as a dual-stack socket reports an IPv4 peer
func familyOf(address netip.Addr) Family {
	if address.Unmap().Is4() {
		return IPv4
	}
	return IPv6
}

// Trust decides who may join the mesh and which keys authenticate them
type Trust interface {
	// Keys is every key the record of a peer asserting id enrolls, of which the one of the algorithm its AUTH names must verify it, and the family of its endpoint, or why id may not join
	// an id naming a node without an endpoint asks about the node alone, which has no family
	// several handshakes call it at once, and one call reads one version of the trust
	Keys(id identity.Identity) ([]trust.DeviceVerifier, Family, error)
}

// ResponderConfig carries what answering an unsolicited peer needs, against
// PeerConfig, which describes one peer this node dials. A responder does not know who
// is calling until IDi arrives, so the peer's key and the local endpoint
// identity are both resolved during the exchange rather than configured.
type ResponderConfig struct {
	Hub *transport.Hub

	// Local gives every endpoint we answer as, with its family, asked by NewResponder and once for each IKE_AUTH request, which lets a reload reach the next one
	Local func() map[identity.Identity]Family
	// LocalPrivateKeys is every key this node signs under, of which each AUTH it answers with uses the one Suites.signer picks for the peer
	LocalPrivateKeys []trust.DeviceSigner

	// Authority stands in for LocalPrivateKeys, and for the keys of Trust as the AUTH this end answers with is made, where it has to hold the one that verified the initiator still
	// nil uses the two as they are
	Authority Authority

	// Trust gives the keys of an initiator's record, asked after an IDi naming our own node is refused
	Trust Trust

	// Aliases gives the auth.aliases in force, asked once for each handshake, which lets a reload reach the next one
	// nil gives none
	Aliases func() Aliases

	// HandshakeTimeout bounds one exchange from the first datagram to an
	// established SA. Zero uses handshakeTimeout.
	HandshakeTimeout time.Duration

	RekeyTiming

	// Suites gives the lists in force
	// each handshake and each answered session read them at each exchange
	// nil runs the zero Suites
	Suites func() Suites

	// Events records each answered session's state changes and the handshakes it refuses
	// nil records nothing
	Events Recorder

	// Answers reports whether a message from source that no IKE SA claims, a half-open one among them, draws any answer, asked ahead of all else
	// nil answers every source
	Answers func(source netip.Addr) bool

	// KeyExchange counts one more key exchange for the source at from and returns what the caller has to say in its handshake, or nil where that source gets none, asked for each IKE_SA_INIT request to the address to once it has its half-open place
	// end ends the handshake until it is a session, with the Delete of one whose Child SA is refused, and does nothing after that or when it comes again
	// it waits for nothing, so its caller can hold a lock that Failed takes
	// nil bounds them by those places alone
	KeyExchange func(from, to netip.Addr, end context.CancelFunc) *HalfOpen

	// SourceHeld reports whether the interface of the address the session keeps to holds it still, asked on the goroutine of Run once a send answers transport.ErrSourceRefused, and the session ends where it does not
	// nil leaves such a send lost, as any other that fails at this host
	SourceHeld func() bool

	// Excluded reports whether an Attempt begins no handshake with a request that comes in on the interface with index, zero for one the hub cannot name
	// on Linux a handshake that began goes on wherever its messages come in
	// nil answers on every interface
	Excluded func(index int) bool

	// LinkExchange makes each session one that answers the peer's question for a link address through AnswerLink and does nothing else
	LinkExchange bool

	// Budget bounds this responder together with whoever else has it
	// nil leaves it its own places and the limits of the process
	Budget *Budget

	// CookieAnswers belongs to the caller so the total can outlive this responder
	// nil leaves cookie answers uncounted
	CookieAnswers *atomic.Uint64

	// TaggedRequests counts the tagged IKE_SA_INIT requests Serve answered nothing, and belongs to the caller as CookieAnswers does
	// nil leaves them uncounted
	TaggedRequests *atomic.Uint64

	// InitialContact decides whether the IKE_AUTH response carries INITIAL_CONTACT, asked once the Child SA of an authenticated request is selected, with the session and the endpoint IDi names
	// nil sends none
	InitialContact func(*Session, identity.Identity) bool

	// pathMTU stands in for each answered session's mux PathMTU, and nil reads the mux
	pathMTU func() (int, error)
}

// HalfOpen gives the caller of a Responder its say in one handshake, and each nil field leaves that to the Responder
type HalfOpen struct {
	// Authority stands in for the one of the ResponderConfig
	Authority Authority
	// Accepted stands in for the onSession of Serve
	Accepted func(*Session, Accepted)
	// Failed is called once a handshake that made no session has closed its mux and removed the inbound SPI it registered there, and promises no more than that
	Failed func()
}

// Accepted names both ends of an SA a peer opened to us. The local identity
// is the endpoint the initiator's IDr named. Where IDr is absent or an ID
// auth.aliases.local presents, it is our one endpoint of the family the
// request arrived in. The pair identifies one path through the mesh the same
// way a dialed session does, rather than just naming the peer.
type Accepted struct {
	Peer  identity.Identity
	Local identity.Identity
	// Key verified the peer's AUTH
	Key trust.DeviceVerifier
	// take is the Accepted of its HalfOpen
	take func(*Session, Accepted)
}

// Responder accepts IKE SAs that peers initiate to us on a shared hub. One
// Responder serves every peer. Before IDi is authenticated an initiator holds
// a half-open SA from the admission of its IKE_SA_INIT request on, within
// halfOpenLimit and halfOpenPerSource.
type Responder struct {
	cfg ResponderConfig

	// started is the monotonic base for the failure record below.
	started time.Time

	failureMu sync.Mutex
	// failureReported is when each source was last said out loud and
	// failureSaid when any source was. See failureIsDue.
	failureReported map[netip.Addr]time.Duration
	failureSaid     time.Duration

	mu       sync.Mutex
	halfOpen int
	// halfOpenBySource is how many of those one address is holding.
	halfOpenBySource map[netip.Addr]int
	cookieSecret     [cookieSecretLen]byte
	// previousSecret is the secret one rotation back, and previousValid says
	// whether there has been a rotation at all. A cookie is issued and echoed
	// a round trip apart, so rotating without keeping the old one refuses
	// every cookie in flight at that moment. The initiator accepts one COOKIE
	// for each group it tries, so it then retransmits a cookie that can never
	// be accepted until its whole budget runs out. One generation back is all
	// it takes, because a cookie older than that is older than cookieLifetime.
	previousSecret [cookieSecretLen]byte
	previousValid  bool
	cookieVersion  uint8
	cookieRotated  time.Time

	// afterAdmission is nil outside tests, which wait outside mu after a no-cookie decision
	afterAdmission func()
	// beforeReservation is nil outside tests, which pause a reservation split from its decision before it locks
	beforeReservation func()
	// openAttempt is nil outside tests, which stand in for the octet of an attempt where their network carries none
	openAttempt func() error
	// decodedRequest is nil outside tests, which observe ownership of the opening payloads
	decodedRequest func(*Message)
	// createdHalfOpen is nil outside tests, which observe the initial session and key allocations
	createdHalfOpen func(*Session, *IKEKeys)
}

func NewResponder(cfg ResponderConfig) (*Responder, error) {
	if cfg.Hub == nil {
		return nil, fmt.Errorf("ike: responder needs a hub")
	}
	// a responder holding no key of an algorithm a peer's record enrolls answers that peer's AUTH with AUTHENTICATION_FAILED once it is verified
	if err := validSigners(cfg.LocalPrivateKeys); err != nil {
		return nil, err
	}
	if cfg.Local == nil || len(cfg.Local()) == 0 {
		return nil, fmt.Errorf("ike: responder needs at least one local identity")
	}
	if cfg.Trust == nil {
		return nil, fmt.Errorf("ike: responder needs a trust")
	}
	if err := cfg.RekeyTiming.validate(); err != nil {
		return nil, err
	}
	r := &Responder{cfg: cfg, started: time.Now(),
		failureReported: make(map[netip.Addr]time.Duration, handshakeFailureSources),
		// One floor in the past, so the first failure of this node's life is
		// said rather than spaced against a zero that means "never said".
		failureSaid: -handshakeFloor}
	for id, family := range cfg.Local() {
		if family != IPv4 && family != IPv6 {
			return nil, fmt.Errorf("ike: responder endpoint %s needs a family", id)
		}
		if _, err := encodeID(id); err != nil {
			return nil, err
		}
	}
	if _, err := rand.Read(r.cookieSecret[:]); err != nil {
		return nil, err
	}
	r.cookieRotated = time.Now()
	return r, nil
}

// Serve reads unclaimed IKE datagrams and runs one handshake per initiator,
// calling onSession for each SA that reaches IKE_AUTH. Handshakes run
// concurrently: a peer that stalls halfway must not delay any other peer.
//
// It returns when ctx is canceled or the hub's socket is gone, after every
// in-flight handshake has finished.
func (r *Responder) Serve(ctx context.Context, onSession func(*Session, Accepted)) error {
	unclaimed := r.cfg.Hub.Listen()
	var running sync.WaitGroup
	defer running.Wait()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-r.cfg.Hub.Done():
			return fmt.Errorf("ike: responder hub closed")
		case datagram := <-unclaimed:
			// RFC 7296 section 2.21.4: "If the message is marked as a response, the node ... MUST NOT respond."
			if header, err := decodeHeader(datagram.Raw); err == nil && header.IsResponse() {
				slog.Debug("ike responder dropped a response no exchange waits for", "peer", datagram.Endpoint,
					"exchange", header.ExchangeType, "message_id", header.MessageID)
				continue
			}
			running.Go(func() {
				session, accepted, err := r.handshake(ctx, datagram)
				if err != nil {
					r.noteHandshakeFailure(datagram.Endpoint, err)
					return
				}
				source := datagram.Endpoint.AddrPort().Addr()
				if r.cfg.Budget == nil {
					r.leaveHalfOpen(source)
				} else {
					// the place goes behind the callback, so whatever that counts the session under takes over from the Budget without a gap
					defer r.leaveHalfOpen(source)
				}
				if accepted.take != nil {
					accepted.take(session, accepted)
					return
				}
				onSession(session, accepted)
			})
		}
	}
}

// handshake keeps the half-open place of a session it returns, which the caller gives back
// a failure before the mux exists is answered statelessly or not at all
// one after it closes the mux
// so nothing survives a rejected exchange
func (r *Responder) handshake(ctx context.Context, datagram transport.Unclaimed) (*Session, Accepted, error) {
	return r.answer(ctx, datagram, nil)
}

// answer is handshake for a request with tag, which an attempt read, or for one whose tag is nil and which has to come without any
// an attempt's request holds a place of the Budget until answer returns, and comes under neither cookies nor KeyExchange
func (r *Responder) answer(ctx context.Context, datagram transport.Unclaimed, tag *requestTag) (_ *Session, _ Accepted, err error) {
	timeout := r.cfg.HandshakeTimeout
	if timeout <= 0 {
		timeout = handshakeTimeout
	}
	serveCtx, end := context.WithCancel(ctx)
	defer end()
	ctx, cancel := context.WithTimeout(serveCtx, timeout)
	defer cancel()

	if r.cfg.Answers != nil && !r.cfg.Answers(datagram.Endpoint.AddrPort().Addr()) {
		return nil, Accepted{}, errUnansweredSource
	}
	header, err := decodeHeader(datagram.Raw)
	if err == nil {
		if higherVersion(r.cfg.Budget, func(raw []byte, to transport.Endpoint) error { return r.sendClear(tag, raw, to) }, header, datagram.Endpoint) {
			return nil, Accepted{}, fmt.Errorf("ike: unclaimed request at major version %d", header.MajorVersion)
		}
		if header.MajorVersion == 2 && header.SPIResponder != 0 && header.ExchangeType != IKE_SA_INIT {
			return nil, Accepted{}, errStray
		}
		switch {
		case header.Length < HeaderLen:
			err = fmt.Errorf("ike: header length %d is smaller than header size", header.Length)
		case header.Length != uint32(len(datagram.Raw)):
			err = fmt.Errorf("ike: header length %d does not match packet size %d", header.Length, len(datagram.Raw))
		case header.ExchangeType != IKE_SA_INIT || !header.IsInitiator() ||
			header.MessageID != 0 || header.SPIResponder != 0 || header.SPIInitiator == 0 || header.MajorVersion != 2:
			return nil, Accepted{}, fmt.Errorf("ike: unclaimed datagram is not an IKE_SA_INIT request")
		}
	}
	var request *Message
	if err == nil {
		request, err = DecodeMessage(datagram.Raw)
	}
	if err != nil {
		return nil, Accepted{}, fmt.Errorf("ike: decode IKE_SA_INIT request: %w", err)
	}
	if r.decodedRequest != nil {
		r.decodedRequest(request)
	}
	if tag == nil && tagAt(request) >= 0 {
		if r.cfg.TaggedRequests != nil {
			r.cfg.TaggedRequests.Add(1)
		}
		return nil, Accepted{}, errTagged
	}
	spiI := header.SPIInitiator

	// RFC 7296 section 2.5: "If the critical flag is set and the payload type is unrecognized, the message MUST be rejected and the response to the IKE request containing that payload MUST include a Notify payload UNSUPPORTED_CRITICAL_PAYLOAD, indicating an unsupported critical payload was included."
	if unsupported, found := firstUnsupportedCritical(request.Payloads); found {
		r.sendStatelessNotify(datagram, header, N_UNSUPPORTED_CRITICAL_PAYLOAD, []byte{byte(unsupported)}, tag)
		return nil, Accepted{}, fmt.Errorf("ike: IKE_SA_INIT request marks payload type %d critical", unsupported)
	}
	saPayload, kePayload, noncePayload := request.find(PayloadSA), request.find(PayloadKE), request.find(PayloadNonce)
	if saPayload == nil || kePayload == nil || noncePayload == nil {
		return nil, Accepted{}, fmt.Errorf("ike: incomplete IKE_SA_INIT request")
	}
	ni := DecodeNonce(noncePayload.Body)
	if !validNonce(ni) {
		return nil, Accepted{}, fmt.Errorf("ike: initiator nonce length %d is outside 16..256", len(ni))
	}

	// a COOKIE must not exceed its request, which below this bound cannot complete IKE_SA_INIT
	if len(datagram.Raw) < cookieAnswerLen {
		return nil, Accepted{}, errInitialTooShort
	}

	held := &HalfOpen{}
	if tag != nil {
		if !r.cfg.Budget.enter(halfOpenLimit) {
			return nil, Accepted{}, errHalfOpenFull
		}
		defer r.cfg.Budget.leave()
	} else {
		// RFC 7296 section 2.6: "These attacks can be made less effective if a responder uses minimal CPU and commits no state to an SA until it knows the initiator can receive packets at the address from which it claims to be sending them."
		if required, err := r.admit(request, ni, spiI, datagram.Endpoint); err != nil {
			return nil, Accepted{}, err
		} else if required {
			return nil, Accepted{}, errCookieChallenge
		}

		source := datagram.Endpoint.AddrPort().Addr()
		defer func() {
			if err != nil {
				r.leaveHalfOpen(source)
			}
		}()
		if r.cfg.KeyExchange != nil {
			if held = r.cfg.KeyExchange(source, datagram.Endpoint.Local(), end); held == nil {
				return nil, Accepted{}, errKeyExchanges
			}
			// ahead of the mux, so it runs after that is closed
			defer func() {
				if err != nil && held.Failed != nil {
					held.Failed()
				}
			}()
		}
	}

	supportsIdentity, err := supportsSignatureHash(request.Payloads, HashIdentity)
	if err != nil {
		return nil, Accepted{}, err
	}
	if !supportsIdentity {
		// RFC 7296 section 3.10.1 on AUTHENTICATION_FAILED: "Sent in the response to an IKE_AUTH message when, for some reason, the authentication failed."
		// and on NO_PROPOSAL_CHOSEN: "This can be sent in any case where the offered proposals (including but not limited to SA payload values, USE_TRANSPORT_MODE notify, IPCOMP_SUPPORTED notify) are not acceptable for the responder."
		// an initiator that advertises no hash this end signs under offers nothing it can accept
		r.sendStatelessNotify(datagram, header, N_NO_PROPOSAL_CHOSEN, nil, tag)
		return nil, Accepted{}, fmt.Errorf("ike: initiator did not advertise Identity hash support")
	}

	peerGroup, peerPublic, err := DecodeKE(kePayload.Body)
	if err != nil {
		return nil, Accepted{}, fmt.Errorf("ike: decode KE: %w", err)
	}
	// RFC 9370 section 2.2.1: "If the responder agrees to use additional key exchanges while establishing an initial IKE SA, it MUST also return this notification in the IKE_SA_INIT response message, confirming that IKE_INTERMEDIATE exchange is supported and will be used for transferring additional key exchange data."
	// RFC 9242 section 3.1: "If the responder also supports this exchange, it includes this notification in the response message."
	// so it goes back whatever proposal is answered, and carriesNotify reads its type alone
	// RFC 9242 section 3.1: "Implementations MUST ignore non-empty Notification Data if they don't understand its purpose."
	intermediate := carriesNotify(request, N_INTERMEDIATE_EXCHANGE_SUPPORTED)
	// RFC 7383 section 2.3: "If the responder also supports this extension and is willing to use it, it includes this notification in the response message."
	fragments := carriesNotify(request, N_IKEV2_FRAGMENTATION_SUPPORTED)
	lists := current(r.cfg.Suites)
	proposal, suite, err := selectIKEProposal(saPayload.Body, peerGroup, lists, intermediate)
	if err != nil {
		if wrongGroup, ok := errors.AsType[*invalidKEError](err); ok {
			if !tag.corrects(datagram.Raw) {
				return nil, Accepted{}, err
			}
			// outside statelessErrors, as COOKIE is
			sent := r.sendClear(tag, statelessNotify(header, N_INVALID_KE_PAYLOAD, invalidKENotifyData(wrongGroup.group)), datagram.Endpoint)
			if errors.Is(sent, transport.ErrSourceRefused) {
				return nil, Accepted{}, sent
			}
			return nil, Accepted{}, err
		}
		r.sendStatelessNotify(datagram, header, N_NO_PROPOSAL_CHOSEN, nil, tag)
		return nil, Accepted{}, err
	}

	// RFC 7296 section 2.10: a nonce "MUST be at least half the key size of the negotiated pseudorandom function", known once the proposal is chosen
	if !validNonceFor(ni, suite.PRFID) {
		r.sendStatelessNotify(datagram, header, N_NO_PROPOSAL_CHOSEN, nil, tag)
		return nil, Accepted{}, fmt.Errorf("ike: initiator nonce length %d is short for the negotiated PRF", len(ni))
	}

	dh, err := GenerateDH(suite.DHGroup)
	if err != nil {
		return nil, Accepted{}, err
	}
	shared, err := dh.SharedSecret(peerPublic)
	if err != nil {
		return nil, Accepted{}, err
	}
	nr := make([]byte, nonceLen)
	if _, err := rand.Read(nr); err != nil {
		return nil, Accepted{}, err
	}
	reservation := reserveIKESPI(nil)
	defer func() {
		if reservation != nil {
			reservation.release()
		}
	}()
	spiR := reservation.value
	keys, err := DeriveIKEKeys(suite, shared, ni, nr, spiI, spiR)
	if err != nil {
		return nil, Accepted{}, err
	}

	// the half-open slot above bounds how many of these exist at once
	mux, err := r.cfg.Hub.NewMuxTo(datagram.Endpoint)
	if err != nil {
		return nil, Accepted{}, err
	}
	defer func() {
		if err != nil {
			_ = mux.Close()
			// no handler holds keys of a session never handed over
			mux.ReleaseESP()
		}
	}()
	stopCancel := context.AfterFunc(ctx, func() { _ = mux.Close() })
	defer stopCancel()
	// registered before the response goes out
	// so the initiator's IKE_AUTH cannot land in the unclaimed queue
	if err := mux.RegisterIKE(spiI); err != nil {
		return nil, Accepted{}, err
	}
	defer func() {
		if err != nil {
			mux.UnregisterIKE(spiI)
		}
	}()

	response, err := r.buildSAInitResponse(spiI, spiR, proposal, suite, dh, nr, datagram.Endpoint, intermediate, fragments, lists.Sig())
	if err != nil {
		return nil, Accepted{}, err
	}
	if response, err = tag.answer(response, authMethodsLen(lists.Sig())); err != nil {
		return nil, Accepted{}, err
	}
	// read before the response leaves, so the session starts before the peer can decide INITIAL_CONTACT, as StartedAt says
	started := time.Now()
	if err := tag.send(func() error { return mux.SendIKE(response) }); err != nil {
		return nil, Accepted{}, err
	}

	authMID := suite.authMID()
	current := &ikeContext{
		suite: suite,
		skD:   keys.SKd, skei: keys.SKei, sker: keys.SKer, skpi: keys.SKpi, skpr: keys.SKpr,
		spiI: spiI, spiR: spiR, localSPI: reservation, responder: true, answeredAuth: true, established: time.Now(),
		authMID: authMID,
		// with no EAP the initiator's next request is the one after IKE_AUTH, and this end has made no request of its own
		nextPeerMID: authMID + 1, nextLocalMID: 0,
	}
	session := newSession(mux, r.cfg.Hub, current, r.cfg.RekeyTiming, r.cfg.Suites, fragments, r.cfg.pathMTU)
	session.ownIKESPI(reservation)
	reservation = nil
	session.started, session.budget, session.sourceHeld, session.attempt, session.authority = started, r.cfg.Budget, r.cfg.SourceHeld, tag, held.Authority
	session.pinned = tag != nil
	if r.cfg.LinkExchange {
		session.asLinkExchange()
	}
	// the request's header carries no responder SPI yet
	session.nat = natOf(request.Payloads, spiI, 0, arrivedAt(mux, datagram.Endpoint))
	session.natGen = datagram.Network
	if r.createdHalfOpen != nil {
		r.createdHalfOpen(session, keys)
	}

	accepted, created, err := session.completeResponderAuth(ctx, r, datagram.Raw, response, authMethodsLen(lists.Sig()), ni, nr, stopCancel)
	if err != nil {
		if !created && errors.Is(err, transport.ErrClosed) && ctx.Err() != nil {
			return nil, Accepted{}, ctx.Err()
		}
		if created {
			// RFC 7296 section 1.2: "If creating the Child SA during the IKE_AUTH exchange fails for some reason, the IKE SA is still created as usual."
			// an IKE SA carries nothing here without its Child SA, so the IKE SA goes with a Delete
			// responder shutdown and the end KeyExchange has still end the Delete, but the handshake deadline must not cut its retransmissions short
			session.noteEstablished()
			_ = session.run(serveCtx, err)
		}
		return nil, Accepted{}, err
	}
	session.events, session.local, session.remote = r.cfg.Events, accepted.Local, accepted.Peer
	session.noteEstablished()
	accepted.take = held.Accepted
	return session, accepted, nil
}

// buildSAInitResponse mirrors the initiator's IKE_SA_INIT, a NAT_DETECTION_SOURCE_IP hash of a random address among it
// ranet3's transport takes UDP-encapsulated ESP alone, so the initiator must conclude that this end is behind a NAT, as strongSwan's own force_encap makes it (ike_natd.c)
// both notifies go, since strongSwan enables NAT traversal only on a source and a destination notify and takes one alone for a peer without RFC 7296 section 2.23, which leaves it building raw ESP no userspace transport sees
// the destination hash is the honest one, over the address the datagram came from
// so the peer must reach this end on the port it knows: an initiator that sees the mismatch moves to UDP 4500 by RFC 7296 section 2.23, nothing binds 4500 apart, and the endpoint's one port, which IKE and ESP alike use, is the one both ends keep
// strongSwan keeps it with charon.port_nat_t set to it, and config refuses port 500, where the non-ESP marker cannot be used
// intermediate and fragments tell whether the request carried INTERMEDIATE_EXCHANGE_SUPPORTED and IKEV2_FRAGMENTATION_SUPPORTED, which the response then returns
func (r *Responder) buildSAInitResponse(spiI, spiR uint64, proposal Proposal, suite SASuite, dh *DHKeyPair, nr []byte, endpoint transport.Endpoint, intermediate, fragments bool, methods []trust.DeviceAlgorithm) ([]byte, error) {
	hashAlgos := make([]byte, 2)
	binary.BigEndian.PutUint16(hashAlgos, HashIdentity)
	var fakeAddr [4]byte
	if _, err := rand.Read(fakeAddr[:]); err != nil {
		return nil, err
	}
	peer := endpoint.AddrPort()
	payloads := []RawPayload{
		{Type: PayloadSA, Body: EncodeSA([]Proposal{proposal})},
		{Type: PayloadKE, Body: EncodeKE(suite.DHGroup, dh.PublicBytes())},
		{Type: PayloadNonce, Body: EncodeNonce(nr)},
		{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_SIGNATURE_HASH_ALGORITHMS, Data: hashAlgos})},
		{Type: PayloadN, Body: EncodeNotify(Notify{
			Type: N_NAT_DETECTION_SOURCE_IP,
			Data: natDetectionHash(spiI, spiR, net.IP(fakeAddr[:]), 0),
		})},
		{Type: PayloadN, Body: EncodeNotify(Notify{
			Type: N_NAT_DETECTION_DESTINATION_IP,
			Data: natDetectionHash(spiI, spiR, net.IP(peer.Addr().AsSlice()), peer.Port()),
		})},
	}
	if intermediate {
		payloads = append(payloads, RawPayload{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_INTERMEDIATE_EXCHANGE_SUPPORTED})})
	}
	if fragments {
		payloads = append(payloads, RawPayload{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_IKEV2_FRAGMENTATION_SUPPORTED})})
	}
	header := Header{SPIInitiator: spiI, SPIResponder: spiR, ExchangeType: IKE_SA_INIT, Flags: FlagResponse, MessageID: 0}
	// RFC 9593 section 3.1: "Because the responder sends the SUPPORTED_AUTH_METHODS notification in the IKE_SA_INIT exchange, it must take into account that the response message could grow so much that the IP fragmentation might take place."
	// the largest answer any lists draw fits the IPv4 floor with every algorithm announced, so the list always goes here and never waits for IKE_INTERMEDIATE
	payloads = append(payloads, authMethods(methods))
	return (&Message{Header: header, Payloads: payloads}).Encode(), nil
}

// completeResponderAuth returns created after committing an authenticated IKE_AUTH answer, even if its Child SA is refused
// stopCancel must disarm handshakeCtx's mux closure before commitment, or the returned error wraps handshakeCtx.Err()
func (s *Session) completeResponderAuth(handshakeCtx context.Context, r *Responder, realMessage1, realMessage2 []byte, announced int, ni, nr []byte, stopCancel func() bool) (_ Accepted, created bool, _ error) {
	ctx := s.current
	deadline, _ := handshakeCtx.Deadline()
	got, chain, err := s.awaitAuthRequest(realMessage1, realMessage2, announced, ni, nr, deadline)
	if err != nil {
		return Accepted{}, false, err
	}
	outer, source := got.outer, got.source
	// RFC 7296 section 2.11: "MUST respond to the address and port from which the request was received."
	// only an authenticated message moves where this end sends, and the decryption above authenticated this one whether or not its payloads parse
	// and: "It MUST specify the address and port at which the request was received as the source address and port in the response."
	// a mux that keeps its source stays on it here, so each answer below names source and does not go to the mux's own endpoint
	s.mux.AdoptEndpoint(source)
	inner, err := decodeMessagePlaintext(got.innerFirst, got.plaintext)
	if err != nil {
		// RFC 7296 section 2.21.2: "request messages that contain an unsupported critical payload, or where the whole message is malformed (rather than just bad payload contents), MUST be rejected in their entirety, and MUST only lead to an UNSUPPORTED_CRITICAL_PAYLOAD or INVALID_SYNTAX Notification sent as a response."
		return Accepted{}, false, s.rejectAuth(got, N_INVALID_SYNTAX, nil, fmt.Errorf("ike: malformed IKE_AUTH request: %w", err))
	}

	// RFC 7296 section 2.5: "In that Notify payload, the Notification Data contains the one-octet payload type."
	if unsupported, found := firstUnsupportedCritical(outer.Payloads, inner); found {
		return Accepted{}, false, s.rejectAuth(got, N_UNSUPPORTED_CRITICAL_PAYLOAD, []byte{byte(unsupported)},
			fmt.Errorf("ike: IKE_AUTH request marks payload type %d critical", unsupported))
	}

	request := &Message{Header: outer.Header, Payloads: inner}
	idiPayload, authPayload := request.find(PayloadIDi), request.find(PayloadAUTH)
	if idiPayload == nil || authPayload == nil {
		return Accepted{}, false, s.rejectAuth(got, N_AUTHENTICATION_FAILED, nil, fmt.Errorf("ike: IKE_AUTH request has no IDi or AUTH"))
	}
	aliases := r.aliases()
	peer, err := aliases.resolve(idiPayload.Body)
	if err != nil {
		return Accepted{}, false, s.rejectAuth(got, N_AUTHENTICATION_FAILED, nil, err)
	}
	peerID := peer.endpoint
	// one read of our endpoints judges IDi and picks IDr
	ours := r.cfg.Local()
	// with a key its organization shares, another node of it could otherwise claim our name
	for local := range ours {
		if local.Node() == peerID.Node() {
			return Accepted{}, false, s.rejectAuth(got, N_AUTHENTICATION_FAILED, nil, fmt.Errorf("ike: IDi names our own node %s", peerID.Node()))
		}
	}
	peerKeys, peerFamily, err := r.cfg.Trust.Keys(peerID)
	if err != nil {
		return Accepted{}, false, s.rejectAuth(got, N_AUTHENTICATION_FAILED, nil, err)
	}
	// one read of the lists judges the peer's AUTH and picks this end's
	lists := s.lists()
	peerKey, err := lists.verifier(peerKeys, authPayload.Body)
	if err != nil {
		return Accepted{}, false, s.rejectAuth(got, N_AUTHENTICATION_FAILED, nil, err)
	}
	macedIDForI := prf(ctx.suite.PRFID, ctx.skpi, idiPayload.Body)
	if err := VerifyAuth(peerKey, slices.Concat(realMessage1, nr, macedIDForI, chain.octets(ctx.authMID)), authPayload.Body); err != nil {
		return Accepted{}, false, s.rejectAuth(got, N_AUTHENTICATION_FAILED, nil, err)
	}
	// RFC 7296 section 3.5 has the identity "used for policy lookup" and "to perform access control decisions"
	// an IDi naming an endpoint of another family names one that did not dial, as an endpoint dials in its own family alone
	// the endpoint's family is compared, never an address the ID holds
	arrived := familyOf(source.AddrPort().Addr())
	if peerFamily != arrived {
		return Accepted{}, false, s.rejectAuth(got, N_AUTHENTICATION_FAILED, nil,
			fmt.Errorf("ike: IDi names %s, an endpoint of the %s family, and the request arrived in %s", peerID, peerFamily, arrived))
	}

	presented, err := aliases.presented(peerID)
	if err != nil {
		return Accepted{}, false, s.rejectAuth(got, N_AUTHENTICATION_FAILED, nil, err)
	}
	localID, idrBody, err := localIdentity(ours, aliases, request.find(PayloadIDr), presented, arrived)
	if err != nil {
		return Accepted{}, false, s.rejectAuth(got, N_AUTHENTICATION_FAILED, nil, err)
	}
	if r.cfg.Events != nil {
		r.cfg.Events(localID, peerID, "ike.id.resolved", peer.attrs(idrBody)...)
	}
	// an ML-DSA AUTH is thousands of octets longer than an Ed25519 one, so the peer's list moves the choice only toward an address proven to receive
	// elsewhere it is ignored as if the peer had sent none, which ike.auth_methods.ignored records, and only of a peer whose AUTH verified
	methods := announcedMethods(inner, request.find(PayloadCERTREQ) != nil)
	if methods != nil && !got.proven {
		methods = nil
		if r.cfg.Events != nil {
			r.cfg.Events(localID, peerID, "ike.auth_methods.ignored", slog.String("from", source.String()))
		}
	}
	macedIDForR := prf(ctx.suite.PRFID, ctx.skpr, idrBody)
	authority := r.cfg.Authority
	if s.authority != nil {
		authority, s.authority = s.authority, nil
	}
	signed, err := authority.sign(peerID, r.cfg.LocalPrivateKeys, peerKeys, lists, methods, s.fragments,
		slices.Concat(realMessage2, ni, macedIDForR, chain.octets(ctx.authMID)))
	if err != nil {
		return Accepted{}, false, s.rejectAuth(got, N_AUTHENTICATION_FAILED, nil, err)
	}
	if !slices.ContainsFunc(signed.remote, peerKey.Equal) {
		return Accepted{}, false, s.rejectAuth(got, N_AUTHENTICATION_FAILED, nil, fmt.Errorf("ike: the key that verified %s authenticates it no more", peerID))
	}
	s.authLocal, s.peerKey = signed.algorithm, peerKey

	// RFC 7296 section 2.21.2: "If authentication has succeeded in the IKE_AUTH exchange, the IKE SA is established"
	// and: "Specifically, a responder may include all the payloads associated with authentication (IDr, CERT, and AUTH) while sending error notifications for the piggybacked exchanges (FAILED_CP_REQUIRED, NO_PROPOSAL_CHOSEN, and so on), and the initiator MUST NOT fail the authentication because of this."
	child, err := s.selectResponderChild(request, ni, nr)
	// once the peer can hold the IKE SA, this handshake's cancellation must no longer close its mux
	if !stopCancel() {
		return Accepted{}, false, fmt.Errorf("ike: authenticated handshake ended: %w", handshakeCtx.Err())
	}
	if err != nil {
		// no KE payload follows in IKE_AUTH, so no INVALID_KE_PAYLOAD could be acted on
		refusal := N_NO_PROPOSAL_CHOSEN
		if errors.Is(err, errSelectors) {
			refusal = N_TS_UNACCEPTABLE
		}
		response, buildErr := s.response(ctx, ctx.authMID, IKE_AUTH, []RawPayload{
			{Type: PayloadIDr, Body: idrBody},
			{Type: PayloadAUTH, Body: signed.body},
			{Type: PayloadN, Body: EncodeNotify(Notify{Type: refusal})},
		})
		if buildErr != nil {
			return Accepted{}, false, buildErr
		}
		sent, buildErr := s.transmit(response, got.form)
		if buildErr != nil {
			return Accepted{}, false, buildErr
		}
		// retained before it is sent, since an IKE_AUTH retransmitted while the IKE SA's Delete is outstanding is answered from it
		s.stateMu.Lock()
		buildErr = ctx.keep(ctx.authMID, &got.opened, sent)
		s.stateMu.Unlock()
		if buildErr == nil {
			buildErr = s.endsAttempt()
		}
		if buildErr != nil {
			return Accepted{}, false, buildErr
		}
		_ = s.sendTo(sent.datagrams, source)
		return Accepted{}, true, err
	}

	localSPI := make([]byte, 4)
	binary.BigEndian.PutUint32(localSPI, child.sa.LocalSPI)
	tsv4, tsv6 := FullRangeV4(), FullRangeV6()
	answer := []RawPayload{{Type: PayloadIDr, Body: idrBody}, {Type: PayloadAUTH, Body: signed.body}}
	// RFC 7296 section 2.4: "The INITIAL_CONTACT notification, if sent, MUST be in the first IKE_AUTH request or response, not as a separate exchange afterwards"
	if r.cfg.InitialContact != nil && r.cfg.InitialContact(s, peerID) {
		answer = append(answer, RawPayload{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_INITIAL_CONTACT})})
	}
	answer = append(answer,
		RawPayload{Type: PayloadSA, Body: EncodeSA([]Proposal{child.proposal(localSPI)})},
		RawPayload{Type: PayloadTSi, Body: EncodeTS([]TrafficSelector{tsv4, tsv6})},
		RawPayload{Type: PayloadTSr, Body: EncodeTS([]TrafficSelector{tsv4, tsv6})},
	)
	response, err := s.response(ctx, ctx.authMID, IKE_AUTH, append(answer, s.announcement()...))
	if err != nil {
		return Accepted{}, false, err
	}
	sent, err := s.transmit(response, got.form)
	if err != nil {
		return Accepted{}, false, err
	}
	if err := s.replaceChild(child.sa, ctx.suite.entry()); err != nil {
		return Accepted{}, false, err
	}
	// retained before it is sent, since Run answers a retransmitted IKE_AUTH from it and the initiator may retransmit before Run starts
	s.stateMu.Lock()
	err = ctx.keep(ctx.authMID, &got.opened, sent)
	s.stateMu.Unlock()
	if err == nil {
		err = s.endsAttempt()
	}
	if err != nil {
		return Accepted{}, false, err
	}
	if err := s.sendTo(sent.datagrams, source); err != nil {
		return Accepted{}, false, err
	}
	_, s.initialContact = findNotify(inner, N_INITIAL_CONTACT)
	s.noteAnnounced(inner)
	return Accepted{Peer: peerID, Local: localID, Key: peerKey}, true, nil
}

// endsAttempt asks right before the answer with this end's AUTH whether the attempt of s still runs, whatever a hook ahead of it waited for, and no AUTH leaves for an error
// for nil its end holds back nothing any more, since from that answer on the peer may hold the IKE SA and this end keeps it as well
func (s *Session) endsAttempt() error {
	if err := s.attempt.over(); err != nil {
		return err
	}
	s.attempt = nil
	return nil
}

// authRequest is a request of the handshake that decrypted under the half-open SA's keys, an IKE_INTERMEDIATE or the first IKE_AUTH, and where its last datagram came from
// proven holds where source is the origin and no other address drew the IKE_SA_INIT answer, so whoever holds the keys receives there
type authRequest struct {
	opened
	source transport.Endpoint
	proven bool
}

// awaitAuthRequest waits for the initiator's IKE_AUTH, answering a repeat of the IKE_SA_INIT request through answerInitRepeat and first the IKE_INTERMEDIATE exchange of the additional key exchange the suite runs, where it runs one
// it returns IntAuth's chain over that exchange
// RFC 7296 section 2.1: "It is not sufficient to use the initiator's SPI and/or IP address to differentiate between these three cases because two different peers behind a single NAT could choose the same initiator SPI."
// so a repeat is matched on the whole packet, which also keeps a bare header naming a live SPIi, which anyone who opened one knows, from drawing the response at whatever source it claims
// RFC 7296 section 2.1: "The responder MUST remember each response until it receives a request whose sequence number is larger than or equal to the sequence number in the response plus its window size"
// the window is 1 until IKE_AUTH, so the IKE_SA_INIT response is forgotten once the IKE_INTERMEDIATE request at Message ID 1 is answered, and a repeat after draws nothing
// a request under the keys comes from one who read the IKE_SA_INIT answer, so it proves the origin receives there only where no other address drew that answer, and where one did the origin's repeats of an IKE_INTERMEDIATE request are answered as another address's are
// RFC 9242 section 3.2: "Implementations MUST verify that Message IDs in the IKE_INTERMEDIATE messages they receive actually follow this rule."
// RFC 9242 section 3.2: "these exchanges MUST be sequential and MUST all be completed before the IKE_AUTH exchange is initiated."
// RFC 9242 section 5: "Specifications utilizing the Intermediate Exchange MUST NOT allow an unlimited number of these exchanges to take place at the initiator's discretion."
func (s *Session) awaitAuthRequest(saInitRequest, saInitResponse []byte, announced int, ni, nr []byte, deadline time.Time) (*authRequest, intAuth, error) {
	ctx := s.current
	method := ctx.suite.Addition
	// exchanges is how many IKE_INTERMEDIATE exchanges the suite runs, one for its additional key exchange
	var exchanges uint32
	if method != 0 {
		exchanges = 1
	}
	var chain intAuth
	// answered counts the IKE_INTERMEDIATE exchanges run, and ctx.lastPeer holds the request of the last one
	var answered uint32
	var saInit repeatCredits
	// elsewhere holds once an address other than the origin drew the IKE_SA_INIT answer
	elsewhere := false
	for {
		raw, source, err := s.mux.RecvIKEFromUntil(deadline)
		if err != nil {
			return nil, intAuth{}, fmt.Errorf("ike: waiting for IKE_AUTH: %w", err)
		}
		if s.strays(source) {
			continue
		}
		header, err := decodeHeader(raw)
		if err == nil && higherVersion(s.budget, s.sendIKETo, header, source) {
			continue
		}
		if err != nil || header.MajorVersion != 2 || header.Length != uint32(len(raw)) ||
			header.SPIInitiator != ctx.spiI || header.IsResponse() || !header.IsInitiator() {
			continue
		}
		if header.ExchangeType == IKE_SA_INIT && header.MessageID == 0 && header.SPIResponder == 0 {
			if answered == 0 {
				drew, err := s.answerInitRepeat(&saInit, saInitRequest, saInitResponse, announced, raw, source)
				if err != nil {
					return nil, intAuth{}, err
				}
				elsewhere = elsewhere || drew && s.moved(source)
			}
			continue
		}
		if header.SPIResponder != ctx.spiR {
			continue
		}
		if header.ExchangeType == IKE_INTERMEDIATE && answered > 0 && header.MessageID == answered {
			if m, err := DecodeMessage(raw); err == nil {
				if _, err := s.repeatAnswer(ctx, raw, m, source, elsewhere || s.moved(source)); err != nil {
					return nil, intAuth{}, err
				}
			}
			continue
		}
		if header.ExchangeType != IKE_INTERMEDIATE && header.ExchangeType != IKE_AUTH || header.MessageID != answered+1 {
			continue
		}
		// a datagram with the right header that does not authenticate is one more to wait past, since anyone who sees the responder SPI can send one
		// and acting on it would end a handshake this end has paid for
		outer, err := DecodeMessage(raw)
		if err != nil {
			continue
		}
		// RFC 7383 section 5: "In either case, the receiver SHOULD drop the connection and discard all the received fragments."
		message, err := s.open(ctx, &ctx.requestFragments, raw, outer)
		if err != nil {
			return nil, intAuth{}, err
		}
		if message == nil {
			continue
		}
		message.from = source.AddrPort()
		request := &authRequest{opened: *message, source: source, proven: !elsewhere && !s.moved(source)}
		switch {
		case header.ExchangeType == IKE_AUTH && answered == exchanges:
			return request, chain, nil
		case header.ExchangeType == IKE_INTERMEDIATE && answered < exchanges:
			key := ctx.peerEncryptionKey()
			response, next, err := s.answerIntermediate(chain, request, method, ni, nr)
			if err != nil {
				return nil, intAuth{}, err
			}
			if err := ctx.lastPeer.answered(&request.opened, key, response); err != nil {
				return nil, intAuth{}, err
			}
			chain, answered = next, answered+1
			if s.waitingAuth != nil {
				s.waitingAuth(chain, saInitResponse, nr)
			}
		default:
			// an IKE_AUTH ahead of the last IKE_INTERMEDIATE, or an IKE_INTERMEDIATE past it
			if response, err := s.responseNotify(ctx, header.MessageID, header.ExchangeType, N_INVALID_SYNTAX); err == nil {
				s.answer(response, request.form, source)
			}
			return nil, intAuth{}, fmt.Errorf("ike: %d IKE_INTERMEDIATE exchanges ran of %d, and the initiator sent exchange type %d at Message ID %d", answered, exchanges, header.ExchangeType, header.MessageID)
		}
	}
}

// answeredRequest is the request of the last exchange of the peer's an IKE SA answered, the key it came under and its answer, as a repeat of the request is read against: an IKE_INTERMEDIATE in the half-open wait, any request after
// digest is the SHA-256 of its octets as it came whole, or of the header its fragments make, whose Length counts more octets than it holds, and content that of what it carries however it came
type answeredRequest struct {
	repeatCredits
	digest, content [sha256.Size]byte
	key             []byte
	response        *transmission
}

// repeatCredits holds the counts and the credits an exchange keeps of the repeats of its request under answerRepeat's rule
// answers counts the repeats the origin drew the answer with, movedAnswers those every other address drew it with together, origin holds the origin's credit, others that of each other address a repeat came from, at most movedCredits of them, and arrivals counts the datagrams those credits took, which orders them
// every address other than the origin draws within the octets it sent, and the origin does too in the IKE_SA_INIT exchange and in a half-open wait whose IKE_SA_INIT answer another address drew, the IKE_SA_INIT answer's SUPPORTED_AUTH_METHODS notification aside, which answerInitRepeat charges no address for
type repeatCredits struct {
	answers      int
	movedAnswers int
	origin       credit
	others       []*credit
	arrivals     int
}

// credit is the state an exchange keeps for one address that repeats its request and draws within the octets it sent
// octets counts the octets on the wire the address's repeats in the exchange sent that answers there have not spent, repeat gathers its repeat in fragments, and last is the arrival of its last datagram among the exchange's, which only an address other than the origin keeps
type credit struct {
	from   transport.Endpoint
	octets int
	repeat reassembly
	last   int
}

// answered moves a to the exchange whose request came as request under key and drew response, with no repeat of it taken yet and no credit
// an IKE SA keeps digests of the request and not the request, whose size the peer chooses
func (a *answeredRequest) answered(request *opened, key []byte, response *transmission) error {
	content, err := contentDigest(request)
	if err != nil {
		return err
	}
	*a = answeredRequest{digest: sha256.Sum256(request.raw), content: content, key: key, response: response}
	return nil
}

// account takes octets of a repeat from source, an address that draws within the octets it sent and other than the origin where moved holds, into source's credit in the exchange, and returns that credit
// a repeat from one address never touches another's credit, nor the queue the next request is gathered in, and one from the origin takes none of the movedCredits places of the others
func (r *repeatCredits) account(source transport.Endpoint, moved bool, octets int) *credit {
	if !moved {
		r.origin.octets += octets
		return &r.origin
	}
	r.arrivals++
	var c *credit
	if at := slices.IndexFunc(r.others, func(c *credit) bool { return c.from.AddrPort() == source.AddrPort() }); at >= 0 {
		c = r.others[at]
	} else if len(r.others) < movedCredits {
		c = &credit{from: source}
		r.others = append(r.others, c)
	} else {
		c = slices.MinFunc(r.others, func(x, y *credit) int { return x.last - y.last })
		*c = credit{from: source}
	}
	c.octets, c.last = c.octets+octets, r.arrivals
	return c
}

// draw reports whether an answer in datagrams carrying octets of IKE message goes to source, an address other than the origin where moved holds, and takes it from the origin's count or, where moved holds, the count of the other addresses, and where from is not nil from from, source's credit, too
// each count stops at maxRetransmitsWhileBusy in the exchange, since a credit bounds the octets of the answers and not how many there are
// RFC 7296 section 2.4: "Implementations MUST limit the rate at which they take actions based on unprotected messages."
func (r *repeatCredits) draw(from *credit, moved bool, source transport.Endpoint, datagrams, octets int) bool {
	count := &r.answers
	if moved {
		count = &r.movedAnswers
	}
	if *count >= maxRetransmitsWhileBusy {
		return false
	}
	if from != nil {
		spent := onWire(source, datagrams, octets)
		if spent > from.octets {
			return false
		}
		from.octets -= spent
	}
	*count++
	return true
}

// spent reports whether the origin has drawn its maxRetransmitsWhileBusy answers in the exchange, after which draw answers it no more
func (r *repeatCredits) spent() bool {
	return r.answers >= maxRetransmitsWhileBusy
}

// moved reports whether source is an address and port other than the origin's, the session's endpoint
func (s *Session) moved(source transport.Endpoint) bool {
	return source.AddrPort() != s.mux.Endpoint().AddrPort()
}

// InitiatorSPI is the one each message of the session's IKE SA names first, drawn by the end that opened it
func (s *Session) InitiatorSPI() uint64 { return s.currentContext().spiI }

// strays reports whether a datagram from source, which names the address of this end it reached too, is outside a pinned session, whose two addresses are those of its first request
// whoever takes such a session looked at these two alone
func (s *Session) strays(source transport.Endpoint) bool {
	return s.pinned && (s.moved(source) || source.Local() != s.mux.Endpoint().Local())
}

// answerInitRepeat sends response, the IKE_SA_INIT answer, to source where raw repeats request octet for octet, through the account and draw of answerRepeat's rule, c holding the IKE_SA_INIT exchange's credits, and reports whether the answer went, whose send may have failed
// a repeat comes in the clear, and below the cookie thresholds its source proved nothing it receives, so every address, the origin among them, draws the answer only within the octets of its repeats and draw's counts
// announced is the octets of response's SUPPORTED_AUTH_METHODS notification, which no request carries, so draw charges every address the answer less those octets alone, and each other octet one for one
// RFC 7296 section 2.4: "Implementations MUST limit the rate at which they take actions based on unprotected messages."
// RFC 7383 section 2.2: "This implies that messages of the IKE_SA_INIT exchange cannot be fragmented."
// so the answer goes whole in one datagram, which draw counts as one
// a send that fails toward another address never ends the handshake, since any datagram can name one, and one toward the origin ends it as the answer's first send does, where answerRepeat ends nothing
func (s *Session) answerInitRepeat(c *repeatCredits, request, response []byte, announced int, raw []byte, source transport.Endpoint) (bool, error) {
	if !bytes.Equal(raw, request) {
		return false, nil
	}
	from := c.account(source, s.moved(source), onWire(source, 1, len(raw)))
	if !c.draw(from, s.moved(source), source, 1, len(response)-announced) {
		return false, nil
	}
	if err := s.sendIKETo(response, source); err != nil && !s.moved(source) {
		return true, err
	}
	return true, nil
}

// answerRepeat sends the answer ctx.lastPeer holds to source where raw, decoded as m, repeats its request, gathering in source's credit a repeat in fragments from any address answered as other than the origin
// it is the one rule of every site that resends a kept answer: the half-open wait, whose IKE_SA_INIT exchange answerInitRepeat answers with the same account and draw, the origin's repeats among those it accounts and the answer's SUPPORTED_AUTH_METHODS notification uncharged, Run's dispatch and answerAgain, which is the wait after IKE_AUTH's
// RFC 7296 section 2.11: "MUST respond to the address and port from which the request was received."
// the origin is the session's endpoint
// a responder's endpoint starts at the address and port the IKE_SA_INIT request came from and moves to those of the IKE_AUTH request
// the IKE_SA_INIT source proved the peer receives there through a cookie, where this end asked for one, or once a request under the keys came while no other address had drawn the IKE_SA_INIT answer, and the half-open wait answers it as another address where one had
// an initiator's endpoint stays at the address and port it dialed until Run
// in Run either end's endpoint moves to an address the peer answered a check at, and a fresh authenticated message from the endpoint itself changes only the address or interface of this host's the session sends from
// a repeat from the origin is answered on its fragment 1, at most maxRetransmitsWhileBusy times in each exchange, the bound on the sends of one request this end counts, so each counted send of a peer that resends as this end does draws the answer
// one from any other address and port is answered once all of the request has come from there, only where the octets of that address's repeats in the exchange cover those of every answer it drew in it, and at most maxRetransmitsWhileBusy times in each exchange for all such addresses together
// so an address other than the origin draws no more octets in an exchange than it sent repeating the request, and neither an initiator that holds the keys without having authenticated nor anyone replaying a captured request or fragment can aim more at another address than is sent in that address's name
// that credit and that count bound what other addresses draw, so their answers spend nothing of the origin's count, which a replay sent in the origin's own address and port spends as the origin's own repeats do
// those octets are counted on the wire, where an answer aimed at an address lands, and onWire counts a datagram of either side with its IP header, UDP header and non-ESP marker as path counts one
// the answer goes within the datagrams that drew it, fragment 1 from the origin and the largest of the set from elsewhere, and its octets are counted as that send cuts it
// it returns errFragmentLimit once a repeat's fragments pass reassemblyLimit, and nothing for a send that fails, so a repeat from an address that takes nothing never ends the IKE SA, and the peer repeats the request
// an answer to the origin that the source the mux keeps is refused for ends the IKE SA where Run does not serve the session, and in Run where endWithoutSource says so, and tells nothing else of the path, since a replay draws it too
func (s *Session) answerRepeat(ctx *ikeContext, raw []byte, m *Message, source transport.Endpoint) error {
	_, err := s.repeatAnswer(ctx, raw, m, source, s.moved(source))
	return err
}

// repeatAnswer is answerRepeat with source answered as an address other than the origin where moved holds, and reports whether the repeat drew the answer, whose send may have failed
func (s *Session) repeatAnswer(ctx *ikeContext, raw []byte, m *Message, source transport.Endpoint, moved bool) (bool, error) {
	a := &ctx.lastPeer
	if a.response == nil || s.strays(source) {
		return false, nil
	}
	// ahead of the answer's cut and the path MTU read it takes, which draw would refuse the origin after
	if !moved && a.spent() {
		return false, nil
	}
	suite := ctx.suite
	var from *credit
	fit := 0
	switch {
	case !fragment(m):
		// RFC 7296 section 2.1: "A retransmission from the initiator MUST be bitwise identical to the original request."
		// a repeat whole carries no fragment size, so the answer goes again cut for the path alone
		if sha256.Sum256(raw) != a.digest {
			return false, nil
		}
		if moved {
			from = a.account(source, s.moved(source), onWire(source, 1, len(raw)))
		}
	case !moved:
		if !s.asksAgain(suite, a.key, raw, m, a.response.request) {
			return false, nil
		}
		fit = len(raw)
	default:
		// a fragment that does not authenticate moves nothing, so only the key holder, or a replay of what it sent, makes or moves a credit
		if !s.repeats(suite, a.key, raw, m, a.response.request) {
			return false, nil
		}
		from = a.account(source, s.moved(source), onWire(source, 1, len(raw)))
		message, err := from.repeat.take(suite, a.key, raw, m, time.Now())
		if err != nil {
			return false, err
		}
		if message == nil {
			return false, nil
		}
		if content, err := contentDigest(message); err != nil || content != a.content {
			return false, nil
		}
		fit = message.largest
	}
	a.response.to = source.AddrPort()
	threshold, size := s.cutFor(a.response, fit)
	if datagrams, octets := a.response.carried(size); !a.draw(from, s.moved(source), source, datagrams, octets) {
		return false, nil
	}
	_, err := s.sendCut(a.response, threshold, size, s.to(source))
	switch {
	case moved || !errors.Is(err, transport.ErrSourceRefused):
		return true, nil
	case s.serving.Load():
		s.endWithoutSource(err)
		return true, nil
	}
	return true, err
}

// contentDigest is the SHA-256 of what m carries, the type of its first inner payload and its inner payloads, which a repeat holds however it is cut
func contentDigest(m *opened) ([sha256.Size]byte, error) {
	content, err := unpadded(m.plaintext)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	digest := sha256.New()
	digest.Write([]byte{byte(m.innerFirst)})
	digest.Write(content)
	return [sha256.Size]byte(digest.Sum(nil)), nil
}

// errStray is the end of a message of an IKE SA this node does not hold, such as a liveness check on one it no longer holds
var errStray = errors.New("ike: unclaimed message of an IKE SA this node does not hold")

// errCookieChallenge ends a request that needs a cookie without spending a failure report, whether its answer was written or not
var errCookieChallenge = errors.New("ike: cookie required")

// noteHandshakeFailure reports a handshake that failed at warn, since it is the whole responder side of a peer that cannot connect, and rate limited, since anyone who can reach the port can drive it
// an answer naming the group to use and a cookie challenge are steps of the negotiation, and a message of an IKE SA this node does not hold, from a source it answers nothing or of an attempt that is over is no handshake here, so none spends the source's report
func (r *Responder) noteHandshakeFailure(endpoint transport.Endpoint, err error) {
	if errors.Is(err, context.Canceled) {
		return
	}
	if _, wrongGroup := errors.AsType[*invalidKEError](err); wrongGroup {
		slog.Debug("ike responder asked an initiator for another group", "peer", endpoint, "err", err)
		return
	}
	if errors.Is(err, errCookieChallenge) {
		slog.Debug("ike responder required a cookie", "peer", endpoint, "err", err)
		return
	}
	if errors.Is(err, errStray) || errors.Is(err, errUnansweredSource) || errors.Is(err, errTagged) {
		slog.Debug("ike responder dropped a stray datagram", "peer", endpoint, "err", err)
		return
	}
	if !r.failureIsDue(endpoint) {
		slog.Debug("ike responder handshake failed", "peer", endpoint, "err", err)
		return
	}
	slog.Warn("ike responder handshake failed", "peer", endpoint, "err", err)
	// recorded where it is said, so a source that fails over and over costs the record what it costs the log
	// a key failing its FIPS 203 check is among those, since anyone past IKE_SA_INIT can send one
	if r.cfg.Events != nil {
		from := slog.String("from", endpoint.String())
		if rejected, ok := errors.AsType[*kexRejection](err); ok {
			r.cfg.Events(identity.Identity{}, identity.Identity{}, "ike.kex.rejected", append(rejected.attrs(), from)...)
		}
		r.cfg.Events(identity.Identity{}, identity.Identity{}, "ike.handshake.failed", from, slog.String("err", err.Error()))
	}
}

// failureIsDue reports whether this source's failure is the one to say out
// loud. Both limits are needed: the per-source one alone is a line per address
// to a host holding a range of them, and the floor alone hides every peer
// behind whichever one is failing fastest. The record is emptied rather than
// swept when it fills, so it cannot grow, and a source arriving to a full one
// meets the floor rather than silence.
func (r *Responder) failureIsDue(endpoint transport.Endpoint) bool {
	source := endpoint.AddrPort().Addr().Unmap()
	now := time.Since(r.started)
	r.failureMu.Lock()
	defer r.failureMu.Unlock()
	if reported, seen := r.failureReported[source]; seen && now-reported < handshakeFailureInterval {
		return false
	}
	if now-r.failureSaid < handshakeFloor {
		return false
	}
	if len(r.failureReported) >= handshakeFailureSources {
		clear(r.failureReported)
	}
	r.failureReported[source], r.failureSaid = now, now
	return true
}

// rejectAuth answers a refused IKE_AUTH request inside the SK payload, which the initiator can decrypt, and returns cause unchanged
// an authentication failure tells the peer nothing of which of identity, key or signature failed
func (s *Session) rejectAuth(request *authRequest, notify NotifyType, data []byte, cause error) error {
	response, err := s.responseNotifyData(s.current, s.current.authMID, IKE_AUTH, notify, data)
	if err != nil {
		return cause
	}
	if sent, err := s.transmit(response, request.form); err == nil {
		_ = s.sendTo(sent.datagrams, request.source)
	}
	return cause
}

// responderChild is the Child SA selected from an IKE_AUTH request, with the transforms its answer echoes
type responderChild struct {
	sa         ChildSA
	number     uint8
	encryption Transform
	dh         Transform
	integ      Transform
	additions  []Transform
}

func (c responderChild) proposal(spi []byte) Proposal {
	encryption := c.encryption
	if encryption.ID == ENCR_CHACHA20_POLY1305 {
		// RFC 7296 section 3.3.5: "The Key Length attribute MUST NOT be used with transforms that use a fixed-length key."
		// selectChildRequestProposal gives the transform a key length for keymat, which the answer leaves out as child_rekey.go does
		encryption.KeyLengthBits = 0
	}
	transforms := []Transform{encryption, {Type: TransESN, ID: ESN_NO}}
	// RFC 7296 section 2.7: "The accepted cryptographic suite MUST contain exactly one transform of each type included in the proposal."
	// so a DH NONE or INTEG NONE the offer spelled out goes back, as does the choice of each ADDKE type it holds
	if c.dh.Type != 0 {
		transforms = append(transforms, c.dh)
	}
	if c.integ.Type != 0 {
		transforms = append(transforms, c.integ)
	}
	transforms = append(transforms, c.additions...)
	return Proposal{
		// RFC 7296 section 3.3.1: "When a proposal is accepted, the proposal number in the SA payload MUST match the number on the proposal sent that was accepted."
		Number:     c.number,
		Protocol:   ProtoESP,
		SPI:        spi,
		Transforms: transforms,
	}
}

func (s *Session) selectResponderChild(request *Message, ni, nr []byte) (responderChild, error) {
	ctx := s.current
	saPayload := request.find(PayloadSA)
	tsi, tsr := request.find(PayloadTSi), request.find(PayloadTSr)
	if saPayload == nil || tsi == nil || tsr == nil {
		return responderChild{}, fmt.Errorf("ike: IKE_AUTH request has no Child SA")
	}
	if err := acceptSelectors(tsi, tsr); err != nil {
		return responderChild{}, err
	}
	// RFC 7296 section 1.2: "Thus, the SA payloads in the IKE_AUTH exchange cannot contain Transform Type 4 (Diffie-Hellman group) with any value other than NONE."
	// so no group is taken here, and a proposal offering only groups is unacceptable
	// RFC 9370 section 2.2.3: "After all IKE_INTERMEDIATE exchanges have completed, the initiator and the responder perform an IKE_AUTH exchange." and "This exchange is the standard IKE exchange, as described in [RFC7296], with the modification of AUTH payload calculation described in [RFC9242]."
	// so an ADDKE type in its SA payloads is read as Transform Type 4 is: answered NONE, and a proposal holding one without NONE unacceptable
	selection, err := selectChildRequestProposal(saPayload.Body, s.lists().espCiphers(), nil, 0)
	if err != nil {
		return responderChild{}, err
	}
	initiatorKey, responderKey, err := ChildSAKeymat(ctx.suite.PRFID, ctx.skD, ni, nr, selection.encryption.ID, selection.encryption.KeyLengthBits)
	if err != nil {
		return responderChild{}, err
	}
	return responderChild{
		sa: ChildSA{
			EncrID: selection.encryption.ID, EncrKeyBits: selection.encryption.KeyLengthBits,
			LocalSPI: newChildSPI(0), RemoteSPI: selection.remoteSPI,
			InboundKey: initiatorKey, OutboundKey: responderKey,
		},
		number:     selection.proposal.Number,
		encryption: selection.encryption,
		dh:         selection.dh,
		integ:      selection.integ,
		additions:  selection.additions,
	}, nil
}

func (r *Responder) aliases() Aliases {
	if r.cfg.Aliases == nil {
		return Aliases{}
	}
	return r.cfg.Aliases()
}

// localIdentity is the one of ours we answer as and the IDr body we answer with
// presented is the body auth.aliases.local gives toward the caller, or nil for the DN
// RFC 7296 section 1.2 lets a responder "use some other IDr to finish the exchange", which this one never does
// our AUTH signs the IDr we send, and the initiator verifies it over the IDr it receives
// an IDr asked for is answered with its type and data in our own encoding, since RFC 7296 section 3.5 has RESERVED "MUST be sent as zero"
func localIdentity(ours map[identity.Identity]Family, aliases Aliases, idr *RawPayload, presented []byte, arrived Family) (identity.Identity, []byte, error) {
	if idr == nil {
		local, err := answering(ours, arrived)
		if err != nil {
			return identity.Identity{}, nil, err
		}
		if presented == nil {
			presented, err = encodeID(local)
		}
		return local, presented, err
	}
	idType, data, err := DecodeID(idr.Body)
	if err != nil {
		return identity.Identity{}, nil, err
	}
	asked, err := aliases.resolve(idr.Body)
	switch {
	case err == nil:
		family, known := ours[asked.endpoint]
		switch {
		case !known:
			return identity.Identity{}, nil, fmt.Errorf("ike: IKE_AUTH request names %s, which we do not answer as", asked.endpoint)
		case family != arrived:
			// the request did not reach it, as an endpoint is dialed in its own family alone
			return identity.Identity{}, nil, fmt.Errorf("ike: IKE_AUTH request names our %s, an endpoint of the %s family, and arrived in %s", asked.endpoint, family, arrived)
		case idType == ID_DER_ASN1_DN:
			body, err := encodeID(asked.endpoint)
			return asked.endpoint, body, err
		}
		return asked.endpoint, EncodeID(idType, data), nil
	case idType == ID_DER_ASN1_DN:
		return identity.Identity{}, nil, err
	case !aliases.presents(idr.Body):
		return identity.Identity{}, nil, fmt.Errorf("ike: IKE_AUTH request names %s ID %q, which we do not answer to", idType, idText(idType, data))
	}
	local, err := answering(ours, arrived)
	return local, EncodeID(idType, data), err
}

// answering is the one of ours of the family the request arrived in, which answers a request whose IDr names none of ours
// RFC 7296 section 1.2 has IDr name "to which of the responder's identities it wants to talk"
// an alias names the node, and an endpoint is dialed in its own family alone
// none or two in that family leave the endpoint it reached unknown, which is refused rather than guessed, our only endpoint included
func answering(ours map[identity.Identity]Family, arrived Family) (identity.Identity, error) {
	var in []identity.Identity
	for local, family := range ours {
		if family == arrived {
			in = append(in, local)
		}
	}
	if len(in) != 1 {
		return identity.Identity{}, fmt.Errorf("ike: IKE_AUTH request names none of our endpoints, and %d of our %d are of the %s family it arrived in", len(in), len(ours), arrived)
	}
	return in[0], nil
}

func sameID(received, presented []byte) bool {
	idType, data, err := DecodeID(received)
	if err != nil {
		return false
	}
	theirs, err := matchKey(idType, data)
	if err != nil {
		return false
	}
	ours, err := matchKey(IDType(presented[0]), presented[4:])
	return err == nil && theirs == ours
}

// RFC 7296 section 2.5: "If the critical flag is set and the payload type is unrecognized, the message MUST be rejected"
// and: "If the critical flag is not set and the payload type is unsupported, that payload MUST be ignored."
func firstUnsupportedCritical(lists ...[]RawPayload) (PayloadType, bool) {
	for _, payloads := range lists {
		for _, payload := range payloads {
			if payload.Critical && !supportedPayloadType(payload.Type) {
				return payload.Type, true
			}
		}
	}
	return 0, false
}

func (r *Responder) enterHalfOpen(source netip.Addr) bool {
	if r.beforeReservation != nil {
		r.beforeReservation()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	limit := halfOpenLimit
	if r.cfg.Budget != nil {
		limit -= halfOpenForAttempts
	}
	return r.enterHalfOpenLocked(source, limit, halfOpenPerSource)
}

// enterHalfOpenLocked takes a place while fewer than limit are taken, those of the Budget all told, and fewer than perSource by source
// it requires r.mu held
func (r *Responder) enterHalfOpenLocked(source netip.Addr, limit, perSource int) bool {
	if r.halfOpen >= limit || r.halfOpenBySource[source] >= perSource || !r.cfg.Budget.enter(limit) {
		return false
	}
	if r.halfOpenBySource == nil {
		r.halfOpenBySource = make(map[netip.Addr]int)
	}
	r.halfOpen++
	r.halfOpenBySource[source]++
	return true
}

func (r *Responder) leaveHalfOpen(source netip.Addr) {
	r.mu.Lock()
	// Floored, because a count that went negative would disable the cookie
	// threshold and the cap together and nothing would ever bring it back.
	if r.halfOpen > 0 {
		r.halfOpen--
		r.cfg.Budget.leave()
	}
	if r.halfOpenBySource[source] <= 1 {
		delete(r.halfOpenBySource, source)
	} else {
		r.halfOpenBySource[source]--
	}
	r.mu.Unlock()
}

var (
	errHalfOpenFull     = errors.New("ike: too many half-open SAs")
	errInitialTooShort  = errors.New("ike: IKE_SA_INIT request is shorter than a cookie answer")
	errUnansweredSource = errors.New("ike: a source this responder answers nothing")
	errKeyExchanges     = errors.New("ike: a key exchange the caller of this responder does not take")
)

// admit reserves a half-open slot or requires a cookie
// false, nil owns the slot until leaveHalfOpen, and every other return owns none
// RFC 7296 section 2.6: "When a responder detects a large number of half-open IKE SAs, it SHOULD reply to IKE_SA_INIT requests with a response containing the COOKIE notification."
func (r *Responder) admit(request *Message, ni []byte, spiI uint64, endpoint transport.Endpoint) (bool, error) {
	source := endpoint.AddrPort().Addr()
	r.mu.Lock()
	// the secret rotates on its age alone, so a node that takes IKE_SA_INITs without reaching pressure still rotates it
	if time.Since(r.cookieRotated) > cookieLifetime {
		var next [cookieSecretLen]byte
		if _, err := rand.Read(next[:]); err != nil {
			r.mu.Unlock()
			return false, err
		}
		r.previousSecret, r.previousValid = r.cookieSecret, true
		r.cookieSecret = next
		r.cookieVersion++
		r.cookieRotated = time.Now()
	}
	// the share one address may hold without a cookie stops an off-path spoofer spending a named peer's whole share while the node is idle
	if r.enterHalfOpenLocked(source, cookieThreshold, halfOpenPerSourceWithoutCookie) {
		r.mu.Unlock()
		if r.afterAdmission != nil {
			r.afterAdmission()
		}
		return false, nil
	}
	secret, version := r.cookieSecret, r.cookieVersion
	previous, havePrevious := r.previousSecret, r.previousValid
	r.mu.Unlock()
	expected := cookieValue(secret, version, ni, spiI, endpoint)
	accepted := [][]byte{expected}
	if havePrevious {
		accepted = append(accepted, cookieValue(previous, version-1, ni, spiI, endpoint))
	}
	for _, payload := range request.Payloads {
		if payload.Type != PayloadN {
			continue
		}
		notify, err := DecodeNotify(payload.Body)
		if err != nil || notify.Type != N_COOKIE || len(notify.SPI) != 0 {
			continue
		}
		for _, candidate := range accepted {
			if hmac.Equal(notify.Data, candidate) {
				if !r.enterHalfOpen(source) {
					return false, errHalfOpenFull
				}
				return false, nil
			}
		}
	}
	if r.cfg.Budget.takeCookie() {
		if err := r.cfg.Hub.SendIKETo(statelessNotify(&request.Header, N_COOKIE, expected), endpoint); err == nil && r.cfg.CookieAnswers != nil {
			r.cfg.CookieAnswers.Add(1)
		}
	}
	return true, nil
}

// cookieValue binds the nonce, SPI and source endpoint with unambiguous field boundaries
func cookieValue(secret [cookieSecretLen]byte, version uint8, ni []byte, spiI uint64, endpoint transport.Endpoint) []byte {
	mac := hmac.New(sha256.New, secret[:])
	var fields [10]byte
	binary.BigEndian.PutUint16(fields[:2], uint16(len(ni)))
	binary.BigEndian.PutUint64(fields[2:], spiI)
	mac.Write(fields[:])
	mac.Write(ni)
	mac.Write([]byte(endpoint.String()))
	return append([]byte{version}, mac.Sum(nil)...)
}

// sendStatelessNotify answers an IKE_SA_INIT request we will not carry
// forward, whose zero responder SPI the answer keeps since no SA was created.
// one to a tagged request ends its attempt, so it needs no limit
func (r *Responder) sendStatelessNotify(datagram transport.Unclaimed, request *Header, notify NotifyType, data []byte, tag *requestTag) {
	if tag != nil || r.cfg.Budget.takeError() {
		_ = r.sendClear(tag, statelessNotify(request, notify, data), datagram.Endpoint)
	}
}

// sendClear sends raw, an answer in clear and from no IKE SA to a request with tag, which it tags, or to one without
func (r *Responder) sendClear(tag *requestTag, raw []byte, to transport.Endpoint) error {
	raw, err := tag.answer(raw, 0)
	if err != nil {
		return err
	}
	return tag.send(func() error { return r.cfg.Hub.SendIKETo(raw, to) })
}

// selectIKEProposal answers an IKE_SA_INIT offer from lists
// a KE payload in another group than the one chosen draws INVALID_KE_PAYLOAD naming that group
// intermediate tells whether the request carried INTERMEDIATE_EXCHANGE_SUPPORTED, which the answer returns, so whether the exchange is negotiated
// RFC 9370 section 2.2.1: "If the IKE_INTERMEDIATE exchange is not negotiated, then the peers MUST treat any ADDKE Transform Types in the IKE_SA_INIT exchange messages as unknown transform types and skip the proposals they appear in."
func selectIKEProposal(body []byte, keGroup uint16, lists Suites, intermediate bool) (Proposal, SASuite, error) {
	proposals, err := DecodeSA(body)
	if err != nil {
		return Proposal{}, SASuite{}, fmt.Errorf("ike: invalid IKE SA proposal: %w", err)
	}
	for i, proposal := range proposals {
		if int(proposal.Number) != i+1 {
			return Proposal{}, SASuite{}, fmt.Errorf("ike: IKE SA proposal number %d at position %d", proposal.Number, i+1)
		}
	}
	proposals = slices.DeleteFunc(proposals, func(proposal Proposal) bool {
		return proposal.Protocol != ProtoIKE || len(proposal.SPI) != 0 ||
			!intermediate && slices.ContainsFunc(proposal.Transforms, func(transform Transform) bool { return additional(transform.Type) })
	})
	chosen, retry, ok := chooseIKE(proposals, lists.ikeCiphers(), lists.ikePRFs(), lists.kexEntries(), keGroup)
	if retry != 0 {
		return Proposal{}, SASuite{}, &invalidKEError{retry}
	}
	if !ok {
		return Proposal{}, SASuite{}, fmt.Errorf("ike: no acceptable IKE SA proposal")
	}
	return Proposal{Number: chosen.offered.Number, Protocol: ProtoIKE, Transforms: chosen.transforms}, chosen.suite, nil
}

// ikeChoice is the answer to an IKE SA offer
type ikeChoice struct {
	// offered is the proposal it answers
	offered Proposal
	// transforms holds one of each type offered includes
	transforms []Transform
	suite      SASuite
}

// chooseIKE answers the proposals of an IKE SA offer from ciphers, prfs and kex entries, each in this end's order
// chooseKex picks the proposal and its key exchanges among those the lists meet in every other type
// and in each other type the proposal takes the first of the list it holds
// retry is the group to ask for in INVALID_KE_PAYLOAD
// RFC 7296 section 3.3: "If there is more than one, they MUST be ordered from most preferred to least preferred."
// RFC 7296 section 3.3.4: "The implementation MUST reject SA proposals that are not authorized by these IKE suite controls."
func chooseIKE(proposals []Proposal, ciphers, prfs []Transform, entries []kexEntry, keGroup uint16) (ikeChoice, uint16, bool) {
	var met []ikeChoice
	var offers [][]Transform
	for _, proposal := range proposals {
		integ, acceptable := combinedIntegrity(proposal.Transforms, TransEncr, TransPRF, TransDH)
		encr, haveEncr := choose(ciphers, proposal.Transforms)
		prfT, havePRF := choose(prfs, proposal.Transforms)
		if !acceptable || !haveEncr || !havePRF {
			continue
		}
		// RFC 7296 section 2.7: "The accepted cryptographic suite MUST contain exactly one transform of each type included in the proposal."
		transforms := []Transform{encr, prfT}
		if integ != nil {
			transforms = append(transforms, *integ)
		}
		met = append(met, ikeChoice{offered: proposal, transforms: transforms, suite: SASuite{EncrID: encr.ID, EncrKeyBits: encr.KeyLengthBits, PRFID: prfT.ID}})
		offers = append(offers, proposal.Transforms)
	}
	// RFC 7296 section 2.18: "an initiator MUST NOT propose the value "NONE" for the Diffie-Hellman transform, and a responder MUST NOT accept such a proposal."
	at, kex, retry, ok := chooseKex(offers, entries, keGroup, false)
	if !ok {
		return ikeChoice{}, retry, false
	}
	chosen := met[at]
	chosen.transforms = slices.Concat(chosen.transforms[:2], []Transform{kex.dh}, chosen.transforms[2:], kex.additions)
	entry := kex.entry()
	chosen.suite.DHGroup, chosen.suite.Addition = entry.group, entry.addition
	return chosen, 0, true
}
