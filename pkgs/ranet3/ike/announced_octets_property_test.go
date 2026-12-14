// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package ike

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"net"
	"slices"
	"testing"
	"time"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/internal/pbt"
	"ranet3.com/pkgs/ranet3/transport"
	"ranet3.com/pkgs/ranet3/trust"
)

// announcedCase is one handshake of a scripted initiator as TestUnprovenAddressDrawsTheAnnouncementAloneBeyondItsAnswers draws it
// a place is 0 for the origin, 1 for another port of its address and 2 for another address
type announcedCase struct {
	kex kexEntry
	// sig is the responder's list and methods what the initiator announces, nil for nothing
	sig, methods []trust.DeviceAlgorithm
	// cookie opens the half-open SAs the origin's address holds without a cookie first
	cookie bool
	// pad is the octets of a notify of a private use type the IKE_SA_INIT request carries
	pad int
	// cut is the octets of plaintext in each fragment of a request under the keys, 0 for one whole
	cut int
	// repeats is the places repeats of the IKE_SA_INIT request come from, and again those of the IKE_INTERMEDIATE request
	repeats, again []int
	// intermediate and auth are the places the first IKE_INTERMEDIATE and IKE_AUTH requests come from
	intermediate, auth int
}

// drawnStep counts the answer one send of a handshake drew
type drawnStep struct {
	what  string
	place int
	// proven holds where the request came under the keys from the origin and no other place drew the IKE_SA_INIT answer
	proven bool
	// datagrams and octets count what went to place on the wire, announced the octets of SUPPORTED_AUTH_METHODS in the clear among them, and sent what came from there
	datagrams, octets, announced, sent int
}

// covering is the pad that makes a request without a cookie as long as bareAnswer
const covering = 48

// announcedPlaces is a responder of its own and the three places the initiator's datagrams come from
type announcedPlaces struct {
	t     *testing.T
	h     *responderHarness
	conns [3]*transport.MemoryConn
}

func newAnnouncedPlaces(t *testing.T) *announcedPlaces {
	t.Helper()
	ring := new(keyring)
	h := newConfiguredResponderHarness(t, map[identity.Identity]Family{identity.MustParse("testorg/server:1"): IPv4}, ring, func(cfg *ResponderConfig) {
		cfg.LocalPrivateKeys = append(cfg.LocalPrivateKeys, fixedKey(t, trust.MLDSA65, 1))
		cfg.HandshakeTimeout = handshakeTimeout
		cfg.pathMTU = noPathMTU
	})
	recorded := append(testVerifiers(h.public), fixedKey(t, trust.MLDSA65, 2).Public())
	ring.keys.Store(&recorded)
	p := &announcedPlaces{t: t, h: h}
	for at, ip := range []net.IP{net.IPv4(127, 0, 0, 1), net.IPv4(127, 0, 0, 1), net.IPv4(127, 0, 0, 2)} {
		p.conns[at] = replaySocket(t, ip)
	}
	return p
}

// draw sends datagrams from place and returns what came back there, failing the case where another place took any of it
func (p *announcedPlaces) draw(ht *hegel.T, place int, datagrams ...[]byte) [][]byte {
	to := &net.UDPAddr{IP: p.conns[place].LocalAddr().(*net.UDPAddr).IP, Port: p.h.remotePort}
	for _, raw := range datagrams {
		if _, err := p.conns[place].WriteToUDP(withNonESPMarker(raw), to); err != nil {
			ht.Fatal(err)
		}
	}
	back := peerReads(p.t, p.conns[place], quietPeriod)
	for at, conn := range p.conns {
		if strayed := peerReads(p.t, conn, time.Nanosecond); len(strayed) != 0 {
			ht.Fatalf("datagrams from place %d drew %d more to place %d", place, len(strayed), at)
		}
	}
	return back
}

// run plays c and returns what each step drew
// announcing false withholds the initiator's list
func (p *announcedPlaces) run(ht *hegel.T, c announcedCase, announcing bool) []drawnStep {
	t, h := p.t, p.h
	lists := Suites{kex: []kexEntry{c.kex}, sig: c.sig}
	h.lists.Store(&lists)
	// the handshake and the half-open SAs of this case end before the next begins
	defer time.Sleep(handshakeTimeout + time.Second)

	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		ht.Fatal(err)
	}
	ni := make([]byte, nonceLen)
	rand.Read(ni)
	spiI := randUint64Nonzero()
	offer := ikeOffer()
	if c.kex.addition != 0 {
		offer = ikeOffer(addkeOf(TransADDKE1, c.kex.addition))
	}
	request := func(spiI uint64, cookie []byte) []byte {
		var payloads []RawPayload
		if cookie != nil {
			payloads = append(payloads, RawPayload{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_COOKIE, Data: cookie})})
		}
		payloads = append(payloads,
			RawPayload{Type: PayloadSA, Body: EncodeSA(offer)},
			RawPayload{Type: PayloadKE, Body: EncodeKE(DH_CURVE25519, key.PublicKey().Bytes())},
			RawPayload{Type: PayloadNonce, Body: EncodeNonce(ni)},
			RawPayload{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_SIGNATURE_HASH_ALGORITHMS, Data: binary.BigEndian.AppendUint16(nil, HashIdentity)})},
			RawPayload{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_INTERMEDIATE_EXCHANGE_SUPPORTED})},
			RawPayload{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_IKEV2_FRAGMENTATION_SUPPORTED})},
			RawPayload{Type: PayloadN, Body: EncodeNotify(Notify{Type: 0xff00, Data: make([]byte, c.pad)})})
		return (&Message{Header: Header{SPIInitiator: spiI, ExchangeType: IKE_SA_INIT, Flags: FlagInitiator}, Payloads: payloads}).Encode()
	}

	var steps []drawnStep
	elsewhere := false
	take := func(what string, place int, proven bool, datagrams ...[]byte) [][]byte {
		back := p.draw(ht, place, datagrams...)
		step := drawnStep{what: what, place: place, proven: proven, datagrams: len(back), octets: octetsOf(back) + len(back)*v4Around, sent: octetsOf(datagrams) + len(datagrams)*v4Around}
		for _, raw := range back {
			if m, err := DecodeMessage(raw); err == nil && m.Header.ExchangeType == IKE_SA_INIT {
				step.announced += announcedIn(t, raw)
			}
		}
		steps = append(steps, step)
		return back
	}

	message1 := request(spiI, nil)
	if c.cookie {
		for at := range halfOpenPerSourceWithoutCookie {
			take("a half-open SA before the cookie", 0, false, request(spiI+uint64(at)+1, nil))
		}
	}
	if c.cookie {
		challenge := take("the request without its cookie", 0, false, message1)
		if len(challenge) != 1 {
			ht.Fatalf("the request past the origin's share drew %d datagrams, want a COOKIE", len(challenge))
		}
		notify := firstTestNotify(t, challenge[0])
		if notify.Type != N_COOKIE {
			ht.Fatalf("the request past the origin's share drew notify %d, want a COOKIE", notify.Type)
		}
		message1 = request(spiI, notify.Data)
	}
	if !c.cookie && len(message1)-c.pad+covering != bareAnswer(c.kex) {
		ht.Fatalf("the IKE_SA_INIT request is %d octets less its pad, want %d", len(message1)-c.pad, bareAnswer(c.kex)-covering)
	}
	answered := take("the IKE_SA_INIT request", 0, false, message1)
	if len(answered) != 1 {
		ht.Fatalf("the IKE_SA_INIT request of %d octets drew %d datagrams", len(message1), len(answered))
	}
	message2 := answered[0]
	answer, err := DecodeMessage(message2)
	if err != nil || answer.find(PayloadKE) == nil {
		ht.Fatalf("the IKE_SA_INIT request of %d octets drew no IKE_SA_INIT answer: %v", len(message1), err)
	}
	if bare := len(message2) - steps[len(steps)-1].announced; bare != bareAnswer(c.kex) {
		ht.Fatalf("the IKE_SA_INIT answer is %d octets less its notification, want %d", bare, bareAnswer(c.kex))
	}
	for _, place := range c.repeats {
		drew := len(take("a repeat of the IKE_SA_INIT request", place, false, message1)) > 0
		elsewhere = elsewhere || drew && place != 0
	}

	_, public, err := DecodeKE(answer.find(PayloadKE).Body)
	if err != nil {
		ht.Fatal(err)
	}
	peer, err := ecdh.X25519().NewPublicKey(public)
	if err != nil {
		ht.Fatal(err)
	}
	shared, err := key.ECDH(peer)
	if err != nil {
		ht.Fatal(err)
	}
	spiR := answer.Header.SPIResponder
	model := newSetupModel(ni, DecodeNonce(answer.find(PayloadNonce).Body), spiI, spiR, shared)
	// sealed is the request of exchange at mid, whole as IntAuth and the AUTH payload count it and in the datagrams it goes in
	sealed := func(exchange ExchangeType, mid uint32, inner []RawPayload) ([]byte, [][]byte) {
		header := Header{SPIInitiator: spiI, SPIResponder: spiR, ExchangeType: exchange, Flags: FlagInitiator, MessageID: mid}
		whole, err := EncryptMessage(modelSuite, model.keys[1], header, nil, inner)
		if err != nil {
			ht.Fatal(err)
		}
		if c.cut == 0 {
			return whole, [][]byte{whole}
		}
		return whole, cutInto(t, modelSuite, model.keys[1], header, inner, c.cut)
	}
	mid := uint32(1)
	if c.kex.addition != 0 {
		decapsulate, public := modelKEM(t, c.kex.addition)
		inner := []RawPayload{{Type: PayloadKE, Body: EncodeKE(c.kex.addition, public)}}
		whole, datagrams := sealed(IKE_INTERMEDIATE, mid, inner)
		back := take("the IKE_INTERMEDIATE request", c.intermediate, c.intermediate == 0 && !elsewhere, datagrams...)
		if len(back) == 0 {
			ht.Fatalf("the IKE_INTERMEDIATE request drew nothing")
		}
		slices.SortFunc(back, func(a, b []byte) int { return fragmentNumber(t, a) - fragmentNumber(t, b) })
		_, got, raw, _ := assembled(t, modelSuite, model.keys[2], back)
		_, ciphertext, err := DecodeKE(findType(got, PayloadKE).Body)
		if err != nil {
			ht.Fatal(err)
		}
		secret, err := decapsulate(ciphertext)
		if err != nil {
			ht.Fatal(err)
		}
		for _, place := range c.again {
			take("a repeat of the IKE_INTERMEDIATE request", place, place == 0 && !elsewhere, datagrams...)
		}
		model.exchanged(whole, encodePayloadChain(inner), raw, encodePayloadChain(got), secret)
		mid++
	}
	s := &scripted{t: t, h: h}
	inner := s.authPayloads(model.signed(message1, model.nr, model.keys[3], scriptedIDi, mid))
	if announcing && c.methods != nil {
		inner = append(inner, authMethods(c.methods))
	}
	_, datagrams := sealed(IKE_AUTH, mid, inner)
	take("the IKE_AUTH request", c.auth, c.auth == 0 && !elsewhere, datagrams...)
	select {
	case session := <-h.sessions:
		<-h.identities
		session.Mux().Close()
	default:
		ht.Fatalf("the responder handed over no session for %+v", c)
	}
	return steps
}

// fragmentNumber is the Fragment Number of raw, 0 where it is no IKE Fragment message
func fragmentNumber(t *testing.T, raw []byte) int {
	t.Helper()
	m, err := DecodeMessage(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !fragment(m) {
		return 0
	}
	number, _ := fragmentNumbers(m)
	return int(number)
}

// one handshake runs twice through the responder's Serve, with the initiator's list and with it withheld: a COOKIE or none, repeats of IKE_SA_INIT from each place, an IKE_INTERMEDIATE answer whole or in fragments, repeats of that request, and an IKE_AUTH answer under Ed25519 or ML-DSA-65
// lists under which the initiator's moves the responder's AUTH, and an IKE_SA_INIT answer drawn at another address before IKE_AUTH comes from the origin, are drawn outright
// an address not proven to receive draws the IKE_SA_INIT answer again exactly where the octets of its repeats cover it less the SUPPORTED_AUTH_METHODS notification, and each such answer is bareAnswer's octets and that notification's
// the repeats of the IKE_INTERMEDIATE request draw there no more octets than were sent from there, and each answer, the one to IKE_AUTH among them, is as long as where the initiator announces nothing
func TestUnprovenAddressDrawsTheAnnouncementAloneBeyondItsAnswers(t *testing.T) {
	bubble.Run(testUnprovenAddressDrawsTheAnnouncementAloneBeyondItsAnswers)(t)
}

func testUnprovenAddressDrawsTheAnnouncementAloneBeyondItsAnswers(t *testing.T) {
	freshCookieReplies(t)
	p := newAnnouncedPlaces(t)
	// the scripted initiator signs under ed25519, so every list of the responder holds it
	orders := [][]trust.DeviceAlgorithm{{trust.Ed25519}, {trust.Ed25519, trust.MLDSA65}, {trust.MLDSA65, trust.Ed25519}, deviceAlgorithms}
	announcements := append([][]trust.DeviceAlgorithm{nil, {trust.MLDSA65}}, orders...)
	// the responder's list and the initiator's, where the initiator's moves the responder's AUTH off the head of its own list
	moving := [][2][]trust.DeviceAlgorithm{{orders[1], {trust.MLDSA65}}, {orders[2], orders[0]}, {deviceAlgorithms, {trust.MLDSA65}}}
	pbt.Check(t, func(ht *hegel.T) {
		draw := func(lo, hi int) int { return hegel.Draw(ht, pbt.Spanning(lo, hi)) }
		places := func(most int) []int {
			drawn := make([]int, draw(0, most))
			for i := range drawn {
				drawn[i] = draw(0, 2)
			}
			return drawn
		}
		c := announcedCase{
			kex: []kexEntry{entryX25519, entry768, entry1024}[draw(0, 2)], sig: orders[draw(0, len(orders)-1)],
			cookie: draw(0, 3) == 3, pad: draw(0, 120), cut: []int{0, 400, 1100}[draw(0, 2)],
			repeats: places(6), again: places(4), intermediate: draw(0, 2), auth: draw(0, 2),
			methods: announcements[draw(0, len(announcements)-1)],
		}
		// a request one octet short of the answer less its notification, as long as it and one octet longer, in half the cases
		if draw(0, 1) == 1 {
			c.pad = covering + draw(-1, 1)
		}
		// lists under which the initiator's moves the responder's AUTH, in half the cases
		if draw(0, 1) == 1 {
			pair := moving[draw(0, len(moving)-1)]
			c.sig, c.methods = pair[0], pair[1]
		}
		// another address draws the IKE_SA_INIT answer, which two repeats from there always do, and IKE_AUTH then comes from the origin, in some cases
		if draw(0, 3) == 3 {
			c.repeats, c.auth = append(c.repeats, 2, 2), 0
		}
		without, with := p.run(ht, c, false), p.run(ht, c, true)
		if len(with) != len(without) {
			ht.Fatalf("%+v took %d steps with the lists and %d without", c, len(with), len(without))
		}
		answer, announced := bareAnswer(c.kex)+v4Around, authMethodsLen(c.sig)
		for _, steps := range [][]drawnStep{without, with} {
			var opened, again [3]int
			for _, step := range steps {
				switch step.what {
				case "a repeat of the IKE_SA_INIT request":
					opened[step.place] += step.sent
					drawn := 0
					if opened[step.place] >= answer {
						opened[step.place], drawn = opened[step.place]-answer, 1
					}
					if step.datagrams != drawn || step.octets != drawn*(answer+announced) {
						ht.Fatalf("%+v: %s from place %d drew %d octets in %d datagrams, want %d answers of %d and the %d of its notification", c, step.what, step.place, step.octets, step.datagrams, drawn, answer, announced)
					}
				case "a repeat of the IKE_INTERMEDIATE request":
					if again[step.place] += step.sent - step.octets; !step.proven && again[step.place] < 0 {
						ht.Fatalf("%+v: sends of %s drew %d octets at place %d past those sent from there", c, step.what, -again[step.place], step.place)
					}
				}
			}
		}
		for i, step := range with {
			bare := without[i]
			if step.what != bare.what || step.place != bare.place || step.proven != bare.proven {
				ht.Fatalf("%+v: step %d is %+v with the initiator's list and %+v without", c, i, step, bare)
			}
			if !step.proven && (step.datagrams != bare.datagrams || step.octets != bare.octets) {
				ht.Fatalf("%+v: %s from place %d drew %d octets in %d datagrams, want the %d in %d it draws without the initiator's list",
					c, step.what, step.place, step.octets, step.datagrams, bare.octets, bare.datagrams)
			}
		}
	})
}
