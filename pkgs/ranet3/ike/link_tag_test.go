// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/transport"
	"ranet3.com/pkgs/ranet3/trust"
)

// fixedTagKey is a TagKey of linkSecret
func fixedTagKey(t testing.TB, prf uint16) TagKey {
	t.Helper()
	return TagKey{prf: prf, secret: [tagSecretLen]byte(unhex(t, linkSecret))}
}

// the octets are those of an HMAC computed apart from this code, over a request of a nonce alone and an answer to it
func TestTaggedMessagesHaveTheseOctets(t *testing.T) {
	request := (&Message{Header: Header{SPIInitiator: 0x0102030405060708, ExchangeType: IKE_SA_INIT, Flags: FlagInitiator},
		Payloads: []RawPayload{{Type: PayloadNonce, Body: []byte{0xaa, 0xbb, 0xcc, 0xdd}}}}).Encode()
	answer := (&Message{Header: Header{SPIInitiator: 0x0102030405060708, SPIResponder: 0x1112131415161718, ExchangeType: IKE_SA_INIT, Flags: FlagResponse},
		Payloads: []RawPayload{{Type: PayloadNonce, Body: []byte{0xee, 0xff}}}}).Encode()
	for _, test := range []struct {
		prf             uint16
		request, answer string
	}{
		{PRF_HMAC_SHA2_256, "0102030405060708000000000000000028202208000000000000004c" + "29000008aabbccdd" + "00000028" + "0000c003" +
			"1164f04aa26b9fe6150c6c3ea5dd4fe93fb1a7369162040abe55b8823fe83e65",
			"0102030405060708111213141516171828202220000000000000004a" + "29000006eeff" + "00000028" + "0000c003" +
				"8e6dbc0624ae62641129a5933a8dcb8080742a808749861a4951d79a1f79ba6f"},
		{PRF_HMAC_SHA2_384, "0102030405060708000000000000000028202208000000000000005c" + "29000008aabbccdd" + "00000038" + "0000c003" +
			"aaf319463f52a086a7b901ff3d1116c8e705f97759c1b917755aa4ebd3193a671fa1ff32cc30ad5f847d580bb604bfe6",
			"0102030405060708111213141516171828202220000000000000005a" + "29000006eeff" + "00000038" + "0000c003" +
				"f73b40ce7903315cba47fc4b6f61ca545c8ca4c314859fc529e69c7f08f1714646ce9742999bbef1700e36e3b94b536d"},
	} {
		key := fixedTagKey(t, test.prf)
		tagged := key.tagged(request, nil)
		if want := unhex(t, test.request); !bytes.Equal(tagged, want) {
			t.Errorf("PRF %d: the tagged request is %x, want %x", test.prf, tagged, want)
		}
		if got, want := key.tagged(answer, key.macIn(tagged)), unhex(t, test.answer); !bytes.Equal(got, want) {
			t.Errorf("PRF %d: the tagged answer is %x, want %x", test.prf, got, want)
		}
	}
}

// a tag ahead of another payload, of another length or beside another tag is invalid, whatever its MAC, and only an IKE_SA_INIT request of a size some lists make is read
func TestTagOutOfPlaceIsInvalid(t *testing.T) {
	key := fixedTagKey(t, PRF_HMAC_SHA2_384)
	header := Header{SPIInitiator: 1, ExchangeType: IKE_SA_INIT, Flags: FlagInitiator}
	nonce := RawPayload{Type: PayloadNonce, Body: make([]byte, 32)}
	tag := func(mac int) RawPayload { return RawPayload{Type: PayloadN, Body: tagNotify(make([]byte, mac))} }
	encode := func(payloads ...RawPayload) []byte {
		return (&Message{Header: header, Payloads: payloads}).Encode()
	}
	// signed has the octets at the end of raw hold the MAC, as a tag's would
	signed := func(raw []byte) []byte {
		clear(key.macIn(raw))
		copy(key.macIn(raw), key.mac(raw, nil))
		return raw
	}
	with := func(raw []byte, change func(*Header)) []byte {
		m, err := DecodeMessage(raw)
		if err != nil {
			t.Fatal(err)
		}
		change(&m.Header)
		return m.Encode()
	}
	valid := signed(encode(nonce, tag(48)))
	for name, test := range map[string]struct {
		raw  []byte
		want transport.Tag
	}{
		"valid":                                  {valid, transport.TagValid},
		"beside a Protocol ID and no SPI":        {signed(encode(nonce, RawPayload{Type: PayloadN, Body: EncodeNotify(Notify{Protocol: ProtoESP, Type: N_LINK_TAG, Data: make([]byte, 48)})})), transport.TagValid},
		"behind an SPI":                          {signed(encode(nonce, RawPayload{Type: PayloadN, Body: EncodeNotify(Notify{Protocol: ProtoESP, SPI: make([]byte, 4), Type: N_LINK_TAG, Data: make([]byte, 48)})})), transport.TagInvalid},
		"no tag":                                 {encode(nonce), transport.TagNone},
		"ahead of another payload":               {signed(encode(tag(48), RawPayload{Type: PayloadNonce, Body: make([]byte, 48)})), transport.TagInvalid},
		"twice":                                  {signed(encode(tag(48), tag(48))), transport.TagInvalid},
		"an octet too long":                      {signed(encode(nonce, tag(49))), transport.TagInvalid},
		"of the other PRF's length":              {encode(nonce, tag(32)), transport.TagInvalid},
		"empty, in a message shorter than a MAC": {encode(tag(0)), transport.TagInvalid},
		"another MAC":                            {encode(nonce, tag(48)), transport.TagInvalid},
		"in a response":                          {with(valid, func(h *Header) { h.Flags = FlagResponse }), transport.TagNone},
		"in another exchange":                    {with(valid, func(h *Header) { h.ExchangeType = IKE_AUTH }), transport.TagNone},
		"in a message cut short":                 {valid[:len(valid)-1], transport.TagNone},
		"in a larger message than any":           {signed(encode(RawPayload{Type: PayloadV, Body: make([]byte, maxTaggedRequest)}, tag(48))), transport.TagNone},
	} {
		if got := key.readRequest(test.raw); got != test.want {
			t.Errorf("a request whose tag is %s reads as %d, want %d", name, got, test.want)
		}
	}
}

func FuzzTagReader(f *testing.F) {
	key := fixedTagKey(f, PRF_HMAC_SHA2_256)
	// each process of a fuzzing run makes the message again, so it holds nothing drawn
	valid := key.tagged((&Message{Header: Header{SPIInitiator: 1, ExchangeType: IKE_SA_INIT, Flags: FlagInitiator},
		Payloads: []RawPayload{{Type: PayloadSA, Body: EncodeSA([]Proposal{ikeProposal()})}, {Type: PayloadNonce, Body: make([]byte, 32)}}}).Encode(), nil)
	f.Add(valid)
	f.Add(valid[:len(valid)-32])
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 2*maxTaggedRequest {
			return
		}
		kept := bytes.Clone(raw)
		read := key.readRequest(raw)
		if !bytes.Equal(raw, kept) {
			t.Fatal("the reader changed the message")
		}
		// nobody without the key makes a tag that holds
		if read == transport.TagValid && !bytes.Equal(raw, valid) {
			t.Fatalf("%x reads as valid", raw)
		}
	})
}

// link is a mesh that stands for the link of an attempt, from linkNear or linkAway to linkFar
type link struct {
	*mesh
	h *responderHarness
	// r answers the attempts at linkFar, and h's responder answers there as well where the far node listens
	r      *Responder
	key    TagKey
	budget *Budget
	// tagged counts the tagged requests the ordinary responder answered nothing
	tagged atomic.Uint64
	mu     sync.Mutex
	// octets holds the time of each octet, and refused has them refused from then on
	octets  []time.Time
	refused error
}

var (
	linkAway = netip.MustParseAddr("192.0.2.4")
	// linkElsewhere is an address on the link that no attempt names and neither node holds
	linkElsewhere = netip.MustParseAddr("192.0.2.9")
)

func newLink(t *testing.T, listens bool, configure func(*ResponderConfig)) *link {
	t.Helper()
	l := &link{mesh: newQuietMesh(t, []netip.Addr{linkNear, linkAway}, []netip.Addr{linkFar}), key: fixedTagKey(t, PRF_HMAC_SHA2_384), budget: NewBudget()}
	if listens {
		// a request may come before the goroutine of Serve runs
		l.far.Listen()
		l.h = serveMesh(t, l.mesh, func(cfg *ResponderConfig) { cfg.Budget, cfg.TaggedRequests = l.budget, &l.tagged })
	} else {
		l.h = newResponderHarness(t, nil)
	}
	l.answers(t, configure)
	return l
}

// answers makes r anew from the configuration of h's responder
func (l *link) answers(t *testing.T, configure func(*ResponderConfig)) {
	t.Helper()
	cfg := l.h.responder.cfg
	cfg.Hub, cfg.Budget, cfg.HandshakeTimeout = l.far.Hub, l.budget, 0
	configure(&cfg)
	r, err := NewResponder(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r.openAttempt = func() error {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.octets = append(l.octets, time.Now())
		return l.refused
	}
	l.r = r
}

// attemptEnd holds the results of Attempt.Serve and the time it returned
type attemptEnd struct {
	session  *Session
	accepted Accepted
	err      error
	at       time.Time
}

// attempt expects linkNear's request and serves the attempt until ctx ends
func (l *link) attempt(t *testing.T, ctx context.Context) <-chan attemptEnd {
	t.Helper()
	a, err := l.r.Attempt(pairOf(linkFar, linkNear), l.key)
	if err != nil {
		t.Fatal(err)
	}
	ended := make(chan attemptEnd, 1)
	go func() {
		session, accepted, err := a.Serve(ctx)
		ended <- attemptEnd{session, accepted, err, time.Now()}
	}()
	return ended
}

// config is that of the dial of an attempt
func (l *link) config() PeerConfig {
	cfg := l.peerConfig(l.h, linkNear, linkFar)
	cfg.Tag = &l.key
	return cfg
}

// dialRefused starts a dial with cfg, and what it returns gives that dial up and wants neither a session nor an answer with an AUTH to have come of it
func (l *link) dialRefused(t *testing.T, cfg PeerConfig) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	dialed := make(chan error, 1)
	go func() {
		_, err := InitiateContext(ctx, cfg)
		dialed <- err
	}()
	return func() {
		t.Helper()
		synctest.Wait()
		if sent := l.answered(IKE_AUTH); len(sent) != 0 {
			t.Errorf("%v left, want no answer to IKE_AUTH", sent)
		}
		cancel()
		if err := <-dialed; err == nil {
			t.Error("the dial led to a session")
		}
	}
}

// tapped keeps the octets of each message on the link from now on, and each of the two returns those that went so far, answers those from linkFar
func (l *link) tapped() (requests, answers func() [][]byte) {
	var asked, answered [][]byte
	l.within(func() {
		l.tap = func(c crossing, message []byte) {
			of := &asked
			if c.from == linkFar {
				of = &answered
			}
			*of = append(*of, bytes.Clone(message))
		}
	})
	sofar := func(of *[][]byte) func() [][]byte {
		return func() (messages [][]byte) {
			l.within(func() { messages = slices.Clone(*of) })
			return messages
		}
	}
	return sofar(&asked), sofar(&answered)
}

func asConfigured(*ResponderConfig) {}

// twoGroups offers two groups, of which the KE payload of encodeTestSAInit is in the first
var twoGroups = Proposal{Number: 1, Protocol: ProtoIKE, Transforms: []Transform{encrAES256, prfSHA384, dhX25519, dhP256}}

// served has Run serve the session an attempt leads to until the test ends
func (l *link) served(t *testing.T, ended <-chan attemptEnd) <-chan attemptEnd {
	t.Helper()
	taken := make(chan attemptEnd, 1)
	go func() {
		end := <-ended
		taken <- end
		if end.session != nil {
			_ = end.session.Run(t.Context())
		}
	}()
	return taken
}

// two nodes form a session on the link whether or not the answering one listens there, in a handshake whose IKE_SA_INIT is tagged both ways, and nothing of the attempt stays
func TestAttemptLeadsToASession(t *testing.T) {
	for _, listens := range []bool{false, true} {
		t.Run(fmt.Sprintf("listening %v", listens), bubble.Run(func(t *testing.T) {
			l := newLink(t, listens, asConfigured)
			l.h.lists.Store(&hybridLists)
			requests, answers := l.tapped()
			ended := l.attempt(t, t.Context())
			cfg := l.config()
			cfg.Suites = func() Suites { return hybridLists }
			near, err := InitiateContext(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer near.Mux().Close()
			far := <-ended
			if far.err != nil {
				t.Fatal(far.err)
			}
			defer far.session.Mux().Close()
			if far.accepted.Peer != cfg.Local || !bytes.Equal(near.current.skD, far.session.current.skD) {
				t.Errorf("the attempt led to a session with %s, whose keys the ends share %v", far.accepted.Peer, bytes.Equal(near.current.skD, far.session.current.skD))
			}
			if l.key.read(requests()[0], nil) != transport.TagValid || l.key.read(answers()[0], l.key.macIn(requests()[0])) != transport.TagValid {
				t.Error("an IKE_SA_INIT message went without a valid tag")
			}
			for _, c := range l.messages() {
				if ends := [2]netip.Addr{c.from, c.to}; ends != [2]netip.Addr{linkNear, linkFar} && ends != [2]netip.Addr{linkFar, linkNear} {
					t.Errorf("a message went from %s to %s, want the pair's addresses alone", c.from, c.to)
				}
			}
			for _, raw := range slices.Concat(requests()[1:], answers()[1:]) {
				if m, err := DecodeMessage(raw); err != nil || tagAt(m) >= 0 || m.Header.ExchangeType == IKE_SA_INIT {
					t.Errorf("a message of exchange %d after IKE_SA_INIT is tagged or does not decode: %v", raw[18], err)
				}
			}
			if held, sessions := l.budget.held(), len(l.h.sessions); held != 0 || sessions != 0 || l.tagged.Load() != 0 {
				t.Errorf("%d places are held, the ordinary responder has %d sessions and counted %d requests, want none", held, sessions, l.tagged.Load())
			}
		}))
	}
}

// strayed has the first message of exchange that the node at from asks with arrive from linkElsewhere in its place, and returns what sends it
// the messages from there on are lost, and so are those to linkElsewhere
func (l *link) strayed(t *testing.T, hub *transport.OverlayHub, exchange ExchangeType, from, to netip.Addr) (send func()) {
	t.Helper()
	var first []byte
	asks := func(c crossing) bool { return c.from == from && c.exchange == exchange && !c.answer }
	l.within(func() {
		l.tap = func(c crossing, message []byte) {
			if asks(c) && first == nil {
				first = bytes.Clone(message)
			}
		}
		l.rule = func(c crossing) error {
			if asks(c) || c.to == linkElsewhere {
				return errLost
			}
			return nil
		}
	})
	return func() {
		t.Helper()
		synctest.Wait()
		var message []byte
		l.within(func() { message = first })
		if message == nil {
			t.Fatalf("the node at %s sent no message of exchange %d", from, exchange)
		}
		mux, err := hub.NewMuxFrom(pairOf(linkElsewhere, to))
		if err != nil {
			t.Fatal(err)
		}
		defer mux.Close()
		if err := mux.SendIKE(message); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Second)
		synctest.Wait()
	}
}

// a session on the link stays at the two addresses of its attempt, at either end: a request of its peer's that comes from elsewhere is answered there, nothing else goes there, and it opens no doubt
func TestSessionOnTheLinkFollowsItsPeerNowhere(t *testing.T) {
	for _, dialer := range []bool{false, true} {
		t.Run(fmt.Sprintf("the dialing end stays %v", dialer), bubble.Run(func(t *testing.T) {
			l := newLink(t, false, asConfigured)
			ended := l.attempt(t, t.Context())
			near, err := InitiateContext(t.Context(), l.config())
			if err != nil {
				t.Fatal(err)
			}
			far := <-ended
			if far.err != nil {
				t.Fatal(far.err)
			}
			doubts := &kindRecorder{kind: "ike.endpoint.doubted"}
			near.events, far.session.events = doubts.record, doubts.record
			runSession(t, near)
			runSession(t, far.session)
			synctest.Wait()
			stays, peer, hub, from, to := far.session, near, l.near, linkNear, linkFar
			if dialer {
				stays, peer, hub, from, to = near, far.session, l.far, linkFar, linkNear
			}
			stored := stays.Mux().Endpoint()
			send := l.strayed(t, hub, INFORMATIONAL, from, to)
			peer.Probe()
			send()
			var there []crossing
			for _, c := range l.messages() {
				if c.to == linkElsewhere {
					there = append(there, c)
				}
			}
			if len(there) != 1 || !there[0].answer {
				t.Errorf("%v went elsewhere, want one answer", there)
			}
			if got := stays.Mux().Endpoint(); !transport.SamePeer(got, stored) {
				t.Errorf("the session moved to %s, want %s", got, stored)
			}
			wantDoubts(t, doubts, 0)
		}))
	}
}

// an IKE_AUTH that comes from elsewhere than the tagged request draws nothing and leads to no session, and the one from the pair's address does
func TestAttemptTakesItsPairThroughTheHandshake(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		l := newLink(t, false, asConfigured)
		send := l.strayed(t, l.near, IKE_AUTH, linkNear, linkFar)
		ended := l.attempt(t, t.Context())
		dialed := make(chan *Session, 1)
		go func() {
			near, err := InitiateContext(t.Context(), l.config())
			if err != nil {
				t.Errorf("the dial ended with %v", err)
			}
			dialed <- near
		}()
		send()
		if sent := l.answered(IKE_AUTH); len(sent) != 0 || len(ended) != 0 {
			t.Fatalf("an IKE_AUTH from elsewhere drew %v, and the attempt is over %v", sent, len(ended) != 0)
		}
		l.setRule(nil)
		far, near := <-ended, <-dialed
		if far.err != nil || near == nil {
			t.Fatalf("the attempt ended with %v, want a session", far.err)
		}
		defer near.Mux().Close()
		defer far.session.Mux().Close()
		if got, want := far.session.Mux().Endpoint().AddrPort(), pairOf(linkFar, linkNear).Remote; got != want {
			t.Errorf("the session is with %s, want %s", got, want)
		}
	})(t)
}

// each row is who answers an IKE_SA_INIT request on the link by where it comes from and its tag, while an attempt expects one and once the attempt ended
func TestOnlyTheAttemptAnswersATaggedRequest(t *testing.T) {
	const (
		nobody = iota
		attempt
		ordinary
		// counted is nobody where the ordinary responder counts the request
		counted
	)
	other := fixedTagKey(t, PRF_HMAC_SHA2_256)
	for _, test := range []struct {
		name string
		from netip.Addr
		// key makes the tag, and nil leaves the request without one
		key func(*link) *TagKey
		// on and off are who answers with the ordinary responder listening and without it, and after the same once the attempt ended
		on, off, afterOn int
	}{
		{"expected, valid", linkNear, func(l *link) *TagKey { return &l.key }, attempt, attempt, counted},
		{"expected, no tag", linkNear, func(*link) *TagKey { return nil }, ordinary, nobody, ordinary},
		{"expected, invalid", linkNear, func(*link) *TagKey { return &other }, nobody, nobody, counted},
		{"elsewhere, no tag", linkAway, func(*link) *TagKey { return nil }, ordinary, nobody, ordinary},
		{"elsewhere, valid", linkAway, func(l *link) *TagKey { return &l.key }, counted, nobody, counted},
		{"elsewhere, invalid", linkAway, func(*link) *TagKey { return &other }, counted, nobody, counted},
	} {
		for _, listens := range []bool{true, false} {
			for _, over := range []bool{false, true} {
				want := map[[2]bool]int{{true, false}: test.on, {false, false}: test.off, {true, true}: test.afterOn, {false, true}: nobody}[[2]bool{listens, over}]
				t.Run(fmt.Sprintf("%s, listening %v, over %v", test.name, listens, over), bubble.Run(func(t *testing.T) {
					l := newLink(t, listens, asConfigured)
					_, answers := l.tapped()
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					ended := l.attempt(t, ctx)
					synctest.Wait()
					if over {
						cancel()
						<-ended
					}
					raw := encodeTestSAInit(t, 7, bytes.Repeat([]byte{7}, 32), ikeProposal(), nil)
					if key := test.key(l); key != nil {
						raw = key.tagged(raw, nil)
					}
					if err := l.mux(test.from, linkFar).SendIKE(raw); err != nil {
						t.Fatal(err)
					}
					synctest.Wait()
					got := nobody
					switch {
					case len(answers()) > 1:
						t.Fatalf("the request drew %d answers", len(answers()))
					case len(answers()) == 1 && l.key.read(answers()[0], l.key.macIn(raw)) == transport.TagValid:
						got = attempt
					case len(answers()) == 1 && l.key.read(answers()[0], nil) == transport.TagNone:
						got = ordinary
					case len(answers()) == 1:
						t.Fatal("the answer has a tag that does not hold")
					case l.tagged.Load() == 1:
						got = counted
					}
					if got != want {
						t.Errorf("the answer is that of %d, want %d", got, want)
					}
				}))
			}
		}
	}
}

// sent is the request on the link, and forged the answers to it that only a stranger, a replay or a change on the way brings
// the dial sends its request again and again and never its IKE_AUTH, until the peer's own answer comes
func TestDialTellsNoIdentityWithoutAValidTag(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		l := newLink(t, false, asConfigured)
		requests, answers := l.tapped()
		unclaimed := l.far.Listen()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		dialed := make(chan error, 1)
		go func() {
			_, err := InitiateContext(ctx, l.config())
			dialed <- err
		}()
		sent := <-unclaimed
		mac := l.key.macIn(sent.Raw)
		// the peer's own answer, which the link loses for now
		l.setRule(func(c crossing) error {
			if c.from == linkFar {
				return errLost
			}
			return nil
		})
		answering, stop := context.WithCancel(t.Context())
		go func() {
			_, _, _ = l.r.answer(answering, sent, &requestTag{key: l.key, mac: mac, octets: len(sent.Raw), ended: answering.Err})
		}()
		synctest.Wait()
		stop()
		synctest.Wait()
		l.setRule(nil)
		genuine := answers()[0]
		m, err := DecodeMessage(genuine)
		if err != nil {
			t.Fatal(err)
		}
		m.Payloads = m.Payloads[:len(m.Payloads)-1]
		untagged := m.Encode()
		header, err := decodeHeader(sent.Raw)
		if err != nil {
			t.Fatal(err)
		}
		another := l.key
		another.secret[0]++
		behind, err := DecodeMessage(genuine)
		if err != nil {
			t.Fatal(err)
		}
		behind.Payloads = append(behind.Payloads, RawPayload{Type: PayloadV, Body: []byte("behind")})
		forged := map[string][]byte{
			"no tag": untagged, "another key": another.tagged(untagged, mac), "answer to another request": l.key.tagged(untagged, make([]byte, len(mac))),
			"tag of a request": l.key.tagged(untagged, nil), "payload behind the tag": behind.Encode(),
			"group refused without a tag": statelessNotify(header, N_INVALID_KE_PAYLOAD, invalidKENotifyData(DH_ECP_256)),
			"cookie without a tag":        statelessNotify(header, N_COOKIE, []byte("cookie")),
			"cookie with its tag":         l.key.tagged(statelessNotify(header, N_COOKIE, []byte("cookie")), mac),
		}
		for at := range genuine {
			changed := bytes.Clone(genuine)
			changed[at] ^= 1
			forged[fmt.Sprintf("octet %d changed", at)] = changed
		}
		for name, raw := range forged {
			if err := l.far.SendIKETo(raw, sent.Endpoint); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			if last := requests()[len(requests())-1]; !bytes.Equal(last, sent.Raw) || len(dialed) != 0 {
				t.Fatalf("%s: the dial sent %x and ended %d times, want nothing but its request %x", name, last, len(dialed), sent.Raw)
			}
		}
		time.Sleep(requestTimeout)
		synctest.Wait()
		if len(requests()) != 2 || !bytes.Equal(requests()[1], sent.Raw) {
			t.Fatalf("the dial sent %d messages by its second send, want its request twice", len(requests()))
		}
		if err := l.far.SendIKETo(genuine, sent.Endpoint); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if last := requests()[len(requests())-1]; ExchangeType(last[18]) != IKE_AUTH {
			t.Errorf("the peer's own answer drew a message of exchange %d, want IKE_AUTH", last[18])
		}
		cancel()
		<-dialed
	})(t)
}

// the two ends list the same groups in opposite orders, and the dial corrects its first one once with the same SPI and nonce, though the refusal is lost once
func TestAttemptTakesOneCorrectedGroup(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		l := newLink(t, false, asConfigured)
		l.h.lists.Store(&Suites{kex: []kexEntry{{group: DH_CURVE25519}, {group: DH_ECP_256}}})
		requests, answers := l.tapped()
		lost := false
		l.setRule(func(c crossing) error {
			if c.from == linkFar && !lost {
				lost = true
				return errLost
			}
			return nil
		})
		ended := l.attempt(t, t.Context())
		cfg := l.config()
		cfg.Suites = func() Suites { return Suites{kex: []kexEntry{{group: DH_ECP_256}, {group: DH_CURVE25519}}} }
		near, err := InitiateContext(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer near.Mux().Close()
		far := <-ended
		if far.err != nil {
			t.Fatal(far.err)
		}
		defer far.session.Mux().Close()
		var sent []*Message
		for _, raw := range requests()[:3] {
			m, err := DecodeMessage(raw)
			if err != nil || l.key.read(raw, nil) != transport.TagValid {
				t.Fatalf("a request of the dial reads as %d: %v", l.key.read(raw, nil), err)
			}
			sent = append(sent, m)
		}
		if !bytes.Equal(requests()[0], requests()[1]) || !bytes.Equal(answers()[0], answers()[1]) {
			t.Error("the request sent again or the refusal it drew differs from the first")
		}
		if group, _, _ := DecodeKE(sent[2].find(PayloadKE).Body); group != DH_CURVE25519 {
			t.Errorf("the corrected request is in group %d", group)
		}
		if sent[0].Header.SPIInitiator != sent[2].Header.SPIInitiator || !bytes.Equal(sent[0].find(PayloadNonce).Body, sent[2].find(PayloadNonce).Body) {
			t.Error("the corrected request changed the SPI or the nonce")
		}
		if got := near.current.suite.DHGroup; got != DH_CURVE25519 {
			t.Errorf("the session runs group %d", got)
		}
	})(t)
}

// once the corrected request began the handshake, a copy of the refused one draws nothing, and neither it nor an interface left out from then on ends the handshake
func TestHandshakeGoesOnBehindLateCopies(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		var excluded atomic.Bool
		l := newLink(t, false, func(cfg *ResponderConfig) { cfg.Excluded = func(int) bool { return excluded.Load() } })
		l.h.lists.Store(&Suites{kex: []kexEntry{{group: DH_CURVE25519}, {group: DH_ECP_256}}})
		requests, answers := l.tapped()
		// the answer to the corrected request is lost once, so the dial sends that request again
		l.setRule(func(c crossing) error {
			if c.from == linkFar && !excluded.Load() && len(l.sent) == 2 {
				return errLost
			}
			return nil
		})
		ended := l.attempt(t, t.Context())
		cfg := l.config()
		cfg.Suites = func() Suites { return Suites{kex: []kexEntry{{group: DH_ECP_256}, {group: DH_CURVE25519}}} }
		dialed := make(chan error, 1)
		var near *Session
		go func() {
			session, err := InitiateContext(t.Context(), cfg)
			near = session
			dialed <- err
		}()
		synctest.Wait()
		if len(requests()) != 2 || len(answers()) != 2 {
			t.Fatalf("%d requests and %d answers left, want two of each", len(requests()), len(answers()))
		}
		excluded.Store(true)
		if err := l.mux(linkNear, linkFar).SendIKE(requests()[0]); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if len(answers()) != 2 {
			t.Errorf("a late copy of the refused request drew %d answers, want none", len(answers())-2)
		}
		if err := <-dialed; err != nil {
			t.Fatal(err)
		}
		defer near.Mux().Close()
		far := <-ended
		if far.err != nil {
			t.Fatal(far.err)
		}
		defer far.session.Mux().Close()
		if !bytes.Equal(requests()[1], requests()[3]) || !bytes.Equal(answers()[1], answers()[2]) {
			t.Error("the corrected request sent again or the answer it drew differs from the first")
		}
	})(t)
}

// an attempt takes one handshake and refuses one group, so a second request in such a group, a refused offer, a handshake a stranger to the exchange starts with the secret and one that led to a session each end it, and a tagged request after draws nothing
func TestAttemptTakesOneHandshake(t *testing.T) {
	refusal := func(t *testing.T, answer []byte, mac []byte, l *link) NotifyType {
		t.Helper()
		if l.key.read(answer, mac) != transport.TagValid {
			t.Fatal("the refusal has no valid tag")
		}
		return firstTestNotify(t, answer).Type
	}
	for _, test := range []struct {
		name string
		// spis has a request in X25519 for each, the first of which alone draws refused, and proposal is their offer
		spis     []uint64
		proposal Proposal
		refused  NotifyType
	}{
		{"second request in a refused group", []uint64{7, 8}, twoGroups, N_INVALID_KE_PAYLOAD},
		{"offer refused", []uint64{7}, Proposal{Number: 1, Protocol: ProtoIKE, Transforms: []Transform{encrAES256, dhX25519}}, N_NO_PROPOSAL_CHOSEN},
	} {
		t.Run(test.name, bubble.Run(func(t *testing.T) {
			l := newLink(t, false, asConfigured)
			l.h.lists.Store(&Suites{kex: []kexEntry{{group: DH_ECP_256}}})
			_, answers := l.tapped()
			ended := l.attempt(t, t.Context())
			mux := l.mux(linkNear, linkFar)
			for i, spi := range test.spis {
				raw := l.key.tagged(encodeTestSAInit(t, spi, bytes.Repeat([]byte{7}, 32), test.proposal, nil), nil)
				if err := mux.SendIKE(raw); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				if len(answers()) != 1 {
					t.Fatalf("%d answers left by request %d, want the one to the first", len(answers()), i)
				}
				if i == 0 && refusal(t, answers()[0], l.key.macIn(raw), l) != test.refused {
					t.Fatalf("the first request drew another refusal than notify %d", test.refused)
				}
			}
			if len(ended) != 1 || (<-ended).err == nil {
				t.Fatal("the attempt goes on")
			}
			if err := mux.SendIKE(l.key.tagged(encodeTestSAInit(t, 9, bytes.Repeat([]byte{7}, 32), ikeProposal(), nil), nil)); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			if len(answers()) != 1 || l.budget.held() != 0 {
				t.Errorf("the next request drew %d answers and %d places are held, want none", len(answers())-1, l.budget.held())
			}
		}))
	}
	t.Run("another member with the secret", bubble.Run(func(t *testing.T) {
		l := newLink(t, false, func(cfg *ResponderConfig) { cfg.Trust = trustsNobody })
		ended := l.attempt(t, t.Context())
		if err := dialRefused(t, l.config()); !strings.Contains(err.Error(), fmt.Sprintf("notify type %d", N_AUTHENTICATION_FAILED)) {
			t.Errorf("the dial ended with %v, want AUTHENTICATION_FAILED", err)
		}
		if err := (<-ended).err; !errors.Is(err, errUntrusted) {
			t.Errorf("the attempt ended with %v, want %v", err, errUntrusted)
		}
	}))
}

// a tagged request draws an answer in clear up to its own length, the notification of the lists aside, and none past it, and one without a tag draws the answer whatever its length
func TestAnswerIsNoLongerThanItsTaggedRequest(t *testing.T) {
	for _, test := range []struct {
		name string
		// padded is a request with pad octets more than it needs
		padded func(t *testing.T, pad int) []byte
		// apart is the octets of the answer that do not count
		apart int
	}{
		{"a handshake", func(t *testing.T, pad int) []byte {
			dh, err := GenerateDH(DH_CURVE25519)
			if err != nil {
				t.Fatal(err)
			}
			return (&Message{Header: Header{SPIInitiator: 7, ExchangeType: IKE_SA_INIT, Flags: FlagInitiator}, Payloads: []RawPayload{
				{Type: PayloadSA, Body: EncodeSA([]Proposal{{Number: 1, Protocol: ProtoIKE, Transforms: []Transform{encrAES256, prfSHA384, dhX25519}}})},
				{Type: PayloadKE, Body: EncodeKE(DH_CURVE25519, dh.PublicBytes())},
				{Type: PayloadNonce, Body: EncodeNonce(bytes.Repeat([]byte{7}, 24))},
				{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_SIGNATURE_HASH_ALGORITHMS, Data: binary.BigEndian.AppendUint16(nil, HashIdentity)})},
				{Type: PayloadV, Body: make([]byte, pad)},
			}}).Encode()
		}, authMethodsLen(Suites{}.Sig())},
		{"a critical payload", func(_ *testing.T, pad int) []byte {
			return (&Message{Header: Header{SPIInitiator: 7, ExchangeType: IKE_SA_INIT, Flags: FlagInitiator}, Payloads: []RawPayload{{Type: 200, Critical: true, Body: make([]byte, pad)}}}).Encode()
		}, 0},
	} {
		t.Run(test.name, bubble.Run(func(t *testing.T) {
			// drew sends the request with pad octets, tagged or not, and returns its length and that of its answer, or 0
			drew := func(pad int, tagged bool) (request, answer int) {
				l := newLink(t, !tagged, asConfigured)
				_, answers := l.tapped()
				raw, ctx := test.padded(t, pad), t.Context()
				var ended <-chan attemptEnd
				if tagged {
					raw, ended = l.key.tagged(raw, nil), l.attempt(t, ctx)
				}
				mux := l.mux(linkNear, linkFar)
				if err := mux.SendIKE(raw); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				sent := answers()
				if len(sent) > 1 {
					t.Fatalf("%d answers left", len(sent))
				}
				if len(sent) == 1 {
					return len(raw), len(sent[0]) - test.apart
				}
				if tagged && (len(ended) != 1 || (<-ended).err == nil || l.budget.held() != 0) {
					t.Errorf("a request of %d octets that drew no answer leaves the attempt, or %d places", len(raw), l.budget.held())
				}
				return len(raw), 0
			}
			const ample = 200
			request, answer := drew(ample, true)
			if answer == 0 {
				t.Fatalf("a request of %d octets drew no answer", request)
			}
			fits := ample - (request - answer)
			if fits < 1 {
				t.Fatalf("the shortest request is %d octets longer than its answer", 1-fits)
			}
			for pad, want := range map[int]int{fits: answer, fits - 1: 0} {
				if request, got := drew(pad, true); got != want {
					t.Errorf("a tagged request of %d octets drew an answer of %d, want %d", request, got, want)
				}
			}
			if request, got := drew(fits-1, false); got == 0 {
				t.Errorf("a request of %d octets without a tag drew no answer", request)
			}
		}))
	}
}

// this node's own dial on the link draws its answer under every list a configuration takes
func TestTaggedRequestIsAsLongAsItsAnswer(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		for _, group := range kexNames {
			names := []string{group.name}
			for _, addition := range postQuantumNames {
				names = append(names, group.name+"+"+addition.name)
			}
			for _, name := range names {
				var loaded Crypto
				loaded.IKE.Kex = []string{name}
				lists := suitesOf(t, loaded)
				l := newLink(t, false, asConfigured)
				l.h.lists.Store(&lists)
				requests, answers := l.tapped()
				ended := l.attempt(t, t.Context())
				cfg := l.config()
				cfg.Suites = func() Suites { return lists }
				near, err := InitiateContext(t.Context(), cfg)
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				_ = near.Mux().Close()
				if far := <-ended; far.session != nil {
					_ = far.session.Mux().Close()
				}
				if request, answer := len(requests()[0]), len(answers()[0])-authMethodsLen(lists.Sig()); answer > request {
					t.Errorf("%s: the answer has %d octets and the request %d", name, answer, request)
				}
			}
		}
	})(t)
}

// the octet goes on the schedule of the dial's requests until a tagged request comes, and no more then, though that one is refused for its group and another has to come
// one from an excluded interface leaves the schedule as it is
func TestOctetGoesUntilATaggedRequestComes(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		var excluded atomic.Bool
		excluded.Store(true)
		l, began := newLink(t, true, func(cfg *ResponderConfig) { cfg.Excluded = func(int) bool { return excluded.Load() } }), time.Now()
		l.h.lists.Store(&Suites{kex: []kexEntry{{group: DH_ECP_256}}})
		sent := func() (after []time.Duration) {
			synctest.Wait()
			l.mu.Lock()
			defer l.mu.Unlock()
			for _, at := range l.octets {
				after = append(after, at.Sub(began))
			}
			return after
		}
		_, answers := l.tapped()
		ended := l.attempt(t, t.Context())
		time.Sleep(3 * time.Second)
		// a dial without a tag from the same address is none of the attempt's
		if err := l.mux(linkNear, linkFar).SendIKE(encodeTestSAInit(t, 6, bytes.Repeat([]byte{7}, 32), ikeProposal(), nil)); err != nil {
			t.Fatal(err)
		}
		if err := l.mux(linkNear, linkFar).SendIKE(l.key.tagged(encodeTestSAInit(t, 8, bytes.Repeat([]byte{7}, 32), twoGroups, nil), nil)); err != nil {
			t.Fatal(err)
		}
		// one octet of the four is still to come
		time.Sleep(4 * time.Second)
		want := []time.Duration{0, 2 * time.Second, 6 * time.Second}
		if got := sent(); !slices.Equal(got, want) {
			t.Errorf("the octets went at %v, want %v", got, want)
		}
		if got := l.far.Refusals()[slices.Index(transport.RefusalCauses[:], "interface")]; got != 1 {
			t.Errorf("%d requests count as refused for their interface, want 1", got)
		}
		excluded.Store(false)
		before := len(answers())
		if err := l.mux(linkNear, linkFar).SendIKE(l.key.tagged(encodeTestSAInit(t, 7, bytes.Repeat([]byte{7}, 32), twoGroups, nil), nil)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		if got := sent(); !slices.Equal(got, want) || len(ended) != 0 {
			t.Errorf("the octets went at %v with a tagged request at 7s and %d attempts ended, want %v and none", got, len(ended), want)
		}
		if got := len(answers()) - before; got != 1 {
			t.Errorf("the tagged request drew %d answers, want the refusal of its group", got)
		}
	})(t)
}

// the octet goes four times and no more, however long the end of the attempt is held up
func TestOctetGoesFourTimesAtMost(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		l, began := newLink(t, true, asConfigured), time.Now()
		ended := l.attempt(t, t.Context())
		time.Sleep(10 * time.Minute)
		synctest.Wait()
		l.mu.Lock()
		var got []time.Duration
		for _, at := range l.octets {
			got = append(got, at.Sub(began))
		}
		l.mu.Unlock()
		if want := []time.Duration{0, 2 * time.Second, 6 * time.Second, 14 * time.Second}; !slices.Equal(got, want) || len(ended) != 0 {
			t.Errorf("the octets went at %v and %d attempts ended, want %v and none", got, len(ended), want)
		}
	})(t)
}

// an octet the kernel refuses from the pair's source starts no attempt, or ends one, and leaves nothing expected
func TestRefusedOctetEndsTheAttempt(t *testing.T) {
	for name, after := range map[string]time.Duration{"first": 0, "second": requestTimeout} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			l := newLink(t, true, asConfigured)
			_, answers := l.tapped()
			if after == 0 {
				l.refused = transport.ErrSourceRefused
				if _, err := l.r.Attempt(pairOf(linkFar, linkNear), l.key); !errors.Is(err, transport.ErrSourceRefused) {
					t.Errorf("the attempt started with %v, want %v", err, transport.ErrSourceRefused)
				}
			} else {
				ended := l.attempt(t, t.Context())
				synctest.Wait()
				l.mu.Lock()
				l.refused = transport.ErrSourceRefused
				l.mu.Unlock()
				time.Sleep(after)
				synctest.Wait()
				if len(ended) != 1 || !errors.Is((<-ended).err, transport.ErrSourceRefused) {
					t.Error("the attempt goes on")
				}
			}
			if err := l.mux(linkNear, linkFar).SendIKE(l.key.tagged(encodeTestSAInit(t, 7, bytes.Repeat([]byte{7}, 32), ikeProposal(), nil), nil)); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			if len(answers()) != 0 || l.tagged.Load() != 1 {
				t.Errorf("a tagged request drew %d answers after the end and the ordinary responder counted %d, want none and one", len(answers()), l.tagged.Load())
			}
		}))
	}
}

// an answer the kernel refuses from the pair's source ends the attempt, whether it refuses a group or goes on with the handshake
func TestRefusedAnswerEndsTheAttempt(t *testing.T) {
	for name, group := range map[string]uint16{"refusal of a group": DH_ECP_256, "answer": DH_CURVE25519} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			l := newLink(t, false, asConfigured)
			l.h.lists.Store(&Suites{kex: []kexEntry{{group: group}}})
			l.setRule(func(c crossing) error {
				if c.from == linkFar {
					return transport.ErrSourceRefused
				}
				return nil
			})
			ended := l.attempt(t, t.Context())
			if err := l.mux(linkNear, linkFar).SendIKE(l.key.tagged(encodeTestSAInit(t, 7, bytes.Repeat([]byte{7}, 32), twoGroups, nil), nil)); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			if len(ended) != 1 || !errors.Is((<-ended).err, transport.ErrSourceRefused) || l.budget.held() != 0 {
				t.Errorf("the attempt goes on or holds %d places", l.budget.held())
			}
		}))
	}
}

// endedUnseen is a context that is over once over is set, before its Done says so, as a goroutine that is behind has it
type endedUnseen struct {
	context.Context
	over *atomic.Bool
}

func (c endedUnseen) Err() error {
	if c.over.Load() {
		return context.Canceled
	}
	return c.Context.Err()
}

// at its end an attempt answers no request, neither one that waits nor one that comes later, and a handshake under way ends with it
func TestAttemptAnswersNothingPastItsEnd(t *testing.T) {
	request := func(t *testing.T, l *link, spi uint64) {
		t.Helper()
		if err := l.mux(linkNear, linkFar).SendIKE(l.key.tagged(encodeTestSAInit(t, spi, bytes.Repeat([]byte{7}, 32), ikeProposal(), nil), nil)); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
	}
	// a queued request and the end are ready together, and Serve could take either, yet begins nothing for the request
	t.Run("queued", bubble.Run(func(t *testing.T) {
		for range 32 {
			begun := 0
			l := newLink(t, false, func(cfg *ResponderConfig) {
				cfg.Answers = func(netip.Addr) bool {
					begun++
					return true
				}
			})
			_, answers := l.tapped()
			a, err := l.r.Attempt(pairOf(linkFar, linkNear), l.key)
			if err != nil {
				t.Fatal(err)
			}
			request(t, l, 7)
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if _, _, err := a.Serve(ctx); !errors.Is(err, context.Canceled) || begun != 0 {
				t.Fatalf("the attempt ended with %v after it began %d handshakes, want %v and none", err, begun, context.Canceled)
			}
			request(t, l, 8)
			if len(answers()) != 0 || l.budget.held() != 0 || l.far.Refused() != 1 {
				t.Fatalf("the requests drew %d answers and hold %d places, and the hub refused %d, want none, none and the second", len(answers()), l.budget.held(), l.far.Refused())
			}
		}
	}))
	t.Run("half-open", bubble.Run(func(t *testing.T) {
		l := newLink(t, false, asConfigured)
		_, answers := l.tapped()
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		ended, began := l.attempt(t, ctx), time.Now()
		time.Sleep(11 * time.Second)
		request(t, l, 7)
		if len(answers()) != 1 || l.budget.held() != 1 {
			t.Fatalf("the request drew %d answers and holds %d places, want one of each", len(answers()), l.budget.held())
		}
		time.Sleep(9 * time.Second)
		synctest.Wait()
		if len(ended) != 1 {
			t.Fatal("the attempt goes on past its end")
		}
		if end := <-ended; !errors.Is(end.err, context.DeadlineExceeded) || end.at.Sub(began) != 20*time.Second || l.budget.held() != 0 {
			t.Errorf("the attempt ended with %v after %s and holds %d places, want its deadline and none", end.err, end.at.Sub(began), l.budget.held())
		}
		request(t, l, 7)
		if len(answers()) != 1 {
			t.Errorf("the request sent again drew %d more answers, want none", len(answers())-1)
		}
	}))
	// no count bounds the copies of a request refused for its group, so the end of the attempt has to
	t.Run("refused for its group", bubble.Run(func(t *testing.T) {
		l := newLink(t, false, asConfigured)
		l.h.lists.Store(&Suites{kex: []kexEntry{{group: DH_ECP_256}}})
		_, answers := l.tapped()
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		ended, began, mux := l.attempt(t, ctx), time.Now(), l.mux(linkNear, linkFar)
		refused := l.key.tagged(encodeTestSAInit(t, 7, bytes.Repeat([]byte{7}, 32), twoGroups, nil), nil)
		again := func() [][]byte {
			t.Helper()
			if err := mux.SendIKE(refused); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			return answers()
		}
		const copies = 40
		for sent := 1; sent <= copies; sent++ {
			if got := again(); len(got) != sent || !bytes.Equal(got[sent-1], got[0]) || len(ended) != 0 {
				t.Fatalf("with copy %d there are %d answers and %d attempts ended, want the same refusal for each copy", sent, len(got), len(ended))
			}
			time.Sleep(20 * time.Second / copies)
		}
		synctest.Wait()
		if len(ended) != 1 {
			t.Fatal("the attempt goes on past its end")
		}
		if end := <-ended; !errors.Is(end.err, context.DeadlineExceeded) || end.at.Sub(began) != 20*time.Second {
			t.Errorf("the attempt ended with %v after %s, want its deadline", end.err, end.at.Sub(began))
		}
		if got := again(); len(got) != copies || l.budget.held() != 0 {
			t.Errorf("a copy past the end brought the answers to %d and %d places are held, want %d and none", len(got), l.budget.held(), copies)
		}
	}))
	// the clock stands still between the two steps of the end, so the test takes the place of the second and looks at the pair there
	t.Run("in order", bubble.Run(func(t *testing.T) {
		l := newLink(t, false, asConfigured)
		a, err := l.r.Attempt(pairOf(linkFar, linkNear), l.key)
		if err != nil {
			t.Fatal(err)
		}
		ends := 0
		a.expire(func() {
			ends++
			request(t, l, 7)
			if waiting := len(a.expected.Unclaimed()); waiting != 0 || l.far.Refused() != 1 {
				t.Errorf("as the handshake ends %d requests wait and the hub refused %d, want none and one", waiting, l.far.Refused())
			}
		})
		if ends != 1 {
			t.Errorf("the handshake was ended %d times, want once", ends)
		}
	}))
	// the end comes while a hook of the caller's waits, for a lock say, ahead of the answer with this end's AUTH
	t.Run("behind a hook", bubble.Run(func(t *testing.T) {
		waits, goes := make(chan struct{}), make(chan struct{})
		l := newLink(t, false, func(cfg *ResponderConfig) {
			cfg.InitialContact = func(*Session, identity.Identity) bool {
				close(waits)
				<-goes
				return false
			}
		})
		ctx, cancel := context.WithCancel(t.Context())
		ended := l.attempt(t, ctx)
		stop := l.dialRefused(t, l.config())
		<-waits
		cancel()
		synctest.Wait()
		close(goes)
		if end := <-ended; end.session != nil || !errors.Is(end.err, context.Canceled) || l.budget.held() != 0 {
			t.Errorf("the attempt ended with a session %v and %v and holds %d places, want %v alone", end.session != nil, end.err, l.budget.held(), context.Canceled)
		}
		stop()
	}))
	// the handshake hears of the end a moment after it, so the answer looks at the end itself, whether it takes the Child SA or refuses it
	for name, cipher := range map[string]Transform{"Child SA taken": encrAES256, "Child SA refused": {Type: TransEncr, ID: ENCR_CHACHA20_POLY1305}} {
		t.Run("ahead of its handshake, "+name, bubble.Run(func(t *testing.T) {
			l := newLink(t, false, asConfigured)
			l.h.lists.Store(&Suites{espCipher: []Transform{encrAES256}})
			var over atomic.Bool
			l.setRule(func(c crossing) error {
				if c.exchange == IKE_AUTH {
					over.Store(true)
				}
				return nil
			})
			ended, cfg := l.attempt(t, endedUnseen{t.Context(), &over}), l.config()
			cfg.Suites = func() Suites { return Suites{espCipher: []Transform{cipher}} }
			stop := l.dialRefused(t, cfg)
			if end := <-ended; end.session != nil || !errors.Is(end.err, context.Canceled) || l.budget.held() != 0 {
				t.Errorf("the attempt ended with a session %v and %v and holds %d places, want %v alone", end.session != nil, end.err, l.budget.held(), context.Canceled)
			}
			stop()
		}))
	}
	// past the answer the peer may hold the session, so this end has it as well
	t.Run("as its last answer leaves", bubble.Run(func(t *testing.T) {
		l := newLink(t, false, asConfigured)
		ctx, cancel := context.WithCancel(t.Context())
		l.setRule(func(c crossing) error {
			if c.from == linkFar && c.exchange == IKE_AUTH {
				cancel()
			}
			return nil
		})
		ended := l.attempt(t, ctx)
		near, err := InitiateContext(t.Context(), l.config())
		if err != nil {
			t.Fatal(err)
		}
		defer near.Mux().Close()
		far := <-ended
		if far.err != nil || ctx.Err() == nil {
			t.Fatalf("the attempt ended with %v and its context with %v, want a session past the end", far.err, ctx.Err())
		}
		defer far.session.Mux().Close()
		synctest.Wait()
		if far.session.Mux().IsClosed() || !bytes.Equal(near.current.skD, far.session.current.skD) {
			t.Error("the ends hold no session together")
		}
		runSession(t, far.session)
		if err := near.DeleteIKE(); err != nil {
			t.Error(err)
		}
		synctest.Wait()
		if sent := l.answered(INFORMATIONAL); len(sent) != 1 {
			t.Errorf("a Delete to the session past the end drew %d answers, want one", len(sent))
		}
	}))
	t.Run("as the octet is due", bubble.Run(func(t *testing.T) {
		l := newLink(t, false, asConfigured)
		over := new(atomic.Bool)
		over.Store(true)
		ended := l.attempt(t, endedUnseen{t.Context(), over})
		time.Sleep(requestTimeout)
		synctest.Wait()
		l.mu.Lock()
		defer l.mu.Unlock()
		if len(ended) != 1 || !errors.Is((<-ended).err, context.Canceled) || len(l.octets) != 1 {
			t.Errorf("the attempt goes on or sent %d octets, want its end and the first alone", len(l.octets))
		}
	}))
	t.Run("hub closed", bubble.Run(func(t *testing.T) {
		l := newLink(t, false, asConfigured)
		ended := l.attempt(t, t.Context())
		synctest.Wait()
		l.far.Close()
		synctest.Wait()
		if len(ended) != 1 || !errors.Is((<-ended).err, transport.ErrClosed) {
			t.Error("the attempt goes on without its hub")
		}
	}))
}

// the attempt ends while the last hook ahead of an answer in clear waits, whether its handshake hears of that at once or later, and nothing leaves, whatever that answer is
// where the attempt goes on, that answer leaves once, with its tag
func TestAttemptAnswersNothingInClearPastItsEnd(t *testing.T) {
	unchanged := func(*Message) {}
	for name, test := range map[string]struct {
		offer Proposal
		nonce int
		// change edits the request ahead of its tag
		change func(*Message)
		group  uint16
		// early is set where the answer leaves ahead of the lists
		early bool
		// want is zero for the IKE_SA_INIT response
		want NotifyType
	}{
		"critical payload": {ikeProposal(), 32, func(m *Message) { m.Payloads = append(m.Payloads, RawPayload{Type: 200, Critical: true}) }, DH_CURVE25519, true, N_UNSUPPORTED_CRITICAL_PAYLOAD},
		"no Identity hash": {ikeProposal(), 32, func(m *Message) {
			m.Payloads = slices.DeleteFunc(m.Payloads, func(p RawPayload) bool {
				notify, err := DecodeNotify(p.Body)
				return p.Type == PayloadN && err == nil && notify.Type == N_SIGNATURE_HASH_ALGORITHMS
			})
		}, DH_CURVE25519, true, N_NO_PROPOSAL_CHOSEN},
		"another group": {twoGroups, 32, unchanged, DH_ECP_256, false, N_INVALID_KE_PAYLOAD},
		"refused offer": {Proposal{Number: 1, Protocol: ProtoIKE, Transforms: []Transform{encrAES256, dhX25519}}, 32, unchanged, DH_CURVE25519, false, N_NO_PROPOSAL_CHOSEN},
		"short nonce":   {twoGroups, 16, unchanged, DH_CURVE25519, false, N_NO_PROPOSAL_CHOSEN},
		"answer":        {twoGroups, 32, unchanged, DH_CURVE25519, false, 0},
	} {
		for _, end := range []string{"never", "at once", "later"} {
			t.Run(name+", heard "+end, bubble.Run(func(t *testing.T) {
				var holds, over atomic.Bool
				waits, goes := make(chan struct{}), make(chan struct{})
				hold := func(early bool) {
					if early == test.early && holds.CompareAndSwap(true, false) {
						close(waits)
						<-goes
					}
				}
				l := newLink(t, false, func(cfg *ResponderConfig) {
					cfg.Answers = func(netip.Addr) bool {
						hold(true)
						return true
					}
					cfg.Suites = func() Suites {
						hold(false)
						return Suites{kex: []kexEntry{{group: test.group}}}
					}
				})
				_, answers := l.tapped()
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				ended := l.attempt(t, endedUnseen{ctx, &over})
				m, err := DecodeMessage(encodeTestSAInit(t, 7, bytes.Repeat([]byte{7}, test.nonce), test.offer, nil))
				if err != nil {
					t.Fatal(err)
				}
				test.change(m)
				request := l.key.tagged(m.Encode(), nil)
				holds.Store(true)
				if err := l.mux(linkNear, linkFar).SendIKE(request); err != nil {
					t.Fatal(err)
				}
				<-waits
				switch end {
				case "at once":
					cancel()
				case "later":
					over.Store(true)
				}
				synctest.Wait()
				close(goes)
				synctest.Wait()
				sent := answers()
				if end != "never" {
					if len(sent) != 0 {
						t.Errorf("%d answers left past the end, the first of them %x", len(sent), sent[0])
					}
				} else if len(sent) != 1 || l.key.read(sent[0], l.key.macIn(request)) != transport.TagValid {
					t.Errorf("%d answers left, want one with its tag", len(sent))
				} else if answer, err := DecodeMessage(sent[0]); err != nil || (test.want == 0) != (answer.find(PayloadSA) != nil) || test.want != 0 && firstTestNotify(t, sent[0]).Type != test.want {
					t.Errorf("the answer is %x with %v, want notify %d or, for zero, the response", sent[0], err, test.want)
				}
				cancel()
				if got := <-ended; got.session != nil || end != "never" && !errors.Is(got.err, context.Canceled) || l.budget.held() != 0 {
					t.Errorf("the attempt ended with a session %v and %v and holds %d places, want its end alone", got.session != nil, got.err, l.budget.held())
				}
			}))
		}
	}
}

// a handshake under way that has yet to hear of its attempt's end sends no datagram past it, in clear or not, and where the attempt goes on the same request draws its answer
func TestHandshakeSendsNothingPastItsAttempt(t *testing.T) {
	for name, test := range map[string]struct {
		// the link loses the first message of exchange, a request or an answer, so the dial sends that request again after the end
		exchange ExchangeType
		answer   bool
		// higher has a request at a higher major version come ahead of that
		higher bool
		want   ExchangeType
	}{
		"IKE_SA_INIT response again":    {IKE_SA_INIT, true, false, IKE_SA_INIT},
		"IKE_INTERMEDIATE answer":       {IKE_INTERMEDIATE, false, false, IKE_INTERMEDIATE},
		"IKE_INTERMEDIATE answer again": {IKE_INTERMEDIATE, true, false, IKE_INTERMEDIATE},
		"refusal of IKE_AUTH":           {IKE_AUTH, false, false, IKE_AUTH},
		"refusal of a major version":    {IKE_AUTH, false, true, INFORMATIONAL},
	} {
		for _, ends := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, ended %v", name, ends), bubble.Run(func(t *testing.T) {
				l := newLink(t, false, func(cfg *ResponderConfig) { cfg.Trust = trustsNobody })
				l.h.lists.Store(&hybridLists)
				_, answers := l.tapped()
				lost := false
				l.setRule(func(c crossing) error {
					if !lost && c.exchange == test.exchange && c.answer == test.answer {
						lost = true
						return errLost
					}
					return nil
				})
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var over atomic.Bool
				ended := l.attempt(t, endedUnseen{ctx, &over})
				cfg := l.config()
				cfg.Suites = func() Suites { return hybridLists }
				dialed := make(chan error, 1)
				go func() {
					_, err := InitiateContext(ctx, cfg)
					dialed <- err
				}()
				synctest.Wait()
				before := answers()
				if len(before) == 0 {
					t.Fatal("the attempt answered nothing ahead of its end")
				}
				over.Store(ends)
				if test.higher {
					header, err := decodeHeader(before[0])
					if err != nil {
						t.Fatal(err)
					}
					if err := l.mux(linkNear, linkFar).SendIKE(higherRequest(header.SPIInitiator, header.SPIResponder)); err != nil {
						t.Fatal(err)
					}
					synctest.Wait()
				}
				time.Sleep(requestTimeout + time.Second)
				synctest.Wait()
				after := answers()[len(before):]
				if ends && len(after) != 0 {
					t.Errorf("%d datagrams left past the end, the first of them %x", len(after), after[0])
				} else if !ends && (len(after) == 0 || ExchangeType(after[0][18]) != test.want) {
					t.Errorf("the handshake sent %d datagrams more, want one of exchange %d first", len(after), test.want)
				}
				cancel()
				if got := <-ended; got.session != nil || ends && !errors.Is(got.err, context.Canceled) || l.budget.held() != 0 {
					t.Errorf("the attempt ended with a session %v and %v and holds %d places, want its end alone", got.session != nil, got.err, l.budget.held())
				}
				if err := <-dialed; err == nil {
					t.Error("the dial led to a session")
				}
			}))
		}
	}
}

// a tagged request that comes late is a step of an attempt that is over, so it spends nothing of the one report its source has, and the failure of an ordinary dial from there a minute later is said
func TestLateTaggedRequestLeavesTheReportOfItsSource(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m, refused, tagged := newMesh(t, []netip.Addr{linkNear}, []netip.Addr{linkFar}), new(failures), new(atomic.Uint64)
		serveMesh(t, m, func(cfg *ResponderConfig) { cfg.TaggedRequests = tagged }, refused.record)
		key, mux := fixedTagKey(t, PRF_HMAC_SHA2_384), m.mux(linkNear, linkFar)
		if err := mux.SendIKE(key.tagged(encodeTestSAInit(t, 7, bytes.Repeat([]byte{7}, 32), ikeProposal(), nil), nil)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		if tagged.Load() != 1 {
			t.Fatalf("the responder counted %d tagged requests, want one", tagged.Load())
		}
		if err := mux.SendIKE(encodeTestSAInit(t, 8, bytes.Repeat([]byte{7}, 32), Proposal{Number: 1, Protocol: ProtoIKE, Transforms: []Transform{encrAES256, dhX25519}}, nil)); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		refused.mu.Lock()
		defer refused.mu.Unlock()
		if len(refused.errs) != 1 || strings.Contains(refused.errs[0], errTagged.Error()) {
			t.Errorf("the responder reported %q, want the refused offer alone", refused.errs)
		}
	})(t)
}

// 224 strangers hold every place a Budget has for them, and a tagged request still gets one of the 32 kept for attempts, each of which one attempt takes and the next past them finds none
func TestStrangersLeaveAttemptsTheirPlaces(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		l := newLink(t, true, asConfigured)
		for range 224 {
			if !l.budget.enter(224) {
				t.Fatal("a stranger found no place")
			}
		}
		l.h.responder.mu.Lock()
		l.h.responder.halfOpen = 224
		l.h.responder.mu.Unlock()
		ended := l.attempt(t, t.Context())
		near, err := InitiateContext(t.Context(), l.config())
		if err != nil {
			t.Fatal(err)
		}
		defer near.Mux().Close()
		if far := <-ended; far.err != nil {
			t.Fatal(far.err)
		} else {
			defer far.session.Mux().Close()
		}
		for range 32 {
			if !l.budget.enter(halfOpenLimit) {
				t.Fatal("the attempt kept a place")
			}
		}
		_, answers := l.tapped()
		ended = l.attempt(t, t.Context())
		if err := l.mux(linkNear, linkFar).SendIKE(l.key.tagged(encodeTestSAInit(t, 7, bytes.Repeat([]byte{7}, 32), ikeProposal(), nil), nil)); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if len(ended) != 1 || !errors.Is((<-ended).err, errHalfOpenFull) || len(answers()) != 0 {
			t.Errorf("the attempt past the last place drew %d answers, want its end", len(answers()))
		}
	})(t)
}

// a key that stops counting signs and judges nothing in the exchange over the mesh nor on the link either
// and an end that signs under a key its record shares with another is refused in each role, and no address is told
func TestSharedKeyCountsForNothingInAnExchangeOrAnAttempt(t *testing.T) {
	near := []trust.DeviceSigner{fixedKey(t, trust.Ed25519, 1), fixedKey(t, trust.MLDSA87, 2)}
	far := []trust.DeviceSigner{fixedKey(t, trust.Ed25519, 3), fixedKey(t, trust.MLDSA87, 4)}
	changes := append(documentChanges(t),
		documentChange{"both ends hold one shared key", near, far, nil, 0},
		documentChange{"a dialing end that signs under it", near, far, nil, 1},
		documentChange{"an answering end that signs under it", near, far, nil, 1})
	for _, over := range []string{"exchange", "attempt"} {
		for _, test := range changes {
			t.Run(over+", "+test.name, bubble.Run(func(t *testing.T) {
				cfg, h, dial, answer, _ := documentedPair(t, test.near, test.far, sigLists(false, trust.Ed25519, trust.MLDSA87))
				l := &link{mesh: newQuietMesh(t, []netip.Addr{linkNear}, []netip.Addr{linkFar}), key: fixedTagKey(t, PRF_HMAC_SHA2_384), budget: NewBudget(), h: h}
				ring := new(keyring)
				exclusive := publics(near[1:])
				ring.keys.Store(&exclusive)
				l.answers(t, func(answering *ResponderConfig) {
					answering.LinkExchange = over == "exchange"
					if test.change != nil {
						return
					}
					dial.set(near[1:], far[1:])
					answer.set(far[1:], near[1:])
					// an answering end that reads no document signs for whatever key of the peer's its record has
					if strings.HasPrefix(test.name, "an answering") {
						answering.Authority = nil
						return
					}
					answering.Trust = ring
					if strings.HasPrefix(test.name, "a dialing") {
						cfg.Authority = nil
					}
				})
				l.setRule(func(c crossing) error {
					if test.change != nil && c.from == linkFar && c.exchange == IKE_SA_INIT {
						test.change(dial, answer)
					}
					return nil
				})
				cfg.Hub, cfg.Pair, cfg.RemoteAddr, cfg.RemotePort = l.near.Hub, pairOf(linkNear, linkFar), nil, 0
				sessions := make(chan *Session, 1)
				if over == "exchange" {
					cfg.LinkExchange = true
					l.far.Listen()
					ctx, cancel := context.WithCancel(t.Context())
					served := make(chan struct{})
					go func() {
						defer close(served)
						_ = l.r.Serve(ctx, func(s *Session, _ Accepted) { sessions <- s })
					}()
					defer func() { cancel(); <-served }()
				} else {
					cfg.Tag = &l.key
					ended := l.attempt(t, t.Context())
					go func() {
						if end := <-ended; end.session != nil {
							sessions <- end.session
						}
					}()
				}
				session, err := InitiateContext(t.Context(), cfg)
				synctest.Wait()
				asked := 0
				for _, c := range l.messages() {
					if c.exchange == IKE_AUTH && !c.answer {
						asked++
					}
				}
				if test.change == nil && test.sent == 0 {
					if err != nil || len(sessions) != 1 {
						t.Fatalf("two ends with one exclusive key each ended with %v", err)
					}
					defer session.Mux().Close()
					defer (<-sessions).Mux().Close()
					if local, remote := session.Auth(); local != trust.MLDSA87 || remote != trust.MLDSA87 {
						t.Errorf("the session is authenticated under %s and %s, want mldsa87 both", algorithmName(local), algorithmName(remote))
					}
					return
				}
				if err == nil {
					session.Mux().Close()
					t.Fatal("the dial led to a session")
				}
				if (asked > 0) != (test.sent > 0) {
					t.Errorf("%d datagrams of IKE_AUTH requests left, want any %v", asked, test.sent > 0)
				}
				// the answering end holds a session only where the dialing one refused its AUTH
				if held := len(sessions); held != 0 && !strings.HasPrefix(test.name, "an answering") {
					t.Errorf("the answering end handed over %d sessions", held)
				}
			}))
		}
	}
}

// each datagram of a handshake on the link lost once costs time alone, and both ends hold one session within the 10 seconds of the dial
// the last case loses none and counts them, two to each exchange and one more to the IKE_INTERMEDIATE request, which goes in fragments
func TestAttemptOutlivesEachLostDatagram(t *testing.T) {
	const datagrams = 7
	for lost := range datagrams + 1 {
		t.Run(fmt.Sprintf("datagram %d", lost), bubble.Run(func(t *testing.T) {
			l := newLink(t, false, asConfigured)
			l.h.lists.Store(&hybridLists)
			seen, dropped := 0, crossing{}
			l.setRule(func(c crossing) error {
				// Run of the answering end may ask something by now
				if c.exchange == INFORMATIONAL {
					return nil
				}
				seen++
				if seen-1 == lost {
					dropped = c
					return errLost
				}
				return nil
			})
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			// Run answers the IKE_AUTH request sent again
			ended := l.served(t, l.attempt(t, ctx))
			cfg := l.config()
			cfg.Suites = func() Suites { return hybridLists }
			near, err := InitiateContext(ctx, cfg)
			var without crossing
			var sent int
			l.within(func() { without, sent = dropped, seen })
			if err != nil {
				t.Fatalf("without its %v the dial ended with %v", without, err)
			}
			if lost == datagrams && sent != datagrams {
				t.Errorf("a handshake that loses nothing has %d datagrams, want %d", sent, datagrams)
			}
			if lost == datagrams-1 && (without.exchange != IKE_AUTH || !without.answer) {
				t.Errorf("the last datagram is %v, want the answer to IKE_AUTH", without)
			}
			defer near.Mux().Close()
			far := <-ended
			if far.err != nil {
				t.Fatal(far.err)
			}
			defer far.session.Mux().Close()
			if (without.size == 0) != (lost == datagrams) || !bytes.Equal(near.current.skD, far.session.current.skD) || l.budget.held() != 0 {
				t.Errorf("without its %v the ends share keys %v and hold %d places", without, bytes.Equal(near.current.skD, far.session.current.skD), l.budget.held())
			}
		}))
	}
}

// where every copy of one message is lost, the dial ends within 12 seconds and the attempt at its own end, and neither leaves a half-open SA
// the answering end alone holds a session where that message is its last
func TestAttemptEndsWhereEveryCopyIsLost(t *testing.T) {
	for _, test := range []struct {
		exchange ExchangeType
		answer   bool
		// alone is an answering end with a session
		alone bool
	}{
		{IKE_SA_INIT, false, false}, {IKE_SA_INIT, true, false}, {IKE_INTERMEDIATE, false, false},
		{IKE_INTERMEDIATE, true, false}, {IKE_AUTH, false, false}, {IKE_AUTH, true, true},
	} {
		t.Run(fmt.Sprintf("exchange %d, answer %v", test.exchange, test.answer), bubble.Run(func(t *testing.T) {
			l := newLink(t, false, asConfigured)
			l.h.lists.Store(&hybridLists)
			l.setRule(func(c crossing) error {
				if c.exchange == test.exchange && c.answer == test.answer {
					return errLost
				}
				return nil
			})
			attempt, over := context.WithTimeout(t.Context(), 20*time.Second)
			defer over()
			ended, began := l.served(t, l.attempt(t, attempt)), time.Now()
			dial, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			cfg := l.config()
			cfg.Suites = func() Suites { return hybridLists }
			if _, err := InitiateContext(dial, cfg); !errors.Is(err, context.DeadlineExceeded) || time.Since(began) > 12*time.Second {
				t.Errorf("the dial ended with %v after %s, want its deadline within 12s", err, time.Since(began))
			}
			time.Sleep(time.Until(began.Add(20 * time.Second)))
			synctest.Wait()
			if len(ended) != 1 {
				t.Fatal("the attempt goes on past its end")
			}
			end := <-ended
			if (end.session != nil) != test.alone || !test.alone && !errors.Is(end.err, context.DeadlineExceeded) || l.budget.held() != 0 {
				t.Errorf("the attempt ended with a session %v and %v and holds %d places, want a session %v and none", end.session != nil, end.err, l.budget.held(), test.alone)
			}
		}))
	}
}

// two nodes that listen on no link meet over the mesh, agree on a pair and a key there, and form a session on the link
func TestExchangeLeadsToASessionOnTheLink(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		l := newLink(t, false, asConfigured)
		attempt, over := context.WithTimeout(t.Context(), 20*time.Second)
		defer over()
		port := func(a netip.Addr) netip.AddrPort { return netip.AddrPortFrom(a, transport.OverlayPort) }
		ends := make(chan (<-chan attemptEnd), 1)
		e := linkExchangeIn(t, newLinkMesh(t), func(q LinkQuestion) LinkAnswer {
			a, err := l.r.Attempt(pairOf(linkFar, q.Listed[0].Addr()), q.Key)
			if err != nil {
				return LinkAnswer{Result: LinkRefused}
			}
			ended := make(chan attemptEnd, 1)
			go func() {
				session, accepted, err := a.Serve(attempt)
				ended <- attemptEnd{session, accepted, err, time.Now()}
			}()
			ends <- ended
			return LinkAnswer{Asker: q.Listed[0], Answerer: port(linkFar)}
		}, asAsker, asAnswerer)
		answer, key, err := e.asker.AskLink(t.Context(), []netip.AddrPort{port(linkNear)})
		if err != nil {
			t.Fatal(err)
		}
		cfg := l.config()
		cfg.Pair, cfg.Tag = transport.Pair{Local: answer.Asker.Addr(), Remote: answer.Answerer}, &key
		near, err := InitiateContext(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer near.Mux().Close()
		far := <-<-ends
		if far.err != nil {
			t.Fatal(far.err)
		}
		defer far.session.Mux().Close()
		if err := e.asker.DeleteIKE(); err != nil {
			t.Errorf("the Delete of the exchange ended with %v", err)
		}
		synctest.Wait()
		if len(e.answererEnds) != 1 {
			t.Error("the exchange goes on past its Delete")
		}
	})(t)
}

// a caller that keeps 32 exchanges with the session on the link each led to, 32 that wait for a refusal and 32 attempts, each a half-open handshake at the answering end and a dial at the asking one, spends a small part of the 2 GiB of a node
// each state is measured beside those before it, its octets counted at both ends together
// nothing here holds a node to 32 of any of them, which is its caller's to do
func TestPlacesHoldBoundedMemory(t *testing.T) {
	const places = 32
	l := newLink(t, false, asConfigured)
	exchange := newLinkMesh(t)
	h := serveMesh(t, exchange, func(cfg *ResponderConfig) { cfg.LinkExchange = true })
	for _, h := range []*responderHarness{l.h, h} {
		h.lists.Store(&hybridLists)
	}
	hybrid := func() Suites { return hybridLists }
	var sessions []*Session
	hold := func(cfg PeerConfig, answered func() *Session) {
		cfg.Suites = hybrid
		near, err := InitiateContext(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range []*Session{near, answered()} {
			runSession(t, s)
			sessions = append(sessions, s)
		}
	}
	waiting := func() {
		cfg := exchange.peerConfig(h, linkNear, linkFar)
		cfg.LinkExchange = true
		hold(cfg, func() *Session { <-h.identities; return <-h.sessions })
	}
	attempts, over := context.WithCancel(t.Context())
	ends := make(chan error)
	underWay := 0
	defer func() {
		over()
		for range 2 * underWay {
			if err := <-ends; err == nil {
				t.Error("an attempt whose answers are lost led to a session")
			}
		}
	}()
	measure := func() uint64 {
		var stats runtime.MemStats
		runtime.GC()
		runtime.GC()
		runtime.ReadMemStats(&stats)
		return stats.HeapAlloc + stats.StackInuse
	}
	var sum uint64
	for _, state := range []struct {
		name string
		hold func()
		// most is the bound of one
		most uint64
	}{
		{"a place with its exchange and its session", func() {
			waiting()
			ended := l.attempt(t, t.Context())
			hold(l.config(), func() *Session { return (<-ended).session })
		}, 256 << 10},
		{"an exchange that waits for a refusal", waiting, 128 << 10},
		{"an attempt under way", func() {
			l.setRule(func(c crossing) error {
				if c.from == linkFar {
					return errLost
				}
				return nil
			})
			cfg := l.config()
			cfg.Suites, cfg.Tag = hybrid, &TagKey{prf: l.key.prf, secret: [tagSecretLen]byte{byte(underWay)}}
			a, err := l.r.Attempt(pairOf(linkFar, linkNear), *cfg.Tag)
			if err != nil {
				t.Fatal(err)
			}
			underWay++
			go func() {
				_, _, err := a.Serve(attempts)
				ends <- err
			}()
			go func() {
				_, err := InitiateContext(attempts, cfg)
				ends <- err
			}()
			if !waitUntil(func() bool { return l.budget.held() == underWay }) {
				t.Fatalf("%d handshakes are half-open, want %d", l.budget.held(), underWay)
			}
		}, 128 << 10},
	} {
		// the first pays for what the process makes once
		state.hold()
		before := measure()
		for range places {
			state.hold()
		}
		all := measure() - before
		t.Logf("%s holds %d octets at both ends together, and %d of them %d", state.name, all/places, places, all)
		if all > places*state.most {
			t.Errorf("%s holds %d octets at both ends together, want at most %d", state.name, all/places, state.most)
		}
		sum += all
	}
	t.Logf("the three states hold %d octets together", sum)
	if sum > 2<<30 {
		t.Errorf("the three states hold %d octets together, want at most 2 GiB", sum)
	}
	runtime.KeepAlive(sessions)
}

// no list a configuration takes makes a request the reader passes over for its size
func TestLargestTaggedRequestIsRead(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		var loaded Crypto
		for _, group := range kexNames {
			loaded.IKE.Kex = append(loaded.IKE.Kex, group.name)
			for _, addition := range postQuantumNames {
				loaded.IKE.Kex = append(loaded.IKE.Kex, group.name+"+"+addition.name)
			}
		}
		largest := 0
		for _, first := range loaded.IKE.Kex {
			loaded.IKE.Kex = append([]string{first}, slices.DeleteFunc(slices.Clone(loaded.IKE.Kex), func(name string) bool { return name == first })...)
			lists := suitesOf(t, loaded)
			l := newLink(t, false, asConfigured)
			requests, _ := l.tapped()
			cfg := l.config()
			cfg.Suites = func() Suites { return lists }
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			_, _ = InitiateContext(ctx, cfg)
			cancel()
			if len(requests()) != 1 || l.key.readRequest(requests()[0]) != transport.TagValid {
				t.Fatalf("the request in %s is not read", first)
			}
			largest = max(largest, len(requests()[0]))
		}
		t.Logf("the largest request is %d octets", largest)
	})(t)
}

// a configured dial from the address and port an attempt expects leads to its own session at the ordinary responder, whether it comes ahead of the tagged request, between that and the attempt's IKE_AUTH or after both, and the attempt to its own
func TestConfiguredDialGoesBesideAnAttempt(t *testing.T) {
	for _, when := range []string{"ahead", "between", "after"} {
		t.Run(when, bubble.Run(func(t *testing.T) {
			l := newLink(t, true, asConfigured)
			configured := func() {
				cfg := l.config()
				cfg.Tag = nil
				near, err := InitiateContext(t.Context(), cfg)
				if err != nil {
					t.Fatal(err)
				}
				near.Mux().Close()
				(<-l.h.sessions).Mux().Close()
			}
			ended := l.attempt(t, t.Context())
			if when == "ahead" {
				configured()
			}
			held := when == "between"
			l.setRule(func(c crossing) error {
				if held && c.exchange == IKE_AUTH && !c.answer {
					return errLost
				}
				return nil
			})
			dialed := make(chan *Session, 1)
			go func() {
				near, err := InitiateContext(t.Context(), l.config())
				if err != nil {
					t.Error(err)
				}
				dialed <- near
			}()
			if synctest.Wait(); held {
				l.within(func() { held = false })
				configured()
			}
			near, far := <-dialed, <-ended
			if near == nil || far.err != nil {
				t.Fatalf("the attempt ended with %v", far.err)
			}
			defer near.Mux().Close()
			defer far.session.Mux().Close()
			if when == "after" {
				configured()
			}
		}))
	}
}
