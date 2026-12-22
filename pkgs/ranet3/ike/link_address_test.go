// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/transport"
)

var (
	linkNear, linkFar = netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	// linkListed is the list of the asking end, and linkChosen the address the answering end pairs with the second of them
	linkListed = []netip.AddrPort{netip.MustParseAddrPort("[2001:db8::10]:13230"), netip.MustParseAddrPort("198.51.100.10:13231")}
	linkChosen = netip.MustParseAddrPort("198.51.100.20:13232")
)

// linkOctets are linkListed, linkChosen and a secret as an entry or an answer has them
const (
	linkFirst  = "04" + "20010db8000000000000000000000010" + "33ae"
	linkSecond = "03" + "00000000000000000000ffffc633640a" + "33af"
	linkThird  = "03" + "00000000000000000000ffffc6336414" + "33b0"
	linkSecret = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"
)

func unhex(t testing.TB, text string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func pairedWithSecond(q LinkQuestion) LinkAnswer {
	return LinkAnswer{Asker: q.Listed[1], Answerer: linkChosen}
}

// linkEnds is a link exchange in a mesh, whose two ends Run serves
type linkEnds struct {
	*mesh
	asker, answerer         *Session
	askerEnds, answererEnds <-chan error
	// questions holds each question answer was called with
	questions []LinkQuestion
}

// linkExchangeIn opens a link exchange from linkNear to linkFar with what asks and answers set, whose questions answer answers
func linkExchangeIn(t *testing.T, m *mesh, answer func(LinkQuestion) LinkAnswer, asks func(*PeerConfig), answers func(*ResponderConfig)) *linkEnds {
	t.Helper()
	e := &linkEnds{mesh: m}
	h := serveMesh(t, m, func(cfg *ResponderConfig) {
		cfg.LinkExchange = true
		answers(cfg)
	})
	cfg := m.peerConfig(h, linkNear, linkFar)
	cfg.LinkExchange = true
	asks(&cfg)
	asker, err := InitiateContext(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.asker, e.answerer = asker, <-h.sessions
	if answer != nil {
		e.answerer.AnswerLink(func(q LinkQuestion) LinkAnswer {
			e.questions = append(e.questions, q)
			return answer(q)
		})
	}
	e.askerEnds, e.answererEnds = runSession(t, e.asker), runSession(t, e.answerer)
	synctest.Wait()
	return e
}

func newLinkMesh(t *testing.T) *mesh {
	return newMesh(t, []netip.Addr{linkNear}, []netip.Addr{linkFar})
}

func asAsker(*PeerConfig)         {}
func asAnswerer(*ResponderConfig) {}

// the forms on the wire, octet by octet, and the Vendor ID that says an end knows them
func TestLinkAddressFormsHaveTheseOctets(t *testing.T) {
	secret := [tagSecretLen]byte(unhex(t, linkSecret))
	for name, test := range map[string]struct {
		kind NotifyType
		data []byte
		want string
	}{
		"question":           {N_LINK_QUESTION, encodeLinkQuestion(linkListed), "0000c001" + linkFirst + linkSecond},
		"pair":               {N_LINK_ANSWER, encodeLinkAnswer(LinkAnswer{Asker: linkListed[1], Answerer: linkChosen}, secret), "0000c002" + "00" + linkSecond + linkThird + linkSecret},
		"none shared":        {N_LINK_ANSWER, encodeLinkAnswer(LinkAnswer{Result: LinkNoneShared}, secret), "0000c002" + "01"},
		"configured session": {N_LINK_ANSWER, encodeLinkAnswer(LinkAnswer{Result: LinkConfiguredSession}, secret), "0000c002" + "02"},
		"busy":               {N_LINK_ANSWER, encodeLinkAnswer(LinkAnswer{Result: LinkBusy}, secret), "0000c002" + "03"},
		"refused":            {N_LINK_ANSWER, encodeLinkAnswer(LinkAnswer{Result: LinkRefused}, secret), "0000c002" + "04"},
	} {
		if got := hex.EncodeToString(EncodeNotify(Notify{Type: test.kind, Data: test.data})); got != test.want {
			t.Errorf("the notify of the %s is %s, want %s", name, got, test.want)
		}
	}
	linked, ordinary := &Session{fragments: true, link: new(linkExchange)}, &Session{fragments: true}
	if got := linked.announcement(); len(got) != 1 || got[0].Type != PayloadV || string(got[0].Body) != "ranet3.com link address" || len(got[0].Body) != len(ordinary.announcement()[0].Body) {
		t.Errorf("a link exchange announces %v, want the Vendor ID of its question alone, as long as that of any other session", got)
	}
}

// linkEntryReads says what an entry of a link address has to hold, apart from its decoder
func linkEntryReads(entry []byte) bool {
	return entry[0] == seenIPv4 && mapped(entry[1:17]) && entry[17]|entry[18] != 0 || entry[0] == seenIPv6 && !mapped(entry[1:17]) && entry[17]|entry[18] != 0
}

// linkQuestionReads and linkAnswerReads do the same for the two notifies
func linkQuestionReads(data []byte) bool {
	n := len(data) / 19
	if len(data)%19 != 0 || n < 1 || n > 4 {
		return false
	}
	for i := range n {
		if !linkEntryReads(data[19*i:][:19]) {
			return false
		}
	}
	return true
}

func linkAnswerReads(data []byte) bool {
	if len(data) == 1 {
		return data[0] >= 1 && data[0] <= 4
	}
	return len(data) == 87 && data[0] == 0 && linkEntryReads(data[1:20]) && linkEntryReads(data[20:39]) && data[1] == data[20]
}

// checkLinkForms has both decoders take data where it reads and refuse it otherwise, and what they take encodes to the same octets
func checkLinkForms(t *testing.T, data []byte) {
	t.Helper()
	listed, err := decodeLinkQuestion(data)
	if want := linkQuestionReads(data); (err == nil) != want {
		t.Fatalf("the question %x decodes to %v, %v, want it read %v", data, listed, err, want)
	}
	if err == nil && !bytes.Equal(encodeLinkQuestion(listed), data) {
		t.Fatalf("the question %x decodes to %v, which encodes to %x", data, listed, encodeLinkQuestion(listed))
	}
	answer, secret, err := decodeLinkAnswer(data)
	if want := linkAnswerReads(data); (err == nil) != want {
		t.Fatalf("the answer %x decodes to %v, %v, want it read %v", data, answer, err, want)
	}
	if err == nil && !bytes.Equal(encodeLinkAnswer(answer, secret), data) {
		t.Fatalf("the answer %x decodes to %v, which encodes to %x", data, answer, encodeLinkAnswer(answer, secret))
	}
	if err != nil && answer != (LinkAnswer{}) {
		t.Fatalf("the answer %x, which does not decode, leaves %v", data, answer)
	}
}

// linkForms are the forms that decode and those an entry, an octet or a value away
func linkForms(t testing.TB) map[string][]byte {
	pair := unhex(t, "00"+linkSecond+linkThird+linkSecret)
	changed := func(data []byte, at int, to byte) []byte {
		data = bytes.Clone(data)
		data[at] = to
		return data
	}
	entry := unhex(t, linkFirst)
	portless := changed(changed(entry, 17, 0), 18, 0)
	return map[string][]byte{
		"no octet": {}, "one entry": entry, "four entries": bytes.Repeat(entry, 4), "five entries": bytes.Repeat(entry, 5),
		"an octet short": entry[:18], "an octet over": append(bytes.Clone(entry), 0), "entry of an unknown kind": changed(entry, 0, 5),
		"entry of the other family's kind": changed(entry, 0, seenIPv4), "entry with port 0": portless, "second entry with port 0": slices.Concat(entry, portless),
		"pair": pair, "pair an octet short": pair[:86], "pair an octet over": append(bytes.Clone(pair), 0),
		"pair with port 0 at the asking end": changed(changed(pair, 18, 0), 19, 0), "pair with port 0 at the answering end": changed(changed(pair, 37, 0), 38, 0),
		"pair of two families": slices.Concat([]byte{0}, entry, pair[20:]), "pair of an unknown kind": changed(pair, 20, 5),
		"pair under a refusal's result": changed(pair, 0, 3), "result 0 alone": {0}, "result 1": {1}, "result 2": {2}, "result 3": {3}, "result 4": {4}, "result 5": {5}, "result 255": {255},
		"refusal an octet over": {4, 0},
	}
}

func TestLinkAddressDecodersTakeNoOtherForm(t *testing.T) {
	taken := 0
	for name, data := range linkForms(t) {
		t.Run(name, func(t *testing.T) { checkLinkForms(t, data) })
		if linkQuestionReads(data) || linkAnswerReads(data) {
			taken++
		}
	}
	// two questions, one pair and four refusals
	if taken != 7 {
		t.Errorf("%d of the forms read, want 7", taken)
	}
}

func FuzzLinkAddressDecoders(f *testing.F) {
	for _, data := range linkForms(f) {
		f.Add(data)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) <= 2048 {
			checkLinkForms(t, data)
		}
	})
}

// both ends hold the pair and one key after the question, a secret of its own for each exchange, and a refusal tells no address and no key
func TestLinkQuestionDrawsItsAnswer(t *testing.T) {
	keys := map[TagKey]bool{}
	for name, want := range map[string]LinkAnswer{
		"pair": {Asker: linkListed[1], Answerer: linkChosen}, "another pair": {Asker: linkListed[1], Answerer: linkChosen},
		"none shared": {Result: LinkNoneShared}, "configured session": {Result: LinkConfiguredSession}, "busy": {Result: LinkBusy}, "refused": {Result: LinkRefused},
	} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			e := linkExchangeIn(t, newLinkMesh(t), func(LinkQuestion) LinkAnswer { return want }, asAsker, asAnswerer)
			got, key, err := e.asker.AskLink(t.Context(), linkListed)
			if err != nil || got != want {
				t.Fatalf("the question drew %v, %v, want %v", got, err, want)
			}
			from := netip.AddrPortFrom(linkNear, transport.OverlayPort)
			if len(e.questions) != 1 || e.questions[0].From != from || !slices.Equal(e.questions[0].Listed, linkListed) {
				t.Fatalf("the answering end was asked %v, want %v from %s", e.questions, linkListed, from)
			}
			told := e.questions[0].Key
			if want.Result != LinkPair {
				told = TagKey{}
			}
			if key != told {
				t.Errorf("the asking end holds another key than it was told")
			}
			if want.Result == LinkPair && (key.prf != e.answerer.current.suite.PRFID || key.secret == [tagSecretLen]byte{} || keys[key]) {
				t.Errorf("the key is of PRF %d, and drawn before or not at all", key.prf)
			}
			keys[key] = true
		}))
	}
}

// an answer that names an address the asking end did not list, comes twice or not at all, or reports an error starts nothing
func TestAskingEndRefusesAnyOtherAnswer(t *testing.T) {
	pair := RawPayload{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_LINK_ANSWER, Data: unhex(t, "00"+linkSecond+linkThird+linkSecret)})}
	withSPI := RawPayload{Type: PayloadN, Body: EncodeNotify(Notify{Protocol: ProtoESP, SPI: []byte{1, 2, 3, 4}, Type: N_LINK_ANSWER, Data: unhex(t, "00"+linkSecond+linkThird+linkSecret)})}
	for name, test := range map[string]struct {
		inner []RawPayload
		asked []netip.AddrPort
		reads bool
	}{
		"pair":                         {[]RawPayload{pair}, linkListed, true},
		"pair beside COOKIE2":          {[]RawPayload{cookie2(make([]byte, 16)), pair}, linkListed, true},
		"address not listed":           {[]RawPayload{pair}, linkListed[:1], false},
		"port not listed":              {[]RawPayload{pair}, []netip.AddrPort{netip.AddrPortFrom(linkListed[1].Addr(), 13233)}, false},
		"twice":                        {[]RawPayload{pair, pair}, linkListed, false},
		"with an SPI":                  {[]RawPayload{withSPI}, linkListed, false},
		"empty":                        {nil, linkListed, false},
		"beside an error notification": {[]RawPayload{pair, {Type: PayloadN, Body: EncodeNotify(Notify{Type: N_TEMPORARY_FAILURE})}}, linkListed, false},
	} {
		answer, _, err := readLinkAnswer(test.inner, test.asked)
		if (err == nil) != test.reads || !test.reads && answer != (LinkAnswer{}) {
			t.Errorf("%s: the answer reads as %v, %v, want it read %v", name, answer, err, test.reads)
		}
	}
}

// no question goes to a peer that did not announce it, whichever kind of session either end takes the other for, and each such session is as it was
func TestPeerThatDidNotAnnounceIsAskedNothing(t *testing.T) {
	for name, exchange := range map[string]struct{ asks, answers bool }{
		"ordinary responder": {true, false}, "ordinary dial": {false, true}, "ordinary session": {false, false},
	} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			e := linkExchangeIn(t, newLinkMesh(t), nil, func(cfg *PeerConfig) { cfg.LinkExchange = exchange.asks }, func(cfg *ResponderConfig) { cfg.LinkExchange = exchange.answers })
			if _, _, err := e.asker.AskLink(t.Context(), linkListed); !errors.Is(err, errLinkUnannounced) {
				t.Errorf("the question ended with %v, want %v", err, errLinkUnannounced)
			}
			synctest.Wait()
			if sent := e.answered(INFORMATIONAL); len(sent) != 0 {
				t.Errorf("the peer answered %v, want no request", sent)
			}
			for end, run := range map[string]<-chan error{"asking": e.askerEnds, "answering": e.answererEnds} {
				if len(run) != 0 {
					t.Errorf("the %s end's session ended with %v", end, <-run)
				}
			}
		}))
	}
}

// scriptedLink is a link exchange with a scripted initiator that announced extra and the session it led to, whose answer pairs the first two entries
func scriptedLink(t *testing.T, m *mesh, linked bool, extra ...RawPayload) (s *scripted, session *Session, ended <-chan error, questions *[]LinkQuestion) {
	t.Helper()
	h := serveMesh(t, m, func(cfg *ResponderConfig) { cfg.LinkExchange = linked })
	s, refused := openScriptedOn(t, h, m.mux(linkNear, linkFar), ikeOffer(), []RawPayload{fragmentationSupported}, false)
	if s == nil {
		t.Fatalf("the responder refused the offer with notify %d", refused)
	}
	s.send(IKE_AUTH, 1, append(s.authPayloads(s.model.signed(s.message1, s.model.nr, s.model.keys[3], scriptedIDi, 1)), extra...))
	s.receive()
	session, questions = s.accepted(1, 0), new([]LinkQuestion)
	if linked {
		session.AnswerLink(func(q LinkQuestion) LinkAnswer {
			*questions = append(*questions, q)
			return pairedWithSecond(q)
		})
	}
	ended = runSession(t, session)
	synctest.Wait()
	return s, session, ended, questions
}

var linkVendorPayload = RawPayload{Type: PayloadV, Body: []byte("ranet3.com link address")}

func linkQuestionOf(data []byte) RawPayload {
	return RawPayload{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_LINK_QUESTION, Data: data})}
}

// a link exchange answers one question, whatever repeats it and whatever liveness checks go beside it, and any other request ends it at once
// RFC 7296 section 3.10.1 has an unknown error type in a request ignored, and RFC 9370 section 2.2.4 an IKE_FOLLOWUP_KE without state answered with STATE_NOT_FOUND, which ends nothing
func TestLinkExchangeTakesOneQuestionAndNoOtherRequest(t *testing.T) {
	question := linkQuestionOf(unhex(t, linkFirst+linkSecond))
	errorNotify := RawPayload{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_TEMPORARY_FAILURE})}
	espDelete := RawPayload{Type: PayloadD, Body: EncodeDelete(Delete{Protocol: ProtoESP, SPIs: [][]byte{{0, 0, 0, 9}}})}
	noState := []RawPayload{{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_STATE_NOT_FOUND})}}
	key, err := generateKEM(ML_KEM_768)
	if err != nil {
		t.Fatal(err)
	}
	followup := []RawPayload{{Type: PayloadKE, Body: EncodeKE(ML_KEM_768, key.PublicBytes())}, {Type: PayloadN, Body: EncodeNotify(Notify{Type: N_ADDITIONAL_KEY_EXCHANGE, Data: []byte("link")})}}
	for name, test := range map[string]struct {
		exchange ExchangeType
		inner    []RawPayload
		ends     bool
	}{
		"empty liveness check":        {INFORMATIONAL, nil, false},
		"liveness check with COOKIE2": {INFORMATIONAL, []RawPayload{cookie2(make([]byte, 16))}, false},
		"unknown status notify":       {INFORMATIONAL, []RawPayload{{Type: PayloadN, Body: EncodeNotify(Notify{Type: 49999})}}, false},
		"question for this end's NAT": {INFORMATIONAL, []RawPayload{seenNotify(nil)}, false},
		"Vendor ID":                   {INFORMATIONAL, []RawPayload{linkVendorPayload}, false},
		"second question":             {INFORMATIONAL, []RawPayload{question}, true},
		"error notify":                {INFORMATIONAL, []RawPayload{errorNotify}, false},
		"unknown error notify":        {INFORMATIONAL, []RawPayload{{Type: PayloadN, Body: EncodeNotify(Notify{Type: 9999})}}, false},
		"notify that does not decode": {INFORMATIONAL, []RawPayload{{Type: PayloadN, Body: []byte{0, 4, 0xc0, 1}}}, true},
		"Delete of a Child SA":        {INFORMATIONAL, []RawPayload{espDelete}, true},
		"configuration request":       {INFORMATIONAL, []RawPayload{{Type: PayloadCP, Body: []byte{1, 0, 0, 0}}}, true},
		"CREATE_CHILD_SA":             {CREATE_CHILD_SA, []RawPayload{{Type: PayloadNonce, Body: make([]byte, 32)}}, true},
		"IKE_FOLLOWUP_KE":             {IKE_FOLLOWUP_KE, followup, false},
		"empty IKE_FOLLOWUP_KE":       {IKE_FOLLOWUP_KE, nil, false},
	} {
		for _, asked := range []bool{false, true} {
			if !asked && name == "second question" {
				continue
			}
			t.Run(name+map[bool]string{true: " after the question", false: " before the question"}[asked], bubble.Run(func(t *testing.T) {
				s, _, ended, questions := scriptedLink(t, newLinkMesh(t), true, linkVendorPayload)
				mid := uint32(2)
				if asked {
					s.send(INFORMATIONAL, mid, []RawPayload{question})
					_, first, _ := s.receive()
					if err := s.mux.SendIKE(s.sent[0]); err != nil {
						t.Fatal(err)
					}
					_, again, _ := s.receive()
					if len(first) != 1 || len(again) != 1 || !bytes.Equal(first[0].Body, again[0].Body) || len(*questions) != 1 {
						t.Fatalf("the question and its repeat drew %v and %v and reached the end's callback %d times, want one answer twice", first, again, len(*questions))
					}
					mid++
				}
				if test.exchange == IKE_FOLLOWUP_KE {
					// the key is larger than the mesh carries whole
					s.cut = 1000
				}
				s.send(test.exchange, mid, test.inner)
				_, answer, _ := s.receive()
				synctest.Wait()
				if fatal := notified(answer, N_INVALID_SYNTAX, nil); fatal != test.ends {
					t.Errorf("the request drew %v, want INVALID_SYNTAX %v", answer, test.ends)
				}
				if !test.ends {
					want := copiedCookies(test.inner)
					if test.exchange == IKE_FOLLOWUP_KE {
						want = noState
					}
					if !samePayloads(answer, want) || len(ended) != 0 {
						t.Errorf("the request drew %v and ended %d sessions, want %v and none", answer, len(ended), want)
					}
					return
				}
				if err := endedWithin(t, ended, "answering"); !errors.Is(err, errLinkRequest) {
					t.Errorf("the session ended with %v, want %v", err, errLinkRequest)
				}
			}))
		}
	}
}

// a question beside an error notify, one this end does not know among them, draws the pair as it does alone
func TestErrorNotifyBesideAQuestionIsIgnored(t *testing.T) {
	for _, kind := range []NotifyType{9999, N_TEMPORARY_FAILURE} {
		t.Run(fmt.Sprint(kind), bubble.Run(func(t *testing.T) {
			s, _, ended, questions := scriptedLink(t, newLinkMesh(t), true, linkVendorPayload)
			s.send(INFORMATIONAL, 2, []RawPayload{{Type: PayloadN, Body: EncodeNotify(Notify{Type: kind})}, linkQuestionOf(unhex(t, linkFirst+linkSecond))})
			_, answer, _ := s.receive()
			if data, found, err := linkNotify(answer, N_LINK_ANSWER); err != nil || !found || data[0] != byte(LinkPair) || len(answer) != 1 {
				t.Errorf("the question drew %v, want a pair", answer)
			}
			if synctest.Wait(); len(ended) != 0 || len(*questions) != 1 {
				t.Errorf("the exchange ended %d times after %d questions, want it to go on after one", len(ended), len(*questions))
			}
		}))
	}
}

// the announcement of a link exchange says nothing of address observations, which have a Vendor ID of their own, so neither end asks for one
func TestLinkAnnouncementIsNoneOfObservations(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m := newLinkMesh(t)
		e := linkExchangeIn(t, m, pairedWithSecond, asAsker, asAnswerer)
		for end, s := range map[string]*Session{"asking": e.asker, "answering": e.answerer} {
			if ask := s.AskSeen(t.Context()); ask.NotAsked != SeenUnannounced || s.Announced() {
				t.Errorf("the %s end asked for an observation or not for %q and holds one announced %v, want %q and false", end, ask.NotAsked, s.Announced(), SeenUnannounced)
			}
		}
		synctest.Wait()
		m.within(func() {
			if slices.ContainsFunc(slices.Concat(m.asked, m.sent), func(c crossing) bool { return c.exchange == INFORMATIONAL }) {
				t.Errorf("the two ends sent %v and %v, want no question", m.asked, m.sent)
			}
		})
	})(t)
}

// an exchange whose Child SA the answering end refused has its time as well, so its Delete goes once more where the first is lost, and the answer to that one ends it
func TestLinkExchangeWithoutItsChildSAIsDeleted(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m, refused, lost := newLinkMesh(t), &recorder{}, false
		h := serveMesh(t, m, func(cfg *ResponderConfig) { cfg.LinkExchange = true }, refused.record)
		m.setRule(func(c crossing) error {
			if c.from == linkFar && !c.answer && !lost {
				lost = true
				return errLost
			}
			return nil
		})
		mux, began := m.mux(linkNear, linkFar), time.Now()
		held, _ := dialRefusedChild(t, h, mux)
		if header, inner, _ := responderMessage(t, mux, held); header.ExchangeType != IKE_AUTH || findType(inner, PayloadAUTH) == nil || findType(inner, PayloadSA) != nil {
			t.Fatalf("the responder first sent exchange %d carrying %v, want its IKE_AUTH answer without a Child SA", header.ExchangeType, inner)
		}
		header, inner, _ := responderMessage(t, mux, held)
		wantIKEDelete(t, header, inner)
		if waited := time.Since(began); waited != requestTimeout {
			t.Errorf("the Delete came after %s, want it once more after %s", waited, requestTimeout)
		}
		response, err := EncryptMessage(held.suite, held.skei, Header{SPIInitiator: held.spiI, SPIResponder: held.spiR,
			ExchangeType: INFORMATIONAL, Flags: FlagResponse | FlagInitiator, MessageID: 0}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := mux.SendIKE(response); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		h.responder.mu.Lock()
		defer h.responder.mu.Unlock()
		if ends := recordedKind(refused, "ike.handshake.failed"); ends != 1 || h.responder.halfOpen != 0 {
			t.Errorf("the handshake ended %d times and holds %d places, want once and none", ends, h.responder.halfOpen)
		}
	})(t)
}

// a question that does not decode draws one refusal, which names no reason, and ends the exchange, so its repeat draws nothing
func TestQuestionThatDoesNotDecodeDrawsOneRefusal(t *testing.T) {
	question := linkQuestionOf(unhex(t, linkFirst))
	withSPI := RawPayload{Type: PayloadN, Body: EncodeNotify(Notify{Protocol: ProtoESP, SPI: []byte{1, 2, 3, 4}, Type: N_LINK_QUESTION, Data: unhex(t, linkFirst)})}
	for name, inner := range map[string][]RawPayload{
		"no entry": {linkQuestionOf(nil)}, "five entries": {linkQuestionOf(unhex(t, strings.Repeat(linkFirst, 5)))},
		"port 0":                 {linkQuestionOf(unhex(t, linkFirst[:34]+"0000"))},
		"two questions at once":  {question, question},
		"SPI":                    {withSPI},
		"no entry, with COOKIE2": {linkQuestionOf(nil), cookie2(make([]byte, 16))},
	} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			s, _, ended, questions := scriptedLink(t, newLinkMesh(t), true, linkVendorPayload)
			s.send(INFORMATIONAL, 2, inner)
			_, answer, _ := s.receive()
			if len(answer) != 1+len(copiedCookies(inner)) || !notified(answer[:1], N_LINK_ANSWER, []byte{byte(LinkRefused)}) || len(*questions) != 0 {
				t.Errorf("the question drew %v and reached the end's callback %d times, want refused alone", answer, len(*questions))
			}
			synctest.Wait()
			if len(ended) != 1 {
				t.Fatal("the exchange goes on")
			}
			if err := s.mux.SendIKE(s.sent[0]); err != nil {
				t.Fatal(err)
			}
			if !s.silent() {
				t.Error("the repeat drew an answer")
			}
		}))
	}
}

// the question's type means nothing on an ordinary session, nor from an initiator that did not announce it, and draws the empty answer of a liveness check
func TestQuestionFromAPeerThatDidNotAnnounceItMeansNothing(t *testing.T) {
	for name, test := range map[string]struct {
		linked bool
		vendor RawPayload
	}{
		"ordinary session":        {false, linkVendorPayload},
		"exchange, not announced": {true, vendorPayload},
	} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			s, _, ended, questions := scriptedLink(t, newLinkMesh(t), test.linked, test.vendor)
			s.send(INFORMATIONAL, 2, []RawPayload{linkQuestionOf(unhex(t, linkFirst+linkSecond))})
			if _, answer, _ := s.receive(); len(answer) != 0 || len(*questions) != 0 || len(ended) != 0 {
				t.Errorf("the question drew %v, reached the callback %d times and ended %d sessions, want an empty answer and nothing else", answer, len(*questions), len(ended))
			}
		}))
	}
}

// the end that asks takes no question itself
func TestAskingEndAnswersNoQuestion(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		e := linkExchangeIn(t, newLinkMesh(t), pairedWithSecond, asAsker, asAnswerer)
		if _, _, err := e.answerer.AskLink(t.Context(), linkListed); !errors.Is(err, errAnsweredInvalidSyntax) {
			t.Errorf("the question ended with %v, want %v", err, errAnsweredInvalidSyntax)
		}
		if err := endedWithin(t, e.askerEnds, "asking"); !errors.Is(err, errLinkRequest) {
			t.Errorf("the asking end's session ended with %v, want %v", err, errLinkRequest)
		}
	})(t)
}

// a question that comes from another address of the peer's is answered there with that address named, and neither it nor a liveness check moves the exchange or has it look for the peer elsewhere
func TestLinkExchangeFollowsItsPeerNowhere(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		away := netip.MustParseAddr("192.0.2.3")
		m := newMesh(t, []netip.Addr{linkNear, away}, []netip.Addr{linkFar})
		s, session, _, questions := scriptedLink(t, m, true, linkVendorPayload)
		stored := session.Mux().Endpoint()
		s.to = m.mux(away, linkFar).Endpoint()
		m.answered(IKE_AUTH)
		s.send(INFORMATIONAL, 2, nil)
		s.send(INFORMATIONAL, 3, []RawPayload{linkQuestionOf(unhex(t, linkFirst+linkSecond))})
		time.Sleep(defaultDPDInterval / 2)
		synctest.Wait()
		sent := m.answered(INFORMATIONAL)
		if len(sent) != 2 || slices.ContainsFunc(sent, func(c crossing) bool { return !c.answer || c.to != away }) {
			t.Errorf("the exchange sent %v, want two answers to %s", sent, away)
		}
		if len(*questions) != 1 || (*questions)[0].From.Addr() != away {
			t.Errorf("the questions are %v, want one from %s", *questions, away)
		}
		if got := session.Mux().Endpoint(); !transport.SamePeer(got, stored) {
			t.Errorf("the exchange moved to %s, want %s", got, stored)
		}
	})(t)
}

// an exchange outlasts a dial of 12 seconds with its liveness checks, runs no rekey whatever timing its configuration has, and either end deletes it 20 seconds after IKE_AUTH, however late Run began
func TestLinkExchangeRunsNoRekeyAndEndsInTime(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m := newLinkMesh(t)
		var exchanges []ExchangeType
		m.setRule(func(c crossing) error {
			if !c.answer && c.exchange != IKE_SA_INIT && c.exchange != IKE_AUTH {
				exchanges = append(exchanges, c.exchange)
			}
			return nil
		})
		timing := RekeyTiming{ChildRekeyInterval: minRekeyLifetime + time.Second, IKERekeyInterval: minRekeyLifetime + time.Second, RekeyMargin: minRekeyMargin}
		began := time.Now()
		e := linkExchangeIn(t, m, pairedWithSecond, func(cfg *PeerConfig) { cfg.RekeyTiming = timing }, func(cfg *ResponderConfig) { cfg.RekeyTiming = timing })
		time.Sleep(3 * time.Second)
		if _, _, err := e.asker.AskLink(t.Context(), linkListed); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Until(began.Add(linkLifetime - time.Millisecond)))
		synctest.Wait()
		if len(e.askerEnds)+len(e.answererEnds) != 0 {
			t.Fatal("the exchange ended ahead of its time")
		}
		m.within(func() {
			if len(exchanges) < 2 || slices.ContainsFunc(exchanges, func(x ExchangeType) bool { return x != INFORMATIONAL }) {
				t.Errorf("the requests after IKE_AUTH are %v, want the question and a liveness check at least and nothing but INFORMATIONAL", exchanges)
			}
		})
		time.Sleep(time.Millisecond)
		synctest.Wait()
		if len(e.askerEnds) != 1 || len(e.answererEnds) != 1 {
			t.Error("the exchange goes on past its time")
		}
	})(t)
}

// an exchange whose Run begins late keeps the time its IKE_AUTH set, and one whose peer went silent is over by 22 seconds, its question unanswered
func TestLinkExchangeIsOverThoughNobodyAnswers(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m := newLinkMesh(t)
		h := serveMesh(t, m, func(cfg *ResponderConfig) { cfg.LinkExchange = true })
		cfg := m.peerConfig(h, linkNear, linkFar)
		cfg.LinkExchange = true
		asker, err := InitiateContext(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		answerer := <-h.sessions
		began := time.Now()
		m.setRule(func(crossing) error { return errLost })
		time.Sleep(7 * time.Second)
		asks, answers := runSession(t, asker), runSession(t, answerer)
		unanswered := make(chan error, 1)
		go func() {
			_, _, err := asker.AskLink(t.Context(), linkListed)
			unanswered <- err
		}()
		time.Sleep(time.Until(began.Add(linkLifetime + linkCloseWait - time.Millisecond)))
		synctest.Wait()
		if len(asks)+len(answers) != 0 {
			t.Error("an end closed the exchange before the wait for its Delete was over")
		}
		time.Sleep(time.Millisecond)
		synctest.Wait()
		if len(asks) != 1 || len(answers) != 1 || len(unanswered) != 1 {
			t.Fatal("the exchange goes on past 22 seconds")
		}
		for end, err := range map[string]error{"asking": <-asks, "answering": <-answers} {
			if !errors.Is(err, errLinkOver) {
				t.Errorf("the %s end's session ended with %v, want %v", end, err, errLinkOver)
			}
		}
		if err := <-unanswered; err == nil {
			t.Error("the question drew an answer")
		}
	})(t)
}

// a question its caller gives up ends the exchange at once
func TestQuestionCutShortEndsTheExchange(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m := newLinkMesh(t)
		e := linkExchangeIn(t, m, pairedWithSecond, asAsker, asAnswerer)
		m.setRule(func(crossing) error { return errLost })
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		began := time.Now()
		if _, _, err := e.asker.AskLink(ctx, linkListed); !errors.Is(err, context.DeadlineExceeded) || time.Since(began) != 5*time.Second {
			t.Errorf("the question ended with %v after %s, want its deadline", err, time.Since(began))
		}
		synctest.Wait()
		if len(e.askerEnds) != 1 {
			t.Error("the session goes on")
		}
	})(t)
}

// a list the exchange's SAs fall out of deletes it, where an ordinary session would rekey
func TestLinkExchangeEndsAtListsThatRefuseIt(t *testing.T) {
	other := []Transform{{Type: TransEncr, ID: ENCR_CHACHA20_POLY1305}}
	for name, change := range map[string]func(*Suites){
		"IKE cipher":      func(s *Suites) { s.ikeCipher = other },
		"Child SA cipher": func(s *Suites) { s.espCipher = other },
	} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			lists := classicalLists
			var requests []ExchangeType
			m := newLinkMesh(t)
			e := linkExchangeIn(t, m, pairedWithSecond, func(cfg *PeerConfig) { cfg.Suites = func() Suites { return lists } }, asAnswerer)
			m.setRule(func(c crossing) error {
				if !c.answer {
					requests = append(requests, c.exchange)
				}
				return nil
			})
			change(&lists)
			e.asker.SuitesChanged()
			synctest.Wait()
			if err := endedWithin(t, e.askerEnds, "asking"); !errors.Is(err, errLinkLists) {
				t.Errorf("the session ended with %v, want %v", err, errLinkLists)
			}
			if !slices.Equal(requests, []ExchangeType{INFORMATIONAL}) {
				t.Errorf("the session sent the requests %v, want its Delete", requests)
			}
		}))
	}
}

// the question or its answer lost once costs one wait, reaches the answering end's callback once and brings the pair of the kept answer
func TestLostQuestionOrAnswerCostsTimeAlone(t *testing.T) {
	for name, answer := range map[string]bool{"question": false, "answer": true} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			m, lost := newLinkMesh(t), false
			e := linkExchangeIn(t, m, pairedWithSecond, asAsker, asAnswerer)
			m.setRule(func(c crossing) error {
				if c.answer == answer && !lost {
					lost = true
					return errLost
				}
				return nil
			})
			began := time.Now()
			got, key, err := e.asker.AskLink(t.Context(), linkListed)
			if err != nil || got.Answerer != linkChosen || time.Since(began) != requestTimeout {
				t.Fatalf("the question drew %v, %v after %s, want the pair after %s", got, err, time.Since(began), requestTimeout)
			}
			if len(e.questions) != 1 || e.questions[0].Key != key {
				t.Errorf("the question reached the answering end %d times, want once and with the key both hold", len(e.questions))
			}
		}))
	}
}

// a list no peer takes sends nothing
func TestQuestionWithoutAListIsNotSent(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		e := linkExchangeIn(t, newLinkMesh(t), pairedWithSecond, asAsker, asAnswerer)
		for _, listed := range [][]netip.AddrPort{nil, slices.Repeat(linkListed, 3), {netip.AddrPortFrom(linkFar, 0)}} {
			if _, _, err := e.asker.AskLink(t.Context(), listed); err == nil {
				t.Errorf("the question of %v drew an answer", listed)
			}
		}
		if len(e.questions) != 0 || len(e.answered(INFORMATIONAL)) != 0 {
			t.Error("a list no peer takes reached the answering end")
		}
	})(t)
}

// mapped reports whether the 16 octets of an entry's address are an IPv4 address in RFC 4291 section 2.5.5.2's mapped form
func mapped(address []byte) bool {
	return bytes.Equal(address[:12], []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff})
}
