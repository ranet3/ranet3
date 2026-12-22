// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/trust"
)

func TestResponderRejectsBadAuthFromAlternateSource(t *testing.T) {
	refused := &recorder{}
	h := childRefusedHarness(t, refused.record)
	halfOpens := make(chan *Session, 1)
	h.responder.createdHalfOpen = func(s *Session, _ *IKEKeys) {
		halfOpens <- s
	}

	original := childRefusedMux(t, h)
	held, message1, nr := initHalfOpen(t, original, nil)
	var halfOpen *Session
	select {
	case halfOpen = <-halfOpens:
	case <-time.After(answerBudget):
		t.Fatal("responder did not create its half-open session")
	}
	originalEndpoint := halfOpen.Mux().Endpoint()

	moved, err := listenHub(t).NewMux(net.ParseIP("127.0.0.1"), h.remotePort)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { moved.Close() })
	if err := moved.RegisterIKE(held.spiI); err != nil {
		t.Fatal(err)
	}
	if originalEndpoint.AddrPort().Port() == uint16(moved.LocalAddr().(*net.UDPAddr).Port) {
		t.Fatal("alternate source reused the original source port")
	}

	_, badKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	header := Header{SPIInitiator: held.spiI, SPIResponder: held.spiR, ExchangeType: IKE_AUTH, Flags: FlagInitiator, MessageID: 1}
	payloads := ikeAuthPayloads(badKey, held, message1, nr, espProposal([]byte{0, 0, 0, 9}), "testorg/client:2", "testorg/server:1")
	request, err := EncryptMessage(held.suite, held.skei, header, nil, payloads)
	if err != nil {
		t.Fatal(err)
	}
	if err := moved.SendIKE(request); err != nil {
		t.Fatal(err)
	}

	answer, inner, _ := responderMessage(t, moved, held)
	if answer.ExchangeType != IKE_AUTH || !answer.IsResponse() || answer.MessageID != 1 || !notified(inner, N_AUTHENTICATION_FAILED, nil) {
		t.Fatalf("the alternate-source IKE_AUTH drew exchange %d response %v at Message ID %d carrying %v, want AUTHENTICATION_FAILED at 1",
			answer.ExchangeType, answer.IsResponse(), answer.MessageID, inner)
	}
	awaitHandshakeEnd(t, h, refused, held.spiI)
	if !halfOpen.Mux().IsClosed() {
		t.Error("the responder kept the refused session mux open")
	}
	select {
	case session := <-h.sessions:
		_ = session.Mux().Close()
		t.Fatal("the responder exposed a session after refusing AUTH")
	default:
	}
}

// RFC 7296 section 2.11: "It MUST specify the address and port at which the request was received as the source address and port in the response."
// an IKE_SA_INIT reaches one address of a responder whose mux keeps it, and the IKE_AUTH another
// each answer to that IKE_AUTH leaves from the address the request reached, and what the responder sends on its own from the one its mux keeps
func TestAnswerToIKEAuthLeavesFromTheAddressItReached(t *testing.T) {
	near, dialed, reached := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.3")
	for _, test := range []struct {
		name   string
		spoil  func(s *scripted, request []RawPayload)
		notify NotifyType
	}{
		{"accepted", func(*scripted, []RawPayload) {}, 0},
		{"AUTH refused", func(s *scripted, request []RawPayload) {
			findType(request, PayloadAUTH).Body = testBuildAuth(s.h.private, []byte("other octets"))
		}, N_AUTHENTICATION_FAILED},
		{"Child SA refused", func(_ *scripted, request []RawPayload) {
			child := espProposal([]byte{0, 0, 0, 9})
			child.Transforms = append(child.Transforms, Transform{Type: TransDH, ID: DH_ECP_256})
			findType(request, PayloadSA).Body = EncodeSA([]Proposal{child})
		}, N_NO_PROPOSAL_CHOSEN},
	} {
		t.Run(test.name, bubble.Run(func(t *testing.T) {
			m := newMesh(t, []netip.Addr{near}, []netip.Addr{dialed, reached})
			h := newConfiguredResponderHarness(t, map[identity.Identity]Family{identity.MustParse("testorg/server:1"): IPv4}, nil,
				func(cfg *ResponderConfig) { cfg.Hub = m.far.Hub })
			s, refused := openScriptedOn(t, h, m.mux(near, dialed), ikeOffer(), nil, false)
			if s == nil {
				t.Fatalf("the responder refused the offer with notify %d", refused)
			}
			s.to = m.mux(near, reached).Endpoint()
			request := s.authPayloads(s.model.signed(s.message1, s.model.nr, s.model.keys[3], scriptedIDi, 1))
			test.spoil(s, request)
			s.send(IKE_AUTH, 1, request)
			header, answer, _ := s.receive()
			_, found := findNotify(answer, test.notify)
			if header.ExchangeType != IKE_AUTH || found != (test.notify != 0) {
				t.Fatalf("the IKE_AUTH drew exchange %d carrying payload types %v, want notify %d", header.ExchangeType, payloadTypes(answer), test.notify)
			}
			if test.notify == 0 {
				s.accepted(1, 0)
			}
			if test.notify == N_NO_PROPOSAL_CHOSEN {
				if header, _, _ := s.receive(); header.ExchangeType != INFORMATIONAL {
					t.Fatalf("exchange %d followed the refused Child SA, want the Delete of the IKE SA", header.ExchangeType)
				}
				if got := m.answered(INFORMATIONAL)[0].from; got != dialed {
					t.Errorf("the Delete left from %s, want %s", got, dialed)
				}
			}
			for exchange, want := range map[ExchangeType]netip.Addr{IKE_SA_INIT: dialed, IKE_AUTH: reached} {
				if got := m.answered(exchange); len(got) != 1 || got[0].from != want {
					t.Errorf("the answer to %s that reached %s left as %v", exchangeName(exchange), want, got)
				}
			}
		}))
	}
}

// a responder whose mux keeps an IPv6 address takes the rest of the handshake at an IPv4 address of its own, in fragments that fit a path of 576 octets
// each answer fits that path too, though the one its mux keeps carries 1280 octets
// RFC 7383 section 2.5.1: "The responder in the exchange may use the maximum size of the received IKE Fragment message IP datagrams as a threshold when constructing a fragmented response."
func TestAnswerAheadOfTheSessionFitsThePathOfTheOtherFamily(t *testing.T) {
	bubble.Run(testAnswerAheadOfTheSessionFitsThePathOfTheOtherFamily)(t)
}

func testAnswerAheadOfTheSessionFitsThePathOfTheOtherFamily(t *testing.T) {
	near6, far6 := netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2")
	near4, far4 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	m := newMesh(t, []netip.Addr{near6, near4}, []netip.Addr{far6, far4})
	signer := fixedKey(t, trust.MLDSA44, 1)
	h := newConfiguredResponderHarness(t, map[identity.Identity]Family{identity.MustParse("testorg/server:1"): IPv4}, nil, func(cfg *ResponderConfig) {
		cfg.Hub, cfg.LocalPrivateKeys = m.far.Hub, []trust.DeviceSigner{signer}
		cfg.Trust = enrolledToo{cfg.Trust, signer.Public()}
	})
	h.lists.Store(&Suites{kex: []kexEntry{entry1024}, sig: []trust.DeviceAlgorithm{trust.MLDSA44, trust.Ed25519}})
	s, refused := openScriptedOn(t, h, m.mux(near6, far6), ikeOffer(addkeOf(TransADDKE1, ML_KEM_1024)), []RawPayload{fragmentationSupported}, true)
	if s == nil {
		t.Fatalf("the responder refused the offer with notify %d", refused)
	}
	s.to, s.cut = m.mux(near4, far4).Endpoint(), 400
	s.intermediate(1, ML_KEM_1024)
	s.send(IKE_AUTH, 2, s.authPayloads(s.model.signed(s.message1, s.model.nr, s.model.keys[3], scriptedIDi, 2)))
	if _, answer, _ := s.receive(); findType(answer, PayloadSA) == nil {
		t.Fatalf("the IKE_AUTH drew payload types %v, want a Child SA", payloadTypes(answer))
	}
	s.accepted(2, ML_KEM_1024)
	for _, exchange := range []ExchangeType{IKE_INTERMEDIATE, IKE_AUTH} {
		answer := m.answered(exchange)
		if len(answer) < 2 || slices.ContainsFunc(answer, func(c crossing) bool { return c.from != far4 || c.size > 576 }) {
			t.Errorf("the answer to %s went as %v, want fragments from %s of at most 576 octets", exchangeName(exchange), answer, far4)
		}
	}
}

// enrolledToo is a trust whose every record holds one key more
type enrolledToo struct {
	Trust
	key trust.DeviceVerifier
}

func (e enrolledToo) Keys(id identity.Identity) ([]trust.DeviceVerifier, Family, error) {
	keys, family, err := e.Trust.Keys(id)
	return append(slices.Clip(keys), e.key), family, err
}
