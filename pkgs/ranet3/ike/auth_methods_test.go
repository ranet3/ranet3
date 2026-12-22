// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"fmt"
	"log/slog"
	"maps"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/trust"
)

func TestAuthMethodsAnnouncementAndMalformedFallback(t *testing.T) {
	order := []trust.DeviceAlgorithm{trust.MLDSA87, trust.Ed25519, trust.MLDSA44, trust.MLDSA65}
	payload := authMethods(order)
	if got := announcedMethods([]RawPayload{payload}, false); !slices.Equal(got, order) {
		t.Fatalf("announced %v, want %v", got, order)
	}
	for _, tc := range []struct {
		name     string
		payloads []RawPayload
		want     []trust.DeviceAlgorithm
	}{
		{"missing", nil, nil},
		{"truncated", []RawPayload{{Type: PayloadN, Body: payload.Body[:len(payload.Body)-1]}}, nil},
		// RFC 7296 section 3.10 of the Protocol ID: "If the SPI field is empty, this field MUST be sent as zero and MUST be ignored on receipt."
		{"protocol without an SPI", []RawPayload{{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_SUPPORTED_AUTH_METHODS, Protocol: ProtoIKE, Data: payload.Body[4:]})}}, order},
		{"protocol with an SPI", []RawPayload{{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_SUPPORTED_AUTH_METHODS, Protocol: ProtoESP, SPI: []byte{0, 0, 0, 9}, Data: payload.Body[4:]})}}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := announcedMethods(tc.payloads, false); (got == nil) != (tc.want == nil) || !slices.Equal(got, tc.want) {
				t.Errorf("announced %v, want %v", got, tc.want)
			}
		})
	}
	if got := announcedMethods([]RawPayload{{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_SUPPORTED_AUTH_METHODS, Data: []byte{2, 99}})}}, false); got == nil || len(got) != 0 {
		t.Fatalf("unknown algorithm treated as absent: %v", got)
	}
}

// an IKE_SA_INIT answer goes whole and always announces, so the largest one a configuration that loads draws has to fit the IPv4 floor, the smaller of the two, with the tag of an attempt on the link as well
// it is taken over every kex entry, cipher and PRF a list holds, with all four algorithms in the sig list, and over an offer that holds each ADDKE type and the integrity transform NONE, since the answer takes one transform of every type offered
// RFC 9370 section 2.2.1: "On the other hand, if the initiator includes any ADDKE Transform Type in the proposal, the responder MUST select one of the algorithms proposed using this type."
func TestLargestSAInitAnswerFitsTheIPv4Floor(t *testing.T) {
	mux, err := listenHub(t).NewMux(net.IPv4(127, 0, 0, 1), 4500)
	if err != nil {
		t.Fatal(err)
	}
	defer mux.Close()
	var loaded Crypto
	for _, algorithm := range deviceAlgorithms {
		loaded.IKE.Sig = append(loaded.IKE.Sig, algorithmName(algorithm))
	}
	largest, of := 0, ""
	for _, group := range kexNames {
		dh, err := GenerateDH(group.transform.ID)
		if err != nil {
			t.Fatal(err)
		}
		entries := []string{group.name}
		for _, addition := range postQuantumNames {
			entries = append(entries, group.name+"+"+addition.name)
		}
		for _, entry := range entries {
			for _, cipher := range cipherNames {
				for _, prf := range prfNames {
					loaded.IKE.Kex, loaded.IKE.Cipher, loaded.IKE.PRF = []string{entry}, []string{cipher.name}, []string{prf.name}
					lists := suitesOf(t, loaded)
					offer := lists.ikeProposals(group.transform.ID)
					offered := append(offer[0].Transforms, Transform{Type: TransInteg, ID: INTEG_NONE})
					for kind := TransADDKE1; kind <= TransADDKE7; kind++ {
						if !slices.ContainsFunc(offered, func(transform Transform) bool { return transform.Type == kind }) {
							offered = append(offered, Transform{Type: kind})
						}
					}
					offer[0].Transforms = offered
					proposal, suite, err := selectIKEProposal(EncodeSA(offer), group.transform.ID, lists, true)
					if err != nil {
						t.Fatal(err)
					}
					if len(proposal.Transforms) != 4+7 {
						t.Fatalf("the answer to %s takes %d transforms, want one of each of the 11 types offered", entry, len(proposal.Transforms))
					}
					answer, err := new(Responder).buildSAInitResponse(1, 2, proposal, suite, dh, make([]byte, nonceLen), mux.Endpoint(), true, true, lists.Sig())
					if err != nil {
						t.Fatal(err)
					}
					if announced := announcedIn(t, answer); announced != authMethodsLen(deviceAlgorithms) {
						t.Fatalf("the answer to %s announces in %d octets, want %d", entry, announced, authMethodsLen(deviceAlgorithms))
					}
					answer = TagKey{prf: suite.PRFID}.tagged(answer, make([]byte, PRFOutputLen(suite.PRFID)))
					if len(answer) > largest {
						largest, of = len(answer), entry+" under "+cipher.name+" and "+prf.name
					}
				}
			}
		}
	}
	t.Logf("the largest answer is %d octets, to %s", largest, of)
	if floor := wireRoom(576); largest > floor {
		t.Errorf("the IKE_SA_INIT answer to %s is %d octets, and a datagram at the IPv4 floor carries %d", of, largest, floor)
	}
}

// kindRecorder keeps the attributes of each event of kind a Recorder was handed
type kindRecorder struct {
	kind string
	mu   sync.Mutex
	seen []map[string]string
}

func (k *kindRecorder) record(_, _ identity.Identity, kind string, attrs ...slog.Attr) {
	if kind != k.kind {
		return
	}
	seen := make(map[string]string, len(attrs))
	for _, attr := range attrs {
		seen[attr.Key] = attr.Value.String()
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.seen = append(k.seen, seen)
}

func (k *kindRecorder) events() []map[string]string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return slices.Clone(k.seen)
}

// certreq is a CERTREQ payload of one trust anchor, and certLinked announces mldsa65 linked to that anchor and then ed25519 linked to none
var (
	certreq    = RawPayload{Type: PayloadCERTREQ, Body: append([]byte{4}, make([]byte, 20)...)}
	certLinked = rfc9593Notify(0x10, 0x0e, 0x01, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
		0x0a, 0x0e, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70)
)

// signedUnder is the algorithm of the AUTH payload in payloads
func signedUnder(t *testing.T, payloads []RawPayload) string {
	t.Helper()
	auth := findType(payloads, PayloadAUTH)
	if auth == nil {
		t.Fatalf("the message carries payload types %v, want an AUTH", payloadTypes(payloads))
	}
	algorithm, _, err := authAlgorithm(auth.Body)
	if err != nil {
		t.Fatal(err)
	}
	return algorithmName(algorithm)
}

// a dial whose list puts mldsa65 first signs under ed25519 where the responder's CERTREQ ties its announcement of mldsa65 to a trust anchor, the CERTREQ of the IKE_SA_INIT answer holding for a list in IKE_INTERMEDIATE too, and under mldsa65 where the responder sent no CERTREQ
// RFC 9593 section 3.1: "If the initiator receives the empty SUPPORTED_AUTH_METHODS notification in the IKE_SA_INIT exchange, it means that the responder is going to send the list of the supported authentication methods in the IKE_INTERMEDIATE exchange."
// RFC 9593 section 3.1: "However, if for any reason the responder doesn't resend CERTREQ payload(s) in the IKE_INTERMEDIATE exchange, then the initiator MUST NOT abort negotiation."
func TestDialSkipsWhatTheRespondersCERTREQLinks(t *testing.T) {
	deferral := rfc9593Notify()
	for name, test := range map[string]struct {
		init, intermediate []RawPayload
		want               string
	}{
		"a list in IKE_SA_INIT, no CERTREQ":                             {[]RawPayload{certLinked}, nil, "mldsa65"},
		"a list in IKE_SA_INIT, CERTREQ beside it":                      {[]RawPayload{certreq, certLinked}, nil, "ed25519"},
		"a list in IKE_INTERMEDIATE, no CERTREQ":                        {[]RawPayload{deferral}, []RawPayload{certLinked}, "mldsa65"},
		"a list in IKE_INTERMEDIATE, CERTREQ beside it alone":           {[]RawPayload{deferral}, []RawPayload{certreq, certLinked}, "ed25519"},
		"a list in IKE_INTERMEDIATE, CERTREQ in the IKE_SA_INIT alone":  {[]RawPayload{certreq, deferral}, []RawPayload{certLinked}, "ed25519"},
		"a list in IKE_INTERMEDIATE, CERTREQ in IKE_SA_INIT and resent": {[]RawPayload{certreq, deferral}, []RawPayload{certreq, certLinked}, "ed25519"},
	} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			lists, transforms, mid := sigLists(false, trust.MLDSA65, trust.Ed25519), modelBase, uint32(1)
			if test.intermediate != nil {
				lists.kex, transforms, mid = []kexEntry{entry768}, slices.Concat(modelBase, addkeOf(TransADDKE1, ML_KEM_768)), 2
			}
			p := dialPlayedWith(t, lists, nil, func(cfg *PeerConfig) {
				cfg.LocalPrivateKeys = append(cfg.LocalPrivateKeys, fixedKey(t, trust.MLDSA65, 1))
				cfg.RemotePublicKeys = append(cfg.RemotePublicKeys, fixedKey(t, trust.MLDSA65, 2).Public())
				cfg.pathMTU = noPathMTU
			})
			p.fragments, p.extra = true, test.init
			p.answerSAInit(1, transforms, test.intermediate != nil)
			if test.intermediate != nil {
				p.answerIntermediate(1, ML_KEM_768, func(ciphertext []byte) []RawPayload {
					return append([]RawPayload{{Type: PayloadKE, Body: EncodeKE(ML_KEM_768, ciphertext)}}, test.intermediate...)
				})
			}
			inner, _ := p.open(IKE_AUTH, mid)
			if got := signedUnder(t, inner); got != test.want {
				t.Errorf("the dial signed under %s, want %s", got, test.want)
			}
		}))
	}
}

// a responder whose list puts mldsa65 first signs under ed25519 where the initiator's CERTREQ ties its announcement of mldsa65 to a trust anchor, and under mldsa65 where it sent no CERTREQ
func TestResponderSkipsWhatTheInitiatorsCERTREQLinks(t *testing.T) {
	for name, test := range map[string]struct {
		extra []RawPayload
		want  string
	}{
		"no CERTREQ":        {[]RawPayload{certLinked}, "mldsa65"},
		"CERTREQ beside it": {[]RawPayload{certreq, certLinked}, "ed25519"},
	} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			ring := new(keyring)
			h := newConfiguredResponderHarness(t, map[identity.Identity]Family{identity.MustParse("testorg/server:1"): IPv4}, ring, func(cfg *ResponderConfig) {
				cfg.LocalPrivateKeys = append(cfg.LocalPrivateKeys, fixedKey(t, trust.MLDSA65, 1))
				cfg.pathMTU = noPathMTU
			})
			recorded := append(testVerifiers(h.public), fixedKey(t, trust.MLDSA65, 2).Public())
			ring.keys.Store(&recorded)
			lists := sigLists(false, trust.MLDSA65, trust.Ed25519)
			h.lists.Store(&lists)
			s, notify := openScriptedWith(t, h, ikeOffer(), []RawPayload{{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_IKEV2_FRAGMENTATION_SUPPORTED})}}, false)
			if s == nil {
				t.Fatalf("the responder refused the offer with notify %d", notify)
			}
			s.send(IKE_AUTH, 1, append(s.authPayloads(s.model.signed(s.message1, s.model.nr, s.model.keys[3], scriptedIDi, 1)), test.extra...))
			_, answer, _ := s.receive()
			if got := signedUnder(t, answer); got != test.want {
				t.Errorf("the responder signed under %s, want %s", got, test.want)
			}
			s.accepted(1, 0)
		}))
	}
}

// sharesNone is the announcements of a peer whose methods share none with a list of ed25519 and mldsa65, beside those that announce nothing
var sharesNone = map[string][]RawPayload{
	"no announcement":        nil,
	"an unknown method":      {rfc9593Notify(0x02, 0x63)},
	"a set this end lacks":   {authMethods([]trust.DeviceAlgorithm{trust.MLDSA87})},
	"a malformed list":       {rfc9593Notify(0x00)},
	"a notification of none": {rfc9593Notify()},
}

// an end signs toward a peer whose announcement shares no method with its list as it does toward one that announces nothing, under the first algorithm of its list the peer's record enrolls, and the session forms where the peer takes it
func TestEndsSignTowardAPeerSharingNoMethodAsTowardASilentOne(t *testing.T) {
	for name, announced := range sharesNone {
		t.Run("dial, "+name, bubble.Run(func(t *testing.T) {
			p := dialPlayedWith(t, sigLists(false, trust.Ed25519, trust.MLDSA65), nil, func(cfg *PeerConfig) {
				cfg.LocalPrivateKeys = append(cfg.LocalPrivateKeys, fixedKey(t, trust.MLDSA65, 1))
				cfg.RemotePublicKeys = append(cfg.RemotePublicKeys, fixedKey(t, trust.MLDSA65, 2).Public())
				cfg.pathMTU = noPathMTU
			})
			p.fragments, p.extra = true, announced
			p.answerSAInit(1, modelBase, false)
			p.answerAuth(1, nil)
			session, err := p.ended()
			if err != nil {
				t.Fatalf("the dial ended with %v", err)
			}
			if local, remote := session.Auth(); local != trust.Ed25519 || remote != trust.Ed25519 {
				t.Errorf("the dial authenticated under %s and the responder under %s, want ed25519 for both", algorithmName(local), algorithmName(remote))
			}
		}))
		t.Run("responder, "+name, bubble.Run(func(t *testing.T) {
			s := openAnnouncing(t, sigLists(false, trust.MLDSA65, trust.Ed25519), ikeOffer(), nil)
			if got := signedUnder(t, s.authenticateWith(1, announced...)); got != "mldsa65" {
				t.Errorf("the responder signed under %s, want mldsa65, the first of its list", got)
			}
			s.accepted(1, 0)
		}))
	}
}

// bareAnswer is the octets of the IKE_SA_INIT answer to announcedCase's request less its SUPPORTED_AUTH_METHODS notification, written out from the layouts of RFC 7296 section 3
func bareAnswer(kex kexEntry) int {
	transforms := 12 + 8 + 8
	if kex.addition != 0 {
		transforms += 8
	}
	const notifies = 8 + 2 + 8 + 20 + 8 + 20 + 8 + 8
	return 28 + (4 + 8 + transforms) + (8 + 32) + (4 + 32) + notifies
}

// openAnnouncing opens a half-open SA of a responder under lists that holds an Ed25519 and an ML-DSA-65 key, and whose record of the scripted initiator enrolls both
func openAnnouncing(t *testing.T, lists Suites, offer []Proposal, events Recorder) *scripted {
	t.Helper()
	ring := new(keyring)
	h := newConfiguredResponderHarness(t, map[identity.Identity]Family{identity.MustParse("testorg/server:1"): IPv4}, ring, func(cfg *ResponderConfig) {
		cfg.LocalPrivateKeys = append(cfg.LocalPrivateKeys, fixedKey(t, trust.MLDSA65, 1))
		cfg.HandshakeTimeout = handshakeTimeout
		cfg.pathMTU = noPathMTU
		cfg.Events = events
	})
	recorded := append(testVerifiers(h.public), fixedKey(t, trust.MLDSA65, 2).Public())
	ring.keys.Store(&recorded)
	h.lists.Store(&lists)
	s, notify := openScriptedWith(t, h, offer, []RawPayload{{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_IKEV2_FRAGMENTATION_SUPPORTED})}}, true)
	if s == nil {
		t.Fatalf("the responder refused the offer with notify %d", notify)
	}
	return s
}

// authenticateWith sends IKE_AUTH at mid with extra after its payloads and returns the payloads of the answer
func (s *scripted) authenticateWith(mid uint32, extra ...RawPayload) []RawPayload {
	s.t.Helper()
	s.send(IKE_AUTH, mid, append(s.authPayloads(s.model.signed(s.message1, s.model.nr, s.model.keys[3], scriptedIDi, mid)), extra...))
	_, answer, _ := s.receive()
	return answer
}

// a responder reads the initiator's list only where IKE_AUTH came from the origin and no other address drew the IKE_SA_INIT answer, since an ML-DSA AUTH is thousands of octets longer than an Ed25519 one
// elsewhere it signs as toward an initiator that announced nothing, and records ike.auth_methods.ignored with the address IKE_AUTH came from where a list came with it
func TestInitiatorsListMovesTheAuthOnlyWhereItsAddressIsProven(t *testing.T) {
	lists := sigLists(false, trust.Ed25519, trust.MLDSA65)
	lists.kex = []kexEntry{entry768}
	mldsa := []RawPayload{authMethods([]trust.DeviceAlgorithm{trust.MLDSA65})}
	moves := func(_ *testing.T, s *scripted) { s.mux = s.moved() }
	// draws has another address draw the IKE_SA_INIT answer, whose request is shorter than it
	draws := func(t *testing.T, s *scripted) {
		conn := replaySocket(t, net.IPv4(127, 0, 0, 2))
		for range 3 {
			if replaySAInit(t, s, conn) {
				return
			}
		}
		t.Fatal("3 replays of the IKE_SA_INIT request drew no answer")
	}
	for name, test := range map[string]struct {
		before, between func(*testing.T, *scripted)
		announced       []RawPayload
		signed          string
		ignored         int
	}{
		"from the origin":                            {nil, nil, mldsa, "mldsa65", 0},
		"IKE_AUTH from another port":                 {nil, moves, mldsa, "ed25519", 1},
		"both exchanges from another port":           {moves, nil, mldsa, "ed25519", 1},
		"the IKE_SA_INIT answer drawn elsewhere too": {draws, nil, mldsa, "ed25519", 1},
		"no list, from another port":                 {nil, moves, nil, "ed25519", 0},
	} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			ignored := &kindRecorder{kind: "ike.auth_methods.ignored"}
			s := openAnnouncing(t, lists, ikeOffer(addkeOf(TransADDKE1, ML_KEM_768)), ignored.record)
			if got, want := announcedIn(t, s.message2), authMethodsLen(lists.Sig()); got != want {
				t.Fatalf("the IKE_SA_INIT answer carries %d octets of SUPPORTED_AUTH_METHODS, want %d", got, want)
			}
			if test.before != nil {
				test.before(t, s)
			}
			s.intermediate(1, ML_KEM_768)
			if test.between != nil {
				test.between(t, s)
			}
			if got := signedUnder(t, s.authenticateWith(2, test.announced...)); got != test.signed {
				t.Errorf("the responder signed under %s, want %s", got, test.signed)
			}
			// the session's endpoint is the address IKE_AUTH came from
			session := s.accepted(2, ML_KEM_768)
			want := slices.Repeat([]map[string]string{{"from": session.Mux().Endpoint().String()}}, test.ignored)
			if got := ignored.events(); !slices.EqualFunc(got, want, maps.Equal[map[string]string]) {
				t.Errorf("the responder recorded %v, want %v", got, want)
			}
		}))
	}
}

// wireRoom is the octets of IKE message a datagram of mtu octets carries to the peers of these dials: mtu less an IPv4 header without options, the UDP header and the non-ESP marker
func wireRoom(mtu int) int { return mtu - 20 - 8 - NonESPMarkerLen }

// dialPresenting is a dial of a responder the test plays, whose IDi holds data octets and whose host reports mtu as the path MTU
// its datagrams of more than path octets are lost on the way where path is not zero
func dialPresenting(t *testing.T, data int, mtu func() (int, error), path int, events Recorder) *played {
	t.Helper()
	return dialPlayedWith(t, classicalLists, events, func(cfg *PeerConfig) {
		cfg.Aliases = Aliases{Local: map[string]LocalAlias{cfg.Remote.String(): {KeyID: strings.Repeat("ab", data)}}}
		cfg.pathMTU = mtu
		if path != 0 {
			cfg.RemotePort = relay(t, cfg.RemotePort, func(_ bool, _ *Header, raw []byte) bool { return len(raw) <= wireRoom(path) })
		}
	})
}

// dataFor is the octets of IDi with which the IKE_AUTH request of dialPresenting holds size octets, its notification among them
func dataFor(t *testing.T, size int) int {
	t.Helper()
	p := dialPresenting(t, 1, noPathMTU, 0, nil)
	p.answerSAInit(1, modelBase, false)
	if inner, _ := p.open(IKE_AUTH, 1); !slices.ContainsFunc(inner, authMethodsNotify) {
		t.Fatalf("the smallest IKE_AUTH request, of %d octets, does not announce", len(p.last[0]))
	}
	return 1 + size - len(p.last[0])
}

// without IKE fragmentation a dial sends its IKE_AUTH request whole, and without its notification wherever that takes it past the floor of the peer's family, whatever larger path MTU the host reports, or past a narrower path the host knows
// it then records ike.auth_methods.omitted with the size of the datagram it sent, and with fragmentation it keeps the notification
func TestDialLeavesItsAnnouncementOutOfAWholeRequestPastItsRoom(t *testing.T) {
	methods, floor := authMethodsLen(classicalLists.Sig()), wireRoom(576)
	for _, test := range []struct {
		name string
		// size is the octets of the request with its notification
		size      int
		mtu       func() (int, error)
		fragments bool
		announces bool
	}{
		{"at the floor", floor, noPathMTU, false, true},
		{"past the floor", floor + 1, noPathMTU, false, false},
		{"at the floor without the notification", floor + methods, noPathMTU, false, false},
		{"past the floor without the notification", floor + methods + 1, noPathMTU, false, false},
		{"at the floor of a path said to be wider", floor, pathMTUOf(1500), false, true},
		{"past the floor of a path said to be wider", floor + 1, pathMTUOf(1500), false, false},
		{"past a wider path without the notification", wireRoom(1500) + methods + 1, pathMTUOf(1500), false, false},
		{"at a path under the floor", wireRoom(500), pathMTUOf(500), false, true},
		{"past a path under the floor", wireRoom(500) + 1, pathMTUOf(500), false, false},
		{"past the floor with fragmentation", floor + 1, noPathMTU, true, true},
	} {
		t.Run(test.name, bubble.Run(func(t *testing.T) {
			omitted := &kindRecorder{kind: "ike.auth_methods.omitted"}
			p := dialPresenting(t, dataFor(t, test.size), test.mtu, 0, omitted.record)
			p.fragments = test.fragments
			p.answerSAInit(1, modelBase, false)
			inner, _ := p.open(IKE_AUTH, 1)
			announces, events := slices.ContainsFunc(inner, authMethodsNotify), omitted.events()
			if announces != test.announces {
				t.Fatalf("the request of %d octets with its notification announced %v, want %v", test.size, announces, test.announces)
			}
			if test.fragments {
				if len(events) != 0 {
					t.Errorf("the dial recorded %v for a request that announces", events)
				}
				return
			}
			want, recorded := test.size, []map[string]string(nil)
			if !announces {
				want -= methods
				recorded = []map[string]string{{"size": fmt.Sprint(want + 576 - floor)}}
			}
			if len(p.last) != 1 || len(p.last[0]) != want || p.carried != NonESPMarkerLen+want {
				t.Errorf("the request went in %d datagrams, the last of %d octets in %d of UDP, want one of %d behind its non-ESP marker", len(p.last), len(p.last[0]), p.carried, want)
			}
			if !slices.EqualFunc(events, recorded, maps.Equal[map[string]string]) {
				t.Errorf("the dial recorded %v, want %v", events, recorded)
			}
		}))
	}
}

// a path of 576 octets that loses what is larger and reports nothing, behind a host that reports the 1500 of its interface, carries the handshake of a peer without IKE fragmentation wherever the request fits it without the notification
func TestDialAuthenticatesOverAPathNarrowerThanItsHostReports(t *testing.T) {
	methods, floor := authMethodsLen(classicalLists.Sig()), wireRoom(576)
	for _, test := range []struct {
		name      string
		size      int
		announces bool
	}{
		{"filled by the request and its notification", floor, true},
		{"passed by one octet of the notification", floor + 1, false},
		{"filled by the request alone", floor + methods, false},
	} {
		t.Run(test.name, bubble.Run(func(t *testing.T) {
			p := dialPresenting(t, dataFor(t, test.size), pathMTUOf(1500), 576, nil)
			p.answerSAInit(1, modelBase, false)
			inner, _ := p.open(IKE_AUTH, 1)
			if announces := slices.ContainsFunc(inner, authMethodsNotify); announces != test.announces {
				t.Errorf("the request announced %v, want %v", announces, test.announces)
			}
			p.sendAuth(1, nil)
			if session, err := p.ended(); err != nil || session == nil {
				t.Errorf("the dial ended with %v, want a session", err)
			}
		}))
	}
}

// at the 576-byte IPv4 floor, under the default lists, the allowance the configuration reference gives on the names of both ends, with which a dial to a peer without IKE fragmentation and with no narrower path known announces while they hold 110 bytes together in UTF-8, however they divide and whatever the width of their letters
// past it the size of the request decides, so 111 bytes announce as 55 and 56 and not as 95 and 16, whose longer DN takes one more DER length octet, unless the request leaves out the 8 octets of INITIAL_CONTACT
// a request without its notification records ike.auth_methods.omitted, and names of 112 bytes in two-byte letters hold fewer than 110 characters, so the bound is in bytes
func TestDialAnnouncesOverIPv4UnderNamesOfTheDocumentedLength(t *testing.T) {
	// name holds octets in UTF-8, its organization in letters of width octets each, the two-byte one U+00E9 written as its escapes
	name := func(octets, width int) identity.Identity {
		letter := map[int]string{1: "o", 2: "%C3%A9"}[width]
		organization := min((octets-2)/width, 64)
		return identity.MustParse(strings.Repeat(letter, organization) + "/" + strings.Repeat("n", octets-1-organization*width) + ":0")
	}
	for _, test := range []struct {
		local, remote, width int
		contact, announces   bool
	}{
		{55, 55, 1, true, true},
		{95, 15, 1, true, true},
		{15, 95, 1, true, true},
		{55, 56, 1, true, true},
		{95, 16, 1, true, false},
		{55, 56, 1, false, true},
		{95, 16, 1, false, true},
		{56, 56, 1, true, false},
		{55, 55, 2, true, true},
		{56, 56, 2, true, false},
	} {
		contact := map[bool]string{true: "with", false: "without"}[test.contact]
		t.Run(fmt.Sprintf("%d and %d in letters of %d %s INITIAL_CONTACT", test.local, test.remote, test.width, contact), bubble.Run(func(t *testing.T) {
			omitted := &kindRecorder{kind: "ike.auth_methods.omitted"}
			p := dialPlayedWith(t, classicalLists, omitted.record, func(cfg *PeerConfig) {
				cfg.Local, cfg.Remote, cfg.pathMTU = name(test.local, test.width), name(test.remote, test.width), noPathMTU
				cfg.InitialContact = func(*Session, identity.Identity) bool { return test.contact }
			})
			p.answerSAInit(1, modelBase, false)
			inner, _ := p.open(IKE_AUTH, 1)
			announces, recorded := slices.ContainsFunc(inner, authMethodsNotify), len(omitted.events()) != 0
			if announces != test.announces || recorded == announces {
				t.Errorf("the request of %d octets announced %v and recorded ike.auth_methods.omitted %v, want announced %v and the event where it did not", len(p.last[0]), announces, recorded, test.announces)
			}
		}))
	}
}
