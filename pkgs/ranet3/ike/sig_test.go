// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/trust"
)

// keyring is a trust admitting testorg/client:2 in IPv4 under the keys it holds, which a test stores after the harness that asks it
type keyring struct {
	keys atomic.Pointer[[]trust.DeviceVerifier]
}

func (k *keyring) Keys(id identity.Identity) ([]trust.DeviceVerifier, Family, error) {
	if id != identity.MustParse("testorg/client:2") {
		return nil, 0, errUntrusted
	}
	return *k.keys.Load(), IPv4, nil
}

// failures records the err of each handshake a responder refuses
type failures struct {
	mu   sync.Mutex
	errs []string
}

func (f *failures) record(_, _ identity.Identity, kind string, attrs ...slog.Attr) {
	if kind != "ike.handshake.failed" {
		return
	}
	for _, attr := range attrs {
		if attr.Key == "err" {
			f.mu.Lock()
			f.errs = append(f.errs, attr.Value.String())
			f.mu.Unlock()
		}
	}
}

// awaitFailure waits for a refusal naming want
func (f *failures) awaitFailure(t *testing.T, want string) {
	t.Helper()
	if !waitUntil(func() bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		return slices.ContainsFunc(f.errs, func(err string) bool { return strings.Contains(err, want) })
	}) {
		f.mu.Lock()
		defer f.mu.Unlock()
		t.Fatalf("the responder refused with %q, want a refusal naming %q", f.errs, want)
	}
}

func publics(keys []trust.DeviceSigner) []trust.DeviceVerifier {
	verifiers := make([]trust.DeviceVerifier, len(keys))
	for i, key := range keys {
		verifiers[i] = key.Public()
	}
	return verifiers
}

// sigLists is classicalLists signing under sig, required where required holds
func sigLists(required bool, sig ...trust.DeviceAlgorithm) Suites {
	lists := classicalLists
	lists.sig, lists.sigRequired = sig, required
	return lists
}

// with an announcement an end signs under the first algorithm of its list that both keys, the announcement and the fragmentation of the exchange allow
// with none, and where the announcement allows none, it signs as the record alone has it, under the first algorithm of its list both keys allow, and refuses to where that needs the fragmentation the exchange lacks
// so whatever the peer announces, no key is signed with whose algorithm the list, the keys held or the record leaves out
func TestSignerTakesTheAnnouncementAndElseTheRecordAlone(t *testing.T) {
	sets := []trust.DeviceAlgorithm{trust.Ed25519, trust.MLDSA44, trust.MLDSA87}
	of := func(mask int) (algorithms []trust.DeviceAlgorithm) {
		for i, algorithm := range sets {
			if mask&(1<<i) != 0 {
				algorithms = append(algorithms, algorithm)
			}
		}
		return algorithms
	}
	lists := [][]trust.DeviceAlgorithm{{sets[0]}, {sets[1]}, {sets[2]}}
	for i, first := range sets {
		for j, second := range sets {
			if i != j {
				lists = append(lists, []trust.DeviceAlgorithm{first, second}, []trust.DeviceAlgorithm{first, second, sets[3-i-j]})
			}
		}
	}
	first := func(list []trust.DeviceAlgorithm, allowed ...[]trust.DeviceAlgorithm) trust.DeviceAlgorithm {
		for _, algorithm := range list {
			if !slices.ContainsFunc(allowed, func(by []trust.DeviceAlgorithm) bool { return !slices.Contains(by, algorithm) }) {
				return algorithm
			}
		}
		return 0
	}
	for _, list := range lists {
		for mask := range 8 * 8 * 9 * 2 {
			held, enrolled, fragments := of(mask&7), of(mask>>3&7), mask >= 8*8*9
			announced, usable := []trust.DeviceAlgorithm(nil), sets[:1]
			if said := mask >> 6 % 9; said < 8 {
				announced = append([]trust.DeviceAlgorithm{}, of(said)...)
			}
			if fragments {
				usable = sets
			}
			want, refusal := trust.DeviceAlgorithm(0), ""
			if announced != nil {
				want = first(list, held, enrolled, announced, usable)
			}
			if want == 0 {
				if want = first(list, held, enrolled); want == 0 {
					refusal = "holds no algorithm both of a local key and of a key in the peer's record"
				} else if !slices.Contains(usable, want) {
					refusal = "the peer did not send IKEV2_FRAGMENTATION_SUPPORTED, which an AUTH under " + algorithmName(want) + " needs"
				}
			}
			var locals []trust.DeviceSigner
			var remotes []trust.DeviceVerifier
			for _, algorithm := range held {
				locals = append(locals, trust.DeviceSigner{Algorithm: algorithm})
			}
			for _, algorithm := range enrolled {
				remotes = append(remotes, trust.DeviceVerifier{Algorithm: algorithm})
			}
			signer, err := Suites{sig: list}.signer(locals, remotes, announced, fragments)
			if refusal != "" && (err == nil || !strings.Contains(err.Error(), refusal)) || refusal == "" && (err != nil || signer.Algorithm != want) {
				t.Fatalf("list %v, held %v, enrolled %v, announced %v, fragments %v: signer %v and %v, want %v and %q", list, held, enrolled, announced, fragments, signer.Algorithm, err, want, refusal)
			}
		}
	}
}

// signedPair is a responder answering under answer with the keys answering and a dial of it under dial with the keys dialing, both at the IPv4 floor
// the record each end holds of the other enrolls the public half of every key the other holds, and counted tells the IKE_AUTH datagrams each end sent, the dial's first
func signedPair(t *testing.T, dialing, answering []trust.DeviceSigner, dial, answer Suites) (cfg PeerConfig, h *responderHarness, refused *failures, counted *[2]atomic.Int32) {
	t.Helper()
	ring := new(keyring)
	verifiers := publics(dialing)
	ring.keys.Store(&verifiers)
	refused = new(failures)
	h = newConfiguredResponderHarness(t, map[identity.Identity]Family{identity.MustParse("testorg/server:1"): IPv4}, ring, func(cfg *ResponderConfig) {
		cfg.LocalPrivateKeys = answering
		cfg.pathMTU = noPathMTU
	}, refused.record)
	h.lists.Store(&answer)
	counted = new([2]atomic.Int32)
	cfg = h.peerConfig()
	cfg.LocalPrivateKeys, cfg.RemotePublicKeys = dialing, publics(answering)
	cfg.Suites = func() Suites { return dial }
	cfg.pathMTU = noPathMTU
	cfg.RemotePort = relay(t, h.remotePort, func(fromInitiator bool, header *Header, _ []byte) bool {
		if header != nil && header.ExchangeType == IKE_AUTH {
			side := 1
			if fromInitiator {
				side = 0
			}
			counted[side].Add(1)
		}
		return true
	})
	return cfg, h, refused, counted
}

// dialRefused dials with cfg and wants the dial refused
func dialRefused(t *testing.T, cfg PeerConfig) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), answerBudget)
	defer cancel()
	session, err := InitiateContext(ctx, cfg)
	if err == nil {
		session.Mux().Close()
		t.Fatal("the dial established a session")
	}
	return err
}

// a node writing no sig list signs and verifies under Ed25519 alone, a written list names each algorithm once of those cap.crypto.ike.sig spells, and pq.sig required takes a list of ML-DSA sets alone
// draft-ietf-ipsecme-ikev2-pqc-auth-12 section 8: "When such authentication is mandatory, an implementation MUST NOT fall back to authentication using a traditional algorithm if a suitable PQC signature algorithm cannot be negotiated."
func TestSigListsRefuseWhatNoAuthMeets(t *testing.T) {
	for _, test := range []struct {
		ike  IKESuites
		want string
	}{
		{IKESuites{Sig: []string{}}, "cap.crypto ike sig is empty"},
		{IKESuites{Sig: []string{"mldsa65", "ed25519", "mldsa65"}}, "cap.crypto ike sig names mldsa65 twice"},
		{IKESuites{Sig: []string{"mldsa-65"}}, `cap.crypto ike sig names "mldsa-65", which is not one of ed25519, mldsa44, mldsa65 and mldsa87`},
		{IKESuites{Sig: []string{"ED25519"}}, `cap.crypto ike sig names "ED25519"`},
		{IKESuites{PQ: PQPolicy{Sig: "always"}}, `cap.crypto.ike.pq.sig is "always", which is not one of preferred and required`},
		{IKESuites{PQ: PQPolicy{Sig: "required"}}, "cap.crypto.ike.pq.sig required needs a sig list"},
		{IKESuites{Sig: []string{"mldsa87", "ed25519"}, PQ: PQPolicy{Sig: "required"}}, "cap.crypto.ike.pq.sig required refuses ed25519 in the sig list"},
	} {
		if err := (Crypto{IKE: test.ike}).Validate(); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%+v was refused with %v, want %q", test.ike, err, test.want)
		}
	}
	if got := suitesOf(t, Crypto{}).Sig(); !slices.Equal(got, []trust.DeviceAlgorithm{trust.Ed25519}) {
		t.Errorf("a node writing no sig list signs under %v", got)
	}
	required := Crypto{IKE: IKESuites{Sig: []string{"mldsa87", "mldsa44"}, PQ: PQPolicy{Sig: "required"}}}
	if got := suitesOf(t, required).Sig(); !slices.Equal(got, []trust.DeviceAlgorithm{trust.MLDSA87, trust.MLDSA44}) {
		t.Errorf("a required list of two ML-DSA sets signs under %v", got)
	}
	if got := required.PQSig(); got != "required" {
		t.Errorf("pq.sig reads %q", got)
	}
	if got := (Crypto{}).PQSig(); got != "preferred" {
		t.Errorf("a node writing no pq.sig reads %q", got)
	}
	if got := suitesOf(t, Crypto{IKE: IKESuites{Sig: []string{"ed25519"}}}).Changed(Suites{}); len(got) != 0 {
		t.Errorf("writing out the sig list a node runs without it changed %q", got)
	}
	if got, want := suitesOf(t, required).Changed(Suites{}), []string{"cap.crypto.ike.sig", "cap.crypto.ike.pq.sig"}; !slices.Equal(got, want) {
		t.Errorf("requiring ML-DSA changed %q, want %q", got, want)
	}
}

// an end signs under the first algorithm of its sig list it holds a key of and the peer's record enrolls one of, whatever order it holds its keys in
// and with none it names its list, the algorithms of its keys and those of the record
func TestSignerIsTheFirstSigAlgorithmOfALocalKeyAndOfTheRecord(t *testing.T) {
	ed := fixedKey(t, trust.Ed25519, 1)
	ml44, ml65, ml87 := fixedKey(t, trust.MLDSA44, 2), fixedKey(t, trust.MLDSA65, 3), fixedKey(t, trust.MLDSA87, 4)
	locals := []trust.DeviceSigner{ed, ml44, ml87}
	for _, test := range []struct {
		lists   Suites
		remotes []trust.DeviceVerifier
		want    trust.DeviceAlgorithm
	}{
		{Suites{}, publics(locals), trust.Ed25519},
		{sigLists(false, trust.MLDSA87, trust.Ed25519), publics(locals), trust.MLDSA87},
		{sigLists(false, trust.MLDSA87, trust.Ed25519), publics([]trust.DeviceSigner{ed, ml44}), trust.Ed25519},
		{sigLists(false, trust.MLDSA65, trust.MLDSA44), publics([]trust.DeviceSigner{ml65, ml44}), trust.MLDSA44},
	} {
		signer, err := test.lists.signer(locals, test.remotes, nil, true)
		if err != nil || signer.Algorithm != test.want {
			t.Errorf("under %v against a record of %v the signer is %s: %v, want %s", test.lists.Sig(), test.remotes, algorithmName(signer.Algorithm), err, algorithmName(test.want))
		}
	}
	_, err := sigLists(true, trust.MLDSA65).signer(locals, publics([]trust.DeviceSigner{ml65, ed}), nil, true)
	if want := "cap.crypto.ike.sig mldsa65 holds no algorithm both of a local key and of a key in the peer's record, which this node holds of ed25519, mldsa44, mldsa87 and the peer's record enrolls of mldsa65, ed25519"; err == nil || err.Error() != "ike: "+want {
		t.Errorf("a list no local key meets drew %v, want %q", err, want)
	}
}

// two ends holding keys of every algorithm and listing one ML-DSA set alone authenticate under it, each AUTH in IKE fragments at the IPv4 floor, in either role
// each session tells both AUTH algorithms and keeps them through a rekey of the IKE SA, which signs nothing
// draft-ietf-ipsecme-ikev2-pqc-auth-12 section 3.2.1: "IKEv2 peers supporting the PQC authentication mechanism defined in this specification MUST support IKEv2 message fragmentation [RFC7383]"
func TestEndsAuthenticateUnderEachMLDSASetInFragments(t *testing.T) {
	for _, set := range mldsaSets {
		t.Run(algorithmName(set.algorithm), bubble.Run(func(t *testing.T) {
			keys := func(fill byte) []trust.DeviceSigner {
				var held []trust.DeviceSigner
				for _, algorithm := range deviceAlgorithms {
					held = append(held, fixedKey(t, algorithm, fill+byte(algorithm)))
				}
				return held
			}
			lists := sigLists(true, set.algorithm)
			cfg, h, _, counted := signedPair(t, keys(0x10), keys(0x20), lists, lists)
			initiator, responder := dialPaused(t, h, cfg)
			defer initiator.Mux().Close()
			defer responder.Mux().Close()
			for name, session := range map[string]*Session{"dial": initiator, "responder": responder} {
				if local, remote := session.Auth(); local != set.algorithm || remote != set.algorithm {
					t.Errorf("the %s's session tells AUTH under %s and %s", name, algorithmName(local), algorithmName(remote))
				}
				if err := session.AuthUnmet(); err != nil {
					t.Errorf("the %s's session is unmet under the lists it authenticated by: %v", name, err)
				}
			}
			if peer := initiator.PeerKey(); !peer.Equal(publics(keys(0x20))[slices.Index(deviceAlgorithms, set.algorithm)]) {
				t.Error("the dial's session holds another key than the responder's of the set")
			}
			for side, name := range []string{"dial", "responder"} {
				if n := counted[side].Load(); n < 2 {
					t.Errorf("the %s sent its IKE_AUTH message in %d datagrams, want it in fragments", name, n)
				}
			}
			initiatorRun, responderRun := runSession(t, initiator), runSession(t, responder)
			if err := initiator.RekeyIKE(); err != nil {
				t.Fatalf("the IKE SA rekey failed: %v", err)
			}
			for name, session := range map[string]*Session{"dial": initiator, "responder": responder} {
				if local, remote := session.Auth(); local != set.algorithm || remote != set.algorithm {
					t.Errorf("after the rekey the %s's session tells AUTH under %s and %s", name, algorithmName(local), algorithmName(remote))
				}
			}
			initiator.Mux().Close()
			endedWithin(t, initiatorRun, "the dial")
			responder.Mux().Close()
			endedWithin(t, responderRun, "the responder")
		}))
	}
}

// a responder refuses with AUTHENTICATION_FAILED an AUTH under an algorithm its sig list leaves out, or its pq.sig required refuses, before it is verified
// as it does an AUTH whose set the peer's record enrolls no key of, and the dial it refuses names the algorithm its own AUTH was signed under
// draft-ietf-ipsecme-ikev2-pqc-auth-12 section 9: "Deployments requiring protection against such an attack MUST require authentication using a PQC signature algorithm and MUST NOT allow fallback to traditional signature algorithm authentication."
func TestResponderRefusesAnAuthItsListsOrTheRecordLeaveOut(t *testing.T) {
	ed, ml65, ml87 := fixedKey(t, trust.Ed25519, 1), fixedKey(t, trust.MLDSA65, 2), fixedKey(t, trust.MLDSA87, 3)
	for name, test := range map[string]struct {
		dialing   []trust.DeviceSigner
		dial      Suites
		answering []trust.DeviceSigner
		answer    Suites
		recorded  []trust.DeviceVerifier
		want      string
		// signed is the algorithm of the dial's AUTH, which its refusal names
		signed string
	}{
		"ML-DSA AUTH against the default list": {
			[]trust.DeviceSigner{ml65}, sigLists(false, trust.MLDSA65), []trust.DeviceSigner{ed, ml65}, Suites{}, nil,
			"the peer's AUTH is signed under mldsa65, which cap.crypto.ike.sig leaves out", "mldsa65"},
		"Ed25519 AUTH under required": {
			[]trust.DeviceSigner{ed}, Suites{}, []trust.DeviceSigner{ed, ml87}, sigLists(true, trust.MLDSA87), nil,
			"the peer's AUTH is signed under ed25519, which cap.crypto.ike.sig leaves out", "ed25519"},
		"ML-DSA AUTH of a set the record leaves out": {
			[]trust.DeviceSigner{ml65}, sigLists(true, trust.MLDSA65), []trust.DeviceSigner{ml65}, sigLists(true, trust.MLDSA65), publics([]trust.DeviceSigner{ed}),
			"the peer's AUTH is signed under mldsa65, and its record enrolls no mldsa65 key", "mldsa65"},
	} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			cfg, h, refused, _ := signedPair(t, test.dialing, test.answering, test.dial, test.answer)
			if test.recorded != nil {
				ring := new(keyring)
				ring.keys.Store(&test.recorded)
				h.responder.cfg.Trust = ring
			}
			err := dialRefused(t, cfg)
			if !strings.Contains(err.Error(), fmt.Sprintf("notify type %d, answering this end's AUTH signed under %s", N_AUTHENTICATION_FAILED, test.signed)) {
				t.Errorf("the dial ended with %v, want the responder's AUTHENTICATION_FAILED naming this end's AUTH under %s", err, test.signed)
			}
			refused.awaitFailure(t, test.want)
		}))
	}
}

// a responder whose AUTH the dial refuses names the algorithm of its own AUTH as its session ends on the dial's AUTHENTICATION_FAILED, as a dial does where the responder refuses
// the dial's record of the responder enrolls Ed25519 alone, and the responder signs under ML-DSA-65, the first algorithm of its list the dial announces and enrolls
func TestResponderNamesItsOwnAuthTheDialRefuses(t *testing.T) {
	bubble.Run(testResponderNamesItsOwnAuthTheDialRefuses)(t)
}

func testResponderNamesItsOwnAuthTheDialRefuses(t *testing.T) {
	ed, ml := fixedKey(t, trust.Ed25519, 1), fixedKey(t, trust.MLDSA65, 2)
	lists := sigLists(false, trust.MLDSA65, trust.Ed25519)
	cfg, h, _, _ := signedPair(t, []trust.DeviceSigner{ed, ml}, []trust.DeviceSigner{ed, ml}, lists, lists)
	cfg.RemotePublicKeys = publics([]trust.DeviceSigner{ed})
	dialed := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), answerBudget)
		defer cancel()
		session, err := InitiateContext(ctx, cfg)
		if session != nil {
			session.Mux().Close()
		}
		dialed <- err
	}()
	var responder *Session
	select {
	case responder = <-h.sessions:
		<-h.identities
	case <-time.After(answerBudget):
		t.Fatal("the responder handed over no session")
	}
	defer responder.Mux().Close()
	ended := runSession(t, responder)
	if err := <-dialed; err == nil || !strings.Contains(err.Error(), "the peer's AUTH is signed under mldsa65, and its record enrolls no mldsa65 key") {
		t.Errorf("the dial ended with %v, want its refusal of the responder's AUTH", err)
	}
	want := fmt.Sprintf("peer ended the IKE SA with notify type %d, answering this end's AUTH signed under mldsa65", N_AUTHENTICATION_FAILED)
	if err := endedWithin(t, ended, "responder"); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("the responder's session ended with %v, want %q", err, want)
	}
}

// a required list makes an Ed25519-first peer sign under ML-DSA when the initiator announces ML-DSA alone
// a responder that signs under Ed25519 all the same, with the key its record enrolls, is refused with AUTHENTICATION_FAILED and draws no session
// a dial with no common key still sends nothing
func TestDialRefusesAnAuthItsListsLeaveOut(t *testing.T) {
	t.Run("required announced to responder", bubble.Run(func(t *testing.T) {
		ed, ml87 := fixedKey(t, trust.Ed25519, 1), fixedKey(t, trust.MLDSA87, 2)
		cfg, h, _, _ := signedPair(t, []trust.DeviceSigner{ed, ml87}, []trust.DeviceSigner{ed, ml87}, sigLists(true, trust.MLDSA87), Suites{sig: []trust.DeviceAlgorithm{trust.Ed25519, trust.MLDSA87}})
		initiator, responder := dialPaused(t, h, cfg)
		defer initiator.Mux().Close()
		defer responder.Mux().Close()
		if local, remote := initiator.Auth(); local != trust.MLDSA87 || remote != trust.MLDSA87 {
			t.Errorf("required dial authenticated under %v and %v", local, remote)
		}
	}))
	t.Run("Ed25519 answer under required", bubble.Run(func(t *testing.T) {
		p := dialPlayedWith(t, sigLists(true, trust.MLDSA65), nil, func(cfg *PeerConfig) {
			cfg.LocalPrivateKeys = []trust.DeviceSigner{fixedKey(t, trust.MLDSA65, 1)}
			cfg.RemotePublicKeys = append(cfg.RemotePublicKeys, fixedKey(t, trust.MLDSA65, 2).Public())
			cfg.pathMTU = noPathMTU
		})
		p.fragments = true
		p.answerSAInit(1, modelBase, false)
		p.open(IKE_AUTH, 1)
		p.sendAuth(1, nil)
		inner, _ := p.open(INFORMATIONAL, 2)
		if got := notifyIn(t, inner); got != N_AUTHENTICATION_FAILED {
			t.Errorf("the dial answered the Ed25519 AUTH with notify %d, want AUTHENTICATION_FAILED", got)
		}
		p.send(p.model.keys[2], INFORMATIONAL, 2, nil)
		session, err := p.ended()
		if want := "the peer's AUTH is signed under ed25519, which cap.crypto.ike.sig leaves out"; session != nil || err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("the dial ended with session %v and %v, want %q", session, err, want)
		}
	}))
	t.Run("no common algorithm", bubble.Run(func(t *testing.T) {
		ml44, ml87 := fixedKey(t, trust.MLDSA44, 1), fixedKey(t, trust.MLDSA87, 2)
		cfg, _, _, counted := signedPair(t, []trust.DeviceSigner{ml44}, []trust.DeviceSigner{ml87}, sigLists(true, trust.MLDSA44, trust.MLDSA87), Suites{})
		sent := false
		cfg.RemotePort = relay(t, cfg.RemotePort, func(bool, *Header, []byte) bool { sent = true; return true })
		if err := dialRefused(t, cfg); !strings.Contains(err.Error(), "holds no algorithm both of a local key and of a key in the peer's record") {
			t.Errorf("the dial ended with %v", err)
		}
		if sent || counted[0].Load() != 0 {
			t.Error("a dial no AUTH could authenticate sent a datagram")
		}
	}))
}

// an end refuses to send an ML-DSA AUTH where the other did not send IKEV2_FRAGMENTATION_SUPPORTED, a dial before its IKE_AUTH request and a responder with AUTHENTICATION_FAILED
// an ML-DSA AUTH payload passes the IPv4 and IPv6 floors alike, so neither sends it whole
func TestMLDSAAuthGoesOnlyWhereBothEndsSupportFragments(t *testing.T) {
	t.Run("preferred selects next listed key", func(t *testing.T) {
		ed, ml := fixedKey(t, trust.Ed25519, 1), fixedKey(t, trust.MLDSA65, 2)
		keys := []trust.DeviceSigner{ed, ml}
		lists := sigLists(false, trust.MLDSA65, trust.Ed25519)
		selected, err := lists.signer(keys, publics(keys), []trust.DeviceAlgorithm{trust.MLDSA65, trust.Ed25519}, false)
		if err != nil || selected.Algorithm != trust.Ed25519 {
			t.Errorf("no fragmentation selected %v: %v, want ed25519", selected.Algorithm, err)
		}
	})
	t.Run("dial", bubble.Run(func(t *testing.T) {
		ml65 := fixedKey(t, trust.MLDSA65, 1)
		p := dialPlayedWith(t, sigLists(true, trust.MLDSA65), nil, func(cfg *PeerConfig) {
			cfg.LocalPrivateKeys = []trust.DeviceSigner{ml65}
			cfg.RemotePublicKeys = publics([]trust.DeviceSigner{fixedKey(t, trust.MLDSA65, 2)})
			cfg.pathMTU = noPathMTU
		})
		p.fragments = false
		p.answerSAInit(1, modelBase, false)
		if _, err := p.ended(); err == nil || !strings.Contains(err.Error(), "the peer did not send IKEV2_FRAGMENTATION_SUPPORTED, which an AUTH under mldsa65 needs") {
			t.Errorf("the dial ended with %v", err)
		}
		if !p.quiet() {
			t.Error("the dial sent a request after an IKE_SA_INIT answer without IKEV2_FRAGMENTATION_SUPPORTED")
		}
	}))
	t.Run("responder", bubble.Run(func(t *testing.T) {
		ml65 := fixedKey(t, trust.MLDSA65, 1)
		ring := new(keyring)
		refused := new(failures)
		h := newConfiguredResponderHarness(t, map[identity.Identity]Family{identity.MustParse("testorg/server:1"): IPv4}, ring, func(cfg *ResponderConfig) {
			cfg.LocalPrivateKeys = []trust.DeviceSigner{ml65}
			cfg.pathMTU = noPathMTU
		}, refused.record)
		recorded := append(testVerifiers(h.public), fixedKey(t, trust.MLDSA65, 2).Public())
		ring.keys.Store(&recorded)
		lists := Suites{kex: []kexEntry{entry768}, sig: []trust.DeviceAlgorithm{trust.MLDSA65, trust.Ed25519}}
		h.lists.Store(&lists)
		s, notify := openScriptedWith(t, h, ikeOffer(addkeOf(TransADDKE1, ML_KEM_768)), nil, true)
		if s == nil {
			t.Fatalf("the responder refused the offer with notify %d", notify)
		}
		s.intermediate(1, ML_KEM_768)
		_, answer := s.authenticate(2, 2)
		if got := notifyIn(t, answer); got != N_AUTHENTICATION_FAILED {
			t.Errorf("the responder answered IKE_AUTH with notify %d, want AUTHENTICATION_FAILED", got)
		}
		if findType(answer, PayloadAUTH) != nil {
			t.Error("the responder sent an AUTH whole")
		}
		refused.awaitFailure(t, "the peer did not send IKEV2_FRAGMENTATION_SUPPORTED, which an AUTH under mldsa65 needs")
	}))
}

// a session whose lists in force leave out the algorithm of either AUTH is unmet, which no rekey mends
func TestAuthUnmetNamesTheAuthTheListsLeaveOut(t *testing.T) {
	lists := new(atomic.Pointer[Suites])
	both := sigLists(false, trust.MLDSA87, trust.Ed25519)
	lists.Store(&both)
	s := &Session{suites: func() Suites { return *lists.Load() }, authLocal: trust.Ed25519, peerKey: fixedKey(t, trust.MLDSA87, 1).Public()}
	if err := s.AuthUnmet(); err != nil {
		t.Fatalf("a session the lists take is unmet: %v", err)
	}
	for _, test := range []struct {
		lists Suites
		want  string
	}{
		{sigLists(true, trust.MLDSA87), "this end's AUTH, signed under ed25519"},
		{Suites{}, "the peer's AUTH, signed under mldsa87"},
	} {
		lists.Store(&test.lists)
		if err := s.AuthUnmet(); !errors.Is(err, ErrAuthUnmet) || !strings.Contains(err.Error(), test.want) {
			t.Errorf("under %v the session is unmet with %v, want %q", test.lists.Sig(), err, test.want)
		}
	}
	if err := (&Session{}).AuthUnmet(); err != nil {
		t.Errorf("a session no AUTH authenticated is unmet: %v", err)
	}
}

// enrolledAs is the base64 SPKI DER under which a trust document enrolls the public half of key
func enrolledAs(t *testing.T, key trust.DeviceSigner) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(key.Public().Key)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

// authNaming is an AUTH body of the Digital Signature method naming algorithm, by which the verifier is chosen before a signature is read
func authNaming(algorithm trust.DeviceAlgorithm) []byte {
	identifier := algorithmIdentifier(algorithm)
	return append([]byte{AuthDigitalSignature, 0, 0, 0, byte(len(identifier))}, identifier...)
}

// a peer's AUTH is verified with the key its node's record in the trust document enrolls of the algorithm the AUTH names, looked up from the endpoint it presented, and only under an algorithm the sig list holds
// a mixed record answers either AUTH with its key of that algorithm, Ed25519 whether the record holds it as its key or in its list, and an ML-DSA-only record its ML-DSA key
// an AUTH the list leaves out, one of an algorithm or a set the record enrolls no key of, an endpoint the node does not list and a node enrolling no key are refused
func TestPeerAuthIsVerifiedWithTheRecordKeyOfItsAlgorithm(t *testing.T) {
	ed, ml44, ml65 := fixedKey(t, trust.Ed25519, 0x11), fixedKey(t, trust.MLDSA44, 0x22), fixedKey(t, trust.MLDSA65, 0x33)
	preferring := sigLists(false, trust.MLDSA65, trust.Ed25519)
	for _, test := range []struct {
		name    string
		key     *trust.DeviceSigner
		keys    []trust.DeviceSigner
		from    string
		auth    trust.DeviceAlgorithm
		lists   Suites
		want    *trust.DeviceSigner
		refusal string
	}{
		{"mixed record, Ed25519 AUTH", &ed, []trust.DeviceSigner{ml65}, "a", trust.Ed25519, preferring, &ed, ""},
		{"mixed record, ML-DSA-65 AUTH", &ed, []trust.DeviceSigner{ml65}, "a", trust.MLDSA65, preferring, &ml65, ""},
		{"mixed record, Ed25519 AUTH under required", &ed, []trust.DeviceSigner{ml65}, "a", trust.Ed25519, sigLists(true, trust.MLDSA65), nil, "signed under ed25519, which cap.crypto.ike.sig leaves out"},
		{"Ed25519 in the keys list", nil, []trust.DeviceSigner{ed, ml65}, "a", trust.Ed25519, preferring, &ed, ""},
		{"ML-DSA-only record", nil, []trust.DeviceSigner{ml65}, "a", trust.MLDSA65, preferring, &ml65, ""},
		{"Ed25519-only record, ML-DSA-65 AUTH", &ed, nil, "a", trust.MLDSA65, preferring, nil, "its record enrolls no mldsa65 key"},
		{"ML-DSA-44 record, ML-DSA-65 AUTH", nil, []trust.DeviceSigner{ml44}, "a", trust.MLDSA65, sigLists(false, trust.MLDSA44, trust.MLDSA65), nil, "its record enrolls no mldsa65 key"},
		{"unlisted endpoint", &ed, []trust.DeviceSigner{ml65}, "b", trust.Ed25519, preferring, nil, "lists no endpoint"},
		{"keyless record", nil, nil, "a", trust.Ed25519, preferring, nil, "enrolls no key"},
	} {
		t.Run(test.name, func(t *testing.T) {
			endpoint := "a"
			node := trust.Node{Name: "example/member", Endpoints: []trust.Endpoint{{ID: &endpoint, Family: "ip4", Port: 443}}}
			if test.key != nil {
				enrolled := enrolledAs(t, *test.key)
				node.Key = &enrolled
			}
			for _, key := range test.keys {
				node.Keys = append(node.Keys, enrolledAs(t, key))
			}
			index, err := trust.NewIndex(trust.Document{Nodes: []trust.Node{node}})
			if err != nil {
				t.Fatal(err)
			}
			var verifier trust.DeviceVerifier
			remotes, err := index.Keys(identity.MustParse("example/member").At(test.from))
			if err == nil {
				verifier, err = test.lists.verifier(remotes, authNaming(test.auth))
			}
			switch {
			case test.want == nil && (err == nil || !strings.Contains(err.Error(), test.refusal)):
				t.Errorf("the AUTH was answered with the %s key and %v, want a refusal naming %q", algorithmName(verifier.Algorithm), err, test.refusal)
			case test.want != nil && (err != nil || !verifier.Equal(test.want.Public())):
				t.Errorf("the AUTH was answered with the %s key and %v, want the record's %s key", algorithmName(verifier.Algorithm), err, algorithmName(test.want.Algorithm))
			}
		})
	}
}

// signedBy signs an AUTH under the first key of cfg, whatever the peer's record enrolls
func signedBy(cfg PeerConfig) func(octets []byte) (signedAuth, error) {
	return func(octets []byte) (signedAuth, error) {
		signer := cfg.LocalPrivateKeys[0]
		body, err := BuildAuth(signer, octets)
		return signedAuth{body: body, algorithm: signer.Algorithm, remote: cfg.RemotePublicKeys}, err
	}
}
