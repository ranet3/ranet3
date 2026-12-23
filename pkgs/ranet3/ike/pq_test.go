// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/bubble"
)

// p384WithMLKEM1024 is the listed entry for the single-entry required tests
var p384WithMLKEM1024 = kexEntry{group: DH_ECP_384, addition: ML_KEM_1024}

// cryptoWritten is cap.crypto as a file writes it in JSON
func cryptoWritten(t testing.TB, written string) Crypto {
	t.Helper()
	var c Crypto
	if err := json.Unmarshal([]byte(written), &c); err != nil {
		t.Fatal(err)
	}
	return c
}

// requiredLists writes a single hybrid under cap.crypto.ike.pq.kex required
func requiredLists(t testing.TB) Suites {
	t.Helper()
	return suitesOf(t, cryptoWritten(t, `{"ike":{"kex":["p384+mlkem1024"],"pq":{"kex":"required"}}}`))
}

// a node under cap.crypto ike pq required offers one IKE SA proposal, P-384 in Transform Type 4 and ML-KEM-1024 in ADDKE1, and asks for IKE_INTERMEDIATE
// RFC 9370 section 2.2.1: "Additional key exchange methods are proposed using ADDKE Transform Types."
func TestPQRequiredOffersP384WithMLKEM1024Alone(t *testing.T) {
	lists := requiredLists(t)
	if got := lists.kexEntries(); !slices.Equal(got, []kexEntry{p384WithMLKEM1024}) {
		t.Errorf("pq required runs the kex entries %v, want p384+mlkem1024 alone", got)
	}
	offer := lists.ikeProposals(DH_ECP_384)
	if len(offer) != 1 || !slices.Equal(kexTransforms(offer[0]), []Transform{{Type: TransDH, ID: DH_ECP_384}, {Type: TransADDKE1, ID: ML_KEM_1024}}) {
		t.Errorf("pq required offers %+v, want one proposal of P-384 with ML-KEM-1024", offer)
	}
	if !lists.asksIntermediate() {
		t.Error("pq required does not ask for IKE_INTERMEDIATE")
	}
}

// kexTransforms is the key exchange transforms of a proposal in its order
func kexTransforms(proposal Proposal) []Transform {
	return slices.DeleteFunc(slices.Clone(proposal.Transforms), func(transform Transform) bool {
		return transform.Type != TransDH && !additional(transform.Type)
	})
}

// required needs an explicit hybrid-only list and a recognized policy
func TestPQRequiredRefusesClassicalAbsentAndUnknownPolicies(t *testing.T) {
	for name, written := range map[string]string{
		"classical entry": `{"ike":{"kex":["p384+mlkem1024","p384"],"pq":{"kex":"required"}}}`,
		"absent list":     `{"ike":{"pq":{"kex":"required"}}}`,
		"unknown value":   `{"ike":{"kex":["p384+mlkem1024"],"pq":{"kex":"only"}}}`,
		"wrong case":      `{"ike":{"kex":["p384+mlkem1024"],"pq":{"kex":"Required"}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			if err := cryptoWritten(t, written).Validate(); err == nil || !strings.Contains(err.Error(), "pq.kex") {
				t.Errorf("%s loaded with %v, want it refused naming pq.kex", written, err)
			}
		})
	}
	for _, written := range []string{
		`{"ike":{"kex":["p384+mlkem1024"],"pq":{"kex":"required"}}}`,
		`{"ike":{"pq":{"kex":"preferred"}}}`,
		`{"ike":{"kex":["x25519+mlkem768","x25519"],"pq":{"kex":"preferred"}}}`,
	} {
		if err := cryptoWritten(t, written).Validate(); err != nil {
			t.Errorf("%s was refused: %v", written, err)
		}
	}
	if got := suitesOf(t, cryptoWritten(t, `{"ike":{"pq":{"kex":"preferred"}}}`)).kexEntries(); !slices.Equal(got, defaultKex()) {
		t.Errorf("pq preferred runs %v, want the entries of a node that writes no kex", got)
	}
}

func TestPQRequiredAdmitsOnlyListedHybrids(t *testing.T) {
	lists := suitesOf(t, cryptoWritten(t, `{"ike":{"kex":["x25519+mlkem768","p384+mlkem1024"],"pq":{"kex":"required"}}}`))
	hybrid768 := kexEntry{group: DH_CURVE25519, addition: ML_KEM_768}
	if got := lists.kexEntries(); !slices.Equal(got, []kexEntry{hybrid768, p384WithMLKEM1024}) {
		t.Fatalf("required kex entries = %v", got)
	}
	offers := lists.ikeProposals(DH_CURVE25519)
	if len(offers) != 2 || !slices.Equal(kexTransforms(offers[0]), []Transform{{Type: TransDH, ID: DH_CURVE25519}, {Type: TransADDKE1, ID: ML_KEM_768}}) ||
		!slices.Equal(kexTransforms(offers[1]), []Transform{{Type: TransDH, ID: DH_ECP_384}, {Type: TransADDKE1, ID: ML_KEM_1024}}) {
		t.Fatalf("required offers = %+v", offers)
	}
	for _, entry := range []kexEntry{hybrid768, p384WithMLKEM1024} {
		if !lists.meetsIKE(entry) || !lists.meetsChild(entry, kexEntry{}) || !lists.meetsChild(kexEntry{group: DH_ECP_384}, entry) {
			t.Errorf("listed hybrid %s was refused", kexName(entry))
		}
	}
	for _, entry := range []kexEntry{{group: DH_CURVE25519}, {group: DH_ECP_384, addition: ML_KEM_768}} {
		if lists.meetsIKE(entry) || lists.meetsChild(entry, kexEntry{}) || lists.meetsChild(hybrid768, entry) {
			t.Errorf("unlisted entry %s was admitted", kexName(entry))
		}
	}
	spi := []byte{0, 0, 0, 9}
	for _, entry := range []kexEntry{hybrid768, p384WithMLKEM1024} {
		body := EncodeSA([]Proposal{{Number: 1, Protocol: ProtoESP, SPI: spi, Transforms: []Transform{
			encrAES256, esnNone, {Type: TransDH, ID: entry.group}, {Type: TransADDKE1, ID: entry.addition},
		}}})
		selected, err := selectChildRequestProposal(body, lists.espCiphers(), lists.kexEntries(), entry.group)
		if err != nil || (kexChoice{dh: selected.dh, additions: selected.additions}).entry() != entry {
			t.Errorf("Child SA of %s: %+v, %v", kexName(entry), selected, err)
		}
	}
}

// a rekey of an IKE SA under cap.crypto ike pq required offers and takes p384+mlkem1024 alone, whatever entry made the SA
// so neither end's rekey after a reload that turned it on runs another key exchange
func TestPQRequiredRekeysAnIKESAToP384WithMLKEM1024Alone(t *testing.T) {
	lists := requiredLists(t)
	for _, current := range []kexEntry{
		p384WithMLKEM1024,
		{group: DH_ECP_384, addition: ML_KEM_768},
		{group: DH_CURVE25519, addition: ML_KEM_1024},
		{group: DH_CURVE25519, addition: ML_KEM_768},
		{group: DH_ECP_384},
		{group: DH_CURVE25519},
	} {
		if got := lists.rekeyable(current); !slices.Equal(got, []kexEntry{p384WithMLKEM1024}) {
			t.Errorf("a rekey of an IKE SA of %s may run %v, want p384+mlkem1024 alone", kexName(current), got)
		}
		for _, group := range []uint16{current.group, DH_ECP_384} {
			if got := lists.rekeyEntries(current, group); !slices.Equal(got, []kexEntry{p384WithMLKEM1024}) {
				t.Errorf("a peer's rekey of an IKE SA of %s with its KE payload in group %d is answered from %v, want p384+mlkem1024 alone", kexName(current), group, got)
			}
		}
		suite := SASuite{EncrID: ENCR_AES_GCM_16, EncrKeyBits: 256, PRFID: PRF_HMAC_SHA2_384, DHGroup: current.group, Addition: current.addition}
		offer := lists.ikeRekeyProposals(make([]byte, 8), suite, DH_ECP_384)
		if len(offer) != 1 || !slices.Equal(kexTransforms(offer[0]), []Transform{{Type: TransDH, ID: DH_ECP_384}, {Type: TransADDKE1, ID: ML_KEM_1024}}) {
			t.Errorf("a rekey of an IKE SA of %s offers %+v, want one proposal of P-384 with ML-KEM-1024", kexName(current), offer)
		}
	}
}

// a peer's Child SA creation or rekey under cap.crypto ike pq required runs no key exchange of its own or p384+mlkem1024
// and an offer of any other key exchange is refused
func TestPQRequiredAnswersAChildSAWithP384WithMLKEM1024OrNone(t *testing.T) {
	lists := requiredLists(t)
	spi := []byte{0, 0, 0, 9}
	dhP384 := Transform{Type: TransDH, ID: DH_ECP_384}
	offered := func(transforms ...Transform) []byte {
		return EncodeSA([]Proposal{{Number: 1, Protocol: ProtoESP, SPI: spi, Transforms: append([]Transform{encrAES256, esnNone}, transforms...)}})
	}
	for name, offer := range map[string]struct {
		body  []byte
		group uint16
	}{
		"x25519 alone":            {offered(dhX25519), DH_CURVE25519},
		"p384 alone":              {offered(dhP384), DH_ECP_384},
		"p256 alone":              {offered(dhP256), DH_ECP_256},
		"x25519 with ML-KEM-1024": {offered(dhX25519, Transform{Type: TransADDKE1, ID: ML_KEM_1024}), DH_CURVE25519},
		"p384 with ML-KEM-768":    {offered(dhP384, Transform{Type: TransADDKE1, ID: ML_KEM_768}), DH_ECP_384},
	} {
		if selected, err := selectChildRequestProposal(offer.body, lists.espCiphers(), lists.kexEntries(), offer.group); err == nil {
			t.Errorf("an offer of %s was answered with %+v, want it refused", name, selected)
		}
	}
	selected, err := selectChildRequestProposal(offered(dhP384, Transform{Type: TransADDKE1, ID: ML_KEM_1024}), lists.espCiphers(), lists.kexEntries(), DH_ECP_384)
	if err != nil || (kexChoice{dh: selected.dh, additions: selected.additions}).entry() != p384WithMLKEM1024 {
		t.Errorf("an offer of p384 with ML-KEM-1024 was answered with %+v and %v, want that entry", selected, err)
	}
	if selected, err := selectChildRequestProposal(offered(), lists.espCiphers(), lists.kexEntries(), 0); err != nil || selected.dh.ID != 0 || len(selected.additions) != 0 {
		t.Errorf("an offer of no key exchange was answered with %+v and %v, want SK_d alone", selected, err)
	}
}

// a session whose lists turn to cap.crypto ike pq required while its IKE SA runs another entry deletes the IKE SA at once for a new handshake under them
// no rekey jitter passes first and no rekey keeps that SA's keys in use meanwhile
func TestPQRequiredReplacesAnIKESAOfAnotherEntryAtOnce(t *testing.T) {
	bubble.Run(testPQRequiredReplacesAnIKESAOfAnotherEntryAtOnce)(t)
}

func testPQRequiredReplacesAnIKESAOfAnotherEntryAtOnce(t *testing.T) {
	dialed := &recorder{}
	h := newResponderHarness(t, nil)
	cfg, dialing := listedConfig(h, dialed.record)
	initiator, responder := dialPaused(t, h, cfg)
	runSession(t, responder)
	run := runSession(t, initiator)
	suite := initiator.Suite().IKE()
	if strings.HasSuffix(suite, "/p384+mlkem1024") {
		t.Fatalf("the session runs %s before pq required, which measures nothing", suite)
	}
	required := requiredLists(t)
	dialing.Store(&required)
	initiator.SuitesChanged()
	awaitRecorded(t, dialed, "ike.suite.unlisted "+dialedPair+" sa=ike suite="+suite+" action=replace")
	if err := endedWithin(t, run, "dialing"); err == nil || !strings.Contains(err.Error(), "pq.kex required") {
		t.Errorf("the session ended with %v, want its IKE SA deleted under pq required", err)
	}
}

// a Child SA under cap.crypto ike pq required meets it where its own key exchanges are p384+mlkem1024, or where it ran none and the IKE SA whose SK_d keyed it is of p384+mlkem1024
// so one keyed under the IKE SA a rekey since replaced is judged by that SA, and the Child SA it replaced is judged while it still drains
func TestPQUnmetJudgesAChildSAByTheIKESAThatKeyedIt(t *testing.T) {
	required := requiredLists(t)
	ctx := &ikeContext{suite: SASuite{EncrID: ENCR_AES_GCM_16, EncrKeyBits: 256, PRFID: PRF_HMAC_SHA2_384, DHGroup: DH_ECP_384, Addition: ML_KEM_1024}}
	child := ChildSA{EncrID: ENCR_AES_GCM_16, EncrKeyBits: 256, LocalSPI: 21, RemoteSPI: 22}
	retiring := ChildSA{EncrID: ENCR_AES_GCM_16, EncrKeyBits: 256, LocalSPI: 23, RemoteSPI: 24}
	hybrid768, x25519 := kexEntry{group: DH_CURVE25519, addition: ML_KEM_768}, kexEntry{group: DH_CURVE25519}
	for name, test := range map[string]struct {
		child, retiring keyedEntry
		unmet           bool
	}{
		"keyed under an IKE SA of the entry":             {child: keyedEntry{spi: 21, keying: p384WithMLKEM1024}},
		"keyed under an IKE SA a rekey replaced":         {child: keyedEntry{spi: 21, keying: hybrid768}, unmet: true},
		"keyed by the entry of its own":                  {child: keyedEntry{spi: 21, keying: x25519, entry: p384WithMLKEM1024}},
		"keyed by a classical exchange of its own":       {child: keyedEntry{spi: 21, keying: p384WithMLKEM1024, entry: x25519}, unmet: true},
		"keyed by no record":                             {child: keyedEntry{spi: 99, keying: p384WithMLKEM1024}, unmet: true},
		"draining a Child SA keyed under another entry":  {child: keyedEntry{spi: 21, keying: p384WithMLKEM1024}, retiring: keyedEntry{spi: 23, keying: x25519}, unmet: true},
		"draining a Child SA keyed under the same entry": {child: keyedEntry{spi: 21, keying: p384WithMLKEM1024}, retiring: keyedEntry{spi: 23, keying: p384WithMLKEM1024}},
	} {
		s := &Session{current: ctx, child: child, childKex: test.child, suites: func() Suites { return required }}
		if test.retiring.spi != 0 {
			s.retiring, s.retiringKex = retiring, test.retiring
		}
		if err := s.PQUnmet(); (err != nil) != test.unmet || err != nil && !errors.Is(err, ErrPQUnmet) {
			t.Errorf("a session %s gave %v, want unmet %t", name, err, test.unmet)
		}
		s.suites = func() Suites { return Suites{} }
		if err := s.PQUnmet(); err != nil {
			t.Errorf("a session %s under pq preferred gave %v", name, err)
		}
	}
	s := &Session{current: &ikeContext{suite: SASuite{EncrID: ENCR_AES_GCM_16, EncrKeyBits: 256, PRFID: PRF_HMAC_SHA2_384, DHGroup: DH_CURVE25519, Addition: ML_KEM_768}},
		suites: func() Suites { return required }}
	if err := s.PQUnmet(); err == nil || !strings.Contains(err.Error(), "ike SA aes256gcm/sha384/x25519+mlkem768") {
		t.Errorf("an IKE SA of x25519+mlkem768 gave %v, want it named", err)
	}
}

// a Child SA cap.crypto ike pq required refuses is never installed, whichever exchange made it, and the session checks its SAs against the lists
func TestPQRequiredNeverInstallsAChildSAItRefuses(t *testing.T) {
	required := requiredLists(t)
	installed := 0
	s := &Session{suites: func() Suites { return required }, rechecks: make(chan struct{}, 1)}
	s.SetChildHandler(func(ChildSA) error { installed++; return nil })
	for _, keyed := range []keyedEntry{
		{keying: kexEntry{group: DH_CURVE25519, addition: ML_KEM_768}},
		{keying: kexEntry{group: DH_ECP_384}},
		{keying: p384WithMLKEM1024, entry: kexEntry{group: DH_ECP_384}},
	} {
		err := s.replaceKeyedChild(ChildSA{LocalSPI: 31, RemoteSPI: 32}, keyed.keying, keyed.entry, nil)
		if !errors.Is(err, ErrPQUnmet) {
			t.Errorf("a Child SA keyed by %s was refused with %v, want %v", keyedBy(keyed), err, ErrPQUnmet)
		}
	}
	if installed != 0 || s.child.LocalSPI != 0 {
		t.Errorf("%d refused Child SAs reached the dataplane and the session holds %+v", installed, s.child)
	}
	if len(s.rechecks) != 1 {
		t.Error("a refused Child SA asked for no check of the session's SAs")
	}
}

// a reload that turns cap.crypto ike pq required on while a peer's classical Child SA exchange on an IKE SA of p384+mlkem1024 installs its SA leaves no Child SA pq required refuses in a session its check keeps
// the reload stores its lists right after the install reads them and checks the session at once, or once the install returns where the install still holds the session's Child SA lock
func TestPQRequiredTurnedOnAsAChildSAInstallsLeavesNoChildSAItRefuses(t *testing.T) {
	bubble.Run(testPQRequiredTurnedOnAsAChildSAInstallsLeavesNoChildSAItRefuses)(t)
}

func testPQRequiredTurnedOnAsAChildSAInstallsLeavesNoChildSAItRefuses(t *testing.T) {
	mux, _ := lifecycleMuxes(t)
	preferred, required := Suites{}, requiredLists(t)
	lists, reloaded := &preferred, false
	var check error
	checked := false
	s := &Session{mux: mux, current: &ikeContext{suite: SASuite{EncrID: ENCR_AES_GCM_16, EncrKeyBits: 256, PRFID: PRF_HMAC_SHA2_384, DHGroup: DH_ECP_384, Addition: ML_KEM_1024}}}
	s.suites = func() Suites {
		read := *lists
		if !reloaded {
			reloaded, lists = true, &required
			if s.childMu.TryRLock() {
				s.childMu.RUnlock()
				check, checked = s.PQUnmet(), true
			}
		}
		return read
	}
	err := s.replaceKeyedChild(ChildSA{EncrID: ENCR_AES_GCM_16, EncrKeyBits: 256, LocalSPI: 41, RemoteSPI: 42}, p384WithMLKEM1024, kexEntry{group: DH_ECP_384}, s.current)
	if !reloaded {
		t.Fatal("the Child SA install read no lists")
	}
	if !checked {
		check = s.PQUnmet()
	}
	if held := s.PQUnmet(); check == nil && held != nil {
		t.Errorf("the reload's check kept the session, and the Child SA install it raced returned %v and left the session holding %v", err, held)
	}
}

// a peer's IKE SA rekey answered before a reload turned pq required on and completed after it has the session check its SAs once the new SA is in force
// the reload's own check of the session ran while the SA that rekey replaces was the one in force
func TestPQRequiredChecksAPeersIKESAMadeAfterTheReload(t *testing.T) {
	bubble.Run(testPQRequiredChecksAPeersIKESAMadeAfterTheReload)(t)
}

func testPQRequiredChecksAPeersIKESAMadeAfterTheReload(t *testing.T) {
	s, _ := answeringChain(t, chainSuite, chainLists)
	s.rechecks = make(chan struct{}, 1)
	ctx := s.current
	peer, request := newPeerRekey(t, hybridOffer, drawnOctets(t, 32))
	peer.rekey(t, s.handleIKERekey, ctx, request)
	select {
	case <-s.rechecks:
	default:
	}
	required := requiredLists(t)
	s.suites = func() Suites { return required }
	if answer, err := peer.followup(t, s, ctx, ML_KEM_768, peer.link); err != nil || findType(answer, PayloadKE) == nil {
		t.Fatalf("the peer's IKE_FOLLOWUP_KE drew %v, %v, want KEr", payloadTypes(answer), err)
	}
	if current, _ := s.contexts(); current == ctx {
		t.Fatal("the peer's rekey left the SA it replaces in force")
	}
	if len(s.rechecks) != 1 {
		t.Error("an IKE SA of x25519+mlkem768 placed under pq required asked for no check of the session's SAs")
	}
	if err := s.PQUnmet(); !errors.Is(err, ErrPQUnmet) {
		t.Errorf("the session holding it gave %v, want %v", err, ErrPQUnmet)
	}
}
