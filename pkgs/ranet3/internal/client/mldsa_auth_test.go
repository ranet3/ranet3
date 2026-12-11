// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// newSignedMesh is newLoopbackMeshKeyed where each node enrolled holds an ML-DSA key of set beside its Ed25519 key, both in the signed document and in its auth.keys
func newSignedMesh(t *testing.T, set trustdoc.DeviceAlgorithm, enrolled [2]bool) (alpha, bravo *loopbackNode) {
	t.Helper()
	retryPort(t, "bind", func() (err error) {
		alpha, bravo, err = trySignedMesh(t, set, enrolled)
		return err
	})
	return alpha, bravo
}

func trySignedMesh(t *testing.T, set trustdoc.DeviceAlgorithm, enrolled [2]bool) (_, _ *loopbackNode, err error) {
	t.Helper()
	nodes, keys, document := writeKeyedMesh(t, [2]uint16{freeUDPPort(t), freeUDPPort(t)}, [2]string{"127.0.0.1", "127.0.0.1"}, true)
	info, err := set.Info()
	if err != nil {
		t.Fatal(err)
	}
	var signers [2][]trustdoc.DeviceSigner
	var paths [2]string
	for i, node := range nodes {
		signers[i], paths[i] = []trustdoc.DeviceSigner{testSigner(keys[i])}, node.cfg.Auth.Keys[0]
		if !enrolled[i] {
			continue
		}
		seed := make([]byte, mldsa.PrivateKeySize)
		rand.Read(seed)
		key, err := mldsa.NewPrivateKey(info.Parameters, seed)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalPKIXPublicKey(key.Public())
		if err != nil {
			t.Fatal(err)
		}
		document.Nodes[i].Keys = []string{base64.StdEncoding.EncodeToString(der)}
		signers[i] = append(signers[i], trustdoc.DeviceSigner{Algorithm: set, Key: key})
		paths[i] += ", " + generatedDevicePath(t, key)
	}
	trustPath := nodes[0].cfg.Auth.Trust
	firstSignedRoster(t, trustPath, document)
	for i, node := range nodes {
		node.cfg = writeLoopbackConfig(t, node, nodes[1-i], paths[i], trustPath, []string{node.prefix.String()})
	}
	for i, node := range nodes {
		loaded, err := LoadTrust(node.cfg, filepath.Dir(node.configPath), nil, nil, &TrustChecks{
			Members: func(index *trustdoc.Index) error {
				_, err := checkTrustMembership(node.cfg, signers[i], index)
				return err
			},
		})
		if err != nil || !loaded.Applies {
			t.Fatalf("%s: signed initial trust: %+v, %v", node.name, loaded, err)
		}
		client, err := newClient(node.cfg, signers[i][0], loaded.Index, netstack.NewRoutesOnly(), nil, node.events)
		if err != nil {
			for _, built := range nodes[:i] {
				built.client.Close()
			}
			return nil, nil, fmt.Errorf("%s: %w", node.name, err)
		}
		client.privateKeys = signers[i]
		node.client = client
		// a client the test never runs keeps each dialer a reload starts on it until it closes
		t.Cleanup(func() { _ = client.Close() })
		setSignedServing(client, node.cfg, filepath.Dir(node.configPath), loaded)
	}
	return nodes[0], nodes[1], nil
}

// withSig is cfg writing cap.crypto.ike.sig and pq.sig, which writes to its file and loads back
func withSig(t *testing.T, node *loopbackNode, cfg config.Config, pq string, sig ...string) *config.Config {
	t.Helper()
	cfg.Cap.Crypto = &ike.Crypto{IKE: ike.IKESuites{Sig: sig, PQ: ike.PQPolicy{Sig: pq}}}
	writeConfig(t, node.configPath, &cfg)
	loaded, err := config.Load(node.configPath)
	if err != nil {
		t.Fatalf("%s: %v", node.name, err)
	}
	return loaded
}

// authenticatedUnder reports whether node holds one session, both of whose AUTH payloads were signed under name
func authenticatedUnder(node *loopbackNode, name string) bool {
	held := node.client.Sessions()
	return len(held) == 1 && held[0].IKEAuth == name && held[0].IKEPeerAuth == name
}

// two daemons under cap.crypto.ike.pq.sig required and a sig list of one ML-DSA set authenticate under it, whichever of them dials
// the session keeps both AUTH algorithms through rekeys of its IKE SA and Child SA, and the session a reconnect makes is under the set again
// draft-ietf-ipsecme-ikev2-pqc-auth-12 section 4: "This document specifies the use of the ML-DSA algorithm in IKEv2 at three security levels: ML-DSA-44, ML-DSA-65, and ML-DSA-87."
func TestDaemonsAuthenticateUnderEachMLDSASetInEitherRole(t *testing.T) {
	for _, set := range []trustdoc.DeviceAlgorithm{trustdoc.MLDSA44, trustdoc.MLDSA65, trustdoc.MLDSA87} {
		info, _ := set.Info()
		for _, dialing := range []int{0, 1} {
			t.Run(fmt.Sprintf("%s dialed by node %d", info.Name, dialing), func(t *testing.T) {
				alpha, bravo := newSignedMesh(t, set, [2]bool{true, true})
				nodes := []*loopbackNode{alpha, bravo}
				dialer, answerer := nodes[dialing], nodes[1-dialing]
				quiet := *answerer.cfg
				quiet.Dial.To = nil
				setServingConfig(dialer.client, withSig(t, dialer, *dialer.cfg, "required", info.Name))
				setServingConfig(answerer.client, withSig(t, answerer, quiet, "required", info.Name))
				dialer.client.dialRetry = pqRedial
				run(t, alpha, bravo)
				waitFor(t, convergeBudget, "a session under "+info.Name+" at both ends", func() bool {
					return authenticatedUnder(alpha, info.Name) && authenticatedUnder(bravo, info.Name)
				})
				if held := dialer.client.Sessions(); held[0].Role != "initiator" || !held[0].IKEFragments {
					t.Errorf("the dialer reports its session as %+v", held[0])
				}
				status, err := json.Marshal(dialer.client.Status())
				if err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(string(status), `"ike_pq":{"kex":"preferred","sig":"required"}`) {
					t.Errorf("the dialer's status names no pq.sig required: %s", status)
				}
				for _, node := range nodes {
					held := node.client.sessions.snapshot()
					if len(held) != 1 {
						t.Fatalf("%s holds %d sessions", node.name, len(held))
					}
					if err := held[0].session.RekeyIKE(); err != nil {
						t.Fatalf("%s could not rekey its IKE SA: %v", node.name, err)
					}
					if err := held[0].session.RekeyChild(); err != nil {
						t.Fatalf("%s could not rekey its Child SA: %v", node.name, err)
					}
					if !authenticatedUnder(node, info.Name) {
						t.Errorf("%s reports its session as %+v after the rekeys", node.name, node.client.Sessions())
					}
				}
				established := func() int { return len(recorded(dialer.events, "ike.session.established")) }
				before := established()
				dialer.client.sessions.closeMatching("", true)
				waitFor(t, convergeBudget, "the dialer making a second session under "+info.Name, func() bool {
					return established() > before && authenticatedUnder(alpha, info.Name) && authenticatedUnder(bravo, info.Name)
				})
			})
		}
	}
}

// a daemon requiring ML-DSA and an Ed25519-only peer make no session: its own dial goes no further than its configuration, and the AUTH of the peer's dial is refused
// draft-ietf-ipsecme-ikev2-pqc-auth-12 section 8: "When such authentication is mandatory, an implementation MUST NOT fall back to authentication using a traditional algorithm if a suitable PQC signature algorithm cannot be negotiated."
func TestDaemonRequiringMLDSAMakesNoSessionWithAnEd25519OnlyPeer(t *testing.T) {
	alpha, bravo := newSignedMesh(t, trustdoc.MLDSA65, [2]bool{true, false})
	setServingConfig(alpha.client, withSig(t, alpha, *alpha.cfg, "required", "mldsa65"))
	alpha.client.dialRetry, bravo.client.dialRetry = pqRedial, pqRedial
	run(t, alpha, bravo)
	failed := func(node *loopbackNode, kind, want string) func() bool {
		return func() bool {
			return slices.ContainsFunc(recorded(node.events, kind), func(event control.Event) bool { return strings.Contains(event.Attrs["err"], want) })
		}
	}
	waitFor(t, convergeBudget, "alpha's dial refused by its configuration", failed(alpha, "dial.failed", "holds no algorithm both of a local key and of a key in the peer's record"))
	waitFor(t, convergeBudget, "alpha refusing bravo's Ed25519 AUTH", failed(alpha, "ike.handshake.failed", "the peer's AUTH is signed under ed25519, which cap.crypto.ike.sig leaves out"))
	waitFor(t, convergeBudget, "bravo's dial refused with AUTHENTICATION_FAILED", failed(bravo, "dial.failed", fmt.Sprintf("notify type %d", ike.N_AUTHENTICATION_FAILED)))
	if a, b := alpha.client.Sessions(), bravo.client.Sessions(); len(a) != 0 || len(b) != 0 {
		t.Errorf("alpha holds %+v and bravo %+v", a, b)
	}
}

// recordedWith reports whether node recorded an event of kind whose err holds want
func recordedWith(node *loopbackNode, kind, want string) func() bool {
	return func() bool {
		return slices.ContainsFunc(recorded(node.events, kind), func(event control.Event) bool { return strings.Contains(event.Attrs["err"], want) })
	}
}

// authenticatedAs reports whether node holds one session whose AUTH payloads were signed under local at this end and remote at the peer
func authenticatedAs(node *loopbackNode, local, remote string) bool {
	held := node.client.Sessions()
	return len(held) == 1 && held[0].IKEAuth == local && held[0].IKEPeerAuth == remote
}

// sigEnd is one end of TestMixedSigListsMeetInTheRolloutOrderAndFailClosedOutOfIt: whether its record enrolls ML-DSA-65 beside Ed25519, its pq.sig and its sig list, nil for the default
type sigEnd struct {
	enrolled bool
	pq       string
	sig      []string
}

// a peer verifies only under its own sig list, which neither its record nor the wire shows, so two ends meet where the rollout order holds: each lists ML-DSA-65 after ed25519 before either lists it first, and a peer lists it first before the other end requires it
// out of that order the end whose AUTH the other refuses fails closed, under no other algorithm, and both ends name the refused algorithm: the refusing end as the peer's, in its dial.failed where it dialed and in ike.handshake.failed where it answered, and the refused end as its own, in its dial.failed where it dialed and in ike.session.ended where it answered
// draft-ietf-ipsecme-ikev2-pqc-auth-12 section 8: "When such authentication is mandatory, an implementation MUST NOT fall back to authentication using a traditional algorithm if a suitable PQC signature algorithm cannot be negotiated."
func TestMixedSigListsMeetInTheRolloutOrderAndFailClosedOutOfIt(t *testing.T) {
	preferring := sigEnd{true, "preferred", []string{"mldsa65", "ed25519"}}
	after := sigEnd{true, "preferred", []string{"ed25519", "mldsa65"}}
	requiring := sigEnd{true, "required", []string{"mldsa65"}}
	for _, test := range []struct {
		name         string
		alpha, bravo sigEnd
		// auth is the algorithms of alpha's AUTH and of bravo's where the two meet
		auth [2]string
		// refused is the algorithm of the AUTH the end at refuser refuses where they do not
		refused string
		refuser int
	}{
		{"preferring against an Ed25519-only peer", preferring, sigEnd{}, [2]string{"ed25519", "ed25519"}, "", 0},
		{"preferring against a peer preferring the set", preferring, preferring, [2]string{"mldsa65", "mldsa65"}, "", 0},
		{"both listing the set after ed25519", after, after, [2]string{"ed25519", "ed25519"}, "", 0},
		{"preferring against a peer listing the set after ed25519", preferring, after, [2]string{"mldsa65", "ed25519"}, "", 0},
		{"requiring against a peer preferring the set", requiring, preferring, [2]string{"mldsa65", "mldsa65"}, "", 0},
		{"preferring against a peer keeping ed25519 alone", preferring, sigEnd{enrolled: true}, [2]string{}, "mldsa65", 1},
		{"requiring against a peer listing the set after ed25519", requiring, after, [2]string{}, "ed25519", 0},
	} {
		for _, dialing := range []int{0, 1} {
			t.Run(fmt.Sprintf("%s, node %d dialing", test.name, dialing), func(t *testing.T) {
				alpha, bravo := newSignedMesh(t, trustdoc.MLDSA65, [2]bool{test.alpha.enrolled, test.bravo.enrolled})
				nodes := []*loopbackNode{alpha, bravo}
				for i, end := range []sigEnd{test.alpha, test.bravo} {
					cfg := *nodes[i].cfg
					if i != dialing {
						cfg.Dial.To = nil
					}
					if end.sig == nil {
						setServingConfig(nodes[i].client, &cfg)
						continue
					}
					setServingConfig(nodes[i].client, withSig(t, nodes[i], cfg, end.pq, end.sig...))
				}
				nodes[dialing].client.dialRetry = pqRedial
				run(t, alpha, bravo)
				if test.refused == "" {
					waitFor(t, convergeBudget, fmt.Sprintf("a session of alpha's AUTH under %s and bravo's under %s", test.auth[0], test.auth[1]), func() bool {
						return authenticatedAs(alpha, test.auth[0], test.auth[1]) && authenticatedAs(bravo, test.auth[1], test.auth[0])
					})
					return
				}
				refuser, refused := nodes[test.refuser], nodes[1-test.refuser]
				theirs := fmt.Sprintf("the peer's AUTH is signed under %s, which cap.crypto.ike.sig leaves out", test.refused)
				own := "answering this end's AUTH signed under " + test.refused
				if dialing == test.refuser {
					waitFor(t, convergeBudget, "the dialer refusing the answer's AUTH", recordedWith(refuser, "dial.failed", theirs))
					waitFor(t, convergeBudget, "the answering end naming its refused AUTH as its session ends", recordedWith(refused, "ike.session.ended", own))
				} else {
					waitFor(t, convergeBudget, "the answering end refusing the request's AUTH", recordedWith(refuser, "ike.handshake.failed", theirs))
					waitFor(t, convergeBudget, "the dialer naming its refused AUTH", recordedWith(refused, "dial.failed", own))
				}
				// the dialer redials every pqRedial, so the refusing end is read across three of its attempts
				for deadline := time.Now().Add(3 * pqRedial); time.Now().Before(deadline); time.Sleep(pqRedial / 10) {
					if held := refuser.client.Sessions(); len(held) != 0 {
						t.Fatalf("the refusing end holds %+v", held)
					}
				}
			})
		}
	}
}

// a session whose handshake ends while a reload narrows cap.crypto.ike.sig past the algorithm of one of its AUTH payloads is refused at adoption
// the test holds bravo's session set, so bravo's first session, under Ed25519 at both ends, waits in adopt with its handshake done, outside the set the reload's sweep reads
func TestSessionAdoptedAfterTheSigListNarrowsIsRefused(t *testing.T) {
	alpha, bravo := newSignedMesh(t, trustdoc.MLDSA65, [2]bool{true, true})
	quiet := *bravo.cfg
	quiet.Dial.To = nil
	setServingConfig(bravo.client, &quiet)
	required := withSig(t, bravo, quiet, "required", "mldsa65")
	// a second dial comes after this test gives up
	alpha.client.dialRetry = 2 * convergeBudget
	unlock := lockAfterDecision(bravo.client.sessions)
	defer unlock()
	run(t, alpha, bravo)
	waitFor(t, convergeBudget, "bravo's first session waiting for its session set in adopt", waitingInAdopt)
	setServingConfig(bravo.client, required)
	unlock()
	waitFor(t, convergeBudget, "bravo refusing the session at adoption", func() bool {
		return slices.ContainsFunc(recorded(bravo.events, "ike.session.revoked"), func(event control.Event) bool {
			return event.Attrs["reason"] == "handshake" && strings.Contains(event.Attrs["err"], "cap.crypto.ike.sig leaves out an algorithm an AUTH of the session was signed under")
		})
	})
	if held := bravo.client.Sessions(); len(held) != 0 {
		t.Errorf("bravo holds %+v, want the session the narrower list refuses gone", held)
	}
}

// a reload requiring ML-DSA closes, before it returns, a session either AUTH of which was Ed25519, and the session the two ends make once both require it is under ML-DSA
func TestReloadRequiringMLDSAClosesAnEd25519Session(t *testing.T) {
	alpha, bravo := newSignedMesh(t, trustdoc.MLDSA65, [2]bool{true, true})
	quiet := *bravo.cfg
	quiet.Dial.To = nil
	setServingConfig(bravo.client, &quiet)
	alpha.client.dialRetry = pqRedial
	run(t, alpha, bravo)
	waitFor(t, convergeBudget, "an Ed25519 session at both ends", func() bool {
		return authenticatedUnder(alpha, "ed25519") && authenticatedUnder(bravo, "ed25519")
	})
	withSig(t, bravo, quiet, "required", "mldsa65")
	if err := bravo.client.ReloadFrom(bravo.configPath); err != nil {
		t.Fatalf("a reload requiring ML-DSA was refused: %v", err)
	}
	if held := bravo.client.Sessions(); len(held) != 0 {
		t.Errorf("bravo still holds %+v once the reload requiring ML-DSA returned", held)
	}
	revoked := recorded(bravo.events, "ike.session.revoked")
	if len(revoked) != 1 || revoked[0].Attrs["reason"] != "reload" || !strings.Contains(revoked[0].Attrs["err"], "cap.crypto.ike.sig leaves out an algorithm an AUTH of the session was signed under") {
		t.Errorf("bravo recorded the session it closed as %+v", revoked)
	}
	if applied := recorded(bravo.events, "daemon.reload"); len(applied) != 1 || !slices.Equal(slices.DeleteFunc(strings.Split(applied[0].Attrs["applied"], ","), func(key string) bool { return !strings.HasPrefix(key, "cap.crypto") }), []string{"cap.crypto.ike.sig", "cap.crypto.ike.pq.sig"}) {
		t.Errorf("bravo recorded the reload as %+v", applied)
	}
	withSig(t, alpha, *alpha.cfg, "preferred", "mldsa65", "ed25519")
	if err := alpha.client.ReloadFrom(alpha.configPath); err != nil {
		t.Fatalf("a reload preferring ML-DSA was refused: %v", err)
	}
	waitFor(t, convergeBudget, "a session under ML-DSA-65 at both ends", func() bool {
		return authenticatedUnder(alpha, "mldsa65") && authenticatedUnder(bravo, "mldsa65")
	})
}

// a reload naming in cap.crypto.ike.sig no algorithm of a key auth.keys holds is refused, as is one whose aliases with the largest AUTH it signs pass the budget of the IPv4 floor
// the same aliases load under ML-DSA-44 or Ed25519, whose AUTH leaves them room
func TestReloadRefusesASigListWithoutAKeyAndAliasesPastTheBudget(t *testing.T) {
	alpha, bravo := newSignedMesh(t, trustdoc.MLDSA87, [2]bool{true, false})
	withSig(t, bravo, *bravo.cfg, "required", "mldsa87")
	if err := bravo.client.ReloadFrom(bravo.configPath); err == nil || !strings.Contains(err.Error(), "cap.crypto.ike.sig names mldsa87, and auth.keys holds a key of none of them") {
		t.Errorf("a sig list of no held key reloaded with %v", err)
	}
	peer := identity.MustParse("example/" + bravo.name + ":0")
	aliased := *alpha.cfg
	aliased.Auth.Aliases = ike.Aliases{
		Remote: ike.RemoteAliases{FQDN: map[string]identity.Identity{strings.Repeat("s", 4096): peer}},
		Local:  map[string]ike.LocalAlias{peer.String(): {KeyID: strings.Repeat("ab", 4096)}},
	}
	withSig(t, alpha, aliased, "required", "mldsa87")
	if err := alpha.client.ReloadFrom(alpha.configPath); err == nil || !strings.Contains(err.Error(), "pass the 11383 octets an IKE_AUTH request carries at the IPv4 floor of 576") {
		t.Errorf("aliases past the budget of ML-DSA-87 reloaded with %v", err)
	}
	withSig(t, alpha, aliased, "preferred", "ed25519")
	if err := alpha.client.ReloadFrom(alpha.configPath); err != nil {
		t.Errorf("the longest aliases under Ed25519 were refused: %v", err)
	}
}

// a dialer a reload starts on a client of a signed mesh ends with the test that built the client
func TestSignedMeshDialerEndsWithItsTest(t *testing.T) {
	dialerEndsWithItsTest(t, func(t *testing.T) *loopbackNode {
		alpha, _ := newSignedMesh(t, trustdoc.MLDSA87, [2]bool{true, false})
		return alpha
	})
}
