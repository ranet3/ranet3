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

// a daemon preferring ML-DSA authenticates under it with a peer whose record enrolls the set and that prefers it too, and under Ed25519 with a peer whose record enrolls Ed25519 alone, whichever of them dials
// draft-ietf-ipsecme-ikev2-pqc-auth-12 section 8: "When such authentication is optional, an implementation may use a traditional signature algorithm when a suitable PQC signature algorithm cannot be negotiated."
func TestDaemonPreferringMLDSAMeetsEachPeerUnderWhatItsRecordEnrolls(t *testing.T) {
	for _, peer := range []struct {
		name     string
		enrolled bool
		want     string
	}{
		{"Ed25519-only peer", false, "ed25519"},
		{"peer preferring mldsa65", true, "mldsa65"},
	} {
		for _, dialing := range []int{0, 1} {
			t.Run(fmt.Sprintf("%s, node %d dialing", peer.name, dialing), func(t *testing.T) {
				alpha, bravo := newSignedMesh(t, trustdoc.MLDSA65, [2]bool{true, peer.enrolled})
				nodes := []*loopbackNode{alpha, bravo}
				cfgs := []config.Config{*alpha.cfg, *bravo.cfg}
				cfgs[1-dialing].Dial.To = nil
				setServingConfig(alpha.client, withSig(t, alpha, cfgs[0], "preferred", "mldsa65", "ed25519"))
				if peer.enrolled {
					setServingConfig(bravo.client, withSig(t, bravo, cfgs[1], "preferred", "mldsa65", "ed25519"))
				} else {
					setServingConfig(bravo.client, &cfgs[1])
				}
				nodes[dialing].client.dialRetry = pqRedial
				run(t, alpha, bravo)
				waitFor(t, convergeBudget, "a session under "+peer.want+" at both ends", func() bool {
					return authenticatedUnder(alpha, peer.want) && authenticatedUnder(bravo, peer.want)
				})
			})
		}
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
