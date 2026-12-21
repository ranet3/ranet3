// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// hybridKex is the hybrid entry the default kex list puts first
const hybridKex = "x25519+mlkem768"

// newPQTrio builds three nodes on 127.0.0.1, each on a key of its own in one
// signed document: an answering node that dials nobody and two nodes that dial
// it. crypto gives each its cap.crypto, nil for the default lists, the
// answering node first. It retries with fresh ports as newLoopbackMesh does.
func newPQTrio(t *testing.T, crypto [3]*ike.Crypto) (answering, first, second *loopbackNode) {
	t.Helper()
	var nodes []*loopbackNode
	retryPort(t, "bind", func() (err error) {
		nodes, err = tryPQTrio(t, crypto)
		return err
	})
	return nodes[0], nodes[1], nodes[2]
}

func tryPQTrio(t *testing.T, crypto [3]*ike.Crypto) ([]*loopbackNode, error) {
	t.Helper()
	mesh := meshCounter.Add(1)
	nodes := make([]*loopbackNode, 3)
	keys := make([]ed25519.PrivateKey, 3)
	publics := make([]string, 3)
	address := "127.0.0.1"
	var document trustdoc.Document
	for i, role := range []string{"answering", "hybrid", "classical"} {
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalPKIXPublicKey(public)
		if err != nil {
			t.Fatal(err)
		}
		keys[i], publics[i] = private, base64.StdEncoding.EncodeToString(der)
		nodes[i] = &loopbackNode{name: fmt.Sprintf("%s-%d", role, mesh), port: freeUDPPort(t), prefix: netip.MustParsePrefix(fmt.Sprintf("fd00:%x::/64", 0xa+i))}
		id := "0"
		document.Nodes = append(document.Nodes, trustdoc.Node{
			Name: "example/" + nodes[i].name, Key: &publics[i],
			Endpoints: []trustdoc.Endpoint{{ID: &id, Family: "ip4", Address: &address, Port: uint32(nodes[i].port)}},
		})
	}
	slices.SortFunc(document.Nodes, func(a, b trustdoc.Node) int { return strings.Compare(a.Name, b.Name) })
	dir := t.TempDir()
	trustPath := filepath.Join(dir, "trust.cose")
	firstSignedRoster(t, trustPath, document)
	for i, node := range nodes {
		keyPath := filepath.Join(dir, node.name+".pem")
		writeKey(t, keyPath, keys[i])
		node.configPath = filepath.Join(dir, node.name+".yaml")
		peer := nodes[0]
		if i == 0 {
			peer = nodes[1]
		}
		cfg := writeLoopbackConfig(t, node, peer, keyPath, trustPath, []string{node.prefix.String()})
		if i == 0 {
			cfg.Dial.To = nil
		}
		cfg.Cap.Crypto = crypto[i]
		writeConfig(t, node.configPath, cfg)
		loaded, err := config.Load(node.configPath)
		if err != nil {
			t.Fatalf("%s: %v", node.name, err)
		}
		node.cfg, node.events = loaded, events.New()
	}
	for i, node := range nodes {
		loaded, err := LoadTrust(node.cfg, filepath.Dir(node.configPath), nil, nil, &TrustChecks{
			Members: func(index *trustdoc.Index) error { return ValidateTrustReplacement(node.cfg, keys[i], index) },
		})
		if err != nil || !loaded.Applies {
			t.Fatalf("%s: signed initial trust: %+v, %v", node.name, loaded, err)
		}
		requested, _, err := prepareStartup(node.cfg, "")
		if err != nil {
			for _, built := range nodes[:i] {
				built.client.Close()
			}
			t.Fatalf("%s: prepare startup: %v", node.name, err)
		}
		client, err := newClient(node.cfg, requested, testSigner(keys[i]), loaded.Index, netstack.NewRoutesOnly(), nil, node.events)
		if err != nil {
			for _, built := range nodes[:i] {
				built.client.Close()
			}
			return nil, fmt.Errorf("%s: %w", node.name, err)
		}
		node.client = client
		// a client the test never runs keeps each dialer a reload starts on it until it closes
		t.Cleanup(func() { _ = client.Close() })
		setSignedServing(client, node.cfg, filepath.Dir(node.configPath), loaded)
	}
	return nodes, nil
}

// sessionWith is node's session with peer as its control socket reports it
func sessionWith(node, peer *loopbackNode) (control.Session, bool) {
	for _, held := range node.client.Sessions() {
		if identity.Names(held.Peer, peer.name) {
			return held, true
		}
	}
	return control.Session{}, false
}

// a node that turns cap.crypto.ike.pq.kex required on with a hybrid kex list
// while a hybrid peer and a classical peer are connected cuts the classical
// peer's session off in the reload and keeps the hybrid one on its path and
// start. It rekeys the hybrid session under the policy, and refuses the
// classical peer's next handshake
func TestPQRequiredKeepsAHybridPeerAndRefusesAClassicalOne(t *testing.T) {
	preferred := &ike.Crypto{IKE: ike.IKESuites{Kex: []string{hybridKex, "x25519"}}}
	classicalOnly := &ike.Crypto{IKE: ike.IKESuites{Kex: []string{"x25519"}}}
	answering, hybrid, classical := newPQTrio(t, [3]*ike.Crypto{preferred, nil, classicalOnly})
	hybrid.client.dialRetry = pqRedial
	classical.client.dialRetry = pqRedial
	run(t, answering, hybrid, classical)
	waitFor(t, convergeBudget, "the answering node's sessions with both peers", func() bool {
		h, heldH := sessionWith(answering, hybrid)
		c, heldC := sessionWith(answering, classical)
		return heldH && heldC && h.IKEKex == hybridKex && c.IKEKex == "x25519"
	})
	kept, _ := sessionWith(answering, hybrid)

	required := *answering.cfg
	required.Cap.Crypto = &ike.Crypto{IKE: ike.IKESuites{Kex: []string{hybridKex}}}
	writeRequired(t, answering.configPath, &required)
	if err := answering.client.ReloadFrom(answering.configPath); err != nil {
		t.Fatalf("a reload turning pq required on was refused: %v", err)
	}
	if held := answering.client.Sessions(); len(held) != 1 || held[0].Path != kept.Path || !held[0].StartedAt.Equal(kept.StartedAt) || held[0].IKEKex != hybridKex {
		t.Fatalf("the answering node holds %+v once the reload returned, want the hybrid session %+v alone", held, kept)
	}
	revoked := recorded(answering.events, "ike.session.revoked")
	if len(revoked) != 1 || !identity.Names(revoked[0].Attrs["peer"], classical.name) || revoked[0].Attrs["reason"] != "reload" || !strings.Contains(revoked[0].Attrs["err"], "pq.kex required") {
		t.Errorf("the answering node recorded the reload's cut as %+v", revoked)
	}

	var live *ike.Session
	for _, view := range answering.client.sessions.snapshot() {
		if identity.Names(view.peer.String(), hybrid.name) {
			live = view.session
		}
	}
	if live == nil {
		t.Fatal("the answering node's session set holds no session with the hybrid peer")
	}
	if err := live.RekeyIKE(); err != nil {
		t.Fatalf("the hybrid session's IKE SA rekey under required: %v", err)
	}
	if err := live.RekeyChild(); err != nil {
		t.Fatalf("the hybrid session's Child SA rekey under required: %v", err)
	}
	var rekeys []control.Event
	for _, event := range recorded(answering.events, "ike.rekey.completed") {
		if identity.Names(event.Peer, hybrid.name) {
			rekeys = append(rekeys, event)
		}
	}
	if len(rekeys) != 2 || rekeys[0].Attrs["sa"] != "ike" || rekeys[0].Attrs["suite"] != "aes256gcm/sha384/"+hybridKex || rekeys[1].Attrs["sa"] != "child" {
		t.Errorf("the answering node recorded its rekeys of the hybrid session as %+v", rekeys)
	}
	if held, ok := sessionWith(answering, hybrid); !ok || held.Path != kept.Path || !held.StartedAt.Equal(kept.StartedAt) || held.IKEKex != hybridKex || held.ESPKex != "" || held.LocalSPI == kept.LocalSPI {
		t.Errorf("after its rekeys the hybrid session reads %+v, from %+v", held, kept)
	}

	from := fmt.Sprintf("127.0.0.1:%d", classical.port)
	waitFor(t, convergeBudget, "the answering node refusing the classical peer's next handshake", func() bool {
		return slices.ContainsFunc(recorded(answering.events, "ike.handshake.failed"), func(event control.Event) bool {
			return event.Attrs["from"] == from
		})
	})
	for _, event := range recorded(answering.events, "ike.handshake.failed") {
		if event.Attrs["from"] == from && event.Attrs["err"] != "ike: no acceptable IKE SA proposal" {
			t.Errorf("the answering node refused the classical peer's handshake for %q, want no acceptable IKE SA proposal", event.Attrs["err"])
		}
	}
	if held := classical.client.Sessions(); len(held) != 0 {
		t.Errorf("the classical peer holds %+v under the answering node's pq required", held)
	}
	if held := answering.client.Sessions(); len(held) != 1 || held[0].Path != kept.Path {
		t.Errorf("the answering node holds %+v after refusing the classical peer", held)
	}
}

// a node whose explicit kex list holds a hybrid entry alone answers a Child SA
// rekey request that carries no KE, which this build's own requests never
// carry, with keys from the IKE SA's SK_d. The session keeps its path and
// start, a new Child SA replaces the old one, and the answering node starts no
// Child SA rekey of its own
func TestHybridOnlyKexAnswersAChildRekeyRequestWithoutKE(t *testing.T) {
	alpha, bravo := newLoopbackMesh(t)
	only := *alpha.cfg
	only.Cap.Crypto = &ike.Crypto{IKE: ike.IKESuites{Kex: []string{hybridKex}}}
	writeConfig(t, alpha.configPath, &only)
	loaded, err := config.Load(alpha.configPath)
	if err != nil {
		t.Fatal(err)
	}
	setServingConfig(alpha.client, loaded)
	quiet := *bravo.cfg
	quiet.Dial.To = nil
	setServingConfig(bravo.client, &quiet)
	alpha.client.dialRetry = pqRedial
	ctx, _ := run(t, alpha, bravo)
	waitFor(t, convergeBudget, "the hybrid session at both ends", func() bool {
		a, b := alpha.client.Sessions(), bravo.client.Sessions()
		return len(a) == 1 && a[0].IKEKex == hybridKex && len(b) == 1 && b[0].IKEKex == hybridKex
	})
	before := alpha.client.Sessions()[0]

	result, err := bravo.client.Rekey(ctx, alpha.name, false)
	if err != nil || len(result.Acted) != 1 || len(result.Missed) != 0 {
		t.Fatalf("bravo's rekey of its Child SA gave %+v, %v", result, err)
	}
	after := alpha.client.Sessions()
	if len(after) != 1 || after[0].Path != before.Path || !after[0].StartedAt.Equal(before.StartedAt) || after[0].IKEKex != hybridKex {
		t.Fatalf("alpha's session reads %+v after the rekey it answered, from %+v", after, before)
	}
	if after[0].LocalSPI == before.LocalSPI || after[0].RemoteSPI == before.RemoteSPI {
		t.Errorf("alpha's Child SA kept SPIs %08x and %08x through the rekey it answered", after[0].LocalSPI, after[0].RemoteSPI)
	}
	if after[0].ESPKex != "" {
		t.Errorf("alpha keyed the Child SA it answered with %s, want the SK_d alone", after[0].ESPKex)
	}
	childStarts := func(node *loopbackNode) []control.Event {
		return slices.DeleteFunc(recorded(node.events, "ike.rekey.started"), func(event control.Event) bool { return event.Attrs["sa"] != "child" })
	}
	if started := childStarts(alpha); len(started) != 0 {
		t.Errorf("alpha started a Child SA rekey of its own: %+v", started)
	}
	if started := childStarts(bravo); len(started) != 1 {
		t.Errorf("bravo recorded its Child SA rekey's start as %+v", started)
	}
	completed := slices.DeleteFunc(recorded(bravo.events, "ike.rekey.completed"), func(event control.Event) bool { return event.Attrs["sa"] != "child" })
	if len(completed) != 1 {
		t.Errorf("bravo recorded its Child SA rekey's end as %+v", completed)
	}
}

// a Child SA a rekey replaced drains after its Delete, and one keyed from the
// SK_d of a classical IKE SA keeps a session from meeting
// cap.crypto.ike.pq.kex required. A reload that turns required on while it
// drains closes the session before it returns, and the peer's next session is
// a hybrid one
func TestPQRequiredClosesASessionWhoseClassicalChildSADrains(t *testing.T) {
	alpha, bravo := newLoopbackMesh(t)
	// bravo answers and lists the classical entry first, so the session alpha dials starts classical
	quiet := *bravo.cfg
	quiet.Dial.To = nil
	quiet.Cap.Crypto = &ike.Crypto{IKE: ike.IKESuites{Kex: []string{"x25519", hybridKex}}}
	writeConfig(t, bravo.configPath, &quiet)
	loaded, err := config.Load(bravo.configPath)
	if err != nil {
		t.Fatal(err)
	}
	setServingConfig(bravo.client, loaded)
	alpha.client.dialRetry = pqRedial
	run(t, alpha, bravo)
	waitFor(t, convergeBudget, "the classical session alpha dials", func() bool {
		held := bravo.client.Sessions()
		return len(held) == 1 && held[0].IKEKex == "x25519"
	})
	views := bravo.client.sessions.snapshot()
	if len(views) != 1 {
		t.Fatalf("bravo's session set holds %d sessions", len(views))
	}
	live := views[0].session

	// a reload under preferred that leaves the classical entry out keeps the
	// session, and bravo's rekey of its IKE SA then offers the hybrid entry alone
	preferred := *loaded
	preferred.Cap.Crypto = &ike.Crypto{IKE: ike.IKESuites{Kex: []string{hybridKex}}}
	writeConfig(t, bravo.configPath, &preferred)
	if err := bravo.client.ReloadFrom(bravo.configPath); err != nil {
		t.Fatalf("a reload leaving the classical entry out was refused: %v", err)
	}
	if held := bravo.client.Sessions(); len(held) != 1 {
		t.Fatalf("a reload under preferred left bravo %+v", held)
	}
	if err := live.RekeyIKE(); err != nil {
		t.Fatalf("bravo's IKE SA rekey: %v", err)
	}
	if held := bravo.client.Sessions(); len(held) != 1 || held[0].IKEKex != hybridKex {
		t.Fatalf("after bravo's IKE SA rekey the session reads %+v, want %s", held, hybridKex)
	}
	// the Child SA keyed from the classical IKE SA's SK_d is replaced under the
	// hybrid one and drains after its Delete
	if err := live.RekeyChild(); err != nil {
		t.Fatalf("bravo's Child SA rekey: %v", err)
	}
	if err := live.PQUnmet(); err != nil {
		t.Fatalf("bravo's session under preferred reads %v", err)
	}

	required := preferred
	writeRequired(t, bravo.configPath, &required)
	if err := bravo.client.ReloadFrom(bravo.configPath); err != nil {
		t.Fatalf("a reload turning pq required on was refused: %v", err)
	}
	if held := bravo.client.Sessions(); len(held) != 0 {
		t.Fatalf("bravo still holds %+v once the reload turning pq required on returned", held)
	}
	revoked := recorded(bravo.events, "ike.session.revoked")
	if len(revoked) != 1 || revoked[0].Attrs["reason"] != "reload" || !strings.Contains(revoked[0].Attrs["err"], "pq.kex required") ||
		!strings.Contains(revoked[0].Attrs["err"], "child SA aes256gcm, keyed by the SK_d of an IKE SA of x25519") {
		t.Errorf("bravo recorded the reload's cut as %+v, want the draining classical Child SA named", revoked)
	}
	waitFor(t, convergeBudget, "alpha's next session, a hybrid one", func() bool {
		held := bravo.client.Sessions()
		return len(held) == 1 && held[0].IKEKex == hybridKex
	})
}
