// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"encoding/json"
	"log/slog"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	yaml "go.yaml.in/yaml/v3"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/internal/config"
)

// requiredSuite is the IKE SA's transforms of a session two nodes under cap.crypto.ike.pq.kex required make
const requiredSuite = "aes256gcm/sha384/p384+mlkem1024"

// pqRedial is how long a dialer here waits between dials, well inside convergeBudget
const pqRedial = 200 * time.Millisecond

// writeRequired writes a required policy and a single hybrid if no kex list was given
func writeRequired(t *testing.T, path string, cfg *config.Config) *config.Config {
	t.Helper()
	body, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := yaml.Unmarshal(body, &document); err != nil {
		t.Fatal(err)
	}
	block := document
	for _, key := range []string{"cap", "crypto", "ike"} {
		inner, _ := block[key].(map[string]any)
		if inner == nil {
			inner = map[string]any{}
			block[key] = inner
		}
		block = inner
	}
	if _, ok := block["kex"]; !ok {
		block["kex"] = []string{"p384+mlkem1024"}
	}
	block["pq"] = map[string]any{"kex": "required"}
	if body, err = yaml.Marshal(document); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.Load(path)
	if err != nil {
		t.Fatalf("a file writing cap.crypto.ike.pq.kex required does not load: %v", err)
	}
	return loaded
}

// a reload that turns cap.crypto.ike.pq.kex required on closes, before it returns, every session whose SAs another key exchange made
// and the session the two ends make once both run it is of p384+mlkem1024
func TestReloadTurningPQRequiredOnCutsOffASessionOfAnotherEntry(t *testing.T) {
	alpha, bravo := newLoopbackMesh(t)
	// bravo answers and never dials
	// so every session is one alpha dials
	quiet := *bravo.cfg
	quiet.Dial.To = nil
	setServingConfig(bravo.client, &quiet)
	alpha.client.dialRetry = pqRedial
	run(t, alpha, bravo)
	established := func(node *loopbackNode) []control.Event { return recorded(node.events, "ike.session.established") }
	waitFor(t, convergeBudget, "the session alpha dials at both ends", func() bool {
		return len(established(alpha)) == 1 && len(established(bravo)) == 1
	})
	if got := established(alpha)[0].Attrs["ike"]; got != "aes256gcm/sha384/x25519+mlkem768" {
		t.Fatalf("alpha's first session runs %s", got)
	}

	writeRequired(t, bravo.configPath, &quiet)
	if err := bravo.client.ReloadFrom(bravo.configPath); err != nil {
		t.Fatalf("a reload turning pq required on was refused: %v", err)
	}
	if held := bravo.client.Sessions(); len(held) != 0 {
		t.Errorf("bravo still holds %+v once the reload turning pq required on returned", held)
	}
	revoked := recorded(bravo.events, "ike.session.revoked")
	if len(revoked) != 1 || revoked[0].Attrs["reason"] != "reload" || !strings.Contains(revoked[0].Attrs["err"], "pq.kex required") {
		t.Errorf("bravo recorded the cut off session as %+v", revoked)
	}
	if applied := recorded(bravo.events, "daemon.reload"); len(applied) != 1 || !slices.Contains(strings.Split(applied[0].Attrs["applied"], ","), "cap.crypto.ike.pq.kex") {
		t.Errorf("bravo recorded the reload as %+v", applied)
	}

	writeRequired(t, alpha.configPath, alpha.cfg)
	if err := alpha.client.ReloadFrom(alpha.configPath); err != nil {
		t.Fatalf("a reload turning pq required on was refused: %v", err)
	}
	waitFor(t, convergeBudget, "a session of p384+mlkem1024 at both ends", func() bool {
		a, b := alpha.client.Sessions(), bravo.client.Sessions()
		return len(a) == 1 && a[0].IKEKex == "p384+mlkem1024" && len(b) == 1 && b[0].IKEKex == "p384+mlkem1024"
	})
	if held := alpha.client.Sessions(); held[0].ESPKex != "" && held[0].ESPKex != "p384+mlkem1024" {
		t.Errorf("alpha's session holds a Child SA of %s", held[0].ESPKex)
	}
}

// relisted bounds how soon a dialer whose dial a reload ended dials again, far inside the time an unanswered dial goes on for
const relisted = 20 * time.Second

// a reload that changes the cap.crypto lists ends a dial that began under the old ones, which the peer refuses in vain, and the dialer dials again at once
// a reload that leaves them as they are ends none
func TestReloadEndsOnlyADialThatBeganUnderOtherLists(t *testing.T) {
	alpha, bravo := newLoopbackMesh(t)
	// bravo answers under the new lists alone and never dials
	quiet := *bravo.cfg
	quiet.Dial.To = nil
	setServingConfig(bravo.client, writeRequired(t, bravo.configPath, &quiet))
	// no second dial of alpha's comes of the reconnect delay
	alpha.client.dialRetry = 10 * convergeBudget
	run(t, alpha, bravo)
	waitFor(t, convergeBudget, "bravo refusing alpha's old lists", func() bool {
		return slices.ContainsFunc(recorded(bravo.events, "ike.handshake.failed"), func(event control.Event) bool {
			return strings.Contains(event.Attrs["err"], "no acceptable IKE SA proposal")
		})
	})

	if err := alpha.client.ReloadFrom(alpha.configPath); err != nil {
		t.Fatalf("a reload of the file in force was refused: %v", err)
	}
	writeRequired(t, alpha.configPath, alpha.cfg)
	if err := alpha.client.ReloadFrom(alpha.configPath); err != nil {
		t.Fatalf("a reload turning pq required on was refused: %v", err)
	}
	waitFor(t, relisted, "alpha to dial again under its new lists", func() bool { return len(recorded(alpha.events, "dial.attempt")) > 1 })
	waitFor(t, convergeBudget, "a session of p384+mlkem1024 at both ends", func() bool {
		a, b := alpha.client.Sessions(), bravo.client.Sessions()
		return len(a) == 1 && a[0].IKEKex == "p384+mlkem1024" && len(b) == 1 && b[0].IKEKex == "p384+mlkem1024"
	})
	if dials := recorded(alpha.events, "dial.attempt"); len(dials) != 2 {
		t.Errorf("alpha dialed %d times, want once under each of its 2 lists", len(dials))
	}
	if failed := recorded(alpha.events, "dial.failed"); len(failed) != 1 || !strings.Contains(failed[0].Attrs["err"], "a reload changed the cap.crypto lists") {
		t.Errorf("alpha recorded the dial its reload ended as %+v", failed)
	}
}

// two nodes under cap.crypto.ike.pq.kex required make their session with p384+mlkem1024 and keep it through rekeys and a reconnect
// the status reports the policy
func TestPQRequiredHoldsThroughReloadsRekeysAndReconnects(t *testing.T) {
	alpha, bravo := newLoopbackMesh(t)
	quiet := *bravo.cfg
	quiet.Dial.To = nil
	setServingConfig(alpha.client, writeRequired(t, alpha.configPath, alpha.cfg))
	setServingConfig(bravo.client, writeRequired(t, bravo.configPath, &quiet))
	alpha.client.dialRetry = pqRedial
	run(t, alpha, bravo)
	established := func(node *loopbackNode) []control.Event { return recorded(node.events, "ike.session.established") }
	waitFor(t, convergeBudget, "the session alpha dials at both ends", func() bool {
		return len(established(alpha)) == 1 && len(established(bravo)) == 1
	})
	if got := established(alpha)[0].Attrs["ike"]; got != requiredSuite {
		t.Fatalf("alpha's first session runs %s, want %s", got, requiredSuite)
	}
	status, err := json.Marshal(alpha.client.Status())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(status), `"ike_pq":{"kex":"required","sig":"preferred"}`) {
		t.Errorf("alpha's status names no pq required: %s", status)
	}
	invalid := *alpha.cfg
	invalid.Cap.Crypto = &ike.Crypto{IKE: ike.IKESuites{Kex: []string{"p384+mlkem1024", "x25519"}, PQ: ike.PQPolicy{Kex: "required"}}}
	writeConfig(t, alpha.configPath, &invalid)
	if err := alpha.client.ReloadFrom(alpha.configPath); err == nil || !strings.Contains(err.Error(), "cap.crypto.ike.pq.kex") {
		t.Errorf("a reload writing a classical entry under required gave %v", err)
	}
	if held := alpha.client.Sessions(); len(held) != 1 || held[0].IKEKex != "p384+mlkem1024" {
		t.Errorf("a rejected reload changed the session: %+v", held)
	}

	for _, end := range []struct{ node, other *loopbackNode }{{alpha, bravo}, {bravo, alpha}} {
		held := end.node.client.sessions.snapshot()
		if len(held) != 1 {
			t.Fatalf("%s holds %d sessions", end.node.name, len(held))
		}
		if err := held[0].session.RekeyIKE(); err != nil {
			t.Fatalf("%s could not rekey its IKE SA: %v", end.node.name, err)
		}
		if err := held[0].session.RekeyChild(); err != nil {
			t.Fatalf("%s could not rekey its Child SA: %v", end.node.name, err)
		}
		completed := end.node.events.Recorded(func(kind, peer string, _ []slog.Attr) bool {
			return kind == "ike.rekey.completed" && identity.Names(peer, end.other.name)
		}, 0)
		if len(completed) != 2 || completed[0].Attrs["sa"] != "ike" || completed[0].Attrs["suite"] != requiredSuite {
			t.Errorf("%s recorded its rekeys as %+v", end.node.name, completed)
		}
		if held := end.node.client.Sessions(); len(held) != 1 || held[0].IKEKex != "p384+mlkem1024" || held[0].ESPKex != "" {
			t.Errorf("%s's control socket reports its session as %+v after the rekeys", end.node.name, held)
		}
	}

	alpha.client.sessions.closeMatching("", true)
	waitFor(t, convergeBudget, "alpha dialing a second session", func() bool { return len(established(alpha)) == 2 })
	if got := established(alpha)[1].Attrs["ike"]; got != requiredSuite {
		t.Errorf("alpha's reconnect runs %s, want %s", got, requiredSuite)
	}
}

// a session whose handshake ends while a reload turns cap.crypto.ike.pq required on is refused at adoption where another key exchange made it
// the test holds bravo's session set, so bravo's first session waits in adopt with its handshake done, outside the set the reload's sweep reads
func TestSessionAdoptedAfterPQRequiredTurnsOnIsRefused(t *testing.T) {
	alpha, bravo := newLoopbackMesh(t)
	quiet := *bravo.cfg
	quiet.Dial.To = nil
	setServingConfig(bravo.client, &quiet)
	required := writeRequired(t, bravo.configPath, &quiet)
	// a second dial comes after this test gives up
	alpha.client.dialRetry = 2 * convergeBudget
	set := bravo.client.sessions
	unlock := lockAfterDecision(set)
	defer unlock()
	run(t, alpha, bravo)
	waitFor(t, convergeBudget, "bravo's first session waiting for its session set in adopt", waitingInAdopt)
	setServingConfig(bravo.client, required)
	unlock()
	waitFor(t, convergeBudget, "bravo refusing the session at adoption", func() bool {
		return slices.ContainsFunc(recorded(bravo.events, "ike.session.revoked"), func(event control.Event) bool {
			return event.Attrs["reason"] == "handshake" && strings.Contains(event.Attrs["err"], "pq.kex required")
		})
	})
	if held := bravo.client.Sessions(); len(held) != 0 {
		t.Errorf("bravo holds %+v, want the session pq required refuses gone", held)
	}
}

func TestReloadAllowsPQRequiredToBecomePreferred(t *testing.T) {
	alpha, bravo := newLoopbackMesh(t)
	quiet := *bravo.cfg
	quiet.Dial.To = nil
	setServingConfig(alpha.client, writeRequired(t, alpha.configPath, alpha.cfg))
	setServingConfig(bravo.client, writeRequired(t, bravo.configPath, &quiet))
	run(t, alpha, bravo)
	waitFor(t, convergeBudget, "required session", func() bool {
		return len(alpha.client.Sessions()) == 1 && len(bravo.client.Sessions()) == 1
	})
	preferred := *alpha.cfg
	preferred.Cap.Crypto = &ike.Crypto{IKE: ike.IKESuites{Kex: []string{"p384+mlkem1024", "x25519"}}}
	writeConfig(t, alpha.configPath, &preferred)
	if err := alpha.client.ReloadFrom(alpha.configPath); err != nil {
		t.Fatalf("a policy decrease was refused: %v", err)
	}
	if held := alpha.client.Sessions(); len(held) != 1 || held[0].IKEKex != "p384+mlkem1024" {
		t.Errorf("a policy decrease closed the admitted session: %+v", held)
	}
	if applied := recorded(alpha.events, "daemon.reload"); len(applied) != 1 || !slices.Contains(strings.Split(applied[0].Attrs["applied"], ","), "cap.crypto.ike.pq.kex") {
		t.Errorf("the decrease was not reported: %+v", applied)
	}
	if got := alpha.client.Status().IKEPQ.Kex; got != "preferred" {
		t.Errorf("the status policy = %s, want preferred", got)
	}
}

func TestReloadNarrowsPQRequiredAndClosesUnlistedSession(t *testing.T) {
	alpha, bravo := newLoopbackMesh(t)
	dual := &ike.Crypto{IKE: ike.IKESuites{Kex: []string{"x25519+mlkem768", "p384+mlkem1024"}}}
	initial := *alpha.cfg
	initial.Cap.Crypto = dual
	quiet := *bravo.cfg
	quiet.Dial.To = nil
	quiet.Cap.Crypto = dual
	setServingConfig(alpha.client, writeRequired(t, alpha.configPath, &initial))
	setServingConfig(bravo.client, writeRequired(t, bravo.configPath, &quiet))
	run(t, alpha, bravo)
	waitFor(t, convergeBudget, "first listed hybrid session", func() bool {
		a, b := alpha.client.Sessions(), bravo.client.Sessions()
		return len(a) == 1 && a[0].IKEKex == "x25519+mlkem768" && len(b) == 1 && b[0].IKEKex == "x25519+mlkem768"
	})
	bad := quiet
	bad.Cap.Crypto = &ike.Crypto{IKE: ike.IKESuites{
		Kex: []string{"p384+mlkem1024", "p384"}, PQ: ike.PQPolicy{Kex: "required"},
	}}
	writeConfig(t, bravo.configPath, &bad)
	if err := bravo.client.ReloadFrom(bravo.configPath); err == nil || !strings.Contains(err.Error(), "cap.crypto.ike.pq.kex") {
		t.Errorf("a classical entry under required was accepted: %v", err)
	}
	if held := bravo.client.Sessions(); len(held) != 1 || held[0].IKEKex != "x25519+mlkem768" {
		t.Fatalf("rejected reload changed the session: %+v", held)
	}
	if got := bravo.client.Status().IKEPQ.Kex; got != "required" {
		t.Fatalf("rejected reload changed the policy to %s", got)
	}
	narrow := quiet
	narrow.Cap.Crypto = &ike.Crypto{IKE: ike.IKESuites{
		Kex: []string{"p384+mlkem1024"}, PQ: ike.PQPolicy{Kex: "required"},
	}}
	writeConfig(t, bravo.configPath, &narrow)
	if err := bravo.client.ReloadFrom(bravo.configPath); err != nil {
		t.Fatalf("narrowing required was refused: %v", err)
	}
	if held := bravo.client.Sessions(); len(held) != 0 {
		t.Errorf("the unlisted session remains: %+v", held)
	}
	revoked := recorded(bravo.events, "ike.session.revoked")
	if len(revoked) != 1 || revoked[0].Attrs["reason"] != "reload" {
		t.Errorf("the removed hybrid did not revoke the session: %+v", revoked)
	}
}
