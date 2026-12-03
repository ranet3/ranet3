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

// requiredSuite is the IKE SA's transforms of a session two nodes under cap.crypto.ike.pq required make with the default cipher and PRF lists
const requiredSuite = "aes256gcm/sha384/p384+mlkem1024"

// pqRedial is how long a dialer here waits between dials, well inside convergeBudget
const pqRedial = 200 * time.Millisecond

// writeRequired writes cfg to path with cap.crypto.ike.pq required beside what cfg holds, as an operator edits the file, and loads it back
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
	block["pq"] = "required"
	if body, err = yaml.Marshal(document); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.Load(path)
	if err != nil {
		t.Fatalf("a file writing cap.crypto.ike.pq required does not load: %v", err)
	}
	return loaded
}

// a reload that turns cap.crypto.ike.pq required on closes, before it returns, every session whose SAs another key exchange made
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
	if len(revoked) != 1 || revoked[0].Attrs["reason"] != "reload" || !strings.Contains(revoked[0].Attrs["err"], "pq required") {
		t.Errorf("bravo recorded the cut off session as %+v", revoked)
	}
	if applied := recorded(bravo.events, "daemon.reload"); len(applied) != 1 || !strings.Contains(applied[0].Attrs["applied"], "cap.crypto.ike.pq") {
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

// two nodes under cap.crypto.ike.pq required make their session with p384+mlkem1024 and keep it through IKE SA and Child SA rekeys at either end and through a reconnect
// a reload that drops the mode for a list with a classical entry is refused, so no rekey after it runs another entry
// the status reports the mode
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
	if !strings.Contains(string(status), `"ike_pq":"required"`) {
		t.Errorf("alpha's status names no pq required: %s", status)
	}

	fallback := *alpha.cfg
	fallback.Cap.Crypto = &ike.Crypto{IKE: ike.IKESuites{Kex: []string{"p384+mlkem1024", "x25519"}}}
	writeConfig(t, alpha.configPath, &fallback)
	if err := alpha.client.ReloadFrom(alpha.configPath); err == nil || !strings.Contains(err.Error(), "cap.crypto.ike.pq") {
		t.Errorf("a reload dropping pq required for a classical entry gave %v, want it refused naming cap.crypto.ike.pq", err)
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
			return event.Attrs["reason"] == "handshake" && strings.Contains(event.Attrs["err"], "pq required")
		})
	})
	if held := bravo.client.Sessions(); len(held) != 0 {
		t.Errorf("bravo holds %+v, want the session pq required refuses gone", held)
	}
}

// a reload may turn cap.crypto.ike.pq required on and never off, so no file edit lets a classical or another joined entry back while the node runs
func TestReloadTurnsPQRequiredOnAndNeverOff(t *testing.T) {
	base := &config.Config{
		Node: identity.MustParse("example/node"),
		Link: config.Link{Port: 13000, Endpoints: []config.Endpoint{{Serial: "0", Family: "ip4"}}},
	}
	required := *base
	required.Cap.Crypto = &ike.Crypto{IKE: ike.IKESuites{PQ: "required"}}
	for name, next := range map[string]*ike.Crypto{
		"to pq preferred":             {IKE: ike.IKESuites{PQ: "preferred"}},
		"to no cap.crypto":            nil,
		"to a list of the same entry": {IKE: ike.IKESuites{Kex: []string{"p384+mlkem1024"}}},
	} {
		dropped := *base
		dropped.Cap.Crypto = next
		if err := reloadable(&required, &dropped); err == nil || !strings.Contains(err.Error(), "cap.crypto.ike.pq") {
			t.Errorf("a reload from pq required %s gave %v, want it refused naming cap.crypto.ike.pq", name, err)
		}
	}
	if err := reloadable(base, &required); err != nil {
		t.Errorf("a reload turning pq required on was refused: %v", err)
	}
	if err := reloadable(&required, &required); err != nil {
		t.Errorf("a reload keeping pq required was refused: %v", err)
	}
}
