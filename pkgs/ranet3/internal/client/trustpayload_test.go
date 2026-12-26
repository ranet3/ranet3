// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/statefile"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

func TestTrustRecoveryPayloadUsesHeldAndOfferedHeights(t *testing.T) {
	f := localTrustFixtureOf(t)
	previous := f.firstProof.Digest
	olderPayload := f.firstProof.Payload
	olderPayload.Height, olderPayload.Previous = 3, &previous
	oldSigned, err := trustdoc.SignPayload(olderPayload, f.oldPrivate)
	if err != nil {
		t.Fatal(err)
	}
	oldVerified, err := trustdoc.VerifySignedFile(oldSigned, []trustdoc.AuthorityKey{f.oldKey})
	if err != nil {
		t.Fatal(err)
	}
	f.writeStore(t, f.oldKey, oldSigned, oldVerified, []trustdoc.CompromisedKey{{Key: f.oldKey, Floor: 2}})
	f.cfg.Auth.Authority = []string{base64.StdEncoding.EncodeToString(f.newKey.DER)}
	f.cfg.Auth.Revoked = []config.RevokedKey{{Key: base64.StdEncoding.EncodeToString(f.oldKey.DER), Height: 2}}
	if err := os.WriteFile(f.cfg.Auth.Trust, f.replacement, 0600); err != nil {
		t.Fatal(err)
	}
	result, err := LoadTrust(f.cfg, f.dir, nil, nil, nil)
	if err != nil || result.Row != trustdoc.D9 || result.Prepared == nil || result.Prepared.Verified.Payload.Height != 2 || len(result.Events) != 1 {
		t.Fatalf("recovery result: %+v, %v", result, err)
	}
	event := result.Events[0]
	if event.Kind != "trust.accepted" || len(event.Attrs) != 6 || event.Attrs["path"] != f.cfg.Auth.Trust || event.Attrs["reason"] != "recovery" || event.Attrs["held_height"] != "3" || event.Attrs["offered_height"] != "2" || event.Attrs["held_digest"] != hex.EncodeToString(oldVerified.Digest[:]) || event.Attrs["offered_digest"] != hex.EncodeToString(f.newProof.Digest[:]) {
		t.Fatalf("recovery attributes: %+v", event)
	}
}

func TestTrustPersistenceEventKeysAreCompactJSONArrayString(t *testing.T) {
	f := localTrustFixtureOf(t)
	f.cfg.Auth.Revoked = []config.RevokedKey{{Key: base64.StdEncoding.EncodeToString(f.newKey.DER), Height: 3}}
	f.writeStore(t, f.oldKey, f.first, f.firstProof, nil)
	failure := &statefile.ReplaceError{Stage: statefile.StageRename, Err: os.ErrPermission}
	result, err := loadTrust(f.cfg, f.dir, nil, nil, nil, trustPersistence{
		replace: func(string, []byte) error { return failure },
		syncDir: statefile.SyncDirectory,
	})
	if err != nil || result.Row != trustdoc.D15 || len(result.Events) != 1 || result.Events[0].Kind != "trust.persistence_failed" {
		t.Fatalf("persistence result: %+v, %v", result, err)
	}
	keys, _ := json.Marshal([]string{base64.StdEncoding.EncodeToString(f.newKey.DER)})
	want := map[string]string{"path": filepath.Join(f.dir, trustStoreName), "stage": "rename", "keys": string(keys)}
	got := result.Events[0].Attrs
	if len(got) != len(want) || got["path"] != want["path"] || got["stage"] != want["stage"] || got["keys"] != want["keys"] {
		t.Fatalf("persistence attributes %+v, want %+v", got, want)
	}
	status := result.Status(f.cfg)
	if status == nil || status.NotPersisted == nil || status.NotPersisted.Stage != string(statefile.StageRename) || len(status.NotPersisted.Keys) != 1 {
		t.Fatalf("status persistence fields: %+v", status)
	}
	debug, err := json.Marshal(result.Debug(f.cfg))
	if err != nil || bytes.Contains(debug, []byte(`"not_persisted"`)) || bytes.Contains(debug, []byte(`"compromised"`)) {
		t.Fatalf("debug JSON added status-only members: %s, %v", debug, err)
	}
}

func TestTrustResetStep2RefusalPreservesStore(t *testing.T) {
	f := localTrustFixtureOf(t)
	before := f.writeStore(t, f.oldKey, f.first, f.firstProof, []trustdoc.CompromisedKey{{Key: f.oldKey}})
	f.cfg.Auth.Revoked = []config.RevokedKey{{Key: base64.StdEncoding.EncodeToString(f.oldKey.DER), Height: 1}}
	writeConfig(t, f.configPath, f.cfg)
	message, err := ResetTrust(f.configPath, f.dir, hex.EncodeToString(f.firstProof.Digest[:]))
	if message != "" || err == nil || !strings.Contains(err.Error(), "load step 2, config: auth.revoked[0] also lists an auth.authority key") {
		t.Fatalf("config-only refusal: %q, %v", message, err)
	}
	got, err := os.ReadFile(filepath.Join(f.dir, trustStoreName))
	if err != nil || !bytes.Equal(got, before) {
		t.Fatalf("step 2 changed store: %x, %v", got, err)
	}
}

func TestTrustStatusCountsOnlyRecordsWithSharedKeys(t *testing.T) {
	cfg, privateKey, document := runtimeFixture(t)
	document.Nodes = append(document.Nodes, syntheticNode("other/third"))
	dir := signedRuntimeFixture(t, cfg, privateKey, document)
	result, err := LoadTrust(cfg, dir, nil, nil, nil)
	if err != nil || !result.Applies {
		t.Fatalf("signed start: %+v, %v", result, err)
	}
	status := result.Status(cfg)
	if status == nil || status.Shared == nil || *status.Shared != 2 ||
		status.Nodes == nil || *status.Nodes != 3 ||
		status.Organizations == nil || *status.Organizations != 2 {
		t.Fatalf("two records share one key and a third has its own key: %+v", status)
	}
}

// a record counts as sharing once, whichever of key and keys holds the key and however many it shares
func TestTrustCountsTakeASharedKeyFromEitherMember(t *testing.T) {
	a, b, c := "a", "b", "c"
	for name, test := range map[string]struct {
		nodes  []trustdoc.Node
		shared int
	}{
		"no key":                     {[]trustdoc.Node{{Name: "example/a"}, {Name: "example/b"}}, 0},
		"a key each":                 {[]trustdoc.Node{{Name: "example/a", Key: &a}, {Name: "example/b", Keys: []string{b}}}, 0},
		"under key":                  {[]trustdoc.Node{{Name: "example/a", Key: &a}, {Name: "example/b", Key: &a}}, 2},
		"under keys":                 {[]trustdoc.Node{{Name: "example/a", Keys: []string{a}}, {Name: "example/b", Keys: []string{a}}, {Name: "example/c", Keys: []string{c}}}, 2},
		"under key and keys":         {[]trustdoc.Node{{Name: "example/a", Key: &a}, {Name: "example/b", Keys: []string{b, a}}}, 2},
		"2 keys shared by 2 records": {[]trustdoc.Node{{Name: "example/a", Key: &a, Keys: []string{b}}, {Name: "example/b", Keys: []string{a, b}}}, 2},
		"each shared with another":   {[]trustdoc.Node{{Name: "example/a", Keys: []string{a, b}}, {Name: "example/b", Key: &a}, {Name: "example/c", Keys: []string{b}}}, 3},
	} {
		if _, _, shared := trustCounts(trustdoc.Document{Nodes: test.nodes}); shared != test.shared {
			t.Errorf("%s: %d records share a key, want %d", name, shared, test.shared)
		}
	}
}

// DebugTrust answers with the configured path alone where the serving result
// has no debug view, which Status gives only for a refused start
func TestDebugTrustWithoutDebugViewShowsOnlyThePath(t *testing.T) {
	cfg := &config.Config{Auth: config.Auth{Trust: "/etc/ranet3/trust.cose"}}
	result := TrustResult{Start: true, Row: trustdoc.D1}
	if result.Debug(cfg) != nil {
		t.Fatal("the result has a debug view, so this measures nothing")
	}
	c := &Client{}
	c.serving.Store(&servingState{cfg: cfg, result: result})
	var got control.TrustDebug
	func() {
		defer func() {
			if panicked := recover(); panicked != nil {
				t.Errorf("DebugTrust panicked: %v", panicked)
			}
		}()
		got = c.DebugTrust()
	}()
	if want := (control.TrustDebug{Path: cfg.Auth.Trust}); got != want {
		t.Fatalf("debug view %+v, want %+v", got, want)
	}
}

// A reload refused before it looks at any trust state changes nothing of what a reset waits for, so the status keeps it,
// whatever row the load before that one gave
func TestTrustStatusKeepsTheResetFactsOverAReloadThatReadsNoTrust(t *testing.T) {
	f := localTrustFixtureOf(t)
	f.writeStore(t, f.oldKey, f.first, f.firstProof, nil)
	f.cfg.Auth.Authority = []string{base64.StdEncoding.EncodeToString(f.newKey.DER)}
	f.cfg.Auth.Revoked = []config.RevokedKey{{Key: base64.StdEncoding.EncodeToString(f.oldKey.DER), Height: 3}}
	if err := os.Remove(f.cfg.Auth.Trust); err != nil {
		t.Fatal(err)
	}
	start, keys, err := loadStartTrust(f.cfg, f.dir, syncedTrustStore)
	if err != nil || start.Row != trustdoc.D24 || !start.Applies {
		t.Fatalf("start under a compromised signer: row %s, applies %t, %v", start.Row, start.Applies, err)
	}
	c := testClientOf(t, f.cfg, keys[0].Key.(ed25519.PrivateKey), start.Held.Verified.Payload.Document)
	setSignedServing(c, f.cfg, f.dir, start)
	before := c.Status().Trust
	if before == nil || before.Reset == nil || before.Reset.Ready != keyFingerprint(f.oldKey.DER) || before.FloorStatus == "" {
		t.Fatalf("status before the reload: %+v", before)
	}
	next := *f.cfg
	next.Auth.Authority = append(slices.Clone(next.Auth.Authority), *f.firstProof.Payload.Document.Nodes[0].Key)
	writeConfig(t, f.configPath, &next)
	if err := c.ReloadFrom(f.configPath); err == nil || !strings.HasPrefix(err.Error(), "trust: reload refused: D16: ") {
		t.Fatalf("reload with an enrolled authority key: %v", err)
	}
	if err := os.WriteFile(f.configPath, []byte("unexpected: true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := c.ReloadFrom(f.configPath); err == nil {
		t.Fatal("a reload of an unreadable configuration passed")
	}
	after := c.Status().Trust
	if after == nil || after.Refused == nil || after.Refused.Reason != "config error" {
		t.Fatalf("status after the reload: %+v", after)
	}
	if after.Reset == nil || *after.Reset != *before.Reset || after.FloorStatus != before.FloorStatus ||
		after.StoredHeightStatus != before.StoredHeightStatus || after.FileMeshStatus != before.FileMeshStatus {
		t.Fatalf("reset facts went from %+v to %+v", before, after)
	}
}

// A refused load leaves the configuration in force, so the status compares the stored height with the entry of that one, which it
// shows, while the event of the refusal compares it with the entry of the refused one
func TestTrustStatusComparesTheStoredHeightWithTheEntryItShows(t *testing.T) {
	const above = "stored height above the entry's"
	for _, tc := range []struct {
		name             string
		inForce, refused uint64
		status, event    string
	}{
		{"refused entry below the stored height", 3, 1, "", above},
		{"refused entry above the stored height", 1, 3, above, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := localTrustFixtureOf(t)
			stored, proof := signedBy(t, f.newProof.Payload, f.oldPrivate, f.oldKey)
			f.writeStore(t, f.oldKey, stored, proof, nil)
			f.cfg.Auth.Authority = []string{base64.StdEncoding.EncodeToString(f.newKey.DER)}
			entry := func(height uint64) []config.RevokedKey {
				return []config.RevokedKey{{Key: base64.StdEncoding.EncodeToString(f.oldKey.DER), Height: height}}
			}
			f.cfg.Auth.Revoked = entry(tc.inForce)
			if err := os.Remove(f.cfg.Auth.Trust); err != nil {
				t.Fatal(err)
			}
			start, keys, err := loadStartTrust(f.cfg, f.dir, syncedTrustStore)
			if err != nil || start.Row != trustdoc.D24 || !start.Applies {
				t.Fatalf("start under a compromised signer: row %s, applies %t, %v", start.Row, start.Applies, err)
			}
			c := testClientOf(t, f.cfg, keys[0].Key.(ed25519.PrivateKey), proof.Payload.Document)
			setSignedServing(c, f.cfg, f.dir, start)
			next := *f.cfg
			next.Auth.Revoked = entry(tc.refused)
			result, err := LoadTrust(&next, f.dir, start.Record, start.Held, nil)
			if err != nil || result.Row != trustdoc.D24 || result.Applies || len(result.Events) != 1 {
				t.Fatalf("reload with another entry: row %s, applies %t, events %+v, %v", result.Row, result.Applies, result.Events, err)
			}
			if got := result.Events[0].Attrs["stored_height_status"]; got != tc.event {
				t.Errorf("the event of the refusal says %q of the stored height, want %q", got, tc.event)
			}
			for _, refused := range []TrustResult{result, {Record: result.Record, Refused: &TrustRefusal{Reason: "config error"}}} {
				c.refusedTrust(refused)
				status := c.Status().Trust
				if status == nil || status.Reset == nil || len(status.Compromised) != 1 || status.Compromised[0].Entry != control.TrustEntry(tc.inForce) {
					t.Fatalf("status after a load refused with %q: %+v", refused.Refused.Reason, status)
				}
				if status.StoredHeightStatus != tc.status {
					t.Errorf("after a load refused with %q the status shows entry %d and says %q of the stored height 2, want %q",
						refused.Refused.Reason, tc.inForce, status.StoredHeightStatus, tc.status)
				}
			}
		})
	}
}

// What a reset waits for is a fact about the snapshot in force, so the status gives it at every row that refuses a load
// while a compromised signer's snapshot serves, and no longer once another snapshot does
func TestTrustStatusGivesTheResetFactsWhileACompromisedSignersSnapshotServes(t *testing.T) {
	const noFloor = "floor not yet recorded"
	_, pqKey := localMLDSAAuthority(t, trustdoc.MLDSA65, 0x77)
	text := func(key trustdoc.AuthorityKey) string { return base64.StdEncoding.EncodeToString(key.DER) }
	underPQFloor := func(f localTrustFixture, next *config.Config) {
		next.Auth.Authority = append(next.Auth.Authority, text(pqKey))
		next.Auth.Floor = "pq"
	}
	offerReplacement := func(t *testing.T, f localTrustFixture) {
		if err := os.WriteFile(f.cfg.Auth.Trust, f.replacement, 0600); err != nil {
			t.Fatal(err)
		}
	}
	refusedWrites := trustPersistence{replace: func(string, []byte) error { return os.ErrPermission }, syncDir: statefile.SyncDirectory}
	for _, tc := range []struct {
		name        string
		row         trustdoc.Row
		change      func(*testing.T, localTrustFixture, *config.Config)
		base        error
		persistence trustPersistence
		apply       string
		waits       func(localTrustFixture) string
		floor       string
	}{
		{name: "recovery not stored", row: trustdoc.D15, change: func(t *testing.T, f localTrustFixture, next *config.Config) {
			next.Auth.Revoked = []config.RevokedKey{{Key: text(f.oldKey), Height: 2}}
			offerReplacement(t, f)
		}, persistence: refusedWrites, waits: func(f localTrustFixture) string { return keyFingerprint(f.oldKey.DER) + " not persisted" }},
		{name: "recovery not applied", row: trustdoc.D9, change: func(t *testing.T, f localTrustFixture, next *config.Config) {
			// below the height of the snapshot that recovers, which this key did not sign
			next.Auth.Revoked = []config.RevokedKey{{Key: text(f.oldKey), Height: 1}}
			offerReplacement(t, f)
		}, persistence: syncedTrustStore, apply: "retable", waits: func(f localTrustFixture) string { return "store's signer is " + keyFingerprint(f.newKey.DER) }},
		{name: "enrolled authority", row: trustdoc.D16, change: func(_ *testing.T, f localTrustFixture, next *config.Config) {
			next.Auth.Authority = append(next.Auth.Authority, *f.firstProof.Payload.Document.Nodes[0].Key)
		}, persistence: syncedTrustStore, floor: noFloor},
		{name: "refused configuration", row: trustdoc.D19, change: func(*testing.T, localTrustFixture, *config.Config) {},
			base: errors.New("needs a restart"), persistence: syncedTrustStore, floor: noFloor},
		{name: "stored signer below floor", row: trustdoc.D25, change: func(_ *testing.T, f localTrustFixture, next *config.Config) {
			underPQFloor(f, next)
		}, persistence: syncedTrustStore, floor: noFloor},
		{name: "signer below floor", row: trustdoc.D26, change: func(t *testing.T, f localTrustFixture, next *config.Config) {
			underPQFloor(f, next)
			offerReplacement(t, f)
		}, persistence: syncedTrustStore, floor: noFloor},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := localTrustFixtureOf(t)
			f.writeStore(t, f.oldKey, f.first, f.firstProof, nil)
			f.cfg.Auth.Authority = []string{text(f.newKey)}
			f.cfg.Auth.Revoked = []config.RevokedKey{{Key: text(f.oldKey), Height: 3}}
			if err := os.Remove(f.cfg.Auth.Trust); err != nil {
				t.Fatal(err)
			}
			start, _, err := loadStartTrust(f.cfg, f.dir, syncedTrustStore)
			if err != nil || start.Row != trustdoc.D24 || !start.Applies {
				t.Fatalf("start under a compromised signer: row %s, applies %t, %v", start.Row, start.Applies, err)
			}
			next := *f.cfg
			next.Auth.Authority = slices.Clone(f.cfg.Auth.Authority)
			tc.change(t, f, &next)
			result, err := loadTrust(&next, f.dir, start.Record, start.Held, &TrustChecks{Base: func(*config.Config) error { return tc.base }}, tc.persistence)
			if err != nil || result.Row != tc.row || result.Applies != (tc.apply != "") {
				t.Fatalf("reload: row %s, applies %t, %v, want %s", result.Row, result.Applies, err, tc.row)
			}
			if tc.apply != "" {
				if status := frozenTrust(result, result.Prepared).Status(&next); status.Reset != nil || status.FloorStatus != "" || status.StoredHeightStatus != "" {
					t.Errorf("the status of the snapshot that recovered has reset facts: %+v", status)
				}
				result.ApplyFailure(tc.apply)
			}
			want := control.TrustReset{Ready: keyFingerprint(f.oldKey.DER)}
			if tc.waits != nil {
				want = control.TrustReset{Waits: tc.waits(f)}
			}
			status := frozenTrust(result, start.Held).Status(f.cfg)
			if status.Refused == nil || status.Reset == nil || *status.Reset != want || status.FloorStatus != tc.floor {
				t.Fatalf("status after the refused load: refused %+v, reset %+v, floor %q, want %+v and %q", status.Refused, status.Reset, status.FloorStatus, want, tc.floor)
			}
		})
	}
}

// A file with the held digest and another signer replaces a snapshot whose own signer is not listed, which the event tells
func TestTrustEqualFileOfAListedSignerIsAccepted(t *testing.T) {
	f := localTrustFixtureOf(t)
	f.writeStore(t, f.oldKey, f.first, f.firstProof, nil)
	f.cfg.Auth.Authority = []string{base64.StdEncoding.EncodeToString(f.newKey.DER)}
	signed, _ := signedBy(t, f.firstProof.Payload, f.newPrivate, f.newKey)
	if err := os.WriteFile(f.cfg.Auth.Trust, signed, 0600); err != nil {
		t.Fatal(err)
	}
	result, err := LoadTrust(f.cfg, f.dir, nil, nil, nil)
	if err != nil || result.Row != trustdoc.D20 || result.Prepared == nil || !bytes.Equal(result.Prepared.Verified.Key.DER, f.newKey.DER) {
		t.Fatalf("equal file of a listed signer: row %s, prepared %t, %v", result.Row, result.Prepared != nil, err)
	}
	want := map[string]string{"path": f.cfg.Auth.Trust, "height": "1", "digest": hex.EncodeToString(f.firstProof.Digest[:])}
	if len(result.Events) != 1 || result.Events[0].Kind != "trust.accepted" || !equalTrustAttrs(result.Events[0].Attrs, want) {
		t.Fatalf("events %+v, want trust.accepted with %v", result.Events, want)
	}
}
