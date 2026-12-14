// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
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
