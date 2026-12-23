// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/statefile"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// refusedOffer is a verified file that a node holding the fixture's first snapshot refuses. newSigner has the configuration
// list the new key in place of the one that signed the held snapshot, and revoked has it name that one as compromised.
type refusedOffer struct {
	row                trustdoc.Row
	name, reason       string
	change             func(*trustdoc.Payload)
	newSigner, revoked bool
}

func conflictingPayload(payload *trustdoc.Payload) {
	payload.Document.Nodes = slices.Clone(payload.Document.Nodes)
	payload.Document.Nodes[1].Name = "example/other"
}

func wrongParentPayload(payload *trustdoc.Payload) {
	payload.Height, payload.Previous = 2, new([32]byte)
}

func otherMeshPayload(payload *trustdoc.Payload) { payload.Mesh[0] ^= 1 }

func refusedOffers() []refusedOffer {
	return []refusedOffer{
		{row: trustdoc.D5, name: "conflict", reason: "conflict", change: conflictingPayload},
		{row: trustdoc.D6, name: "parent", reason: "parent", change: wrongParentPayload},
		{row: trustdoc.D12, name: "other mesh", reason: "file of another mesh", change: otherMeshPayload},
		{row: trustdoc.D23, name: "conflict", reason: "conflict", change: conflictingPayload, newSigner: true},
		{row: trustdoc.D23, name: "parent", reason: "parent", change: wrongParentPayload, newSigner: true},
		{row: trustdoc.D24, name: "other mesh", reason: "stored signer compromised, file of another mesh", change: otherMeshPayload, newSigner: true, revoked: true},
	}
}

// refusal is the error of a load that refuses offer from the state directory dir
func (o refusedOffer) refusal(load, dir string) string {
	text := "trust: " + load + " refused: " + string(o.row) + ": " + o.reason
	if o.row == trustdoc.D5 || o.row == trustdoc.D6 {
		text += ", evidence written to " + filepath.Join(dir, trustConflictName)
	}
	return text
}

// offer writes the file and the configuration that refuses it
func (f localTrustFixture) offer(t *testing.T, refused refusedOffer) {
	t.Helper()
	payload, signer := f.firstProof.Payload, f.oldPrivate
	refused.change(&payload)
	if refused.newSigner {
		signer = f.newPrivate
		f.cfg.Auth.Authority = []string{base64.StdEncoding.EncodeToString(f.newKey.DER)}
	}
	if refused.revoked {
		f.cfg.Auth.Revoked = []config.RevokedKey{{Key: base64.StdEncoding.EncodeToString(f.oldKey.DER), Height: 3}}
	}
	signed, err := trustdoc.SignPayload(payload, signer)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.cfg.Auth.Trust, signed, 0600); err != nil {
		t.Fatal(err)
	}
	writeConfig(t, f.configPath, f.cfg)
}

func wantRefusedStart(t *testing.T, f localTrustFixture, want string) {
	t.Helper()
	node, err := New(f.cfg, f.dir, events.New())
	if node != nil {
		t.Cleanup(func() { node.Close() })
	}
	if node != nil || err == nil || err.Error() != want {
		t.Fatalf("start returned client %v and error %v, want refusal %q", node, err, want)
	}
}

func TestTrustRefusingRowsAreNotPublishedAtClientEntrypoints(t *testing.T) {
	for _, refused := range refusedOffers() {
		t.Run(string(refused.row)+"/"+refused.name+"/start", func(t *testing.T) {
			f := localTrustFixtureOf(t)
			f.writeStore(t, f.oldKey, f.first, f.firstProof, nil)
			f.offer(t, refused)
			wantRefusedStart(t, f, refused.refusal("start", f.dir))
		})

		t.Run(string(refused.row)+"/"+refused.name+"/reload", func(t *testing.T) {
			f := localTrustFixtureOf(t)
			f.writeStore(t, f.oldKey, f.first, f.firstProof, nil)
			first, keys, err := loadStartTrust(f.cfg, f.dir, syncedTrustStore)
			if err != nil || !first.Applies || first.Held == nil {
				t.Fatalf("start trust: row %s, error %v", first.Row, err)
			}
			node := testClientOf(t, f.cfg, keys[0].Key.(ed25519.PrivateKey), first.Held.Verified.Payload.Document)
			setSignedServing(node, f.cfg, f.dir, first)
			previous := node.index()
			if previous == nil {
				t.Fatal("start published no index")
			}
			f.offer(t, refused)

			err = node.ReloadFrom(f.configPath)
			if want := refused.refusal("reload", f.dir); err == nil || err.Error() != want {
				t.Fatalf("reload returned %v, want refusal %q", err, want)
			}
			if got := node.index(); got != previous {
				t.Fatalf("refused reload served index %p, want previous index %p", got, previous)
			}
		})
	}
}

// a refused start has no event or status, so its error alone says where the evidence of a conflict is
func TestTrustRefusedStartTellsOfItsConflictEvidence(t *testing.T) {
	conflict := refusedOffers()[0]
	f := localTrustFixtureOf(t)
	f.writeStore(t, f.oldKey, f.first, f.firstProof, nil)
	f.offer(t, conflict)
	path := filepath.Join(f.dir, trustConflictName)
	wantRefusedStart(t, f, conflict.refusal("start", f.dir))
	wantRefusedStart(t, f, "trust: start refused: D5: conflict, evidence at this height already in "+path)

	f = localTrustFixtureOf(t)
	f.writeStore(t, f.oldKey, f.first, f.firstProof, nil)
	f.offer(t, conflict)
	path = filepath.Join(f.dir, trustConflictName)
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	node, err := New(f.cfg, f.dir, events.New())
	if node != nil {
		node.Close()
	}
	want := "trust: start refused: D5: conflict, evidence not kept in " + path + ": "
	if err == nil || !strings.HasPrefix(err.Error(), want) || len(err.Error()) == len(want) {
		t.Fatalf("start with a directory at the evidence path returned %v, want %q and its cause", err, want)
	}
}

func TestTrustRefusedReloadTellsOfItsConflictEvidence(t *testing.T) {
	conflict := refusedOffers()[0]
	f := localTrustFixtureOf(t)
	f.writeStore(t, f.oldKey, f.first, f.firstProof, nil)
	first, keys, err := loadStartTrust(f.cfg, f.dir, syncedTrustStore)
	if err != nil {
		t.Fatal(err)
	}
	node := testClientOf(t, f.cfg, keys[0].Key.(ed25519.PrivateKey), first.Held.Verified.Payload.Document)
	setSignedServing(node, f.cfg, f.dir, first)
	f.offer(t, conflict)
	path := filepath.Join(f.dir, trustConflictName)
	for _, want := range []string{conflict.refusal("reload", f.dir), "trust: reload refused: D5: conflict, evidence at this height already in " + path} {
		if err := node.ReloadFrom(f.configPath); err == nil || err.Error() != want {
			t.Fatalf("reload returned %v, want %q", err, want)
		}
	}
	if err := os.Rename(path, path+".kept"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	want := "trust: reload refused: D5: conflict, evidence not kept in " + path + ": "
	if err := node.ReloadFrom(f.configPath); err == nil || !strings.HasPrefix(err.Error(), want) || len(err.Error()) == len(want) {
		t.Fatalf("reload with a directory at the evidence path returned %v, want %q and its cause", err, want)
	}
}

// a write of the evidence that fails before the rename leaves none. Evidence that was renamed into place and not synced is at its
// path, whichever of the write and the repeated sync failed
func TestTrustConflictEvidenceNotKnownDurable(t *testing.T) {
	f := localTrustFixtureOf(t)
	f.writeStore(t, f.oldKey, f.first, f.firstProof, nil)
	f.offer(t, refusedOffers()[0])
	unwritten := &statefile.ReplaceError{Stage: statefile.StageWrite, Err: os.ErrPermission}
	kept := "conflict, evidence not kept in " + filepath.Join(f.dir, trustConflictName) + ": " + unwritten.Error()
	result, err := loadTrust(f.cfg, f.dir, nil, nil, nil, trustPersistence{replace: func(string, []byte) error { return unwritten }, syncDir: statefile.SyncDirectory})
	if err != nil || result.Row != trustdoc.D5 || result.Failure != kept {
		t.Fatalf("refused start whose write failed: row %s, failure %q, %v, want %q", result.Row, result.Failure, err, kept)
	}
	unsynced := &statefile.ReplaceError{Stage: statefile.StageDirectorySync, Renamed: true, Err: os.ErrPermission}
	want := "conflict, evidence in " + filepath.Join(f.dir, trustConflictName) + " not known durable: " + unsynced.Error()
	for range 2 {
		result, err := loadTrust(f.cfg, f.dir, nil, nil, nil, trustPersistence{
			replace: func(path string, raw []byte) error { return errors.Join(statefile.ReplaceSynced(path, raw), unsynced) },
			syncDir: func(string) error { return unsynced },
		})
		if err != nil || result.Row != trustdoc.D5 || result.Failure != want {
			t.Fatalf("refused start: row %s, failure %q, %v, want %q", result.Row, result.Failure, err, want)
		}
	}
}
