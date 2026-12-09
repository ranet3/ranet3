// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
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

// A start whose auth.keys holds a key other than the one the document records
// for the node refuses at the membership check, D19, with no index and no
// status, and New answers with that refusal before it opens a device.
func TestTrustStartRefusesAnAuthKeyTheDocumentDoesNotRecord(t *testing.T) {
	f := localTrustFixtureOf(t)
	other, _ := localAuthority(t, 0x77)
	writeKey(t, f.cfg.Auth.Keys[0], other)
	result, err := LoadTrust(f.cfg, f.dir, nil, nil, nil)
	if err != nil || result.Row != trustdoc.D19 || result.Applies || result.Index != nil || result.Status(f.cfg) != nil || !strings.Contains(result.Failure, "auth.keys does not match") {
		t.Fatalf("start with another key: row %s, applies %t, index %t, status %t, failure %q, %v",
			result.Row, result.Applies, result.Index != nil, result.Status(f.cfg) != nil, result.Failure, err)
	}
	node, err := New(f.cfg, filepath.Join(f.dir, "state"), events.New())
	if node != nil {
		node.Close()
	}
	const want = "trust: start refused: D19: config: auth.keys does not match the key the trust document holds for example/local"
	if err == nil || err.Error() != want {
		t.Fatalf("New with another key returned %v, want %q", err, want)
	}
}

// A start without auth.keys reaches the membership check, since its one
// revoked key signs neither document, and refuses there with D19 after it
// writes the compromised list it grew to trust.store. A start that read the
// key before loading trust would refuse with the list unwritten.
func TestNewWithoutAuthKeyRefusesAtTheMembershipCheckAfterWritingTheList(t *testing.T) {
	f := localTrustFixtureOf(t)
	_, revoked := localAuthority(t, 0x77)
	f.cfg.Auth.Revoked = []config.RevokedKey{{Key: base64.StdEncoding.EncodeToString(revoked.DER), Height: 5}}
	if err := os.Remove(f.cfg.Auth.Keys[0]); err != nil {
		t.Fatal(err)
	}
	node, err := New(f.cfg, f.dir, events.New())
	if node != nil {
		node.Close()
	}
	want := "trust: start refused: D19: trust: open device private key " + f.cfg.Auth.Keys[0] + ": "
	if err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Fatalf("New without auth.keys returned %v, want an error starting %q", err, want)
	}
	image, _, present, err := readTrustStore(filepath.Join(f.dir, trustStoreName))
	if err != nil || !present || image.Verified != nil || len(image.Compromised) != 1 || !bytes.Equal(image.Compromised[0].Key.DER, revoked.DER) {
		t.Fatalf("trust.store after the refusal: present %t, held %t, compromised %d, %v", present, image.Verified != nil, len(image.Compromised), err)
	}
}

// heldRecordsAnotherKey is a start that takes F over a stored S, where F
// records auth.keys for this node and S records another key. The selected check
// of F passes and the fallback check of S fails on the key.
func heldRecordsAnotherKey(t *testing.T) (localTrustFixture, trustdoc.Verified) {
	t.Helper()
	f := localTrustFixtureOf(t)
	other, _ := localAuthority(t, 0x77)
	elsewhere := publicKeyText(other.Public().(ed25519.PublicKey))
	held := f.firstProof.Payload
	held.Document.Nodes = slices.Clone(held.Document.Nodes)
	held.Document.Nodes[0].Key = &elsewhere
	heldSigned, err := trustdoc.SignPayload(held, f.oldPrivate)
	if err != nil {
		t.Fatal(err)
	}
	heldProof, err := trustdoc.VerifySignedFile(heldSigned, []trustdoc.AuthorityKey{f.oldKey})
	if err != nil {
		t.Fatal(err)
	}
	f.writeStore(t, f.oldKey, heldSigned, heldProof, nil)
	offered := f.firstProof.Payload
	digest := heldProof.Digest
	offered.Height, offered.Previous = 2, &digest
	offeredSigned, err := trustdoc.SignPayload(offered, f.newPrivate)
	if err != nil {
		t.Fatal(err)
	}
	offeredProof, err := trustdoc.VerifySignedFile(offeredSigned, []trustdoc.AuthorityKey{f.newKey})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.cfg.Auth.Trust, offeredSigned, 0600); err != nil {
		t.Fatal(err)
	}
	f.cfg.Auth.Authority = append(f.cfg.Auth.Authority, base64.StdEncoding.EncodeToString(f.newKey.DER))
	return f, offeredProof
}

// heldMismatchPersistence writes the store, or fails the write of F's snapshot
func heldMismatchPersistence(writeFails bool) trustPersistence {
	persistence := trustPersistence{replace: statefile.ReplaceSynced, syncDir: statefile.SyncDirectory}
	if writeFails {
		persistence.replace = func(string, []byte) error {
			return &statefile.ReplaceError{Stage: statefile.StageWrite, Err: errors.New("synthetic write failure")}
		}
	}
	return persistence
}

// checkHeldMismatch requires the outcome of a heldRecordsAnotherKey start: the
// fallback cleared, then D7 with F applied, or D15 with nothing applied where
// F's write failed, and never the key refusal of the selected check
func checkHeldMismatch(t *testing.T, f localTrustFixture, offered trustdoc.Verified, writeFails bool, result TrustResult, err error) {
	t.Helper()
	if err != nil || result.Decision != trustdoc.D7 || result.CanFallback || strings.Contains(result.Failure, "auth.keys") {
		t.Fatalf("held mismatch: decision %s, row %s, fallback %t, failure %q, %v", result.Decision, result.Row, result.CanFallback, result.Failure, err)
	}
	if !writeFails {
		if result.Row != trustdoc.D7 || !result.Applies || result.Index == nil || result.Prepared == nil || result.Prepared.Verified.Digest != offered.Digest || result.Failure != "" {
			t.Fatalf("held mismatch with F written: row %s, applies %t, index %t, prepared %t, failure %q", result.Row, result.Applies, result.Index != nil, result.Prepared != nil, result.Failure)
		}
		return
	}
	if result.Row != trustdoc.D15 || result.Applies || result.Index != nil || result.Prepared != nil || result.Status(f.cfg) != nil || !strings.HasPrefix(result.Failure, "snapshot not persisted") {
		t.Fatalf("held mismatch with F's write failed: row %s, applies %t, index %t, prepared %t, status %t, failure %q",
			result.Row, result.Applies, result.Index != nil, result.Prepared != nil, result.Status(f.cfg) != nil, result.Failure)
	}
}

// With auth.keys matching F's record for this node and not S's, the mismatch at
// S's fallback check only clears the fallback: D7 when F's write succeeds and
// D15 when it fails, never D19, which belongs to the selected check.
func TestTrustStartHeldMismatchOnlyClearsTheFallback(t *testing.T) {
	for _, writeFails := range []bool{false, true} {
		t.Run(fmt.Sprintf("offered write fails %t", writeFails), func(t *testing.T) {
			f, offered := heldRecordsAnotherKey(t)
			result, err := loadTrust(f.cfg, f.dir, nil, nil, nil, heldMismatchPersistence(writeFails))
			checkHeldMismatch(t, f, offered, writeFails, result, err)
		})
	}
}
