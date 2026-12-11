// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/config"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// atHeight is the fixture's document at height, under a previous digest no snapshot of the fixture has
func atHeight(f localTrustFixture, height uint64) trustdoc.Payload {
	payload := f.firstProof.Payload
	parent := [32]byte{0x33}
	payload.Height, payload.Previous = height, &parent
	return payload
}

// A file more than one height above the store is taken without its intermediates, and its line names both heights
func TestJumpLogsRowAndBothHeights(t *testing.T) {
	for _, tc := range []struct {
		name   string
		retire bool
		row    trustdoc.Row
	}{
		{"eligible stored signer", false, trustdoc.D8},
		{"retired stored signer", true, trustdoc.D21},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := localTrustFixtureOf(t)
			f.writeStore(t, f.oldKey, f.first, f.firstProof, nil)
			signer, key := f.oldPrivate, f.oldKey
			if tc.retire {
				signer, key = f.newPrivate, f.newKey
				f.cfg.Auth.Authority = []string{base64.StdEncoding.EncodeToString(f.newKey.DER)}
			}
			signed, proof := signedBy(t, atHeight(f, 3), signer, key)
			if err := os.WriteFile(f.cfg.Auth.Trust, signed, 0600); err != nil {
				t.Fatal(err)
			}
			logged := trustLog(t)
			result, _, err := loadStartTrust(f.cfg, f.dir, syncedTrustStore)
			if err != nil || result.Row != tc.row || result.Prepared == nil {
				t.Fatalf("start on a file two heights up: row %s, %v", result.Row, err)
			}
			store := filepath.Join(f.dir, trustStoreName)
			wantOneRecord(t, logged, "trust store written", map[string]string{
				"level": "INFO", "msg": "trust store written", "store": store, "write": "snapshot", "trigger": "start", "row": string(tc.row),
				"input": f.cfg.Auth.Trust, "input_digest": sha256Hex(signed),
				"before_height": "1", "before_digest": hex.EncodeToString(f.firstProof.Digest[:]),
				"after_height": "3", "after_digest": hex.EncodeToString(proof.Digest[:]), "signer": keyFingerprint(key.DER),
				"store_sha256": fileSHA256(t, store),
			})
		})
	}
}

// Recovery from a compromised stored signer to a lower height logs the higher height it left
func TestRecoveryBelowHeldLogsDescendingHeights(t *testing.T) {
	f := localTrustFixtureOf(t)
	held, heldProof := signedBy(t, atHeight(f, 3), f.oldPrivate, f.oldKey)
	f.writeStore(t, f.oldKey, held, heldProof, []trustdoc.CompromisedKey{{Key: f.oldKey, Floor: 2}})
	f.cfg.Auth.Authority = []string{base64.StdEncoding.EncodeToString(f.newKey.DER)}
	f.cfg.Auth.Revoked = []config.RevokedKey{{Key: base64.StdEncoding.EncodeToString(f.oldKey.DER), Height: 2}}
	if err := os.WriteFile(f.cfg.Auth.Trust, f.replacement, 0600); err != nil {
		t.Fatal(err)
	}
	logged := trustLog(t)
	result, _, err := loadStartTrust(f.cfg, f.dir, syncedTrustStore)
	if err != nil || result.Row != trustdoc.D9 || result.Prepared == nil {
		t.Fatalf("recovery start: row %s, %v", result.Row, err)
	}
	store := filepath.Join(f.dir, trustStoreName)
	wantOneRecord(t, logged, "trust store written", map[string]string{
		"level": "INFO", "msg": "trust store written", "store": store, "write": "snapshot", "trigger": "start", "row": "D9",
		"input": f.cfg.Auth.Trust, "input_digest": sha256Hex(f.replacement),
		"before_height": "3", "before_digest": hex.EncodeToString(heldProof.Digest[:]),
		"after_height": "2", "after_digest": hex.EncodeToString(f.newProof.Digest[:]), "signer": keyFingerprint(f.newKey.DER),
		"store_sha256": fileSHA256(t, store),
	})
}

// A store deleted between two starts shows as the height the first start found, then absent, then the first write of a
// lower height with nothing before it
func TestDeletedStoreLogsAbsentThenFirstWrite(t *testing.T) {
	f := localTrustFixtureOf(t)
	f.cfg.Auth.Authority = append(f.cfg.Auth.Authority, base64.StdEncoding.EncodeToString(f.newKey.DER))
	body := f.writeStore(t, f.newKey, f.replacement, f.newProof, nil)
	logged := trustLog(t)
	if result, _, err := loadStartTrust(f.cfg, f.dir, syncedTrustStore); err != nil || result.Row != trustdoc.D4 {
		t.Fatalf("start on an older file: row %s, %v", result.Row, err)
	}
	store := filepath.Join(f.dir, trustStoreName)
	if err := os.Remove(store); err != nil {
		t.Fatal(err)
	}
	if result, _, err := loadStartTrust(f.cfg, f.dir, syncedTrustStore); err != nil || result.Row != trustdoc.D2 {
		t.Fatalf("start without the store: row %s, %v", result.Row, err)
	}
	wantOneRecord(t, logged, "trust store found", map[string]string{
		"level": "INFO", "msg": "trust store found", "store": store, "store_sha256": sha256Hex(body),
		"height": "2", "digest": hex.EncodeToString(f.newProof.Digest[:]), "signer": keyFingerprint(f.newKey.DER),
	})
	wantOneRecord(t, logged, "trust store absent", map[string]string{"level": "INFO", "msg": "trust store absent", "store": store})
	wantOneRecord(t, logged, "trust store written", map[string]string{
		"level": "INFO", "msg": "trust store written", "store": store, "write": "snapshot", "trigger": "start", "row": "D2",
		"input": f.cfg.Auth.Trust, "input_digest": sha256Hex(f.first),
		"after_height": "1", "after_digest": hex.EncodeToString(f.firstProof.Digest[:]), "signer": keyFingerprint(f.oldKey.DER),
		"store_sha256": fileSHA256(t, store),
	})
}
