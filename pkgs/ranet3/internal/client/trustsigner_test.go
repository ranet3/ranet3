// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/config"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

const unlistedSigner = "trust snapshot in force has a signer in neither auth.authority nor the compromised keys"

// unlistedStore writes a store whose snapshot of the fixture's mesh, at height 5, a key no configuration names signed
func unlistedStore(t *testing.T, f localTrustFixture) (trustdoc.Verified, trustdoc.AuthorityKey) {
	t.Helper()
	private, key := localAuthority(t, 0x77)
	signed, proof := signedBy(t, atHeight(f, 5), private, key)
	f.writeStore(t, key, signed, proof, nil)
	return proof, key
}

// statusJSON is the trust member of the status as a program reads it
func statusJSON(t *testing.T, result TrustResult, cfg *config.Config) string {
	t.Helper()
	encoded, err := json.Marshal(result.Status(cfg))
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

func wantUnlistedWarning(t *testing.T, logged *syncBuffer, f localTrustFixture, row trustdoc.Row, proof trustdoc.Verified, key trustdoc.AuthorityKey) {
	t.Helper()
	wantOneRecord(t, logged, unlistedSigner, map[string]string{
		"level": "WARN", "msg": unlistedSigner, "store": filepath.Join(f.dir, trustStoreName), "row": string(row),
		"height": fmt.Sprint(proof.Payload.Height), "digest": hex.EncodeToString(proof.Digest[:]), "signer": keyFingerprint(key.DER),
	})
}

// A start keeps a stored snapshot whose signer no configuration names, at D22 under an older file and at D11 without one,
// and the log and the status say so
func TestStartOnUnlistedStoredSignerKeepsItAndReportsIt(t *testing.T) {
	for _, tc := range []struct {
		name   string
		absent bool
		row    trustdoc.Row
	}{
		{"older file", false, trustdoc.D22},
		{"absent file", true, trustdoc.D11},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := localTrustFixtureOf(t)
			proof, key := unlistedStore(t, f)
			if tc.absent {
				if err := os.Remove(f.cfg.Auth.Trust); err != nil {
					t.Fatal(err)
				}
			}
			logged := trustLog(t)
			result, _, err := loadStartTrust(f.cfg, f.dir, syncedTrustStore)
			if err != nil || result.Row != tc.row || !result.Applies || result.Held == nil || result.Held.Verified.Digest != proof.Digest {
				t.Fatalf("start on an unlisted stored signer: row %s, applies %t, %v", result.Row, result.Applies, err)
			}
			if encoded := statusJSON(t, result, f.cfg); !strings.Contains(encoded, `"stored_signer_status":"signer not listed"`) {
				t.Fatalf("status without the unlisted signer: %s", encoded)
			}
			wantUnlistedWarning(t, logged, f, tc.row, proof, key)
		})
	}
}

// A reload under an older file warns again and keeps the status, and a file that replaces the snapshot ends both
func TestReloadReplacingUnlistedStoredSignerEndsTheReport(t *testing.T) {
	f := localTrustFixtureOf(t)
	proof, key := unlistedStore(t, f)
	start, _, err := loadStartTrust(f.cfg, f.dir, syncedTrustStore)
	if err != nil || start.Row != trustdoc.D22 {
		t.Fatalf("start on an unlisted stored signer: row %s, %v", start.Row, err)
	}
	logged := trustLog(t)
	older, err := LoadTrust(f.cfg, f.dir, start.Record, start.Held, nil)
	if err != nil || older.Row != trustdoc.D22 || !older.Applies {
		t.Fatalf("reload under an older file: row %s, applies %t, %v", older.Row, older.Applies, err)
	}
	wantUnlistedWarning(t, logged, f, trustdoc.D22, proof, key)
	if encoded := statusJSON(t, older, f.cfg); !strings.Contains(encoded, `"stored_signer_status":"signer not listed"`) {
		t.Fatalf("status after the reload without the unlisted signer: %s", encoded)
	}
	signed, _ := signedBy(t, atHeight(f, 7), f.oldPrivate, f.oldKey)
	if err := os.WriteFile(f.cfg.Auth.Trust, signed, 0600); err != nil {
		t.Fatal(err)
	}
	replaced, err := LoadTrust(f.cfg, f.dir, older.Record, older.Held, nil)
	if err != nil || replaced.Row != trustdoc.D21 || replaced.Prepared == nil {
		t.Fatalf("reload of a higher file: row %s, %v", replaced.Row, err)
	}
	if warned := logged.records(t, unlistedSigner); len(warned) != 1 {
		t.Fatalf("unlisted signer warnings after the replacement: %v", warned)
	}
	if encoded := statusJSON(t, replaced, f.cfg); strings.Contains(encoded, "stored_signer_status") {
		t.Fatalf("status after the replacement still reports the signer: %s", encoded)
	}
}

// A refused reload leaves the unlisted stored signer's snapshot in force and warns of it again
func TestRefusedReloadUnderUnlistedStoredSignerWarns(t *testing.T) {
	f := localTrustFixtureOf(t)
	proof, key := unlistedStore(t, f)
	start, _, err := loadStartTrust(f.cfg, f.dir, syncedTrustStore)
	if err != nil || start.Row != trustdoc.D22 {
		t.Fatalf("start on an unlisted stored signer: row %s, %v", start.Row, err)
	}
	signed, _ := signedBy(t, atHeight(f, 6), f.oldPrivate, f.oldKey)
	if err := os.WriteFile(f.cfg.Auth.Trust, signed, 0600); err != nil {
		t.Fatal(err)
	}
	logged := trustLog(t)
	refused, err := LoadTrust(f.cfg, f.dir, start.Record, start.Held, nil)
	if err != nil || refused.Row != trustdoc.D23 || refused.Applies {
		t.Fatalf("reload of a successor with another parent: row %s, applies %t, %v", refused.Row, refused.Applies, err)
	}
	wantUnlistedWarning(t, logged, f, trustdoc.D23, proof, key)
}

// Declaring an unlisted stored signer compromised at the height of a valid file lets that file recover the store, lower as
// it is, and ends the report
func TestRevokingUnlistedStoredSignerRecoversTheStore(t *testing.T) {
	f := localTrustFixtureOf(t)
	_, key := unlistedStore(t, f)
	f.cfg.Auth.Revoked = []config.RevokedKey{{Key: base64.StdEncoding.EncodeToString(key.DER), Height: 1}}
	logged := trustLog(t)
	result, _, err := loadStartTrust(f.cfg, f.dir, syncedTrustStore)
	if err != nil || result.Row != trustdoc.D9 || result.Prepared == nil || result.Prepared.Verified.Digest != f.firstProof.Digest {
		t.Fatalf("start revoking the unlisted stored signer: row %s, %v", result.Row, err)
	}
	if encoded := statusJSON(t, result, f.cfg); strings.Contains(encoded, "stored_signer_status") {
		t.Fatalf("status after the recovery still reports the signer: %s", encoded)
	}
	if warned := logged.records(t, unlistedSigner); len(warned) != 0 {
		t.Fatalf("recovery warned of an unlisted signer: %v", warned)
	}
}

// A stored signer that auth.authority or the compromised keys name is not reported
func TestListedStoredSignerIsNotReported(t *testing.T) {
	for _, tc := range []struct {
		name   string
		revoke bool
		row    trustdoc.Row
	}{
		{"configured", false, trustdoc.D3},
		{"compromised", true, trustdoc.D24},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := localTrustFixtureOf(t)
			f.writeStore(t, f.oldKey, f.first, f.firstProof, nil)
			if tc.revoke {
				f.cfg.Auth.Authority = []string{base64.StdEncoding.EncodeToString(f.newKey.DER)}
				f.cfg.Auth.Revoked = []config.RevokedKey{{Key: base64.StdEncoding.EncodeToString(f.oldKey.DER), Height: 5}}
				if err := os.Remove(f.cfg.Auth.Trust); err != nil {
					t.Fatal(err)
				}
			}
			logged := trustLog(t)
			result, _, err := loadStartTrust(f.cfg, f.dir, syncedTrustStore)
			if err != nil || result.Row != tc.row || !result.Applies {
				t.Fatalf("start on a listed stored signer: row %s, applies %t, %v", result.Row, result.Applies, err)
			}
			if encoded := statusJSON(t, result, f.cfg); strings.Contains(encoded, "stored_signer_status") {
				t.Fatalf("status reports a listed signer: %s", encoded)
			}
			if warned := logged.records(t, unlistedSigner); len(warned) != 0 {
				t.Fatalf("listed signer warned of: %v", warned)
			}
		})
	}
}
