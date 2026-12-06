// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/statefile"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

func TestTrustStartupFallbackChecksHeldWithSelectedMembership(t *testing.T) {
	for _, tc := range []struct {
		name    string
		acceptS bool
		fail11  bool
	}{
		{"accepted F, rejected S", false, false},
		{"failed write, rejected S", false, true},
		{"failed write, accepted S", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := localTrustFixtureOf(t)
			f.writeStore(t, f.oldKey, f.first, f.firstProof, nil)
			f.cfg.Auth.Authority = append(f.cfg.Auth.Authority, base64.StdEncoding.EncodeToString(f.newKey.DER))
			payload := f.newProof.Payload
			payload.Document.Nodes = slices.Clone(payload.Document.Nodes)
			payload.Document.Nodes[1].Endpoints = slices.Clone(payload.Document.Nodes[1].Endpoints)
			peer := "2"
			payload.Document.Nodes[1].Endpoints[0].ID = &peer
			signed, err := trustdoc.SignPayload(payload, f.newPrivate)
			if err != nil {
				t.Fatal(err)
			}
			verified, err := trustdoc.VerifySignedFile(signed, []trustdoc.AuthorityKey{f.newKey})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(f.cfg.Auth.Trust, signed, 0600); err != nil {
				t.Fatal(err)
			}
			calls := 0
			checks := &TrustChecks{Members: func(index *trustdoc.Index) error {
				calls++
				if tc.acceptS {
					return nil
				}
				_, err := index.Keys(identity.MustParse("example/gateway:2"))
				return err
			}}
			persistence := trustPersistence{replace: statefile.ReplaceSynced, syncDir: statefile.SyncDirectory}
			if tc.fail11 {
				persistence.replace = func(string, []byte) error {
					return &statefile.ReplaceError{Stage: statefile.StageWrite, Err: errors.New("synthetic write failure")}
				}
			}
			result, err := loadTrust(f.cfg, f.dir, nil, nil, checks, persistence)
			if err != nil || result.Decision != trustdoc.D7 || result.Held == nil || result.Held.Verified.Digest != f.firstProof.Digest || result.Offered == nil || result.Offered.Verified.Digest != verified.Digest || result.CanFallback != tc.acceptS || calls != 2 {
				t.Fatalf("selected membership: %+v, calls %d, %v", result, calls, err)
			}
			if tc.fail11 {
				if result.Row != trustdoc.D15 || result.Prepared != nil || (result.Status(f.cfg) != nil) != tc.acceptS {
					t.Fatalf("failed snapshot persistence: %+v", result)
				}
			} else if result.Row != trustdoc.D7 || result.Prepared == nil || result.Prepared.Verified.Digest != verified.Digest || result.Refused != nil {
				t.Fatalf("offered snapshot rejected by held check: %+v", result)
			}
		})
	}
}

func TestTrustAcceptedReloadViewsUsePreparedUntilApplyFailure(t *testing.T) {
	f := localTrustFixtureOf(t)
	first, err := LoadTrust(f.cfg, f.dir, nil, nil, nil)
	if err != nil || first.Row != trustdoc.D2 || first.Prepared == nil {
		t.Fatalf("first snapshot: %+v, %v", first, err)
	}
	f.cfg.Auth.Authority = append(f.cfg.Auth.Authority, base64.StdEncoding.EncodeToString(f.newKey.DER))
	if err := os.WriteFile(f.cfg.Auth.Trust, f.replacement, 0600); err != nil {
		t.Fatal(err)
	}
	reload, err := LoadTrust(f.cfg, f.dir, first.Record, first.Prepared, nil)
	if err != nil || reload.Row != trustdoc.D7 || reload.Held != first.Prepared || reload.Prepared == nil || reload.Prepared.Verified.Digest != f.newProof.Digest {
		t.Fatalf("prepared reload: %+v, %v", reload, err)
	}
	status, debug := reload.Status(f.cfg), reload.Debug(f.cfg)
	if status == nil || status.Height == nil || *status.Height != 2 || status.Digest != hex.EncodeToString(f.newProof.Digest[:]) || status.Previous != hex.EncodeToString(f.firstProof.Digest[:]) || debug == nil || debug.Height == nil || *debug.Height != 2 || debug.Digest != status.Digest || debug.Key != keyFingerprint(f.newKey.DER) || debug.Document == nil || debug.Document.Nodes[0].Name != "example/local" {
		t.Fatalf("accepted reload views: %+v, %+v", status, debug)
	}
	reload.ApplyFailure("retable")
	status, debug = reload.Status(f.cfg), reload.Debug(f.cfg)
	if reload.Held != first.Prepared || reload.Prepared != nil || status == nil || status.Height == nil || *status.Height != 1 || status.Digest != hex.EncodeToString(f.firstProof.Digest[:]) || status.Previous != "" || debug == nil || debug.Height == nil || *debug.Height != 1 || debug.Digest != status.Digest || debug.Key != keyFingerprint(f.oldKey.DER) || debug.Refused == nil || debug.Refused.HeldHeight == nil || *debug.Refused.HeldHeight != 1 {
		t.Fatalf("prepublication views: %+v, %+v", status, debug)
	}
}

// A start that takes F over a stored S checks membership twice, F's first and
// then S's for the fallback. Through the loader New calls, auth.keys is read
// once, both checks compare that value and it is the key returned for signing,
// though the file holds another key by the time the start prepares F. The
// skipped peers are F's, which the S check run after it does not replace.
func TestTrustStartReadsAuthKeyOnceAndSignsWithTheKeyItChecked(t *testing.T) {
	f := localTrustFixtureOf(t)
	record := f.firstProof.Payload.Document.Nodes[0].Key
	moved := func(family string) trustdoc.Node {
		id := "0"
		return trustdoc.Node{Name: "example/moved", Key: record, Endpoints: []trustdoc.Endpoint{{ID: &id, Family: family, Port: 13000}}}
	}
	held := f.firstProof.Payload
	held.Document.Nodes = append(slices.Clone(held.Document.Nodes), moved("ip4"))
	heldSigned, err := trustdoc.SignPayload(held, f.oldPrivate)
	if err != nil {
		t.Fatal(err)
	}
	heldProof, err := trustdoc.VerifySignedFile(heldSigned, []trustdoc.AuthorityKey{f.oldKey})
	if err != nil {
		t.Fatal(err)
	}
	f.writeStore(t, f.oldKey, heldSigned, heldProof, nil)
	offered := held
	offered.Document.Nodes = append(slices.Clone(f.firstProof.Payload.Document.Nodes), moved("ip6"))
	digest := heldProof.Digest
	offered.Height, offered.Previous = 2, &digest
	offeredSigned, err := trustdoc.SignPayload(offered, f.newPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.cfg.Auth.Trust, offeredSigned, 0600); err != nil {
		t.Fatal(err)
	}
	f.cfg.Auth.Authority = append(f.cfg.Auth.Authority, base64.StdEncoding.EncodeToString(f.newKey.DER))
	f.cfg.Dial.To = append(f.cfg.Dial.To, identity.MustParse("example/moved"))

	var handed []trustdoc.DeviceSigner
	previous := readAuthKey
	t.Cleanup(func() { readAuthKey = previous })
	readAuthKey = func(paths []string) ([]trustdoc.DeviceSigner, error) {
		keys, err := previous(paths)
		handed = append(handed, keys...)
		return keys, err
	}
	other, _ := localAuthority(t, 0x77)
	swapped := false
	persistence := trustPersistence{replace: func(path string, body []byte) error {
		// F's snapshot is written after both membership checks
		writeKey(t, f.cfg.Auth.Keys[0], other)
		swapped = true
		return statefile.ReplaceSynced(path, body)
	}, syncDir: statefile.SyncDirectory}
	result, key, err := loadStartTrust(f.cfg, f.dir, persistence)
	if err != nil || result.Decision != trustdoc.D7 || result.Row != trustdoc.D7 || result.Prepared == nil || !result.CanFallback || !result.Applies || result.Index == nil || !swapped {
		t.Fatalf("start taking F over S: row %s, decision %s, prepared %t, fallback %t, applies %t, swapped %t, failure %q, %v",
			result.Row, result.Decision, result.Prepared != nil, result.CanFallback, result.Applies, swapped, result.Failure, err)
	}
	// F's check prepared F and S's check allowed the fallback, and each compares
	// the key it is handed with the record, so with one read both compared it
	if len(handed) != 1 {
		t.Fatalf("the start read auth.keys %d times, want once", len(handed))
	}
	if publicKeyText(handed[0].Public().Key.(ed25519.PublicKey)) != *record {
		t.Fatal("the key read is not the one the record holds")
	}
	if !key[0].Public().Equal(handed[0].Public()) {
		t.Fatal("the key returned for signing is not the one the membership checks compared")
	}
	if now, err := trustdoc.LoadPrivateKeys(f.cfg.Auth.Keys); err != nil || !now[0].Public().Equal(testSigner(other).Public()) || key[0].Public().Equal(testSigner(other).Public()) {
		t.Fatalf("the key returned for signing follows auth.keys as written after the checks: %v", err)
	}
	var skipped []string
	for _, problem := range result.skippedPeers {
		skipped = append(skipped, problem.Error())
	}
	const offeredSkip, heldSkip = "config: peer example/moved has no endpoint matching a local address family", "config: peer example/moved has no endpoint carrying an address"
	if !slices.Contains(skipped, offeredSkip) || slices.Contains(skipped, heldSkip) {
		t.Fatalf("skipped peers %q, want F's %q and not S's %q", skipped, offeredSkip, heldSkip)
	}
}

// The start of TestTrustStartHeldMismatchOnlyClearsTheFallback, through the
// loader New calls, reads auth.keys once: S's fallback check compares the value
// F's check read, whether F's write succeeds or fails.
func TestTrustStartHeldMismatchReadsAuthKeyOnce(t *testing.T) {
	for _, writeFails := range []bool{false, true} {
		t.Run(fmt.Sprintf("offered write fails %t", writeFails), func(t *testing.T) {
			f, offered := heldRecordsAnotherKey(t)
			reads := 0
			previous := readAuthKey
			t.Cleanup(func() { readAuthKey = previous })
			readAuthKey = func(paths []string) ([]trustdoc.DeviceSigner, error) {
				reads++
				return previous(paths)
			}
			result, _, err := loadStartTrust(f.cfg, f.dir, heldMismatchPersistence(writeFails))
			checkHeldMismatch(t, f, offered, writeFails, result, err)
			if reads != 1 {
				t.Errorf("the start read auth.keys %d times, want once", reads)
			}
		})
	}
}
