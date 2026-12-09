// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"bytes"
	"crypto"
	"crypto/mldsa"
	"crypto/x509/pkix"
	"encoding/asn1"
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

// floorFixture is the local fixture under a pq floor, with the classical old
// key and an ML-DSA key of one set as authorities.
type floorFixture struct {
	localTrustFixture
	set       trustdoc.DeviceAlgorithm
	pqPrivate *mldsa.PrivateKey
	pqKey     trustdoc.AuthorityKey
}

func forEachMLDSASet(t *testing.T, run func(*testing.T, floorFixture)) {
	for _, set := range []trustdoc.DeviceAlgorithm{trustdoc.MLDSA44, trustdoc.MLDSA65, trustdoc.MLDSA87} {
		info, err := set.Info()
		if err != nil {
			t.Fatal(err)
		}
		t.Run(info.Name, func(t *testing.T) {
			f := floorFixture{localTrustFixture: localTrustFixtureOf(t), set: set}
			f.pqPrivate, f.pqKey = localMLDSAAuthority(t, set, 0x77)
			f.cfg.Auth.Authority = []string{base64.StdEncoding.EncodeToString(f.oldKey.DER), base64.StdEncoding.EncodeToString(f.pqKey.DER)}
			f.cfg.Auth.Floor = "pq"
			run(t, f)
		})
	}
}

func signedBy(t *testing.T, payload trustdoc.Payload, signer crypto.Signer, key trustdoc.AuthorityKey) ([]byte, trustdoc.Verified) {
	t.Helper()
	signed, err := trustdoc.SignPayload(payload, signer)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := trustdoc.VerifySignedFile(signed, []trustdoc.AuthorityKey{key})
	if err != nil {
		t.Fatal(err)
	}
	return signed, verified
}

// successorOf is the payload one height above verified, naming its digest as previous.
func successorOf(verified trustdoc.Verified) trustdoc.Payload {
	payload := verified.Payload
	digest := verified.Digest
	payload.Height, payload.Previous = payload.Height+1, &digest
	return payload
}

func (f floorFixture) offer(t *testing.T, signed []byte) {
	t.Helper()
	if err := os.WriteFile(f.cfg.Auth.Trust, signed, 0600); err != nil {
		t.Fatal(err)
	}
}

func (f floorFixture) storeBytes(t *testing.T) []byte {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(f.dir, trustStoreName))
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// Without the floor an absent F starts on the stored S (D13).
func TestPQFloorRefusesClassicalHeldAtStart(t *testing.T) {
	forEachMLDSASet(t, func(t *testing.T, f floorFixture) {
		f.writeStore(t, f.oldKey, f.first, f.firstProof, nil)
		before := f.storeBytes(t)
		if err := os.Remove(f.cfg.Auth.Trust); err != nil {
			t.Fatal(err)
		}
		result, err := LoadTrust(f.cfg, f.dir, nil, nil, nil)
		if err != nil || result.Row != trustdoc.D25 || result.Applies || result.Index != nil || result.Status(f.cfg) != nil || len(result.Events) != 0 ||
			result.Failure != "stored snapshot signed by a classical key below the signature floor pq" {
			t.Fatalf("classical S: row %s, applies %t, failure %q, events %+v, %v", result.Row, result.Applies, result.Failure, result.Events, err)
		}
		if !bytes.Equal(f.storeBytes(t), before) {
			t.Fatal("refused start changed the store")
		}
	})
}

// Without the floor the classical successor is taken (D7).
func TestPQFloorRefusesClassicalSuccessorAtReload(t *testing.T) {
	forEachMLDSASet(t, func(t *testing.T, f floorFixture) {
		pqFirst, pqProof := signedBy(t, f.firstProof.Payload, f.pqPrivate, f.pqKey)
		f.offer(t, pqFirst)
		first, err := LoadTrust(f.cfg, f.dir, nil, nil, nil)
		if err != nil || first.Row != trustdoc.D2 || !first.Applies || first.Prepared == nil {
			t.Fatalf("pq first pin: %+v, %v", first, err)
		}
		before, status, debug := f.storeBytes(t), first.Status(f.cfg), first.Debug(f.cfg)
		classical, _ := signedBy(t, successorOf(pqProof), f.oldPrivate, f.oldKey)
		f.offer(t, classical)
		reload, err := LoadTrust(f.cfg, f.dir, first.Record, first.Prepared, nil)
		if err != nil || reload.Row != trustdoc.D26 || reload.Applies || reload.Held != first.Prepared || reload.Prepared != nil || reload.Index != nil ||
			reload.Refused == nil || reload.Refused.Reason != "signer below floor" || !strings.HasSuffix(reload.Failure, " signed by a classical key below the signature floor pq") {
			t.Fatalf("classical successor: row %s, applies %t, prepared %+v, refused %+v, %v", reload.Row, reload.Applies, reload.Prepared, reload.Refused, err)
		}
		after, views := reload.Status(f.cfg), reload.Debug(f.cfg)
		if after == nil || after.Height == nil || *after.Height != *status.Height || after.Digest != status.Digest || views == nil || views.Key != debug.Key || views.Key != keyFingerprint(f.pqKey.DER) || views.Digest != debug.Digest {
			t.Fatalf("views moved: %+v, %+v", after, views)
		}
		if !bytes.Equal(f.storeBytes(t), before) {
			t.Fatal("refused reload changed the store")
		}
	})
}

// Without the floor the classical F recovers the compromised pq signer (D9).
func TestPQFloorRecoveryTakesOnlyPQSuccessor(t *testing.T) {
	forEachMLDSASet(t, func(t *testing.T, f floorFixture) {
		lostPrivate, lost := localMLDSAAuthority(t, f.set, 0x78)
		held, heldProof := signedBy(t, f.firstProof.Payload, lostPrivate, lost)
		f.writeStore(t, lost, held, heldProof, []trustdoc.CompromisedKey{{Key: lost, Floor: 2}})
		f.cfg.Auth.Authority = []string{base64.StdEncoding.EncodeToString(f.newKey.DER), base64.StdEncoding.EncodeToString(f.pqKey.DER)}
		f.cfg.Auth.Revoked = []config.RevokedKey{{Key: base64.StdEncoding.EncodeToString(lost.DER), Height: 2}}
		before := f.storeBytes(t)
		classical, _ := signedBy(t, successorOf(heldProof), f.newPrivate, f.newKey)
		f.offer(t, classical)
		result, err := LoadTrust(f.cfg, f.dir, nil, nil, nil)
		if err != nil || result.Row != trustdoc.D26 || result.Applies || result.Prepared != nil || result.Status(f.cfg) != nil {
			t.Fatalf("classical recovery: row %s, applies %t, %v", result.Row, result.Applies, err)
		}
		if !bytes.Equal(f.storeBytes(t), before) {
			t.Fatal("refused recovery changed the store")
		}
		pq, pqProof := signedBy(t, successorOf(heldProof), f.pqPrivate, f.pqKey)
		f.offer(t, pq)
		result, err = LoadTrust(f.cfg, f.dir, nil, nil, nil)
		if err != nil || result.Row != trustdoc.D9 || !result.Applies || result.Prepared == nil || result.Prepared.Verified.Digest != pqProof.Digest {
			t.Fatalf("pq recovery: row %s, applies %t, %v", result.Row, result.Applies, err)
		}
	})
}

// A verified F signed below the floor is refused whole (D26), so the revoked
// heights it reaches raise no stored floor and a later pq F finds no recovery.
func TestPQFloorRefusedOfferRaisesNoRecoveryFloor(t *testing.T) {
	forEachMLDSASet(t, func(t *testing.T, f floorFixture) {
		lostPrivate, lost := localMLDSAAuthority(t, f.set, 0x78)
		held, heldProof := signedBy(t, f.firstProof.Payload, lostPrivate, lost)
		f.writeStore(t, lost, held, heldProof, []trustdoc.CompromisedKey{{Key: lost}})
		f.cfg.Auth.Authority = []string{base64.StdEncoding.EncodeToString(f.newKey.DER), base64.StdEncoding.EncodeToString(f.pqKey.DER)}
		f.cfg.Auth.Revoked = []config.RevokedKey{{Key: base64.StdEncoding.EncodeToString(lost.DER), Height: 2}}
		before := f.storeBytes(t)
		classical, _ := signedBy(t, successorOf(heldProof), f.newPrivate, f.newKey)
		f.offer(t, classical)
		result, err := LoadTrust(f.cfg, f.dir, nil, nil, nil)
		if err != nil || result.Row != trustdoc.D26 || result.Applies || result.Prepared != nil {
			t.Fatalf("classical offer: row %s, applies %t, %v", result.Row, result.Applies, err)
		}
		if list := result.Record.List; len(list) != 1 || list[0].Floor != 0 {
			t.Fatal("refused offer raised the recovery floor")
		}
		if !bytes.Equal(f.storeBytes(t), before) {
			t.Fatal("refused offer changed the store")
		}
		f.cfg.Auth.Revoked = nil
		pq, _ := signedBy(t, successorOf(heldProof), f.pqPrivate, f.pqKey)
		f.offer(t, pq)
		result, err = LoadTrust(f.cfg, f.dir, nil, nil, nil)
		if err != nil || result.Row != trustdoc.D24 || result.Prepared != nil {
			t.Fatalf("pq offer after the refused one: row %s, prepared %t, %v", result.Row, result.Prepared != nil, err)
		}
	})
}

// Without the floor trust reset installs the classical F.
func TestPQFloorResetInstallsOnlyPQSnapshot(t *testing.T) {
	forEachMLDSASet(t, func(t *testing.T, f floorFixture) {
		lostPrivate, lost := localMLDSAAuthority(t, f.set, 0x78)
		held, heldProof := signedBy(t, f.firstProof.Payload, lostPrivate, lost)
		f.writeStore(t, lost, held, heldProof, []trustdoc.CompromisedKey{{Key: lost}})
		f.cfg.Auth.Authority = []string{base64.StdEncoding.EncodeToString(f.newKey.DER), base64.StdEncoding.EncodeToString(f.pqKey.DER)}
		writeConfig(t, f.configPath, f.cfg)
		before := f.storeBytes(t)
		classical, classicalProof := signedBy(t, successorOf(heldProof), f.newPrivate, f.newKey)
		f.offer(t, classical)
		message, err := ResetTrust(f.configPath, f.dir, hex.EncodeToString(classicalProof.Digest[:]))
		if err == nil || message != "" || !strings.HasSuffix(err.Error(), ": "+f.cfg.Auth.Trust+" is signed by a classical key below the signature floor pq") {
			t.Fatalf("classical reset: %q, %v", message, err)
		}
		if !bytes.Equal(f.storeBytes(t), before) {
			t.Fatal("refused reset changed the store")
		}
		pq, pqProof := signedBy(t, successorOf(heldProof), f.pqPrivate, f.pqKey)
		f.offer(t, pq)
		if _, err := ResetTrust(f.configPath, f.dir, hex.EncodeToString(pqProof.Digest[:])); err != nil {
			t.Fatalf("pq reset: %v", err)
		}
		image, _, present, err := readTrustStore(filepath.Join(f.dir, trustStoreName))
		if err != nil || !present || image.Verified == nil || image.Verified.Digest != pqProof.Digest {
			t.Fatalf("pq reset store: %+v, %t, %v", image, present, err)
		}
	})
}

// Without the floor a start whose pq F cannot be stored falls back to the
// classical S.
func TestPQFloorStartFallbackRefusesClassicalHeld(t *testing.T) {
	forEachMLDSASet(t, func(t *testing.T, f floorFixture) {
		f.writeStore(t, f.oldKey, f.first, f.firstProof, nil)
		before := f.storeBytes(t)
		pq, _ := signedBy(t, successorOf(f.firstProof), f.pqPrivate, f.pqKey)
		f.offer(t, pq)
		failing := trustPersistence{replace: func(string, []byte) error {
			return &statefile.ReplaceError{Stage: statefile.StageWrite, Err: errors.New("synthetic write failure")}
		}, syncDir: statefile.SyncDirectory}
		result, err := loadTrust(f.cfg, f.dir, nil, nil, nil, failing)
		if err != nil || result.Decision != trustdoc.D7 || result.Row != trustdoc.D15 || result.CanFallback || result.Applies || result.Status(f.cfg) != nil {
			t.Fatalf("fallback to classical S: decision %s, row %s, fallback %t, applies %t, %v", result.Decision, result.Row, result.CanFallback, result.Applies, err)
		}
		if !bytes.Equal(f.storeBytes(t), before) {
			t.Fatal("refused start changed the store")
		}
	})
}

// A reload raising the floor fails whole until an F meets it, and a pq floor
// with no pq authority key is a configuration error.
func TestPQFloorRaisedAtReloadNeedsMeetingSuccessor(t *testing.T) {
	forEachMLDSASet(t, func(t *testing.T, f floorFixture) {
		f.cfg.Auth.Floor = ""
		first, err := LoadTrust(f.cfg, f.dir, nil, nil, nil)
		if err != nil || first.Row != trustdoc.D2 || first.Prepared == nil {
			t.Fatalf("classical first pin: %+v, %v", first, err)
		}
		before := f.storeBytes(t)
		classicalOnly := *f.cfg
		classicalOnly.Auth.Authority = f.cfg.Auth.Authority[:1]
		classicalOnly.Auth.Floor = "pq"
		if _, err := LoadTrust(&classicalOnly, f.dir, first.Record, first.Prepared, nil); err == nil || err.Error() != "config: auth.floor: trust: signature floor pq needs an authority key of that family" {
			t.Fatalf("pq floor without a pq authority: %v", err)
		}
		f.cfg.Auth.Floor = "pq"
		reload, err := LoadTrust(f.cfg, f.dir, first.Record, first.Prepared, nil)
		if err != nil || reload.Row != trustdoc.D26 || reload.Applies || reload.Held != first.Prepared || reload.Prepared != nil || reload.Index != nil {
			t.Fatalf("raised floor over the classical S: row %s, applies %t, %v", reload.Row, reload.Applies, err)
		}
		if !bytes.Equal(f.storeBytes(t), before) {
			t.Fatal("refused reload changed the store")
		}
		pq, pqProof := signedBy(t, successorOf(f.firstProof), f.pqPrivate, f.pqKey)
		f.offer(t, pq)
		reload, err = LoadTrust(f.cfg, f.dir, reload.Record, first.Prepared, nil)
		if err != nil || reload.Row != trustdoc.D7 || !reload.Applies || reload.Prepared == nil || reload.Prepared.Verified.Digest != pqProof.Digest {
			t.Fatalf("raised floor with a pq successor: row %s, applies %t, %v", reload.Row, reload.Applies, err)
		}
	})
}

// An equal pq copy replaces a classical S whose signer has left auth.authority
// (D20), so the start serves and stores the copy.
func TestPQFloorEqualPQCopyReplacesRetiredClassicalHeld(t *testing.T) {
	forEachMLDSASet(t, func(t *testing.T, f floorFixture) {
		f.cfg.Auth.Authority = []string{base64.StdEncoding.EncodeToString(f.pqKey.DER)}
		f.writeStore(t, f.oldKey, f.first, f.firstProof, nil)
		pq, pqProof := signedBy(t, f.firstProof.Payload, f.pqPrivate, f.pqKey)
		f.offer(t, pq)
		start, err := LoadTrust(f.cfg, f.dir, nil, nil, nil)
		if err != nil || start.Row != trustdoc.D20 || !start.Applies || start.Prepared == nil || start.Prepared.Verified.Digest != pqProof.Digest ||
			!bytes.Equal(start.Prepared.Verified.Key.DER, f.pqKey.DER) {
			t.Fatalf("start: row %s, applies %t, prepared %t, %v", start.Row, start.Applies, start.Prepared != nil, err)
		}
		image, _, _, err := readTrustStore(filepath.Join(f.dir, trustStoreName))
		if err != nil || !bytes.Equal(image.Signer.DER, f.pqKey.DER) {
			t.Fatalf("start left a classical signer in the store: %v", err)
		}
	})
}

// A reload that retires the classical signer of S and raises the floor serves
// an equal pq copy (D20).
func TestPQFloorEqualPQCopyReplacesRetiredClassicalHeldAtReload(t *testing.T) {
	forEachMLDSASet(t, func(t *testing.T, f floorFixture) {
		f.cfg.Auth.Authority = []string{base64.StdEncoding.EncodeToString(f.oldKey.DER)}
		f.cfg.Auth.Floor = ""
		first, err := LoadTrust(f.cfg, f.dir, nil, nil, nil)
		if err != nil || first.Row != trustdoc.D2 || first.Prepared == nil {
			t.Fatalf("classical first pin: %+v, %v", first, err)
		}
		f.cfg.Auth.Authority = []string{base64.StdEncoding.EncodeToString(f.pqKey.DER)}
		f.cfg.Auth.Floor = "pq"
		pq, pqProof := signedBy(t, f.firstProof.Payload, f.pqPrivate, f.pqKey)
		f.offer(t, pq)
		reload, err := LoadTrust(f.cfg, f.dir, first.Record, first.Prepared, nil)
		if err != nil || reload.Row != trustdoc.D20 || !reload.Applies || reload.Prepared == nil || reload.Prepared.Verified.Digest != pqProof.Digest ||
			!bytes.Equal(reload.Prepared.Verified.Key.DER, f.pqKey.DER) {
			t.Fatalf("reload: row %s, applies %t, prepared %t, %v", reload.Row, reload.Applies, reload.Prepared != nil, err)
		}
	})
}

// A classical S whose signer is still listed is refused under an equal pq copy
// (D25), at a reload and at a start, leaving S on disk.
func TestPQFloorEqualPQCopyRefusesListedClassicalHeld(t *testing.T) {
	forEachMLDSASet(t, func(t *testing.T, f floorFixture) {
		f.cfg.Auth.Floor = ""
		first, err := LoadTrust(f.cfg, f.dir, nil, nil, nil)
		if err != nil || first.Row != trustdoc.D2 || first.Prepared == nil {
			t.Fatalf("classical first pin: %+v, %v", first, err)
		}
		before := f.storeBytes(t)
		f.cfg.Auth.Floor = "pq"
		pq, _ := signedBy(t, f.firstProof.Payload, f.pqPrivate, f.pqKey)
		f.offer(t, pq)
		reload, err := LoadTrust(f.cfg, f.dir, first.Record, first.Prepared, nil)
		if err != nil || reload.Row != trustdoc.D25 || reload.Applies || reload.Held != first.Prepared || reload.Prepared != nil || reload.Index != nil {
			t.Fatalf("reload: row %s, applies %t, %v", reload.Row, reload.Applies, err)
		}
		start, err := LoadTrust(f.cfg, f.dir, nil, nil, nil)
		if err != nil || start.Row != trustdoc.D25 || start.Applies || start.Prepared != nil || start.Index != nil {
			t.Fatalf("start: row %s, applies %t, %v", start.Row, start.Applies, err)
		}
		if !bytes.Equal(f.storeBytes(t), before) {
			t.Fatal("refused loads changed the store")
		}
	})
}

// A reload lowering the floor admits a classical F only through the height,
// previous digest and order checks.
func TestPQFloorLoweredAtReloadKeepsOrderChecks(t *testing.T) {
	forEachMLDSASet(t, func(t *testing.T, f floorFixture) {
		pq, pqProof := signedBy(t, successorOf(f.firstProof), f.pqPrivate, f.pqKey)
		f.offer(t, pq)
		first, err := LoadTrust(f.cfg, f.dir, nil, nil, nil)
		if err != nil || first.Row != trustdoc.D2 || first.Prepared == nil {
			t.Fatalf("pq first pin: %+v, %v", first, err)
		}
		f.cfg.Auth.Floor = ""
		wrong := successorOf(pqProof)
		wrong.Previous = &f.firstProof.Digest
		wrongPrevious, _ := signedBy(t, wrong, f.oldPrivate, f.oldKey)
		record := first.Record
		for _, step := range []struct {
			name   string
			signed []byte
			row    trustdoc.Row
		}{
			{"older", f.first, trustdoc.D4},
			{"wrong previous", wrongPrevious, trustdoc.D6},
		} {
			f.offer(t, step.signed)
			result, err := LoadTrust(f.cfg, f.dir, record, first.Prepared, nil)
			if err != nil || result.Row != step.row || result.Prepared != nil || result.Refused == nil {
				t.Fatalf("%s classical F: row %s, prepared %+v, %v", step.name, result.Row, result.Prepared, err)
			}
			record = result.Record
		}
		classical, classicalProof := signedBy(t, successorOf(pqProof), f.oldPrivate, f.oldKey)
		f.offer(t, classical)
		result, err := LoadTrust(f.cfg, f.dir, record, first.Prepared, nil)
		if err != nil || result.Row != trustdoc.D7 || !result.Applies || result.Prepared == nil || result.Prepared.Verified.Digest != classicalProof.Digest {
			t.Fatalf("classical successor after lowering: row %s, applies %t, %v", result.Row, result.Applies, err)
		}
	})
}

// GOFIPS140=v1.0.0 has no ML-DSA, so a pq floor refuses the start and the
// reload as a configuration error.
func TestPQFloorRefusedUnderFIPSv1(t *testing.T) {
	if os.Getenv("GOFIPS140") != "v1.0.0" {
		t.Skip("requires the pinned FIPS module v1.0.0")
	}
	f := localTrustFixtureOf(t)
	first, err := LoadTrust(f.cfg, f.dir, nil, nil, nil)
	if err != nil || first.Row != trustdoc.D2 || first.Prepared == nil {
		t.Fatalf("classical first pin: %+v, %v", first, err)
	}
	before, err := os.ReadFile(filepath.Join(f.dir, trustStoreName))
	if err != nil {
		t.Fatal(err)
	}
	for _, set := range []struct {
		arc  int
		size int
	}{{17, 1312}, {18, 1952}, {19, 2592}} {
		public, err := asn1.Marshal(struct {
			Algorithm pkix.AlgorithmIdentifier
			PublicKey asn1.BitString
		}{pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, set.arc}}, asn1.BitString{Bytes: make([]byte, set.size), BitLength: set.size * 8}})
		if err != nil {
			t.Fatal(err)
		}
		pq := *f.cfg
		pq.Auth.Authority = append(slices.Clone(f.cfg.Auth.Authority), base64.StdEncoding.EncodeToString(public))
		pq.Auth.Floor = "pq"
		if _, err := LoadTrust(&pq, f.dir, first.Record, first.Prepared, nil); err == nil || !strings.Contains(err.Error(), "unavailable") {
			t.Fatalf("reload under a pq floor: %v", err)
		}
		if _, err := LoadTrust(&pq, f.dir, nil, nil, nil); err == nil || !strings.Contains(err.Error(), "unavailable") {
			t.Fatalf("start under a pq floor: %v", err)
		}
	}
	if after, err := os.ReadFile(filepath.Join(f.dir, trustStoreName)); err != nil || !bytes.Equal(after, before) {
		t.Fatalf("refused loads changed the store: %v", err)
	}
}

// A node without auth.floor names neither the signer's family nor a floor in
// its views, and a configured floor names both. An ML-DSA signer names its
// algorithm.
func TestTrustViewsNameFamilyAndFloorOnlyWhenConfigured(t *testing.T) {
	f := localTrustFixtureOf(t)
	result, err := LoadTrust(f.cfg, f.dir, nil, nil, nil)
	if err != nil || result.Row != trustdoc.D2 {
		t.Fatalf("classical first pin: %+v, %v", result, err)
	}
	status, debug := result.Status(f.cfg), result.Debug(f.cfg)
	for _, view := range []any{status, debug} {
		var members map[string]json.RawMessage
		body, err := json.Marshal(view)
		if err == nil {
			err = json.Unmarshal(body, &members)
		}
		_, family := members["family"]
		_, floor := members["floor"]
		if err != nil || family || floor {
			t.Fatalf("view without auth.floor: %s, %v", body, err)
		}
	}
	if status.Family != "" || status.Floor != "" || debug.Family != "" || debug.Floor != "" || debug.Algorithm != "Ed25519" {
		t.Fatalf("view fields without auth.floor: %+v, %+v", status, debug)
	}
	f.cfg.Auth.Floor = "classical"
	status, debug = result.Status(f.cfg), result.Debug(f.cfg)
	if status.Family != "classical" || status.Floor != "classical" || debug.Family != "classical" || debug.Floor != "classical" {
		t.Fatalf("views under a classical floor: %+v, %+v", status, debug)
	}
	forEachMLDSASet(t, func(t *testing.T, f floorFixture) {
		pq, _ := signedBy(t, f.firstProof.Payload, f.pqPrivate, f.pqKey)
		f.offer(t, pq)
		result, err := LoadTrust(f.cfg, f.dir, nil, nil, nil)
		if err != nil || result.Row != trustdoc.D2 {
			t.Fatalf("pq first pin: %+v, %v", result, err)
		}
		info, err := f.set.Info()
		if err != nil {
			t.Fatal(err)
		}
		name := "ML-DSA-" + strings.TrimPrefix(info.Name, "mldsa")
		status, debug := result.Status(f.cfg), result.Debug(f.cfg)
		if status.Family != "pq" || status.Floor != "pq" || debug.Family != "pq" || debug.Floor != "pq" || debug.Algorithm != name {
			t.Fatalf("views under a pq floor: %+v, %+v", status, debug)
		}
		var text strings.Builder
		control.RenderTrustDebug(&text, *debug)
		if !strings.Contains(text.String(), name+" (") || strings.Contains(text.String(), "(0)") {
			t.Fatalf("debug text names no ML-DSA algorithm:\n%s", text.String())
		}
	})
}
