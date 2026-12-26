// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

func TestTrustConflictEvidenceSurvivesRestart(t *testing.T) {
	for _, successor := range []bool{false, true} {
		t.Run(map[bool]string{false: "conflict", true: "parent"}[successor], func(t *testing.T) {
			f := localTrustFixtureOf(t)
			first, err := LoadTrust(f.cfg, f.dir, nil, nil, nil)
			if err != nil || first.Prepared == nil {
				t.Fatalf("initial membership: %v", err)
			}
			payload := f.firstProof.Payload
			if successor {
				payload.Height = 2
				payload.Previous = new([32]byte)
			} else {
				payload.Document.Nodes = slices.Clone(payload.Document.Nodes)
				payload.Document.Nodes[1].Name = "example/other"
			}
			offered, err := trustdoc.SignPayload(payload, f.oldPrivate)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(f.cfg.Auth.Trust, offered, 0600); err != nil {
				t.Fatal(err)
			}
			refused, err := LoadTrust(f.cfg, f.dir, first.Record, first.Prepared, nil)
			if err != nil || refused.Prepared != nil || refused.Applies {
				t.Fatalf("conflict changed membership: %+v %v", refused, err)
			}
			path := filepath.Join(f.dir, trustConflictName)
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			evidence, err := trustdoc.DecodeConflict(raw)
			if err != nil || !bytes.Equal(evidence.Held.Signed, f.first) || !bytes.Equal(evidence.Offered.Signed, offered) {
				t.Fatalf("signed evidence: %+v %v", evidence, err)
			}
			if _, err := LoadTrust(f.cfg, f.dir, nil, nil, nil); err != nil {
				t.Fatal(err)
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(raw, after) {
				t.Fatalf("restart replaced evidence: %v", err)
			}
		})
	}
}

func TestTrustConflictReplacesUndecodableEvidence(t *testing.T) {
	for _, tc := range []struct {
		name      string
		successor bool
		oversized bool
	}{
		{"conflict/malformed", false, false},
		{"conflict/oversized", false, true},
		{"parent/malformed", true, false},
		{"parent/oversized", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := localTrustFixtureOf(t)
			first, err := LoadTrust(f.cfg, f.dir, nil, nil, nil)
			if err != nil || first.Prepared == nil {
				t.Fatalf("initial membership: %v", err)
			}
			path := filepath.Join(f.dir, trustConflictName)
			if err := os.WriteFile(path, []byte{0xff}, 0600); err != nil {
				t.Fatal(err)
			}
			if tc.oversized {
				if err := os.Truncate(path, int64(trustdoc.MaxConflictBytes)+1); err != nil {
					t.Fatal(err)
				}
			}
			payload := f.firstProof.Payload
			if tc.successor {
				payload.Height = 2
				payload.Previous = new([32]byte)
			} else {
				payload.Document.Nodes = slices.Clone(payload.Document.Nodes)
				payload.Document.Nodes[1].Name = "example/other"
			}
			offered, err := trustdoc.SignPayload(payload, f.oldPrivate)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(f.cfg.Auth.Trust, offered, 0600); err != nil {
				t.Fatal(err)
			}
			refused, err := LoadTrust(f.cfg, f.dir, first.Record, first.Prepared, nil)
			row := trustdoc.D5
			if tc.successor {
				row = trustdoc.D6
			}
			if err != nil || refused.Row != row || refused.Applies || refused.Prepared != nil ||
				len(refused.Events) != 2 || refused.Events[0].Kind != "trust.refused" ||
				refused.Events[1].Kind != "trust.evidence" {
				t.Fatalf("conflict changed membership or lost evidence event: %+v %v", refused, err)
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			evidence, err := trustdoc.DecodeConflict(raw)
			if err != nil || !bytes.Equal(evidence.Held.Signed, f.first) || !bytes.Equal(evidence.Offered.Signed, offered) {
				t.Fatalf("replacement evidence: %+v %v", evidence, err)
			}
		})
	}
}

func TestTrustConflictPersistenceFailureStillRefuses(t *testing.T) {
	f := localTrustFixtureOf(t)
	first, err := LoadTrust(f.cfg, f.dir, nil, nil, nil)
	if err != nil || first.Prepared == nil {
		t.Fatalf("initial membership: %v", err)
	}
	payload := f.firstProof.Payload
	payload.Document.Nodes = slices.Clone(payload.Document.Nodes)
	payload.Document.Nodes[1].Name = "example/other"
	offered, err := trustdoc.SignPayload(payload, f.oldPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.cfg.Auth.Trust, offered, 0600); err != nil {
		t.Fatal(err)
	}
	persistence := trustPersistence{
		replace: func(string, []byte) error { return os.ErrPermission },
		syncDir: func(string) error { return os.ErrPermission },
	}
	refused, err := loadTrust(f.cfg, f.dir, first.Record, first.Prepared, nil, persistence)
	if err != nil || refused.Row != trustdoc.D5 || refused.Applies || refused.Prepared != nil {
		t.Fatalf("failed evidence write changed refusal: %+v %v", refused, err)
	}
	for _, event := range refused.Events {
		if event.Kind == "trust.evidence_failed" && event.Attrs["reason"] != "" {
			return
		}
	}
	t.Fatal("evidence failure was not reported")
}

// The evidence is of the last refusal: a pair stays only while the held and the offered snapshot are both the ones in it
func TestTrustConflictEvidenceIsOfTheLastRefusal(t *testing.T) {
	type snapshot struct {
		signed []byte
		proof  trustdoc.Verified
	}
	type pair struct {
		row           trustdoc.Row
		held, offered snapshot
	}
	f := localTrustFixtureOf(t)
	byOld := func(payload trustdoc.Payload) snapshot {
		signed, proof := signedBy(t, payload, f.oldPrivate, f.oldKey)
		return snapshot{signed, proof}
	}
	byNew := func(payload trustdoc.Payload) snapshot {
		signed, proof := signedBy(t, payload, f.newPrivate, f.newKey)
		return snapshot{signed, proof}
	}
	named := func(payload trustdoc.Payload, name string) trustdoc.Payload {
		payload.Document.Nodes = slices.Clone(payload.Document.Nodes)
		payload.Document.Nodes[1].Name = name
		return payload
	}
	first := f.firstProof.Payload
	other := named(first, "example/other")
	otherMesh := first
	otherMesh.Mesh[0] ^= 1
	next, wrongParent := f.newProof.Payload, f.newProof.Payload
	wrongParent.Previous = new([32]byte)
	conflict := pair{trustdoc.D5, byOld(first), byOld(other)}
	for name, pairs := range map[string][2]pair{
		"another file at the same height":        {conflict, {trustdoc.D5, byOld(first), byOld(named(first, "example/third"))}},
		"another mesh at the same height":        {conflict, {trustdoc.D5, byOld(otherMesh), byOld(named(otherMesh, "example/other"))}},
		"the same file after the right one":      {{trustdoc.D6, byOld(first), byOld(wrongParent)}, {trustdoc.D5, byOld(next), byOld(wrongParent)}},
		"a file at another height, wrong parent": {conflict, {trustdoc.D6, byOld(first), byOld(wrongParent)}},
		"the same file by another signer":        {conflict, {trustdoc.D5, byOld(first), byNew(other)}},
		"the same store by another signer":       {conflict, {trustdoc.D5, byNew(first), byOld(other)}},
	} {
		t.Run(name, func(t *testing.T) {
			f := localTrustFixtureOf(t)
			f.cfg.Auth.Authority = append(f.cfg.Auth.Authority, base64.StdEncoding.EncodeToString(f.newKey.DER))
			path := filepath.Join(f.dir, trustConflictName)
			for _, pair := range pairs {
				f.writeStore(t, pair.held.proof.Key, pair.held.signed, pair.held.proof, nil)
				if err := os.WriteFile(f.cfg.Auth.Trust, pair.offered.signed, 0600); err != nil {
					t.Fatal(err)
				}
				var kept []byte
				for _, told := range []struct {
					failure string
					events  []string
				}{{", evidence written to ", []string{"trust.evidence"}}, {", evidence already in ", nil}} {
					result, err := LoadTrust(f.cfg, f.dir, nil, nil, nil)
					if err != nil || result.Row != pair.row || !strings.HasSuffix(result.Failure, told.failure+path) {
						t.Fatalf("refused start: row %s, failure %q, %v, want %s and %q", result.Row, result.Failure, err, pair.row, told.failure+path)
					}
					var events []string
					for _, event := range result.Events {
						events = append(events, event.Kind)
					}
					if !slices.Equal(events, told.events) {
						t.Errorf("a start refused with %q recorded %q, want %q", result.Failure, events, told.events)
					}
					raw, err := os.ReadFile(path)
					if err != nil {
						t.Fatal(err)
					}
					evidence, err := trustdoc.DecodeConflict(raw)
					if err != nil || !bytes.Equal(evidence.Held.Signed, pair.held.signed) || !bytes.Equal(evidence.Offered.Signed, pair.offered.signed) {
						t.Fatalf("the evidence is not of this refusal: %v", err)
					}
					if kept != nil && !bytes.Equal(raw, kept) {
						t.Fatal("a repeated refusal rewrote the evidence")
					}
					kept = raw
				}
			}
		})
	}
}
