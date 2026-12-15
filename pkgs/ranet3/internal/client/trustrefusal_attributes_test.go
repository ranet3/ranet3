// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/config"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

func TestTrustLoadedRefusalRowsHaveVerifiedClosedAttributes(t *testing.T) {
	for _, tc := range []struct {
		name         string
		storedHeight uint64
		offerHeight  uint64
		change       string
		retire       bool
		row          trustdoc.Row
		reason       string
	}{
		{"older", 2, 1, "", false, trustdoc.D4, "older"},
		{"retired older", 2, 1, "", true, trustdoc.D22, "older"},
		{"conflict", 1, 1, "document", false, trustdoc.D5, "conflict"},
		{"retired conflict", 2, 2, "document", true, trustdoc.D23, "conflict"},
		{"parent", 1, 2, "parent", false, trustdoc.D6, "parent"},
		{"retired parent", 1, 2, "parent", true, trustdoc.D23, "parent"},
		{"other mesh", 1, 2, "mesh", false, trustdoc.D12, "file of another mesh"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := localTrustFixtureOf(t)
			stored := f.firstProof.Payload
			if tc.storedHeight == 2 {
				stored = f.newProof.Payload
			}
			storedBytes, err := trustdoc.SignPayload(stored, f.oldPrivate)
			if err != nil {
				t.Fatal(err)
			}
			storedProof, err := trustdoc.VerifySignedFile(storedBytes, []trustdoc.AuthorityKey{f.oldKey})
			if err != nil {
				t.Fatal(err)
			}
			before := f.writeStore(t, f.oldKey, storedBytes, storedProof, nil)
			if err := os.WriteFile(f.cfg.Auth.Trust, storedBytes, 0600); err != nil {
				t.Fatal(err)
			}
			first, err := LoadTrust(f.cfg, f.dir, nil, nil, nil)
			if err != nil || first.Row != trustdoc.D3 {
				t.Fatalf("stored fixture: %+v, %v", first, err)
			}
			offered := f.firstProof.Payload
			if tc.offerHeight == 2 {
				offered = f.newProof.Payload
			}
			switch tc.change {
			case "document":
				offered.Document.Nodes = slices.Clone(offered.Document.Nodes)
				offered.Document.Nodes[1].Name = "example/other"
			case "parent":
				wrong := [32]byte{0x55}
				offered.Previous = &wrong
			case "mesh":
				offered.Mesh[0] ^= 1
			}
			signed, err := trustdoc.SignPayload(offered, f.newPrivate)
			if err != nil {
				t.Fatal(err)
			}
			proof, err := trustdoc.VerifySignedFile(signed, []trustdoc.AuthorityKey{f.newKey})
			if err != nil {
				t.Fatal(err)
			}
			if tc.retire {
				f.cfg.Auth.Authority = []string{base64.StdEncoding.EncodeToString(f.newKey.DER)}
			} else {
				f.cfg.Auth.Authority = append(f.cfg.Auth.Authority, base64.StdEncoding.EncodeToString(f.newKey.DER))
			}
			if err := os.WriteFile(f.cfg.Auth.Trust, signed, 0600); err != nil {
				t.Fatal(err)
			}
			result, err := LoadTrust(f.cfg, f.dir, first.Record, first.Held, nil)
			expectedEvents := 1
			if tc.row == trustdoc.D5 || tc.row == trustdoc.D6 {
				expectedEvents = 2
			}
			if err != nil || result.Row != tc.row || result.Offered == nil || result.Offered.Verified.Digest != proof.Digest || result.Held != first.Held || result.Prepared != nil || len(result.Events) != expectedEvents || result.Events[0].Kind != "trust.refused" {
				t.Fatalf("loaded row: %+v, %v", result, err)
			}
			attrs := map[string]string{
				"path": f.cfg.Auth.Trust, "reason": tc.reason,
				"held_height": fmt.Sprint(tc.storedHeight), "held_digest": hex.EncodeToString(storedProof.Digest[:]),
				"offered_height": fmt.Sprint(tc.offerHeight), "offered_digest": hex.EncodeToString(proof.Digest[:]),
			}
			if tc.retire {
				attrs["stored_signer_status"] = "signer not listed"
			}
			if !equalTrustAttrs(result.Events[0].Attrs, attrs) || result.Refused == nil || result.Refused.Reason != tc.reason {
				t.Fatalf("closed row attributes: %+v, want %+v", result.Events, attrs)
			}
			if expectedEvents == 2 && (result.Events[1].Kind != "trust.evidence" || !equalTrustAttrs(result.Events[1].Attrs, map[string]string{
				"path": filepath.Join(f.dir, trustConflictName), "height": fmt.Sprint(tc.offerHeight),
			})) {
				t.Fatalf("conflict evidence event: %+v", result.Events)
			}
			if after, err := os.ReadFile(filepath.Join(f.dir, trustStoreName)); err != nil || !bytes.Equal(after, before) {
				t.Fatalf("refused reload changed store: %x, %v", after, err)
			}
		})
	}
}

func TestTrustLoadedD24QualifiersFromVerifiedSnapshots(t *testing.T) {
	for _, tc := range []struct {
		name   string
		height uint64
		field  string
		value  string
	}{
		{"floor not yet recorded", 3, "floor_status", "floor not yet recorded"},
		{"stored height above entry", 1, "stored_height_status", "stored height above the entry's"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := localTrustFixtureOf(t)
			storedBytes, err := trustdoc.SignPayload(f.newProof.Payload, f.oldPrivate)
			if err != nil {
				t.Fatal(err)
			}
			storedProof, err := trustdoc.VerifySignedFile(storedBytes, []trustdoc.AuthorityKey{f.oldKey})
			if err != nil {
				t.Fatal(err)
			}
			f.writeStore(t, f.oldKey, storedBytes, storedProof, nil)
			if err := os.WriteFile(f.cfg.Auth.Trust, storedBytes, 0600); err != nil {
				t.Fatal(err)
			}
			first, err := LoadTrust(f.cfg, f.dir, nil, nil, nil)
			if err != nil || first.Row != trustdoc.D3 {
				t.Fatalf("stored fixture: %+v, %v", first, err)
			}
			f.cfg.Auth.Authority = []string{base64.StdEncoding.EncodeToString(f.newKey.DER)}
			f.cfg.Auth.Revoked = []config.RevokedKey{{Key: base64.StdEncoding.EncodeToString(f.oldKey.DER), Height: tc.height}}
			offered := f.newProof.Payload
			offered.Mesh[0] ^= 1
			signed, err := trustdoc.SignPayload(offered, f.newPrivate)
			if err != nil {
				t.Fatal(err)
			}
			proof, err := trustdoc.VerifySignedFile(signed, []trustdoc.AuthorityKey{f.newKey})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(f.cfg.Auth.Trust, signed, 0600); err != nil {
				t.Fatal(err)
			}
			result, err := LoadTrust(f.cfg, f.dir, first.Record, first.Held, nil)
			if err != nil || result.Row != trustdoc.D24 || result.Offered == nil || result.Offered.Verified.Digest != proof.Digest || result.ResetReady != keyFingerprint(f.oldKey.DER) || len(result.Events) != 1 || result.Events[0].Kind != "trust.refused" {
				t.Fatalf("loaded D24: %+v, %v", result, err)
			}
			attrs := map[string]string{
				"path": f.cfg.Auth.Trust, "reason": "stored signer compromised", "held_height": "2", "held_digest": hex.EncodeToString(storedProof.Digest[:]),
				"offered_height": "2", "offered_digest": hex.EncodeToString(proof.Digest[:]), "stored_signer": keyFingerprint(f.oldKey.DER),
				"reset_ready": keyFingerprint(f.oldKey.DER), "file_mesh_status": "file of another mesh", tc.field: tc.value,
			}
			status := result.Status(f.cfg)
			if !equalTrustAttrs(result.Events[0].Attrs, attrs) || status == nil || status.Reset == nil || status.Reset.Ready != keyFingerprint(f.oldKey.DER) || status.Reset.Waits != "" || status.Refused == nil || status.Refused.Reason != "stored signer compromised" {
				t.Fatalf("D24 fields: %+v, status %+v, want %+v", result.Events, status, attrs)
			}
			if status.FileMeshStatus != "file of another mesh" ||
				tc.field == "floor_status" && (status.FloorStatus != tc.value || status.StoredHeightStatus != "") ||
				tc.field == "stored_height_status" && (status.StoredHeightStatus != tc.value || status.FloorStatus != "") {
				t.Fatalf("status lost the D24 qualifiers: %+v", status)
			}
			encoded, err := json.Marshal(control.Status{Trust: status})
			if err != nil || !bytes.Contains(encoded, []byte(`"`+tc.field+`"`)) ||
				!bytes.Contains(encoded, []byte(`"file_mesh_status"`)) {
				t.Fatalf("D24 qualifiers missing from the status JSON: %s, %v", encoded, err)
			}
			var received control.Status
			if err := json.Unmarshal(encoded, &received); err != nil {
				t.Fatal(err)
			}
			var text bytes.Buffer
			control.RenderStatus(&text, received)
			for _, phrase := range []string{"Trust: " + tc.value, "Trust: file of another mesh",
				"Trust: reset store ready for " + keyFingerprint(f.oldKey.DER)} {
				if !strings.Contains(text.String(), phrase) {
					t.Errorf("status text %q omitted %q", text.String(), phrase)
				}
			}
		})
	}
}

func hostCBORBytes(t *testing.T, data []byte) (value, rest []byte) {
	t.Helper()
	if len(data) == 0 || data[0]>>5 != 2 {
		t.Fatal("expected a CBOR byte string")
	}
	n, head := int(data[0]&31), 1
	switch n {
	case 24:
		n, head = int(data[1]), 2
	case 25:
		n, head = int(binary.BigEndian.Uint16(data[1:])), 3
	case 26:
		n, head = int(binary.BigEndian.Uint32(data[1:])), 5
	}
	if len(data) < head+n {
		t.Fatal("truncated CBOR byte string")
	}
	return data[head : head+n], data[head+n:]
}

func appendHostCBORBytes(out, value []byte) []byte {
	switch n := len(value); {
	case n < 24:
		out = append(out, 0x40|byte(n))
	case n < 256:
		out = append(out, 0x58, byte(n))
	case n < 65536:
		out = binary.BigEndian.AppendUint16(append(out, 0x59), uint16(n))
	default:
		out = binary.BigEndian.AppendUint32(append(out, 0x5a), uint32(n))
	}
	return append(out, value...)
}

// signHostMutation simulates a signer producing an authenticated invalid payload.
func signHostMutation(t *testing.T, signed []byte, signer ed25519.PrivateKey, from, to string) []byte {
	t.Helper()
	if len(from) != len(to) || !bytes.HasPrefix(signed, []byte{0xd2, 0x84}) {
		t.Fatal("invalid mutation request")
	}
	protected, rest := hostCBORBytes(t, signed[2:])
	if len(rest) == 0 || rest[0] != 0xa0 {
		t.Fatal("unexpected protected header")
	}
	payload, _ := hostCBORBytes(t, rest[1:])
	if bytes.Count(payload, []byte(from)) != 1 {
		t.Fatalf("mutation target %q is not present once", from)
	}
	payload = bytes.Replace(payload, []byte(from), []byte(to), 1)
	structure := appendHostCBORBytes(append([]byte{0x84, 0x6a}, "Signature1"...), protected)
	structure = appendHostCBORBytes(append(structure, 0x40), payload)
	out := append(appendHostCBORBytes([]byte{0xd2, 0x84}, protected), 0xa0)
	return appendHostCBORBytes(appendHostCBORBytes(out, payload), ed25519.Sign(signer, structure))
}

// every surface of one reload gives one text, and a file whose signature does not verify gives no more than that
func TestTrustReloadGivesOneReasonEverywhere(t *testing.T) {
	f := localTrustFixtureOf(t)
	first, keys, err := loadStartTrust(f.cfg, f.dir, syncedTrustStore)
	if err != nil || first.Prepared == nil {
		t.Fatalf("start: row %s, error %v", first.Row, err)
	}
	c := testClientOf(t, f.cfg, keys[0].Key.(ed25519.PrivateKey), first.Prepared.Verified.Payload.Document)
	setSignedServing(c, f.cfg, f.dir, first)
	original := c.index()
	broken := signHostMutation(t, f.first, f.oldPrivate, "example/gateway", "example-gateway")
	unsigned := bytes.Clone(broken)
	unsigned[len(unsigned)-1] ^= 1
	write := func(body []byte) func(string) error {
		return func(path string) error { return os.WriteFile(path, body, 0600) }
	}
	// each case leaves the file as the next one needs it
	for _, tc := range []struct {
		name  string
		place func(path string) error
		want  string
	}{
		{"broken rule under a bad signature", write(unsigned), trustdoc.ErrSignature.Error()},
		{"broken rule under a good signature", write(broken), `trust: signed payload: trust: invalid canonical node name "example-gateway"`},
		{"cut off", write(broken[:len(broken)-1]), trustdoc.ErrEnvelope.Error()},
		{"over the limit", func(path string) error { return os.Truncate(path, trustdoc.MaxSignedBytes+1) }, "configured file " + trustdoc.ReadOverLimit},
		{"absent", os.Remove, "configured file " + trustdoc.ReadAbsent},
		{"a directory", func(path string) error { return os.Mkdir(path, 0700) }, "configured file " + trustdoc.ReadUnreadable + ": is a directory"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.place(f.cfg.Auth.Trust); err != nil {
				t.Fatal(err)
			}
			if err := c.ReloadFrom(f.configPath); err == nil || err.Error() != "trust: reload refused: D13: "+tc.want || c.index() != original {
				t.Errorf("reload: %v, want %q and the index kept", err, tc.want)
			}
			if refused := recorded(c.events, "trust.refused"); len(refused) == 0 || refused[len(refused)-1].Attrs["reason"] != tc.want {
				t.Errorf("events %+v, want the last to give %q", refused, tc.want)
			}
			status := c.Status().Trust
			if status == nil || status.Refused == nil || status.Refused.Reason != tc.want || status.Refused.Height != nil || status.Refused.Digest != "" {
				t.Errorf("status %+v, want %q and nothing of the offer", status, tc.want)
			}
		})
	}
}

// The signer of the file is an authority key that the store lists as compromised, and no other authority key has its
// algorithm, so the reason speaks of the eligible keys.
func TestTrustFileOfCompromisedSignerHasNoEligibleKey(t *testing.T) {
	f := localTrustFixtureOf(t)
	otherPrivate, other := localMLDSAAuthority(t, trustdoc.MLDSA65, 0x77)
	f.cfg.Auth.Authority = []string{base64.StdEncoding.EncodeToString(f.oldKey.DER), base64.StdEncoding.EncodeToString(other.DER)}
	held, verified := signedBy(t, f.firstProof.Payload, otherPrivate, other)
	f.writeStore(t, other, held, verified, []trustdoc.CompromisedKey{{Key: f.oldKey}})
	const want = "trust: no authority key verifies the signature: no eligible authority key has the protected header's algorithm"
	start, err := LoadTrust(f.cfg, f.dir, nil, nil, nil)
	if err != nil || !start.Applies || start.Offered != nil || start.Failure != want {
		t.Fatalf("start on a file of a compromised signer: row %s, applies %t, %q, %v, want %q", start.Row, start.Applies, start.Failure, err, want)
	}
}

func TestTrustDuplicateHostRefusalKeepsHeldAcrossOrganizations(t *testing.T) {
	for _, tc := range []struct {
		family, held, taken string
	}{
		{"ipv4", "192.0.2.4", "192.0.2.3"},
		{"ipv6", "2001:db8::4", "2001:db8::3"},
		{"ipv4", "192.0.2.64/27", "192.0.2.32/27"},
		{"ipv6", "2001:db8:0:4::/64", "2001:db8:0:3::/64"},
	} {
		t.Run(tc.taken, func(t *testing.T) {
			f := localTrustFixtureOf(t)
			before := f.writeStore(t, f.oldKey, f.first, f.firstProof, nil)
			first, err := LoadTrust(f.cfg, f.dir, nil, nil, nil)
			if err != nil || first.Row != trustdoc.D3 {
				t.Fatalf("held snapshot: %+v, %v", first, err)
			}
			valid, signed := duplicateHostOffer(t, f, tc.held, tc.taken)
			f.cfg.Auth.Authority = append(f.cfg.Auth.Authority, base64.StdEncoding.EncodeToString(f.newKey.DER))
			if _, err := trustdoc.AuthenticateSignedFile(signed, []trustdoc.AuthorityKey{f.newKey}); err != nil {
				t.Fatalf("duplicate offer did not authenticate: %v", err)
			}
			var duplicate *trustdoc.DuplicateHostError
			if _, err := trustdoc.VerifySignedFile(signed, []trustdoc.AuthorityKey{f.newKey}); !errors.As(err, &duplicate) {
				t.Fatalf("duplicate offer verified: %v", err)
			}
			if err := os.WriteFile(f.cfg.Auth.Trust, signed, 0600); err != nil {
				t.Fatal(err)
			}
			result, err := LoadTrust(f.cfg, f.dir, first.Record, first.Held, nil)
			if err != nil || result.Row != trustdoc.D13 || result.Held != first.Held || result.Offered != nil || result.Prepared != nil {
				t.Fatalf("duplicate reload: row %s, error %v", result.Row, err)
			}
			if !namesDuplicate(result.Failure, tc.taken) {
				t.Fatalf("duplicate reload failure %q names neither the address nor both nodes", result.Failure)
			}
			want := map[string]string{
				"path": f.cfg.Auth.Trust, "reason": "trust: signed payload: " + duplicate.Error(), "family": tc.family,
				"owner": "org-c/node-3", "other": "org-d/node-4",
				"held_height": "1", "held_digest": hex.EncodeToString(f.firstProof.Digest[:]),
			}
			status := result.Status(f.cfg)
			if len(result.Events) != 1 || result.Events[0].Kind != "trust.refused" || !equalTrustAttrs(result.Events[0].Attrs, want) ||
				result.Refused == nil || result.Refused.Reason != want["reason"] || result.Failure != want["reason"] ||
				status == nil || status.Refused == nil || status.Refused.Reason != want["reason"] ||
				status.Refused.Family != tc.family || status.Refused.Owner != "org-c/node-3" || status.Refused.Other != "org-d/node-4" {
				t.Fatalf("duplicate refusal: %+v, status %+v, want %+v", result.Events, status, want)
			}
			encoded, err := json.Marshal(control.Status{Trust: status})
			if err != nil {
				t.Fatal(err)
			}
			var received control.Status
			if err := json.Unmarshal(encoded, &received); err != nil || received.Trust == nil || received.Trust.Refused == nil ||
				received.Trust.Refused.Family != tc.family || received.Trust.Refused.Owner != "org-c/node-3" || received.Trust.Refused.Other != "org-d/node-4" {
				t.Fatalf("status JSON lost refusal fields: %s: %v", encoded, err)
			}
			if got, err := os.ReadFile(filepath.Join(f.dir, trustStoreName)); err != nil || !bytes.Equal(got, before) {
				t.Fatalf("held store changed: %v", err)
			}
			// a check that names one node gives no second owner
			notCanonical := signHostMutation(t, valid, f.newPrivate, "2001:db8::/48", "2001:DB8::/48")
			if err := os.WriteFile(f.cfg.Auth.Trust, notCanonical, 0600); err != nil {
				t.Fatal(err)
			}
			other, err := LoadTrust(f.cfg, f.dir, result.Record, result.Held, nil)
			if err != nil || other.Row != trustdoc.D13 || other.Refused == nil || other.Refused.Reason != `trust: signed payload: trust: overlay prefix "2001:DB8::/48" is not a canonical prefix` || other.Refused.Owner != "" {
				t.Fatalf("unrelated validation failure: row %s refusal %+v, %v", other.Row, other.Refused, err)
			}
		})
	}
}

// duplicateHostOffer signs an offer allocating held to org-d/node-4 and then
// re-signs it with taken in its place, which org-c/node-3 already holds
func duplicateHostOffer(t *testing.T, f localTrustFixture, held, taken string) (valid, signed []byte) {
	return hostOffer(t, f, held, taken, []trustdoc.HostAddress{{Address: held}})
}

func hostOffer(t *testing.T, f localTrustFixture, held, taken string, last []trustdoc.HostAddress) (valid, signed []byte) {
	t.Helper()
	offered := f.newProof.Payload
	offered.Document.Nodes = slices.Clone(offered.Document.Nodes)
	offered.Document.Nodes = append(offered.Document.Nodes,
		trustdoc.Node{Name: "org-c/node-3", Endpoints: []trustdoc.Endpoint{}, Addresses: []trustdoc.HostAddress{{Address: taken}}},
		trustdoc.Node{Name: "org-d/node-4", Endpoints: []trustdoc.Endpoint{}, Addresses: last})
	offered.Document.Overlay = []string{"192.0.2.0/24", "2001:db8::/48"}
	valid, err := trustdoc.SignPayload(offered, f.newPrivate)
	if err != nil {
		t.Fatal(err)
	}
	return valid, signHostMutation(t, valid, f.newPrivate, held, taken)
}

func namesDuplicate(failure, address string) bool {
	return strings.Contains(failure, address) && strings.Contains(failure, `"org-c/node-3"`) && strings.Contains(failure, `"org-d/node-4"`)
}

func TestTrustDuplicateHostRefusedAtFirstStartNamesBothNodes(t *testing.T) {
	for _, tc := range []struct {
		family, held, taken string
	}{
		{"ipv4", "192.0.2.4", "192.0.2.3"},
		{"ipv6", "2001:db8::4", "2001:db8::3"},
	} {
		t.Run(tc.family, func(t *testing.T) {
			f := localTrustFixtureOf(t)
			_, signed := duplicateHostOffer(t, f, tc.held, tc.taken)
			f.cfg.Auth.Authority = append(f.cfg.Auth.Authority, base64.StdEncoding.EncodeToString(f.newKey.DER))
			if err := os.WriteFile(f.cfg.Auth.Trust, signed, 0600); err != nil {
				t.Fatal(err)
			}
			result, err := LoadTrust(f.cfg, f.dir, nil, nil, nil)
			if err != nil || result.Row != trustdoc.D1 || result.Applies || result.Held != nil || result.Offered != nil {
				t.Fatalf("first start on a duplicate offer: row %s, applies %v, error %v", result.Row, result.Applies, err)
			}
			if len(result.Events) != 0 || result.Status(f.cfg) != nil {
				t.Fatalf("a refused first start reported %+v and a status", result.Events)
			}
			if !namesDuplicate(result.Failure, tc.taken) {
				t.Fatalf("first start failure %q names neither the address nor both nodes", result.Failure)
			}
			if _, err := os.Stat(filepath.Join(f.dir, trustStoreName)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("a refused first start wrote the store: %v", err)
			}
		})
	}
}

// an entry one node lists twice has one owner, so the refusal does not name a pair of nodes
func TestTrustEntryTwiceOnOneNodeIsNoDuplicateOwner(t *testing.T) {
	f := localTrustFixtureOf(t)
	f.writeStore(t, f.oldKey, f.first, f.firstProof, nil)
	first, err := LoadTrust(f.cfg, f.dir, nil, nil, nil)
	if err != nil || first.Row != trustdoc.D3 {
		t.Fatalf("held snapshot: %+v, %v", first, err)
	}
	f.cfg.Auth.Authority = append(f.cfg.Auth.Authority, base64.StdEncoding.EncodeToString(f.newKey.DER))
	valid, _ := hostOffer(t, f, "192.0.2.4", "192.0.2.5", []trustdoc.HostAddress{{Address: "192.0.2.4"}, {Address: "192.0.2.6"}})
	signed := signHostMutation(t, valid, f.newPrivate, "192.0.2.6", "192.0.2.4")
	const refusal = `trust: signed payload: trust: node "org-d/node-4" lists address 192.0.2.4 twice`
	if _, err := trustdoc.VerifySignedFile(signed, []trustdoc.AuthorityKey{f.newKey}); err == nil || err.Error() != refusal {
		t.Fatalf("entry listed twice: %v, want %s", err, refusal)
	}
	if err := os.WriteFile(f.cfg.Auth.Trust, signed, 0600); err != nil {
		t.Fatal(err)
	}
	result, err := LoadTrust(f.cfg, f.dir, first.Record, first.Held, nil)
	if err != nil || result.Row != trustdoc.D13 || result.Refused == nil || result.Refused.Reason != refusal ||
		result.Refused.Family != "" || result.Refused.Owner != "" || result.Refused.Other != "" {
		t.Fatalf("entry listed twice: row %s, refusal %+v, %v", result.Row, result.Refused, err)
	}
}
