// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package trust

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"unicode/utf8"
)

// signWire signs a document no check has passed, as a signer other than this package could. The document may be of
// any form that encodes, so that it may hold what no decoder takes.
func signWire(t *testing.T, document any) ([]byte, AuthorityKey) {
	t.Helper()
	mesh := MeshID{6: 0x70, 8: 0x80}
	body, err := marshalCBOR(struct {
		Height   uint64 `cbor:"1,keyasint"`
		Document any    `cbor:"3,keyasint"`
		Mesh     []byte `cbor:"4,keyasint"`
	}{1, document, mesh[:]})
	if err != nil {
		t.Fatal(err)
	}
	return signTestFile(t, body, ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)), algorithmEd25519)
}

// envelopeFault is the parser's own text behind a refusal that gives the text of ErrEnvelope alone, and empty for any
// other error
func envelopeFault(err error) string {
	var refusal *envelopeRefusal
	if err == nil || err.Error() != ErrEnvelope.Error() || !errors.Is(err, ErrEnvelope) || !errors.As(err, &refusal) {
		return ""
	}
	return refusal.fault.Error()
}

func TestSignedRefusalOfALongNameKeepsTheCheck(t *testing.T) {
	// the first cut counts from the start and the second from the end, so a byte more at either end moves one of them
	runes := strings.Repeat("\u00e9", 4096)
	for _, name := range []string{runes, "x" + runes, runes + "x"} {
		file, key := signWire(t, cborDocument{Nodes: []cborNode{{Name: name, Endpoints: []Endpoint{}}}})
		_, err := VerifySignedFile(file, []AuthorityKey{key})
		if err == nil {
			t.Fatal("a name outside ASCII verified")
		}
		text := err.Error()
		if len(text) > maxRefusalBytes || !utf8.ValidString(text) ||
			!strings.HasPrefix(text, `trust: signed payload: trust: node name: trust: text "`) ||
			!strings.HasSuffix(text, `" is not printable unescaped ASCII`) {
			t.Errorf("refusal of %d bytes: %q", len(text), text)
		}
	}
}

func TestOverlapRefusalOfALongNameIsBounded(t *testing.T) {
	_, authority := signWire(t, cborDocument{Nodes: []cborNode{}})
	name, text := strings.Repeat("x", 4096), base64.StdEncoding.EncodeToString(authority.DER)
	for _, node := range []Node{{Name: name, Key: &text}, {Name: name, Keys: []string{text}}} {
		err := CheckOverlap([]AuthorityKey{authority}, Payload{Document: Document{Nodes: []Node{node}}})
		if err == nil || len(err.Error()) > maxRefusalBytes || !strings.HasPrefix(err.Error(), "trust: authority key also belongs to node ") {
			t.Errorf("overlap refusal: %v", err)
		}
	}
}

// The longest canonical name escapes 64 letters of four bytes in each part. Two that differ in their last letter alone
// keep it, with the start of each and the place of each node.
func TestDuplicateRefusalOfTheLongestNamesTellsThemApart(t *testing.T) {
	part := strings.Repeat("%F0%9F%94%92", 64)
	owner, other := part+"/"+part, part+"/"+part[:len(part)-1]+"3"
	taken := []HostAddress{{Address: "2001:db8::1"}}
	file, key := signWire(t, cborDocument{Overlay: []string{"2001:db8::/32"}, Nodes: []cborNode{
		{Name: "example/first", Endpoints: []Endpoint{}}, {Name: owner, Endpoints: []Endpoint{}, Addresses: taken},
		{Name: other, Endpoints: []Endpoint{}, Addresses: taken},
	}})
	_, err := VerifySignedFile(file, []AuthorityKey{key})
	var duplicate *DuplicateHostError
	if !errors.As(err, &duplicate) || duplicate.Owner != owner || duplicate.Other != other {
		t.Fatalf("duplicate of the longest names: %v", err)
	}
	text, end := err.Error(), 60
	if len(text) > maxRefusalBytes || !strings.Contains(text, `nodes[1] "`+owner[:end]) || !strings.Contains(text, `nodes[2] "`+other[:end]) ||
		!strings.Contains(text, owner[len(owner)-end:]+`" and nodes[2]`) || !strings.HasSuffix(text, other[len(other)-end:]+`"`) {
		t.Errorf("refusal of %d bytes: %q", len(text), text)
	}
}

// constants.go claims that a duplicate entry's text keeps each name of up to 183 bytes whole. The longest entry and the
// longest places leave the least room.
func TestDuplicateRefusalKeepsNamesOfTheBoundWhole(t *testing.T) {
	entry := netip.MustParsePrefix("2001:db8:1111:2222:3333:4444:5555:6666/127")
	long := strings.Repeat("%F0%9F%94%92", 64) + "/" + strings.Repeat("%F0%9F%94%92", 64)
	for _, size := range []int{183, 184} {
		name := "a/" + strings.Repeat("b", size-2)
		duplicate := &DuplicateHostError{Entry: entry, Owner: name, Other: long, ownerNumber: MaxEntries - 2, otherNumber: MaxEntries - 1}
		text := refuseSigned(fmt.Errorf("trust: signed payload: %w", duplicate)).Error()
		if whole := strings.Contains(text, fmt.Sprintf("nodes[%d] %q", MaxEntries-2, name)); len(text) > maxRefusalBytes || whole != (size == 183) {
			t.Errorf("a name of %d bytes beside the longest one: whole %t in %d bytes, %q", size, whole, len(text), text)
		}
	}
}
