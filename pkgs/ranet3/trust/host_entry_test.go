// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package trust

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// hostDocument is the canonical JSON of nodes org1/node1, org2/node2 and so on, each with one of lists as its addresses
func hostDocument(lists ...string) string {
	var nodes []string
	for i, list := range lists {
		number := string(rune('1' + i))
		nodes = append(nodes, `{"addresses":[`+list+`],"endpoints":[],"name":"org`+number+`/node`+number+`"}`)
	}
	return `{"nodes":[` + strings.Join(nodes, ",") + `],"overlay":["192.0.2.0/25","192.0.2.128/25","2001:db8::/48"]}`
}

func TestHostEntriesAccepted(t *testing.T) {
	for name, text := range map[string]string{
		"several of each family":     hostDocument(`{"address":"192.0.2.9"},{"address":"2001:db8::2"},{"address":"192.0.2.1"},{"address":"2001:db8::1"},{"address":"192.0.2.200"}`),
		"three ranges deep":          hostDocument(`{"address":"192.0.2.0/26"}`, `{"address":"192.0.2.0/27"}`, `{"address":"192.0.2.0/28"}`),
		"address in another's range": hostDocument(`{"address":"2001:db8::/56"}`, `{"address":"2001:db8::1"}`),
		"address in its own range":   hostDocument(`{"address":"192.0.2.1"},{"address":"192.0.2.0/28"},{"address":"192.0.2.0/27"}`),
		"range of a whole prefix":    hostDocument(`{"address":"192.0.2.128/25"},{"address":"2001:db8::/48"}`),
		"first address of a range":   hostDocument(`{"address":"192.0.2.0/26"},{"address":"192.0.2.0"}`),
		"shared address":             hostDocument(`{"address":"192.0.2.1","shared":true}`, `{"address":"192.0.2.1","shared":true}`, `{"address":"192.0.2.1","shared":true}`),
		"shared range":               hostDocument(`{"address":"2001:db8::/64","shared":true}`, `{"address":"2001:db8::/64","shared":true}`),
		"shared by one node alone":   hostDocument(`{"address":"192.0.2.1","shared":true}`),
	} {
		t.Run(name, func(t *testing.T) {
			document, err := ReadJSON([]byte(text))
			if err != nil {
				t.Fatal(err)
			}
			wire, err := encodeDocumentCBOR(document)
			if err != nil {
				t.Fatal(err)
			}
			decoded, err := decodeDocumentCBOR(wire)
			if err != nil || !reflect.DeepEqual(decoded, document) {
				t.Fatalf("CBOR round trip %+v, want %+v: %v", decoded, document, err)
			}
			if rendered, err := RenderJSON(decoded); err != nil || string(rendered) != text {
				t.Fatalf("rendered %s, want %s: %v", rendered, text, err)
			}
		})
	}
}

func TestHostEntriesRefused(t *testing.T) {
	for _, tc := range []struct {
		name, text, refusal string
	}{
		{"address twice", hostDocument(`{"address":"192.0.2.1"},{"address":"192.0.2.1"}`), `trust: node "org1/node1" lists address 192.0.2.1 twice`},
		{"address twice apart", hostDocument(`{"address":"2001:db8::1"},{"address":"192.0.2.1"},{"address":"2001:db8::1"}`), `trust: node "org1/node1" lists address 2001:db8::1 twice`},
		{"range twice", hostDocument(`{"address":"192.0.2.0/26"},{"address":"192.0.2.0/26"}`), `trust: node "org1/node1" lists range 192.0.2.0/26 twice`},
		{"shared address twice", hostDocument(`{"address":"192.0.2.1","shared":true},{"address":"192.0.2.1","shared":true}`), `trust: node "org1/node1" lists address 192.0.2.1 twice`},
		{"address twice and shared once", hostDocument(`{"address":"192.0.2.1"},{"address":"192.0.2.1","shared":true}`), `trust: node "org1/node1" lists address 192.0.2.1 twice`},
		{"shared twice by its second node", hostDocument(`{"address":"192.0.2.1","shared":true}`, `{"address":"192.0.2.1","shared":true},{"address":"192.0.2.1","shared":true}`), `trust: node "org2/node2" lists address 192.0.2.1 twice`},

		{"address of two nodes", hostDocument(`{"address":"192.0.2.9"},{"address":"192.0.2.1"}`, `{"address":"192.0.2.1"}`), `trust: overlay address 192.0.2.1 is allocated to both "org1/node1" and "org2/node2"`},
		{"range of two nodes", hostDocument(`{"address":"2001:db8::/64"}`, `{"address":"2001:db8::/64"}`), `trust: overlay range 2001:db8::/64 is allocated to both "org1/node1" and "org2/node2"`},
		{"only the first shared", hostDocument(`{"address":"192.0.2.1","shared":true}`, `{"address":"192.0.2.1"}`), `trust: overlay address 192.0.2.1 is allocated to both "org1/node1" and "org2/node2"`},
		{"only the second shared", hostDocument(`{"address":"192.0.2.0/26"}`, `{"address":"192.0.2.0/26","shared":true}`), `trust: overlay range 192.0.2.0/26 is allocated to both "org1/node1" and "org2/node2"`},
		{"third not shared", hostDocument(`{"address":"192.0.2.1","shared":true}`, `{"address":"192.0.2.1","shared":true}`, `{"address":"192.0.2.1"}`), `trust: overlay address 192.0.2.1 is allocated to both "org1/node1" and "org3/node3"`},

		{"ipv4 range of one address", hostDocument(`{"address":"192.0.2.1/32"}`), `trust: node "org1/node1" has range "192.0.2.1/32" of one address, write "192.0.2.1"`},
		{"ipv6 range of one address", hostDocument(`{"address":"2001:db8::1/128"}`), `trust: node "org1/node1" has range "2001:db8::1/128" of one address, write "2001:db8::1"`},
		{"range with host bits", hostDocument(`{"address":"192.0.2.1/26"}`), `trust: node "org1/node1" has range "192.0.2.1/26", which is not a canonical masked prefix`},
		{"range in capitals", hostDocument(`{"address":"2001:DB8::/64"}`), `trust: node "org1/node1" has range "2001:DB8::/64", which is not a canonical masked prefix`},
		{"range with a zone", hostDocument(`{"address":"2001:db8::%eth0/64"}`), `trust: node "org1/node1" has range "2001:db8::%eth0/64", which is not a canonical masked prefix`},
		{"mapped range", hostDocument(`{"address":"::ffff:192.0.2.0/122"}`), `trust: node "org1/node1" has range "::ffff:192.0.2.0/122", which is not a canonical masked prefix`},
		{"range past its width", hostDocument(`{"address":"192.0.2.0/33"}`), `trust: node "org1/node1" has range "192.0.2.0/33", which is not a canonical masked prefix`},
		{"range length with a zero", hostDocument(`{"address":"192.0.2.0/026"}`), `trust: node "org1/node1" has range "192.0.2.0/026", which is not a canonical masked prefix`},

		{"range past the end of its prefix", hostDocument(`{"address":"2001:db8::/47"}`), `trust: node "org1/node1" has range 2001:db8::/47, which no signed overlay prefix contains`},
		{"range over two prefixes", hostDocument(`{"address":"192.0.2.0/24"}`), `trust: node "org1/node1" has range 192.0.2.0/24, which no signed overlay prefix contains`},
		{"range elsewhere", hostDocument(`{"address":"198.51.100.0/25"}`), `trust: node "org1/node1" has range 198.51.100.0/25, which no signed overlay prefix contains`},
		{"address elsewhere", hostDocument(`{"address":"198.51.100.1"}`), `trust: node "org1/node1" has address 198.51.100.1, which no signed overlay prefix contains`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ReadJSON([]byte(tc.text))
			if err == nil || err.Error() != tc.refusal {
				t.Fatalf("refused as %v, want %s", err, tc.refusal)
			}
			// the client reports this type as an entry held by two nodes
			var duplicate *DuplicateHostError
			if two := strings.Contains(tc.refusal, "allocated to both"); errors.As(err, &duplicate) != two || two && duplicate.Owner == duplicate.Other {
				t.Fatalf("reported as the duplicate %+v, want one: %v", duplicate, two)
			}
		})
	}
}

// the bytes and the digest are those of the release that took one address of each family
func TestOneAddressOfEachFamilyKeepsItsDigest(t *testing.T) {
	const authored = `{"nodes":[{"addresses":[{"address":"192.0.2.10"},{"address":"2001:db8::10"}],"endpoints":[],"name":"example/gateway"},{"endpoints":[],"name":"example/my-laptop"}],"overlay":["192.0.2.0/24","2001:db8::/48"]}`
	const payload = "a3010103a20182a3016f6578616d706c652f6761746577617903800482a1016a3139322e302e322e3130a1016c323030313a6462383a3a3130a201716578616d706c652f6d792d6c6170746f70038002826c3139322e302e322e302f32346d323030313a6462383a3a2f3438045000000000000070008000000000000000"
	const digest = "6c4ef313577f8fa5278586b924157c480bbb3357cd01a744dbef9dbc4dbc7e5f"
	want, err := hex.DecodeString(payload)
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(want); hex.EncodeToString(sum[:]) != digest {
		t.Fatalf("recorded payload has digest %x", sum)
	}
	file, key := signTestFile(t, want, ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)), algorithmEd25519)
	verified, err := VerifySignedFile(file, []AuthorityKey{key})
	if err != nil || hex.EncodeToString(verified.Digest[:]) != digest {
		t.Fatalf("read digest %x, want %s: %v", verified.Digest, digest, err)
	}
	if rendered, err := RenderJSON(verified.Payload.Document); err != nil || string(rendered) != authored {
		t.Fatalf("rendered %s, want %s: %v", rendered, authored, err)
	}
	document, err := ReadJSON([]byte(authored))
	if err != nil {
		t.Fatal(err)
	}
	body, err := encodePayload(Payload{Height: 1, Document: document, Mesh: verified.Payload.Mesh})
	if err != nil || !bytes.Equal(body, want) {
		t.Fatalf("encoded %x, want %x: %v", body, want, err)
	}
}

func TestHostEntryWire(t *testing.T) {
	const head = "a20181a30163612f6103800481"
	const overlay = "02816c3139322e302e322e302f3234"
	const rangeText = "016c3139322e302e322e302f3235"
	body, err := hex.DecodeString(head + "a2" + rangeText + "02f5" + overlay)
	if err != nil {
		t.Fatal(err)
	}
	const authored = `{"nodes":[{"addresses":[{"address":"192.0.2.0/25","shared":true}],"endpoints":[],"name":"a/a"}],"overlay":["192.0.2.0/24"]}`
	document, err := decodeDocumentCBOR(body)
	if err != nil {
		t.Fatal(err)
	}
	if rendered, err := RenderJSON(document); err != nil || string(rendered) != authored {
		t.Fatalf("rendered %s, want %s: %v", rendered, authored, err)
	}
	if wire, err := encodeDocumentCBOR(document); err != nil || !bytes.Equal(wire, body) {
		t.Fatalf("encoded %x, want %x: %v", wire, body, err)
	}
	for name, entry := range map[string]string{
		"shared written false": "a2" + rangeText + "02f4",
		"shared null":          "a2" + rangeText + "02f6",
		"shared a number":      "a2" + rangeText + "0201",
		"shared first":         "a202f5" + rangeText,
		"shared twice":         "a3" + rangeText + "02f502f5",
		"unknown key":          "a2" + rangeText + "03f5",
		"no address":           "a102f5",
	} {
		t.Run(name, func(t *testing.T) {
			body, err := hex.DecodeString(head + entry + overlay)
			if err != nil {
				t.Fatal(err)
			}
			if document, err := decodeDocumentCBOR(body); err == nil {
				t.Fatalf("accepted %x as %+v", body, document)
			}
		})
	}
}
