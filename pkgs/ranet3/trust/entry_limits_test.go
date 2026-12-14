// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package trust

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/identity"
)

func TestEntryCountsBeyondLimit(t *testing.T) {
	for _, test := range []struct {
		name     string
		document func() Document
		refusal  string
	}{
		{
			name: "nodes",
			document: func() Document {
				result := Document{Nodes: make([]Node, MaxEntries+1)}
				for i := range result.Nodes {
					result.Nodes[i] = Node{Name: fmt.Sprintf("a/n%d", i), Endpoints: []Endpoint{}}
				}
				return result
			},
			refusal: "nodes must be present and have at most",
		},
		{
			name: "endpoints",
			document: func() Document {
				result := Document{Nodes: []Node{{Name: "a/a", Endpoints: make([]Endpoint, MaxEntries+1)}}}
				for i := range result.Nodes[0].Endpoints {
					result.Nodes[0].Endpoints[i] = Endpoint{Family: "ip4", Port: 1}
				}
				return result
			},
			refusal: "needs endpoints with at most",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			document := test.document()
			wire := cborDocument{Nodes: make([]cborNode, len(document.Nodes))}
			for i, node := range document.Nodes {
				wire.Nodes[i] = cborNode{Name: node.Name, Endpoints: node.Endpoints}
			}
			mesh := MeshID{6: 0x70, 8: 0x80}
			body, err := marshalCBOR(payloadWire{Height: 1, Document: wire, Mesh: mesh[:]})
			if err != nil {
				t.Fatal(err)
			}
			file, key := signTestFile(t, body, ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)), algorithmEd25519)
			t.Run("CBOR", func(t *testing.T) {
				if _, err := VerifySignedFile(file, []AuthorityKey{key}); err == nil || !strings.Contains(err.Error(), test.refusal) {
					t.Fatalf("accepted signed %s with %d entries: %v", test.name, MaxEntries+1, err)
				}
			})
			jsonBody, err := json.Marshal(document)
			if err != nil {
				t.Fatal(err)
			}
			t.Run("JSON", func(t *testing.T) {
				if _, err := ReadJSON(jsonBody); err == nil || !strings.Contains(err.Error(), test.refusal) {
					t.Fatalf("accepted authored %s with %d entries: %v", test.name, MaxEntries+1, err)
				}
			})
		})
	}
}

func TestMaxHostAddressesOnOneNode(t *testing.T) {
	document := maxHostDocument(1, false)
	private := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	body, err := encodePayload(Payload{Height: 1, Document: document, Mesh: MeshID{6: 0x70, 8: 0x80}})
	if err != nil {
		t.Fatal(err)
	}
	file, key := signTestFile(t, body, private, algorithmEd25519)
	verified, err := VerifySignedFile(file, []AuthorityKey{key})
	if err != nil || !reflect.DeepEqual(verified.Payload.Document, document) {
		t.Fatalf("signed document of %d addresses on one node changed or was refused: %v", MaxHostAddresses, err)
	}
	authored, err := RenderJSON(document)
	if err != nil {
		t.Fatal(err)
	}
	if read, err := ReadJSON(authored); err != nil || !reflect.DeepEqual(read, document) {
		t.Fatalf("authored document of %d addresses on one node changed or was refused: %v", MaxHostAddresses, err)
	}
	index, err := NewIndex(document)
	if err != nil || len(index.Addresses(identity.MustParse("example/n0"))) != MaxHostAddresses {
		t.Fatalf("index of %d addresses on one node: %v", MaxHostAddresses, err)
	}
}

// Every address is empty, which no step after the count accepts, so the error tells that each reader counts first.
func TestHostAddressesBeyondLimitStopEachReader(t *testing.T) {
	for _, nodes := range []int{1, 3} {
		t.Run(fmt.Sprintf("%d nodes", nodes), func(t *testing.T) {
			document, wire := Document{Nodes: make([]Node, nodes)}, cborDocument{Nodes: make([]cborNode, nodes)}
			for i := range MaxHostAddresses + 1 {
				node := &document.Nodes[i%nodes]
				node.Addresses = append(node.Addresses, HostAddress{})
			}
			for i := range document.Nodes {
				node := &document.Nodes[i]
				node.Name, node.Endpoints = fmt.Sprintf("a/n%d", i), []Endpoint{}
				wire.Nodes[i] = cborNode{Name: node.Name, Endpoints: node.Endpoints, Addresses: node.Addresses}
			}
			if err := document.Validate(); !errors.Is(err, errHostAddresses) {
				t.Errorf("validation read on past the limit: %v", err)
			}
			body, err := json.Marshal(document)
			if err != nil {
				t.Fatal(err)
			}
			body = append(body[:len(body)-1], `,"unknown":0}`...)
			if _, err := ReadJSON(body); !errors.Is(err, errHostAddresses) {
				t.Errorf("JSON decoder read on past the limit: %v", err)
			}
			mesh := MeshID{6: 0x70, 8: 0x80}
			body, err = marshalCBOR(payloadWire{Height: 1, Document: wire, Mesh: mesh[:]})
			if err != nil {
				t.Fatal(err)
			}
			file, key := signTestFile(t, body, ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)), algorithmEd25519)
			// the decoder's own bound refuses one list that is too long
			want := fmt.Sprintf("exceeded max number of elements %d", MaxHostAddresses)
			if nodes > 1 {
				want = errHostAddresses.Error()
			}
			if _, err := AuthenticateSignedFile(file, []AuthorityKey{key}); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("CBOR decoder read on past the limit: %v, want %s", err, want)
			}
		})
	}
}
