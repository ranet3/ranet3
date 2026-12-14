// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package trust

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"testing"
)

// One measured case, not a bound: a signed file with the most nodes, endpoints and addresses, each short, and what the
// rest of the file up to its limit would take as base64. Members this document leaves out add text of their own.
func TestLimitsJSONOfAnySignedFileFits(t *testing.T) {
	address := "a"
	document := Document{Nodes: make([]Node, MaxEntries), Overlay: []string{"192.0.2.0/24"}}
	for i := range document.Nodes {
		node := &document.Nodes[i]
		node.Name = fmt.Sprintf("a/%d", i)
		for range MaxEndpoints / MaxEntries {
			node.Endpoints = append(node.Endpoints, Endpoint{Address: &address, Family: "ip4", Port: 10})
		}
		for j := range MaxHostAddresses / MaxEntries {
			node.Addresses = append(node.Addresses, HostAddress{Address: fmt.Sprintf("192.0.2.%d", j), Shared: true})
		}
	}
	payload, err := encodePayload(Payload{Height: 1, Document: document, Mesh: MeshID{6: 0x70, 8: 0x80}})
	if err != nil {
		t.Fatal(err)
	}
	file, _ := signTestFile(t, payload, ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)), algorithmEd25519)
	body, err := RenderJSON(document)
	if err != nil {
		t.Fatal(err)
	}
	largest := len(body) + base64.StdEncoding.EncodedLen(MaxSignedBytes-len(file))
	if len(file) > MaxSignedBytes || largest > MaxJSONBytes {
		t.Fatalf("a signed file of %d bytes takes %d of JSON, and one at the limit up to %d, past %d", len(file), len(body), largest, MaxJSONBytes)
	}
	if _, err := ReadJSON(body); err != nil {
		t.Fatalf("a document at every entry limit does not read back: %v", err)
	}
	t.Logf("every entry limit: signed=%d canonical-json=%d, with text up to the signed limit=%d, cap=%d bytes", len(file), len(body), largest, MaxJSONBytes)
}
