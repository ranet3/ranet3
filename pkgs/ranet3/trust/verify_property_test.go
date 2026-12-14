// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package trust

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"testing"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/pbt"
)

func TestVerifiedEnvelopeProperty(t *testing.T) {
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x17}, ed25519.SeedSize))
	pbt.Check(t, func(ht *hegel.T) {
		var payload Payload
		var body []byte
		choice := hegel.Draw(ht, pbt.Spanning(0, 127))
		if choice <= len(signedLengthBoundaries) {
			// the span edge samples the four-byte head. A 16 MiB payload takes seconds a case, so
			// TestSignedByteStringWidthBoundaries checks that length instead, on every run.
			size := 65536
			if choice != 0 {
				size = signedLengthBoundaries[choice-1]
			}
			payload, body = payloadAtLength(t, size)
		} else {
			count := hegel.Draw(ht, pbt.Spanning(0, 3))
			payload = Payload{Height: 1, Mesh: MeshID{6: 0x70, 8: 0x80}, Document: Document{Nodes: make([]Node, 0, count)}}
			for i := range count {
				payload.Document.Nodes = append(payload.Document.Nodes, Node{Name: fmt.Sprintf("unit/n%d", i), Endpoints: []Endpoint{{Family: "ip4", Port: uint32(i + 1)}}})
			}
			if hegel.Draw(ht, pbt.Spanning(0, 1)) == 1 {
				payload.Height = MaxHeight
				payload.Previous = new([32]byte)
				payload.Previous[0] = 0x51
			}
			var err error
			body, err = encodePayload(payload)
			if err != nil {
				ht.Fatal(err)
			}
		}
		file, key := signTestFile(t, body, private, algorithmEd25519)
		if err := checkEnvelope(file, body, payload, key); err != nil {
			ht.Fatalf("payload %+v: %v", payload, err)
		}
	})
}
