// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package trust

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// signedLengthBoundaries are the payload lengths on both sides of each wider head
var signedLengthBoundaries = []int{255, 256, 65535, 65536}

// payloadAtLength uses valid document fields and real endpoint records, not
// arbitrary padding outside the signed document.
func payloadAtLength(t *testing.T, size int) (Payload, []byte) {
	t.Helper()
	// the first endpoints take the padding, and each later one a host name that leaves them room
	padded, filled, host := 0, 0, hostPadding(200)
	if size > 4096 {
		padded, filled = 24, (size-4096)/encodedLength(t, Endpoint{Address: &host, Family: "ip4", Port: 1})
	}
	node := Node{Name: "example/n0", Endpoints: make([]Endpoint, padded+filled)}
	for i := range node.Endpoints {
		node.Endpoints[i] = Endpoint{Family: "ip4", Port: 1}
		if i >= padded {
			node.Endpoints[i].Address = &host
		}
	}
	payload := Payload{Height: 1, Mesh: MeshID{6: 0x70, 8: 0x80}, Document: Document{Nodes: []Node{node}}}
	body, err := encodePayload(payload)
	if err != nil {
		t.Fatal(err)
	}
	length := len(body)
	if length >= size {
		t.Fatalf("base payload of %d bytes leaves no room to reach %d", length, size)
	}
	// a large document takes seconds to encode, so the padding is measured on the parts it changes
	first := &payload.Document.Nodes[0]
	if len(first.Endpoints) == 0 {
		first.Endpoints = append(first.Endpoints, Endpoint{Family: "ip4", Port: 1})
		length += encodedLength(t, first.Endpoints[0])
	}
	for i := 0; length < size-62; i++ {
		endpoint := &first.Endpoints[i]
		before := encodedLength(t, *endpoint)
		endpoint.Address = new(hostPadding(min(200, size-length-62)))
		length += encodedLength(t, *endpoint) - before
	}
	room := size - length + encodedLength(t, first.Name)
	first.Name += strings.Repeat("x", room-len(first.Name))
	first.Name = first.Name[:len(first.Name)-(encodedLength(t, first.Name)-room)]
	body, err = encodePayload(payload)
	if err != nil || len(body) != size {
		t.Fatalf("payload length %d, want %d: %v", len(body), size, err)
	}
	return payload, body
}

func encodedLength(t *testing.T, value any) int {
	t.Helper()
	body, err := marshalCBOR(value)
	if err != nil {
		t.Fatal(err)
	}
	return len(body)
}

func hostPadding(length int) string {
	var labels []string
	for length > 63 {
		part := min(63, length-2)
		labels = append(labels, strings.Repeat("a", part))
		length -= part + 1
	}
	labels = append(labels, strings.Repeat("a", length))
	return strings.Join(labels, ".")
}

// checkEnvelope verifies file, the signature of body, as payload and refuses it with the last byte of body changed
func checkEnvelope(file, body []byte, payload Payload, key AuthorityKey) error {
	verified, err := VerifySignedFile(file, []AuthorityKey{key})
	if err != nil {
		return err
	}
	if verified.Digest != sha256.Sum256(body) {
		return fmt.Errorf("digest %x is not that of the payload", verified.Digest)
	}
	if !reflect.DeepEqual(verified.Payload, payload) {
		return errors.New("verified payload differs from the signed one")
	}
	tampered := bytes.Clone(file)
	tampered[bytes.Index(tampered, body)+len(body)-1] ^= 1
	if _, err := VerifySignedFile(tampered, []AuthorityKey{key}); err == nil {
		return errors.New("accepted a changed payload under the original signature")
	}
	return nil
}

func TestSignedByteStringWidthBoundaries(t *testing.T) {
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x6c}, ed25519.SeedSize))
	// 16777216 is the first length to use the top byte of the widest head
	for _, size := range slices.Concat(signedLengthBoundaries, []int{16777215, 16777216}) {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			payload, body := payloadAtLength(t, size)
			file, key := signTestFile(t, body, private, algorithmEd25519)
			if len(file) > MaxSignedBytes {
				t.Fatalf("signed file has %d bytes, exceeds the cap", len(file))
			}
			if err := checkEnvelope(file, body, payload, key); err != nil {
				t.Fatalf("%d-byte payload: %v", size, err)
			}
		})
	}
}

func TestByteStringWidthForms(t *testing.T) {
	for _, size := range []int{23, 24} {
		body := bytes.Repeat([]byte{0x11}, size)
		encoded := appendBstr(nil, body)
		at := 0
		got, err := takeBstr(encoded, &at)
		if err != nil || !bytes.Equal(got, body) || at != len(encoded) {
			t.Fatalf("canonical length %d: %v", size, err)
		}
	}
	for _, test := range []struct {
		name string
		head []byte
	}{
		{"one byte for 23", []byte{0x58, 0x17}},
		{"two bytes for 255", []byte{0x59, 0x00, 0xff}},
		{"four bytes for 65535", []byte{0x5a, 0x00, 0x00, 0xff, 0xff}},
		{"eight bytes for 4294967295", []byte{0x5b, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff}},
	} {
		t.Run(test.name, func(t *testing.T) {
			at := 0
			if _, err := takeBstr(test.head, &at); err == nil || err.Error() != "nonminimal byte string length" {
				t.Fatalf("accepted overlong length head %x: %v", test.head, err)
			}
		})
	}
}
