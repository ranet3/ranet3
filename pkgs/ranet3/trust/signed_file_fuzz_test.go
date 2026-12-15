// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package trust

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

func FuzzSignedFile(f *testing.F) {
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x42}, ed25519.SeedSize))
	payload := Payload{Height: 1, Mesh: MeshID{6: 0x70, 8: 0x80}, Document: Document{Nodes: []Node{}}}
	file, err := SignPayload(payload, private)
	if err != nil {
		f.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(private.Public())
	if err != nil {
		f.Fatal(err)
	}
	key, err := ParseAuthorityKey(base64.StdEncoding.EncodeToString(der))
	if err != nil {
		f.Fatal(err)
	}
	keys := []AuthorityKey{key}
	f.Add([]byte{})
	f.Add([]byte{0xd2, 0x84})
	f.Add(file)
	hostPayload := payload
	hostPayload.Document = Document{Nodes: []Node{{Name: "unit/n", Endpoints: []Endpoint{}, Addresses: []HostAddress{{Address: "192.0.2.1"}, {Address: "192.0.2.0/25"}, {Address: "192.0.2.2", Shared: true}}}}, Overlay: []string{"192.0.2.0/24"}}
	hostFile, err := SignPayload(hostPayload, private)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(hostFile)
	canonical, err := encodePayload(payload)
	if err != nil {
		f.Fatal(err)
	}
	duplicate := append([]byte{0xa4, 0x01, 0x01, 0x01, 0x01}, canonical[3:]...)
	unknown := append(bytes.Clone(canonical[:4]), 0xa2, 0x01, 0x80, 0x03, 0x80)
	unknown = append(unknown, canonical[7:]...)
	for i, body := range [][]byte{duplicate, unknown} {
		malformed := []byte{0xd2, 0x84}
		malformed = appendBstr(malformed, protectedEd)
		malformed = append(malformed, 0xa0)
		malformed = appendBstr(malformed, body)
		malformed = appendBstr(malformed, ed25519.Sign(private, signatureStructure(protectedEd, body)))
		f.Add(bytes.Clone(malformed))
		rejected, err := VerifySignedFile(malformed, keys)
		if i == 0 {
			if err == nil || !strings.Contains(err.Error(), "trust: signed payload: trust: decode CBOR") {
				f.Fatal("authenticated duplicate member was accepted")
			}
		} else {
			var unknownField *cbor.UnknownFieldError
			if !errors.As(err, &unknownField) || unknownField.Index != 1 {
				f.Fatalf("authenticated unknown member was not refused as an unknown field: %v", err)
			}
		}
		if !reflect.DeepEqual(rejected, Verified{}) {
			f.Fatal("authenticated malformed member retained a verified payload")
		}
		malformed[len(malformed)-1] ^= 1
		if rejected, err := VerifySignedFile(malformed, keys); !errors.Is(err, ErrSignature) || !reflect.DeepEqual(rejected, Verified{}) {
			f.Fatal("invalid signature did not take precedence over malformed payload")
		}
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 4096 {
			return
		}
		// without the room go leaves behind an input, reading past its end panics
		data = slices.Clip(data)
		verified, err := VerifySignedFile(data, keys)
		if err != nil {
			if !reflect.DeepEqual(verified, Verified{}) {
				t.Fatal("rejected file retained a verified payload")
			}
		} else {
			body, err := encodePayload(verified.Payload)
			if err != nil || verified.Digest != sha256.Sum256(body) {
				t.Fatalf("authenticated document did not encode: %v", err)
			}
		}
		// Vary a valid document independently of whether the input is signed.
		current := payload
		if len(data) > 0 {
			current.Document.Nodes = []Node{{Name: "unit/n", Endpoints: []Endpoint{{Family: "ip4", Port: uint32(data[0]) + 1}}}}
		}
		signed, err := SignPayload(current, private)
		if err != nil {
			t.Fatal(err)
		}
		got, err := VerifySignedFile(signed, keys)
		if err != nil || !reflect.DeepEqual(got.Payload, current) {
			t.Fatalf("signed document failed to verify: %v", err)
		}
		changed := bytes.Clone(signed)
		changed[len(changed)-1] ^= 1
		if rejected, err := VerifySignedFile(changed, keys); err == nil || !reflect.DeepEqual(rejected, Verified{}) {
			t.Fatal("altered signature yielded a verified payload")
		}
	})
}
