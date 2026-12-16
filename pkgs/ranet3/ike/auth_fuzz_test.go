// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/trust"
)

// an ID names an endpoint as a DN, as the KEY_ID spelling one or through a table, and every other ID names none
func FuzzDecodeID(f *testing.F) {
	endpoint := identity.MustParse("example/gateway:0")
	aliases := Aliases{Remote: RemoteAliases{
		IP:    map[string]identity.Identity{"192.0.2.1": endpoint, "2001:db8::1": endpoint},
		FQDN:  map[string]identity.Identity{"Gateway.example": endpoint},
		Email: map[string]identity.Identity{"Op@Gateway.example": endpoint},
		KeyID: map[string]identity.Identity{"00ff": endpoint},
	}}
	six := []byte{0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	f.Add([]byte{byte(ID_FQDN), 0, 0})
	f.Add(idBody("example/gateway:0"))
	f.Add(EncodeID(ID_IPV4_ADDR, []byte{192, 0, 2, 1}))
	f.Add(EncodeID(ID_IPV4_ADDR, []byte{192, 0, 2}))
	f.Add(EncodeID(ID_IPV6_ADDR, six))
	f.Add(EncodeID(ID_FQDN, []byte("gateway.EXAMPLE")))
	f.Add(EncodeID(ID_RFC822_ADDR, []byte("Op@gateway.EXAMPLE")))
	f.Add(EncodeID(ID_KEY_ID, []byte("example/gateway:0")))
	f.Add(EncodeID(ID_KEY_ID, []byte{0, 0xff}))

	f.Fuzz(func(t *testing.T, body []byte) {
		if len(body) > 2048 {
			return
		}
		// without the room go leaves behind an input, reading past its end panics
		body = slices.Clip(body)
		idType, data, err := DecodeID(body)
		if err != nil {
			if idType != 0 || data != nil {
				t.Fatal("rejected payload retained a result")
			}
			return
		}
		// the three octets after the type are RESERVED, which RFC 7296 section 3.5 has sent as zero and ignored on receipt
		want := bytes.Clone(body)
		clear(want[1:4])
		if got := EncodeID(idType, data); !bytes.Equal(got, want) {
			t.Fatalf("payload %x encodes to %x", want, got)
		}
		if idType == ID_IPV4_ADDR && len(data) != 4 || idType == ID_IPV6_ADDR && len(data) != 16 {
			t.Fatalf("type %d came with %d octets", idType, len(data))
		}

		var names identity.Identity
		fold := func(name []byte) bool { return bytes.EqualFold(name, []byte("gateway.example")) }
		switch idType {
		case ID_DER_ASN1_DN:
			names, _ = identity.FromDN(data)
		case ID_KEY_ID:
			spelled, err := identity.Parse(string(data))
			if err == nil && spelled.String() != string(data) {
				t.Fatalf("KEY_ID %q reads as %q", data, spelled)
			}
			if err == nil && spelled != spelled.Node() {
				names = spelled
			} else if bytes.Equal(data, []byte{0, 0xff}) {
				names = endpoint
			}
		case ID_IPV4_ADDR:
			if bytes.Equal(data, []byte{192, 0, 2, 1}) {
				names = endpoint
			}
		case ID_IPV6_ADDR:
			if bytes.Equal(data, six) {
				names = endpoint
			}
		case ID_FQDN:
			if fold(data) {
				names = endpoint
			}
		case ID_RFC822_ADDR:
			if domain, ok := bytes.CutPrefix(data, []byte("Op@")); ok && fold(domain) {
				names = endpoint
			}
		}
		peer, err := aliases.resolve(body)
		if peer.endpoint != names || (err == nil) == names.IsZero() {
			t.Fatalf("payload %x names %q, %v, want %q", body, peer.endpoint, err, names)
		}
	})
}

// an AUTH payload verifies under a key exactly when it names the key's algorithm and the standard library verifies its signature, whatever its RESERVED octets hold
func FuzzVerifyAuth(f *testing.F) {
	signed := []byte("octets an end signs")
	signers := make([]trust.DeviceSigner, len(deviceAlgorithms))
	for i, algorithm := range deviceAlgorithms {
		signers[i] = fixedKey(f, algorithm, byte(i+1))
		var signature []byte
		switch key := signers[i].Key.(type) {
		case ed25519.PrivateKey:
			signature = ed25519.Sign(key, signed)
		case *mldsa.PrivateKey:
			var err error
			signature, err = key.SignDeterministic(signed, nil)
			if err != nil {
				f.Fatal(err)
			}
		default:
			f.Fatalf("unknown signing key %T", key)
		}
		identifier := algorithmIdentifier(algorithm)
		body := slices.Concat([]byte{AuthDigitalSignature, 0, 0, 0, byte(len(identifier))}, identifier, signature)
		f.Add(body)
		f.Add(body[:len(body)-1])
		reserved := bytes.Clone(body)
		copy(reserved[1:4], []byte{0x80, 0, 1})
		f.Add(reserved)
	}
	f.Add([]byte{AuthDigitalSignature, 0, 0, 0})
	f.Add([]byte{AuthDigitalSignature, 0, 0, 0, 0xff, 0x30})
	f.Add([]byte{2, 0, 0, 0, 0})

	f.Fuzz(func(t *testing.T, body []byte) {
		if len(body) > 5120 {
			return
		}
		body = slices.Clip(body)
		// what the octets name, read apart from authAlgorithm: the Digital Signature method, three RESERVED octets, which RFC 7296 section 3.8 has ignored on receipt,
		// then the length and the octets of one of the four AlgorithmIdentifiers, and the signature after it
		var named trust.DeviceAlgorithm
		var rest []byte
		names := false
		for _, algorithm := range deviceAlgorithms {
			identifier := algorithmIdentifier(algorithm)
			if end := 5 + len(identifier); len(body) >= end && body[0] == AuthDigitalSignature && int(body[4]) == len(identifier) && bytes.Equal(body[5:end], identifier) {
				named, rest, names = algorithm, body[end:], true
			}
		}
		algorithm, signature, err := authAlgorithm(body)
		if algorithm != named || !bytes.Equal(signature, rest) || (err == nil) != names {
			t.Fatalf("payload %x read as %s with %d octets after it, %v, want %s with %d", body, algorithmName(algorithm), len(signature), err, algorithmName(named), len(rest))
		}
		// so VerifyAuth answers for each key what the standard library says of the signature where the octets name the key's algorithm, whatever authAlgorithm said
		for _, signer := range signers {
			public := signer.Public()
			valid := false
			if names && named == signer.Algorithm {
				switch key := public.Key.(type) {
				case ed25519.PublicKey:
					valid = ed25519.Verify(key, signed, rest)
				case *mldsa.PublicKey:
					valid = mldsa.Verify(key, signed, rest, nil) == nil
				}
			}
			if err := VerifyAuth(public, signed, body); (err == nil) != valid {
				t.Fatalf("payload %x under the %s key: %v, want valid %t", body, algorithmName(signer.Algorithm), err, valid)
			}
		}
	})
}
