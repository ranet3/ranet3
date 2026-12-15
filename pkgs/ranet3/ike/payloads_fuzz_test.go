// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"bytes"
	"encoding/binary"
	"reflect"
	"slices"
	"testing"
)

func FuzzDecodeSA(f *testing.F) {
	encryption := Transform{Type: TransEncr, ID: ENCR_AES_GCM_16, KeyLengthBits: 256}
	group := Transform{Type: TransDH, ID: DH_CURVE25519}
	one := EncodeSA([]Proposal{{Number: 1, Protocol: ProtoIKE, Transforms: []Transform{encryption, group}}})
	f.Add([]byte{})
	f.Add(one)
	f.Add(one[:len(one)-1])
	f.Add(EncodeSA([]Proposal{
		{Number: 1, Protocol: ProtoESP, SPI: []byte{0, 0, 0, 1}, Transforms: []Transform{encryption}},
		{Number: 2, Protocol: ProtoESP, SPI: []byte{0, 0, 0, 2}},
	}))
	// a Key Length in TLV format, then one in TV format
	f.Add([]byte{0, 0, 0, 26, 1, 1, 0, 1, 0, 0, 0, 18, 1, 0, 0, 20, 0, 14, 0, 2, 1, 0, 0x80, 14, 1, 0})

	f.Fuzz(func(t *testing.T, body []byte) {
		if len(body) > 2048 {
			return
		}
		// without the room go leaves behind an input, reading past its end panics
		body = slices.Clip(body)
		proposals, err := DecodeSA(body)
		if err != nil {
			if proposals != nil {
				t.Fatal("rejected payload retained a result")
			}
			return
		}
		// the octets after Last Substruc and those around Transform Type are RESERVED, which RFC 7296 section 2.5 has sent as zero and ignored on receipt
		// an attribute the decoder does not support leaves only a mark, which is never sent
		want, marked := bytes.Clone(body), false
		for rest, i := want, 0; len(rest) > 0; i++ {
			rest[1] = 0
			length := binary.BigEndian.Uint16(rest[2:4])
			transforms := rest[8+int(rest[6]) : length]
			for _, transform := range proposals[i].Transforms {
				transforms[1], transforms[5] = 0, 0
				end := binary.BigEndian.Uint16(transforms[2:4])
				// a sole Key Length in TV format is read from the wire, and one of zero bits is not supported
				supported := end == 8
				if end == 12 && binary.BigEndian.Uint16(transforms[8:10]) == 0x8000|AttrKeyLength {
					bits := binary.BigEndian.Uint16(transforms[10:12])
					if transform.KeyLengthBits != bits {
						t.Fatalf("transform %x decodes to a Key Length of %d bits", transforms[:end], transform.KeyLengthBits)
					}
					supported = bits != 0
				}
				if transform.UnsupportedAttributes == supported {
					t.Fatalf("transform %x decodes to %+v", transforms[:end], transform)
				}
				marked = marked || !supported
				transforms = transforms[end:]
			}
			rest = rest[length:]
		}
		encoded := EncodeSA(proposals)
		if !marked {
			if !bytes.Equal(encoded, want) {
				t.Fatalf("payload %x encodes to %x", want, encoded)
			}
			return
		}
		again, err := DecodeSA(encoded)
		if err != nil {
			t.Fatalf("encoded payload did not decode: %v", err)
		}
		for _, proposal := range proposals {
			for i := range proposal.Transforms {
				proposal.Transforms[i].UnsupportedAttributes = false
			}
		}
		if !reflect.DeepEqual(again, proposals) {
			t.Fatalf("payload changed after encoding: %+v became %+v", proposals, again)
		}
	})
}

func FuzzDecodeKE(f *testing.F) {
	f.Add([]byte{0, 31, 0})
	f.Add(EncodeKE(DH_CURVE25519, nil))
	f.Add(EncodeKE(DH_CURVE25519, bytes.Repeat([]byte{1}, 32)))
	f.Add([]byte{0, 31, 0xff, 0xff, 1})

	f.Fuzz(func(t *testing.T, body []byte) {
		if len(body) > 2048 {
			return
		}
		body = slices.Clip(body)
		group, public, err := DecodeKE(body)
		if err != nil {
			if group != 0 || public != nil {
				t.Fatal("rejected payload retained a result")
			}
			return
		}
		// the two octets after the group are RESERVED, which RFC 7296 section 2.5 has sent as zero and ignored on receipt
		want := bytes.Clone(body)
		clear(want[2:4])
		if got := EncodeKE(group, public); !bytes.Equal(got, want) {
			t.Fatalf("payload %x encodes to %x", want, got)
		}
	})
}

func FuzzDecodeNotify(f *testing.F) {
	f.Add([]byte{0, 0, 0})
	f.Add(EncodeNotify(Notify{Type: N_COOKIE, Data: []byte{1, 2, 3, 4}}))
	f.Add(EncodeNotify(Notify{Protocol: ProtoESP, SPI: []byte{0, 0, 0, 1}, Type: N_REKEY_SA}))
	f.Add([]byte{byte(ProtoESP), 4, 0, 0, 1, 2, 3})
	f.Add(EncodeNotify(Notify{Type: N_SIGNATURE_HASH_ALGORITHMS, Data: []byte{0, 2, 0, byte(HashIdentity)}}))
	f.Add(EncodeNotify(Notify{Type: N_SIGNATURE_HASH_ALGORITHMS, Data: []byte{0, byte(HashIdentity), 0}}))

	f.Fuzz(func(t *testing.T, body []byte) {
		if len(body) > 2048 {
			return
		}
		body = slices.Clip(body)
		notify, err := DecodeNotify(body)
		if err != nil {
			if !reflect.DeepEqual(notify, Notify{}) {
				t.Fatal("rejected payload retained a result")
			}
			return
		}
		if got := EncodeNotify(notify); !bytes.Equal(got, body) {
			t.Fatalf("payload %x encodes to %x", body, got)
		}
		// RFC 7427 section 4: "The Notification Data field contains the list of 16-bit hash algorithm identifiers"
		found, err := supportsSignatureHash([]RawPayload{{Type: PayloadN, Body: body}}, HashIdentity)
		list := notify.Type == N_SIGNATURE_HASH_ALGORITHMS && len(notify.SPI) == 0
		malformed := list && (len(notify.Data) == 0 || len(notify.Data)%2 != 0)
		listed := list && !malformed && slices.ContainsFunc(slices.Collect(slices.Chunk(notify.Data, 2)), func(hash []byte) bool {
			return binary.BigEndian.Uint16(hash) == HashIdentity
		})
		if (err != nil) != malformed || found != listed {
			t.Fatalf("payload %x lists the Identity hash: %v, %v", body, found, err)
		}
	})
}
