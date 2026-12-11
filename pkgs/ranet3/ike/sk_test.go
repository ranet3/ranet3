// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"strings"
	"testing"
)

// A payload sent in the clear ahead of SK is followed by SK, so its Next
// Payload names SK, RFC 7296 section 3.2. Written as zero, it ended the chain
// there and left SK behind it as trailing bytes, which DecodeMessage refuses,
// as a peer would.
func TestCleartextPayloadsAheadOfSKLeadToIt(t *testing.T) {
	suite := SASuite{EncrID: ENCR_AES_GCM_16, EncrKeyBits: 128}
	key := make([]byte, 16+4)
	notify := RawPayload{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_INITIAL_CONTACT})}
	for _, test := range []struct {
		name             string
		cleartext, inner []RawPayload
	}{
		{"one payload and nothing inside", []RawPayload{{Type: 1}}, nil},
		{"two payloads and a notify inside", []RawPayload{{Type: PayloadV, Body: []byte("vendor")}, notify}, []RawPayload{notify}},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw, err := encryptMessageIV(suite, key, Header{}, test.cleartext, test.inner, make([]byte, 8))
			if err != nil {
				t.Fatal(err)
			}
			m, err := DecodeMessage(raw)
			if err != nil {
				t.Fatalf("a message with %d payloads ahead of SK does not read back: %v", len(test.cleartext), err)
			}
			if len(m.Payloads) != len(test.cleartext)+1 || m.Payloads[len(test.cleartext)].Type != PayloadSK {
				t.Fatalf("the message read back as %+v, want the %d payloads ahead of SK and then SK", m.Payloads, len(test.cleartext))
			}
			inner, err := DecryptMessage(suite, key, raw, m)
			if err != nil {
				t.Fatalf("SK does not decrypt behind %d payloads in the clear: %v", len(test.cleartext), err)
			}
			if len(inner) != len(test.inner) {
				t.Fatalf("SK held %+v, want %+v", inner, test.inner)
			}
		})
	}
}

var skKeyLengthSuites = []struct {
	name   string
	suite  SASuite
	length int
}{
	{"aes-gcm-128", SASuite{EncrID: ENCR_AES_GCM_16, EncrKeyBits: 128}, 20},
	{"aes-gcm-192", SASuite{EncrID: ENCR_AES_GCM_16, EncrKeyBits: 192}, 28},
	{"aes-gcm-256", SASuite{EncrID: ENCR_AES_GCM_16, EncrKeyBits: 256}, 36},
	{"chacha20-poly1305", SASuite{EncrID: ENCR_CHACHA20_POLY1305, EncrKeyBits: 256}, 36},
}

func TestEncryptMessageRejectsWrongKeyLength(t *testing.T) {
	for _, test := range skKeyLengthSuites {
		t.Run(test.name, func(t *testing.T) {
			for _, key := range []struct {
				name   string
				length int
			}{
				{"short", test.length - 1},
				{"long", test.length + 1},
			} {
				t.Run(key.name, func(t *testing.T) {
					_, err := EncryptMessage(test.suite, make([]byte, key.length), Header{}, nil, nil)
					if err == nil || !strings.Contains(err.Error(), "key length") {
						t.Errorf("EncryptMessage with %s key returned %v", key.name, err)
					}
				})
			}
		})
	}
}

func TestDecryptMessageRejectsWrongKeyLength(t *testing.T) {
	for _, test := range skKeyLengthSuites {
		t.Run(test.name, func(t *testing.T) {
			raw, err := EncryptMessage(test.suite, make([]byte, test.length), Header{}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			message, err := DecodeMessage(raw)
			if err != nil {
				t.Fatal(err)
			}
			for _, key := range []struct {
				name   string
				length int
			}{
				{"short", test.length - 1},
				{"long", test.length + 1},
			} {
				t.Run(key.name, func(t *testing.T) {
					_, err := DecryptMessage(test.suite, make([]byte, key.length), raw, message)
					if err == nil || !strings.Contains(err.Error(), "key length") {
						t.Errorf("DecryptMessage with %s key returned %v", key.name, err)
					}
				})
			}
		})
	}
}
