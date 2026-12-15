// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// any initiator of an IKE_SA_INIT holds the keys of its half-open SA, so this plaintext is read before AUTH tells who sent it
func FuzzDecryptMessage(f *testing.F) {
	key := make([]byte, modelKeyLen)
	header := Header{SPIInitiator: 1, SPIResponder: 2, ExchangeType: IKE_AUTH, Flags: FlagInitiator, MessageID: 1}
	inner := []RawPayload{{Type: PayloadIDi, Body: []byte{1, 2, 3, 4}}, {Type: PayloadType(250), Critical: true, Body: []byte{5}}}
	chain := encodePayloadChain(inner)
	f.Add(byte(PayloadNone), []byte{})
	f.Add(byte(PayloadNone), []byte{0})
	f.Add(byte(PayloadIDi), append(bytes.Clone(chain), 0))
	f.Add(byte(PayloadIDi), append(bytes.Clone(chain), 9, 9, 2))
	f.Add(byte(PayloadIDi), append(bytes.Clone(chain), 0xff))
	f.Add(byte(PayloadIDi), append(bytes.Clone(chain), 0, 0, 0, 0, 0))
	f.Add(byte(PayloadSK), append(bytes.Clone(chain), 0))

	f.Fuzz(func(t *testing.T, first byte, plain []byte) {
		if len(plain) > 2048 {
			return
		}
		raw, err := encryptMessagePlaintextIV(modelSuite, key, header, nil, PayloadType(first), plain, make([]byte, 8))
		if err != nil {
			t.Fatal(err)
		}
		message, err := DecodeMessage(raw)
		if err != nil {
			t.Fatal(err)
		}
		payloads, err := DecryptMessage(modelSuite, key, raw, message)
		if err != nil {
			if payloads != nil {
				t.Fatal("rejected message retained a result")
			}
			return
		}
		// the last octet is the Pad Length, and a payload's second octet holds its C bit and RESERVED, which is ignored on receipt
		want := bytes.Clone(plain[:len(plain)-1-int(plain[len(plain)-1])])
		for rest := want; len(rest) > 0; {
			if len(rest) < genericPayloadHeaderLen {
				t.Fatalf("decrypted chain %x ends in a partial payload header", want)
			}
			length := int(binary.BigEndian.Uint16(rest[2:4]))
			if length < genericPayloadHeaderLen || length > len(rest) {
				t.Fatalf("decrypted chain %x holds a payload of length %d", want, length)
			}
			rest[1] &= 0x80
			rest = rest[length:]
		}
		if got := encodePayloadChain(payloads); !bytes.Equal(got, want) {
			t.Fatalf("plaintext %x encodes to %x", want, got)
		}
		if len(payloads) == 0 && PayloadType(first) != PayloadNone || len(payloads) > 0 && payloads[0].Type != PayloadType(first) {
			t.Fatalf("a chain from payload type %d decodes to %+v", first, payloads)
		}
		if findType(payloads, PayloadSK) != nil || findType(payloads, PayloadSKF) != nil {
			t.Fatal("accepted an encrypted payload inside another")
		}
	})
}
