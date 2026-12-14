// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package ike

import (
	"bytes"
	"encoding/binary"
	"errors"
	"slices"
	"testing"
	"time"
)

// the input is IKE Fragment messages under one key, each five octets and then its content
// the five are the Fragment Number, the Total Fragments, the Next Payload, how many unprotected payloads come ahead and the length of the content
func FuzzReassembly(f *testing.F) {
	key := make([]byte, modelKeyLen)
	header := Header{SPIInitiator: 1, SPIResponder: 2, ExchangeType: IKE_AUTH, Flags: FlagInitiator, MessageID: 1}
	f.Add([]byte{})
	f.Add([]byte{1, 1, byte(PayloadIDi), 0, 2, 7, 8})
	f.Add([]byte{2, 2, 0, 0, 1, 8, 1, 2, byte(PayloadIDi), 1, 1, 7})
	// a repeat, a smaller total, then a larger one that starts over
	f.Add([]byte{1, 2, 1, 0, 1, 7, 1, 2, 1, 0, 1, 9, 1, 1, 1, 0, 1, 9, 3, 3, 0, 0, 0, 2, 3, 0, 0, 1, 5, 1, 3, 2, 2, 1, 4})
	f.Add([]byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 2, 1, 0, 0, 0})

	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > 2048 {
			return
		}
		var q reassembly
		var model queueModel
		var first PayloadType
		var ahead []RawPayload
		contents := make(map[uint16][]byte)
		var iv uint64
		now := time.Now()
		for len(input) >= 5 {
			number, total, next := uint16(input[0]), uint16(input[1]), PayloadType(input[2])
			cleartext := make([]RawPayload, input[3]%4)
			size := min(int(input[4]), len(input)-5)
			content := input[5 : 5+size]
			input = input[5+size:]
			for i := range cleartext {
				cleartext[i] = RawPayload{Type: PayloadV, Critical: i == 1, Body: content[:size/(i+1)]}
			}
			// the IV counts the fragments, so an input seals the same octets each time it runs
			iv++
			raw, err := encryptFragmentIV(modelSuite, key, header, cleartext, next, number, total, append(slices.Clip(content), 0), binary.BigEndian.AppendUint64(nil, iv))
			if err != nil {
				t.Fatal(err)
			}
			m, err := DecodeMessage(raw)
			if err != nil {
				t.Fatal(err)
			}
			arrived := modelFragment{messageID: header.MessageID, number: number, total: total, octets: len(raw), authentic: true, negotiated: true}
			if number == 1 && len(cleartext) > 0 {
				arrived.descriptors = len(cleartext) + 1
			}
			starts := !model.held || total > model.total
			want, _ := model.take(arrived, now)
			if want == kept || want == delivered {
				if starts {
					clear(contents)
				}
				contents[number] = content
				if number == 1 {
					first, ahead = next, cleartext
				}
			}
			got, err := q.take(modelSuite, key, raw, m, now)
			if errors.Is(err, errFragmentLimit) != (want == refused) || err != nil && want != refused || (got != nil) != (want == delivered) {
				t.Fatalf("fragment %d of %d made a message %v, %v, want it %s", number, total, got != nil, err, want)
			}
			if !queueHolds(&q, &model) {
				t.Fatalf("after fragment %d of %d the queue holds %d of %d fragments in %d octets, want %+v", number, total, len(q.chunks), q.total, q.held, model)
			}
			if got == nil {
				continue
			}
			var whole []byte
			for number := uint16(1); number <= total; number++ {
				whole = append(whole, contents[number]...)
			}
			if plaintext, err := unpadded(got.plaintext); err != nil || !bytes.Equal(plaintext, whole) || got.innerFirst != first {
				t.Fatalf("%d fragments made payload type %d with %x, %v, want %d with %x", total, got.innerFirst, got.plaintext, err, first, whole)
			}
			if last := len(got.outer.Payloads) - 1; !samePayloads(got.outer.Payloads[:last], ahead) || got.outer.Payloads[last].Type != PayloadSK {
				t.Fatalf("%d fragments made a message of payloads %+v, want %+v ahead of SK", total, got.outer.Payloads, ahead)
			}
			// the SK payload's header comes after the IKE header and the payloads ahead of it, each a generic header and its body
			offset := HeaderLen
			for _, payload := range ahead {
				offset += genericPayloadHeaderLen + len(payload.Body)
			}
			if got.outer.skHeaderOffset != offset {
				t.Fatalf("%d fragments made a message with its SK payload at %d, want %d", total, got.outer.skHeaderOffset, offset)
			}
			// the message whole, as the peer sealed it before it cut it
			sealed, err := sealMessage(modelSuite, key, header, ahead, PayloadSK, []byte{byte(first), 0, 0, 0}, append(whole, 0), make([]byte, 8))
			if err != nil {
				t.Fatal(err)
			}
			chunk, err := intAuthChunk(got.raw, got.outer.skHeaderOffset, whole)
			if want := modelChunk(sealed, offset, whole); err != nil || !bytes.Equal(chunk, want) {
				t.Fatalf("IntAuth covers %x of the reassembled message, %v, want %x", chunk, err, want)
			}
		}
	})
}
