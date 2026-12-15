// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"bytes"
	"encoding/binary"
	"slices"
	"testing"
	"time"
)

func FuzzDecodeMessage(f *testing.F) {
	f.Add([]byte{})
	f.Add(make([]byte, HeaderLen-1))
	f.Add((&Message{Header: Header{SPIInitiator: 1, ExchangeType: IKE_SA_INIT, Flags: FlagInitiator}}).Encode())
	f.Add((&Message{Header: Header{SPIInitiator: 1, ExchangeType: IKE_SA_INIT, Flags: FlagInitiator}, Payloads: []RawPayload{
		{Type: PayloadNonce, Body: []byte{1, 2, 3, 4}},
		{Type: PayloadType(250), Critical: true, Body: []byte{5}},
	}}).Encode())
	malformed := (&Message{Payloads: []RawPayload{{Type: PayloadNonce, Body: []byte{1}}}}).Encode()
	binary.BigEndian.PutUint16(malformed[HeaderLen+2:HeaderLen+4], 3)
	f.Add(malformed)
	trailing := append((&Message{Payloads: []RawPayload{{Type: PayloadNonce, Body: []byte{1}}}}).Encode(), 0)
	binary.BigEndian.PutUint32(trailing[24:28], uint32(len(trailing)))
	f.Add(trailing)
	// an encrypted payload whole and in a fragment, under the key each input is opened with and under another
	// then one too short for its IV, one too short for its IV and tag and one too short for its fragment's numbers
	key, other := make([]byte, modelKeyLen), bytes.Repeat([]byte{1}, modelKeyLen)
	for _, sealing := range [][]byte{key, other} {
		sealed, err := encryptMessagePlaintextIV(modelSuite, sealing, Header{ExchangeType: IKE_AUTH}, nil, PayloadNone, []byte{0}, make([]byte, 8))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(sealed)
		piece, err := encryptFragmentIV(modelSuite, sealing, Header{ExchangeType: IKE_AUTH}, nil, PayloadNone, 1, 2, []byte{0}, make([]byte, 8))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(piece)
	}
	f.Add((&Message{Payloads: []RawPayload{{Type: PayloadSK, Body: []byte{0}}}}).Encode())
	f.Add((&Message{Payloads: []RawPayload{{Type: PayloadSKF, Body: make([]byte, 27)}}}).Encode())
	f.Add((&Message{Payloads: []RawPayload{{Type: PayloadSKF, Body: []byte{0, 1, 0}}}}).Encode())

	f.Fuzz(func(t *testing.T, wire []byte) {
		if len(wire) > 2048 {
			return
		}
		// without the room go leaves behind an input, reading past its end panics
		wire = slices.Clip(wire)
		message, err := DecodeMessage(wire)
		if err != nil {
			if message != nil {
				t.Fatal("rejected message retained a result")
			}
			return
		}
		if message.Header.Length != uint32(len(wire)) {
			t.Fatal("accepted a message without accounting for its declared extent")
		}
		offset, next := HeaderLen, message.Header.NextPayload
		for i, payload := range message.Payloads {
			if offset+genericPayloadHeaderLen > len(wire) || next != payload.Type {
				t.Fatal("payload chain lacks a complete header")
			}
			length := int(binary.BigEndian.Uint16(wire[offset+2 : offset+4]))
			if length < genericPayloadHeaderLen || length > len(wire)-offset ||
				length-genericPayloadHeaderLen != len(payload.Body) ||
				!bytes.Equal(wire[offset+genericPayloadHeaderLen:offset+length], payload.Body) {
				t.Fatal("payload extent differs from the original wire")
			}
			next = PayloadType(wire[offset])
			offset += length
			if i == len(message.Payloads)-1 && payload.Type != PayloadSK && payload.Type != PayloadSKF && next != PayloadNone {
				t.Fatal("cleartext payload chain does not terminate")
			}
			if i < len(message.Payloads)-1 && (payload.Type == PayloadSK || payload.Type == PayloadSKF) {
				t.Fatal("encrypted payload is not terminal")
			}
		}
		if offset != len(wire) || len(message.Payloads) == 0 && next != PayloadNone {
			t.Fatal("payload chain left unconsumed bytes")
		}
		if len(message.Payloads) > (len(wire)-HeaderLen)/genericPayloadHeaderLen {
			t.Fatal("payload descriptors exceed wire headers")
		}
		// an input may be sealed under this key, and yields its whole content if it authenticates and nothing if it does not
		first, plain, err := decryptMessagePlaintext(modelSuite, key, wire, message)
		if err != nil && (first != PayloadNone || plain != nil) {
			t.Fatalf("a message that does not authenticate yields payload type %d with %x", first, plain)
		}
		if err == nil {
			// the IV is 8 octets and the tag 16, and the Fragment Number and Total Fragments ahead of them take 4
			size := len(message.Payloads[len(message.Payloads)-1].Body) - 8 - 16
			if fragment(message) {
				size -= 4
			}
			if first != PayloadType(wire[message.skHeaderOffset]) || len(plain) != size {
				t.Fatalf("a message of %d octets of content yields payload type %d with %x", size, first, plain)
			}
		}
		if fragment(message) {
			var q reassembly
			if opened, limit := q.take(modelSuite, key, wire, message, time.Now()); err != nil && (opened != nil || limit != nil || q.chunks != nil) {
				t.Fatalf("a fragment that does not authenticate left %d in the queue, %v", len(q.chunks), limit)
			}
		}
		// a message sealed under another key never authenticates, whatever it carries
		sealed, err := encryptMessagePlaintextIV(modelSuite, other, message.Header, nil, PayloadNone, wire, make([]byte, 8))
		if err != nil {
			t.Fatal(err)
		}
		piece, err := encryptFragmentIV(modelSuite, other, message.Header, nil, PayloadNone, 1, 2, wire, make([]byte, 8))
		if err != nil {
			t.Fatal(err)
		}
		for _, raw := range [][]byte{sealed, piece} {
			foreign, err := DecodeMessage(raw)
			if err != nil {
				t.Fatal(err)
			}
			if _, plain, err := decryptMessagePlaintext(modelSuite, key, raw, foreign); err == nil || plain != nil {
				t.Fatalf("opened a message of another key to %x", plain)
			}
			if !fragment(foreign) {
				continue
			}
			var q reassembly
			if opened, err := q.take(modelSuite, key, raw, foreign, time.Now()); opened != nil || err != nil || q.chunks != nil {
				t.Fatalf("a fragment of another key left %d in the queue, %v", len(q.chunks), err)
			}
		}
		encoded := message.Encode()
		again, err := DecodeMessage(encoded)
		if err != nil || len(again.Payloads) != len(message.Payloads) {
			t.Fatalf("encoded message did not decode: %v", err)
		}
		for i, payload := range message.Payloads {
			other := again.Payloads[i]
			if payload.Type != other.Type || payload.Critical != other.Critical || !bytes.Equal(payload.Body, other.Body) {
				t.Fatal("payload changed after encoding")
			}
		}
		// RFC 7296 section 3.1 has the reserved bits and the version bit cleared when sending and ignored on receipt
		sent := message.Header.Flags & (FlagInitiator | FlagResponse)
		if again.Header.SPIInitiator != message.Header.SPIInitiator || again.Header.SPIResponder != message.Header.SPIResponder ||
			again.Header.ExchangeType != message.Header.ExchangeType || again.Header.Flags != sent || again.Header.MessageID != message.Header.MessageID {
			t.Fatal("message header changed after encoding")
		}
		trailing := append(bytes.Clone(wire), 0)
		binary.BigEndian.PutUint32(trailing[24:28], uint32(len(trailing)))
		if rejected, err := DecodeMessage(trailing); err == nil || rejected != nil {
			t.Fatal("accepted trailing bytes inside the declared extent")
		}
		bad := bytes.Clone(encoded)
		binary.BigEndian.PutUint32(bad[24:28], uint32(len(bad)+1))
		if rejected, err := DecodeMessage(bad); err == nil || rejected != nil {
			t.Fatal("accepted a declared extent beyond the packet")
		}
	})
}
