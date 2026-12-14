// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"bytes"
	"encoding/binary"
	"testing"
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

	f.Fuzz(func(t *testing.T, wire []byte) {
		if len(wire) > 2048 {
			return
		}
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
