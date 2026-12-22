// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package ike

import (
	"bytes"
	"testing"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/pbt"
	"ranet3.com/pkgs/ranet3/transport"
)

// a tagged message reads as valid under its key and for its request alone, and one changed in any octet, wherever its tag moves, never does
// one without a tag reads as such under every key
func TestTagHoldsForItsMessageKeyAndRequestAlone(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		prfs := []uint16{PRF_HMAC_SHA2_256, PRF_HMAC_SHA2_384}
		draw := func() (key TagKey) {
			key.prf = hegel.Draw(ht, hegel.SampledFrom(prfs))
			copy(key.secret[:], hegel.Draw(ht, hegel.Binary(tagSecretLen, tagSecretLen)))
			return key
		}
		key, other := draw(), draw()
		flags := uint8(FlagInitiator)
		var request, another []byte
		if hegel.Draw(ht, hegel.Booleans()) {
			flags = FlagResponse
			request = hegel.Draw(ht, hegel.Binary(PRFOutputLen(key.prf), PRFOutputLen(key.prf)))
			another = hegel.Draw(ht, hegel.Binary(PRFOutputLen(key.prf), PRFOutputLen(key.prf)))
		}
		var payloads []RawPayload
		for range hegel.Draw(ht, pbt.Spanning(1, 4)) {
			payloads = append(payloads, RawPayload{Type: hegel.Draw(ht, hegel.SampledFrom([]PayloadType{PayloadSA, PayloadKE, PayloadNonce, PayloadV})), Body: hegel.Draw(ht, hegel.Binary(0, 64))})
		}
		plain := (&Message{Header: Header{SPIInitiator: 1, ExchangeType: IKE_SA_INIT, Flags: flags}, Payloads: payloads}).Encode()
		if got := key.read(plain, request); got != transport.TagNone {
			ht.Fatalf("%x without a tag reads as %d", plain, got)
		}
		raw := key.tagged(plain, request)
		if got := key.read(raw, request); got != transport.TagValid {
			ht.Fatalf("%x reads as %d under its own key", raw, got)
		}
		if got := other.read(raw, request); other != key && got != transport.TagInvalid {
			ht.Fatalf("%x reads as %d under another key", raw, got)
		}
		if got := key.read(raw, another); request != nil && !bytes.Equal(request, another) && got != transport.TagInvalid {
			ht.Fatalf("%x reads as %d for another request", raw, got)
		}
		if request != nil {
			if got := key.read(raw, nil); got != transport.TagInvalid {
				ht.Fatalf("the answer %x reads as %d for a request", raw, got)
			}
		} else if got := key.read(raw, key.macIn(raw)); got != transport.TagInvalid {
			ht.Fatalf("the request %x reads as %d for an answer", raw, got)
		}
		changed := bytes.Clone(raw)
		changed[hegel.Draw(ht, pbt.Spanning(0, len(raw)-1))] ^= byte(1 << hegel.Draw(ht, pbt.Spanning(0, 7)))
		if got := key.read(changed, request); got == transport.TagValid {
			ht.Fatalf("%x reads as valid, changed from %x", changed, raw)
		}
	})
}
