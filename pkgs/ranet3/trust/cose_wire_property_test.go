// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package trust

import (
	"bytes"
	"testing"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/pbt"
)

// bstrForm is a byte string whose length stands in 1<<(form-1) bytes, and in the first byte itself at form 0
func bstrForm(form int, data []byte) []byte {
	if form == 0 {
		return append([]byte{0x40 | byte(len(data))}, data...)
	}
	head := []byte{0x57 + byte(form)}
	for shift := 8 * (1<<(form-1) - 1); shift >= 0; shift -= 8 {
		head = append(head, byte(uint64(len(data))>>shift))
	}
	return append(head, data...)
}

func TestSignedFileHasOneEncodingProperty(t *testing.T) {
	// the lengths on both sides of each form's first, and that form
	lengths := [...]struct{ length, form int }{{0, 0}, {23, 0}, {24, 1}, {255, 1}, {256, 2}, {65535, 2}, {65536, 3}}
	shortest := func(length int) int {
		form := 0
		for _, at := range lengths {
			if length >= at.length {
				form = at.form
			}
		}
		return form
	}
	pbt.Check(t, func(ht *hegel.T) {
		profile := coseProfiles[hegel.Draw(ht, pbt.Spanning(0, len(coseProfiles)-1))]
		payload := make([]byte, lengths[hegel.Draw(ht, pbt.Spanning(0, len(lengths)-1))].length)
		signature := make([]byte, profile.signatureSize)
		file, one := []byte{0xd2, 0x84}, true
		for i, data := range [][]byte{profile.protected, payload, signature} {
			if i == 1 {
				file = append(file, 0xa0)
			}
			form := max(shortest(len(data)), hegel.Draw(ht, pbt.Spanning(0, 4)))
			one = one && form == shortest(len(data))
			file = append(file, bstrForm(form, data)...)
		}
		trailing := hegel.Draw(ht, pbt.Spanning(0, 1))
		file = append(file, make([]byte, trailing)...)
		one = one && trailing == 0
		envelope, err := parseEnvelope(file)
		if (err == nil) != one {
			ht.Fatalf("payload of %d bytes under %d, the one encoding %t: %v", len(payload), profile.algorithm, one, err)
		}
		if one && (!bytes.Equal(envelope.Protected, profile.protected) || !bytes.Equal(envelope.Payload, payload) || !bytes.Equal(envelope.Signature, signature)) {
			ht.Fatalf("payload of %d bytes under %d read as another", len(payload), profile.algorithm)
		}
	})
}
