// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package trust

import (
	"bytes"
	"strings"
	"testing"
	"unicode/utf8"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/pbt"
)

// Two files of their own lengths, with names no check accepts, are spoiled in one way at places of their own. A
// refusal that repeats any text, length or place of either tells them apart.
func TestUnverifiedFileRefusalRepeatsNoTextProperty(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		spoil := hegel.Draw(ht, pbt.Spanning(0, 5))
		var refusals [2]string
		for i, letter := range []string{"y", "z"} {
			length := hegel.Draw(ht, pbt.Spanning(1, 600))
			place := hegel.Draw(ht, pbt.Spanning(0, 1<<16))
			file, key := signWire(t, cborDocument{Nodes: []cborNode{{Name: strings.Repeat(letter, length), Endpoints: []Endpoint{}}}})
			envelope, err := parseEnvelope(file)
			if err != nil {
				ht.Fatal(err)
			}
			keys, want := []AuthorityKey{key}, ErrSignature.Error()
			switch spoil {
			case 0:
				// any byte of the signature
				file[len(file)-1-place%len(envelope.Signature)] ^= 1
			case 1:
				// any byte of the name
				file[bytes.Index(file, []byte(strings.Repeat(letter, length)))+place%length] ^= 1
			case 2:
				keys, want = nil, ErrAlgorithm.Error()
			case 3:
				file, want = file[:place%len(file)], ErrEnvelope.Error()
			case 4:
				file, want = append(file, bytes.Repeat([]byte(letter), 1+place%64)...), ErrEnvelope.Error()
			case 5:
				// a signature of another length
				signature := bytes.Clone(envelope.Signature[:place%len(envelope.Signature)])
				file, want = appendBstr(file[:len(file)-len(appendBstr(nil, envelope.Signature))], signature), ErrEnvelope.Error()
			}
			_, err = VerifySignedFile(file, keys)
			if err == nil {
				ht.Fatalf("a spoiled file verified, spoil %d at %d", spoil, place)
			}
			if refusals[i] = err.Error(); refusals[i] != want {
				ht.Fatalf("spoil %d of a name of %d letters at %d: %q, want %q", spoil, length, place, refusals[i], want)
			}
		}
		if refusals[0] != refusals[1] {
			ht.Fatalf("spoil %d: %q and %q tell two files apart", spoil, refusals[0], refusals[1])
		}
	})
}

func TestShortenedRefusalProperty(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		// runes of one to four bytes on both sides of the bound
		var text strings.Builder
		runes := []rune{'a', '\u00e9', '\u20ac', '\U0001f512'}
		for range hegel.Draw(ht, pbt.Spanning(0, 8)) {
			r := runes[hegel.Draw(ht, pbt.Spanning(0, len(runes)-1))]
			text.WriteString(strings.Repeat(string(r), hegel.Draw(ht, pbt.Spanning(0, maxRefusalBytes))))
		}
		whole := text.String()
		got := shortened(whole, maxRefusalBytes)
		if len(whole) <= maxRefusalBytes {
			if got != whole {
				ht.Fatalf("a text of %d bytes was cut to %d", len(whole), len(got))
			}
			return
		}
		// each side gives up at most the three bytes of a rune it would have cut
		head, tail, cut := strings.Cut(got, "...")
		if !cut || len(got) > maxRefusalBytes || len(got) < maxRefusalBytes-7 || !utf8.ValidString(got) ||
			!strings.HasPrefix(whole, head) || !strings.HasSuffix(whole, tail) {
			ht.Fatalf("a text of %d bytes was cut to %d: %q", len(whole), len(got), got)
		}
	})
}
