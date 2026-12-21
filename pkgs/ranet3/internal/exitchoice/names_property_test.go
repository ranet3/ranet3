// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package exitchoice

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/pbt"
)

func TestCheckNameGrammar(t *testing.T) {
	grammar := regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	reserved := []string{"auto", "default", "direct", "none"}

	pbt.Check(t, func(ht *hegel.T) {
		check := func(name string) {
			want := grammar.MatchString(name) && !slices.Contains(reserved, name)
			if err := CheckName(name); (err == nil) != want {
				ht.Fatalf("CheckName(%q) returned %v, want valid = %t", name, err, want)
			}
		}

		raw := hegel.Draw(ht, hegel.Lists(hegel.Integers(byte(0), byte(255))).MaxSize(80))
		check(string(raw))

		const alnum = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
		const alphabet = alnum + "._-"
		name := []byte{alnum[hegel.Draw(ht, hegel.Integers(0, len(alnum)-1))]}
		for _, b := range raw[:min(len(raw), 63)] {
			name = append(name, alphabet[int(b)%len(alphabet)])
		}
		check(string(name))

		for len(name) < 65 {
			name = append(name, '.', '_', '-')
		}
		for _, n := range []int{0, 1, 2, 63, 64, 65} {
			check(string(name[:n]))
		}
		body := string(name[:63])
		for _, edge := range []string{".", "_", "-", "/", "\\", " ", "\x00", "\n", "\x80", "\xff"} {
			check(edge + body)
			check(body + edge)
		}

		for _, word := range reserved {
			check(word)
			check(strings.ToUpper(word[:1]) + word[1:])
			check(word + ".")
		}
	})
}
