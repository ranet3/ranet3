// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package config

import (
	"encoding/base64"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/pbt"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestExitYAMLPathNameEquality(t *testing.T) {
	first := netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 2})
	last := netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 1})
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"

	pbt.Check(t, func(ht *hegel.T) {
		var suffix strings.Builder
		for _, i := range hegel.Draw(ht, hegel.Lists(hegel.Integers(0, len(alphabet)-1)).MaxSize(63)) {
			suffix.WriteByte(alphabet[i])
		}
		name := "P" + suffix.String()
		plain := fmt.Sprintf("      %q: [%q]\n", name, first)
		for _, other := range []string{name, "p" + suffix.String()} {
			encoded := base64.StdEncoding.EncodeToString([]byte(other))
			binary := fmt.Sprintf("      !!binary %s: [%q]\n", encoded, last)
			for _, paths := range []string{plain + binary, binary + plain} {
				body := "cap:\n  exit:\n    paths:\n" + paths
				var file struct {
					Cap struct{ Exit exitchoice.File }
				}
				decoder := yaml.NewDecoder(strings.NewReader(body))
				decoder.KnownFields(true)
				if err := decoder.Decode(&file); err != nil {
					ht.Fatalf("decode %q returned %v", body, err)
				}
				var document yaml.Node
				if err := yaml.Unmarshal([]byte(body), &document); err != nil {
					ht.Fatalf("parse %q returned %v", body, err)
				}
				err := fillBlocks(document.Content[0], reflect.ValueOf(&file).Elem(), "")
				if name == other {
					want := fmt.Sprintf("line 5: cap.exit.paths repeats name %q", name)
					if err == nil || err.Error() != want {
						ht.Fatalf("fillBlocks for %q returned %v, want %q", body, err, want)
					}
					continue
				}
				if err != nil {
					ht.Fatalf("fillBlocks for %q returned %v", body, err)
				}
				want := map[string][]schema.Addr{
					name:  {schema.AddrFrom(first)},
					other: {schema.AddrFrom(last)},
				}
				if got := file.Cap.Exit.Paths; !reflect.DeepEqual(got, want) {
					ht.Fatalf("paths for %q = %v, want %v", body, got, want)
				}
			}
		}
	})
}
