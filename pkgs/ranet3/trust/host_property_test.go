// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package trust

import (
	"fmt"
	"net/netip"
	"testing"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/pbt"
)

// modelLiteral is a literal with the model's own reading of it, written by hand:
// the bytes it names, whether the document takes it as written, and the
// canonical spelling of the same address where one parses to it
type modelLiteral struct {
	text      string
	canonical bool
	bytes     []byte
	bits      int
	same      string
}

func modelV4(a, b, c, d byte) []byte { return []byte{a, b, c, d} }

func modelV6(address [16]byte) []byte { return address[:] }

var (
	modelPrefixes = []modelLiteral{
		{text: "192.0.2.0/24", canonical: true, bytes: modelV4(192, 0, 2, 0), bits: 24},
		{text: "192.0.2.128/25", canonical: true, bytes: modelV4(192, 0, 2, 128), bits: 25},
		{text: "2001:db8::/48", canonical: true, bytes: modelV6([16]byte{0x20, 0x01, 0x0d, 0xb8}), bits: 48},
		{text: "2001:db8::/32", canonical: true, bytes: modelV6([16]byte{0x20, 0x01, 0x0d, 0xb8}), bits: 32},
		{text: "::/0", canonical: true, bytes: modelV6([16]byte{}), bits: 0},
	}
	modelMappedPrefix = modelLiteral{text: "::ffff:192.0.2.0/120", bytes: modelV6([16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 0}), bits: 120}

	modelHosts = []modelLiteral{
		{text: "192.0.2.1", canonical: true, bytes: modelV4(192, 0, 2, 1)},
		{text: "192.0.2.130", canonical: true, bytes: modelV4(192, 0, 2, 130)},
		{text: "198.51.100.1", canonical: true, bytes: modelV4(198, 51, 100, 1)},
		{text: "192.0.2.01", bytes: modelV4(192, 0, 2, 1)},
		{text: "192.0.2.1/32", bytes: modelV4(192, 0, 2, 1)},
		{text: "2001:db8::1", canonical: true, bytes: modelV6([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 1})},
		{text: "2001:db8::2", canonical: true, bytes: modelV6([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 2})},
		{text: "2001:db8:1::1", canonical: true, bytes: modelV6([16]byte{0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 15: 1})},
		{text: "2001:DB8::2", bytes: modelV6([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 2}), same: "2001:db8::2"},
		{text: "2001:db8:0:0:0:0:0:1", bytes: modelV6([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 1}), same: "2001:db8::1"},
		{text: "2001:db8::1%eth0", bytes: modelV6([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 1})},
		{text: "::ffff:192.0.2.1", bytes: modelV6([16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1})},
	}
)

// modelHolds compares the leading bits of a prefix and an address of one width
func modelHolds(prefix modelLiteral, address []byte) bool {
	if len(prefix.bytes) != len(address) {
		return false
	}
	for bit := range prefix.bits {
		mask := byte(0x80) >> (bit % 8)
		if prefix.bytes[bit/8]&mask != address[bit/8]&mask {
			return false
		}
	}
	return true
}

func TestSignedHostOwnershipProperty(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		document := Document{Nodes: []Node{}}
		overlay := pbt.Subset(ht, modelPrefixes, 0, len(modelPrefixes))
		if hegel.Draw(ht, pbt.Spanning(0, 3)) == 3 {
			overlay = append(overlay, modelMappedPrefix)
		}
		valid := true
		for _, prefix := range overlay {
			document.Overlay = append(document.Overlay, prefix.text)
			valid = valid && prefix.canonical
		}
		owners := map[string]string{}
		for i := range hegel.Draw(ht, pbt.Spanning(1, 4)) {
			name := fmt.Sprintf("org%d/node%d", i, i)
			node := Node{Name: name, Endpoints: []Endpoint{}}
			widths := map[int]bool{}
			for range hegel.Draw(ht, pbt.Spanning(0, 3)) {
				host := modelHosts[hegel.Draw(ht, pbt.Spanning(0, len(modelHosts)-1))]
				node.Addresses = append(node.Addresses, HostAddress{Address: host.text})
				inside := false
				for _, prefix := range overlay {
					inside = inside || modelHolds(prefix, host.bytes)
				}
				if !host.canonical || !inside || widths[len(host.bytes)] || owners[host.text] != "" {
					valid = false
				}
				widths[len(host.bytes)] = true
				owners[host.text] = name
			}
			document.Nodes = append(document.Nodes, node)
		}
		if err := document.Validate(); (err == nil) != valid {
			ht.Fatalf("validation %v, model valid %v", err, valid)
		}
		if !valid {
			return
		}
		index, err := NewIndex(document)
		if err != nil {
			ht.Fatal(err)
		}
		if got := index.Overlay(); len(got) != len(overlay) {
			ht.Fatalf("overlay %v, drawn %v", got, document.Overlay)
		}
		for _, host := range modelHosts {
			query, err := netip.ParseAddr(host.text)
			if err != nil {
				continue
			}
			want := owners[host.text]
			if !host.canonical {
				want = owners[host.same]
			}
			owner, has := index.Owner(query)
			if has != (want != "") || has && owner != identity.MustParse(want) {
				ht.Fatalf("owner of %q is %s (%v), model %q", host.text, owner, has, want)
			}
		}
	})
}
