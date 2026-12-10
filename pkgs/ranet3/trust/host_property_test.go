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

// an allocation is attested to exactly the identities of its owner's node that the document admits: the node itself and each endpoint it lists with an id, where the node enrolls a key as key, in keys or both
func TestSignedHostAttestationProperty(t *testing.T) {
	ed25519 := indexKey(t)
	_, _, mldsa44 := mldsaFixture(t, MLDSA44, 1)
	_, _, mldsa87 := mldsaFixture(t, MLDSA87, 2)
	// nodes of one organization may share a key, so a node that holds another's key is still no owner of its address
	enrollments := []struct {
		key  *string
		keys []string
	}{
		{},
		{key: &ed25519},
		{keys: []string{ed25519}},
		{keys: []string{mldsa44}},
		{keys: []string{mldsa87, mldsa44}},
		{key: &ed25519, keys: []string{mldsa87}},
	}
	const nodes, serials = 4, 2
	address := func(node, family int) netip.Addr {
		if family == 0 {
			return netip.AddrFrom4([4]byte{192, 0, 2, byte(node + 1)})
		}
		return netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: byte(node + 1)})
	}
	pbt.Check(t, func(ht *hegel.T) {
		document := Document{Nodes: []Node{}, Overlay: []string{"192.0.2.0/24", "2001:db8::/48"}}
		type pair struct {
			id      identity.Identity
			address netip.Addr
		}
		want := map[pair]bool{}
		for i := range hegel.Draw(ht, pbt.Spanning(1, nodes)) {
			enrolled := enrollments[hegel.Draw(ht, pbt.Spanning(0, len(enrollments)-1))]
			node := Node{Name: fmt.Sprintf("example/n%d", i), Key: enrolled.key, Keys: enrolled.keys, Endpoints: []Endpoint{}}
			admitted := []identity.Identity{identity.MustParse(node.Name)}
			for serial := range serials {
				endpoint := Endpoint{Family: "ip4", Port: 13000}
				switch hegel.Draw(ht, pbt.Spanning(0, 2)) {
				case 0:
					continue
				case 1:
					endpoint.ID = new(fmt.Sprint(serial))
					admitted = append(admitted, admitted[0].At(*endpoint.ID))
				}
				node.Endpoints = append(node.Endpoints, endpoint)
			}
			for family := range 2 {
				if hegel.Draw(ht, pbt.Spanning(0, 1)) == 0 {
					continue
				}
				node.Addresses = append(node.Addresses, HostAddress{Address: address(i, family).String()})
				for _, id := range admitted {
					want[pair{id, address(i, family)}] = enrolled.key != nil || len(enrolled.keys) != 0
				}
			}
			document.Nodes = append(document.Nodes, node)
		}
		index, err := NewIndex(document)
		if err != nil {
			ht.Fatal(err)
		}
		// every node a document may hold, listed or not, and each of its endpoints, against every address one may be allocated
		for i := range nodes {
			node := identity.MustParse(fmt.Sprintf("example/n%d", i))
			for _, id := range []identity.Identity{node, node.At("0"), node.At("1")} {
				for owner := range nodes {
					for family := range 2 {
						asked := address(owner, family)
						if got := index.Attests(id, asked); got != want[pair{id, asked}] {
							ht.Fatalf("%s attested to %s: %v, want %v in %+v", asked, id, got, want[pair{id, asked}], document.Nodes)
						}
					}
				}
			}
		}
	})
}
