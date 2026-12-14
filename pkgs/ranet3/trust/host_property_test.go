// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package trust

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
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

	// 192.0.2.0/23 crosses the end of every IPv4 prefix above, and 2001:db8::/31 of every IPv6 one but ::/0
	modelRanges = []modelLiteral{
		{text: "192.0.2.0/24", canonical: true, bytes: modelV4(192, 0, 2, 0), bits: 24},
		{text: "192.0.2.128/25", canonical: true, bytes: modelV4(192, 0, 2, 128), bits: 25},
		{text: "192.0.2.128/30", canonical: true, bytes: modelV4(192, 0, 2, 128), bits: 30},
		{text: "192.0.2.0/23", canonical: true, bytes: modelV4(192, 0, 2, 0), bits: 23},
		{text: "2001:db8::/48", canonical: true, bytes: modelV6([16]byte{0x20, 0x01, 0x0d, 0xb8}), bits: 48},
		{text: "2001:db8::/126", canonical: true, bytes: modelV6([16]byte{0x20, 0x01, 0x0d, 0xb8}), bits: 126},
		{text: "2001:db8::/31", canonical: true, bytes: modelV6([16]byte{0x20, 0x01, 0x0d, 0xb8}), bits: 31},
		{text: "192.0.2.1/24", bytes: modelV4(192, 0, 2, 1), bits: 24},
		{text: "2001:DB8::/48", bytes: modelV6([16]byte{0x20, 0x01, 0x0d, 0xb8}), bits: 48},
		{text: "2001:db8::1/128", bytes: modelV6([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 1}), bits: 128},
	}
)

// width is the length of a literal's prefix, an address's being that of its family
func (l modelLiteral) width() int {
	if strings.Contains(l.text, "/") {
		return l.bits
	}
	return 8 * len(l.bytes)
}

// modelEntry is one entry of a document under the model, which knows the nodes that list it by name
type modelEntry struct {
	modelLiteral
	nodes  []string
	shared bool
}

// modelHolder tries every entry and returns the longest that holds address, nil for none
func modelHolder(entries []*modelEntry, address []byte) *modelEntry {
	var longest *modelEntry
	for _, entry := range entries {
		prefix := entry.modelLiteral
		prefix.bits = prefix.width()
		if modelHolds(prefix, address) && (longest == nil || prefix.bits > longest.width()) {
			longest = entry
		}
	}
	return longest
}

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

// modelInside reports whether one prefix of overlay holds all of entry
func modelInside(overlay []modelLiteral, entry modelLiteral) bool {
	return slices.ContainsFunc(overlay, func(prefix modelLiteral) bool {
		return prefix.bits <= entry.width() && modelHolds(prefix, entry.bytes)
	})
}

// modelCanonical is every address and range of the model a document takes as written
func modelCanonical() []modelLiteral {
	return slices.DeleteFunc(slices.Concat(modelHosts, modelRanges), func(l modelLiteral) bool { return !l.canonical })
}

func TestSignedHostOwnershipProperty(t *testing.T) {
	literals, canonical := slices.Concat(modelHosts, modelRanges), modelCanonical()
	pbt.Check(t, func(ht *hegel.T) {
		document := Document{Nodes: []Node{}}
		overlay := pbt.Subset(ht, modelPrefixes, 0, len(modelPrefixes))
		drawn := literals
		// half the documents hold nothing but canonical entries under the whole overlay, so many of them are valid
		if hegel.Draw(ht, pbt.Spanning(0, 1)) == 1 {
			overlay, drawn = modelPrefixes, canonical
		} else if hegel.Draw(ht, pbt.Spanning(0, 3)) == 3 {
			overlay = append(slices.Clone(overlay), modelMappedPrefix)
		}
		valid := true
		for _, prefix := range overlay {
			document.Overlay = append(document.Overlay, prefix.text)
			valid = valid && prefix.canonical
		}
		var entries []*modelEntry
		for i := range hegel.Draw(ht, pbt.Spanning(1, 4)) {
			name := fmt.Sprintf("org%d/node%d", i, i)
			node := Node{Name: name, Endpoints: []Endpoint{}}
			for range hegel.Draw(ht, pbt.Spanning(0, 5)) {
				host := drawn[hegel.Draw(ht, hegel.Integers(0, len(drawn)-1))]
				shared := hegel.Draw(ht, pbt.Spanning(0, 1)) == 1
				node.Addresses = append(node.Addresses, HostAddress{Address: host.text, Shared: shared})
				valid = valid && host.canonical && modelInside(overlay, host)
				at := slices.IndexFunc(entries, func(entry *modelEntry) bool { return entry.text == host.text })
				if at < 0 {
					entries = append(entries, &modelEntry{host, []string{name}, shared})
					continue
				}
				valid = valid && shared && entries[at].shared && !slices.Contains(entries[at].nodes, name)
				entries[at].nodes = append(entries[at].nodes, name)
			}
			document.Nodes = append(document.Nodes, node)
		}
		err := document.Validate()
		if (err == nil) != valid {
			ht.Fatalf("validation %v, model valid %v", err, valid)
		}
		if !valid {
			var duplicate *DuplicateHostError
			if errors.As(err, &duplicate) && !slices.ContainsFunc(entries, func(entry *modelEntry) bool {
				return duplicate.Owner != duplicate.Other && slices.Contains(entry.nodes, duplicate.Owner) && slices.Contains(entry.nodes, duplicate.Other)
			}) {
				ht.Fatalf("no entry is listed by the two nodes of %v", err)
			}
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
			want := ""
			if host.canonical || host.same != "" {
				if entry := modelHolder(entries, host.bytes); entry != nil && !entry.shared {
					want = entry.nodes[0]
				}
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
	// each node may hold two addresses of each family
	const slots = 4
	address := func(node, slot int) netip.Addr {
		if slot%2 == 0 {
			return netip.AddrFrom4([4]byte{192, 0, 2, byte(slots*node + slot)})
		}
		return netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: byte(slots*node + slot)})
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
			for slot := range slots {
				if hegel.Draw(ht, pbt.Spanning(0, 1)) == 0 {
					continue
				}
				node.Addresses = append(node.Addresses, HostAddress{Address: address(i, slot).String()})
				for _, id := range admitted {
					want[pair{id, address(i, slot)}] = enrolled.key != nil || len(enrolled.keys) != 0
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
					for slot := range slots {
						asked := address(owner, slot)
						if got := index.Attests(id, asked); got != want[pair{id, asked}] {
							ht.Fatalf("%s attested to %s: %v, want %v in %+v", asked, id, got, want[pair{id, asked}], document.Nodes)
						}
					}
				}
			}
		}
	})
}

// a document of nested and shared entries answers for every address as the longest entry the model finds by trying each one, at the edges of each entry and just outside them too
func TestSignedHostHolderProperty(t *testing.T) {
	key := indexKey(t)
	overlay := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/48")}
	address := func(ht *hegel.T, family int) netip.Addr {
		// four values of the byte the lengths below cut make most entries nest, and the last byte is free
		if family == 0 {
			return netip.AddrFrom4([4]byte{192, 0, 2, hegel.Draw(ht, pbt.Spanning[byte](0, 255))})
		}
		return netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 6: hegel.Draw(ht, pbt.Spanning[byte](0, 3)) << 6, 15: hegel.Draw(ht, pbt.Spanning[byte](0, 255))})
	}
	pbt.Check(t, func(ht *hegel.T) {
		document := Document{Nodes: []Node{}, Overlay: []string{overlay[0].String(), overlay[1].String()}}
		var entries []*modelEntry
		keyed := map[string]bool{}
		for i := range hegel.Draw(ht, pbt.Spanning(1, 4)) {
			node := Node{Name: fmt.Sprintf("example/n%d", i), Endpoints: []Endpoint{}}
			if keyed[node.Name] = hegel.Draw(ht, pbt.Spanning(0, 3)) != 0; keyed[node.Name] {
				node.Key = &key
			}
			for range hegel.Draw(ht, pbt.Spanning(0, 8)) {
				family := hegel.Draw(ht, pbt.Spanning(0, 1))
				within := overlay[family]
				bits := hegel.Draw(ht, pbt.Spanning(within.Bits(), within.Addr().BitLen()))
				prefix := netip.PrefixFrom(address(ht, family), bits).Masked()
				shared := hegel.Draw(ht, pbt.Spanning(0, 1)) == 1
				text := prefix.String()
				if prefix.IsSingleIP() {
					text = prefix.Addr().String()
				}
				at := slices.IndexFunc(entries, func(entry *modelEntry) bool { return entry.text == text })
				if at < 0 {
					entries = append(entries, &modelEntry{modelLiteral{text: text, bytes: prefix.Addr().AsSlice(), bits: bits}, []string{node.Name}, shared})
				} else if shared = entries[at].shared; !shared || slices.Contains(entries[at].nodes, node.Name) {
					continue
				} else {
					entries[at].nodes = append(entries[at].nodes, node.Name)
				}
				node.Addresses = append(node.Addresses, HostAddress{Address: text, Shared: shared})
			}
			document.Nodes = append(document.Nodes, node)
		}
		index, err := NewIndex(document)
		if err != nil {
			ht.Fatal(err)
		}
		asked := []netip.Addr{address(ht, 0), address(ht, 1)}
		for _, entry := range append(slices.Clone(entries), &modelEntry{modelLiteral: modelPrefixes[0]}, &modelEntry{modelLiteral: modelPrefixes[2]}) {
			first, last := slices.Clone(entry.bytes), slices.Clone(entry.bytes)
			for bit := entry.width(); bit < 8*len(last); bit++ {
				last[bit/8] |= 0x80 >> (bit % 8)
			}
			low, _ := netip.AddrFromSlice(first)
			high, _ := netip.AddrFromSlice(last)
			asked = append(asked, low.Prev(), low, high, high.Next())
		}
		for _, query := range asked {
			holder := modelHolder(entries, query.AsSlice())
			owner, has := index.Owner(query)
			if sole := holder != nil && !holder.shared; has != sole || has && owner != identity.MustParse(holder.nodes[0]) {
				ht.Fatalf("owner of %s is %s (%v), model %+v", query, owner, has, holder)
			}
			for _, node := range document.Nodes {
				want := holder != nil && keyed[node.Name] && slices.Contains(holder.nodes, node.Name)
				if got := index.Attests(identity.MustParse(node.Name), query); got != want {
					ht.Fatalf("%s attested to %s: %v, model %+v", query, node.Name, got, holder)
				}
			}
		}
	})
}
