// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package trust

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/pbt"
)

// TestDocumentHostProperty draws a document from small pools of prefixes and
// addresses, some outside every prefix, some shared, and checks validation
// against a model: valid exactly when every address lies inside a signed
// prefix of its family, no node holds two of one family, addresses come with
// an overlay and no address has two owners. A valid document renders and
// parses back to itself in both encodings, and its index answers as the model.
func TestDocumentHostProperty(t *testing.T) {
	prefixes := []string{"192.0.2.0/24", "2001:db8::/48"}
	pool := []string{"192.0.2.1", "192.0.2.2", "198.51.100.1", "2001:db8::1", "2001:db8::2", "2001:db8:1::1"}
	pbt.Check(t, func(ht *hegel.T) {
		var document Document
		var overlay []netip.Prefix
		if hegel.Draw(ht, pbt.Spanning(0, 1)) == 1 {
			for _, prefix := range pbt.Subset(ht, prefixes, 1, 2) {
				document.Overlay = append(document.Overlay, prefix)
				overlay = append(overlay, netip.MustParsePrefix(prefix))
			}
		}
		nodes := hegel.Draw(ht, pbt.Spanning(0, 4))
		valid := true
		var duplicate *DuplicateHostError
		owners := map[netip.Addr]string{}
		model := map[string][]netip.Addr{}
		for n := range nodes {
			node := Node{Name: fmt.Sprintf("org%d/node%d", n%2, n), Endpoints: []Endpoint{}}
			count := hegel.Draw(ht, pbt.Spanning(0, 2))
			families := map[bool]bool{}
			for range count {
				text := pool[hegel.Draw(ht, pbt.Spanning(0, len(pool)-1))]
				address := netip.MustParseAddr(text)
				node.Addresses = append(node.Addresses, HostAddress{Address: text})
				model[node.Name] = append(model[node.Name], address)
				switch {
				case !valid:
				case overlay == nil, families[address.Is4()], !slices.ContainsFunc(overlay, func(prefix netip.Prefix) bool { return prefix.Contains(address) }):
					valid = false
				case owners[address] != "":
					valid = false
					duplicate = &DuplicateHostError{Address: address, Owner: owners[address], Other: node.Name}
				}
				families[address.Is4()] = true
				owners[address] = node.Name
			}
			document.Nodes = append(document.Nodes, node)
		}
		if document.Nodes == nil {
			document.Nodes = []Node{}
		}
		err := document.Validate()
		if (err == nil) != valid {
			ht.Fatalf("document %+v validated as %v, model says valid %v", document, err, valid)
		}
		if duplicate != nil {
			var got *DuplicateHostError
			if !errors.As(err, &got) || *got != *duplicate {
				ht.Fatalf("document %+v refused with %v, want %v", document, err, duplicate)
			}
		}
		if !valid {
			return
		}
		body, err := RenderJSON(document)
		if err != nil {
			ht.Fatal(err)
		}
		decoded, err := ReadJSON(body)
		if err != nil || !reflect.DeepEqual(decoded, document) {
			ht.Fatalf("JSON round trip of %q: %+v, %v", body, decoded, err)
		}
		wire, err := encodeDocumentCBOR(document)
		if err != nil {
			ht.Fatal(err)
		}
		fromWire, err := decodeDocumentCBOR(wire)
		if err != nil || !reflect.DeepEqual(fromWire, document) {
			ht.Fatalf("CBOR round trip of %x: %+v, %v", wire, fromWire, err)
		}
		again, err := encodeDocumentCBOR(fromWire)
		if err != nil || !bytes.Equal(again, wire) {
			ht.Fatalf("unstable CBOR %x then %x", wire, again)
		}
		index, err := NewIndex(document)
		if err != nil {
			ht.Fatal(err)
		}
		for name, addresses := range model {
			id := identity.MustParse(name)
			if !slices.Equal(index.Addresses(id), addresses) {
				ht.Fatalf("index gives %s %v, model %v", name, index.Addresses(id), addresses)
			}
			for _, address := range addresses {
				if owner, ok := index.Owner(address); !ok || owner != id {
					ht.Fatalf("index gives %s to %v, model to %s", address, owner, name)
				}
			}
		}
		for _, text := range pool {
			address := netip.MustParseAddr(text)
			if _, ok := index.Owner(address); ok != (owners[address] != "") {
				ht.Fatalf("index owner of %s is %v, model %q", address, ok, owners[address])
			}
		}
	})
}
