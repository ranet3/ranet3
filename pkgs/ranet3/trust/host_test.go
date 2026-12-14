// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package trust

import (
	"bytes"
	"encoding/hex"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/identity"
)

func TestSignedHostWire(t *testing.T) {
	const authored = `{"nodes":[{"addresses":[{"address":"192.0.2.1"}],"endpoints":[],"name":"a/a"}],"overlay":["192.0.2.0/24"]}`
	const hexWire = "a20181a30163612f6103800481a101693139322e302e322e3102816c3139322e302e322e302f3234"
	document, err := ReadJSON([]byte(authored))
	if err != nil {
		t.Fatal(err)
	}
	rendered, err := RenderJSON(document)
	if err != nil || !bytes.Equal(rendered, []byte(authored)) {
		t.Fatalf("canonical JSON %q: %v", rendered, err)
	}
	want, err := hex.DecodeString(hexWire)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := encodeDocumentCBOR(document)
	if err != nil || !bytes.Equal(wire, want) {
		t.Fatalf("CBOR %x, want %x: %v", wire, want, err)
	}
	decoded, err := decodeDocumentCBOR(want)
	if err != nil || !reflect.DeepEqual(decoded, document) {
		t.Fatalf("decode: %+v: %v", decoded, err)
	}
	type oldNode struct {
		Name      string     `cbor:"1,keyasint"`
		Endpoints []Endpoint `cbor:"3,keyasint"`
	}
	type oldDocument struct {
		Nodes []oldNode `cbor:"1,keyasint"`
	}
	var old oldDocument
	if err := unmarshalCBOR(want, &old); err == nil {
		t.Fatal("old CBOR shape accepted an allocated host")
	}
	var oldJSON struct {
		Nodes []struct {
			Endpoints []Endpoint `json:"endpoints"`
			Name      string     `json:"name"`
		} `json:"nodes"`
	}
	if err := jsonv2.Unmarshal([]byte(authored), &oldJSON, jsonv2.RejectUnknownMembers(true)); err == nil {
		t.Fatal("old JSON shape accepted an allocated host")
	}
}

func TestDocumentHostRefusals(t *testing.T) {
	const good = `{"nodes":[{"addresses":[{"address":"192.0.2.1"},{"address":"2001:db8::1"}],"endpoints":[],"name":"example/gateway"}],"overlay":["192.0.2.0/24","2001:db8::/48"]}`
	for name, text := range map[string]string{
		"zone":                 strings.Replace(good, `"2001:db8::1"`, `"2001:db8::1%eth0"`, 1),
		"mapped":               strings.Replace(good, `"192.0.2.1"`, `"::ffff:192.0.2.1"`, 1),
		"leading zero":         strings.Replace(good, `"192.0.2.1"`, `"192.0.2.01"`, 1),
		"uppercase":            strings.Replace(good, `"2001:db8::1"`, `"2001:DB8::1"`, 1),
		"uncompressed":         strings.Replace(good, `"2001:db8::1"`, `"2001:db8:0:0:0:0:0:1"`, 1),
		"empty addresses":      strings.Replace(good, `[{"address":"192.0.2.1"},{"address":"2001:db8::1"}]`, `[]`, 1),
		"another member":       strings.Replace(good, `{"address":"192.0.2.1"}`, `{"address":"192.0.2.1","family":"ip4"}`, 1),
		"missing address":      strings.Replace(good, `{"address":"192.0.2.1"}`, `{}`, 1),
		"outside":              strings.Replace(good, `"192.0.2.1"`, `"198.51.100.1"`, 1),
		"no overlay":           strings.Replace(good, `,"overlay":["192.0.2.0/24","2001:db8::/48"]`, ``, 1),
		"empty overlay":        strings.Replace(good, `["192.0.2.0/24","2001:db8::/48"]`, `[]`, 1),
		"overlay host bits":    strings.Replace(good, `"192.0.2.0/24"`, `"192.0.2.1/24"`, 1),
		"overlay length":       strings.Replace(good, `"192.0.2.0/24"`, `"192.0.2.0/33"`, 1),
		"overlay mapped":       strings.Replace(good, `"192.0.2.0/24"`, `"::ffff:192.0.2.0/120"`, 1),
		"overlay address":      strings.Replace(good, `"192.0.2.0/24"`, `"192.0.2.0"`, 1),
		"overlay noncanonical": strings.Replace(good, `"2001:db8::/48"`, `"2001:DB8::/48"`, 1),
		"overlay twice":        strings.Replace(good, `"2001:db8::/48"]`, `"2001:db8::/48","192.0.2.0/24"]`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			if document, err := ReadJSON([]byte(text)); err == nil {
				t.Fatalf("accepted %+v from %q", document, text)
			}
		})
	}
}

func TestDocumentDuplicateHostAcrossOrganizations(t *testing.T) {
	for _, owners := range [][2]string{{"example/one", "example/two"}, {"org-c/node-3", "org-d/node-4"}} {
		document := Document{Overlay: []string{"2001:db8::/48"}, Nodes: []Node{
			{Name: owners[0], Endpoints: []Endpoint{}, Addresses: []HostAddress{{Address: "2001:db8::1"}}},
			{Name: owners[1], Endpoints: []Endpoint{}, Addresses: []HostAddress{{Address: "2001:db8::1"}}},
		}}
		var duplicate *DuplicateHostError
		if err := document.Validate(); !errors.As(err, &duplicate) || duplicate.Entry != netip.MustParsePrefix("2001:db8::1/128") || duplicate.Owner != owners[0] || duplicate.Other != owners[1] {
			t.Fatalf("duplicate owner validation: %v", err)
		}
		if _, err := RenderJSON(document); err == nil {
			t.Fatal("rendered a duplicate owner")
		}
		if _, err := NewIndex(document); err == nil {
			t.Fatal("indexed a duplicate owner")
		}
	}
}

func TestIndexHostOwnerAcrossOrganizations(t *testing.T) {
	document := Document{Overlay: []string{"192.0.2.0/24", "2001:db8::/48"}, Nodes: []Node{
		{Name: "org-a/node-1", Endpoints: []Endpoint{}, Addresses: []HostAddress{{Address: "192.0.2.1"}, {Address: "2001:db8::1"}}},
		{Name: "org-b/node-2", Endpoints: []Endpoint{}, Addresses: []HostAddress{{Address: "192.0.2.2"}, {Address: "2001:db8::2"}}},
		{Name: "org-c/node-3", Endpoints: []Endpoint{}, Addresses: []HostAddress{{Address: "192.0.2.3"}, {Address: "2001:db8::3"}}},
		{Name: "org-d/node-4", Endpoints: []Endpoint{}, Addresses: []HostAddress{{Address: "192.0.2.4"}, {Address: "2001:db8::4"}}},
	}}
	first, err := NewIndex(document)
	if err != nil {
		t.Fatal(err)
	}
	for _, node := range document.Nodes {
		id := identity.MustParse(node.Name)
		for _, host := range node.Addresses {
			address := netip.MustParseAddr(host.Address)
			if owner, ok := first.Owner(address); !ok || owner != id || !slices.Contains(first.Addresses(id), netip.PrefixFrom(address, address.BitLen())) {
				t.Fatalf("missing owner for %s", address)
			}
		}
	}
	if owner, _ := first.Owner(netip.MustParseAddr("192.0.2.3")); owner == identity.MustParse("org-b/node-2") {
		t.Fatal("another organization's address was attributed to the neighbor")
	}
	document.Nodes[2].Addresses[0].Address = "192.0.2.5"
	document.Nodes[3].Addresses[0].Address = "192.0.2.3"
	next, err := NewIndex(document)
	if err != nil {
		t.Fatal(err)
	}
	address := netip.MustParseAddr("192.0.2.3")
	if owner, _ := first.Owner(address); owner != identity.MustParse("org-c/node-3") {
		t.Fatal("building a successor changed the held owner")
	}
	if owner, _ := next.Owner(address); owner != identity.MustParse("org-d/node-4") {
		t.Fatal("successor did not move the owner")
	}
}

func TestDocumentHostRefusedByOneCheck(t *testing.T) {
	for _, tc := range []struct {
		name, refusal string
		overlay       []string
		address       string
	}{
		{"mapped host under ::/0", "not a canonical address", []string{"::/0"}, "::ffff:192.0.2.10"},
		{"mapped overlay beside its ipv4 prefix", "not a canonical prefix", []string{"192.0.2.0/24", "::ffff:192.0.2.0/120"}, "192.0.2.1"},
		{"zoned host inside its prefix", "not a canonical address", []string{"2001:db8::/48"}, "2001:db8::1%eth0"},
		{"ipv4 host written as prefix", `write "192.0.2.1"`, []string{"192.0.2.0/24"}, "192.0.2.1/32"},
		{"ipv6 host written as prefix", `write "2001:db8::1"`, []string{"2001:db8::/48"}, "2001:db8::1/128"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			document := Document{Overlay: tc.overlay, Nodes: []Node{{Name: "example/gateway", Endpoints: []Endpoint{}, Addresses: []HostAddress{{Address: tc.address}}}}}
			if err := document.Validate(); err == nil || !strings.Contains(err.Error(), tc.refusal) {
				t.Fatalf("%q under %v: %v, want %q", tc.address, tc.overlay, err, tc.refusal)
			}
		})
	}
}

func TestDocumentAddressesWithoutOverlayNameTheMissingOverlay(t *testing.T) {
	document := Document{Nodes: []Node{{Name: "example/gateway", Endpoints: []Endpoint{}, Addresses: []HostAddress{{Address: "192.0.2.1"}}}}}
	const refusal = `trust: node "example/gateway" has addresses in a document that signs no overlay`
	if err := document.Validate(); err == nil || err.Error() != refusal {
		t.Fatalf("addresses without an overlay: %v, want %q", err, refusal)
	}
}

func TestDocumentOverlayAtMostMaxEntries(t *testing.T) {
	document := Document{Nodes: []Node{}, Overlay: make([]string, 0, MaxEntries+1)}
	for i := range MaxEntries + 1 {
		address := netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 12: byte(i >> 24), 13: byte(i >> 16), 14: byte(i >> 8), 15: byte(i)})
		document.Overlay = append(document.Overlay, netip.PrefixFrom(address, 128).String())
	}
	if err := (Document{Nodes: document.Nodes, Overlay: document.Overlay[:MaxEntries]}).Validate(); err != nil {
		t.Fatalf("%d prefixes: %v", MaxEntries, err)
	}
	if err := document.Validate(); err == nil {
		t.Fatalf("accepted %d prefixes", len(document.Overlay))
	}
}

func TestIndexOverlayKeepsDocumentOrder(t *testing.T) {
	overlay := []string{"2001:db8::/48", "192.0.2.128/25", "192.0.2.0/24", "2001:db8::/32"}
	index, err := NewIndex(Document{Overlay: overlay, Nodes: []Node{}})
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.Prefix{netip.MustParsePrefix("2001:db8::/48"), netip.MustParsePrefix("192.0.2.128/25"), netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/32")}
	if got := index.Overlay(); !slices.Equal(got, want) {
		t.Fatalf("overlay %v, want %v", got, want)
	}
	none, err := NewIndex(Document{Nodes: []Node{}})
	if err != nil || none.Overlay() != nil {
		t.Fatalf("overlay of a document that signs none: %v, %v", none.Overlay(), err)
	}
}

func TestIndexOwnerMatchesExactAddressOnly(t *testing.T) {
	index, err := NewIndex(Document{Overlay: []string{"192.0.2.0/24", "2001:db8::/48"}, Nodes: []Node{
		{Name: "example/gateway", Endpoints: []Endpoint{}, Addresses: []HostAddress{{Address: "192.0.2.1"}, {Address: "2001:db8::1"}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{"192.0.2.1", "2001:db8::1"} {
		if _, ok := index.Owner(netip.MustParseAddr(query)); !ok {
			t.Fatalf("no owner for %s", query)
		}
	}
	for _, query := range []string{"::ffff:192.0.2.1", "2001:db8::1%eth0"} {
		if owner, ok := index.Owner(netip.MustParseAddr(query)); ok {
			t.Fatalf("%s answered with owner %s", query, owner)
		}
	}
}

// Only the last prefix contains the allocated addresses.
func TestOverlayLookupWorkIgnoresPrefixCount(t *testing.T) {
	const hosts = 8192
	for _, nodes := range []int{hosts, 1} {
		t.Run(fmt.Sprintf("%d nodes", nodes), func(t *testing.T) { testOverlayLookupWork(t, nodes, hosts/nodes) })
	}
}

func testOverlayLookupWork(t *testing.T, nodes, perNode int) {
	const prefixes = 8192
	var overlay []string
	for bits := 20; bits <= 128; bits++ {
		overlay = append(overlay, netip.PrefixFrom(netip.MustParseAddr("3fff::"), bits).String())
	}
	for i := range prefixes {
		overlay = append(overlay, netip.PrefixFrom(netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 6: byte(i >> 8), 7: byte(i)}), 64).String())
	}
	document := Document{Overlay: overlay, Nodes: make([]Node, nodes)}
	lastPrefix := prefixes - 1
	last := [16]byte{0x20, 0x01, 0x0d, 0xb8, 6: byte(lastPrefix >> 8), 7: byte(lastPrefix)}
	for i := range document.Nodes {
		node := &document.Nodes[i]
		node.Name, node.Endpoints = fmt.Sprintf("example/n%d", i), []Endpoint{}
		for j := range perNode {
			address, host := last, i*perNode+j+1
			address[14], address[15] = byte(host>>8), byte(host)
			node.Addresses = append(node.Addresses, HostAddress{Address: netip.AddrFrom16(address).String()})
		}
	}
	lookups := make(map[netip.Prefix]int, nodes*perNode)
	lookup := func(signed prefixTable[bool], entry netip.Prefix) (netip.Prefix, int, bool) {
		lookups[entry]++
		prefix, probes, ok := signed.longest(entry)
		if limit := entry.Addr().BitLen() + 1; probes < 1 || probes > limit {
			t.Fatalf("%d probes among %d prefixes, want 1 to %d", probes, len(overlay), limit)
		}
		return prefix, probes, ok
	}
	if err := document.validate(lookup); err != nil {
		t.Fatal(err)
	}
	if len(lookups) != nodes*perNode {
		t.Fatalf("looked up %d addresses, want %d", len(lookups), nodes*perNode)
	}
	for address, got := range lookups {
		if got != 1 {
			t.Fatalf("%s had %d overlay lookups, want 1", address, got)
		}
	}

	outside := netip.MustParsePrefix("2001:db8:1::1/128")
	document.Nodes = document.Nodes[:1]
	document.Nodes[0].Addresses[0].Address = outside.Addr().String()
	if err := document.validate(lookup); err == nil || !strings.Contains(err.Error(), "no signed overlay prefix contains") {
		t.Fatalf("address outside the overlay: %v", err)
	}
	if got := lookups[outside]; got != 1 {
		t.Fatalf("outside address had %d overlay lookups, want 1", got)
	}
}

// a node listed twice is refused for its name, not as two owners of the address both records carry
func TestDocumentNodeListedTwiceIsRefusedForItsName(t *testing.T) {
	for _, again := range []string{"example/gateway", "example/Gateway"} {
		addresses := []HostAddress{{Address: "192.0.2.1"}}
		document := Document{Overlay: []string{"192.0.2.0/24"}, Nodes: []Node{
			{Name: "example/gateway", Endpoints: []Endpoint{}, Addresses: addresses},
			{Name: again, Endpoints: []Endpoint{}, Addresses: addresses},
		}}
		refusal := fmt.Sprintf("trust: duplicate node name %q under ASCII case folding", again)
		if err := document.Validate(); err == nil || err.Error() != refusal {
			t.Errorf("a node listed again as %s: %v, want %q", again, err, refusal)
		}
	}
}
