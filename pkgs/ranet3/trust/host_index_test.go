// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package trust

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/identity"
)

type heldBy struct {
	owner   int
	attests []int
}

// checkHolders asks the index of a document whose node i is org<i>/node<i> for each address, and wants it attested to the nodes listed and owned by the one named, 0 for none
func checkHolders(t *testing.T, index *Index, nodes int, want map[string]heldBy) {
	t.Helper()
	name := func(i int) identity.Identity { return identity.MustParse(fmt.Sprintf("org%d/node%d", i, i)) }
	for text, expected := range want {
		address := netip.MustParseAddr(text)
		owner, ok := index.Owner(address)
		if ok != (expected.owner != 0) || ok && owner != name(expected.owner) {
			t.Errorf("owner of %s is %q, %v, want node %d", text, owner, ok, expected.owner)
		}
		for i := 1; i <= nodes; i++ {
			if got := index.Attests(name(i), address); got != slices.Contains(expected.attests, i) {
				t.Errorf("%s attested to node %d: %v, want %v", text, i, got, !got)
			}
		}
	}
}

func TestIndexLongestRangeDecidesTheHolder(t *testing.T) {
	key := func(seed byte) *string { return new(seededNodeKey(t, seed)) }
	sole := func(node int) heldBy { return heldBy{node, []int{node}} }
	index, err := NewIndex(Document{Overlay: []string{"192.0.2.0/24", "2001:db8::/48"}, Nodes: []Node{
		{Name: "org1/node1", Key: key(1), Endpoints: []Endpoint{}, Addresses: []HostAddress{{Address: "192.0.2.64/26"}, {Address: "2001:db8::/56"}}},
		{Name: "org2/node2", Endpoints: []Endpoint{}, Addresses: []HostAddress{{Address: "192.0.2.80/29"}}},
		{Name: "org3/node3", Endpoints: []Endpoint{}, Addresses: []HostAddress{{Address: "192.0.2.72"}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	// a holder that enrolls no key hides its addresses from the range around them rather than leaving them to it
	checkHolders(t, index, 3, map[string]heldBy{
		"192.0.2.71": sole(1), "192.0.2.72": {owner: 3}, "192.0.2.73": sole(1),
		"192.0.2.79": sole(1), "192.0.2.80": {owner: 2}, "192.0.2.87": {owner: 2}, "192.0.2.88": sole(1),
	})

	index, err = NewIndex(Document{Overlay: []string{"192.0.2.0/24", "2001:db8::/48"}, Nodes: []Node{
		{Name: "org1/node1", Key: key(1), Endpoints: []Endpoint{}, Addresses: []HostAddress{{Address: "192.0.2.64/26"}, {Address: "2001:db8::/56"}}},
		{Name: "org2/node2", Key: key(2), Endpoints: []Endpoint{}, Addresses: []HostAddress{{Address: "2001:db8::/64"}, {Address: "192.0.2.64/27"}}},
		{Name: "org3/node3", Key: key(3), Endpoints: []Endpoint{}, Addresses: []HostAddress{{Address: "192.0.2.64/28"}, {Address: "2001:db8::/127"}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	checkHolders(t, index, 3, map[string]heldBy{
		"192.0.2.63": {}, "192.0.2.64": sole(3), "192.0.2.79": sole(3), "192.0.2.80": sole(2),
		"192.0.2.95": sole(2), "192.0.2.96": sole(1), "192.0.2.127": sole(1), "192.0.2.128": {},
		"2001:db8::": sole(3), "2001:db8::1": sole(3), "2001:db8::2": sole(2), "2001:db8::ffff:ffff:ffff:ffff": sole(2),
		"2001:db8:0:1::": sole(1), "2001:db8:0:ff:ffff:ffff:ffff:ffff": sole(1), "2001:db8:0:100::": {},
		"::ffff:192.0.2.64": {}, "2001:db8::1%eth0": {},
	})
}

// the range of the whole family contains the mapped form of every IPv4 address, another node's among them
func TestIndexMappedAddressHasNoHolder(t *testing.T) {
	key := func(seed byte) *string { return new(seededNodeKey(t, seed)) }
	for _, shared := range []bool{false, true} {
		t.Run(fmt.Sprintf("shared %v", shared), func(t *testing.T) {
			index, err := NewIndex(Document{Overlay: []string{"192.0.2.0/24", "::/0"}, Nodes: []Node{
				{Name: "org1/node1", Key: key(1), Endpoints: []Endpoint{}, Addresses: []HostAddress{{Address: "::/0", Shared: shared}}},
				{Name: "org2/node2", Key: key(2), Endpoints: []Endpoint{}, Addresses: []HostAddress{{Address: "192.0.2.1"}}},
			}})
			if err != nil {
				t.Fatal(err)
			}
			whole := heldBy{1, []int{1}}
			if shared {
				whole.owner = 0
			}
			checkHolders(t, index, 2, map[string]heldBy{
				"::ffff:192.0.2.1": {}, "::ffff:198.51.100.1": {}, "2001:db8::1%eth0": {},
				"192.0.2.1": {2, []int{2}}, "2001:db8::1": whole,
			})
		})
	}
}

func TestIndexSharedEntryHasHoldersAndNoOwner(t *testing.T) {
	key := func(seed byte) *string { return new(seededNodeKey(t, seed)) }
	index, err := NewIndex(Document{Overlay: []string{"192.0.2.0/24"}, Nodes: []Node{
		{Name: "org1/node1", Key: key(1), Endpoints: []Endpoint{}, Addresses: []HostAddress{{Address: "192.0.2.0/25"}}},
		{Name: "org2/node2", Key: key(2), Endpoints: []Endpoint{{ID: new("0"), Family: "ip4", Port: 13000}}, Addresses: []HostAddress{{Address: "192.0.2.1", Shared: true}, {Address: "192.0.2.2"}}},
		{Name: "org3/node3", Key: key(3), Endpoints: []Endpoint{}, Addresses: []HostAddress{{Address: "192.0.2.64/27", Shared: true}, {Address: "192.0.2.1", Shared: true}}},
		{Name: "org4/node4", Endpoints: []Endpoint{}, Addresses: []HostAddress{{Address: "192.0.2.1", Shared: true}, {Address: "192.0.2.64/27", Shared: true}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	checkHolders(t, index, 5, map[string]heldBy{
		"192.0.2.0":  {1, []int{1}},
		"192.0.2.1":  {0, []int{2, 3}},
		"192.0.2.2":  {2, []int{2}},
		"192.0.2.64": {0, []int{3}},
		"192.0.2.96": {1, []int{1}},
	})
	shared, node := netip.MustParseAddr("192.0.2.1"), identity.MustParse("org2/node2")
	if !index.Attests(node.At("0"), shared) || index.Attests(node.At("1"), shared) {
		t.Fatal("a shared address is attested to an endpoint other than the one its node lists")
	}
}

func TestIndexAddressesKeepDocumentOrder(t *testing.T) {
	document := Document{Overlay: []string{"192.0.2.0/24", "2001:db8::/48"}, Nodes: []Node{
		{Name: "example/gateway", Endpoints: []Endpoint{}, Addresses: []HostAddress{{Address: "2001:db8::9"}, {Address: "192.0.2.0/26"}, {Address: "192.0.2.200"}, {Address: "2001:db8::/64", Shared: true}, {Address: "192.0.2.7"}}},
		{Name: "example/my-laptop", Endpoints: []Endpoint{}},
	}}
	index, err := NewIndex(document)
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.Prefix{netip.MustParsePrefix("2001:db8::9/128"), netip.MustParsePrefix("192.0.2.0/26"), netip.MustParsePrefix("192.0.2.200/32"), netip.MustParsePrefix("2001:db8::/64"), netip.MustParsePrefix("192.0.2.7/32")}
	if got := index.Addresses(identity.MustParse("example/gateway").At("0")); !slices.Equal(got, want) {
		t.Fatalf("addresses %v, want %v", got, want)
	}
	if got := index.Addresses(identity.MustParse("example/my-laptop")); got != nil {
		t.Fatalf("addresses of a node that lists none: %v", got)
	}
}

// the entries use three lengths of IPv6 and one of IPv4, so no address takes more than that many probes, held or not
func TestHostLookupWorkIgnoresEntryCount(t *testing.T) {
	const hosts = 8192
	for _, nodes := range []int{hosts, 1} {
		t.Run(fmt.Sprintf("%d nodes", nodes), func(t *testing.T) {
			document := Document{Overlay: []string{"192.0.2.0/24", "2001:db8::/32"}, Nodes: make([]Node, nodes)}
			for i := range document.Nodes {
				document.Nodes[i] = Node{Name: fmt.Sprintf("example/n%d", i), Endpoints: []Endpoint{}}
			}
			for i := range hosts {
				node, high, low := &document.Nodes[i%nodes], byte(i>>8), byte(i)
				node.Addresses = append(node.Addresses, HostAddress{Address: netip.PrefixFrom(netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, high, low}), []int{48, 56, 128}[i%3]).String()})
				if i%3 == 2 {
					node.Addresses[len(node.Addresses)-1].Address = netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, high, low}).String()
				}
			}
			document.Nodes[0].Addresses = append(document.Nodes[0].Addresses, HostAddress{Address: "192.0.2.1"})
			index, err := NewIndex(document)
			if err != nil {
				t.Fatal(err)
			}
			for text, limit := range map[string]int{"2001:db8::1": 3, "2001:db8:1:ffff::1": 3, "2001:db8:1fff::": 3, "3fff::1": 3, "192.0.2.1": 1, "192.0.2.2": 1} {
				address := netip.MustParseAddr(text)
				if _, probes, _ := index.hosts.longest(netip.PrefixFrom(address, address.BitLen())); probes < 1 || probes > limit {
					t.Errorf("%s took %d probes among %d entries, want 1 to %d", text, probes, hosts, limit)
				}
			}
		})
	}
}
