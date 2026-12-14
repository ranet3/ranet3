// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package trust

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/identity"
)

func indexKey(t *testing.T) string {
	t.Helper()
	return seededNodeKey(t, 0x37)
}

func seededNodeKey(t *testing.T, seed byte) string {
	t.Helper()
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
	der, err := x509.MarshalPKIXPublicKey(private.Public())
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

func TestIndexSkipsKeylessAndUnidentifiedEndpoints(t *testing.T) {
	key := indexKey(t)
	unidentified, identified, dns := "198.51.100.1", "192.0.2.4", "a.example"
	a, b, c := "a", "b", "c"
	document := Document{Nodes: []Node{
		{Name: "example/idle", Endpoints: []Endpoint{{ID: &a, Family: "ip4", Address: &unidentified, Port: 443}}},
		{Name: "example/live", Key: &key, Endpoints: []Endpoint{
			{Family: "ip4", Address: &unidentified, Port: 443},
			{ID: &a, Family: "ip4", Address: &identified, Port: 443},
			{ID: &b, Family: "ip4", Address: &dns, Port: 443},
			{ID: &c, Family: "ip6", Port: 443},
		}},
	}}
	index, err := NewIndex(document)
	if err != nil {
		t.Fatal(err)
	}
	idle := identity.MustParse("example/idle")
	live := identity.MustParse("example/live")
	if !index.Keyless(idle) || !index.Keyless(idle.At(a)) ||
		index.Keyless(live) || index.Keyless(live.At(a)) ||
		index.Keyless(identity.MustParse("example/missing")) {
		t.Fatal("keyless lookup confused keyed, absent, and keyless nodes")
	}
	if _, err := index.Keys(idle); err == nil || index.Targets(idle) != nil || index.Targets(idle.At(a)) != nil {
		t.Fatal("keyless record admitted or dialed")
	}
	if _, err := index.Keys(live.At("missing")); err == nil || index.Targets(live.At("missing")) != nil {
		t.Fatal("unknown endpoint admitted or dialed")
	}
	expectedKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x37}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	for _, who := range []identity.Identity{live, live.At(a), live.At(b), live.At(c)} {
		actual, err := index.Keys(who)
		if err != nil || len(actual) != 1 || !actual[0].Equal(DeviceVerifier{Algorithm: Ed25519, Key: expectedKey}) {
			t.Fatalf("key for %s: %v, %v", who, actual, err)
		}
	}
	if got := index.Targets(live); len(got) != 3 || got[0].ID != live.At(a) || got[1].ID != live.At(b) || got[2].ID != live.At(c) {
		t.Fatalf("wrong file-order targets %+v", got)
	}
	if targets := index.Targets(live.At(a)); len(targets) != 1 || targets[0].Address == nil || *targets[0].Address != identified {
		t.Fatalf("wrong endpoint target %+v", targets)
	}
	if got := index.Underlay(); !reflect.DeepEqual(got, []netip.Addr{netip.MustParseAddr(identified)}) {
		t.Fatalf("wrong literal underlay %v", got)
	}
	if got := index.Nodes(); !reflect.DeepEqual(got, []identity.Identity{idle, live}) {
		t.Fatalf("wrong node order %v", got)
	}
}

func TestIndexExclusiveAnswersForEachKey(t *testing.T) {
	ed := indexKey(t)
	_, _, own := mldsaFixture(t, MLDSA87, 1)
	a := "a"
	index, err := NewIndex(Document{Nodes: []Node{
		{Name: "example/mixed", Key: &ed, Keys: []string{own}, Endpoints: []Endpoint{{ID: &a, Family: "ip4", Port: 443}}},
		{Name: "example/sibling", Keys: []string{ed}, Endpoints: []Endpoint{}},
		{Name: "example/idle", Endpoints: []Endpoint{}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	mixed, sibling := identity.MustParse("example/mixed"), identity.MustParse("example/sibling")
	for _, tc := range []struct {
		id        identity.Identity
		algorithm DeviceAlgorithm
		exclusive bool
		refusal   string
	}{
		{id: mixed, algorithm: Ed25519},
		{id: sibling, algorithm: Ed25519},
		{id: mixed, algorithm: MLDSA87, exclusive: true},
		{id: mixed.At(a), algorithm: Ed25519},
		{id: mixed.At(a), algorithm: MLDSA87, exclusive: true},
		{id: mixed.At("b"), algorithm: MLDSA87, refusal: "lists no endpoint"},
		{id: mixed, algorithm: MLDSA65, refusal: "has no mldsa65 key"},
		{id: sibling, algorithm: MLDSA87, refusal: "has no mldsa87 key"},
		{id: identity.MustParse("example/idle"), algorithm: Ed25519, refusal: "has no ed25519 key"},
		{id: identity.MustParse("example/missing"), algorithm: Ed25519, refusal: "is not in the document"},
	} {
		exclusive, err := index.Exclusive(tc.id, tc.algorithm)
		refused := err != nil && tc.refusal != "" && strings.Contains(err.Error(), tc.refusal)
		if exclusive != tc.exclusive || refused != (tc.refusal != "") || (err != nil) != refused {
			t.Errorf("%s key of %s is exclusive %v (%v), want %v and refusal %q", mustDeviceName(tc.algorithm), tc.id, exclusive, err, tc.exclusive, tc.refusal)
		}
	}
}

func TestIndexRejectsInvalidDocument(t *testing.T) {
	bad := Document{Nodes: []Node{{Name: "example/live", Endpoints: nil}}}
	if index, err := NewIndex(bad); err == nil || index != nil {
		t.Fatalf("indexed missing endpoints: %+v, %v", index, err)
	}
}

// a dial pass asks Keyless once per node, so it answers from the node map
// and a walk of the node order would make the pass quadratic
func TestIndexKeylessAnswersWithoutNodeOrder(t *testing.T) {
	key := indexKey(t)
	a := "a"
	document := Document{Nodes: []Node{
		{Name: "example/idle", Endpoints: []Endpoint{{ID: &a, Family: "ip4", Port: 443}}},
		{Name: "example/live", Key: &key, Endpoints: []Endpoint{{ID: &a, Family: "ip4", Port: 443}}},
	}}
	idle, live := identity.MustParse("example/idle"), identity.MustParse("example/live")
	reversed := func(order []identity.Identity) []identity.Identity {
		order = slices.Clone(order)
		slices.Reverse(order)
		return order
	}
	for name, reorder := range map[string]func([]identity.Identity) []identity.Identity{
		"cleared":  func([]identity.Identity) []identity.Identity { return nil },
		"reversed": reversed,
	} {
		t.Run(name, func(t *testing.T) {
			index, err := NewIndex(document)
			if err != nil {
				t.Fatal(err)
			}
			index.order = reorder(index.order)
			if !index.Keyless(idle) || !index.Keyless(idle.At(a)) ||
				index.Keyless(live) || index.Keyless(live.At(a)) ||
				index.Keyless(identity.MustParse("example/missing")) {
				t.Fatal("keyless lookup depends on the node order")
			}
		})
	}
}

func TestIndexAttestsKeyedOwnerAcrossOrganizations(t *testing.T) {
	document := Document{Nodes: make([]Node, 5), Overlay: []string{"192.0.2.0/24", "2001:db8::/48"}}
	for i := range document.Nodes {
		name := [...]string{"org-a/node-1", "org-b/node-2", "org-c/node-3", "org-d/node-4", "org-e/keyless"}[i]
		node := &document.Nodes[i]
		node.Name, node.Endpoints = name, []Endpoint{}
		if i == 4 {
			node.Addresses = []HostAddress{{Address: "192.0.2.5"}}
			continue
		}
		private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(i + 1)}, ed25519.SeedSize))
		der, err := x509.MarshalPKIXPublicKey(private.Public())
		if err != nil {
			t.Fatal(err)
		}
		node.Key = new(base64.StdEncoding.EncodeToString(der))
		node.Addresses = []HostAddress{
			{Address: netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)}).String()},
			{Address: netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, byte(i + 1)}).String()},
		}
	}
	serial := "0"
	document.Nodes[1].Endpoints = []Endpoint{{ID: &serial, Family: "ip4", Port: 13000}}
	index, err := NewIndex(document)
	if err != nil {
		t.Fatal(err)
	}
	for i, node := range document.Nodes {
		id := identity.MustParse(node.Name)
		for _, host := range node.Addresses {
			address := netip.MustParseAddr(host.Address)
			if got := index.Attests(id, address); got != (i < 4) {
				t.Fatalf("attestation of %s: %v", id, got)
			}
			for j, other := range document.Nodes {
				if j != i && index.Attests(identity.MustParse(other.Name), address) {
					t.Fatalf("address of node %d attested to node %d", i, j)
				}
			}
		}
	}
	b := identity.MustParse("org-b/node-2")
	bAddress := netip.MustParseAddr("192.0.2.2")
	if !index.Attests(b.At("0"), bAddress) || index.Attests(b.At("unlisted"), bAddress) ||
		index.Attests(identity.MustParse("org-x/unknown"), bAddress) ||
		index.Attests(b, netip.MustParseAddr("192.0.2.9")) ||
		index.Attests(b, netip.MustParseAddr("198.51.100.1")) {
		t.Fatal("attested an absent address or inadmissible identity")
	}
	empty := Document{Nodes: slices.Clone(document.Nodes)}
	for i := range empty.Nodes {
		empty.Nodes[i].Addresses = nil
	}
	noAllocation, err := NewIndex(empty)
	if err != nil {
		t.Fatal(err)
	}
	for _, node := range document.Nodes {
		for _, host := range node.Addresses {
			if noAllocation.Attests(identity.MustParse(node.Name), netip.MustParseAddr(host.Address)) {
				t.Fatal("unsigned allocation attested an address")
			}
		}
	}
}

func TestIndexAttestationIsImmutableAcrossSuccessorBuild(t *testing.T) {
	key := indexKey(t)
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x38}, ed25519.SeedSize))
	der, err := x509.MarshalPKIXPublicKey(private.Public())
	if err != nil {
		t.Fatal(err)
	}
	secondKey := base64.StdEncoding.EncodeToString(der)
	firstDocument := Document{Overlay: []string{"192.0.2.0/24"}, Nodes: []Node{
		{Name: "org-c/node-3", Key: &key, Endpoints: []Endpoint{}, Addresses: []HostAddress{{Address: "192.0.2.3"}}},
		{Name: "org-d/node-4", Key: &secondKey, Endpoints: []Endpoint{}},
	}}
	first, err := NewIndex(firstDocument)
	if err != nil {
		t.Fatal(err)
	}
	successor := Document{Overlay: slices.Clone(firstDocument.Overlay), Nodes: slices.Clone(firstDocument.Nodes)}
	successor.Nodes[0].Addresses = nil
	successor.Nodes[1].Addresses = []HostAddress{{Address: "192.0.2.3"}}
	address := netip.MustParseAddr("192.0.2.3")
	id := identity.MustParse("org-c/node-3")
	built := make(chan *Index, 1)
	go func() {
		next, err := NewIndex(successor)
		if err != nil {
			t.Error(err)
		}
		built <- next
	}()
	for range 1000 {
		owner, ok := first.Owner(address)
		if !ok || owner != id || !first.Attests(id, address) || !slices.Equal(first.Addresses(id), []netip.Prefix{netip.PrefixFrom(address, address.BitLen())}) {
			t.Fatal("building a successor changed the held attestation")
		}
	}
	next := <-built
	if next == nil {
		t.Fatal("successor has no index")
	}
	if owner, ok := next.Owner(address); !ok || owner != identity.MustParse("org-d/node-4") ||
		next.Attests(id, address) || !next.Attests(owner, address) {
		t.Fatal("successor did not transfer attestation to the new keyed owner")
	}
}

func TestIndexAttestsOnlyNamedNodeWithinOrganization(t *testing.T) {
	key := indexKey(t)
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x39}, ed25519.SeedSize))
	der, err := x509.MarshalPKIXPublicKey(private.Public())
	if err != nil {
		t.Fatal(err)
	}
	other := base64.StdEncoding.EncodeToString(der)
	index, err := NewIndex(Document{Overlay: []string{"192.0.2.0/24", "2001:db8::/48"}, Nodes: []Node{
		{Name: "org-a/node-1", Key: &key, Endpoints: []Endpoint{}, Addresses: []HostAddress{{Address: "192.0.2.1"}, {Address: "2001:db8::1"}}},
		{Name: "org-a/node-5", Key: &other, Endpoints: []Endpoint{}, Addresses: []HostAddress{{Address: "192.0.2.5"}, {Address: "2001:db8::5"}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	one, five := identity.MustParse("org-a/node-1"), identity.MustParse("org-a/node-5")
	for _, tc := range []struct {
		id      identity.Identity
		address string
		want    bool
	}{
		{one, "192.0.2.1", true}, {one, "2001:db8::1", true}, {five, "192.0.2.5", true}, {five, "2001:db8::5", true},
		{five, "192.0.2.1", false}, {five, "2001:db8::1", false}, {one, "192.0.2.5", false}, {one, "2001:db8::5", false},
		{one, "::ffff:192.0.2.1", false}, {one, "2001:db8::1%eth0", false},
	} {
		if got := index.Attests(tc.id, netip.MustParseAddr(tc.address)); got != tc.want {
			t.Errorf("attestation of %s to %s: %v, want %v", tc.address, tc.id, got, tc.want)
		}
	}
}

// TestIndexSharedKeyAttestsEachNameOnlyItsOwnAddress records what the index
// does with one key that two node names of an organization share: the key is
// admitted under either name, and each name is attested only for its own
// address
func TestIndexSharedKeyAttestsEachNameOnlyItsOwnAddress(t *testing.T) {
	key := indexKey(t)
	index, err := NewIndex(Document{Overlay: []string{"192.0.2.0/24"}, Nodes: []Node{
		{Name: "org-a/node-1", Key: &key, Endpoints: []Endpoint{}, Addresses: []HostAddress{{Address: "192.0.2.1"}}},
		{Name: "org-a/node-2", Key: &key, Endpoints: []Endpoint{}, Addresses: []HostAddress{{Address: "192.0.2.2"}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	one, two := identity.MustParse("org-a/node-1"), identity.MustParse("org-a/node-2")
	first, firstErr := index.Keys(one)
	second, secondErr := index.Keys(two)
	if firstErr != nil || secondErr != nil || len(first) != 1 || len(second) != 1 || !first[0].Equal(second[0]) {
		t.Fatalf("shared key admitted as %v (%v) and %v (%v)", first, firstErr, second, secondErr)
	}
	for _, tc := range []struct {
		id      identity.Identity
		address string
		want    bool
	}{
		{one, "192.0.2.1", true}, {two, "192.0.2.2", true}, {two, "192.0.2.1", false}, {one, "192.0.2.2", false},
	} {
		if got := index.Attests(tc.id, netip.MustParseAddr(tc.address)); got != tc.want {
			t.Errorf("attestation of %s to %s: %v, want %v", tc.address, tc.id, got, tc.want)
		}
	}
}
