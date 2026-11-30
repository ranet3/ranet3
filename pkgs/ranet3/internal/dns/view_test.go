// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package dns

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/trust"
)

const testZone = "mesh.example.org"

// testKey is an Ed25519 public key of seed, as the trust document writes one
func testKey(t testing.TB, seed byte) *string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize)).Public())
	if err != nil {
		t.Fatal(err)
	}
	return new(base64.StdEncoding.EncodeToString(der))
}

// record is a node of the test documents: its name, whether it holds a key and its addresses
type record struct {
	name      string
	keyed     bool
	addresses []string
}

// testIndex indexes a document signing the overlay 192.0.2.0/24 and 2001:db8::/48, each organization keyed by one key of its own
func testIndex(t testing.TB, records ...record) *trust.Index {
	t.Helper()
	document := trust.Document{Overlay: []string{"192.0.2.0/24", "2001:db8::/48"}, Nodes: []trust.Node{}}
	keys := map[string]*string{}
	for _, r := range records {
		node := trust.Node{Name: r.name, Endpoints: []trust.Endpoint{}}
		if r.keyed {
			organization, _, _ := strings.Cut(r.name, "/")
			if keys[organization] == nil {
				keys[organization] = testKey(t, byte(len(keys)+1))
			}
			node.Key = keys[organization]
		}
		for _, address := range r.addresses {
			node.Addresses = append(node.Addresses, trust.HostAddress{Address: address})
		}
		document.Nodes = append(document.Nodes, node)
	}
	index, err := trust.NewIndex(document)
	if err != nil {
		t.Fatal(err)
	}
	return index
}

func labels(view *View) []string {
	var out []string
	for _, member := range view.Members() {
		out = append(out, member.Label)
	}
	return out
}

func TestViewAnswersOnlyTheLocalOrganization(t *testing.T) {
	index := testIndex(t,
		record{"example/db", true, []string{"192.0.2.10"}},
		record{"partner/db", true, []string{"192.0.2.20"}},
		record{"partner/web", true, []string{"192.0.2.21"}},
	)
	view := NewView(testZone, "example", index, 1)
	member, ok := view.Member("db")
	if !ok || member.Identity != identity.MustParse("example/db") || !slices.Equal(member.Addresses, []netip.Addr{netip.MustParseAddr("192.0.2.10")}) {
		t.Fatalf("db answers %+v, %v", member, ok)
	}
	if got := labels(view); !slices.Equal(got, []string{"db"}) {
		t.Fatalf("published %v, want db alone", got)
	}
}

func TestViewPublishesTheLabelInLowercaseKeepingTheIdentity(t *testing.T) {
	view := NewView(testZone, "example", testIndex(t, record{"example/DataBase", true, []string{"2001:db8::10"}}), 1)
	member, ok := view.Member("database")
	if !ok || member.Identity.String() != "example/DataBase" {
		t.Fatalf("database answers %+v, %v", member, ok)
	}
	if _, ok := view.Member("DataBase"); ok {
		t.Fatal("a label is looked up as written rather than in lowercase")
	}
}

func TestViewWithholdsNamesThatPublishNoLabel(t *testing.T) {
	long := strings.Repeat("a", 64)
	cases := map[string]string{
		"x.y":                   reasonNotSingleLabel,
		"a_b":                   reasonNotSingleLabel,
		"a~b":                   reasonNotSingleLabel,
		"a%20b":                 reasonNotSingleLabel,
		"%C3%A9t%C3%A9":         reasonNotSingleLabel,
		long:                    reasonNotSingleLabel,
		"-db":                   reasonNotSingleLabel,
		"db-":                   reasonNotSingleLabel,
		"ab--cd":                reasonReservedHyphens,
		"xn--abc":               reasonReservedHyphens,
		"ns":                    reasonReservedLabel,
		strings.Repeat("b", 63): "",
		"a-b--c":                "",
	}
	var records []record
	for i, name := range slices.Sorted(maps.Keys(cases)) {
		records = append(records, record{"example/" + name, true, []string{netip.AddrFrom4([4]byte{192, 0, 2, byte(10 + i)}).String()}})
	}
	index := testIndex(t, records...)
	view := NewView(testZone, "example", index, 1)
	withheld := map[string]string{}
	for _, entry := range view.Withheld() {
		if len(entry.Identities) != 1 || entry.Label != "" {
			t.Fatalf("a withheld record names %v under label %q", entry.Identities, entry.Label)
		}
		withheld[entry.Identities[0].String()] = entry.Reason
	}
	for name, reason := range cases {
		id := identity.MustParse("example/" + name)
		if withheld[id.String()] != reason {
			t.Errorf("%q withheld as %q, want %q", name, withheld[id.String()], reason)
		}
		// membership and its IKE admission are the index's, which withholding leaves as it was
		if _, err := index.Key(id); err != nil {
			t.Errorf("%q lost its key: %v", name, err)
		}
	}
	if got := labels(view); !slices.Equal(got, []string{"a-b--c", strings.Repeat("b", 63)}) {
		t.Fatalf("published %v", got)
	}
}

// The index refuses two names one ASCII case folding makes equal, so no valid
// snapshot reaches a collision, and newView is driven directly
func TestViewWithholdsEveryRecordOfACollisionAndNothingElse(t *testing.T) {
	db, DB, web := identity.MustParse("example/db"), identity.MustParse("example/DB"), identity.MustParse("example/web")
	view := newView(testZone, 1, []Member{
		{Identity: identity.MustParse("example/app"), Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.9")}},
		{Identity: db, Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.10")}},
		{Identity: web, Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.11")}},
		{Identity: DB, Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.12")}},
	})
	if want := []Withheld{{Identities: []identity.Identity{db, DB}, Label: "db", Reason: reasonDuplicateLabel}}; !reflect.DeepEqual(view.Withheld(), want) {
		t.Fatalf("withheld %+v, want %+v", view.Withheld(), want)
	}
	if got := labels(view); !slices.Equal(got, []string{"app", "web"}) {
		t.Fatalf("published %v, want app and web", got)
	}
}

func TestViewAnswersNoKeylessRecord(t *testing.T) {
	view := NewView(testZone, "example", testIndex(t, record{"example/db", false, []string{"192.0.2.10"}}), 1)
	if _, ok := view.Member("db"); ok || len(view.Withheld()) != 0 {
		t.Fatalf("a keyless record published %v, withheld %v", labels(view), view.Withheld())
	}
}

func TestViewKeepsAMissingFamilyMissing(t *testing.T) {
	view := NewView(testZone, "example", testIndex(t, record{"example/db", true, []string{"2001:db8::10"}}), 1)
	member, _ := view.Member("db")
	if !slices.Equal(member.Addresses, []netip.Addr{netip.MustParseAddr("2001:db8::10")}) {
		t.Fatalf("db holds %v", member.Addresses)
	}
}

func TestViewWithdrawsARemovedRecordAndIgnoresEndpoints(t *testing.T) {
	before := NewView(testZone, "example", testIndex(t, record{"example/db", true, []string{"192.0.2.10"}}, record{"example/web", true, []string{"192.0.2.11"}}), 1)
	after := NewView(testZone, "example", testIndex(t, record{"example/web", true, []string{"192.0.2.11"}}), 2)
	if _, ok := after.Member("db"); ok || !slices.Equal(labels(before), []string{"db", "web"}) || !slices.Equal(labels(after), []string{"web"}) {
		t.Fatalf("removal published %v then %v", labels(before), labels(after))
	}
	// an endpoint is a dial target, never an answer, and moving it renames nothing
	document := trust.Document{Overlay: []string{"192.0.2.0/24"}, Nodes: []trust.Node{
		{Name: "example/db", Key: testKey(t, 1), Endpoints: []trust.Endpoint{{Family: "ip4", Port: 13000, ID: new("a"), Address: new("198.51.100.7")}}, Addresses: []trust.HostAddress{{Address: "192.0.2.10"}}},
		{Name: "example/web", Key: testKey(t, 1), Endpoints: []trust.Endpoint{{Family: "ip4", Port: 13000, ID: new("a"), Address: new("198.51.100.8")}}},
	}}
	moved := document
	moved.Nodes = slices.Clone(document.Nodes)
	moved.Nodes[0].Endpoints = []trust.Endpoint{{Family: "ip4", Port: 13000, ID: new("a"), Address: new("203.0.113.7")}}
	views := make([]*View, 0, 2)
	for _, d := range []trust.Document{document, moved} {
		index, err := trust.NewIndex(d)
		if err != nil {
			t.Fatal(err)
		}
		views = append(views, NewView(testZone, "example", index, 1))
	}
	if !reflect.DeepEqual(views[0].Members(), views[1].Members()) || len(views[0].Members()) != 1 {
		t.Fatalf("an endpoint move changed the answers from %+v to %+v", views[0].Members(), views[1].Members())
	}
}

func TestConfigRefusesAMissingOrInvalidZone(t *testing.T) {
	if refusal != "" {
		if err := (Config{Zone: testZone}).Validate(); err == nil || err.Error() != refusal {
			t.Fatalf("validate answered %v where cap.dns is refused", err)
		}
		return
	}
	if err := (Config{Zone: testZone}).Validate(); err != nil {
		t.Fatal(err)
	}
	if err := (Config{}).Validate(); err == nil || !strings.Contains(err.Error(), "needs zone") {
		t.Fatalf("a missing zone answered %v", err)
	}
	for _, zone := range []string{"Mesh.example.org", "mesh.example.org.", "mesh..example.org", "-mesh.example.org", "mesh_x.example.org", "123", strings.Repeat("a.", 94) + "ab", "xn--a.example.org"} {
		if err := (Config{Zone: zone}).Validate(); err == nil {
			t.Errorf("zone %q accepted", zone)
		}
	}
	for _, zone := range []string{"example.org", "mesh", strings.Repeat("a.", 93) + "abc", "xn--bcher-kva.example.org"} {
		if err := (Config{Zone: zone}).Validate(); err != nil {
			t.Errorf("zone %q refused: %v", zone, err)
		}
	}
}
