// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package trust

import (
	"bytes"
	"encoding/hex"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/identity"
)

func TestDocumentJSONCarriesOverlayAndAddresses(t *testing.T) {
	const text = `{"nodes":[{"addresses":[{"address":"192.0.2.10"},{"address":"2001:db8::10"}],"endpoints":[],"key":"MCowBQYDK2VwAyEAO2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik=","name":"example/gateway"},{"endpoints":[],"name":"example/my-laptop"}],"overlay":["192.0.2.0/24","2001:db8::/48"]}`
	document, err := ReadJSON([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	want := []HostAddress{{Address: "192.0.2.10"}, {Address: "2001:db8::10"}}
	if !slices.Equal(document.Overlay, []string{"192.0.2.0/24", "2001:db8::/48"}) || !slices.Equal(document.Nodes[0].Addresses, want) || document.Nodes[1].Addresses != nil {
		t.Fatalf("lost members or order: %+v", document)
	}
	body, err := RenderJSON(document)
	if err != nil || !bytes.Equal(body, []byte(text)) {
		t.Fatalf("render %q, error %v", body, err)
	}
	wire, err := encodeDocumentCBOR(document)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeDocumentCBOR(wire)
	if err != nil || !reflect.DeepEqual(decoded, document) {
		t.Fatalf("CBOR round trip %+v, %v", decoded, err)
	}
}

func TestDocumentCBORHostSchema(t *testing.T) {
	document := Document{Overlay: []string{"192.0.2.0/24"}, Nodes: []Node{{Name: "a/a", Endpoints: []Endpoint{}, Addresses: []HostAddress{{Address: "192.0.2.1"}}}}}
	// {1: [{1: "a/a", 3: [], 4: [{1: "192.0.2.1"}]}], 2: ["192.0.2.0/24"]}
	want, err := hex.DecodeString("a20181a30163612f6103800481a10169" + hex.EncodeToString([]byte("192.0.2.1")) + "02816c" + hex.EncodeToString([]byte("192.0.2.0/24")))
	if err != nil {
		t.Fatal(err)
	}
	body, err := encodeDocumentCBOR(document)
	if err != nil || !bytes.Equal(body, want) {
		t.Fatalf("encoded %x, want %x: %v", body, want, err)
	}
	decoded, err := decodeDocumentCBOR(want)
	if err != nil || !reflect.DeepEqual(decoded, document) {
		t.Fatalf("decode %x: %+v: %v", want, decoded, err)
	}
	// an address object with a member beside the address
	other := bytes.Replace(want, []byte{0xa1, 0x01, 0x69}, []byte{0xa2, 0x01, 0x69}, 1)
	other = slices.Insert(other, bytes.Index(other, []byte("192.0.2.1"))+len("192.0.2.1"), 0x02, 0x01)
	if decoded, err := decodeDocumentCBOR(other); err == nil {
		t.Fatalf("accepted an address object with another member as %+v", decoded)
	}
}

func TestDocumentHostRefusals(t *testing.T) {
	const good = `{"nodes":[{"addresses":[{"address":"192.0.2.1"},{"address":"2001:db8::1"}],"endpoints":[],"name":"example/gateway"}],"overlay":["192.0.2.0/24","2001:db8::/48"]}`
	if _, err := ReadJSON([]byte(good)); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"zone":                 strings.Replace(good, `"2001:db8::1"`, `"2001:db8::1%eth0"`, 1),
		"mapped":               strings.Replace(good, `"192.0.2.1"`, `"::ffff:192.0.2.1"`, 1),
		"leading zero":         strings.Replace(good, `"192.0.2.1"`, `"192.0.2.01"`, 1),
		"uppercase":            strings.Replace(good, `"2001:db8::1"`, `"2001:DB8::1"`, 1),
		"uncompressed":         strings.Replace(good, `"2001:db8::1"`, `"2001:db8:0:0:0:0:0:1"`, 1),
		"prefix length":        strings.Replace(good, `"192.0.2.1"`, `"192.0.2.1/32"`, 1),
		"port":                 strings.Replace(good, `"192.0.2.1"`, `"192.0.2.1:53"`, 1),
		"wrong family":         strings.Replace(good, `"overlay":["192.0.2.0/24","2001:db8::/48"]`, `"overlay":["192.0.2.0/24"]`, 1),
		"repeated family":      strings.Replace(good, `"2001:db8::1"`, `"192.0.2.2"`, 1),
		"three addresses":      strings.Replace(good, `{"address":"2001:db8::1"}`, `{"address":"2001:db8::1"},{"address":"192.0.2.2"}`, 1),
		"empty addresses":      strings.Replace(good, `[{"address":"192.0.2.1"},{"address":"2001:db8::1"}]`, `[]`, 1),
		"null addresses":       strings.Replace(good, `[{"address":"192.0.2.1"},{"address":"2001:db8::1"}]`, `null`, 1),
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
		"overlay twice":        strings.Replace(good, `"2001:db8::/48"`, `"192.0.2.0/24"`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			if document, err := ReadJSON([]byte(text)); err == nil {
				t.Fatalf("accepted %+v from %q", document, text)
			}
		})
	}
}

func TestDocumentRefusesOneAddressHeldTwice(t *testing.T) {
	for _, test := range []struct{ name, owner, other string }{
		{"one organization", "example/gateway", "example/my-laptop"},
		{"two organizations", "example/gateway", "partner/gateway"},
	} {
		t.Run(test.name, func(t *testing.T) {
			document := Document{Overlay: []string{"2001:db8::/48"}, Nodes: []Node{
				{Name: test.owner, Endpoints: []Endpoint{}, Addresses: []HostAddress{{Address: "2001:db8::1"}}},
				{Name: test.other, Endpoints: []Endpoint{}, Addresses: []HostAddress{{Address: "2001:db8::1"}}},
			}}
			var duplicate *DuplicateHostError
			if err := document.Validate(); !errors.As(err, &duplicate) || duplicate.Address != netip.MustParseAddr("2001:db8::1") || duplicate.Owner != test.owner || duplicate.Other != test.other {
				t.Fatalf("validate answered %v, want the address held by %s and %s", err, test.owner, test.other)
			}
			if _, err := RenderJSON(document); err == nil {
				t.Fatal("rendered a document holding one address twice")
			}
			if _, err := encodeDocumentCBOR(document); err == nil {
				t.Fatal("encoded a document holding one address twice")
			}
		})
	}
}

func TestIndexAnswersHostOwnersAndAddresses(t *testing.T) {
	gateway, laptop := identity.MustParse("example/gateway"), identity.MustParse("example/my-laptop")
	index, err := NewIndex(Document{Overlay: []string{"192.0.2.0/24", "2001:db8::/48"}, Nodes: []Node{
		{Name: gateway.String(), Endpoints: []Endpoint{}, Addresses: []HostAddress{{Address: "2001:db8::1"}, {Address: "192.0.2.1"}}},
		{Name: laptop.String(), Endpoints: []Endpoint{}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if want := []netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("192.0.2.1")}; !slices.Equal(index.Addresses(gateway), want) || index.Addresses(laptop) != nil {
		t.Fatalf("addresses %v and %v", index.Addresses(gateway), index.Addresses(laptop))
	}
	if owner, ok := index.Owner(netip.MustParseAddr("192.0.2.1")); !ok || owner != gateway {
		t.Fatalf("owner of 192.0.2.1 is %v, %v", owner, ok)
	}
	if _, ok := index.Owner(netip.MustParseAddr("192.0.2.2")); ok {
		t.Fatal("an unallocated address has an owner")
	}
	if want := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/48")}; !slices.Equal(index.Overlay(), want) {
		t.Fatalf("overlay %v", index.Overlay())
	}
}
