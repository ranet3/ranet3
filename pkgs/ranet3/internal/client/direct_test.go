// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/handoff"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

var (
	directSelf, directPeer, directThird = identity.MustParse("example/alpha"), identity.MustParse("example/bravo"), identity.MustParse("example/charlie")
	directOverlay                       = []string{"198.51.100.0/24", "2001:db8::/32"}
)

const directPort = 13000

func seededKey(seed byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
}

func seededMLDSA(t *testing.T, seed byte) *mldsa.PrivateKey {
	t.Helper()
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), bytes.Repeat([]byte{seed}, mldsa.PrivateKeySize))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// signedRecord is a node of a trust document that enrolls keys and holds addresses, one that ends with an asterisk marked shared
func signedRecord(t testing.TB, node identity.Identity, keys []trustdoc.DeviceSigner, addresses []string, endpoints ...trustdoc.Endpoint) trustdoc.Node {
	t.Helper()
	record := trustdoc.Node{Name: node.String(), Endpoints: append([]trustdoc.Endpoint{}, endpoints...)}
	for _, key := range keys {
		der, err := x509.MarshalPKIXPublicKey(key.Public().Key)
		if err != nil {
			t.Fatal(err)
		}
		text := base64.StdEncoding.EncodeToString(der)
		if key.Algorithm == trustdoc.Ed25519 {
			record.Key = &text
		} else {
			record.Keys = append(record.Keys, text)
		}
	}
	for _, address := range addresses {
		shared := address[len(address)-1] == '*'
		if shared {
			address = address[:len(address)-1]
		}
		record.Addresses = append(record.Addresses, trustdoc.HostAddress{Address: address, Shared: shared})
	}
	return record
}

func signedIndex(t testing.TB, records ...trustdoc.Node) *trustdoc.Index {
	t.Helper()
	return trust(t, trustdoc.Document{Nodes: records, Overlay: directOverlay})
}

// bothFamilies is an endpoint of each family with the port of these tests
func bothFamilies() []trustdoc.Endpoint {
	return []trustdoc.Endpoint{syntheticEndpoint("0", "ip4", nil, directPort), syntheticEndpoint("1", "ip6", nil, directPort)}
}

// linkFlags has interfaceOf know the interfaces it names, each up with a link that other hosts share but for what its flags say
func linkFlags(flags map[string]net.Flags) func(string) (*net.Interface, error) {
	return func(name string) (*net.Interface, error) {
		at := slices.Index(slices.Sorted(maps.Keys(flags)), name)
		if at < 0 {
			return nil, errors.New("no such interface")
		}
		return &net.Interface{Index: at + 1, Name: name, Flags: flags[name]}, nil
	}
}

const sharedLink = net.FlagUp | net.FlagBroadcast | net.FlagMulticast

func TestDirectSessionUsesTheLinksOtherHostsShare(t *testing.T) {
	prefixes := func(texts ...string) (out []netip.Prefix) {
		for _, text := range texts {
			out = append(out, netip.MustParsePrefix(text))
		}
		return out
	}
	lan4, lan6 := prefixes("192.0.2.10/24"), prefixes("3fff:1::10/64")
	network := kernel.NetworkState{
		IPv4: kernel.NetworkFamily{Default: kernel.DefaultRoute{Interface: "lan"}, Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("203.0.113.1")},
			Links: []kernel.Link{{Name: "lan", Prefixes: lan4}, {Name: "gone", Prefixes: prefixes("192.0.2.77/24")}, {Name: "loopback", Prefixes: prefixes("192.0.2.78/32")}, {Name: "wire", Prefixes: prefixes("203.0.113.1/30")}, {Name: "multipoint", Prefixes: prefixes("192.0.2.79/24")}}},
		IPv6: kernel.NetworkFamily{Default: kernel.DefaultRoute{Interface: "wifi"}, Addresses: []netip.Addr{netip.MustParseAddr("3fff:1::10")},
			Links: []kernel.Link{{Name: "wifi", Prefixes: lan6}, {Name: "down", Prefixes: prefixes("3fff:2::1/64")}}},
	}
	interfaces := linkFlags(map[string]net.Flags{"lan": sharedLink, "wifi": sharedLink, "loopback": net.FlagUp | net.FlagLoopback | net.FlagBroadcast,
		"wire": net.FlagUp | net.FlagPointToPoint | net.FlagBroadcast, "multipoint": net.FlagUp | net.FlagMulticast, "down": net.FlagBroadcast})
	lans4 := handoff.Family{Default: "lan", Links: []handoff.Link{{Name: "lan", Prefixes: lan4}}}
	lans6 := handoff.Family{Default: "wifi", Links: []handoff.Link{{Name: "wifi", Prefixes: lan6}}}
	for _, test := range []struct {
		name       string
		endpoints  []trustdoc.Endpoint
		ipv4, ipv6 handoff.Family
	}{
		{"both families", bothFamilies(), lans4, lans6},
		{"another port for IPv6", []trustdoc.Endpoint{syntheticEndpoint("0", "ip4", nil, directPort), syntheticEndpoint("1", "ip6", nil, directPort+1)}, lans4, handoff.Family{}},
		{"no endpoint of IPv4", []trustdoc.Endpoint{syntheticEndpoint("1", "ip6", nil, directPort)}, handoff.Family{}, lans6},
	} {
		t.Run(test.name, func(t *testing.T) {
			key := testSigner(seededKey(1))
			c := &Client{network: &fakeNetwork{current: network}, privateKeys: []trustdoc.DeviceSigner{key}, sessions: newSessionSet()}
			cfg := &config.Config{Node: directSelf, Link: config.Link{Port: directPort}, Overlay: []schema.Prefix{schema.MustPrefix("3fff:f::/48")}}
			c.serving.Store(&servingState{cfg: cfg, index: signedIndex(t, signedRecord(t, directSelf, []trustdoc.DeviceSigner{key}, nil, test.endpoints...))})
			d := newDirectOf(t, c)
			d.interfaceOf = interfaces
			host := d.host()
			if fmt.Sprint(host.IPv4) != fmt.Sprint(test.ipv4) || fmt.Sprint(host.IPv6) != fmt.Sprint(test.ipv6) {
				t.Errorf("this host has the links %v and %v, want %v and %v", host.IPv4, host.IPv6, test.ipv4, test.ipv6)
			}
			if want := []netip.Addr{network.IPv4.Addresses[0], network.IPv4.Addresses[1], network.IPv6.Addresses[0]}; !slices.Equal(host.Held, want) {
				t.Errorf("this host holds %v, want %v", host.Held, want)
			}
			if want := prefixes("198.51.100.0/24", "2001:db8::/32", "3fff:f::/48"); !slices.Equal(host.Overlay, want) {
				t.Errorf("the overlay is %v, want %v", host.Overlay, want)
			}
		})
	}
}

// a key two records hold proves neither node, so it counts at no end, wherever it stands in the lists
func TestKeysOfOneRecordAloneCount(t *testing.T) {
	ed := func(seed byte) trustdoc.DeviceSigner { return testSigner(seededKey(seed)) }
	ml := func(seed byte) trustdoc.DeviceSigner {
		return trustdoc.DeviceSigner{Algorithm: trustdoc.MLDSA65, Key: seededMLDSA(t, seed)}
	}
	list := func(keys ...trustdoc.DeviceSigner) []trustdoc.DeviceSigner { return keys }
	both := []string{"ed25519", "mldsa65"}
	for _, test := range []struct {
		name string
		// self, peer and third are the keys their records enroll
		self, peer, third []trustdoc.DeviceSigner
		sig               []string
		local, remote     []trustdoc.DeviceAlgorithm
		proves            bool
	}{
		{"each its own", list(ed(1), ml(1)), list(ed(2), ml(2)), nil, both, []trustdoc.DeviceAlgorithm{trustdoc.Ed25519, trustdoc.MLDSA65}, []trustdoc.DeviceAlgorithm{trustdoc.Ed25519, trustdoc.MLDSA65}, true},
		{"the peer shares one", list(ed(1), ml(1)), list(ed(2), ml(2)), list(ed(2)), both, []trustdoc.DeviceAlgorithm{trustdoc.Ed25519, trustdoc.MLDSA65}, []trustdoc.DeviceAlgorithm{trustdoc.MLDSA65}, true},
		{"this node shares one", list(ed(1), ml(1)), list(ed(2), ml(2)), list(ml(1)), []string{"mldsa65", "ed25519"}, []trustdoc.DeviceAlgorithm{trustdoc.Ed25519}, []trustdoc.DeviceAlgorithm{trustdoc.Ed25519, trustdoc.MLDSA65}, true},
		{"the ends share different ones", list(ed(1), ml(1)), list(ed(2), ml(2)), list(ed(2), ml(1)), both, []trustdoc.DeviceAlgorithm{trustdoc.Ed25519}, []trustdoc.DeviceAlgorithm{trustdoc.MLDSA65}, false},
		{"the two share one", list(ed(1), ml(1)), list(ed(1)), nil, both, []trustdoc.DeviceAlgorithm{trustdoc.MLDSA65}, nil, false},
		{"no algorithm of both", list(ed(1)), list(ml(2)), nil, both, []trustdoc.DeviceAlgorithm{trustdoc.Ed25519}, []trustdoc.DeviceAlgorithm{trustdoc.MLDSA65}, false},
		{"one this node does not list", list(ed(1), ml(1)), list(ml(2)), nil, []string{"ed25519"}, []trustdoc.DeviceAlgorithm{trustdoc.Ed25519, trustdoc.MLDSA65}, []trustdoc.DeviceAlgorithm{trustdoc.MLDSA65}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			records := []trustdoc.Node{signedRecord(t, directSelf, test.self, nil), signedRecord(t, directPeer, test.peer, nil)}
			if test.third != nil {
				records = append(records, signedRecord(t, directThird, test.third, nil))
			}
			x := signedIndex(t, records...)
			c := &Client{privateKeys: test.self, sessions: newSessionSet()}
			c.serving.Store(&servingState{cfg: &config.Config{Node: directSelf, Cap: config.Caps{Crypto: &ike.Crypto{IKE: ike.IKESuites{Sig: test.sig}}}}, index: x})
			d := newDirectOf(t, c)
			local, remote := d.keys(x, directPeer)
			var signs, verifies []trustdoc.DeviceAlgorithm
			for _, key := range local {
				signs = append(signs, key.Algorithm)
			}
			for _, key := range remote {
				verifies = append(verifies, key.Algorithm)
			}
			if !slices.Equal(signs, test.local) || !slices.Equal(verifies, test.remote) {
				t.Errorf("keys of %v sign and of %v verify, want %v and %v", signs, verifies, test.local, test.remote)
			}
			if got := d.proves(x, directPeer); got != test.proves {
				t.Errorf("the two prove themselves to each other: %t, want %t", got, test.proves)
			}
		})
	}
	// a key that took the place of the one enrolled here is another node's to use
	c := &Client{privateKeys: list(ed(3)), sessions: newSessionSet()}
	x := signedIndex(t, signedRecord(t, directSelf, list(ed(1)), nil), signedRecord(t, directPeer, list(ed(2)), nil))
	c.serving.Store(&servingState{cfg: &config.Config{Node: directSelf}, index: x})
	if local, _ := newDirectOf(t, c).keys(x, directPeer); len(local) != 0 {
		t.Error("a key the record does not enroll counts")
	}
}

func TestSingleAddressesAndEndpointsOfARecord(t *testing.T) {
	shared, moved := "198.51.100.9*", "192.0.2.99"
	x := signedIndex(t,
		signedRecord(t, directSelf, []trustdoc.DeviceSigner{testSigner(seededKey(1))}, []string{"2001:db8::1", shared, "198.51.100.1", "2001:db8:1::/48"},
			trustdoc.Endpoint{Family: "ip4", Port: directPort + 2}, syntheticEndpoint("7", "ip6", nil, directPort), syntheticEndpoint("3", "ip4", &moved, directPort+1)),
		signedRecord(t, directPeer, []trustdoc.DeviceSigner{testSigner(seededKey(2))}, []string{shared, "2001:db8:1::5"}))
	if got, want := addressesOf(x, directSelf), []netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("198.51.100.1")}; !slices.Equal(got, want) {
		t.Errorf("the record has the single addresses %v, want %v", got, want)
	}
	for text, want := range map[string]identity.Identity{"2001:db8::1": directSelf, "198.51.100.1": directSelf, "2001:db8:1::5": directPeer, "2001:db8:1::6": {}, "198.51.100.9": {}, "198.51.100.10": {}} {
		if owner, ok := ownerOf(x, netip.MustParseAddr(text)); ok != !want.IsZero() || ok && owner != want {
			t.Errorf("%s belongs to %q, %t, want %q", text, owner, ok, want)
		}
	}
	if got, ok := endpointOf(x, directSelf); !ok || got != directSelf.At("7") {
		t.Errorf("the node goes by %q, %t, want its first endpoint with an ID", got, ok)
	}
	if got, ok := endpointOf(x, directPeer); ok {
		t.Errorf("a node without an endpoint goes by %q", got)
	}
	for text, want := range map[string]bool{"[3fff:1::1]:13000": true, "192.0.2.1:13001": true, "192.0.2.1:13000": false, "[3fff:1::1]:13001": false, "192.0.2.1:13002": false} {
		if got := signsAddress(x, directSelf, netip.MustParseAddrPort(text)); got != want {
			t.Errorf("the record signs the port of %s: %t, want %t", text, got, want)
		}
	}
}

// newDirectOf is the direct sessions of c under a speaker without a route, closed when the test ends
func newDirectOf(t testing.TB, c *Client) *direct {
	d := newDirect(c, &fakeSpeaker{}, nil)
	t.Cleanup(func() { _ = d.close() })
	return d
}
