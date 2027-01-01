// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/internal/babel"
	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/transport"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// recordsWith is the record of each node in order, where the nodes at list an endpoint with serial first, which no link.endpoints of this mesh holds
func (m *directMesh) recordsWith(serial string, at ...int) []trustdoc.Node {
	records := m.records()
	for _, i := range at {
		records[i].Endpoints = slices.Insert(records[i].Endpoints, 0, syntheticEndpoint(serial, "ip6", nil, uint32(m.nodes[i].port)))
	}
	return records
}

// hostRoute is the announcement of address alone, for every source
func hostRoute(address string) babel.OriginatedRoute {
	return babel.OriginatedRoute{Destination: netip.MustParsePrefix(address + map[bool]string{true: "/32", false: "/128"}[netip.MustParseAddr(address).Is4()])}
}

// two nodes get their session whichever of them asks, where a record begins with an endpoint its node is not configured with, or with an address its node does not announce
func TestSessionComesPastWhatANodeLeavesOut(t *testing.T) {
	for family, name := range []string{"IPv6", "IPv4"} {
		for fault, test := range map[string]struct{ unconfigured, unannounced []int }{
			"the first endpoint of one":    {[]int{0}, nil},
			"the first endpoint of both":   {[]int{0, 1}, nil},
			"the first address of one":     {nil, []int{0}},
			"the first address of both":    {nil, []int{0, 1}},
			"both at one and neither else": {[]int{0}, []int{0}},
		} {
			for asking := range 2 {
				t.Run(fmt.Sprintf("%s, %s, node %d asks", name, fault, asking+1), speaking(func(t *testing.T) {
					specs := nodeSpecs(2)
					for i, spec := range specs {
						specs[i].overlay = []string{nodeSpec(3 + i).overlay[family], spec.overlay[family]}
					}
					m := newDirectMesh(t, specs...)
					m.sign(m.recordsWith("2", test.unconfigured...)...)
					m.speaks(t)
					var names [2]identity.Identity
					var addresses [2]netip.Addr
					for i, n := range m.nodes {
						names[i], addresses[i] = n.id.At("0"), netip.MustParseAddr(n.overlay[0])
						if slices.Contains(test.unconfigured, i) {
							names[i] = n.id.At("2")
						}
						if slices.Contains(test.unannounced, i) {
							addresses[i] = netip.MustParseAddr(n.overlay[1])
							n.Client.speaker.SetOriginated([]babel.OriginatedRoute{hostRoute(n.overlay[1])})
						}
					}
					m.runs(t)
					for _, n := range m.nodes {
						carries := n.direct.transmit
						n.direct.transmit = func(to netip.Addr, raw []byte) error {
							if _, err := n.direct.carrier(to); err != nil {
								return err
							}
							return carries(to, raw)
						}
					}
					time.Sleep(speakersMeet)
					near, far := m.nodes[asking], m.nodes[1-asking]
					near.wants(addresses[1-asking])
					time.Sleep(sessionStarts)
					synctest.Wait()
					at, answered := paired(t, near, far)
					if at.local != names[asking] || at.peer != names[1-asking] || answered.local != at.peer || answered.peer != at.local {
						t.Errorf("the session is of %s with %s, and of %s with %s at the other end, want %s with %s", at.local, at.peer, answered.local, answered.peer, names[asking], names[1-asking])
					}
					if first := m.sent()[0]; first.from != addresses[asking] || first.to != addresses[1-asking] {
						t.Errorf("the exchange goes from %s to %s, want %s to %s", first.from, first.to, addresses[asking], addresses[1-asking])
					}
				}))
			}
		}
	}
}

// the other end answers over a host route alone, so an address counts where it has one for every source, in the order of the record
func TestExchangeComesFromAnAnnouncedAddress(t *testing.T) {
	spec := nodeSpec(1)
	spec.overlay = []string{"2001:db8::1", "198.51.100.1", "2001:db8::11", "198.51.100.11"}
	for name, test := range map[string]struct {
		routes []babel.OriginatedRoute
		want   []string
	}{
		"none":              {},
		"in a wider prefix": {routes: []babel.OriginatedRoute{{Destination: netip.MustParsePrefix("2001:db8::/120")}, {Destination: netip.MustParsePrefix("198.51.100.0/28")}}},
		"for one source": {routes: []babel.OriginatedRoute{
			{Destination: netip.MustParsePrefix("2001:db8::1/128"), Source: netip.MustParsePrefix("2001:db8::2/128")},
			{Destination: netip.MustParsePrefix("198.51.100.1/32"), Source: netip.MustParsePrefix("198.51.100.2/32")}}},
		"an address the record does not give it": {routes: []babel.OriginatedRoute{hostRoute("2001:db8::9")}},
		"the later ones":                         {routes: []babel.OriginatedRoute{hostRoute("198.51.100.11"), hostRoute("2001:db8::11")}, want: spec.overlay[2:]},
		"each":                                   {routes: []babel.OriginatedRoute{hostRoute("198.51.100.11"), hostRoute("2001:db8::11"), hostRoute("198.51.100.1"), hostRoute("2001:db8::1")}, want: spec.overlay},
	} {
		t.Run(name, func(t *testing.T) {
			n := newDirectMesh(t, spec).nodes[0]
			n.direct.speaker = babelSpeaker{n.Client.speaker}
			// an address this node holds and does not announce is its own to the speaker too
			n.originates(n.overlay...)
			n.Client.speaker.SetOriginated(test.routes)
			var got []string
			for _, address := range n.direct.announced(n.index()) {
				got = append(got, address.String())
			}
			if !slices.Equal(got, test.want) {
				t.Errorf("an exchange can come from %q, want %q", got, test.want)
			}
		})
	}
}

// what answers was built ahead of the record in force, and goes by that one's endpoints of this node
func TestAnsweringEndGoesByTheRecordInForce(t *testing.T) {
	for family, name := range []string{"IPv6", "IPv4"} {
		t.Run(name+", a session", bubble.Run(func(t *testing.T) {
			m := newDirectMesh(t, nodeSpecs(2)...)
			near, far := m.nodes[0], m.nodes[1]
			m.runs(t)
			m.sign(m.recordsWith("2", 1)...)
			near.wants(netip.MustParseAddr(far.overlay[family]))
			if at, answered := paired(t, near, far); at.peer != far.id.At("2") || answered.local != at.peer {
				t.Errorf("the session is with %s, and of %s at the other end, want %s", at.peer, answered.local, far.id.At("2"))
			}
		}))
		for _, test := range []struct {
			name string
			// as is the node that asks from the address of the first one, and asked the endpoint it names
			as     int
			asked  func(m *directMesh) identity.Identity
			proves bool
			// unnamed has the request go without an IDr, and alone has the record list that endpoint and no other
			unnamed, alone bool
		}{
			{name: "an endpoint the record lists now", asked: func(m *directMesh) identity.Identity { return m.nodes[1].id.At("3") }, proves: true},
			{name: "a configured one", asked: func(m *directMesh) identity.Identity { return m.nodes[1].id.At("0") }, proves: true},
			{name: "one the record listed before", asked: func(m *directMesh) identity.Identity { return m.nodes[1].id.At("2") }},
			{name: "one of another node", asked: func(m *directMesh) identity.Identity { return m.nodes[2].id.At("0") }},
			{name: "one it lists, asked as another node", as: 2, asked: func(m *directMesh) identity.Identity { return m.nodes[1].id.At("3") }},
			{name: "one of several, which no IDr names", asked: func(m *directMesh) identity.Identity { return m.nodes[1].id.At("3") }, unnamed: true},
			{name: "the only one, which no IDr names", asked: func(m *directMesh) identity.Identity { return m.nodes[1].id.At("3") }, proves: true, unnamed: true, alone: true},
		} {
			t.Run(name+", "+test.name, bubble.Run(func(t *testing.T) {
				m := newDirectMesh(t, nodeSpecs(3)...)
				near, far, as := m.nodes[0], m.nodes[1], m.nodes[test.as]
				m.sign(m.recordsWith("2", 1)...)
				m.runs(t)
				records := m.recordsWith("3", 1)
				if test.alone {
					records[1].Endpoints = records[1].Endpoints[:1]
				}
				m.sign(records...)
				asked, aliases := test.asked(m), ike.Aliases{}
				if test.unnamed {
					// an initiator that has two names for an endpoint asks for neither
					aliases.Remote.FQDN = map[string]identity.Identity{"one.example.net": asked, "two.example.net": asked}
				}
				hub := []*transport.OverlayHub{near.direct.ipv6, near.direct.ipv4}[family]
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				sess, err := ike.InitiateContext(ctx, ike.PeerConfig{Hub: hub.Hub, LinkExchange: true,
					Pair:  transport.Pair{Local: netip.MustParseAddr(near.overlay[family]), Remote: netip.AddrPortFrom(netip.MustParseAddr(far.overlay[family]), transport.OverlayPort)},
					Local: as.id.At("0"), LocalPrivateKeys: as.keys, Remote: asked, RemotePublicKeys: ownKeys(near.index(), far.id), Aliases: aliases})
				if err == nil {
					defer discard(sess)
				}
				if (err == nil) != test.proves {
					t.Errorf("the exchange ended with %v, want it proved: %t", err, test.proves)
				}
				if !slices.ContainsFunc(m.sent(), func(message exchangeMessage) bool {
					return message.by == far && message.answer && message.kind == ike.IKE_AUTH
				}) {
					t.Error("the request drew no answer to its proof")
				}
			}))
		}
	}
}

// a document that comes once the answering end has read its endpoints and ahead of its signature forbids that signature where it takes a key or an address from either node
// one that renames an endpoint alone takes nothing from the two, and ends no session either
func TestRecordThatComesAheadOfTheSignature(t *testing.T) {
	for family, name := range []string{"IPv6", "IPv4"} {
		for changed, test := range map[string]struct {
			change func(t *testing.T, m *directMesh, records []trustdoc.Node) []trustdoc.Node
			signs  bool
		}{
			"nothing": {func(_ *testing.T, _ *directMesh, records []trustdoc.Node) []trustdoc.Node { return records }, true},
			"the endpoint asked for": {func(_ *testing.T, _ *directMesh, records []trustdoc.Node) []trustdoc.Node {
				records[1].Endpoints = records[1].Endpoints[1:]
				return records
			}, true},
			"the key of this end": {func(t *testing.T, m *directMesh, records []trustdoc.Node) []trustdoc.Node {
				return append(records, signedRecord(t, directThird, m.nodes[1].keys, nil))
			}, false},
			"the key of the other end": {func(t *testing.T, m *directMesh, records []trustdoc.Node) []trustdoc.Node {
				return append(records, signedRecord(t, directThird, m.nodes[0].keys, nil))
			}, false},
			"the address of this end": {func(_ *testing.T, _ *directMesh, records []trustdoc.Node) []trustdoc.Node {
				records[1].Addresses, records[2].Addresses = nil, records[1].Addresses
				return records
			}, false},
			"the address of the other end": {func(_ *testing.T, _ *directMesh, records []trustdoc.Node) []trustdoc.Node {
				records[0].Addresses, records[2].Addresses = nil, records[0].Addresses
				return records
			}, false},
			"the other node": {func(_ *testing.T, _ *directMesh, records []trustdoc.Node) []trustdoc.Node { return records[1:] }, false},
		} {
			t.Run(name+", "+changed, bubble.Run(func(t *testing.T) {
				m := newDirectMesh(t, nodeSpecs(2)...)
				near, far := m.nodes[0], m.nodes[1]
				for _, n := range m.nodes {
					n.direct.transmit = func(_ netip.Addr, raw []byte) error { m.carry([][]byte{raw}); return nil }
				}
				m.sign(m.recordsWith("2", 1)...)
				next := signedIndex(t, test.change(t, m, m.recordsWith("2", 1))...)
				hub := []*transport.OverlayHub{far.direct.ipv6, far.direct.ipv4}[family]
				cfg := far.direct.answering(hub.Hub, []ike.Family{ike.IPv6, ike.IPv4}[family])
				cfg.LinkExchange = true
				cfg.KeyExchange = func(from, to netip.Addr, end context.CancelFunc) *ike.HalfOpen {
					return far.direct.exchanges(t.Context(), from, to, end)
				}
				var comes, came atomic.Bool
				local := cfg.Local
				cfg.Local = func() map[identity.Identity]ike.Family {
					ours := local()
					if comes.Load() && came.CompareAndSwap(false, true) {
						far.serves(next)
					}
					return ours
				}
				responder, err := ike.NewResponder(cfg)
				if err != nil {
					t.Fatal(err)
				}
				comes.Store(true)
				ctx, cancel := context.WithCancel(t.Context())
				done := make(chan struct{})
				go func() { defer close(done); _ = responder.Serve(ctx, nil) }()
				defer func() { cancel(); <-done; far.direct.working.Wait() }()
				synctest.Wait()
				asking, over := context.WithTimeout(t.Context(), 5*time.Second)
				defer over()
				sess, err := near.asks(asking, netip.MustParseAddr(near.overlay[family]), netip.MustParseAddr(far.overlay[family]), far.id.At("2"))
				if err == nil {
					defer discard(sess)
				}
				if !came.Load() || (err == nil) != test.signs {
					t.Errorf("the document came: %t, and the exchange ended with %v, want it signed: %t", came.Load(), err, test.signs)
				}
			}))
		}
	}
}

// an endpoint that link.endpoints leaves out leads past no check of the record, the lists or the interfaces, each of which the same attempt passes where nothing is against it
func TestEndpointLeftOutPassesEveryCheck(t *testing.T) {
	for family, name := range []string{"IPv6", "IPv4"} {
		for check, test := range map[string]struct {
			change func(t *testing.T, m *directMesh, near, far *directNode)
			// asked is whether the other node is asked, and refused whether a request on the link counts as refused
			asked, refused, held bool
		}{
			"nothing against it": {change: func(*testing.T, *directMesh, *directNode, *directNode) {}, asked: true, held: true},
			"a key of the end that is asked in another record": {change: func(t *testing.T, m *directMesh, _, far *directNode) {
				far.serves(signedIndex(t, append(m.recordsWith("2", 0, 1), signedRecord(t, directThird, far.keys, nil))...))
			}, asked: true},
			"a port the record of the end that asks does not sign": {change: func(t *testing.T, m *directMesh, _, far *directNode) {
				records := m.recordsWith("2", 0, 1)
				for i := range records[0].Endpoints {
					records[0].Endpoints[i].Port++
				}
				far.serves(signedIndex(t, records...))
			}, asked: true},
			"every interface excluded at the end that asks":     {change: func(_ *testing.T, _ *directMesh, near, _ *directNode) { near.excludes("exchange", "lan") }},
			"every interface excluded at the end that is asked": {change: func(_ *testing.T, _ *directMesh, _, far *directNode) { far.excludes("exchange", "lan") }, asked: true},
			"a request that comes in on an excluded interface": {change: func(_ *testing.T, m *directMesh, _, far *directNode) {
				far.excludes("exchange")
				m.link.Arrive(far.hub, exchangeIndex)
			}, asked: true, refused: true},
		} {
			t.Run(name+", "+check, bubble.Run(func(t *testing.T) {
				m := newDirectMesh(t, nodeSpecs(2)...)
				near, far := m.nodes[0], m.nodes[1]
				sharesTwoLinks(m, family)
				m.sign(m.recordsWith("2", 0, 1)...)
				test.change(t, m, near, far)
				m.runs(t)
				near.wants(netip.MustParseAddr(far.overlay[family]))
				after(time.Now(), 22*time.Second)
				if held := [2]bool{near.directWith(far.id) != nil, far.directWith(near.id) != nil}; held != [2]bool{test.held, test.held} {
					t.Errorf("the two ends hold a session: %v, want %t", held, test.held)
				}
				if asked := len(m.sent()) != 0; asked != test.asked {
					t.Errorf("the other node was asked: %t, want %t", asked, test.asked)
				}
				if refused := far.hub.Refusals()[slices.Index(transport.RefusalCauses[:], "interface")] != 0; refused != test.refused {
					t.Errorf("a request on the link counts as refused for its interface: %t, want %t", refused, test.refused)
				}
				near.left(t)
				far.left(t)
			}))
		}
	}
}
