// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"errors"
	"net/netip"
	"slices"
	"sync"
	"testing"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/internal/packet"
	"ranet3.com/pkgs/ranet3/transport"
)

// mesh is two nodes of a mesh and what each sent
type mesh struct {
	t         testing.TB
	near, far *transport.OverlayHub

	mu sync.Mutex
	// asked holds the messages the near node sent, and sent those of the far one
	asked, sent []crossing
	// rule, which setRule sets, says what becomes of a message: it arrives for a nil error, is lost for errLost, and its send answers any other
	rule func(crossing) error
	// tap, where it is set, takes the octets of each message as rule does
	tap func(crossing, []byte)
}

// errLost has a rule of a mesh drop a message without a word
var errLost = errors.New("lost in the mesh")

// crossing is one IKE message in the mesh, whose size counts its IP and UDP headers
type crossing struct {
	from, to netip.Addr
	exchange ExchangeType
	// answer is set for a response
	answer bool
	size   int
}

// newMesh joins a node that holds the addresses near to one that holds far and listens
func newMesh(t testing.TB, near, far []netip.Addr) *mesh {
	t.Helper()
	m := newQuietMesh(t, near, far)
	m.far.Listen()
	return m
}

// newQuietMesh is newMesh with nobody listening
func newQuietMesh(t testing.TB, near, far []netip.Addr) *mesh {
	t.Helper()
	m := &mesh{t: t}
	m.near = m.node(near, &m.asked, &m.far)
	m.far = m.node(far, &m.sent, &m.near)
	return m
}

// node is a node that holds own, notes in sent what it sends and hands it to peer
func (m *mesh) node(own []netip.Addr, sent *[]crossing, peer **transport.OverlayHub) *transport.OverlayHub {
	hub := transport.NewOverlayHub(transport.Overlay{
		Own: func(a netip.Addr) bool { return slices.Contains(own, a) },
		Send: func(_ netip.Addr, raw []byte) error {
			from, to, version := packet.Addrs(raw)
			message := raw[map[byte]int{4: 20, 6: 40}[version]+8+NonESPMarkerLen:]
			c := crossing{from: from, to: to, exchange: ExchangeType(message[18]), answer: message[19]&FlagResponse != 0, size: len(raw)}
			m.mu.Lock()
			*sent = append(*sent, c)
			if m.tap != nil {
				m.tap(c, message)
			}
			var err error
			if m.rule != nil {
				err = m.rule(c)
			}
			m.mu.Unlock()
			if errors.Is(err, errLost) {
				return nil
			} else if err != nil {
				return err
			}
			if !(*peer).Deliver(raw) {
				m.t.Errorf("the node at %s left a packet to its tun", to)
			}
			return nil
		},
	})
	m.t.Cleanup(func() { _ = hub.Close() })
	return hub
}

// within runs f under the lock that rule and tap run under, so f may read or set what they use
func (m *mesh) within(f func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f()
}

func (m *mesh) setRule(rule func(crossing) error) { m.within(func() { m.rule = rule }) }

// messages are those both nodes sent so far
func (m *mesh) messages() (all []crossing) {
	m.within(func() { all = slices.Concat(m.asked, m.sent) })
	return all
}

// pairOf names one address of the near node and one of the far node
func pairOf(from, to netip.Addr) transport.Pair {
	return transport.Pair{Local: from, Remote: netip.AddrPortFrom(to, transport.OverlayPort)}
}

// mux is a mux of the near node from one address to another
func (m *mesh) mux(from, to netip.Addr) *transport.Mux {
	m.t.Helper()
	mux, err := m.near.NewMuxFrom(pairOf(from, to))
	if err != nil {
		m.t.Fatal(err)
	}
	m.t.Cleanup(func() { mux.Close() })
	return mux
}

// answered takes the messages of exchange the far node sent since the last look
func (m *mesh) answered(exchange ExchangeType) []crossing {
	m.mu.Lock()
	defer m.mu.Unlock()
	var of []crossing
	m.sent = slices.DeleteFunc(m.sent, func(c crossing) bool {
		if c.exchange == exchange {
			of = append(of, c)
		}
		return c.exchange == exchange
	})
	return of
}

// peerConfig is that of the near node's dial of h's responder at the far node, from one address to another
func (m *mesh) peerConfig(h *responderHarness, from, to netip.Addr) PeerConfig {
	cfg := h.peerConfig()
	cfg.Hub, cfg.Pair, cfg.RemoteAddr, cfg.RemotePort = m.near.Hub, pairOf(from, to), nil, 0
	return cfg
}

// established is a setup of the scripted initiator with a responder at the far node, from one address to another, and the session it led to
func (m *mesh) established(t *testing.T, from, to netip.Addr, events Recorder) (*scripted, *Session) {
	t.Helper()
	h := serveMesh(t, m, func(*ResponderConfig) {}, events)
	s, refused := openScriptedOn(t, h, m.mux(from, to), ikeOffer(), nil, false)
	if s == nil {
		t.Fatalf("the responder refused the offer with notify %d", refused)
	}
	s.authenticate(1, 1)
	return s, s.accepted(1, 0)
}

// a dial that names a pair sends each message from the pair's address, where the node holds another too, and to the peer's address and port of the pair alone
func TestDialKeepsToThePairItNames(t *testing.T) {
	for _, test := range []struct{ other, near, far, otherFar string }{
		{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"},
		{"2001:db8::1", "2001:db8::2", "2001:db8::3", "2001:db8::4"},
	} {
		t.Run(test.near, bubble.Run(func(t *testing.T) {
			near, far := netip.MustParseAddr(test.near), netip.MustParseAddr(test.far)
			m := newMesh(t, []netip.Addr{netip.MustParseAddr(test.other), near}, []netip.Addr{far, netip.MustParseAddr(test.otherFar)})
			client, server := identity.MustParse("testorg/client:2"), identity.MustParse("testorg/server:1")
			if near.Is6() {
				client = identity.MustParse("testorg/client:3")
			}
			h := newConfiguredResponderHarness(t, map[identity.Identity]Family{server: familyOf(near)}, nil, func(cfg *ResponderConfig) { cfg.Hub = m.far.Hub })
			cfg := m.peerConfig(h, near, far)
			cfg.Local = client
			session, err := InitiateContext(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer session.Mux().Close()
			defer (<-h.sessions).Mux().Close()
			if session.NAT() != NATNone {
				t.Errorf("the dial found itself %s, want no NAT", session.NAT())
			}
			m.mu.Lock()
			defer m.mu.Unlock()
			if len(m.asked) != 2 || slices.ContainsFunc(m.asked, func(c crossing) bool { return c.from != near || c.to != far }) {
				t.Errorf("the dial sent %v, want two messages from %s to %s", m.asked, near, far)
			}
		}))
	}
}
