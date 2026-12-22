// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"net/netip"
	"slices"
	"sync"
	"testing"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/packet"
	"ranet3.com/pkgs/ranet3/transport"
)

// mesh is two nodes of a mesh and what the far one sent
type mesh struct {
	t         testing.TB
	near, far *transport.OverlayHub

	mu   sync.Mutex
	sent []crossing
}

// crossing is one IKE message in the mesh, whose size counts its IP and UDP headers
type crossing struct {
	from, to netip.Addr
	exchange ExchangeType
	size     int
}

// newMesh joins a node that holds the addresses near to one that holds far
func newMesh(t testing.TB, near, far []netip.Addr) *mesh {
	t.Helper()
	m := &mesh{t: t}
	m.near = transport.NewOverlayHub(transport.Overlay{
		Own: func(a netip.Addr) bool { return slices.Contains(near, a) },
		Send: func(_ netip.Addr, raw []byte) error {
			if !m.far.Deliver(raw) {
				t.Error("the far node left a packet to its tun")
			}
			return nil
		},
	})
	t.Cleanup(func() { _ = m.near.Close() })
	m.far = transport.NewOverlayHub(transport.Overlay{
		Own: func(a netip.Addr) bool { return slices.Contains(far, a) },
		Send: func(_ netip.Addr, raw []byte) error {
			from, to, version := packet.Addrs(raw)
			header := map[byte]int{4: 20, 6: 40}[version] + 8 + NonESPMarkerLen
			m.mu.Lock()
			m.sent = append(m.sent, crossing{from: from, to: to, exchange: ExchangeType(raw[header+18]), size: len(raw)})
			m.mu.Unlock()
			if !m.near.Deliver(raw) {
				t.Error("the near node left a packet to its tun")
			}
			return nil
		},
	})
	t.Cleanup(func() { _ = m.far.Close() })
	m.far.Listen()
	return m
}

// mux opens a mux of the near node that sends from one address to another
func (m *mesh) mux(from, to netip.Addr) *transport.Mux {
	m.t.Helper()
	mux, err := m.near.NewMuxFrom(transport.Pair{Local: from, Remote: netip.AddrPortFrom(to, transport.OverlayPort)})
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

// established is a setup of the scripted initiator with a responder at the far node, from one address to another, and the session it led to
func (m *mesh) established(t *testing.T, from, to netip.Addr, events Recorder) (*scripted, *Session) {
	t.Helper()
	h := newConfiguredResponderHarness(t, map[identity.Identity]Family{identity.MustParse("testorg/server:1"): IPv4}, nil,
		func(cfg *ResponderConfig) { cfg.Hub = m.far.Hub }, events)
	s, refused := openScriptedOn(t, h, m.mux(from, to), ikeOffer(), nil, false)
	if s == nil {
		t.Fatalf("the responder refused the offer with notify %d", refused)
	}
	s.authenticate(1, 1)
	return s, s.accepted(1, 0)
}
