// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package transport

import (
	"errors"
	"fmt"
	"net/netip"
)

// Pair is an address of this host, the index of the interface that holds it, zero to leave the interface to the route, and the peer's address and port
type Pair struct {
	Local     netip.Addr
	Interface int
	Remote    netip.AddrPort
}

// ErrSourceRefused answers a send that cannot leave from the source its endpoint keeps, since the kernel refused it or, on darwin, its interface does not hold the address
// linux sends from an address another interface took as if nothing had moved, and refuses an interface that is gone
// it says nothing about how long, as a link or a route away for a moment draws it too
// the errno stays in the text, since IKE sends a message again after some of them and such a send has no other source to try
var ErrSourceRefused = errors.New("transport: no send leaves from the source the endpoint keeps")

// pairBind is a bind that can keep an endpoint on one source
type pairBind interface {
	// keep is the endpoint of p, whose every send leaves from p's local address or answers ErrSourceRefused
	keep(p Pair) Endpoint
}

// NewMuxFrom creates a logical peer channel whose datagrams go from p's local address alone
func (h *Hub) NewMuxFrom(p Pair) (*Mux, error) {
	endpoint, err := h.keep(p)
	if err != nil {
		return nil, err
	}
	return h.newMux(endpoint, false)
}

func (h *Hub) keep(p Pair) (Endpoint, error) {
	bind, ok := h.bind.(pairBind)
	if !ok {
		return nil, fmt.Errorf("transport: keep a source: %w", errors.ErrUnsupported)
	}
	p.Local, p.Remote = p.Local.Unmap(), netip.AddrPortFrom(p.Remote.Addr().Unmap(), p.Remote.Port())
	if !p.Local.IsValid() || !p.Remote.IsValid() || p.Local.Is4() != p.Remote.Addr().Is4() {
		return nil, fmt.Errorf("transport: no datagram goes from %s to %s", p.Local, p.Remote)
	}
	return bind.keep(p), nil
}
