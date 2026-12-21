// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package transport

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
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

// Tag says how an IKE message from an expected source reads to the owner of the expectation
type Tag int

const (
	// TagNone is a message without a tag, which belongs to no Expected
	TagNone Tag = iota
	TagInvalid
	TagValid
)

// Expected takes the IKE messages no mux claimed that come from one pair's remote address to its local one and carry a valid tag
type Expected struct {
	hub      *Hub
	endpoint Endpoint
	read     func(raw []byte) Tag
	queue    chan Unclaimed
	closed   atomic.Bool
}

// Expect takes such messages from p until Close, whether or not the hub listens
// a message from there whose tag is invalid goes to nobody, and one without a tag goes where it would without the Expected
// read runs on the receive loop, so it must not wait or keep raw, a message without its non-ESP marker
// it does not run while the queue is full, and a message from there goes where it would without the Expected then
func (h *Hub) Expect(p Pair, read func(raw []byte) Tag) (*Expected, error) {
	endpoint, err := h.keep(p)
	if err != nil {
		return nil, err
	}
	e := &Expected{hub: h, endpoint: endpoint, read: read, queue: make(chan Unclaimed, ikeQueueSize)}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed.Load() {
		return nil, ErrClosed
	}
	next := *h.tables.Load()
	next.expected = append(slices.Clone(next.expected), e)
	h.tables.Store(&next)
	return e, nil
}

// Unclaimed is the queue e's messages arrive on, each with an endpoint that keeps the pair's local address, which a mux of NewMuxTo then keeps too
// it is never closed, and Hub.Done says when to stop
func (e *Expected) Unclaimed() <-chan Unclaimed { return e.queue }

// Open sends the pair's remote address one NAT keepalive, so that a firewall of this host takes the peer's first message for an answer
// once e closed it sends nothing and answers net.ErrClosed
func (e *Expected) Open() error {
	if e.closed.Load() {
		return net.ErrClosed
	}
	return e.hub.bind.Send([][]byte{{natKeepaliveByte}}, e.endpoint)
}

// Close has the hub treat the pair's messages as it did before Expect, but for one its receive loop is reading now
// that one and those already queued stay in the queue, which its owner reads no more
func (e *Expected) Close() {
	e.closed.Store(true)
	e.hub.mu.Lock()
	defer e.hub.mu.Unlock()
	next := *e.hub.tables.Load()
	next.expected = slices.DeleteFunc(slices.Clone(next.expected), func(other *Expected) bool { return other == e })
	e.hub.tables.Store(&next)
}

// queueOf is where raw goes, an IKE message no mux claimed, with the endpoint that answers it, or a nil queue and the cause it is refused for
// two attempts may expect one source, since a member can name another's address as its own, so a tag invalid to one may be valid to the next
// a tag costs more to read than room does, so an attempt with no room leaves a message unread
// it decides nothing about the message either, since whoever filled it need not be the owner of the source, whose dial has no tag
func (t *spiTables) queueOf(raw []byte, from Endpoint) (chan Unclaimed, Endpoint, refusal) {
	queue, cause, full := t.listen, refusedUnknownIKE, false
	for _, e := range t.expected {
		if from.AddrPort() != e.endpoint.AddrPort() || from.Local() != e.endpoint.Local() {
			continue
		}
		if len(e.queue) == cap(e.queue) {
			full = true
			continue
		}
		switch e.read(raw) {
		case TagValid:
			return e.queue, e.endpoint, cause
		case TagInvalid:
			queue, cause = nil, refusedTag
		}
	}
	// a message nobody takes may have been that of the attempt that had no room for it
	if queue == nil && full {
		cause = refusedUnclaimedFull
	}
	return queue, from, cause
}
