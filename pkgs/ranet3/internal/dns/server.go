// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package dns

import (
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// Server answers on the listen address of each family, from the view its
// loader gives. A family whose bind fails is retried every bindRetry until it
// binds or the server closes.
type Server struct {
	responder
	port  uint16
	emit  func(kind string, attrs ...slog.Attr)
	drops Drops
	// addresses is the address of each family bound, in listenAddresses' order
	addresses atomic.Pointer[[]netip.Addr]

	// mu serializes binds against Close
	mu        sync.Mutex
	listeners map[netip.Addr]*listener
	failing   map[netip.Addr]error
	closed    bool
	stop      chan struct{}
	stopping  sync.Once
	retrying  sync.WaitGroup
}

// NewServer binds port on each listen address and answers from view, and
// reports each family it cannot bind on emit
func NewServer(port uint16, view func() *View, emit func(kind string, attrs ...slog.Attr)) *Server {
	return newServer(port, view, emit, bindRetry)
}

func newServer(port uint16, view func() *View, emit func(kind string, attrs ...slog.Attr), retry time.Duration) *Server {
	s := &Server{port: port, emit: emit, listeners: make(map[netip.Addr]*listener), failing: make(map[netip.Addr]error), stop: make(chan struct{})}
	s.responder = responder{view: view, bound: func() []netip.Addr { return *s.addresses.Load() }}
	s.addresses.Store(new([]netip.Addr))
	s.bind()
	s.retrying.Go(func() {
		ticker := time.NewTicker(retry)
		defer ticker.Stop()
		for {
			select {
			case <-s.stop:
				return
			case <-ticker.C:
				s.bind()
			}
		}
	})
	return s
}

// bind binds each family not yet bound
func (s *Server) bind() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	for _, address := range listenAddresses {
		if s.listeners[address] != nil {
			continue
		}
		l, err := listen(netip.AddrPortFrom(address, s.port), s.respond, &s.drops)
		if err != nil {
			// one report for each run of failures
			if s.failing[address] == nil {
				s.emit("dns.listen.failed", slog.String("address", address.String()), slog.String("err", err.Error()))
			}
			s.failing[address] = err
			continue
		}
		delete(s.failing, address)
		s.listeners[address] = l
	}
	bound := make([]netip.Addr, 0, len(s.listeners))
	for _, address := range listenAddresses {
		if s.listeners[address] != nil {
			bound = append(bound, address)
		}
	}
	s.addresses.Store(&bound)
}

// Close stops every listener and the retries, and returns once nothing serves
func (s *Server) Close() {
	s.stopping.Do(func() { close(s.stop) })
	s.retrying.Wait()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	for _, l := range s.listeners {
		l.close()
	}
	s.listeners = nil
	s.addresses.Store(new([]netip.Addr))
}

// Listener is one family's state as the debug view shows it
type Listener struct {
	Address netip.Addr
	Bound   bool
	// Error is the last bind's failure where the family is not bound
	Error string
}

// Listeners is the state of each family's listener
func (s *Server) Listeners() []Listener {
	s.mu.Lock()
	defer s.mu.Unlock()
	states := make([]Listener, 0, len(listenAddresses))
	for _, address := range listenAddresses {
		state := Listener{Address: address, Bound: s.listeners[address] != nil}
		if err := s.failing[address]; err != nil {
			state.Error = err.Error()
		}
		states = append(states, state)
	}
	return states
}

// Drops counts the queries the listeners refused, by reason
func (s *Server) Drops() *Drops { return &s.drops }
