// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"log/slog"
	"math"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/esp"
	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/transport"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// pairEnd is one of two running sessions, with the tunnel serveSession builds for it
type pairEnd struct {
	sess             *ike.Session
	tun              *tunnel
	suites           atomic.Pointer[ike.Suites]
	completed, ended atomic.Int32
	// unlisted counts the SAs the lists in force left out
	unlisted atomic.Int32

	mu     sync.Mutex
	starts []time.Time
}

func (e *pairEnd) record(_, _ identity.Identity, kind string, _ ...slog.Attr) {
	switch kind {
	case "ike.rekey.started":
		e.mu.Lock()
		defer e.mu.Unlock()
		e.starts = append(e.starts, time.Now())
	case "ike.rekey.completed":
		e.completed.Add(1)
	case "ike.suite.unlisted":
		e.unlisted.Add(1)
	}
}

// started is when each Child SA rekey or creation of this end's started
func (e *pairEnd) started() []time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.starts)
}

// load puts the lists of crypto in force
func (e *pairEnd) load(t *testing.T, crypto ike.Crypto) {
	t.Helper()
	suites, err := crypto.Suites()
	if err != nil {
		t.Fatal(err)
	}
	e.suites.Store(&suites)
}

func (e *pairEnd) lists() ike.Suites { return *e.suites.Load() }

var errInstallRefused = errors.New("the dataplane refuses the Child SA")

// refuseNext has the dataplane of e refuse the next Child SA an exchange of e's makes, once refusing has run
// e then deletes that Child SA alone, which the other end holds by then
func (e *pairEnd) refuseNext(refusing func(child esp.ChildSA)) {
	e.sess.SetChildHandler(func(child esp.ChildSA) error {
		e.sess.SetChildHandler(e.tun.install)
		refusing(child)
		return errInstallRefused
	})
}

// sessionPair is two running sessions, the first dialed to the second, over a path that delays each IKE datagram by delay
// a test hands the ESP packets over itself
// a request that waits for another holds a bubble's clock still, which only a path with no delay lets both get past
func sessionPair(t *testing.T, delay time.Duration, dials, answers ike.Crypto) (dialer, answerer *pairEnd) {
	t.Helper()
	network := transport.NewMemoryNetwork()
	hub, err := network.NewHub()
	if err != nil {
		t.Fatal(err)
	}
	peerHub, err := network.NewHub()
	if err != nil {
		t.Fatal(err)
	}
	loopback := net.IPv4(127, 0, 0, 1)
	near, err := network.ListenUDP(loopback)
	if err != nil {
		t.Fatal(err)
	}
	far, err := network.ListenUDP(loopback)
	if err != nil {
		t.Fatal(err)
	}
	var running sync.WaitGroup
	carry := func(from, to *transport.MemoryConn, destination func(source *net.UDPAddr) *net.UDPAddr) {
		running.Go(func() {
			buf := make([]byte, math.MaxUint16)
			for {
				n, source, err := from.ReadFromUDP(buf)
				if err != nil {
					return
				}
				datagram, at := slices.Clone(buf[:n]), destination(source)
				if delay == 0 {
					_, _ = to.WriteToUDP(datagram, at)
					continue
				}
				time.AfterFunc(delay, func() { _, _ = to.WriteToUDP(datagram, at) })
			}
		})
	}
	answererAt := &net.UDPAddr{IP: loopback, Port: peerHub.LocalAddr().(*net.UDPAddr).Port}
	var dialerAt atomic.Pointer[net.UDPAddr]
	carry(near, far, func(source *net.UDPAddr) *net.UDPAddr {
		dialerAt.Store(source)
		return answererAt
	})
	carry(far, near, func(*net.UDPAddr) *net.UDPAddr { return dialerAt.Load() })

	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signers := []trustdoc.DeviceSigner{testSigner(private)}
	local, remote := identity.MustParse("example/dialer:0"), identity.MustParse("example/answerer:0")
	dialer, answerer = &pairEnd{}, &pairEnd{}
	dialer.load(t, dials)
	answerer.load(t, answers)
	responder, err := ike.NewResponder(ike.ResponderConfig{Hub: peerHub, Local: map[identity.Identity]ike.Family{remote: ike.IPv4}, LocalPrivateKeys: signers,
		Trust: quietTrust{testVerifier(public)}, RekeyTiming: answers.Timing(), Suites: answerer.lists, Events: answerer.record})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		for _, end := range []*pairEnd{dialer, answerer} {
			if end.sess != nil {
				_ = end.sess.Mux().Close()
			}
		}
		_, _, _, _ = near.Close(), far.Close(), peerHub.Close(), hub.Close()
		running.Wait()
	})
	peerHub.Listen()
	accepted := make(chan *ike.Session, 1)
	running.Go(func() { _ = responder.Serve(ctx, func(s *ike.Session, _ ike.Accepted) { accepted <- s }) })
	dialer.sess, err = ike.InitiateContext(ctx, ike.PeerConfig{
		Local: local, LocalPrivateKeys: signers, Remote: remote, RemotePublicKeys: []trustdoc.DeviceVerifier{testVerifier(public)},
		RemoteAddr: loopback, RemotePort: near.LocalAddr().(*net.UDPAddr).Port, Hub: hub, RekeyTiming: dials.Timing(), Suites: dialer.lists, Events: dialer.record,
	})
	if err != nil {
		t.Fatal(err)
	}
	answerer.sess = <-accepted
	for _, end := range []*pairEnd{dialer, answerer} {
		if end.tun, err = sessionTunnel(end.sess, end.sess.Child(), esp.DefaultReplayWindow, func(error) {}); err != nil {
			t.Fatal(err)
		}
		running.Go(func() {
			_ = end.sess.Run(ctx)
			end.ended.Add(1)
		})
	}
	return dialer, answerer
}
