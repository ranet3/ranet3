// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package ike

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/transport"
)

// overLoopback is an attempt at the address at of the kernel's loopback, on a hub that listens for nothing, and the dial that meets it from another such hub
func overLoopback(t *testing.T, at netip.Addr, configure func(*ResponderConfig)) (attempt *Attempt, dial PeerConfig) {
	t.Helper()
	hub := func() (*transport.Hub, netip.AddrPort) {
		t.Helper()
		hub, err := transport.NewHub(0, transport.Runtime{Prepare: testPrepare()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { hub.Close() })
		return hub, netip.AddrPortFrom(at, hub.LocalAddr().(interface{ AddrPort() netip.AddrPort }).AddrPort().Port())
	}
	dialing, near := hub()
	answering, far := hub()
	family, peer := IPv4, "testorg/client:2"
	if at.Is6() {
		family, peer = IPv6, "testorg/client:3"
	}
	h, key := newResponderHarnessIn(t, map[identity.Identity]Family{identity.MustParse("testorg/server:1"): family}, nil), fixedTagKey(t, PRF_HMAC_SHA2_384)
	cfg := h.responder.cfg
	cfg.Hub = answering
	configure(&cfg)
	r, err := NewResponder(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if attempt, err = r.Attempt(transport.Pair{Local: at, Remote: near}, key); err != nil {
		t.Fatal(err)
	}
	dial = h.peerConfig()
	dial.Local, dial.Hub, dial.RemoteAddr, dial.RemotePort = identity.MustParse(peer), dialing, nil, 0
	dial.Pair, dial.Tag = transport.Pair{Local: at, Remote: far}, &key
	return attempt, dial
}

// meets serves attempt and dials it, closes the session each leads to, and returns how each ended
func meets(ctx context.Context, attempt *Attempt, dial PeerConfig) (served, dialed <-chan error) {
	ends := [2]chan error{make(chan error, 1), make(chan error, 1)}
	go func() {
		session, _, err := attempt.Serve(ctx)
		if err == nil {
			session.Mux().Close()
		}
		ends[0] <- err
	}()
	go func() {
		session, err := InitiateContext(ctx, dial)
		if err == nil {
			session.Mux().Close()
		}
		ends[1] <- err
	}()
	return ends[0], ends[1]
}

// two hubs that listen for nothing form a session over the kernel's loopback, and the octet of the answering one is out before Attempt returns
func TestAttemptMeetsItsDialOverTheSocket(t *testing.T) {
	attempt, dial := overLoopback(t, netip.MustParseAddr("127.0.0.1"), asConfigured)
	for deadline := time.Now().Add(answerBudget); dial.Hub.Keepalives() != 1; time.Sleep(recordPoll) {
		if time.Now().After(deadline) {
			t.Fatalf("the dialing end's hub took %d octets, want 1", dial.Hub.Keepalives())
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), answerBudget)
	defer cancel()
	served, dialed := meets(ctx, attempt, dial)
	if err := <-dialed; err != nil {
		t.Fatal(err)
	}
	if err := <-served; err != nil {
		t.Errorf("the attempt ended with %v", err)
	}
}

// a request that comes in on an excluded interface is counted and draws nothing, and the attempt goes on, so the dial's next copy leads to a session once the interface is excluded no more
func TestAttemptAnswersNothingOnAnExcludedInterface(t *testing.T) {
	for _, loopback := range []string{"127.0.0.1", "::1"} {
		t.Run(loopback, func(t *testing.T) {
			var excluded atomic.Bool
			var on atomic.Int64
			excluded.Store(true)
			attempt, dial := overLoopback(t, netip.MustParseAddr(loopback), func(cfg *ResponderConfig) {
				cfg.Excluded = func(index int) bool { on.Store(int64(index)); return excluded.Load() }
			})
			ctx, cancel := context.WithTimeout(t.Context(), answerBudget)
			defer cancel()
			served, dialed := meets(ctx, attempt, dial)
			cause := slices.Index(transport.RefusalCauses[:], "interface")
			for ; attempt.r.cfg.Hub.Refusals()[cause] == 0; time.Sleep(recordPoll) {
				select {
				case err := <-served:
					t.Fatalf("the attempt ended with %v, and no request counts as refused for its interface", err)
				case err := <-dialed:
					t.Fatalf("the dial ended with %v, and no request counts as refused for its interface", err)
				default:
				}
			}
			if of, err := net.InterfaceByIndex(int(on.Load())); err != nil || of.Flags&net.FlagLoopback == 0 {
				t.Errorf("the request came in on interface %d, want that of the loopback: %v", on.Load(), err)
			}
			select {
			case err := <-served:
				t.Fatalf("the attempt ended with %v at a request it was to leave unanswered", err)
			case err := <-dialed:
				t.Fatalf("the dial ended with %v at a request that was to stay unanswered", err)
			default:
			}
			excluded.Store(false)
			if err := <-dialed; err != nil {
				t.Errorf("the dial ended with %v once the interface was excluded no more", err)
			}
			if err := <-served; err != nil {
				t.Errorf("the attempt ended with %v once the interface was excluded no more", err)
			}
		})
	}
}
