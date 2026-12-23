// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package ike

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/transport"
)

// two hubs that listen for nothing form a session over the kernel's loopback, and the octet of the answering one is out before Attempt returns
func TestAttemptMeetsItsDialOverTheSocket(t *testing.T) {
	at := netip.MustParseAddr("127.0.0.1")
	hub := func() (*transport.Hub, netip.AddrPort) {
		hub, err := transport.NewHub(0, transport.Runtime{Prepare: testPrepare()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { hub.Close() })
		return hub, netip.AddrPortFrom(at, hub.LocalAddr().(interface{ AddrPort() netip.AddrPort }).AddrPort().Port())
	}
	dialing, near := hub()
	answering, far := hub()
	h, key := newResponderHarness(t, nil), fixedTagKey(t, PRF_HMAC_SHA2_384)
	cfg := h.responder.cfg
	cfg.Hub = answering
	r, err := NewResponder(cfg)
	if err != nil {
		t.Fatal(err)
	}
	attempt, err := r.Attempt(transport.Pair{Local: at, Remote: near}, key)
	if err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(answerBudget); dialing.Keepalives() != 1; time.Sleep(recordPoll) {
		if time.Now().After(deadline) {
			t.Fatalf("the dialing end's hub took %d octets, want 1", dialing.Keepalives())
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), answerBudget)
	defer cancel()
	served := make(chan error, 1)
	go func() {
		session, _, err := attempt.Serve(ctx)
		if err == nil {
			session.Mux().Close()
		}
		served <- err
	}()
	dial := h.peerConfig()
	dial.Hub, dial.RemoteAddr, dial.RemotePort = dialing, nil, 0
	dial.Pair, dial.Tag = transport.Pair{Local: at, Remote: far}, &key
	session, err := InitiateContext(ctx, dial)
	if err != nil {
		t.Fatal(err)
	}
	session.Mux().Close()
	if err := <-served; err != nil {
		t.Errorf("the attempt ended with %v", err)
	}
}
