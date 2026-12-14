// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/transport"
)

// freshCookieReplies fills the limit on COOKIE answers at the test's now, and puts it back as it was at cleanup
// an earlier test may have spent it, and a bubble's clock starts before it was last filled
func freshCookieReplies(t *testing.T) {
	t.Helper()
	cookieReplies.mu.Lock()
	defer cookieReplies.mu.Unlock()
	tokens, filled, dropped, reported := cookieReplies.tokens, cookieReplies.filled, cookieReplies.dropped, cookieReplies.reported
	cookieReplies.tokens, cookieReplies.filled, cookieReplies.dropped, cookieReplies.reported = cookieReplyBurst, time.Now(), 0, time.Now().Add(-statelessHeldReport)
	t.Cleanup(func() {
		cookieReplies.mu.Lock()
		defer cookieReplies.mu.Unlock()
		cookieReplies.tokens, cookieReplies.filled, cookieReplies.dropped, cookieReplies.reported = tokens, filled, dropped, reported
	})
}

func TestCookieRepliesBoundForgedInitStream(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		hub := listenHub(t)
		freshCookieReplies(t)
		endpoint, peer := observedPeerFrom(t, hub, 1, net.IPv4(127, 0, 0, 1))
		endpoint2, peer2 := observedPeerFrom(t, hub, 2, net.IPv4(127, 0, 0, 2))
		var sent atomic.Uint64
		r := &Responder{cfg: ResponderConfig{Hub: hub, CookieAnswers: &sent}, halfOpen: cookieThreshold}
		for i := range 64 {
			request, err := DecodeMessage(smallestSAInit(t, uint64(i+1)))
			if err != nil {
				t.Fatal(err)
			}
			request.find(PayloadNonce).Body[0] = byte(i)
			target := endpoint
			if i%2 != 0 {
				target = endpoint2
			}
			if _, _, err := r.handshake(t.Context(), transport.Unclaimed{Raw: request.Encode(), Endpoint: target}); !errors.Is(err, errCookieChallenge) {
				t.Fatalf("forged INIT %d: %v", i, err)
			}
		}
		answers := peerReads(t, peer, quietPeriod)
		answers = append(answers, peerReads(t, peer2, quietPeriod)...)
		if sent.Load() != cookieReplyBurst || len(answers) != int(sent.Load()) {
			t.Fatalf("64 forged INITs from two sources drew %d COOKIE writes and %d replies, want %d", sent.Load(), len(answers), cookieReplyBurst)
		}
		cookieReplies.mu.Lock()
		droppedCount := cookieReplies.dropped
		cookieReplies.mu.Unlock()
		if droppedCount != 64-cookieReplyBurst {
			t.Fatalf("held back %d COOKIE replies, want %d", droppedCount, 64-cookieReplyBurst)
		}
		for _, raw := range answers {
			message, err := DecodeMessage(raw)
			if err != nil || !carriesNotify(message, N_COOKIE) {
				t.Fatalf("forged INIT drew a non-COOKIE reply: %v", err)
			}
		}
		first, err := DecodeMessage(answers[0])
		if err != nil {
			t.Fatal(err)
		}
		cookie, err := DecodeNotify(first.Payloads[0].Body)
		if err != nil {
			t.Fatal(err)
		}
		retry, err := DecodeMessage(smallestSAInit(t, 1))
		if err != nil {
			t.Fatal(err)
		}
		retry.find(PayloadNonce).Body[0] = 0
		retry.Payloads = append([]RawPayload{{Type: PayloadN, Body: EncodeNotify(cookie)}}, retry.Payloads...)
		required, err := r.admit(retry, retry.find(PayloadNonce).Body, 1, endpoint)
		if required || err != nil {
			t.Fatalf("valid COOKIE retry refused after budget exhaustion: required = %v, error = %v", required, err)
		}
		r.leaveHalfOpen(endpoint.AddrPort().Addr())
	})(t)
}
