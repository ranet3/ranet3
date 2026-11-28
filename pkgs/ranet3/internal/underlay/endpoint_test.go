// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package underlay

import (
	"context"
	"net"
	"net/netip"
	"syscall"
	"testing"
)

// A canceled context also prevents a future regression from sending a lookup
// when this refusal is missing. This test opens no socket or resolver.
func TestResolveRemoteRefusesNilPrepareBeforeLiteralOrLookup(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, address := range []string{"192.0.2.7", "gateway.invalid"} {
		ip, err := ResolveRemote(ctx, "ip4", address, "1", nil, nil)
		if ip != nil || err != errUnprepared {
			t.Errorf("nil Prepare for %s: %v, %v, want only the unprepared refusal", address, ip, err)
		}
	}
}

func TestResolveRemoteLiteralNeedsNoSocketWithPrepare(t *testing.T) {
	prepare := func(string, netip.AddrPort, syscall.RawConn) error {
		t.Error("literal resolution opened a socket")
		return errUnprepared
	}
	ip, err := ResolveRemote(context.Background(), "ip4", "192.0.2.7", "1", nil, prepare)
	if err != nil || !ip.Equal(net.ParseIP("192.0.2.7")) {
		t.Fatalf("prepared literal: %v, %v", ip, err)
	}
}
