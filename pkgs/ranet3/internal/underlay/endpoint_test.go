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
	if errUnprepared.Error() != "trust: no Prepare to keep the resolver's sockets out of the mesh" {
		t.Fatalf("outdated nil-Prepare diagnostic: %v", errUnprepared)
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

func TestResolveRemoteMisdeclaredLiteralNamesTrust(t *testing.T) {
	prepare := func(string, netip.AddrPort, syscall.RawConn) error {
		t.Error("misdeclared literal opened a socket")
		return errUnprepared
	}
	ip, err := ResolveRemote(context.Background(), "ip6", "192.0.2.7", "1", nil, prepare)
	if ip != nil || err == nil || err.Error() != "trust: endpoint 1 address 192.0.2.7 does not match declared family ip6" {
		t.Fatalf("misdeclared signed endpoint: %v, %v", ip, err)
	}
}
