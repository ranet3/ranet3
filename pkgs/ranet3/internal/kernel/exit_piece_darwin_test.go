// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"
)

func heldPieceDump(t *testing.T, p *routePlatform, rib []byte, want int) []Route {
	t.Helper()
	routes, err := p.ownedRoutes(rib)
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) != want {
		t.Fatalf("dump returned %v, want %d routes", routes, want)
	}
	return routes
}

func TestExitPieceHeld(t *testing.T) {
	parent := prefix("2001:db8:1::/48")
	parts := halves(parent)
	piece := Route{Destination: parts[0], Cover: true}
	reject := Route{Destination: piece.Destination, Unreachable: true}
	row := dumpEntry{index: testIndex, flags: unix.RTF_UP | unix.RTF_IFSCOPE, dst: piece.Destination, gateway: ourGateway()}
	heldPiecePlatform := func(t *testing.T) (*routePlatform, *fakeRouteSocket) {
		t.Helper()
		p, sock := testPlatform(t, Table{}, Runtime{})
		p.host = nil
		p.hosts = hostTable{
			mesh:   testIndex,
			routes: []hostRoute{{destination: parent, index: testIndex + 1}},
		}
		return p, sock
	}

	t.Run("withdrawal", func(t *testing.T) {
		p, sock := heldPiecePlatform(t)
		reads := 0
		p.addrs = func() ([]netip.Prefix, error) {
			reads++
			return []netip.Prefix{prefix("2001:db8:2::1/128")}, nil
		}
		holder := Route{Destination: piece.Destination, Source: prefix("2001:db8:2::/64")}
		if err := p.AddRoute(holder); err != nil {
			t.Fatal(err)
		}
		if !p.holdsPiece(piece) {
			t.Fatal("a scoped install for another source did not cover the piece")
		}
		if p.holdsPiece(reject) {
			t.Fatal("a live route counted as a reject")
		}
		if p.holdsPiece(Route{Destination: parent, Cover: true}) || p.holdsPiece(Route{Destination: parts[1], Cover: true}) {
			t.Fatal("the piece counted for its parent or sibling")
		}

		standing := heldPieceDump(t, p, dumpRIB(t, row), 1)[0]
		if !p.holdsPiece(piece) {
			t.Fatal("the dump lost the scoped holder")
		}
		sock.err = unix.EBUSY
		if err := p.DelRoute(standing); !errors.Is(err, unix.EBUSY) {
			t.Fatalf("withdrawal returned %v, want EBUSY", err)
		}
		if p.holdsPiece(piece) {
			t.Fatal("a failed withdrawal left the holder confirmed")
		}
		sock.err = nil
		standing = heldPieceDump(t, p, dumpRIB(t, row), 1)[0]
		if !p.holdsPiece(piece) {
			t.Fatal("a fresh dump did not confirm the holder again")
		}
		if err := p.DelRoute(standing); err != nil {
			t.Fatal(err)
		}
		if p.holdsPiece(piece) {
			t.Fatal("the withdrawn route still counted")
		}
		if reads != 1 || len(sock.sent) != 3 {
			t.Fatalf("got %d address reads and %d writes, want 1 and 3", reads, len(sock.sent))
		}
	})

	t.Run("conflicting flags", func(t *testing.T) {
		p, _ := heldPiecePlatform(t)
		if err := p.AddRoute(reject); err != nil {
			t.Fatal(err)
		}
		if !p.holdsPiece(reject) || p.holdsPiece(piece) {
			t.Fatal("a scoped reject must count only for a reject")
		}
		rejected := row
		rejected.flags |= unix.RTF_REJECT
		heldPieceDump(t, p, dumpRIB(t, row, rejected), 2)
		if p.holdsPiece(reject) || p.holdsPiece(piece) {
			t.Fatal("conflicting rows confirmed a holder")
		}
	})

	t.Run("scope record", func(t *testing.T) {
		p, _ := heldPiecePlatform(t)
		if err := p.AddRoute(piece); err != nil {
			t.Fatal(err)
		}
		if !p.holdsPiece(piece) {
			t.Fatal("a scoped route with no source did not count")
		}
		heldPieceDump(t, p, dumpRIB(t), 0)
		if p.holdsPiece(piece) {
			t.Fatal("the holder survived an empty dump")
		}
		heldPieceDump(t, p, dumpRIB(t, row), 1)
		if p.holdsPiece(piece) {
			t.Fatal("an untracked scoped row counted as a holder")
		}
	})

	t.Run("host shape", func(t *testing.T) {
		p, _ := heldPiecePlatform(t)
		host := Route{Destination: prefix("2001:db8:1::1/128"), Cover: true}
		if err := p.AddRoute(host); err != nil {
			t.Fatal(err)
		}
		if !p.holdsPiece(host) {
			t.Fatal("the installed host route did not count")
		}
		masked := row
		masked.dst = host.Destination
		heldPieceDump(t, p, dumpRIB(t, masked), 1)
		if p.holdsPiece(host) {
			t.Fatal("a full-length mask counted as a host route")
		}
		hostRow := masked
		hostRow.flags |= unix.RTF_HOST
		hostRow.hostRoute = true
		heldPieceDump(t, p, dumpRIB(t, hostRow), 1)
		if !p.holdsPiece(host) {
			t.Fatal("the host row did not confirm the route")
		}
	})
}
