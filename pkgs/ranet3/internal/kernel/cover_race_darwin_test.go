// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build darwin && !ios

package kernel

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

const raceForeignIndex = 7

// raceRIB is a darwin routing table keyed as the kernel keys one, by the
// destination and whether it is scoped, holding the interface index each
// entry leaves by. An add at a held key meets EEXIST, and a key in release is
// freed right after the first add there is refused, as another program
// withdrawing between two writes of one pass would. An unbound lookup meets
// the longest unscoped key held, as the kernel's does, and tun names the
// index of this process's routes.
type raceRIB struct {
	runningKernel
	t       *testing.T
	held    map[routeKey]int
	release map[routeKey]bool
	tun     string
}

func (k *raceRIB) WriteRoute(m *route.RouteMessage) error {
	dst, ok := addressFromRouteAddr(m.Addrs[unix.RTAX_DST])
	if !ok {
		return unix.EINVAL
	}
	mask, ok := addressFromRouteAddr(m.Addrs[unix.RTAX_NETMASK])
	if !ok {
		return unix.EINVAL
	}
	bits, ok := maskBits(mask)
	if !ok {
		return unix.EINVAL
	}
	key := routeKey{destination: netip.PrefixFrom(dst, bits).Masked(), scoped: m.Flags&unix.RTF_IFSCOPE != 0}
	switch m.Type {
	case unix.RTM_ADD:
		if _, ok := k.held[key]; ok {
			if k.release[key] {
				delete(k.held, key)
				delete(k.release, key)
			}
			return unix.EEXIST
		}
		// a message naming no interface is the rejects' shape, which takes lo0 from its gateway
		k.held[key] = cmp.Or(m.Index, testLoopback)
	case unix.RTM_DELETE:
		if _, ok := k.held[key]; !ok {
			return unix.ESRCH
		}
		delete(k.held, key)
	}
	return nil
}

func (k *raceRIB) Close() error { return nil }

func (k *raceRIB) Dump() ([]byte, error) {
	var entries []dumpEntry
	for key, index := range k.held {
		if index == testLoopback {
			entries = append(entries, rejectEntry(key.destination))
			continue
		}
		flags := unix.RTF_UP | unix.RTF_STATIC
		if key.scoped {
			flags |= unix.RTF_IFSCOPE
		}
		entries = append(entries, dumpEntry{index: index, flags: flags, dst: key.destination, gateway: &route.LinkAddr{Index: index}})
	}
	return dumpRIB(k.t, entries...), nil
}

func (k *raceRIB) Lookup(destination, mask netip.Addr) (RouteAnswer, error) {
	var matched routeKey
	found := false
	for key := range k.held {
		if !mask.IsValid() && !key.scoped && key.destination.Contains(destination) && (!found || key.destination.Bits() > matched.destination.Bits()) {
			matched, found = key, true
		}
	}
	if !found {
		return RouteAnswer{}, ErrNoDefaultRoute
	}
	answer := RouteAnswer{Index: k.held[matched], Prefix: matched.destination}
	if answer.Index == testLoopback {
		answer.Gateway, answer.Reject = loopGateway(matched.destination), true
	}
	return answer, nil
}

func (k *raceRIB) InterfaceName(index int) (string, error) {
	switch index {
	case testLoopback:
		return Loopback, nil
	case testIndex:
		return k.tun, nil
	}
	return "", errors.New("no such interface")
}

func newRaceRIB(t *testing.T, foreign netip.Prefix) *raceRIB {
	key := routeKey{destination: foreign}
	return &raceRIB{t: t, held: map[routeKey]int{key: raceForeignIndex}, release: map[routeKey]bool{key: true}}
}

// A member installed at a key another program held when an add of the same
// pass was refused there is this process's own, so the next dump reports it.
func TestDarwinMemberAtAKeyFreedAfterARefusalReadsBackAsOurs(t *testing.T) {
	plat, _ := testPlatform(t, Table{}, Runtime{})
	plat.cover(nil, bothFamilies, nil, hostTable{})
	upper := prefix("128.0.0.0/1")
	rib := newRaceRIB(t, upper)
	plat.sock, plat.host = rib, rib
	if _, err := plat.Routes(); err != nil {
		t.Fatal(err)
	}
	if err := plat.AddRoute(Route{Destination: upper}); !errors.Is(err, errRouteSkipped) {
		t.Fatalf("the real route at a key another program holds reported %v", err)
	}
	if err := plat.AddRoute(Route{Destination: upper, Cover: true}); err != nil {
		t.Fatalf("the member at the freed key reported %v", err)
	}
	if owner := rib.held[routeKey{destination: upper}]; owner != testIndex {
		t.Fatalf("the member did not take the freed key: held by %d", owner)
	}
	actual, err := plat.Routes()
	if err != nil {
		t.Fatal(err)
	}
	if len(actual) != 1 || !actual[0].Cover {
		t.Errorf("the next dump reads back %v, want the member this process installed at %s", actual, upper)
	}
}

// TestRealRouteTakesItsKeyAfterARaceWithAnotherWriter over darwin's own
// record of refused keys: from the pass after the race the real route holds
// the key beside the rest of the IPv4 cover, with nothing skipped and every
// desired route installed.
func TestDarwinRealRouteTakesItsKeyAfterARace(t *testing.T) {
	reconciler, table, _ := harness(t, Table{}.WithMode(&ExitMode{Fallback: FallbackUplink}), Runtime{Overlay: coverOverlay, Sessions: func() int { return 1 }})
	plat, _ := testPlatform(t, reconciler.Table(), Runtime{})
	plat.addrs = func() ([]netip.Prefix, error) { return coverAddresses, nil }
	upper := prefix("128.0.0.0/1")
	rib := newRaceRIB(t, upper)
	rib.tun = plat.rt.Interface
	plat.sock, plat.host, plat.loopback = rib, rib, testLoopback
	reconciler.use(plat)
	reconciler.rules = nil
	reconciler.now = func() time.Time { return start }
	table.Set(netip.Prefix{}, prefix("0.0.0.0/0"), nil)
	table.Set(netip.Prefix{}, upper, nil)
	for pass := range 4 {
		if _, err := reconciler.reconcileTurn(); err != nil {
			t.Fatalf("pass %d: %v", pass, err)
		}
		if pass == 0 {
			continue
		}
		ours := 0
		for key, index := range rib.held {
			if index == testIndex && key.destination.Addr().Is4() {
				ours++
			}
		}
		owner, held := rib.held[routeKey{destination: upper}]
		if !held || owner != testIndex || plat.covering[routeKey{destination: upper}] {
			t.Errorf("pass %d: %s held %v by %d as a member %v, want the real route of this process", pass, upper, held, owner, plat.covering[routeKey{destination: upper}])
		}
		if ours != 8 {
			t.Errorf("pass %d: %d IPv4 keys of ours, want the real route and 7 members", pass, ours)
		}
		wantAllInstalled(t, reconciler, fmt.Sprintf("pass %d", pass))
	}
}
