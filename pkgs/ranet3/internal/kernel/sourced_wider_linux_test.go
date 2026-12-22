// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"errors"
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/schema"
)

var errUnmirrored = errors.New("the test refuses the mirror")

// unmirroredPlatform fails each write of the mirror, behind which a pass takes out the standing rules it does not want.
type unmirroredPlatform struct {
	*netlinkPlatform
	fails bool
}

func (p *unmirroredPlatform) mirrorSourced(r *Reconciler, desired []Route) error {
	if p.fails {
		return errUnmirrored
	}
	return p.netlinkPlatform.mirrorSourced(r, desired)
}

// Behind the pass of a wider key that failed, and as long as the passes of the key in force fail as well, the host's packets
// to that key meet its refusal, and take no route of main shorter than it.
func TestSourcedKeyRefusesBehindTheFailedPassOfAWiderOne(t *testing.T) {
	named, wider, between := schema.MustPrefix("2001:db8:99::/64"), schema.MustPrefix("2001:db8:99::/48"), prefix("2001:db8:99::/56")
	target := named.Addr().Next()
	for _, tc := range []struct {
		name     string
		fallback Fallback
		router   netip.Addr
	}{
		{"by a router under the kill switch", FallbackNone, addr("2001:db8:1::1")},
		{"by a router", FallbackUplink, addr("2001:db8:1::1")},
		{"on a link under the kill switch", FallbackNone, netip.Addr{}},
		{"on a link", FallbackUplink, netip.Addr{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, p := nativePolicy(t, true)
			conn := p.conn.(*nlConn)
			if err := createLink(conn, "up0", "dummy"); err != nil {
				t.Fatal(err)
			}
			link, err := conn.link(0, "up0")
			if err != nil {
				t.Fatal(err)
			}
			setLinkFlags(t, conn, link.index, unix.IFF_UP)
			writeBatchAddress(t, conn, link.index, prefix("2001:db8:1::2/64"))
			writeBatchRoute(t, conn, unix.RT_TABLE_MAIN, between, batchHop{index: link.index, gateway: tc.router})
			fault := &unmirroredPlatform{netlinkPlatform: p}
			r.use(fault)
			pass := func(when string, to schema.Prefix, want error) {
				t.Helper()
				r.table = r.table.WithMode(&ExitMode{Fallback: tc.fallback})
				r.table.Sourced = &Sourced{To: []schema.Prefix{to}, ID: 201}
				p.retable(r.table)
				if _, err := r.reconcileTurn(); !errors.Is(err, want) {
					t.Fatalf("%s the pass returned %v, want %v", when, err, want)
				}
			}
			refused := func(when string) {
				t.Helper()
				if stands, err := p.holdsFallback(); err != nil || stands != (tc.fallback == FallbackNone) {
					t.Fatalf("%s the kill switch stands %t (%v)", when, stands, err)
				}
				if route, err := RouteGet(netip.Addr{}, target, ""); !errors.Is(err, unix.ENETUNREACH) {
					t.Errorf("%s the host's lookup of %s gives %+v (%v), want %v", when, target, route, err, unix.ENETUNREACH)
				}
				if err := sendsTo(t, target); !errors.Is(err, unix.ENETUNREACH) {
					t.Errorf("%s the host's send to %s gives %v, want %v", when, target, err, unix.ENETUNREACH)
				}
			}
			pass("at first", named, nil)
			refused("at first")
			fault.fails = true
			pass("with the wider key", wider, errUnmirrored)
			for range 2 {
				pass("with the key back", named, errUnmirrored)
				refused("with the key back")
			}
			fault.fails = false
			pass("with the mirror written again", named, nil)
			refused("with the mirror written again")
		})
	}
}

// sendsTo sends one datagram of the host to target.
func sendsTo(t *testing.T, target netip.Addr) error {
	t.Helper()
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	return unix.Sendto(fd, []byte("probe"), 0, &unix.SockaddrInet6{Port: 33434, Addr: target.As16()})
}

// From its standing rules on until the retirement a narrower key refuses what the wider one before it named besides. A
// destination that holds none of the key's keeps its lookup of main until then.
func TestSourcedNarrowerKeyRefusesTheRestOfTheWiderOneUntilTheRetirement(t *testing.T) {
	lab := openSourcedPMTULab(t)
	rest, apart := addr("2001:db8:ffff:1::1"), addr("2001:db8:eeee::1")
	for _, to := range []netip.Prefix{prefix("2001:db8:ffff::/56"), prefix("2001:db8:eeee::/56")} {
		writeBatchRoute(t, lab.conn, unix.RT_TABLE_MAIN, to, batchHop{index: lab.index["up0"], gateway: lab.router})
	}
	r := &Reconciler{table: Table{Proto: 99}, rt: Runtime{Interface: "mesh0"}}
	stand := func(to ...string) {
		t.Helper()
		r.table.Sourced = &Sourced{}
		for _, destination := range to {
			r.table.Sourced.To = append(r.table.Sourced.To, schema.MustPrefix(destination))
		}
		if err := lab.p.standSourced(r, passNetwork{}); err != nil {
			t.Fatal(err)
		}
	}
	finds := func(when string, target netip.Addr, want bool) {
		t.Helper()
		route, err := RouteGet(netip.Addr{}, target, "")
		if found := err == nil && route.Table == unix.RT_TABLE_MAIN; found != want || !found && !errors.Is(err, unix.ENETUNREACH) {
			t.Errorf("%s the host's lookup of %s gives %+v (%v), want main's route %t", when, target, route, err, want)
		}
	}
	stand("2001:db8:ffff::/48", "2001:db8:eeee::/48")
	finds("under the wider key", rest, true)
	finds("under the wider key", apart, true)
	stand("2001:db8:ffff::/64")
	finds("ahead of the retirement", rest, false)
	finds("ahead of the retirement", apart, true)
	if kept, err := lab.p.retireSourcedStanding(r); err != nil || kept {
		t.Fatalf("the retirement says a guard keeps refusals %t, and failed with %v", kept, err)
	}
	finds("behind the retirement", rest, true)
	finds("behind the retirement", apart, true)
}
