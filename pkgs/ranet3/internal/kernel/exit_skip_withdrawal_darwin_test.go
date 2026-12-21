// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

type withdrawalSkipOffer struct {
	route Route
	err   error
}

type withdrawalSkipPlatform struct {
	*routePlatform
	r       *Reconciler
	socket  *fakeRouteSocket
	rib     []byte
	dumpErr error
	delErr  error
	offers  []withdrawalSkipOffer
}

func (p *withdrawalSkipPlatform) Routes() ([]Route, error) {
	if p.dumpErr != nil {
		return nil, p.dumpErr
	}
	return p.ownedRoutes(p.rib)
}

func (p *withdrawalSkipPlatform) DelRoute(r Route) error {
	saved := p.socket.err
	p.socket.err = p.delErr
	err := p.routePlatform.DelRoute(r)
	p.socket.err = saved
	return err
}

func (p *withdrawalSkipPlatform) AddRoute(r Route) error {
	err := p.routePlatform.AddRoute(r)
	p.offers = append(p.offers, withdrawalSkipOffer{r, err})
	return err
}

type withdrawalSkipWrite struct {
	kind int
	dst  netip.Prefix
}

func (p *withdrawalSkipPlatform) withdrawalSkipWrites(t *testing.T, want ...withdrawalSkipWrite) {
	t.Helper()
	got := p.socket.messages(t)
	p.socket.sent = nil
	if len(got) != len(want) {
		t.Fatalf("got %d writes, want %v", len(got), want)
	}
	for i, m := range got {
		dst, ok := dumpedPrefix(m)
		if !ok || dst != want[i].dst || m.Type != want[i].kind || m.Index != testIndex ||
			m.Flags&(unix.RTF_IFSCOPE|unix.RTF_REJECT) != unix.RTF_IFSCOPE {
			t.Fatalf("write %d got type %d to %v on %d with flags %#x, want scoped %v", i, m.Type, dst, m.Index, m.Flags, want[i])
		}
	}
}

func (p *withdrawalSkipPlatform) withdrawalSkipPass(t *testing.T, desired, held []Route, want ...withdrawalSkipOffer) (bool, string, error) {
	t.Helper()
	r := p.r
	tun, listed, err := r.applyAddresses()
	if err != nil || !listed {
		t.Fatalf("list tun got listed %t, error %v", listed, err)
	}
	r.tun, r.bare = tun, bareFamilies(tun)
	in := &routeInput{bare: r.bare, listed: listed}
	p.offers = nil
	evaluated, err := r.applyRoutes(desired, nil, in, nil)
	if !slices.Equal(p.offers, want) {
		t.Fatalf("offers got %#v, want %#v", p.offers, want)
	}
	for _, offer := range p.offers {
		if !errors.Is(offer.err, errRouteSkipped) || !r.refused.last[offer.route] {
			t.Fatalf("offer %s returned %v, refusals %v", offer.route, offer.err, r.refused.last)
		}
	}
	s := r.routePass
	if s.Desired != len(desired) || s.Skipped != len(want) || s.Installed != len(held) ||
		s.Added != 0 || s.Removed != 0 || len(r.installed) != len(held) {
		t.Fatalf("pass %+v installed %v, want %v held and %d skipped", s, r.installed, held, len(want))
	}
	for _, route := range held {
		if !r.installed[route] {
			t.Fatalf("missing %s from %v", route, r.installed)
		}
	}
	return evaluated, in.pending, err
}

func TestExitSkipWithdrawal(t *testing.T) {
	dst := prefix("2001:db8:10::/64")
	old := Route{Destination: dst, Source: prefix("2001:db8:1::/48"), Metric: routeMetric(dst, false)}
	next := old
	next.Source = prefix("2001:db8:1:2::/64")
	standing := old
	standing.Scoped = true
	key := routeKey{destination: dst, scoped: true}
	row := dumpEntry{index: testIndex, flags: unix.RTF_UP | unix.RTF_STATIC | unix.RTF_IFSCOPE, dst: dst, gateway: ourGateway()}
	add := withdrawalSkipWrite{unix.RTM_ADD, dst}
	del := withdrawalSkipWrite{unix.RTM_DELETE, dst}

	withdrawalSkipStart := func(t *testing.T, seed ...Route) *withdrawalSkipPlatform {
		t.Helper()
		r, _, _ := harness(t, Table{})
		plat, sock := testPlatform(t, r.table, r.rt)
		plat.addrs = func() ([]netip.Prefix, error) {
			return []netip.Prefix{prefix("2001:db8:1:2::1/128")}, nil
		}
		p := &withdrawalSkipPlatform{routePlatform: plat, r: r, socket: sock, rib: dumpRIB(t, row)}
		r.use(p)
		if _, err := plat.ownedRoutes(dumpRIB(t)); err != nil {
			t.Fatalf("read empty dump before install failed with %v", err)
		}
		for _, route := range seed {
			if err := plat.AddRoute(route); err != nil {
				t.Fatalf("install %s failed with %v", route, err)
			}
			p.withdrawalSkipWrites(t, withdrawalSkipWrite{unix.RTM_ADD, route.Destination})
		}
		return p
	}

	withdrawalSkipFailed := func(t *testing.T, p *withdrawalSkipPlatform, desired, held []Route, offers ...withdrawalSkipOffer) {
		t.Helper()
		p.delErr = unix.EBUSY
		ok, pending, err := p.withdrawalSkipPass(t, desired, held, offers...)
		target := held[0]
		want := "delete route " + target.String() + ": " + unix.EBUSY.Error()
		if !ok || !errors.Is(err, unix.EBUSY) || err.Error() != want || pending != "" {
			t.Fatalf("failed withdrawal of %s got evaluated %t, error %v, pending %q", target, ok, err, pending)
		}
		if _, ours := p.ours[p.owned(target, key)]; !ours || p.occupied[key] || p.refused[key] {
			t.Fatalf("key %v owned %t, occupied %t, refused %t", key, ours, p.occupied[key], p.refused[key])
		}
		if src := p.scoped[dst]; src != target.Source {
			t.Fatalf("after failed delete of %s got source %v", target, src)
		}
	}

	conflict := withdrawalSkipOffer{next, omitConflict}
	withdrawalSkipConflict := func(t *testing.T) *withdrawalSkipPlatform {
		t.Helper()
		p := withdrawalSkipStart(t, old)
		if err := p.AddRoute(next); err != omitEquivalent {
			t.Fatalf("offer %s before withdrawal got %T %v, want equivalent", next, err, err)
		}
		p.withdrawalSkipWrites(t)
		withdrawalSkipFailed(t, p, []Route{next}, []Route{standing}, conflict)
		p.withdrawalSkipWrites(t, del)
		return p
	}

	t.Run("owned EEXIST keeps failed withdrawal unproved", func(t *testing.T) {
		p := withdrawalSkipConflict(t)
		p.socket.err = unix.EEXIST
		if err := p.AddRoute(old); err != errRouteSkipped || p.occupied[key] || p.refused[key] {
			t.Fatalf("reoffer %s got %v, occupied %t, refused %t", old, err, p.occupied[key], p.refused[key])
		}
		p.withdrawalSkipWrites(t, add)
		_, ours := p.ours[p.owned(standing, key)]
		if err := p.AddRoute(next); err != omitConflict || !ours || p.scoped[dst] != old.Source {
			t.Fatalf("offer %s after EEXIST got %T %v, owned %t, source %v", next, err, err, ours, p.scoped[dst])
		}
		p.withdrawalSkipWrites(t)
	})

	t.Run("untracked scoped row reaches owned EEXIST", func(t *testing.T) {
		p := withdrawalSkipStart(t)
		p.socket.err = unix.EEXIST
		inherited := Route{Destination: dst, Metric: old.Metric, Scoped: true}
		withdrawalSkipFailed(t, p, []Route{next}, []Route{inherited}, withdrawalSkipOffer{next, errRouteSkipped})
		p.withdrawalSkipWrites(t, del, add)
		if src, tracked := p.scoped[dst]; tracked {
			t.Fatalf("EEXIST recorded source %v for %s", src, dst)
		}
	})

	for _, tc := range []struct {
		name string
		err  error
	}{
		{"retry succeeds", nil},
		{"retry finds route gone", unix.ESRCH},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := withdrawalSkipConflict(t)
			p.delErr = tc.err
			if err := p.DelRoute(standing); err != nil {
				t.Fatalf("retry delete %s failed with %v", standing, err)
			}
			p.withdrawalSkipWrites(t, del)
			_, tracked := p.scoped[dst]
			_, ours := p.ours[p.owned(standing, key)]
			if tracked || ours {
				t.Fatalf("after deleting %s got tracked %t, owned %t", standing, tracked, ours)
			}
		})
	}

	t.Run("fresh dump proves retained source again", func(t *testing.T) {
		p := withdrawalSkipConflict(t)
		p.dumpErr, p.offers = unix.EIO, nil
		want := []Route{old, next}
		ok, err := p.r.applyRoutes(want, nil, &routeInput{listed: true, bare: p.r.bare}, nil)
		if ok || !errors.Is(err, unix.EIO) || len(p.offers) != 0 || len(p.r.installed) != 1 || !p.r.installed[standing] {
			t.Fatalf("failed dump got evaluated %t, error %v, offers %v, held %v", ok, err, p.offers, p.r.installed)
		}
		p.withdrawalSkipWrites(t)
		p.dumpErr = nil
		ok, pending, err := p.withdrawalSkipPass(t, want, []Route{standing}, withdrawalSkipOffer{next, omitEquivalent})
		if !ok || err != nil || pending != "" {
			t.Fatalf("retaining %s got evaluated %t, error %v, pending %q", standing, ok, err, pending)
		}
		p.withdrawalSkipWrites(t)
	})

	t.Run("only failed key loses proof", func(t *testing.T) {
		other, second, foreign := old, next, next
		other.Destination = prefix("2001:db8:20::/64")
		second.Destination = other.Destination
		foreign.Destination = prefix("2001:db8:30::/64")
		p := withdrawalSkipStart(t, old, other)
		another := row
		another.dst = other.Destination
		p.rib = dumpRIB(t, row, another)
		kept := other
		kept.Scoped = true
		desired, held := []Route{next, other, second}, []Route{standing, kept}
		equivalent := withdrawalSkipOffer{second, omitEquivalent}
		withdrawalSkipFailed(t, p, desired, held, conflict, equivalent)
		p.withdrawalSkipWrites(t, del)
		p.socket.err = unix.EEXIST
		withdrawalSkipFailed(t, p, append(desired, foreign), held,
			conflict, equivalent, withdrawalSkipOffer{foreign, errRouteSkipped})
		p.withdrawalSkipWrites(t, del, withdrawalSkipWrite{unix.RTM_ADD, foreign.Destination})
	})

	plain := Route{Destination: dst, Metric: old.Metric}
	unscoped, wrongIndex, wrongGateway := row, row, row
	unscoped.flags &^= unix.RTF_IFSCOPE
	wrongIndex.index = testIndex + 1
	wrongGateway.gateway = &route.LinkAddr{Index: testIndex + 1}
	for _, tc := range []struct {
		name string
		rib  []byte
		held []Route
	}{
		{"empty dump", dumpRIB(t), nil},
		{"unscoped holder", dumpRIB(t, unscoped), []Route{plain}},
		{"wrong interface", dumpRIB(t, wrongIndex), nil},
		{"gateway on another interface", dumpRIB(t, wrongGateway), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := withdrawalSkipStart(t, old)
			p.rib = tc.rib
			p.socket.err = unix.EEXIST
			ok, pending, err := p.withdrawalSkipPass(t, append(tc.held, next), tc.held, withdrawalSkipOffer{next, errRouteSkipped})
			if !ok || err != nil || pending != "" {
				t.Fatalf("foreign EEXIST for %s got evaluated %t, error %v, pending %q", next, ok, err, pending)
			}
			p.withdrawalSkipWrites(t, add)
			_, tracked := p.scoped[dst]
			_, ours := p.ours[p.owned(standing, key)]
			if tracked || ours || !p.occupied[key] || !p.refused[key] {
				t.Fatalf("key %v tracked %t, owned %t, occupied %t, refused %t", key, tracked, ours, p.occupied[key], p.refused[key])
			}
			if got, err := p.ownedRoutes(dumpRIB(t, row)); err != nil || len(got) != 0 {
				t.Fatalf("dump after foreign refusal at %v returned %v, error %v", key, got, err)
			}
		})
	}
}
