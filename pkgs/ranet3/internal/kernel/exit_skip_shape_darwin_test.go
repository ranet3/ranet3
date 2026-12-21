// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

type shapeSkipPlatform struct {
	*routePlatform
	rib          []byte
	dumpErr      error
	dumps, reads int
	adds         []Route
	results      []error
}

func (p *shapeSkipPlatform) Routes() ([]Route, error) {
	p.dumps++
	if p.dumpErr != nil {
		return nil, p.dumpErr
	}
	return p.ownedRoutes(p.rib)
}

func (p *shapeSkipPlatform) AddRoute(r Route) error {
	err := p.routePlatform.AddRoute(r)
	p.adds = append(p.adds, r)
	p.results = append(p.results, err)
	return err
}

func shapeSkipCause(t *testing.T, r Route, err error, want routeOmission) {
	t.Helper()
	got, ok := err.(routeOmission)
	if !ok || got != want || !errors.Is(err, errRouteSkipped) || err.Error() != errRouteSkipped.Error() {
		t.Fatalf("AddRoute(%v) returned %T %v, omission %d, want %d wrapping errRouteSkipped", r, err, err, got, want)
	}
}

func TestExitSkipShape(t *testing.T) {
	dst := prefix("2001:db8:1::9/128")
	local := []netip.Prefix{prefix("2001:db8:2:1::7/128")}
	standing := Route{Destination: dst, Source: prefix("2001:db8:2::/48"), Metric: routeMetric(dst, false)}
	offer := standing
	offer.Source = prefix("2001:db8:2:1::/64")
	held := standing
	held.Scoped = true
	host := dumpEntry{index: testIndex, flags: unix.RTF_UP | unix.RTF_STATIC | unix.RTF_IFSCOPE | unix.RTF_HOST,
		dst: dst, gateway: ourGateway(), hostRoute: true}
	masked := host
	masked.flags &^= unix.RTF_HOST
	masked.hostRoute = false
	reject := host
	reject.flags |= unix.RTF_REJECT
	rejected := held
	rejected.Unreachable, rejected.Metric = true, routeMetric(dst, true)
	key := routeKey{destination: dst, scoped: true}

	shapeSkipSetup := func(t *testing.T) (*shapeSkipPlatform, *fakeRouteSocket) {
		t.Helper()
		plat, sock := testPlatform(t, Table{}, Runtime{})
		p := &shapeSkipPlatform{routePlatform: plat}
		p.addrs = func() ([]netip.Prefix, error) {
			p.reads++
			return local, nil
		}
		return p, sock
	}

	for _, tc := range []struct {
		name    string
		entries []dumpEntry
		want    []Route
		cause   routeOmission
	}{
		{"host", []dumpEntry{host}, []Route{held}, omitEquivalent},
		{"full width mask", []dumpEntry{masked}, []Route{held}, omitConflict},
		{"reject against live offer", []dumpEntry{reject}, []Route{rejected}, omitConflict},
		{"duplicate host", []dumpEntry{host, host}, []Route{held, held}, omitConflict},
		{"duplicate full width mask", []dumpEntry{masked, masked}, []Route{held, held}, omitConflict},
		{"host then mask", []dumpEntry{host, masked}, []Route{held, held}, omitConflict},
		{"mask then host", []dumpEntry{masked, host}, []Route{held, held}, omitConflict},
		{"live then reject", []dumpEntry{host, reject}, []Route{held, rejected}, omitConflict},
		{"reject then live", []dumpEntry{reject, host}, []Route{rejected, held}, omitConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, sock := shapeSkipSetup(t)
			p.scoped[dst] = standing.Source
			rows, err := p.ownedRoutes(dumpRIB(t, tc.entries...))
			if err != nil || !slices.Equal(rows, tc.want) {
				t.Fatalf("decoded %v, %v, want %v", rows, err, tc.want)
			}
			if _, ok := p.ours[ownKey{routeKey: key, host: true}]; !ok {
				t.Fatalf("dump lost ownership of %v", rows[0])
			}
			shapeSkipCause(t, offer, p.AddRoute(offer), tc.cause)
			if p.scoped[dst] != standing.Source || p.reads != 1 || len(sock.sent) != 0 {
				t.Fatalf("after %v source %v, address reads %d, writes %d", offer, p.scoped[dst], p.reads, len(sock.sent))
			}
		})
	}

	for _, tc := range []struct {
		name    string
		tracked bool
	}{
		{"recorded invalid source", true},
		{"absent source record", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, sock := shapeSkipSetup(t)
			plain := rejected
			plain.Source = netip.Prefix{}
			if tc.tracked {
				p.scoped[dst] = plain.Source
			}
			rows, err := p.ownedRoutes(dumpRIB(t, reject))
			if err != nil || !slices.Equal(rows, []Route{plain}) {
				t.Fatalf("decoded %v, %v, want %v", rows, err, plain)
			}
			request := offer
			request.Unreachable, request.Metric = true, plain.Metric
			sock.err = unix.EEXIST
			err = p.AddRoute(request)
			if source, ok := p.scoped[dst]; ok != tc.tracked || source != plain.Source || p.reads != 1 {
				t.Fatalf("after %v source %v, present %v, address reads %d", request, source, ok, p.reads)
			}
			if tc.tracked {
				shapeSkipCause(t, request, err, omitEquivalent)
				if len(sock.sent) != 0 {
					t.Fatalf("recorded source led to %d writes", len(sock.sent))
				}
				return
			}
			written := sock.messages(t)
			if err != errRouteSkipped || len(sock.sent) != 1 || len(written) != 1 || p.refused[key] || p.occupied[key] {
				t.Fatalf("untracked %v returned %T %v, writes %d, messages %d, refused %v, occupied %v",
					request, err, err, len(sock.sent), len(written), p.refused[key], p.occupied[key])
			}
			m := written[0]
			flags := unix.RTF_HOST | unix.RTF_IFSCOPE | unix.RTF_REJECT
			if got, ok := dumpedPrefix(m); !ok || got != dst || m.Type != unix.RTM_ADD || m.Index != testIndex || m.Flags&flags != flags {
				t.Fatalf("wanted scoped host reject add for %v, got %+v", dst, m)
			}
		})
	}

	t.Run("failed dump then changed shape and later equivalent route", func(t *testing.T) {
		p, sock := shapeSkipSetup(t)
		p.scoped[dst] = standing.Source
		r, _, _ := harness(t, Table{})
		r.use(p)
		r.tun, r.bare = local, bareFamilies(local)
		later := host
		later.dst = prefix("2001:db8:1::a/128")
		second, next := standing, offer
		second.Destination, next.Destination = later.dst, later.dst
		p.scoped[later.dst] = second.Source
		other := second
		other.Scoped = true
		shapeSkipPass := func(row dumpEntry, cause routeOmission, adds ...Route) {
			t.Helper()
			p.rib = dumpRIB(t, row, later)
			p.adds, p.results = nil, nil
			p.dumps, p.reads = 0, 0
			input := routeInput{listed: true, bare: r.bare}
			desired := slices.Concat([]Route{standing, second}, adds)
			ok, err := r.applyRoutes(desired, nil, &input, nil)
			if err != nil || !ok || input.pending != "" {
				t.Fatalf("pass returned %v, %v, pending %q for omission %d", ok, err, input.pending, cause)
			}
			if p.dumps != 1 || p.reads != 1 || !slices.Equal(p.adds, adds) || len(sock.sent) != 0 {
				t.Fatalf("dumps %d, address reads %d, adds %v, writes %d, want only %v", p.dumps, p.reads, p.adds, len(sock.sent), adds)
			}
			shapeSkipCause(t, offer, p.results[0], cause)
			if len(adds) == 2 {
				shapeSkipCause(t, next, p.results[1], omitEquivalent)
			}
			if len(r.installed) != 2 || !r.installed[held] || !r.installed[other] {
				t.Fatalf("installed %v, want only %v and %v", r.installed, held, other)
			}
			stats := r.routePass
			if stats.Desired != len(desired) || stats.Installed != 2 || stats.Skipped != len(adds) || stats.Added != 0 || stats.Removed != 0 {
				t.Fatalf("offers %v, stats %+v", adds, stats)
			}
		}
		shapeSkipPass(host, omitEquivalent, offer)
		p.dumpErr = errors.New("route dump failed")
		input := routeInput{listed: true, bare: r.bare}
		ok, err := r.applyRoutes([]Route{standing, second, offer}, nil, &input, nil)
		if ok || !errors.Is(err, p.dumpErr) || p.dumps != 2 || p.reads != 1 || len(p.adds) != 1 || len(sock.sent) != 0 {
			t.Fatalf("failed listing returned %v, %v, dumps %d, address reads %d, adds %v, writes %d",
				ok, err, p.dumps, p.reads, p.adds, len(sock.sent))
		}
		p.dumpErr = nil
		shapeSkipPass(masked, omitConflict, offer)
		shapeSkipPass(masked, omitConflict, offer, next)
		shapeSkipPass(host, omitEquivalent, offer, next)
	})
}
