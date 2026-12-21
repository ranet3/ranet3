// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"net/netip"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

// Darwin has one table, so a route of any program's refuses the tun's at its
// key. One at a prefix of the mesh keeps no change of exit waiting, one at the
// exit's default does, and so does another source's route of ours at that
// default whose removal failed.
func TestExitForeignKeyOnDarwin(t *testing.T) {
	for _, tc := range []struct {
		name  string
		mode  *ExitMode
		route Route
		waits bool
	}{
		{"prefix of the mesh", &ExitMode{Fallback: FallbackUplink}, Route{Destination: prefix("2001:db8:7::/48")}, false},
		{"prefix of the mesh from a source", &ExitMode{Fallback: FallbackUplink}, Route{Destination: prefix("2001:db8:7::/48"), Source: prefix("3fff:c::/64")}, false},
		{"default", &ExitMode{Fallback: FallbackUplink}, Route{Destination: prefix("::/0")}, true},
		{"default from a source", &ExitMode{Fallback: FallbackUplink}, Route{Destination: prefix("::/0"), Source: prefix("3fff:c::/64")}, true},
		{"default with no exit asked for", nil, Route{Destination: prefix("::/0")}, false},
	} {
		route := tc.route
		route.Metric = routeMetric(route.Destination, false)
		start := func(t *testing.T) (*Reconciler, *routePlatform, *fakeRouteSocket) {
			t.Helper()
			r, _, _ := harness(t, Table{}.WithMode(tc.mode), Runtime{Overlay: coverOverlay, Sessions: func() int { return 1 }})
			p, sock := testPlatform(t, r.table, r.rt)
			p.host = projectedPieceHost{}
			p.addrs = func() ([]netip.Prefix, error) { return slices.Clone(coverAddresses), nil }
			r.use(p)
			r.tun, r.fallbackClear = coverAddresses, true
			return r, p, sock
		}
		wait := func(complete bool) (bool, string) {
			if complete || !tc.waits {
				return true, ""
			}
			return false, "another route holds the key " + route.Destination.String()
		}
		pass := func(t *testing.T, r *Reconciler, free bool, fault error) {
			t.Helper()
			done, want := wait(free)
			if got := pendingSkipPass(t, r, []Route{route}, nil, done, fault); got != want {
				t.Fatalf("pass waits for %q, want %q", got, want)
			}
			if s := r.routePass; s.Desired != 1 || free != (s.Added == 1) || free != (s.Skipped == 0) {
				t.Fatalf("pass left %+v", s)
			}
		}
		t.Run(tc.name, func(t *testing.T) {
			r, p, sock := start(t)
			key := routeKey{destination: route.Destination, scoped: p.scopeRoute(route)}
			sock.err = unix.EEXIST
			for range 2 {
				pass(t, r, false, nil)
				if !p.refused[key] || !p.occupied[key] {
					t.Fatalf("refused %v, occupied %v, want another program's route at %v", p.refused, p.occupied, key)
				}
			}
			sock.err = nil
			pass(t, r, true, nil)
		})
		if !route.Source.IsValid() {
			continue
		}
		t.Run(tc.name+"/another source holds the key", func(t *testing.T) {
			r, p, sock := start(t)
			p.scoped[route.Destination] = prefix("3fff:c::/80")
			p.host = &currentPieceHost{rib: dumpRIB(t, dumpEntry{
				index: testIndex, flags: unix.RTF_UP | unix.RTF_STATIC | unix.RTF_IFSCOPE,
				dst: route.Destination, gateway: ourGateway(),
			})}
			sock.err = unix.EBUSY
			pass(t, r, false, unix.EBUSY)
			if sent := sock.messages(t); len(sent) != 1 || sent[0].Type != unix.RTM_DELETE {
				t.Fatalf("wrote %+v at a key another source holds, want its delete alone", sent)
			}
			sock.err = nil
			pass(t, r, true, nil)
		})
	}
}
