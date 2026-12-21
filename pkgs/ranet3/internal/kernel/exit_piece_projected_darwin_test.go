// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"net/netip"
	"slices"
	"testing"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/schema"
)

type projectedPieceHost struct{ Host }

func (projectedPieceHost) Dump() ([]byte, error) { return nil, nil }

type projectedPieceOffer struct {
	route  Route
	err    error
	writes int
}

type projectedPiecePlatform struct {
	*routePlatform
	socket *fakeRouteSocket
	offers []projectedPieceOffer
}

func (p *projectedPiecePlatform) AddRoute(r Route) error {
	before := len(p.socket.sent)
	err := p.routePlatform.AddRoute(r)
	p.offers = append(p.offers, projectedPieceOffer{r, err, len(p.socket.sent) - before})
	return err
}

func projectedPieceStep(t *testing.T, r *Reconciler, desired []Route) {
	t.Helper()
	held, err := r.plat.Addrs()
	if err != nil {
		t.Fatal(err)
	}
	r.tun = held
	snapshot := r.src.Snapshot()
	view, status := r.exitPass(held, snapshot, passNetwork{})
	if r.table.Mode() != nil || view.on || status != nil || len(snapshot) != len(desired) {
		t.Fatalf("want mode off and %d defaults, got %+v and %v", len(desired), status, snapshot)
	}
	destinations := make(map[netip.Prefix]netip.Prefix)
	for _, entry := range snapshot {
		if !schema.CapturesTheMachine(entry.Destination, r.rt.Overlay) || r.leavesOut(entry.Source, entry.Destination) {
			t.Fatalf("ineligible default %v", entry)
		}
		destinations[entry.Source] = entry.Destination
	}
	for _, want := range desired {
		if destinations[want.Source] != want.Destination || !platformWrites(want, held, nil) {
			t.Fatalf("want %v eligible with snapshot %v and addresses %v", want, snapshot, held)
		}
	}
	input := &routeInput{listed: true}
	done, err := r.applyRoutes(desired, nil, input, nil)
	if !done || err != nil || input.pending != "" {
		t.Fatalf("applyRoutes returned (%t, %v), pending %q, want (true, nil) and none", done, err, input.pending)
	}
}

func TestExitPieceProjected(t *testing.T) {
	dst := prefix("::/0")
	plain := Route{Destination: dst, Metric: defaultIPv6Metric}
	local := plain
	local.Source = prefix("3fff:c::/64")

	for _, tc := range []struct {
		name          string
		first, second Route
	}{
		{"ModeOffRefusedPlainDefaultFirst", plain, local},
		{"ModeOffRefusedLocalDefaultFirst", local, plain},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, table, _ := harness(t, Table{}, Runtime{Overlay: coverOverlay, Sessions: func() int { return 1 }})
			p, sock := testPlatform(t, r.table, r.rt)
			p.host = projectedPieceHost{}
			p.addrs = func() ([]netip.Prefix, error) { return slices.Clone(coverAddresses), nil }
			k := &projectedPiecePlatform{routePlatform: p, socket: sock}
			r.use(k)

			table.Set(tc.first.Source, dst, nil)
			sock.err = unix.EEXIST
			projectedPieceStep(t, r, []Route{tc.first})
			if len(k.offers) != 1 || k.offers[0].route.Source != tc.first.Source || k.offers[0].err != errRouteSkipped ||
				k.offers[0].writes != 1 || !r.refused.last[k.offers[0].route] || len(r.installed) != 0 {
				t.Fatalf("want one refused default, got %v and installed %v", k.offers, r.installed)
			}
			prior := k.offers[0].route
			sock.err, sock.sent, k.offers = nil, nil, nil

			table.Set(tc.second.Source, dst, nil)
			projectedPieceStep(t, r, []Route{plain, local})
			if len(k.offers) != 2 || k.offers[0] != (projectedPieceOffer{prior, nil, 1}) ||
				k.offers[1].route.Source != tc.second.Source || k.offers[1].err != omitEquivalent || k.offers[1].writes != 0 {
				t.Fatalf("want %v written before %v skipped as equivalent, got %v", tc.first, tc.second, k.offers)
			}
			for _, offer := range k.offers {
				offered := offer.route
				if offered.Destination != dst || offered.Cover || offered.Unreachable || !p.scopeRoute(offered) {
					t.Fatalf("want writable scoped default, got %+v", offered)
				}
			}
			if assigned, sampled := p.sampledAddrs(); !sampled || !slices.Equal(assigned, r.tun) ||
				!r.holdsTun(local.Source) || r.ownsAddressIn(local.Source) {
				t.Fatalf("want unmanaged local source %v, listed %v, requested %v, sampled %v",
					local.Source, r.tun, r.addresses, assigned)
			}
			key := p.owned(prior, routeKey{destination: dst, scoped: true})
			if entry := p.ours[key]; !entry.confirmed || entry.unreachable {
				t.Fatalf("want confirmed live scoped default, got %+v", entry)
			}
			if source, ok := p.scoped[dst]; !ok || source != tc.first.Source || len(r.installed) != 1 || !r.installed[prior] ||
				!r.refused.last[k.offers[1].route] || r.refused.last[prior] {
				t.Fatalf("scoped %v, installed %v, refused %v", p.scoped, r.installed, r.refused.last)
			}
			if s := r.routePass; s.Desired != 2 || s.Added != 1 || s.Installed != 1 || s.Skipped != 1 || s.Removed != 0 ||
				len(p.covered) != 0 || len(s.Members) != 0 {
				t.Fatalf("want two defaults, one added and one skipped, got %+v", s)
			}
			messages := sock.messages(t)
			if len(messages) != 1 {
				t.Fatalf("got %d routing messages, want one", len(messages))
			}
			m := messages[0]
			got, valid := dumpedPrefix(m)
			link, ok := m.Addrs[unix.RTAX_GATEWAY].(*route.LinkAddr)
			if !valid || got != dst || !ok || link.Index != testIndex || m.Index != testIndex || m.Type != unix.RTM_ADD ||
				m.Flags != unix.RTF_UP|unix.RTF_STATIC|unix.RTF_IFSCOPE {
				t.Fatalf("want scoped IPv6 default add without reject on interface %d, got %+v", testIndex, m)
			}
		})
	}
}
