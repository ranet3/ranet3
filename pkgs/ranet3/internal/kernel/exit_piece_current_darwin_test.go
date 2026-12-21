// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

type currentPieceHost struct {
	Host
	rib   []byte
	dumps int
}

func (h *currentPieceHost) Dump() ([]byte, error) {
	h.dumps++
	return h.rib, nil
}

type currentPieceOffer struct {
	route Route
	err   error
}

type currentPiecePlatform struct {
	*routePlatform
	offers []currentPieceOffer
}

func (p *currentPiecePlatform) AddRoute(r Route) error {
	err := p.routePlatform.AddRoute(r)
	p.offers = append(p.offers, currentPieceOffer{r, err})
	return err
}

type currentPieceWrite struct {
	kind  int
	dst   netip.Prefix
	flags int
}

func currentPieceWrites(t *testing.T, sock *fakeRouteSocket) []currentPieceWrite {
	t.Helper()
	var writes []currentPieceWrite
	for _, m := range sock.messages(t) {
		dst, ok := dumpedPrefix(m)
		gateway, link := m.Addrs[unix.RTAX_GATEWAY].(*route.LinkAddr)
		ifp, named := m.Addrs[unix.RTAX_IFP].(*route.LinkAddr)
		if !ok || m.Index != testIndex || !link || gateway.Index != testIndex ||
			!named || ifp.Index != testIndex || m.Addrs[unix.RTAX_NETMASK] != nil {
			t.Fatalf("unexpected host route message %+v", m)
		}
		writes = append(writes, currentPieceWrite{m.Type, dst, m.Flags})
	}
	return writes
}

func TestExitPieceCurrent(t *testing.T) {
	whole := Route{Destination: prefix("2001:db8:3::2/127"), Metric: defaultIPv6Metric}
	inside := Route{Destination: prefix("2001:db8:3::3/128"), Metric: whole.Metric}
	outside := prefix("2001:db8:3::2/128")
	local := Route{Destination: outside, Source: prefix("2001:db8:1::/64"), Metric: whole.Metric}
	remote := Route{Destination: outside, Source: prefix("2001:db8:2::/48"), Metric: whole.Metric}
	both := []Route{whole, local, remote}
	alone := []Route{whole, remote}
	skip := currentPieceOffer{remote, omitNonlocal}

	const host = unix.RTF_UP | unix.RTF_STATIC | unix.RTF_HOST
	const scoped = host | unix.RTF_IFSCOPE
	inner := dumpEntry{index: testIndex, flags: host, dst: inside.Destination, gateway: ourGateway(), hostRoute: true}
	outer := dumpEntry{index: testIndex, flags: scoped, dst: outside, gateway: ourGateway(), hostRoute: true}
	full := dumpRIB(t, inner, outer)
	partial := dumpRIB(t, inner)
	add := currentPieceWrite{unix.RTM_ADD, outside, scoped}
	del := currentPieceWrite{unix.RTM_DELETE, outside, scoped}
	addInside := currentPieceWrite{unix.RTM_ADD, inside.Destination, host}

	type pass struct {
		rib            []byte
		desired        []Route
		offers         []currentPieceOffer
		writes         []currentPieceWrite
		unanswered     []Route
		fault          error
		missing        bool // The piece the remote source took the key of is held by no route of ours.
		holder         Route
		added, removed int
	}
	fresh := pass{
		desired: both, offers: []currentPieceOffer{{local, nil}, skip, {inside, nil}},
		writes: []currentPieceWrite{add, addInside}, holder: local, added: 2,
	}
	promoted := fresh
	promoted.offers = []currentPieceOffer{skip, {local, nil}, {inside, nil}}
	standing := pass{rib: full, desired: both, offers: []currentPieceOffer{skip}, holder: local}
	standing.holder.Scoped = true

	masked := standing
	network := outer
	network.flags &^= unix.RTF_HOST
	network.hostRoute = false
	masked.rib, masked.missing = dumpRIB(t, inner, network), true

	reject := local
	reject.Unreachable, reject.Metric = true, routeMetric(outside, true)
	rejected := standing
	rejected.desired = []Route{whole, reject, remote}
	rejected.holder, rejected.missing = reject, true
	rejected.holder.Scoped = true
	rejectRow := outer
	rejectRow.flags |= unix.RTF_REJECT
	rejected.rib = dumpRIB(t, inner, rejectRow)

	lost := pass{rib: partial, desired: alone, offers: []currentPieceOffer{skip}, missing: true}
	busyAdd := pass{
		rib: partial, desired: both, offers: []currentPieceOffer{skip, {local, unix.EBUSY}},
		writes: []currentPieceWrite{add}, unanswered: []Route{local}, fault: unix.EBUSY, missing: true,
	}
	withdraw := pass{
		rib: full, desired: alone, offers: []currentPieceOffer{skip}, writes: []currentPieceWrite{del},
		missing: true, removed: 1,
	}
	busyDel := withdraw
	busyDel.fault, busyDel.holder, busyDel.removed = unix.EBUSY, standing.holder, 0

	for _, tc := range []struct {
		name   string
		passes []pass
	}{
		{"FreshThenStanding", []pass{fresh, standing}},
		{"PreviousRefusalFirstAfterEmptyDump", []pass{fresh, promoted}},
		{"FullMaskThenHost", []pass{fresh, masked, standing}},
		{"StandingRejectCannotCarryLivePiece", []pass{fresh, rejected}},
		{"MissingScopedRow", []pass{fresh, lost}},
		{"FailedAddAfterRefusalThenRetry", []pass{fresh, busyAdd, promoted}},
		{"FailedWithdrawalThenRemoval", []pass{fresh, busyDel, withdraw}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			selection := &listingStepKernel{hosts: hostTable{mesh: testIndex, routes: []hostRoute{
				{destination: prefix("2001:db8:3::/64"), index: testIndex + 1},
			}}}
			rt := Runtime{Selection: selection, Overlay: prefixes(inside.Destination, local.Source)}
			r, _, fake := harness(t, Table{}, rt)
			selection.fakeKernel = fake
			plat, sock := testPlatform(t, Table{}, r.rt)
			h := &currentPieceHost{}
			plat.host = h
			r.tun = []netip.Prefix{prefix("2001:db8:1::1/64")}
			reads := 0
			plat.addrs = func() ([]netip.Prefix, error) {
				reads++
				return r.tun, nil
			}
			p := &currentPiecePlatform{routePlatform: plat}
			r.use(p)
			r.rules, r.look = nil, nil

			var warnings strings.Builder
			old := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&warnings, &slog.HandlerOptions{Level: slog.LevelWarn})))
			defer slog.SetDefault(old)

			for i, want := range tc.passes {
				h.rib, sock.err, sock.sent, p.offers = want.rib, want.fault, nil, nil
				input := routeInput{listed: true, bare: []Family{FamilyIPv4}}
				done, err := r.applyRoutes(want.desired, nil, &input, nil)
				if !done || input.pending != "" || !errors.Is(err, want.fault) || errors.Is(err, errRouteSkipped) {
					t.Fatalf("pass %d returned (%t, %v) pending %q, want (true, %v) and no wait for a prefix of the mesh",
						i, done, err, input.pending, want.fault)
				}
				piece := whole
				piece.Destination = outside
				if missing := missingDisplacedPiece(p, map[Route]bool{piece: true}, map[netip.Prefix]bool{outside: true}); missing != want.missing {
					t.Fatalf("pass %d gives the piece at %v as missing %t, want %t", i, outside, missing, want.missing)
				}
				if !slices.Equal(p.offers, want.offers) {
					t.Fatalf("pass %d offered %v, want %v", i, p.offers, want.offers)
				}
				if len(r.refused.last) != 1 || !r.refused.last[remote] || !slices.Equal(r.unanswered, want.unanswered) {
					t.Fatalf("pass %d refused %v and left %v unanswered, want only %v refused and %v unanswered",
						i, r.refused.last, r.unanswered, remote, want.unanswered)
				}
				if got := currentPieceWrites(t, sock); !slices.Equal(got, want.writes) {
					t.Fatalf("pass %d wrote %v, want %v", i, got, want.writes)
				}
				if h.dumps != i+1 || reads != i+1 {
					t.Fatalf("pass %d reached %d dumps and %d address reads, want one each per pass", i, h.dumps, reads)
				}
				if strings.Count(warnings.String(), "kernel is leaving a route uninstalled") != 1 ||
					!strings.Contains(warnings.String(), "no address of ours falls inside the source prefix") {
					t.Fatalf("pass %d wanted one nonlocal warning across passes, got %q", i, warnings.String())
				}
				held := map[Route]bool{inside: true}
				if want.holder.Destination.IsValid() {
					held[want.holder] = true
				}
				if !maps.Equal(r.installed, held) || len(p.scoped) != len(held)-1 || p.scoped[outside] != want.holder.Source {
					t.Fatalf("pass %d installed %v, scoped %v, want %v", i, r.installed, p.scoped, held)
				}
				s := r.routePass
				if s.Desired != len(want.desired) || s.Installed != len(held) || s.Skipped != 1 ||
					s.Added != want.added || s.Removed != want.removed {
					t.Fatalf("pass %d got %+v, want %d desired, %d installed, one skipped, %d added, %d removed",
						i, s, len(want.desired), len(held), want.added, want.removed)
				}
			}
		})
	}
}
