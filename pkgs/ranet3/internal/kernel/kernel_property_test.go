// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package kernel

import (
	"fmt"
	"maps"
	"math"
	"net/netip"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/internal/pbt"
	"ranet3.com/pkgs/ranet3/schema"
)

// edges draws from lo through hi with both ends drawn on their own as well,
// since a run of a few hundred cases need not land on either.
func edges[T interface {
	~int | ~int8 | ~int16 | ~int32 | ~int64 | ~uint | ~uint8 | ~uint16 | ~uint32 | ~uint64
}](lo, hi T) hegel.Generator[T] {
	return hegel.OneOf(hegel.Integers(lo, hi), hegel.Just(lo), hegel.Just(hi))
}

// selectors draws a prefix a rule selects on, at a length from one through
// the family's width and with no bits set below it, the shape validate takes.
func selectors(v6 bool) hegel.Generator[schema.Prefix] {
	addresses := hegel.IPAddresses().IPv4()
	if v6 {
		addresses = hegel.IPAddresses().IPv6()
	}
	return hegel.Composite(func(tc hegel.TestCase) schema.Prefix {
		address := hegel.Draw(tc, addresses)
		return schema.PrefixFrom(netip.PrefixFrom(address, hegel.Draw(tc, edges(1, address.BitLen()))).Masked())
	})
}

const (
	sampleOff = iota
	sampleNone
	sampleAuto
	samplePath
	sampleHeld
	sampleList
)

// A draw keeps the spelling even when two spellings request the same protection.
type exitDraw struct {
	state    int
	fallback Fallback
	source   netip.Addr
	sids     []netip.Addr
	change   uint64
}

func (d exitDraw) enabled() bool  { return d.state != sampleOff && d.state != sampleNone }
func (d exitDraw) declines() bool { return d.state == sampleNone || d.state == sampleHeld }
func (d exitDraw) hasPath() bool  { return d.state == samplePath || d.state == sampleList }
func (d exitDraw) protects() bool {
	return d.enabled() && (d.fallback == "" || d.fallback == FallbackNone)
}

func (d exitDraw) mode(forward []string) *ExitMode {
	if !d.enabled() {
		return nil
	}
	return &ExitMode{Fallback: d.fallback, Forward: slices.Clone(forward)}
}

func (d exitDraw) apply(base Table, forward []string) Table {
	return base.WithExit(d.mode(forward), d.source, slices.Clone(d.sids), d.declines(), d.change)
}

func (d exitDraw) check(ht testing.TB, table Table) {
	ht.Helper()
	if got := table.writesFallback(); got != d.protects() {
		ht.Fatalf("state %d fallback %q requests protection %v, want %v", d.state, d.fallback, got, d.protects())
	}
	if mode := table.Mode(); (mode != nil) != d.enabled() || mode != nil && mode.Fallback != d.fallback {
		ht.Fatalf("state %d fallback %q has mode %+v", d.state, d.fallback, mode)
	}
	if table.change != d.change || table.decline != d.declines() || table.steers() != d.hasPath() ||
		table.path.source != d.source || !reflect.DeepEqual(table.path.sids, d.sids) {
		ht.Fatalf("exit %+v became change %d decline %v steering %v from %s along %v", d, table.change, table.decline, table.steers(), table.path.source, table.path.sids)
	}
}

var fallbackSpellings = []Fallback{"", FallbackNone, FallbackUplink}

func capabilities() hegel.Generator[Table] {
	assignable := hegel.Filter(hegel.IPAddresses(), func(address netip.Addr) bool { return !address.IsUnspecified() })
	return hegel.Composite(func(tc hegel.TestCase) Table {
		table := Table{
			ID:        schema.TableID(hegel.Draw(tc, hegel.OneOf(hegel.Just(uint32(0)), edges[uint32](1, reservedTable-1), edges[uint32](lastByteTable+1, math.MaxUint32)))),
			Proto:     hegel.Draw(tc, hegel.OneOf(hegel.Just(uint8(0)), edges[uint8](protocolStatic+1, math.MaxUint8))),
			Reconcile: schema.Duration(hegel.Draw(tc, hegel.OneOf(hegel.Just(int64(0)), edges(int64(1), int64(time.Hour))))),
			Grace:     schema.Duration(hegel.Draw(tc, hegel.OneOf(hegel.Just(int64(0)), edges(int64(MinGrace), int64(time.Hour))))),
		}
		for range hegel.Draw(tc, hegel.Integers(0, 3)) {
			address := hegel.Draw(tc, assignable)
			table.Addresses = append(table.Addresses, schema.PrefixFrom(netip.PrefixFrom(address, hegel.Draw(tc, edges(1, address.BitLen())))))
		}
		return table
	})
}

func TestNormalizedIsIdempotent(t *testing.T) {
	if !(ExitMode{}).Refuses() || (Table{}).writesFallback() {
		t.Fatal("an unwritten fallback must protect only a present mode")
	}
	pbt.Check(t, func(ht *hegel.T) {
		base := hegel.Draw(ht, capabilities())
		names := []string{"br-?", "docker*", "eth1"}
		forward := hegel.Draw(ht, hegel.Lists(hegel.SampledFrom(names)).MaxSize(4))
		var ordered []string
		for _, name := range names {
			if slices.Contains(forward, name) {
				ordered = append(ordered, name)
			}
		}
		d := exitDraw{state: hegel.Draw(ht, pbt.Spanning(sampleOff, sampleList)), change: hegel.Draw(ht, edges[uint64](0, math.MaxUint64))}
		if d.hasPath() {
			d.source = reloadSource
			d.sids = []netip.Addr{reloadSID, interpretedSID}
			if hegel.Draw(ht, hegel.Booleans()) {
				slices.Reverse(d.sids)
			}
		}
		for _, spelling := range fallbackSpellings {
			d.fallback = spelling
			mode, sids := d.mode(forward), slices.Clone(d.sids)
			input := base.WithExit(mode, d.source, sids, d.declines(), d.change)
			if mode != nil {
				mode.Fallback = "changed"
				if len(mode.Forward) > 0 {
					mode.Forward[0] = "changed"
				}
			}
			slices.Reverse(sids)
			normalized := input.Normalized()
			d.check(ht, input)
			d.check(ht, normalized)
			if d.enabled() && (!slices.Equal(input.Mode().Forward, forward) || !reflect.DeepEqual(normalized.Mode().Forward, ordered)) {
				ht.Fatalf("forward %v became %v on input and %v after normalization, want %v", forward, input.Mode().Forward, normalized.Mode().Forward, ordered)
			}
			if again := normalized.Normalized(); !reflect.DeepEqual(again, normalized) {
				ht.Fatalf("a capability normalized to\n%+v\nand then to\n%+v", normalized, again)
			}
		}
	})
}

// routes draws a route as the reconciler keys one: a canonical destination,
// and the source, metric and kind it may carry. The metrics are few on
// purpose, so a pool of them shares keys often enough for the diff to have
// something to keep.
func routes() hegel.Generator[Route] {
	return hegel.Composite(func(tc hegel.TestCase) Route {
		address := hegel.Draw(tc, hegel.IPAddresses())
		destination, _ := canonicalPrefix(netip.PrefixFrom(address, hegel.Draw(tc, edges(0, address.BitLen()))))
		route := Route{
			Destination: destination,
			Metric:      hegel.Draw(tc, hegel.SampledFrom([]uint32{0, 32, defaultIPv6Metric, holdMetric})),
			Unreachable: hegel.Draw(tc, hegel.Booleans()),
		}
		if !address.Is4() && hegel.Draw(tc, hegel.Booleans()) {
			route.Source = hegel.Draw(tc, selectors(true)).Prefix
		}
		return route
	})
}

// The diff applied to what the kernel holds leaves it holding exactly what
// the mesh wants, and no route is both installed and withdrawn. A route left
// out is a prefix the mesh has and the node does not forward, and a route
// withdrawn and installed in one pass is one that blinks on every pass.
// Applying means what the platform does: a withdrawal removes the route as it
// was read back, scope and all, and an install files the route under the
// scope the platform gives it, which on darwin can differ from what is there.
// A second pass over the result moves nothing.
func TestRouteDiffTakesTheKernelToTheDesiredSet(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		pool := hegel.Draw(ht, hegel.Lists(routes()).MaxSize(12))
		// desired stands for the output of Reconciler.desired, which never sets
		// Scoped, and actual for a dump, which on darwin may
		var desired, actual []Route
		for _, route := range pool {
			if hegel.Draw(ht, hegel.Booleans()) {
				desired = append(desired, route)
			}
			if hegel.Draw(ht, hegel.Booleans()) {
				route.Scoped = hegel.Draw(ht, hegel.Booleans())
				actual = append(actual, route)
			}
		}
		// nil is linux, which scopes nothing, and otherwise a platform scoping
		// whichever of these routes it was drawn to, by the route alone
		var scopes func(Route) bool
		if hegel.Draw(ht, hegel.Booleans()) {
			scoped := make(map[Route]bool)
			for _, route := range pool {
				scoped[route] = hegel.Draw(ht, hegel.Booleans())
			}
			scopes = func(route Route) bool {
				route.Scoped = false
				return scoped[route]
			}
		}
		installed := func(route Route) Route {
			route.Scoped = scopes != nil && scopes(route)
			return route
		}

		add, del := diffRoutes(desired, actual, scopes)
		if !slices.IsSortedFunc(add, compareRoutes) || !slices.IsSortedFunc(del, compareRoutes) {
			ht.Fatalf("the diff came out unsorted: add %v, del %v", add, del)
		}
		for _, added := range add {
			if slices.Contains(del, installed(added)) {
				ht.Fatalf("%s is both installed and withdrawn: add %v, del %v", installed(added), add, del)
			}
		}

		held := make(map[Route]bool, len(actual))
		for _, route := range actual {
			held[route] = true
		}
		for _, route := range del {
			if !held[route] {
				ht.Fatalf("%s is withdrawn and the kernel does not hold it: actual %v", route, actual)
			}
			delete(held, route)
		}
		for _, route := range add {
			if held[installed(route)] {
				ht.Fatalf("%s is installed over the same route already held: actual %v", installed(route), actual)
			}
			held[installed(route)] = true
		}
		want := make(map[Route]bool, len(desired))
		for _, route := range desired {
			want[installed(route)] = true
		}
		if !maps.Equal(held, want) {
			ht.Fatalf("the kernel ends up holding %v, want %v: actual %v, add %v, del %v",
				slices.SortedFunc(maps.Keys(held), compareRoutes), slices.SortedFunc(maps.Keys(want), compareRoutes), actual, add, del)
		}

		again, gone := diffRoutes(desired, slices.Collect(maps.Keys(held)), scopes)
		if len(again) != 0 || len(gone) != 0 {
			ht.Fatalf("a second pass over what the first left installs %v and withdraws %v", again, gone)
		}
	})
}

// reloadAddresses draws at most one length of each of a few addresses, so a sequence of capabilities renumbers, lengthens, drops and takes back the same ones
func reloadAddresses() hegel.Generator[[]schema.Prefix] {
	return hegel.Composite(func(tc hegel.TestCase) []schema.Prefix {
		var out []schema.Prefix
		for _, lengths := range [][]netip.Prefix{
			{prefix("203.0.113.5/32"), prefix("203.0.113.5/24")},
			{prefix("203.0.113.6/32"), prefix("203.0.113.6/24")},
			{prefix("2001:db8::5/128"), prefix("2001:db8::5/64")},
		} {
			if choice := hegel.Draw(tc, hegel.Integers(0, len(lengths))); choice < len(lengths) {
				out = append(out, schema.PrefixFrom(lengths[choice]))
			}
		}
		return out
	})
}

var reloadSID, reloadSource = addr("2001:db8:200::46"), addr("2001:db8::5")

func drawReloadExit(ht *hegel.T, change uint64) exitDraw {
	choices := []exitDraw{
		{state: sampleOff},
		{state: sampleAuto},
		{state: sampleAuto, fallback: FallbackUplink},
		{state: samplePath, fallback: FallbackUplink, source: reloadSource, sids: []netip.Addr{reloadSID}},
		{state: sampleNone},
		{state: sampleHeld},
		{state: sampleList, source: reloadSource, sids: []netip.Addr{reloadSID}},
		{state: sampleAuto, fallback: FallbackNone},
		{state: samplePath, source: reloadSource, sids: []netip.Addr{reloadSID}},
		{state: sampleHeld, fallback: FallbackUplink},
	}
	d := choices[hegel.Draw(ht, pbt.Spanning(0, len(choices)-1))]
	d.change = change
	return d
}

func reloads() hegel.Generator[Table] {
	return hegel.Composite(func(tc hegel.TestCase) Table {
		table := Table{
			ID:        schema.TableID(hegel.Draw(tc, hegel.SampledFrom([]uint32{0, DefaultTable, DefaultTable + 1}))),
			Proto:     hegel.Draw(tc, hegel.SampledFrom([]uint8{0, DefaultProtocol, DefaultProtocol + 1})),
			Addresses: hegel.Draw(tc, reloadAddresses()),
			Localize:  hegel.Draw(tc, hegel.Booleans()),
			Reconcile: schema.Duration(hegel.Draw(tc, hegel.SampledFrom([]time.Duration{0, time.Second, time.Minute}))),
			Grace:     schema.Duration(hegel.Draw(tc, hegel.SampledFrom([]time.Duration{0, MinGrace, time.Minute}))),
		}
		return table
	})
}

// reloadOverlays draws the overlay a reload hands, each of a few prefixes in or out: one holding the IPv4 addresses reloadAddresses
// and the foreign ones draw, one holding the IPv6 one, one holding an address cap.route announces, and one holding none
func reloadOverlays() hegel.Generator[[]schema.Prefix] {
	return hegel.Composite(func(tc hegel.TestCase) []schema.Prefix {
		var out []schema.Prefix
		for _, entry := range []string{"203.0.113.0/24", "2001:db8::/64", "198.51.100.0/24", "3fff::/20"} {
			if hegel.Draw(tc, hegel.Booleans()) {
				out = append(out, schema.MustPrefix(entry))
			}
		}
		return out
	})
}

// coveredHere is the families whose zero routes a covering platform holds as members after a pass on t over overlay, written apart from
// exitPass: in modes 2 and 3, each family an address of the tun lies inside the overlay in, the tun holding what t assigns and foreign
func coveredHere(t Table, overlay []schema.Prefix, announced, foreign []netip.Prefix) []Family {
	if t.Mode() == nil {
		return nil
	}
	var out []Family
	for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
		inside := func(address netip.Prefix) bool {
			return familyOf(address.Addr()) == family && slices.ContainsFunc(overlay, func(entry schema.Prefix) bool { return entry.Prefix.Contains(address.Addr()) })
		}
		if slices.ContainsFunc(t.Assigned(announced), inside) || slices.ContainsFunc(foreign, inside) {
			out = append(out, family)
		}
	}
	return out
}

// announcements draws what cap.route announces, a default among it, none of it an address reloadAddresses draws
func announcements() hegel.Generator[[]netip.Prefix] {
	return hegel.Lists(hegel.SampledFrom([]netip.Prefix{prefix("2001:db8:1::1/64"), prefix("198.51.100.1/32"), prefix("::/0")})).MaxSize(2)
}

// reloadHarness is a reconciler with a live session started on table and overlay over one mesh every case shares, on a link where
// another writer already put foreign, the plain fake or, where covering, the covering fake with no policy rules, as darwin's
// byLength has the link key an IPv4 address by its length as well, as linux does
func reloadHarness(t *testing.T, table Table, overlay []schema.Prefix, announced, foreign []netip.Prefix, byLength, covering bool) (*Reconciler, *fakeKernel) {
	r, routes, fake := harness(t, table, Runtime{
		Announced: announced, Overlay: overlay, Sessions: func() int { return 1 },
		LocalPorts: func() (Ports, error) { return Ports{32768, 60999}, nil },
	})
	fake.byLength = byLength
	routes.Set(netip.Prefix{}, prefix("10.0.0.0/8"), nil)
	routes.Set(netip.Prefix{}, prefix("2001:db8:100::/48"), nil)
	routes.Set(prefix("2001:db8:1::/48"), prefix("::/0"), nil)
	routes.Set(netip.Prefix{}, prefix("192.0.2.0/24"), netstack.Unreachable)
	routes.Set(netip.Prefix{}, prefix("0.0.0.0/0"), nil)
	routes.Set(netip.Prefix{}, prefix("::/0"), nil)
	routes.Set(netip.Prefix{}, netip.PrefixFrom(reloadSID, 128), learned)
	for _, address := range foreign {
		fake.addrs[address] = true
	}
	if covering {
		onCovering(r, fake)
	}
	return r, fake
}

// reloadHarness has two learned roots, a live session and an exact peer route for every selected SID.
func wantCovered(ht *hegel.T, r *Reconciler, kernel *fakeKernel, covered []Family, what string) {
	table := r.Table()
	exit := slices.ContainsFunc(r.rt.Announced, func(p netip.Prefix) bool { return schema.CapturesTheMachine(p, r.rt.Overlay) })
	root := len(table.path.sids) != 0 || !exit && !table.decline
	members, zeros := map[Family]bool{}, map[Family]bool{}
	for _, route := range kernel.snapshot() {
		family := familyOf(route.Destination.Addr())
		members[family] = members[family] || route.Cover
		zeros[family] = zeros[family] || zeroRoute(route)
	}
	for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
		covers := slices.Contains(covered, family)
		if members[family] != (covers && root) || zeros[family] != (!covers && root) {
			ht.Fatalf("%s the kernel holds %s members %v and its zero route %v, want it covered %v with a zero route to cover %v: %v",
				what, family, members[family], zeros[family], covers, root, kernel.snapshot())
		}
	}
}

// inSpaceOf is next on the id and the proto of first, a default spelled either way
func inSpaceOf(tc hegel.TestCase, first, next Table) Table {
	next.ID, next.Proto = first.ID, first.Proto
	if first.Normalized().ID == DefaultTable {
		next.ID = hegel.Draw(tc, hegel.SampledFrom([]schema.TableID{0, DefaultTable}))
	}
	if first.Normalized().Proto == DefaultProtocol {
		next.Proto = hegel.Draw(tc, hegel.SampledFrom([]uint8{0, DefaultProtocol}))
	}
	return next
}

// held is everything a fake kernel holds that a reconciler writes
type held struct {
	routes    []Route
	addresses []netip.Prefix
	rules     []Rule
}

func heldBy(f *fakeKernel) held {
	routes, addresses := f.snapshot(), f.heldAddresses()
	f.mu.Lock()
	defer f.mu.Unlock()
	return held{
		routes:    routes,
		addresses: addresses,
		rules:     slices.SortedFunc(maps.Keys(f.rules), func(a, b Rule) int { return strings.Compare(a.String(), b.String()) }),
	}
}

// movedAlone is first with only its id and only its proto moved, each to a value a block may carry
func movedAlone(first Table) []Table {
	id, proto := first, first
	id.ID = DefaultTable
	if first.Normalized().ID == DefaultTable {
		id.ID = DefaultTable + 1
	}
	proto.Proto = DefaultProtocol
	if first.Normalized().Proto == DefaultProtocol {
		proto.Proto = DefaultProtocol + 1
	}
	return []Table{id, proto}
}

// meaningfulHere is whether the platform under test can carry t, written apart from the platform's code
// linux carries every setting, darwin no table or protocol of a block's own, and the rest nothing
func meaningfulHere(t Table) bool {
	n := t.Normalized()
	switch runtime.GOOS {
	case "linux":
		return true
	case "darwin":
		return n.ID == DefaultTable && n.Proto == DefaultProtocol
	}
	return false
}

func checkCountedRoutes(ht testing.TB, routes []Route, overlay []schema.Prefix, want ...netip.Prefix) {
	ht.Helper()
	missing := slices.Clone(want)
	for _, route := range routes {
		if !schema.CapturesTheMachine(route.Destination, overlay) {
			continue
		}
		i := slices.Index(missing, route.Destination)
		if i < 0 || route.Source.IsValid() || route.Throw || route.Unreachable {
			ht.Fatalf("unexpected counted route %+v, want unsourced unicast routes %v", route, want)
		}
		missing = slices.Delete(missing, i, i+1)
	}
	if len(missing) != 0 {
		ht.Fatalf("missing counted routes %v among %v", missing, routes)
	}
}

func TestReloadResolvesEveryPathFromItsCurrentSource(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		spelling := fallbackSpellings[hegel.Draw(ht, pbt.Spanning(0, len(fallbackSpellings)-1))]
		path := exitDraw{state: samplePath, fallback: spelling, source: reloadSource, sids: []netip.Addr{reloadSID}}
		other := path
		other.source = interpretedSource
		longer := path
		longer.state, longer.sids = sampleList, []netip.Addr{interpretedSID, reloadSID}
		sequence := []exitDraw{longer, path, other, path, path, {state: sampleAuto}, {state: sampleHeld}, {state: sampleNone}, {state: sampleOff}}
		sequence[0].change = 1
		first := sequence[0].apply(Table{}, nil)
		if err := first.Validate(); err != nil {
			ht.Fatalf("valid initial path refused: %v", err)
		}
		r, routes, kernel := harness(t, first, Runtime{Sessions: func() int { return 1 }})
		routes.Set(netip.Prefix{}, netip.PrefixFrom(interpretedSID, 128), learned)
		routes.Set(netip.PrefixFrom(reloadSource, 128), netip.PrefixFrom(reloadSID, 128), learned)
		split := prefix("128.0.0.0/1")
		routes.Set(netip.Prefix{}, split, learned)
		for i, d := range sequence {
			d.change = uint64(i + 1)
			if i > 0 {
				next := d.apply(Table{}, nil)
				if err := r.setTable(next, nil, nil); err != nil {
					ht.Fatalf("valid exit %+v refused: %v", d, err)
				}
				if !r.adopt() {
					ht.Fatalf("valid exit %+v was not adopted", d)
				}
			}
			if _, err := r.reconcileTurn(); err != nil {
				ht.Fatalf("pass for %+v failed: %v", d, err)
			}
			d.check(ht, r.Table())
			sequence[0].check(ht, first)
			switch {
			case d.hasPath() && d.source == reloadSource:
				checkCountedRoutes(ht, kernel.snapshot(), nil, prefix("0.0.0.0/0"), prefix("::/0"))
			case d.state == sampleAuto || d.state == sampleOff:
				checkCountedRoutes(ht, kernel.snapshot(), nil, split)
			default:
				checkCountedRoutes(ht, kernel.snapshot(), nil)
			}
		}
	})
}

func TestReloadConvergesOnWhatAFreshReconcilerHolds(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		written := hegel.Draw(ht, reloads())
		if runtime.GOOS == "darwin" {
			written = inSpaceOf(ht, Table{}, written)
		}
		ht.Assume(written.Validate() == nil && meaningfulHere(written))
		current := drawReloadExit(ht, 1)
		first := current.apply(written, nil)
		if err := first.Validate(); err != nil {
			ht.Fatalf("valid initial exit %+v refused: %v", current, err)
		}
		foreign := hegel.Draw(ht, hegel.Lists(hegel.SampledFrom([]netip.Prefix{
			prefix("203.0.113.9/32"), prefix("203.0.113.6/32"), prefix("2001:db8::5/96"),
		})).MaxSize(2))
		byLength, covering := hegel.Draw(ht, hegel.Booleans()), hegel.Draw(ht, hegel.Booleans())
		initialOverlay, initialAnnouncements := hegel.Draw(ht, reloadOverlays()), hegel.Draw(ht, announcements())
		r, kernel := reloadHarness(t, first, initialOverlay, initialAnnouncements, foreign, byLength, covering)
		if _, err := r.reconcileTurn(); err != nil {
			ht.Fatalf("the first pass on %+v: %v", first, err)
		}
		current.check(ht, r.Table())
		var initialCover []Family
		if covering {
			initialCover = coveredHere(first, initialOverlay, initialAnnouncements, foreign)
		}
		wantCovered(ht, r, kernel, initialCover, "on the first pass")
		moves := movedAlone(first)
		for i := range len(moves) + hegel.Draw(ht, hegel.Integers(1, 4)) {
			var next Table
			var overlay []schema.Prefix
			var announced []netip.Prefix
			d := current
			valid := true
			if i < len(moves) {
				next = moves[i]
			} else {
				next, overlay, announced = hegel.Draw(ht, reloads()), hegel.Draw(ht, reloadOverlays()), hegel.Draw(ht, announcements())
				if hegel.Draw(ht, hegel.WeightedBooleans(3.0/4)) {
					next = inSpaceOf(ht, first, next)
				}
				valid = next.Validate() == nil
				d = drawReloadExit(ht, uint64(i+2))
				next = d.apply(next, nil)
			}
			before, running := heldBy(kernel), r.Table()
			err := r.setTable(next, overlay, announced)
			keeps := next.Normalized().ID == first.Normalized().ID && next.Normalized().Proto == first.Normalized().Proto
			takes := keeps && valid && meaningfulHere(next)
			if (err == nil) != takes {
				ht.Fatalf("a reload from %+v to %+v answered %v", first, next, err)
			}
			if err != nil {
				if r.adopt() {
					ht.Fatalf("the refused %+v was handed to the loop", next)
				}
				if _, err := r.reconcileTurn(); err != nil {
					ht.Fatalf("the pass after a refused reload: %v", err)
				}
				current.check(ht, r.Table())
				if after := heldBy(kernel); !reflect.DeepEqual(after, before) || !reflect.DeepEqual(r.Table(), running) {
					ht.Fatalf("the refused %+v moved the kernel from\n%+v\nto\n%+v", next, before, after)
				}
				continue
			}
			if !r.adopt() {
				ht.Fatalf("the reload to %+v handed the loop nothing", next)
			}
			kernel.emptied = false
			if _, err := r.reconcileTurn(); err != nil {
				ht.Fatalf("the pass after the reload to %+v: %v", next, err)
			}
			v4 := func(address netip.Prefix) bool { return address.Addr().Is4() }
			if after := heldBy(kernel); byLength && kernel.emptied && slices.ContainsFunc(before.addresses, v4) && slices.ContainsFunc(after.addresses, v4) {
				ht.Fatalf("the reload to %+v took every IPv4 address off the link on its way from %v to %v", next, before.addresses, after.addresses)
			}
			var covered []Family
			if covering {
				covered = coveredHere(next, overlay, announced, foreign)
			}
			d.check(ht, r.Table())
			current = d
			wantCovered(ht, r, kernel, covered, fmt.Sprintf("after the reload to %+v over %v", next, overlay))
			fresh, freshKernel := reloadHarness(t, next, overlay, announced, foreign, byLength, covering)
			if _, err := fresh.reconcileTurn(); err != nil {
				ht.Fatalf("the first pass on %+v: %v", next, err)
			}
			d.check(ht, fresh.Table())
			if got, want := heldBy(kernel), heldBy(freshKernel); !reflect.DeepEqual(got, want) {
				ht.Fatalf("after the reload to %+v the kernel holds\n%+v\nand a reconciler started on it holds\n%+v", next, got, want)
			}
			if got := r.Table(); !reflect.DeepEqual(got, next.Normalized()) {
				ht.Fatalf("after the reload to %+v the reconciler runs %+v", next, got)
			}
		}
	})
}
