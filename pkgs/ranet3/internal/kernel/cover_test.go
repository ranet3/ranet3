// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

func destinations(routes []Route) []string {
	out := make([]string, 0, len(routes))
	for _, r := range routes {
		out = append(out, r.Destination.String())
	}
	slices.Sort(out)
	return out
}

func coverOf(family bool, except ...string) []string {
	var out []string
	for _, member := range zeroFreeCover[family] {
		if !slices.Contains(except, member.String()) {
			out = append(out, member.String())
		}
	}
	slices.Sort(out)
	return out
}

// bothFamilies covers each family
var bothFamilies = []Family{FamilyIPv4, FamilyIPv6}

// Where the platform covers a default, darwin under cap.exit, a plain default
// goes in as the members of its family, carrying its metric, and leaves every
// member's zero address out.
func TestPlainDefaultBecomesItsZeroFreeCover(t *testing.T) {
	got := coverDefaults([]Route{
		{Destination: prefix("0.0.0.0/0"), Metric: 7},
		{Destination: prefix("::/0"), Metric: defaultIPv6Metric},
	}, bothFamilies, nil)
	if want := append(coverOf(true), coverOf(false)...); !slices.Equal(destinations(got), sortedCopy(want)) {
		t.Fatalf("the cover is %v, want %v", destinations(got), want)
	}
	for _, r := range got {
		if !r.Cover {
			t.Errorf("%s is not marked a cover member", r.Destination)
		}
		if schema.HoldsUnspecified(r.Destination) {
			t.Errorf("%s holds its family's zero address", r.Destination)
		}
		if r.Destination.Addr().Is4() && r.Metric != 7 {
			t.Errorf("%s did not carry the default's metric: %+v", r.Destination, r)
		}
		if r.Destination.Addr().Is6() && r.Metric != defaultIPv6Metric {
			t.Errorf("%s did not carry the default's metric: %+v", r.Destination, r)
		}
	}
	for _, hole := range []string{"0.1.2.3", "1::1", "64:ff9c::c000:201"} {
		if slices.ContainsFunc(got, func(r Route) bool { return r.Destination.Contains(addr(hole)) }) {
			t.Errorf("a member holds %s, which the hole leaves on the host", hole)
		}
	}
	for _, nat64 := range []string{"64:ff9b::c000:201", "64:ff9b:1::c000:201"} {
		if !slices.ContainsFunc(got, func(r Route) bool { return r.Destination.Contains(addr(nat64)) }) {
			t.Errorf("no member holds %s, which linux's exit carries", nat64)
		}
	}
}

func sortedCopy(in []string) []string {
	out := slices.Clone(in)
	slices.Sort(out)
	return out
}

// A route holding its family's zero address goes in as the members it
// contains and nothing else: a real 0.0.0.0/1 as the seven from 1.0.0.0/8 to
// 64.0.0.0/2, ::/2 as the six from 100::/8 to 2000::/3, and a route inside
// 0.0.0.0/8 or ::/8 as none. Beside a plain default a zero route withholds no
// member, since it is installed as members itself.
func TestZeroRouteBecomesTheMembersItContains(t *testing.T) {
	for _, test := range []struct {
		routes []Route
		want   []string
	}{
		{[]Route{{Destination: prefix("0.0.0.0/1")}}, coverOf(true, "128.0.0.0/1")},
		{[]Route{{Destination: prefix("::/2"), Metric: defaultIPv6Metric}}, coverOf(false, "4000::/2", "8000::/1")},
		{[]Route{{Destination: prefix("0.0.0.0/8")}}, nil},
		{[]Route{{Destination: prefix("::/16"), Metric: defaultIPv6Metric}}, nil},
		{[]Route{{Destination: prefix("0.0.0.0/0")}, {Destination: prefix("0.0.0.0/1")}}, coverOf(true)},
		{[]Route{{Destination: prefix("0.0.0.0/0")}, {Destination: prefix("0.0.0.0/4")}}, coverOf(true)},
	} {
		t.Run(fmt.Sprint(destinations(test.routes)), func(t *testing.T) {
			got := coverDefaults(test.routes, bothFamilies, nil)
			for _, r := range got {
				if !r.Cover {
					t.Errorf("%s is in the table and not a member", r.Destination)
				}
			}
			if !slices.Equal(destinations(got), test.want) {
				t.Errorf("the members are %v, want %v", destinations(got), test.want)
			}
		})
	}
}

// A hold at the default and a source-specific default stay what they are, and
// a table with no zero route is returned as it was. A zero route of a family
// the pass does not cover stays itself beside the other family's members.
func TestOnlyAZeroRouteIsCovered(t *testing.T) {
	kept := []Route{
		{Destination: prefix("::/0"), Unreachable: true, Metric: holdMetric},
		{Destination: prefix("::/0"), Source: prefix("2001:db8::/32"), Metric: defaultIPv6Metric},
		{Destination: prefix("3fff:a::/36"), Metric: defaultIPv6Metric},
	}
	if got := coverDefaults(kept, bothFamilies, nil); !slices.Equal(got, kept) {
		t.Errorf("routes with no plain default became %v", got)
	}
	uncovered := Route{Destination: prefix("::/0"), Metric: defaultIPv6Metric}
	got := coverDefaults([]Route{{Destination: prefix("0.0.0.0/0")}, uncovered}, []Family{FamilyIPv4}, nil)
	if want := append(coverOf(true), "::/0"); !slices.Equal(destinations(got), sortedCopy(want)) || !slices.Contains(got, uncovered) {
		t.Errorf("IPv4 alone covered gives %v, want the IPv4 members and ::/0 as itself", got)
	}
}

// A member is withheld where a route installed unscoped in its family, of
// length 1 up to the member's own, contains it, and only there. A route
// holding no zero address contains a member only at the member's own key.
func TestCoverWithholdsWhatALongerOrEqualUnscopedRouteHolds(t *testing.T) {
	scoped := prefix("2000::/3")
	scopes := func(r Route) bool { return !r.Cover && r.Destination == scoped }
	for _, test := range []struct {
		name    string
		route   Route
		without []string
		family  bool
	}{
		{"an upper half withholds its own member", Route{Destination: prefix("128.0.0.0/1")}, []string{"128.0.0.0/1"}, true},
		{"a route the member's own length withholds it", Route{Destination: prefix("4000::/2")}, []string{"4000::/2"}, false},
		{"a longer route withholds nothing", Route{Destination: prefix("1.0.0.0/16")}, nil, true},
		{"a scoped route withholds nothing", Route{Destination: scoped, Metric: defaultIPv6Metric}, nil, false},
		{"a hold withholds nothing", Route{Destination: prefix("64.0.0.0/2"), Unreachable: true}, nil, true},
		{"the other family withholds nothing", Route{Destination: prefix("8000::/1")}, nil, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			defaultRoute := Route{Destination: prefix("0.0.0.0/0")}
			if !test.family {
				defaultRoute = Route{Destination: prefix("::/0"), Metric: defaultIPv6Metric}
			}
			hold := func(r Route) bool { return scopes(r) || r.Unreachable }
			got := coverDefaults([]Route{test.route, defaultRoute}, bothFamilies, hold)
			var members []Route
			for _, r := range got {
				if r.Cover {
					members = append(members, r)
				}
			}
			if want := coverOf(test.family, test.without...); !slices.Equal(destinations(members), want) {
				t.Errorf("the members are %v, want %v", destinations(members), want)
			}
			if !slices.Contains(got, test.route) {
				t.Errorf("%s itself left the table", test.route.Destination)
			}
		})
	}
}

// coveringKernel is the fake kernel on a platform that asks for the cover and
// scopes what darwin's scopeRoute scopes: a hold, a route from a source, a
// route beneath a route of the host's handed in, as row L6, and a route that
// counts as a default under the overlay handed in, in a family the pass does
// not cover. It holds each route under the scope it gives it, as darwin's dump
// reads it back.
type coveringKernel struct {
	*fakeKernel
	overlay  []schema.Prefix
	families []Family
	hosts    hostTable
	// bare holds the families the last pass handed cover, whose routes
	// darwin's AddRoute skips and this fake installs all the same
	bare []Family
}

func (k *coveringKernel) cover(overlay []schema.Prefix, families, bare []Family, hosts hostTable) {
	k.overlay, k.families, k.bare, k.hosts = overlay, families, bare, hosts
}

func (k *coveringKernel) scopes(r Route) bool {
	_, beneath := k.hosts.beneath(r, k.overlay)
	switch {
	case beneath:
		return true
	case r.Cover:
		return false
	case r.Unreachable || r.Source.IsValid():
		return true
	case slices.Contains(k.families, familyOf(r.Destination.Addr())):
		return false
	}
	return schema.CapturesTheMachine(r.Destination, k.overlay)
}

func (k *coveringKernel) AddRoute(r Route) error {
	r.Scoped = k.scopes(r)
	return k.fakeKernel.AddRoute(r)
}

// coverOverlay is the overlay the covering harness runs, and coverAddresses
// the tun's address of each family inside it
var (
	coverOverlay   = prefixes(prefix("192.0.2.0/24"), prefix("3fff:c::/32"))
	coverAddresses = []netip.Prefix{prefix("192.0.2.1/24"), prefix("3fff:c::1/64")}
)

// coveredHarness is harness on a covering platform with no policy rules, as
// darwin's, under tbl over coverOverlay, the tun holding addresses
func coveredHarness(t *testing.T, tbl Table, rt Runtime, addresses ...netip.Prefix) (*Reconciler, *netstack.RouteTable, *coveringKernel) {
	t.Helper()
	rt.Overlay = coverOverlay
	reconciler, table, fake := harness(t, tbl, rt)
	return reconciler, table, onCovering(reconciler, fake, addresses...)
}

// onCovering puts reconciler on the covering fake over fake with no policy
// rules, as darwin's, the tun holding addresses
func onCovering(reconciler *Reconciler, fake *fakeKernel, addresses ...netip.Prefix) *coveringKernel {
	for _, address := range addresses {
		fake.addrs[address] = true
	}
	kernel := &coveringKernel{fakeKernel: fake}
	reconciler.use(kernel)
	reconciler.rules, reconciler.look = nil, nil
	return kernel
}

func wantCoverFallback(t *testing.T, r *Reconciler, fallback Fallback, protect bool) {
	t.Helper()
	tbl := r.table.Normalized()
	mode := tbl.Mode()
	if mode == nil || mode.Fallback != fallback {
		t.Fatalf("cover mode is %+v, want auto with fallback %q", mode, fallback)
	}
	if r.rt.Sessions == nil || tbl.decline || tbl.path.source.IsValid() || len(tbl.path.sids) != 0 {
		t.Fatalf("want auto with a session source, got sessions %t, decline %t and path %+v", r.rt.Sessions != nil, tbl.decline, tbl.path)
	}
	if refuses, writes := mode.Refuses(), tbl.writesFallback(); refuses != protect || writes != protect {
		t.Fatalf("auto fallback %q gives Refuses() = %t and writesFallback() = %t, want both %t", fallback, refuses, writes, protect)
	}
}

// wantCoverSwitch holds a pass to the switch its fallback asks for, in the report and in the fake.
// The switch passes under the cover of either family, which takes the host's sends into the tun.
func wantCoverSwitch(t *testing.T, report ExitReport, fake *fakeKernel, protect, covered bool) {
	t.Helper()
	want := ExitSwitchDeleted
	switch {
	case protect && covered:
		want = ExitSwitchPassing
	case protect:
		want = ExitSwitchHolding
	}
	if held := fake.fallback != nil; report.Asked != protect || report.Switch != want || held != protect {
		t.Errorf("the pass asks for the switch %t, reports it %q and leaves one standing %t, want %t, %q and %t", report.Asked, report.Switch, held, protect, want, protect)
	}
}

func coveringHarness(t *testing.T, tbl Table, rt Runtime) (*Reconciler, *fakeKernel, func(netip.Prefix)) {
	t.Helper()
	useUplink := tbl.Mode() == nil
	if useUplink {
		tbl = tbl.WithMode(&ExitMode{Fallback: FallbackUplink})
	}
	reconciler, table, kernel := coveredHarness(t, tbl, rt, coverAddresses...)
	if useUplink {
		wantCoverFallback(t, reconciler, FallbackUplink, false)
	}
	return reconciler, kernel.fakeKernel, func(destination netip.Prefix) { table.Set(netip.Prefix{}, destination, nil) }
}

func coverHeld(fake *fakeKernel) (members int, defaults int) {
	for _, r := range fake.snapshot() {
		if r.Cover {
			members++
		}
		if r.Destination.Bits() == 0 {
			defaults++
		}
	}
	return members, defaults
}

// coverMembers counts the members of each family the fake kernel holds.
func coverMembers(fake *fakeKernel) (v4, v6 int) {
	for _, r := range fake.snapshot() {
		switch {
		case r.Cover && r.Destination.Addr().Is4():
			v4++
		case r.Cover:
			v6++
		}
	}
	return v4, v6
}

func runCoverFallbacks(t *testing.T, check func(*testing.T, Fallback, bool)) {
	t.Helper()
	t.Run("uplink", func(t *testing.T) { check(t, FallbackUplink, false) })
	t.Run("default", func(t *testing.T) { check(t, "", true) })
	t.Run("none", func(t *testing.T) { check(t, FallbackNone, true) })
}

// The cover follows session liveness and grace. Switch demand depends only on fallback.
func TestCoverIsInstalledAndWithdrawnWholeAcrossTheGrace(t *testing.T) {
	runCoverFallbacks(t, checkCoverGrace)
}

func checkCoverGrace(t *testing.T, fallback Fallback, protect bool) {
	live := 0
	bus := events.New()
	tbl := Table{Grace: schema.Duration(10 * time.Second)}.WithMode(&ExitMode{Fallback: fallback})
	reconciler, fake, set := coveringHarness(t, tbl, Runtime{Sessions: func() int { return live }, Events: bus})
	clock := start
	reconciler.now = func() time.Time { return clock }
	set(prefix("0.0.0.0/0"))
	set(prefix("::/0"))
	set(prefix("3fff:a::/36"))

	for _, step := range []struct {
		at      time.Duration
		live    int
		members int
	}{
		{0, 0, 0},
		{time.Second, 1, len(rejectKeys)},
		{2 * time.Second, 0, len(rejectKeys)},
		{10 * time.Second, 0, len(rejectKeys)},
		{11 * time.Second, 0, 0},
		{12 * time.Second, 1, len(rejectKeys)},
	} {
		clock, live = start.Add(step.at), step.live
		report, err := reconciler.reconcileTurn()
		if err != nil {
			t.Fatal(err)
		}
		wantCoverFallback(t, reconciler, fallback, protect)
		wantCoverSwitch(t, report, fake, protect, step.members > 0)
		members, defaults := coverHeld(fake)
		if members != step.members || defaults != 0 {
			t.Errorf("at %s with %d live the kernel holds %d members and %d defaults, want %d and none",
				step.at, step.live, members, defaults, step.members)
		}
		if !fake.has(Route{Destination: prefix("3fff:a::/36"), Metric: defaultIPv6Metric}) {
			t.Errorf("at %s an ordinary prefix was not installed", step.at)
		}
		want := []Family(nil)
		if step.members > 0 {
			want = []Family{FamilyIPv4, FamilyIPv6}
		}
		if got := reconciler.Stats().Cover; !slices.Equal(got, want) {
			t.Errorf("at %s the pass reports the cover %v, want %v", step.at, got, want)
		}
	}
	var got []string
	for _, event := range bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "kernel.cover" }, 0) {
		got = append(got, event.Attrs["family"]+" "+event.Attrs["installed"])
	}
	want := []string{"ipv4 true", "ipv6 true", "ipv4 false", "ipv6 false", "ipv4 true", "ipv6 true"}
	if !slices.Equal(got, want) {
		t.Errorf("the cover events are %v, want %v", got, want)
	}
}

// A member the kernel refuses, as it refuses 128.0.0.0/1 while a full-tunnel
// VPN holds that route, takes its family's whole cover out in the same pass
// and leaves the other family's alone. A pass while it stays refused installs
// nothing of that family, and once the kernel takes it the family goes in
// whole.
func TestRefusedMemberLeavesNoPartialCover(t *testing.T) {
	runCoverFallbacks(t, checkRefusedCoverMember)
}

func checkRefusedCoverMember(t *testing.T, fallback Fallback, protect bool) {
	bus := events.New()
	tbl := Table{}.WithMode(&ExitMode{Fallback: fallback})
	reconciler, fake, set := coveringHarness(t, tbl, Runtime{Sessions: func() int { return 1 }, Events: bus})
	reconciler.now = func() time.Time { return start }
	refused := Route{Destination: prefix("128.0.0.0/1"), Cover: true}
	fake.failAdd[refused] = errRouteSkipped
	set(prefix("0.0.0.0/0"))
	set(prefix("::/0"))
	for pass := range 2 {
		adds, dels := fake.counts()
		report, err := reconciler.reconcileTurn()
		if err != nil {
			t.Fatal(err)
		}
		wantCoverFallback(t, reconciler, fallback, protect)
		wantCoverSwitch(t, report, fake, protect, true)
		if v4, v6 := coverMembers(fake); v4 != 0 || v6 != len(zeroFreeCover[false]) {
			t.Errorf("pass %d leaves %d IPv4 and %d IPv6 members, want none and %d", pass, v4, v6, len(zeroFreeCover[false]))
		}
		stats := reconciler.Stats()
		if !slices.Equal(stats.Cover, []Family{FamilyIPv6}) || stats.Skipped != 8 {
			t.Errorf("pass %d reports the cover %v with %d skipped, want IPv6 alone and the 8 IPv4 members skipped", pass, stats.Cover, stats.Skipped)
		}
		if nowAdds, nowDels := fake.counts(); pass == 1 && (nowAdds != adds || nowDels != dels) {
			t.Errorf("a pass with the member still refused added %d and deleted %d routes", nowAdds-adds, nowDels-dels)
		}
	}
	delete(fake.failAdd, refused)
	report, err := reconciler.reconcileTurn()
	if err != nil {
		t.Fatal(err)
	}
	wantCoverFallback(t, reconciler, fallback, protect)
	wantCoverSwitch(t, report, fake, protect, true)
	if v4, _ := coverMembers(fake); v4 != 8 {
		t.Errorf("the IPv4 cover is %d members once the refusal ends, want 8", v4)
	}
	var got []string
	for _, event := range bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "kernel.cover" }, 0) {
		got = append(got, event.Attrs["family"]+" "+event.Attrs["installed"])
	}
	if want := []string{"ipv6 true", "ipv4 true"}; !slices.Equal(got, want) {
		t.Errorf("the cover events are %v, want %v", got, want)
	}
}

// A refusal takes out the members of its family that earlier passes
// installed as well as the ones its own pass added.
func TestRefusedMemberWithdrawsWhatEarlierPassesInstalled(t *testing.T) {
	reconciler, table, kernel := coveredHarness(t, Table{}.WithMode(&ExitMode{Fallback: FallbackUplink}), Runtime{Sessions: func() int { return 1 }}, coverAddresses...)
	wantCoverFallback(t, reconciler, FallbackUplink, false)
	fake := kernel.fakeKernel
	reconciler.now = func() time.Time { return start }
	withholding := prefix("16.0.0.0/4")
	table.Set(netip.Prefix{}, prefix("0.0.0.0/0"), nil)
	table.Set(netip.Prefix{}, withholding, nil)
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	if v4, _ := coverMembers(fake); v4 != 7 {
		t.Fatalf("the cover beside %s is %d members, want the 7 it does not hold", withholding, v4)
	}
	table.Remove(netip.Prefix{}, withholding)
	fake.failAdd[Route{Destination: withholding, Cover: true}] = errRouteSkipped
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	if v4, _ := coverMembers(fake); v4 != 0 {
		t.Errorf("the refusal left %d IPv4 members in, want none: %v", v4, fake.snapshot())
	}
	if stats := reconciler.Stats(); len(stats.Cover) != 0 || stats.Skipped != 8 {
		t.Errorf("the pass reports the cover %v with %d skipped, want none and the 8 members skipped", stats.Cover, stats.Skipped)
	}
}

// A member the kernel fails to take for any other reason takes its family's
// cover out the same way, and the pass reports the failure.
func TestFailedMemberLeavesNoPartialCover(t *testing.T) {
	reconciler, fake, set := coveringHarness(t, Table{}, Runtime{Sessions: func() int { return 1 }})
	reconciler.now = func() time.Time { return start }
	fake.failAdd[Route{Destination: prefix("128.0.0.0/1"), Cover: true}] = errors.New("no buffer space available")
	set(prefix("0.0.0.0/0"))
	if _, err := reconciler.reconcileTurn(); err == nil {
		t.Fatal("a pass that could not install a member reported success")
	}
	if v4, _ := coverMembers(fake); v4 != 0 {
		t.Errorf("the failure left %d IPv4 members in, want none", v4)
	}
	if stats := reconciler.Stats(); len(stats.Cover) != 0 || stats.Skipped != 7 || stats.Err == "" {
		t.Errorf("the pass reports the cover %v with %d skipped and the error %q, want none, the other 7 skipped and the failure",
			stats.Cover, stats.Skipped, stats.Err)
	}
}

// Only a member takes its family's cover out, and only members go with it: a
// refused route outside the cover leaves its family's cover whole, and a
// route outside the cover stays while its family's cover goes.
func TestCoverRefusalStaysWithinTheCover(t *testing.T) {
	reconciler, fake, set := coveringHarness(t, Table{}, Runtime{Sessions: func() int { return 1 }})
	reconciler.now = func() time.Time { return start }
	fake.failAdd[Route{Destination: prefix("128.0.0.0/1"), Cover: true}] = errRouteSkipped
	fake.failAdd[Route{Destination: prefix("2001:db8::/32"), Metric: defaultIPv6Metric}] = errRouteSkipped
	for _, destination := range []string{"0.0.0.0/0", "::/0", "198.51.100.0/24", "2001:db8::/32"} {
		set(prefix(destination))
	}
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	if v4, v6 := coverMembers(fake); v4 != 0 || v6 != len(zeroFreeCover[false]) {
		t.Errorf("the kernel holds %d IPv4 and %d IPv6 members, want none and %d", v4, v6, len(zeroFreeCover[false]))
	}
	if !fake.has(Route{Destination: prefix("198.51.100.0/24")}) {
		t.Error("a route outside the cover left with its family's cover")
	}
}

// The IPv6 twin of the refused IPv4 member: a refused 8000::/1, as wg-quick's
// IPv6 full tunnel holds it, takes the IPv6 cover out whole, leaves the IPv4
// cover whole, and moves nothing while it stays refused.
func TestRefusedIPv6MemberLeavesNoPartialCover(t *testing.T) {
	reconciler, fake, set := coveringHarness(t, Table{}, Runtime{Sessions: func() int { return 1 }})
	reconciler.now = func() time.Time { return start }
	fake.failAdd[Route{Destination: prefix("8000::/1"), Metric: defaultIPv6Metric, Cover: true}] = errRouteSkipped
	set(prefix("0.0.0.0/0"))
	set(prefix("::/0"))
	for pass := range 2 {
		adds, dels := fake.counts()
		if _, err := reconciler.reconcileTurn(); err != nil {
			t.Fatal(err)
		}
		if v4, v6 := coverMembers(fake); v4 != 8 || v6 != 0 {
			t.Errorf("pass %d leaves %d IPv4 and %d IPv6 members, want 8 and none", pass, v4, v6)
		}
		if stats := reconciler.Stats(); !slices.Equal(stats.Cover, []Family{FamilyIPv4}) || stats.Skipped != len(zeroFreeCover[false]) {
			t.Errorf("pass %d reports the cover %v with %d skipped, want IPv4 alone and the %d IPv6 members skipped", pass, stats.Cover, stats.Skipped, len(zeroFreeCover[false]))
		}
		if nowAdds, nowDels := fake.counts(); pass == 1 && (nowAdds != adds || nowDels != dels) {
			t.Errorf("a pass with the member still refused added %d and deleted %d routes", nowAdds-adds, nowDels-dels)
		}
	}
}

// keyKernel is the fake on a covering platform that keys a route by its
// destination alone, as darwin keys an unscoped route, so an add at a key it
// already holds is refused. Other programs hold some keys, so an add at one
// of them in taken fails with that key's error whatever route it carries, and
// an add at a key in flaky fails only for a route that is not a member. A
// delete of a member at a key in stuck fails. It records each add that failed
// and the key of each member whose delete failed.
type keyKernel struct {
	*coveringKernel
	taken, flaky, stuck map[netip.Prefix]error
	failed              []failedAdd
	kept                map[netip.Prefix]bool
}

type failedAdd struct {
	route Route
	err   error
}

func (k *keyKernel) AddRoute(r Route) error {
	err := k.taken[r.Destination]
	if err == nil && !r.Cover {
		err = k.flaky[r.Destination]
	}
	if held, _ := heldAt(k.fakeKernel, r.Destination); err == nil && held {
		err = errRouteSkipped
	}
	if err != nil {
		k.failed = append(k.failed, failedAdd{r, err})
		return err
	}
	return k.coveringKernel.AddRoute(r)
}

func (k *keyKernel) DelRoute(r Route) error {
	if err := k.stuck[r.Destination]; err != nil && r.Cover {
		k.kept[r.Destination] = true
		return err
	}
	return k.fakeKernel.DelRoute(r)
}

func keyHarness(t *testing.T) (*Reconciler, *keyKernel, *netstack.RouteTable) {
	t.Helper()
	reconciler, table, covering := coveredHarness(t, Table{}.WithMode(&ExitMode{Fallback: FallbackUplink}), Runtime{Sessions: func() int { return 1 }}, coverAddresses...)
	wantCoverFallback(t, reconciler, FallbackUplink, false)
	kernel := &keyKernel{coveringKernel: covering, taken: map[netip.Prefix]error{}, flaky: map[netip.Prefix]error{}, stuck: map[netip.Prefix]error{}, kept: map[netip.Prefix]bool{}}
	reconciler.use(kernel)
	reconciler.rules = nil
	reconciler.now = func() time.Time { return start }
	return reconciler, kernel, table
}

// wantAllInstalled fails the test unless the last pass skipped nothing and
// installed every route it desired.
func wantAllInstalled(t *testing.T, reconciler *Reconciler, label string) {
	t.Helper()
	if stats := reconciler.Stats(); stats.Skipped != 0 || stats.Desired != stats.Installed {
		t.Errorf("%s reports %d skipped, %d desired and %d installed, want none skipped and every desired route installed",
			label, stats.Skipped, stats.Desired, stats.Installed)
	}
}

// heldAt reports whether the fake holds a route at destination, and whether
// that route is a member.
func heldAt(fake *fakeKernel, destination netip.Prefix) (held, member bool) {
	for _, r := range fake.snapshot() {
		if r.Destination == destination {
			return true, r.Cover
		}
	}
	return false, false
}

// longestHeld is the route an unbound lookup of a takes among what the fake
// holds, which the covering fakes install unscoped.
func longestHeld(fake *fakeKernel, a netip.Addr) (Route, bool) {
	var best Route
	found := false
	for _, r := range fake.snapshot() {
		if r.Destination.Contains(a) && (!found || r.Destination.Bits() > best.Destination.Bits()) {
			best, found = r, true
		}
	}
	return best, found
}

// A real upper half beside the default withholds the member at its own key.
// While another program holds that key, as a full-tunnel VPN holds
// 128.0.0.0/1 and 8000::/1, the real half is refused and so is the member it
// hands back, so the family's cover stays out whole rather than splitting the
// family between the mesh and that program. The member is tried right after
// the route, so no member sorting after it goes in only to be withdrawn. The
// other family is untouched, a pass while the key stays taken moves nothing,
// and once it is free the real route goes in with the rest of the cover
// around it.
func TestRefusedRouteAtAMemberKeyLeavesNoPartialCover(t *testing.T) {
	for _, test := range []struct {
		name               string
		upper, zero, other netip.Prefix
		family, kept       Family
	}{
		{"an IPv4 upper half", prefix("128.0.0.0/1"), prefix("0.0.0.0/0"), prefix("::/0"), FamilyIPv4, FamilyIPv6},
		{"an IPv6 upper half", prefix("8000::/1"), prefix("::/0"), prefix("0.0.0.0/0"), FamilyIPv6, FamilyIPv4},
		{"a route with members on both sides", prefix("64.0.0.0/2"), prefix("0.0.0.0/0"), prefix("::/0"), FamilyIPv4, FamilyIPv6},
	} {
		t.Run(test.name, func(t *testing.T) {
			reconciler, kernel, table := keyHarness(t)
			kernel.taken[test.upper] = errRouteSkipped
			for _, destination := range []netip.Prefix{test.zero, test.other, test.upper} {
				table.Set(netip.Prefix{}, destination, nil)
			}
			for pass := range 2 {
				adds, dels := kernel.counts()
				if _, err := reconciler.reconcileTurn(); err != nil {
					t.Fatal(err)
				}
				v4, v6 := coverMembers(kernel.fakeKernel)
				members, kept := v4, v6
				if test.family == FamilyIPv6 {
					members, kept = v6, v4
				}
				if whole := len(zeroFreeCover[test.kept == FamilyIPv4]); members != 0 || kept != whole {
					t.Errorf("pass %d leaves %d members of %s beside the refused %s and %d of %s, want none and %d",
						pass, members, test.family, test.upper, kept, test.kept, whole)
				}
				stats := reconciler.Stats()
				if !slices.Equal(stats.Cover, []Family{test.kept}) {
					t.Errorf("pass %d reports the cover %v, want %s alone", pass, stats.Cover, test.kept)
				}
				before := 0
				for _, member := range zeroFreeCover[test.family == FamilyIPv4] {
					if comparePrefixes(member, test.upper) < 0 {
						before++
					}
				}
				if pass == 0 && stats.Removed != before {
					t.Errorf("the first pass withdrew %d members, want the %d sorting before %s", stats.Removed, before, test.upper)
				}
				if nowAdds, nowDels := kernel.counts(); pass == 1 && (nowAdds != adds || nowDels != dels) {
					t.Errorf("a pass with %s still taken added %d and deleted %d routes", test.upper, nowAdds-adds, nowDels-dels)
				}
			}
			delete(kernel.taken, test.upper)
			if _, err := reconciler.reconcileTurn(); err != nil {
				t.Fatal(err)
			}
			v4, v6 := coverMembers(kernel.fakeKernel)
			members := v4
			if test.family == FamilyIPv6 {
				members = v6
			}
			rest := len(zeroFreeCover[test.family == FamilyIPv4]) - 1
			if held, member := heldAt(kernel.fakeKernel, test.upper); !held || member || members != rest {
				t.Errorf("once %s is free the kernel holds it %v as a member %v beside %d members, want the real route beside %d",
					test.upper, held, member, members, rest)
			}
		})
	}
}

// A withholding route the kernel fails to take for a reason that may pass
// hands its members back in the same pass, so its range stays in the tun as
// the plain default would carry it, and the pass reports the failure. Once
// the route goes in, the members it withholds leave.
func TestFailedWithholdingRouteHandsItsMembersBack(t *testing.T) {
	reconciler, kernel, table := keyHarness(t)
	withholding := prefix("64.0.0.0/2")
	kernel.flaky[withholding] = errors.New("no buffer space available")
	table.Set(netip.Prefix{}, prefix("0.0.0.0/0"), nil)
	table.Set(netip.Prefix{}, withholding, nil)
	if _, err := reconciler.reconcileTurn(); err == nil {
		t.Fatal("a pass that could not install a route reported success")
	}
	if got, ok := longestHeld(kernel.fakeKernel, addr("100.64.0.1")); !ok || got.Destination != withholding || !got.Cover {
		t.Errorf("100.64.0.1 takes %v (found %v) with %s failed, want its member", got, ok, withholding)
	}
	if v4, _ := coverMembers(kernel.fakeKernel); v4 != 8 {
		t.Errorf("the IPv4 cover is %d members beside the failed %s, want 8", v4, withholding)
	}
	stats := reconciler.Stats()
	if !slices.Equal(stats.Cover, []Family{FamilyIPv4}) {
		t.Errorf("the pass reports the cover %v, want IPv4", stats.Cover)
	}
	if stats.Desired != 9 || stats.Installed != 8 {
		t.Errorf("the pass reports %d desired and %d installed, want every member and the failed route against the members", stats.Desired, stats.Installed)
	}
	delete(kernel.flaky, withholding)
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	if held, member := heldAt(kernel.fakeKernel, withholding); !held || member {
		t.Errorf("once it goes in, the kernel holds %s %v as a member %v, want the real route", withholding, held, member)
	}
	if v4, _ := coverMembers(kernel.fakeKernel); v4 != 7 {
		t.Errorf("the IPv4 cover is %d members beside %s, want 7", v4, withholding)
	}
	if stats := reconciler.Stats(); stats.Desired != 8 || stats.Installed != 8 {
		t.Errorf("the pass reports %d desired and %d installed, want 8 and 8", stats.Desired, stats.Installed)
	}
}

// A refused route that goes in while the member it withholds is still to be
// added leaves it out, and the member does not count as desired.
func TestRefusedRouteThatGoesInCountsNoMemberItWithholds(t *testing.T) {
	reconciler, kernel, table := keyHarness(t)
	withholding := prefix("64.0.0.0/2")
	kernel.taken[withholding] = errRouteSkipped
	table.Set(netip.Prefix{}, withholding, nil)
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	delete(kernel.taken, withholding)
	table.Set(netip.Prefix{}, prefix("0.0.0.0/0"), nil)
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	if held, member := heldAt(kernel.fakeKernel, withholding); !held || member {
		t.Errorf("once %s goes in the kernel holds it %v as a member %v, want the real route: %v", withholding, held, member, kernel.snapshot())
	}
	if v4, _ := coverMembers(kernel.fakeKernel); v4 != 7 {
		t.Errorf("once %s goes in the kernel holds %d IPv4 members, want the other 7", withholding, v4)
	}
	if stats := reconciler.Stats(); stats.Desired != 8 || stats.Installed != 8 || stats.Skipped != 0 {
		t.Errorf("the pass reports %d desired, %d installed and %d skipped, want 8, 8 and 0", stats.Desired, stats.Installed, stats.Skipped)
	}
}

// A real route refused at the key of a member this process holds takes the
// key on the next pass whose delete of the member works. Until then the
// member stays, its family whole, and each pass reports the failed delete.
func TestRealRouteTakesItsKeyOnceTheMembersDeleteWorks(t *testing.T) {
	reconciler, kernel, table := keyHarness(t)
	upper := prefix("128.0.0.0/1")
	table.Set(netip.Prefix{}, prefix("0.0.0.0/0"), nil)
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	var member Route
	for _, r := range kernel.snapshot() {
		if r.Destination == upper {
			member = r
		}
	}
	if !member.Cover {
		t.Fatalf("no member at %s: %v", upper, kernel.snapshot())
	}
	kernel.stuck[upper] = errors.New("no buffer space available")
	table.Set(netip.Prefix{}, upper, nil)
	for pass := range 2 {
		if _, err := reconciler.reconcileTurn(); err == nil {
			t.Errorf("pass %d that could not delete %s reported success", pass, member)
		}
		if v4, _ := coverMembers(kernel.fakeKernel); v4 != 8 {
			t.Errorf("pass %d leaves %d IPv4 members with the delete of %s failing, want 8", pass, v4, member)
		}
		if got := reconciler.Stats().Cover; !slices.Equal(got, []Family{FamilyIPv4}) {
			t.Errorf("pass %d reports the cover %v, want IPv4", pass, got)
		}
	}
	delete(kernel.stuck, upper)
	adds, dels := kernel.counts()
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	if nowAdds, nowDels := kernel.counts(); nowAdds-adds != 1 || nowDels-dels != 1 {
		t.Errorf("the pass whose delete works added %d and deleted %d routes, want 1 and 1", nowAdds-adds, nowDels-dels)
	}
	if held, isMember := heldAt(kernel.fakeKernel, upper); !held || isMember {
		t.Errorf("once the delete works the kernel holds %s %v as a member %v, want the real route", upper, held, isMember)
	}
	wantAllInstalled(t, reconciler, "the pass whose delete works")
}

// releasingKernel frees a taken key right after the first add there fails,
// as another program withdrawing between two writes of one pass would.
type releasingKernel struct {
	*keyKernel
}

func (k *releasingKernel) AddRoute(r Route) error {
	_, was := k.taken[r.Destination]
	err := k.keyKernel.AddRoute(r)
	if was {
		delete(k.taken, r.Destination)
	}
	return err
}

// A real route refused while another program holds its key, which frees
// before the member handed back goes in, takes the key from that member on
// the next pass. TestDarwinRealRouteTakesItsKeyAfterARace holds the same on
// darwin's own record of refused keys, which this fake does not keep.
func TestRealRouteTakesItsKeyAfterARaceWithAnotherWriter(t *testing.T) {
	reconciler, kernel, table := keyHarness(t)
	upper := prefix("128.0.0.0/1")
	kernel.taken[upper] = errRouteSkipped
	reconciler.use(&releasingKernel{kernel})
	reconciler.rules = nil
	table.Set(netip.Prefix{}, prefix("0.0.0.0/0"), nil)
	table.Set(netip.Prefix{}, upper, nil)
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	if held, member := heldAt(kernel.fakeKernel, upper); !held || !member {
		t.Fatalf("the race leaves %s held %v as a member %v, want the member handed back", upper, held, member)
	}
	for pass := range 2 {
		if _, err := reconciler.reconcileTurn(); err != nil {
			t.Fatal(err)
		}
		if held, member := heldAt(kernel.fakeKernel, upper); !held || member {
			t.Errorf("pass %d after the race holds %s %v as a member %v, want the real route", pass, upper, held, member)
		}
		wantAllInstalled(t, reconciler, fmt.Sprintf("pass %d after the race", pass))
	}
}

// coverPass is one pass's table and the keys other programs refuse.
type coverPass struct {
	routes []string
	taken  []string
}

// A member a route the kernel holds after the pass withholds is not wanted,
// so it counts neither as desired nor as skipped when a refusal at another
// member takes its family out. The route went in this pass, and the member is
// either one the pass would add after the route's refusal in the last or one
// an earlier pass installed at the route's key.
func TestWithheldMemberIsNotSkippedWithItsFamily(t *testing.T) {
	v4 := []string{"128.0.0.0/1", "64.0.0.0/2", "16.0.0.0/4", "1.0.0.0/16", "198.51.100.0/24"}
	v6 := []string{"8000::/1", "2000::/3", "4000::/2", "2001:db8::/32"}
	without := func(routes []string, gone ...string) []string {
		return slices.DeleteFunc(slices.Clone(routes), func(r string) bool { return slices.Contains(gone, r) })
	}
	for _, test := range []struct {
		name    string
		passes  []coverPass
		skipped int
	}{
		{
			"IPv6 member the pass would add",
			[]coverPass{
				{slices.Concat(v4, v6), []string{"8000::/1"}},
				{slices.Concat([]string{"::/0"}, v4, v6), []string{"1.0.0.0/8", "100::/8"}},
			},
			7,
		},
		{
			"IPv6 member the pass would add a pass later",
			[]coverPass{
				{slices.Concat(v4, without(v6, "8000::/1")), nil},
				{slices.Concat(v4, v6), []string{"8000::/1"}},
				{slices.Concat([]string{"::/0"}, v4, v6), []string{"100::/8"}},
			},
			7,
		},
		{
			"IPv6 member beside a member refused with its route",
			[]coverPass{
				{slices.Concat([]string{"::/0"}, v6), []string{"2000::/3", "8000::/1"}},
				{slices.Concat([]string{"::/0"}, v4, v6), []string{"8000::/1"}},
			},
			9,
		},
		{
			"IPv4 member an earlier pass installed",
			[]coverPass{
				{[]string{"0.0.0.0/0", "128.0.0.0/1"}, nil},
				{[]string{"0.0.0.0/0", "64.0.0.0/2"}, []string{"128.0.0.0/1"}},
			},
			7,
		},
		{
			"IPv4 member the pass would add",
			[]coverPass{
				{slices.Concat(without(v4, "128.0.0.0/1"), v6), nil},
				{slices.Concat(v4, v6), []string{"128.0.0.0/1"}},
				{slices.Concat([]string{"0.0.0.0/0"}, v4, v6), []string{"32.0.0.0/3"}},
			},
			5,
		},
		{
			"IPv4 member beside a refused route that hands one back",
			[]coverPass{
				{slices.Concat(without(v4, "16.0.0.0/4"), v6), []string{"64.0.0.0/2"}},
				{slices.Concat([]string{"0.0.0.0/0"}, v4, v6), []string{"16.0.0.0/4"}},
			},
			7,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			reconciler, kernel, table := keyHarness(t)
			var last []string
			for pass, step := range test.passes {
				for _, destination := range last {
					table.Remove(netip.Prefix{}, prefix(destination))
				}
				for _, destination := range step.routes {
					table.Set(netip.Prefix{}, prefix(destination), nil)
				}
				kernel.taken = map[netip.Prefix]error{}
				for _, destination := range step.taken {
					kernel.taken[prefix(destination)] = errRouteSkipped
				}
				if _, err := reconciler.reconcileTurn(); err != nil {
					t.Fatalf("pass %d: %v", pass, err)
				}
				last = step.routes
			}
			pass := len(test.passes) - 1
			if v4, v6 := coverMembers(kernel.fakeKernel); v4 != 0 || v6 != 0 {
				t.Errorf("pass %d leaves %d IPv4 and %d IPv6 members, want none", pass, v4, v6)
			}
			stats := reconciler.Stats()
			if stats.Skipped != test.skipped {
				t.Errorf("pass %d reports %d skipped, want %d", pass, stats.Skipped, test.skipped)
			}
			if stats.Desired != stats.Installed+stats.Skipped {
				t.Errorf("pass %d reports %d desired, %d installed and %d skipped, want desired to be the other two",
					pass, stats.Desired, stats.Installed, stats.Skipped)
			}
		})
	}
}

// A route holding the zero address inside ::/8 contains no member, so the
// cover installs nothing of it: it counts as desired and skipped, and is
// logged once while the mesh keeps announcing it. The covers beside it go in
// whole. One inside 0.0.0.0/8 never reaches the cover, since this network
// holds it whole.
func TestZeroRouteInsideTheHoleIsSkippedAndLoggedOnce(t *testing.T) {
	logs := captureKernelLogs(t)
	reconciler, fake, set := coveringHarness(t, Table{}, Runtime{Sessions: func() int { return 1 }})
	reconciler.now = func() time.Time { return start }
	for _, destination := range []string{"0.0.0.0/0", "::/0", "::/12", "::/16"} {
		set(prefix(destination))
	}
	for pass := range 2 {
		if _, err := reconciler.reconcileTurn(); err != nil {
			t.Fatal(err)
		}
		if fake.has(Route{Destination: prefix("::/12"), Metric: defaultIPv6Metric}) || fake.has(Route{Destination: prefix("::/16"), Metric: defaultIPv6Metric}) {
			t.Errorf("pass %d installed a route inside the hole: %v", pass, fake.snapshot())
		}
		members := len(rejectKeys)
		if held, _ := coverHeld(fake); held != members {
			t.Errorf("pass %d leaves the cover %d members beside the routes inside the hole, want %d", pass, held, members)
		}
		stats := reconciler.Stats()
		if stats.Desired != members+2 || stats.Installed != members || stats.Skipped != 2 {
			t.Errorf("pass %d reports %d desired, %d installed and %d skipped, want %d, %d and 2", pass, stats.Desired, stats.Installed, stats.Skipped, members+2, members)
		}
	}
	var reported []string
	for line := range strings.Lines(logs.String()) {
		if strings.Contains(line, "its cover holds nothing of") {
			reported = append(reported, line)
		}
	}
	if len(reported) != 2 {
		t.Errorf("two passes logged %d lines for the two routes inside the hole, want one each: %v", len(reported), reported)
	}
}

// A route the platform scopes takes none of the machine's unscoped lookups, so
// it withholds no member, neither in the pass that installs both nor in a
// later one that finds both held.
func TestScopedRouteWithholdsNoMember(t *testing.T) {
	reconciler, table, kernel := coveredHarness(t, Table{}.WithMode(&ExitMode{Fallback: FallbackUplink}), Runtime{Sessions: func() int { return 1 }}, coverAddresses...)
	wantCoverFallback(t, reconciler, FallbackUplink, false)
	fake := kernel.fakeKernel
	reconciler.now = func() time.Time { return start }
	table.Set(netip.Prefix{}, prefix("::/0"), nil)
	table.Set(prefix("2001:db8:bb::/48"), prefix("2000::/3"), nil)
	for pass := range 2 {
		if _, err := reconciler.reconcileTurn(); err != nil {
			t.Fatal(err)
		}
		if _, v6 := coverMembers(fake); v6 != len(zeroFreeCover[false]) {
			t.Errorf("pass %d holds %d IPv6 members beside a scoped 2000::/3 from a source, want %d: %v", pass, v6, len(zeroFreeCover[false]), fake.snapshot())
		}
	}
}

// A route of the mesh's holding both NAT64 prefixes withholds their members,
// so it carries their traffic as linux's table does, and the rest of the
// family's members go in beside it
func TestShorterRouteWithholdsNAT64sMembers(t *testing.T) {
	reconciler, table, kernel := coveredHarness(t, Table{}.WithMode(&ExitMode{Fallback: FallbackUplink}), Runtime{Sessions: func() int { return 1 }}, coverAddresses...)
	wantCoverFallback(t, reconciler, FallbackUplink, false)
	fake := kernel.fakeKernel
	reconciler.now = func() time.Time { return start }
	nat64 := prefix("64:ff9b::/32")
	table.Set(netip.Prefix{}, prefix("::/0"), nil)
	table.Set(netip.Prefix{}, nat64, nil)
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	var members []Route
	for _, r := range fake.snapshot() {
		if r.Cover && r.Destination.Addr().Is6() {
			members = append(members, r)
		}
	}
	if want := coverOf(false, "64:ff9b::/96", "64:ff9b:1::/48"); !slices.Equal(destinations(members), want) {
		t.Errorf("the IPv6 members are %v beside the mesh's %s, want %v", destinations(members), nat64, want)
	}
	if !slices.ContainsFunc(fake.snapshot(), func(r Route) bool { return r.Destination == nat64 && !r.Cover && !r.Scoped }) {
		t.Errorf("the mesh's %s left the table: %v", nat64, fake.snapshot())
	}
}

// A default from a source is no zero route the cover stands in for, and goes
// in whole. The hold Babel keeps
// at a retracted default stays out of the kernel, scoped or not.
func TestSourcedDefaultGoesInWholeAndAHeldDefaultStaysOut(t *testing.T) {
	reconciler, table, kernel := coveredHarness(t, Table{}.WithMode(&ExitMode{Fallback: FallbackUplink}), Runtime{Sessions: func() int { return 1 }}, coverAddresses...)
	wantCoverFallback(t, reconciler, FallbackUplink, false)
	fake := kernel.fakeKernel
	reconciler.now = func() time.Time { return start }
	table.Set(netip.Prefix{}, prefix("0.0.0.0/0"), netstack.Unreachable)
	table.Set(prefix("2001:db8:bb::/48"), prefix("::/0"), nil)
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	sourced := Route{Destination: prefix("::/0"), Source: prefix("2001:db8:bb::/48"), Metric: defaultIPv6Metric, Scoped: true}
	if got := fake.snapshot(); !slices.Equal(got, []Route{sourced}) {
		t.Errorf("installed %v, want only %+v", got, sourced)
	}
}
