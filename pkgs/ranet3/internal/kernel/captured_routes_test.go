// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build (linux && !android) || (darwin && !ios)

package kernel

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/netstack"
)

// routedKernel is the covering fake, which calls watch behind each write of a route
type routedKernel struct {
	*coveringKernel
	watch func(after string)
}

func (k *routedKernel) wrote(after string) {
	if k.watch != nil {
		k.watch(after)
	}
}

func (k *routedKernel) AddRoute(route Route) error {
	err := k.coveringKernel.AddRoute(route)
	k.wrote("add " + route.String())
	return err
}

func (k *routedKernel) DelRoute(route Route) error {
	err := k.coveringKernel.DelRoute(route)
	k.wrote("delete " + route.String())
	return err
}

// capturedRoutesCase is a reconciler with no policy rules, as darwin's, whose captured entries a row changes between two passes
type capturedRoutesCase struct {
	r        *Reconciler
	k        *routedKernel
	table    *netstack.RouteTable
	hosts    *fakeSelection
	captured Captured
}

func newCapturedRoutesCase(t *testing.T, addresses ...netip.Prefix) *capturedRoutesCase {
	t.Helper()
	c := &capturedRoutesCase{hosts: newFakeSelection()}
	r, table, fake := harness(t, Table{}, Runtime{Overlay: coverOverlay, Selection: c.hosts, Captured: func() Captured { return c.captured }})
	for _, address := range addresses {
		fake.addrs[address] = true
	}
	c.r, c.table, c.k = r, table, &routedKernel{coveringKernel: &coveringKernel{fakeKernel: fake}}
	r.use(c.k)
	r.rules, r.look = nil, nil
	return c
}

func (c *capturedRoutesCase) take(entries ...CapturedEntry) {
	c.captured = Captured{Change: c.captured.Change + 1, Entries: entries}
}

func (c *capturedRoutesCase) turn(t *testing.T, step string, fails bool) ExitReport {
	t.Helper()
	report, err := c.r.reconcileTurn()
	if (err != nil) != fails {
		t.Errorf("%s: the pass returned %v, want a failure %v", step, err, fails)
	}
	return report
}

// leads reports whether a send that names no interface goes into the tun by the routes of this reconciler
func (c *capturedRoutesCase) leads(to netip.Addr) bool {
	var best Route
	for _, route := range c.k.snapshot() {
		if !route.Scoped && route.Destination.Contains(to) && (!best.Destination.IsValid() || route.Destination.Bits() > best.Destination.Bits()) {
			best = route
		}
	}
	return best.Destination.IsValid() && !best.Unreachable
}

func (c *capturedRoutesCase) faults() []string {
	var out []string
	for _, state := range c.r.Stats().Captured {
		out = append(out, state.Fault)
	}
	return out
}

// Without policy rules an entry is a route of its own, once beside an equal one of the mesh's. What the mesh has there stays behind it.
func TestCapturedEntryIsARouteWithoutRules(t *testing.T) {
	c := newCapturedRoutesCase(t, coverAddresses...)
	inside, equal := prefix("203.0.113.64/26"), capturedTargets[FamilyIPv6]
	c.table.Set(netip.Prefix{}, inside, nil)
	c.table.Set(netip.Prefix{}, equal, nil)
	holds := func(when string, want ...netip.Prefix) {
		t.Helper()
		var got []netip.Prefix
		for _, route := range c.k.snapshot() {
			got = append(got, route.Destination)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s the kernel holds routes to %v, want %v", when, got, want)
		}
	}
	if report := c.turn(t, "no entry", false); report.Captured != 0 || c.r.Stats().Captured != nil {
		t.Errorf("with no entry the report carries change %d and the pass judged %+v", report.Captured, c.r.Stats().Captured)
	}
	holds("with no entry", inside, equal)

	c.take(capturedAny...)
	if report := c.turn(t, "the entries come", false); report.Captured != 1 {
		t.Errorf("the report carries change %d, want 1", report.Captured)
	}
	holds("with the entries", capturedTargets[FamilyIPv4], inside, equal)
	for _, address := range append(slices.Clone(capturedInside), addr("203.0.113.200")) {
		if !c.leads(address) {
			t.Errorf("a send to %s does not go into the tun", address)
		}
	}
	if got := c.faults(); !slices.Equal(got, []string{"", ""}) {
		t.Errorf("the pass finds the faults %q", got)
	}

	adds, dels := c.k.counts()
	c.turn(t, "nothing to do", false)
	if a, d := c.k.counts(); a != adds || d != dels {
		t.Errorf("a pass with nothing to do added %d and deleted %d routes", a-adds, d-dels)
	}

	c.take()
	if report := c.turn(t, "the entries go", false); report.Captured != 2 {
		t.Errorf("the report carries change %d, want 2", report.Captured)
	}
	holds("behind the entries", inside, equal)
}

// A reload that widens or narrows an entry leaves no moment in which a send to the part both hold misses the tun
func TestWidenedRouteLeavesNoGap(t *testing.T) {
	c := newCapturedRoutesCase(t, coverAddresses...)
	narrow := []CapturedEntry{{To: prefix("203.0.113.0/25")}, {To: prefix("2001:db8:c::/49")}}
	c.take(narrow...)
	c.turn(t, "the narrow entries", false)
	writes := 0
	c.k.watch = func(after string) {
		writes++
		for _, to := range capturedInside {
			if !c.leads(to) {
				t.Errorf("after %s a send to %s misses the tun", after, to)
			}
		}
	}
	for _, step := range []struct {
		name    string
		entries []CapturedEntry
		outer   bool
	}{{"the wide entries", capturedAny, true}, {"the narrow entries again", narrow, false}} {
		writes = 0
		c.take(step.entries...)
		c.turn(t, step.name, false)
		if writes != 4 {
			t.Errorf("%s took %d writes, want an add and a delete for each", step.name, writes)
		}
		for _, to := range []netip.Addr{addr("203.0.113.200"), addr("2001:db8:c:8000::1")} {
			if c.leads(to) != step.outer {
				t.Errorf("behind %s a send to %s goes into the tun %v, want %v", step.name, to, !step.outer, step.outer)
			}
		}
	}
}

// The report carries a change only once no route of an entry it took out is left. A default that stays does not hold it back.
func TestCapturedReportWaitsForItsOwnRoutes(t *testing.T) {
	fault := errors.New("refused")
	stays := Route{Destination: capturedTargets[FamilyIPv4], Metric: routeMetric(capturedTargets[FamilyIPv4], false)}
	announced := Route{Destination: prefix("0.0.0.0/0"), Metric: routeMetric(prefix("0.0.0.0/0"), false), Scoped: true}
	c := newCapturedRoutesCase(t, coverAddresses...)
	c.table.Set(netip.Prefix{}, announced.Destination, nil)
	c.take(capturedAny...)
	c.turn(t, "the entries come", false)
	if !c.k.has(stays) || !c.k.has(announced) {
		t.Fatalf("the kernel holds %v, want %s and %s", c.k.snapshot(), stays, announced)
	}

	c.take()
	c.table.Remove(netip.Prefix{}, announced.Destination)
	c.k.failDel[stays], c.k.failDel[announced] = fault, fault
	if report := c.turn(t, "both routes stay", true); report.Captured != 0 {
		t.Errorf("the report carries change %d beside %s", report.Captured, stays)
	}
	delete(c.k.failDel, stays)
	if report := c.turn(t, "the default stays", true); report.Captured != 2 || c.k.has(stays) {
		t.Errorf("the report carries change %d and the kernel holds %v, want 2 and no route of the entry", report.Captured, c.k.snapshot())
	}
	delete(c.k.failDel, announced)

	c.take(capturedAny...)
	c.k.failList = fault
	if report := c.turn(t, "no listing", true); report.Captured != 0 {
		t.Errorf("the report carries change %d with the routes unlisted", report.Captured)
	}
	if got, want := c.faults(), "the routes could not be listed"; !slices.Equal(got, []string{want, want}) {
		t.Errorf("the pass finds the faults %q", got)
	}
}

// An entry whose family the tun holds no overlay address of has no route, and one whose route does not go in is told by its fault
func TestRoutedEntryTellsItsFault(t *testing.T) {
	c := newCapturedRoutesCase(t, coverAddresses[1])
	c.take(capturedAny...)
	if report := c.turn(t, "no IPv4 address", false); report.Captured != 1 {
		t.Errorf("the report carries change %d, want 1", report.Captured)
	}
	if got := c.faults(); !slices.Equal(got, []string{"the tun holds no ipv4 address of the overlay", ""}) || c.leads(capturedInside[0]) || !c.leads(capturedInside[1]) {
		t.Errorf("the pass finds the faults %q and the kernel holds %v", got, c.k.snapshot())
	}

	c = newCapturedRoutesCase(t, coverAddresses...)
	c.k.failAdd[Route{Destination: capturedTargets[FamilyIPv4], Metric: routeMetric(capturedTargets[FamilyIPv4], false)}] = errors.New("refused")
	c.take(capturedAny...)
	c.turn(t, "the route is refused", true)
	if got := c.faults(); !slices.Equal(got, []string{"the kernel lacks route 203.0.113.0/24", ""}) {
		t.Errorf("the pass finds the faults %q", got)
	}
}

// A route of the host's that holds all of an entry goes ahead of it, as main's does on linux, and so does each longer one
func TestHostsRoutesGoAheadOfARoutedEntry(t *testing.T) {
	to := capturedTargets[FamilyIPv4]
	c := newCapturedRoutesCase(t, coverAddresses...)
	c.take(CapturedEntry{To: to})
	for _, step := range []struct {
		name   string
		host   []string
		scoped bool
		want   MainRoutes
	}{
		{"no route", nil, false, MainRoutes{}},
		{"the default alone", []string{"0.0.0.0/0"}, false, MainRoutes{}},
		{"a shorter route", []string{"0.0.0.0/0", "203.0.0.0/16"}, true, MainRoutes{Over: prefix("203.0.0.0/16")}},
		{"an equal route", []string{"203.0.0.0/16", "203.0.113.0/24"}, true, MainRoutes{Over: to}},
		{"two longer routes", []string{"203.0.113.0/26", "203.0.113.7/32", "198.51.100.0/24"}, false, MainRoutes{Inside: 2}},
	} {
		var hosts []hostRoute
		for _, destination := range step.host {
			hosts = append(hosts, hostRoute{destination: prefix(destination), index: 2})
		}
		// neither a route of the tun's own nor a scoped one is the host's
		hosts = append(hosts, hostRoute{destination: prefix("203.0.113.0/27"), index: selectMesh}, hostRoute{destination: prefix("203.0.113.0/28"), index: 2, scoped: true})
		c.hosts.publish(hosts...)
		c.turn(t, step.name, false)
		if got := c.k.snapshot(); len(got) != 1 || got[0].Destination != to || got[0].Scoped != step.scoped {
			t.Errorf("beside %s the kernel holds %v, want %s scoped %v alone", step.name, got, to, step.scoped)
		}
		if got, err := c.r.MainRoutes([]netip.Prefix{to}); err != nil || !slices.Equal(got, []MainRoutes{step.want}) {
			t.Errorf("beside %s the host's routes are told as %+v, %v, want %+v", step.name, got, err, step.want)
		}
		if got := c.faults(); !slices.Equal(got, []string{""}) {
			t.Errorf("beside %s the pass finds the faults %q", step.name, got)
		}
	}
	c.hosts.mu.Lock()
	c.hosts.current.unknown = true
	c.hosts.mu.Unlock()
	if got, err := c.r.MainRoutes([]netip.Prefix{to}); err == nil {
		t.Errorf("a host whose routes are not known is told as %+v", got)
	}
}
