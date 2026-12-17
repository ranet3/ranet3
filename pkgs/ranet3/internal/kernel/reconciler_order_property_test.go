// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package kernel

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"testing"
	"time"

	"hegel.dev/go/hegel"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/internal/pbt"
	"ranet3.com/pkgs/ranet3/sadr"
	"ranet3.com/pkgs/ranet3/schema"
)

var (
	passOld            = Route{Destination: prefix("198.51.100.0/25")}
	passNew            = Route{Destination: prefix("198.51.100.128/25")}
	passForeign        = Route{Destination: prefix("203.0.113.0/25")}
	passCollision      = Route{Destination: passNew.Destination, Metric: 7}
	passAddress        = prefix("192.0.2.9/25")
	passForeignAddress = prefix("203.0.113.9/32")
)

// passSource keeps the mesh generation taken for the whole pass separate from
// the mesh's current generation. The route table is the real netstack source.
type passSource struct {
	*netstack.RouteTable
	generation, sampled int
	changeAfterSample   bool
	installed           [][]Route
}

func (s *passSource) Snapshot() []sadr.Route[*netstack.Peer] {
	out := s.RouteTable.Snapshot()
	s.sampled = s.generation
	if s.changeAfterSample {
		s.changeAfterSample = false
		s.change()
	}
	return out
}

func (s *passSource) change() {
	s.RouteTable.Remove(netip.Prefix{}, passOld.Destination)
	s.RouteTable.Set(netip.Prefix{}, passNew.Destination, nil)
	s.generation++
}

func (s *passSource) Installed(routes []Route) {
	s.installed = append(s.installed, slices.Clone(routes))
}

func (s *passSource) SnapshotSourced([]schema.Prefix) []sadr.Route[*netstack.Peer] {
	return s.Snapshot()
}

type passFault struct {
	used bool
}

// passModel is the owner's view of objects, independent of the fake's filtered
// dumps and of the reconciler's desired set. The platform can see the marker,
// not the separate owner field of a route at an occupied key.
type passModel struct {
	profile                        string
	mode                           bool
	generation, sampled, passCount int
	addresses                      map[netip.Prefix]bool
	ownedAddresses                 map[netip.Prefix]bool
	routes, foreignRoutes          map[Route]bool
	rules, foreignRules            map[Rule]bool
	fallback                       bool
	observedAddresses              map[netip.Prefix]bool
	observedRoutes                 map[Route]bool
	observedRules                  map[Rule]bool
	observedFallback               *bool
	downPairState                  bool
	phase                          string
	foreignUsed                    bool
	readFault, writeFault          passFault
	retryPending, wakePending      bool
	attempts, landed               []passWrite
	trace                          []string
}

type passWrite struct {
	name    string
	route   Route
	rule    Rule
	address netip.Prefix
}

// passPlatform only forwards actual calls. The separate model records effects
// even where an acknowledgment is lost. Its route collision is exclusive.
type passPlatform struct {
	platform
	fake                   *fakeKernel
	model                  *passModel
	foreignKind, foreignAt string
	foreignBefore          bool
	readAt, writeAt        string
	writeLands             bool
	readErr, writeErr      error
	readRoutes, readRules  int
	lastRoutes             map[Route]bool
	lastRules              map[Rule]bool
}

func (p *passPlatform) boundary(name string) bool {
	m := p.model
	m.phase = name
	m.trace = append(m.trace, name)
	if p.foreignAt == name && p.foreignBefore && !m.foreignUsed {
		p.foreignWrite()
	}
	if name == p.readAt && !m.readFault.used {
		m.readFault.used = true
		switch name {
		case "addresses":
			m.observedAddresses = nil
		case "routes":
			m.observedRoutes = nil
		case "rules":
			m.observedRules = nil
		case "fallback read":
			m.observedFallback = nil
		}
		m.trace = append(m.trace, "failed "+name)
		return true
	}
	return false
}

func (p *passPlatform) after(name string) {
	if p.foreignAt == name && !p.foreignBefore && !p.model.foreignUsed {
		p.foreignWrite()
	}
}

func (p *passPlatform) foreignWrite() {
	m := p.model
	m.foreignUsed = true
	switch p.foreignKind {
	case "address":
		p.fake.byHand(passForeignAddress, true)
		m.addresses[passForeignAddress] = true
	case "route":
		m.foreignRoutes[passForeign] = true
		p.fake.foreign[passForeign] = true
	case "collision":
		m.foreignRoutes[passCollision] = true
		p.fake.foreign[passCollision] = true
	case "rule":
		m.foreignRules[passForeignRule()] = true
	}
	m.trace = append(m.trace, "foreign "+p.foreignKind)
}

func passForeignRule() Rule {
	return Rule{Family: FamilyIPv4, Priority: 7000, action: actionUnreachable}
}

// writing checks the foreign objects immediately after every attempted write,
// not merely once at the end of a pass. A skipped add never lands.
func (p *passPlatform) writing(op passWrite, apply func() error) error {
	p.boundary(op.name)
	m := p.model
	if (op.name == "add route" || op.name == "delete route") && m.downPairState {
		for _, to := range downOverlay {
			if op.route.Destination == to.Prefix && p.fake.rules[Rule{Family: familyOf(to.Addr()), Priority: 5110, To: to, Table: DefaultTable}] {
				p.fake.t.Errorf("touched an overlay hold while its staged lookup was active: %v", m.trace)
			}
		}
	}
	if (op.name == "add address" || op.name == "add route" || op.name == "delete route") &&
		p.readAt == "rules" && m.readFault.used && p.readRules == 0 && p.fake.rules != nil {
		for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
			if m.mode && !p.fake.rules[Rule{Family: family, Priority: 5450, IIF: linuxLoopback, action: actionUnreachable}] {
				p.fake.t.Errorf("blind rule listing did not protect %s before %s", family, op.name)
			}
		}
	}
	m.phase = op.name
	m.attempts = append(m.attempts, op)
	beforeRoutes, beforeRules := maps.Clone(m.foreignRoutes), maps.Clone(m.foreignRules)
	beforeAddresses := maps.Clone(m.addresses)
	inject := op.name == p.writeAt && !m.writeFault.used
	if inject && op.name == "add route" {
		for foreign := range m.foreignRoutes {
			if foreign.Destination == op.route.Destination {
				inject = false
			}
		}
	}
	if inject {
		m.writeFault.used = true
	}
	var err error
	if !inject || p.writeLands {
		err = apply()
		if err == nil {
			m.landed = append(m.landed, op)
		}
	}
	if inject && err == nil {
		err = p.writeErr
	}
	if err != nil {
		m.trace = append(m.trace, fmt.Sprintf("%s: %v", op.name, err))
	}
	if !maps.Equal(beforeRoutes, m.foreignRoutes) || !maps.Equal(beforeRules, m.foreignRules) ||
		p.foreignKind == "address" && m.foreignUsed && beforeAddresses[passForeignAddress] != m.addresses[passForeignAddress] {
		p.fake.t.Errorf("a write moved a foreign object: %s, trace %v", op.name, m.trace)
	}
	p.after(op.name)
	return err
}

func (p *passPlatform) Routes() ([]Route, error) {
	if p.boundary("routes") {
		p.lastRoutes = nil
		p.after("routes")
		return nil, p.readErr
	}
	out, err := p.platform.Routes()
	if err == nil {
		p.readRoutes++
		p.lastRoutes = make(map[Route]bool, len(out))
		for _, r := range out {
			p.lastRoutes[r] = true
		}
		p.model.observedRoutes = maps.Clone(p.lastRoutes)
	}
	p.after("routes")
	return out, err
}

func (p *passPlatform) Addrs() ([]netip.Prefix, error) {
	if p.boundary("addresses") {
		p.after("addresses")
		return nil, p.readErr
	}
	out, err := p.platform.Addrs()
	if err == nil {
		p.model.observedAddresses = make(map[netip.Prefix]bool, len(out))
		for _, a := range out {
			p.model.observedAddresses[a] = true
		}
	}
	p.after("addresses")
	return out, err
}

func (p *passPlatform) AddRoute(r Route) error {
	return p.writing(passWrite{name: "add route", route: r}, func() error {
		for foreign := range p.model.foreignRoutes {
			if foreign.Destination == r.Destination {
				return errRouteSkipped
			}
		}
		if err := p.platform.AddRoute(r); err != nil {
			return err
		}
		p.model.routes[r] = true
		return nil
	})
}

func (p *passPlatform) DelRoute(r Route) error {
	if !p.model.routes[r] || p.model.foreignRoutes[r] {
		p.fake.t.Errorf("deletion of unowned route %s: %v", r, p.model.trace)
	}
	return p.writing(passWrite{name: "delete route", route: r}, func() error {
		if err := p.platform.DelRoute(r); err != nil {
			return err
		}
		delete(p.model.routes, r)
		return nil
	})
}

func (p *passPlatform) AddAddr(a netip.Prefix) error {
	for foreign := range p.model.addresses {
		if foreign.Addr() == a.Addr() && foreign != a {
			p.fake.t.Errorf("upsert of foreign address %s: %v", foreign, p.model.trace)
		}
	}
	err := p.writing(passWrite{name: "add address", address: a}, func() error {
		if err := p.platform.AddAddr(a); err != nil {
			return err
		}
		p.model.addresses[a] = true
		return nil
	})
	if err == nil {
		p.model.ownedAddresses[a] = true
	}
	return err
}

func (p *passPlatform) DelAddr(a netip.Prefix) error {
	if !p.model.ownedAddresses[a] || !p.model.observedAddresses[a] {
		p.fake.t.Errorf("deletion of address %s without ownership and readback: %v", a, p.model.trace)
	}
	return p.writing(passWrite{name: "delete address", address: a}, func() error {
		if err := p.platform.DelAddr(a); err != nil {
			return err
		}
		delete(p.model.addresses, a)
		delete(p.model.ownedAddresses, a)
		return nil
	})
}

// The Linux wrapper has a policy engine. A foreign rule has a distinct
// protocol and is absent from its filtered dump.
type passLinux struct{ *passPlatform }

func (p *passLinux) Rules() ([]Rule, error) {
	if p.boundary("rules") {
		p.lastRules = nil
		p.after("rules")
		return nil, p.readErr
	}
	out, err := p.fake.Rules()
	if err == nil {
		p.readRules++
		p.lastRules = make(map[Rule]bool, len(out))
		for _, r := range out {
			p.lastRules[r] = true
		}
		p.model.observedRules = maps.Clone(p.lastRules)
	}
	p.after("rules")
	return out, err
}

func (p *passLinux) AddRule(r Rule) error {
	return p.writing(passWrite{name: "add rule", rule: r}, func() error {
		if err := p.fake.AddRule(r); err != nil {
			return err
		}
		p.model.rules[r] = true
		return nil
	})
}

func (p *passLinux) DelRule(r Rule) error {
	if !p.model.rules[r] || p.model.foreignRules[r] {
		p.fake.t.Errorf("deletion of unowned rule %s: %v", r, p.model.trace)
	}
	if isDownRule(r) {
		if p.readRules < 2 || p.readRoutes == 0 || !p.lastRoutes[passHold(r.To.Prefix)] || !p.lastRules[r] {
			p.fake.t.Errorf("down pair released without fresh holds and precommit rule reread: %v", p.model.trace)
		}
		for rule := range passPrecommitRules(p.model.mode) {
			if !p.lastRules[rule] {
				p.fake.t.Errorf("down pair released before precommit rule %s read back: %v", rule, p.model.trace)
			}
		}
	}
	return p.writing(passWrite{name: "delete rule", rule: r}, func() error {
		if err := p.fake.DelRule(r); err != nil {
			return err
		}
		delete(p.model.rules, r)
		p.model.downPairState = slices.ContainsFunc(slices.Collect(maps.Keys(p.model.rules)), isDownRule)
		return nil
	})
}

func passHold(to netip.Prefix) Route {
	return Route{Destination: to, Metric: routeMetric(to, true), Unreachable: true}
}

// Darwin exposes no policy rules, but does expose a covering route platform
// and the overlay holds written apart from its tun.
type passDarwin struct {
	*passPlatform
	covering *coveringKernel
}

func (p *passDarwin) cover(overlay []schema.Prefix, families, bare []Family, hosts hostTable) {
	p.covering.cover(overlay, families, bare, hosts)
}
func (p *passDarwin) heldApart(r Route) bool { return r.Unreachable }
func (p *passDarwin) scopes(r Route) bool {
	return !p.heldApart(r) && p.covering.scopes(r)
}
func (p *passDarwin) AddRoute(r Route) error {
	r.Scoped = p.scopes(r)
	return p.passPlatform.AddRoute(r)
}

func (p *passPlatform) form() fallbackForm { return p.fake.form() }
func (p *passPlatform) readFallback(s fallbackSets) (fallbackRead, error) {
	if p.boundary("fallback read") {
		p.after("fallback read")
		return fallbackRead{}, p.readErr
	}
	out, err := p.fake.readFallback(s)
	if err == nil {
		held := out.fault == ""
		p.model.observedFallback = &held
	}
	p.after("fallback read")
	return out, err
}
func (p *passPlatform) writeFallback(s fallbackSets, remake bool) error {
	return p.writing(passWrite{name: "fallback write"}, func() error {
		if err := p.fake.writeFallback(s, remake); err != nil {
			return err
		}
		p.model.fallback = true
		return nil
	})
}
func (p *passPlatform) deleteFallback() error {
	return p.writing(passWrite{name: "fallback delete"}, func() error {
		if err := p.fake.deleteFallback(); err != nil {
			return err
		}
		p.model.fallback = false
		return nil
	})
}
func (p *passPlatform) holdsFallback() (bool, error) { return p.fake.holdsFallback() }

// passExpectedRules is a fixed symbolic rule fixture, not a projection of the
// reconciler's derived rule set. Only the IPv4 family is addressed in mode 2.
func passExpectedRules(mode bool) map[Rule]bool {
	want := map[Rule]bool{}
	for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
		to := downOverlay[0]
		floor := 7
		if family == FamilyIPv6 {
			to, floor = downOverlay[1], 15
		}
		for _, rule := range []Rule{
			{Family: family, Priority: 5190, action: actionNop},
			{Family: family, Priority: 5490, action: actionNop},
			{Family: family, Priority: 5100, FWMark: 0x72, action: actionGoto, target: 5190},
			{Family: family, Priority: 5110, To: to, Table: DefaultTable},
			{Family: family, Priority: 5400, FWMark: 0x72, action: actionGoto, target: 5490},
			{Family: family, Priority: 5410, Table: schema.TableMain, suppress: SuppressUpTo(0)},
			{Family: family, Priority: 5420, Table: DefaultTable, suppress: SuppressUpTo(floor)},
		} {
			want[rule] = true
		}
		if mode {
			want[Rule{Family: family, Priority: 5450, IIF: linuxLoopback, action: actionUnreachable}] = true
			if family == FamilyIPv4 {
				want[Rule{Family: family, Priority: 5440, IIF: linuxLoopback, Table: DefaultTable}] = true
			}
		}
	}
	return want
}

func passPrecommitRules(mode bool) map[Rule]bool {
	want := passExpectedRules(mode)
	for rule := range want {
		if rule.Priority == 5420 || rule.Priority == 5440 {
			delete(want, rule)
		}
	}
	return want
}

func passExpectedRoutes(collision bool) map[Route]bool {
	want := map[Route]bool{
		{Destination: prefix("192.0.2.0/25"), Metric: ^uint32(0), Unreachable: true}: true,
		{Destination: prefix("3fff::/21"), Metric: ^uint32(0), Unreachable: true}:    true,
	}
	if !collision {
		want[passNew] = true
	}
	return want
}

// A source sampled once, an exclusive collision, a failed dump and a write
// with an optional lost acknowledgment must settle without taking a foreign
// object. Same-interface, same-shape Darwin routes cannot be distinguished.
// Counterexample trace excluded from the positive schedule: Addrs observes an
// empty interface. A foreign writer assigns 192.0.2.9/24.
// AddAddr(192.0.2.9/25) then upserts that address. An acknowledged add cannot be claimed as safe.
// Another excluded trace is AddAddr landing with a lost acknowledgment, then
// shutdown: the reconciler cannot prove it owns that address to remove it.
func TestReconcilerPassOrderConvergesWithoutTakingForeignObjects(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		linux := hegel.Draw(ht, pbt.Spanning(0, 1)) == 1
		mode := hegel.Draw(ht, pbt.Spanning(0, 1)) == 1
		foreignKinds := []string{"address", "route", "collision"}
		if linux {
			foreignKinds = append(foreignKinds, "rule")
		}
		foreignKind := foreignKinds[hegel.Draw(ht, pbt.Spanning(0, len(foreignKinds)-1))]
		readKinds := []string{"addresses", "routes"}
		if linux {
			readKinds = append(readKinds, "rules")
		}
		if mode {
			readKinds = append(readKinds, "fallback read")
		}
		writeKinds := []string{"add address", "add route", "delete route"}
		if linux {
			writeKinds = append(writeKinds, "add rule")
		}
		if mode {
			writeKinds = append(writeKinds, "fallback write")
		}
		readAt := readKinds[hegel.Draw(ht, pbt.Spanning(0, len(readKinds)-1))]
		writeAt := writeKinds[hegel.Draw(ht, pbt.Spanning(0, len(writeKinds)-1))]
		foreignAt := []string{"addresses", "routes", "add address", "add route"}[hegel.Draw(ht, pbt.Spanning(0, 3))]
		if foreignKind == "collision" {
			foreignAt = []string{"addresses", "routes"}[hegel.Draw(ht, pbt.Spanning(0, 1))]
		}
		late, before, land := hegel.Draw(ht, pbt.Spanning(0, 1)) == 1, hegel.Draw(ht, pbt.Spanning(0, 1)) == 1, hegel.Draw(ht, pbt.Spanning(0, 1)) == 1
		tbl := Table{Addresses: prefixes(passAddress), Reconcile: schema.Duration(time.Minute)}
		if mode {
			tbl = tbl.WithMode(&ExitMode{Fallback: FallbackNone})
		}
		tbl = tbl.Normalized()
		source := &passSource{RouteTable: netstack.NewRouteTable()}
		source.Installed([]Route{passOld})
		source.RouteTable.Set(netip.Prefix{}, passOld.Destination, nil)
		recorded := newRecording(t)
		fake := recorded.fakeKernel
		fake.routes[passOld] = true
		profile := "darwin"
		if linux {
			profile = "linux"
		}
		m := &passModel{profile: profile, mode: mode, addresses: map[netip.Prefix]bool{}, ownedAddresses: map[netip.Prefix]bool{},
			routes: map[Route]bool{passOld: true}, foreignRoutes: map[Route]bool{}, rules: map[Rule]bool{}, foreignRules: map[Rule]bool{},
			wakePending: true}
		base := &passPlatform{platform: recorded, fake: fake, model: m, foreignKind: foreignKind, foreignAt: foreignAt,
			foreignBefore: before, readAt: readAt, writeAt: writeAt, writeLands: land,
			readErr: errors.New("scripted read failure"), writeErr: errors.New("scripted lost write")}
		var plat platform
		if linux {
			for _, rule := range downRules(downOverlay) {
				fake.rules[rule], m.rules[rule] = true, true
			}
			m.downPairState = true
			plat = &passLinux{passPlatform: base}
		} else {
			base.platform = routesOnly{inner: fake}
			// onCovering installs the platform's cover and sets the rule engine to nil.
			initial := newReconciler(tbl, Runtime{Interface: "ranet0", Overlay: downOverlay}, tbl.Assigned(nil), source, routesOnly{inner: fake})
			cover := onCovering(initial, fake)
			plat = &passDarwin{passPlatform: base, covering: cover}
		}
		networkReads := 0
		rt := Runtime{Interface: "ranet0", Overlay: downOverlay, Sessions: func() int { return 1 }, Network: func() NetworkState { networkReads++; return NetworkState{} }}
		r := newReconciler(tbl, rt, tbl.Assigned(nil), source, plat)
		r.installed = map[Route]bool{passOld: true}
		if late {
			source.changeAfterSample = true
		} else {
			source.change()
		}
		retry := NewRetryTimer()
		defer retry.Stop()
		for pass := range 9 {
			m.passCount++
			if !m.wakePending {
				m.wakePending = true
			} // periodic sweep
			m.wakePending = false
			base.readRoutes, base.readRules = 0, 0
			priorReports := len(source.installed)
			priorLanded := len(m.landed)
			priorAttempts := len(m.attempts)
			beforeDown := maps.Clone(m.rules)
			err := r.reconcile()
			m.generation, m.sampled = source.generation, source.sampled
			if err != nil {
				m.retryPending, m.wakePending = true, true
				retry.Failed(r.table.Reconcile.Duration())
				if r.Stats().Err == "" {
					ht.Fatalf("failed pass reported success: %v", m.trace)
				}
			} else {
				m.retryPending = false
				retry.Passed()
				if r.Stats().Err != "" {
					ht.Fatalf("clean pass reported failure: %v", m.trace)
				}
			}
			if !maps.Equal(r.owned, m.ownedAddresses) {
				ht.Fatalf("address ownership disagrees with acknowledged adds: kernel %v, model %v, trace %v", r.owned, m.ownedAddresses, m.trace)
			}
			if m.fallback != (fake.fallback != nil) {
				ht.Fatalf("switch write model and kernel disagree: %v", m.trace)
			}
			if pass == 0 && late && slices.ContainsFunc(m.landed[priorLanded:], func(w passWrite) bool { return w.route == passNew }) {
				ht.Fatalf("mixed source generations in a pass: %v", m.trace)
			}
			if pass == 0 && readAt == "routes" && priorReports > 0 && len(source.installed) > priorReports &&
				!slices.Equal(source.installed[priorReports-1], source.installed[len(source.installed)-1]) {
				ht.Fatalf("failed route dump changed installed report: %v", m.trace)
			}
			if pass == 0 && readAt == "addresses" && mode && linux {
				for rule := range beforeDown {
					if isDownRule(rule) && !m.rules[rule] {
						ht.Fatalf("unknown address mode released %s: %v", rule, m.trace)
					}
				}
			}
			if mode && r.Stats().Exit != nil && r.Stats().Exit.Fallback != nil && base.model.observedFallback == nil &&
				r.Stats().Exit.Fallback.State == FallbackHolding {
				ht.Fatalf("failed switch readback reported holding: %v", m.trace)
			}
			if foreignKind == "collision" && m.foreignUsed && m.sampled == 1 && m.readFault.used && m.writeFault.used && err == nil {
				contested := 0
				for _, w := range m.attempts[priorAttempts:] {
					if w.name == "add route" && w.route.Destination == passNew.Destination {
						contested++
					}
				}
				if contested != 1 {
					ht.Fatalf("settled pass attempted the occupied key %d times: %v", contested, m.trace)
				}
			}
			if !m.foreignUsed || !m.readFault.used || !m.writeFault.used || m.sampled != 1 || err != nil {
				continue
			}
			if !fake.addrs[passAddress] || m.routes[passOld] {
				continue
			}
			if foreignKind == "collision" {
				if m.routes[passNew] || !m.foreignRoutes[passCollision] {
					ht.Fatalf("foreign collision overwritten: %v", m.trace)
				}
			} else if !m.routes[passNew] {
				continue
			}
			if !m.addresses[passForeignAddress] && foreignKind == "address" {
				ht.Fatalf("foreign address disappeared: %v", m.trace)
			}
			if !maps.Equal(m.routes, passExpectedRoutes(foreignKind == "collision")) {
				continue
			}
			if m.downPairState || !m.addresses[passAddress] {
				continue
			}
			if linux && !maps.Equal(m.rules, passExpectedRules(mode)) {
				continue
			}
			if mode && (r.Stats().Exit == nil || r.Stats().Exit.Fallback == nil || r.Stats().Exit.Fallback.State == FallbackNotHolding) {
				continue
			}
			if pass == 8 {
				ht.Fatalf("bound exceeded before terminal clean pass: %v", m.trace)
			}
			attempted := len(m.attempts)
			landed := len(m.landed)
			if err := r.reconcile(); err != nil {
				ht.Fatalf("terminal clean pass: %v, trace %v", err, m.trace)
			}
			if len(m.landed) != landed {
				ht.Fatalf("terminal pass landed writes: %v", m.landed[landed:])
			}
			if foreignKind == "collision" {
				attempts := m.attempts[attempted:]
				if len(attempts) != 1 || attempts[0].name != "add route" || attempts[0].route.Destination != passNew.Destination ||
					r.Stats().Skipped != 1 || r.Stats().Added != 0 {
					ht.Fatalf("contested route was not exclusively retried and skipped: attempts %v, stats %+v", attempts, r.Stats())
				}
			} else if len(m.attempts) != attempted {
				ht.Fatalf("terminal pass attempted writes: %v", m.attempts[attempted:])
			}
			if networkReads != m.passCount+1 {
				ht.Fatalf("pass sampled network %d times in %d passes", networkReads, m.passCount+1)
			}
			if m.retryPending {
				ht.Fatal("clean pass retained retry backoff")
			}
			return
		}
		ht.Fatalf("pass bound: phase %s, profile %s, source %d/%d, faults %t/%t, foreign %t, trace %v; same-shape Darwin routes on one interface cannot be distinguished", m.phase, m.profile, m.sampled, m.generation, m.readFault.used, m.writeFault.used, m.foreignUsed, m.trace)
	})
}
