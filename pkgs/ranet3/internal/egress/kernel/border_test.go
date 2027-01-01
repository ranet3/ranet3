// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/events"
	meshkernel "ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/logtest"
	"ranet3.com/pkgs/ranet3/schema"
)

// fakeBorder stands in for the kernel under the antispoof filter, as fakeBackend
// does under the translator
type fakeBorder struct {
	mu        sync.Mutex
	held      []Installed
	applied   int
	withdrawn int
	// failRules makes a host whose chain cannot be listed, and failLast one
	// whose read given earlier rules fails, as a judgement that cannot render
	// them would
	failRules, failLast bool
	// failApply makes a host that will not take the chain
	failApply bool
	// failWithdraw makes a host that will not let the filter's chains go
	failWithdraw bool
	// garble makes a host that holds the last rule written under a comment cut short
	garble bool
	// fault is how the table or the chain differs from what Apply writes. An
	// apply, which makes the table again, clears it unless stuck holds it.
	fault string
	stuck bool
	// sets is each set's prefixes as the last Apply or Fill left them, which a
	// readback against other prefixes reads as a fault
	sets borderSets
	// failFill makes a host that will not take a set's elements
	failFill bool
	// counts is each rule's packet counter by spec, as a readback finds it
	counts map[string]uint64
	// changed stands for another writer's changes to what the filter writes, nil for none
	changed chan struct{}
	// missed stands for notifications the backend lost, nil for none
	missed chan struct{}
	// log records each listing, apply and withdrawal in order
	log []string
	// only is the rules the host writes as rules of their own, every rule
	// where it is nil
	only func(BorderRule) bool
	// exact makes a host that matches an interface by its exact name alone
	exact bool
	// unready is the reason a readback gives for the host not being ready
	// beside its rules, which no rewrite changes
	unready string
	// every is the sweep the host asks for, zero for the default
	every time.Duration
	// applying, where set, runs as Apply begins, before the host takes the write
	applying func()
}

func (f *fakeBorder) entries() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.log)
}

// readback is the filter as a read finds it, its rules read by comment against
// rules and each set against sets where each is not nil
func (f *fakeBorder) readback(rules []BorderRule, sets borderSets) chainReadback {
	out := slices.Clone(f.held)
	for i := range out {
		out[i].Packets = f.counts[out[i].Spec]
	}
	// a filter read back with no rule and no fault is one nobody wrote
	read := chainReadback{rules: out, fault: f.fault, unready: f.unready, held: len(f.held) != 0 || f.fault != ""}
	if name := slices.Sorted(maps.Keys(sets.changed(f.sets))); sets != nil && read.fault == "" && len(name) > 0 {
		read.fault = "its set " + name[0] + " holds other elements"
	}
	same := slices.EqualFunc(out, rules, func(held Installed, rule BorderRule) bool { return held.Spec == rule.String() })
	if rules != nil && read.fault == "" && !same {
		read.fault = "its chains read back other than they were written"
	}
	return read
}

// Rules reads the filter back against rules and sets, and the same host
// against last where it is given
func (f *fakeBorder) Rules(rules []BorderRule, sets borderSets, last ...BorderRule) (chainReadback, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.log = append(f.log, "rules")
	if f.failRules || f.failLast && last != nil {
		return chainReadback{}, errors.New("no")
	}
	read := f.readback(rules, sets)
	if last != nil {
		read.lastFault = f.readback(last, sets).fault
	}
	return read, nil
}

func (f *fakeBorder) Read([]BorderRule) (chainReadback, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.readback(nil, nil), nil
}

// Fill logs fill and the names of the sets it fills, and refuses a move from
// ranges a set does not hold, which a delta would apply to the wrong elements
func (f *fakeBorder) Fill(_ []BorderRule, was, sets borderSets) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.log = append(f.log, "fill "+strings.Join(slices.Sorted(maps.Keys(sets)), " "))
	if f.failFill {
		return errors.New("no")
	}
	for name := range sets {
		if !slices.Equal(was[name], f.sets[name]) {
			return fmt.Errorf("fill moves set %s from %v, which holds %v", name, was[name], f.sets[name])
		}
	}
	if f.sets == nil {
		f.sets = borderSets{}
	}
	maps.Copy(f.sets, sets)
	return nil
}

// errApplyRefused is a host's refusal of the chain under failApply
var errApplyRefused = errors.New("no")

func (f *fakeBorder) Apply(rules []BorderRule, sets borderSets) error {
	if f.applying != nil {
		f.applying()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.log = append(f.log, "apply")
	if f.failApply {
		return errApplyRefused
	}
	f.applied++
	if !f.stuck {
		f.fault = ""
	}
	f.held = nil
	for _, rule := range rules {
		f.held = append(f.held, Installed{Spec: rule.String()})
	}
	f.sets = maps.Clone(sets)
	if f.garble && len(f.held) != 0 {
		last := &f.held[len(f.held)-1]
		last.Spec = last.Spec[:len(last.Spec)-1]
	}
	return nil
}

// Withdraw reports the filter removed where a read would find it
func (f *fakeBorder) Withdraw() (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.log = append(f.log, "withdraw")
	if f.failWithdraw {
		return false, errors.New("no")
	}
	f.withdrawn++
	removed := len(f.held) != 0 || f.fault != ""
	f.held = nil
	return removed, nil
}

func (f *fakeBorder) Changed() <-chan struct{} { return f.changed }

func (f *fakeBorder) Missed() <-chan struct{} { return f.missed }

func (f *fakeBorder) Close() error { return nil }

func (f *fakeBorder) Leave() error { return nil }

// where, chain and readings read as the linux backend's
func (f *fakeBorder) where(cfg *egress.Border) string {
	if cfg == nil {
		return "nftables table inet ranet3 chain entry"
	}
	return "nftables table inet ranet3 chains antispoof and entry"
}

func (f *fakeBorder) writes(rule BorderRule) bool {
	return f.only == nil || f.only(rule)
}

func (f *fakeBorder) holds(string) bool { return true }

func (f *fakeBorder) sweep() time.Duration { return f.every }

// generation is 0, a host that counts no transactions, as pf
func (f *fakeBorder) generation() uint32 { return 0 }

func (f *fakeBorder) wildcards() bool { return !f.exact }

func (f *fakeBorder) chain(name string) egress.BorderChainReading {
	hook, priority := "prerouting", -300
	if name == EntryChain {
		hook, priority = "postrouting", 110
	}
	return egress.BorderChainReading{Name: name, Hook: hook, Priority: &priority}
}

func (f *fakeBorder) readings(sets borderSets) []egress.BorderSetReading { return sets.readings() }

// allSpecs is both chains' rules as held
func (f *fakeBorder) allSpecs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, rule := range f.held {
		out = append(out, rule.Spec)
	}
	return out
}

// specs is the antispoof chain's rules as held, the entry chain's left out
func (f *fakeBorder) specs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, 0, len(f.held))
	for _, rule := range f.held {
		if !strings.HasPrefix(rule.Spec, "return ") && !strings.HasSuffix(rule.Spec, " entering the mesh") {
			out = append(out, rule.Spec)
		}
	}
	return out
}

func (f *fakeBorder) setCount(spec string, packets uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.counts == nil {
		f.counts = map[string]uint64{}
	}
	f.counts[spec] = packets
}

// borderRuntime is a filter's runtime over the mesh tun and lo, recording on bus
func borderRuntime(bus *events.Bus) egress.BorderRuntime {
	return egress.BorderRuntime{Tun: "ranet0", Inside: []string{"ranet0", "lo"}, Events: bus}
}

// entryRules is the entry chain's rules, which follow the antispoof chain's
const entryRules = 10

// mappedDrop is the antispoof chain's first rule
const mappedDrop = "drop ipv6 source ::ffff:0.0.0.0/96"

// readyMoves is each move of the filter's readiness bus recorded, in order
func readyMoves(bus *events.Bus) []string {
	var out []string
	for _, event := range bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "antispoof.ready" }, 0) {
		out = append(out, event.Attrs["ready"])
	}
	return out
}

// overlay is a valid overlay list of both families
func overlay(t *testing.T, raw ...string) *egress.Border {
	t.Helper()
	if len(raw) == 0 {
		raw = []string{"198.18.0.0/15", "3fff::/20"}
	}
	return &egress.Border{Overlay: prefixes(t, raw...)}
}

// ranges is the addresses of raw's prefixes as ranges
func ranges(raw ...string) []egress.Range {
	prefixes := make([]netip.Prefix, 0, len(raw))
	for _, text := range raw {
		prefixes = append(prefixes, netip.MustParsePrefix(text))
	}
	return meshkernel.Ranges(prefixes)
}

// runBorder runs f until the test ends
func runBorder(t *testing.T, f *BorderFilter) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})
}

// A reload returns only after the pass using its requested policy reads the
// host back. A failed readback cannot make the prior policy current again.
func TestBorderApplyWaitsForHostReadback(t *testing.T) {
	be := &fakeBorder{}
	f, err := startBorderFilter(overlay(t, "192.0.2.0/24"), borderRuntime(nil), be)
	if err != nil {
		t.Fatal(err)
	}
	runBorder(t, f)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	next := overlay(t, "192.0.2.0/24", "198.51.100.0/24")
	be.mu.Lock()
	be.unready = "the host did not enable the filter"
	be.mu.Unlock()
	if err := f.Apply(ctx, *next); err == nil || !strings.Contains(err.Error(), "the host did not enable the filter") {
		t.Fatalf("the reload answered %v without the host's readback failure", err)
	}
	if f.Stats().Ready || !reflect.DeepEqual(f.Capability(), *next) {
		t.Fatal("the failed readback restored the prior policy or reported ready")
	}
	be.mu.Lock()
	be.unready = ""
	be.mu.Unlock()
	if err := f.Apply(ctx, *next); err != nil {
		t.Fatalf("the next readback was refused: %v", err)
	}
	if !f.Stats().Ready {
		t.Fatal("the reload returned without a ready host readback")
	}
}

func TestBorderApplyStopsWaitingWhenCanceled(t *testing.T) {
	be := &fakeBorder{}
	f, err := startBorderFilter(overlay(t, "192.0.2.0/24"), borderRuntime(nil), be)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	next := overlay(t, "192.0.2.0/24", "198.51.100.0/24")
	if err := f.Apply(ctx, *next); !errors.Is(err, context.Canceled) {
		t.Fatalf("the reload answered %v instead of its canceled wait", err)
	}
	if !reflect.DeepEqual(f.Capability(), *next) {
		t.Fatal("the timed-out reload restored the prior policy")
	}
}

// endedWait is a wait that has ended as its caller comes to wait, right after during has run
type endedWait struct {
	context.Context
	during func()
}

func (w endedWait) Done() <-chan struct{} {
	w.during()
	return w.Context.Done()
}

// An answer that is there as the wait for it ends stands, whether the pass
// read the host back or found it not ready, so a request the host did read
// back is never taken for one it did not. The select over the 2 picks either
// at random, so each case runs answeredTries times.
func TestBorderApplyTakesAnAnswerThatIsThereAsItsWaitEnds(t *testing.T) {
	const answeredTries = 64
	for name, unready := range map[string]string{
		"read back": "",
		"not ready": "the host did not enable the filter",
	} {
		t.Run(name, func(t *testing.T) {
			be := &fakeBorder{}
			f, err := startBorderFilter(overlay(t, "192.0.2.0/24"), borderRuntime(nil), be)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = f.Close() })
			be.mu.Lock()
			be.unready = unready
			be.mu.Unlock()
			ended, cancel := context.WithCancel(context.Background())
			cancel()
			next := overlay(t, "192.0.2.0/24", "198.51.100.0/24")
			for try := range answeredTries {
				err := f.Apply(endedWait{ended, func() { _ = f.reconcile() }}, *next)
				if unready == "" && err != nil || unready != "" && (err == nil || !strings.Contains(err.Error(), unready)) {
					t.Fatalf("try %d: the request was answered %v, want the answer of the pass that ran before its wait ended, %q", try, err, unready)
				}
			}
		})
	}
}

// A request that waits for its configuration is answered by a pass that read
// the host back, also where a wake of the routes runs the pass and finds the
// rules and the sets as the last pass read them, which reads nothing where no
// request waits. A host whose read then fails has the request answered with
// the failure.
func TestBorderApplyIsAnsweredOnlyByAPassThatReadTheHostBack(t *testing.T) {
	be := &fakeBorder{}
	cfg := overlay(t, "192.0.2.0/24")
	f, err := startBorderFilter(cfg, borderRuntime(nil), be)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		be.mu.Lock()
		be.failRules = false
		be.mu.Unlock()
		_ = f.Close()
	})
	f.trigger = "routes"
	reads := len(be.entries())
	if err := f.reconcile(); err != nil || len(be.entries()) != reads {
		t.Fatalf("a pass the routes woke with nothing changed and no request waiting answered %v and logged %v, want no read", err, be.entries()[reads:])
	}
	answered := make(chan error, 1)
	go func() { answered <- f.Apply(context.Background(), *cfg) }()
	for deadline := time.Now().Add(PassWait); ; time.Sleep(passPoll) {
		f.waitMu.Lock()
		waits := f.pending != nil
		f.waitMu.Unlock()
		if waits {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the request did not come to wait within %v", PassWait)
		}
	}
	be.mu.Lock()
	be.failRules = true
	be.mu.Unlock()
	// the wake of the routes runs ahead of the request's own
	f.trigger = "routes"
	passErr := f.reconcile()
	select {
	case err = <-answered:
	case <-time.After(PassWait):
		t.Fatalf("the pass answered %v and left the request waiting", passErr)
	}
	if err == nil || passErr == nil || !slices.Equal(be.entries()[reads:], []string{"rules"}) {
		t.Fatalf("the request was answered %v by a pass that answered %v and logged %v, want the failure of the one read", err, passErr, be.entries()[reads:])
	}
	if f.Stats().Ready {
		t.Error("the filter reads ready behind a read that failed")
	}
}

// waitForPass waits for an antispoof.pass event woken by trigger
func waitForPass(t *testing.T, bus *events.Bus, trigger string) {
	t.Helper()
	for deadline := time.Now().Add(PassWait); ; time.Sleep(passPoll) {
		var triggers []string
		for _, event := range bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "antispoof.pass" }, 0) {
			triggers = append(triggers, event.Attrs["trigger"])
		}
		if slices.Contains(triggers, trigger) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the antispoof filter recorded passes woken by %q, none by %s", triggers, trigger)
		}
	}
}

// The chain drops an IPv4-mapped source from every device first, an IPv4-only
// overlay too, then takes everything else arriving on a device inside the
// mesh before it drops anything, then drops by source, the list in one order
// whatever order it was written in, with no carved drop while no carve-out
// exists
func TestBorderChainDropsAMappedSourceAheadOfTheInsideAccepts(t *testing.T) {
	be := &fakeBorder{}
	rt := borderRuntime(nil)
	rt.Inside = []string{"ranet0", "lo", "dummy0"}
	f, err := startBorderFilter(overlay(t, "3fff::/20", "198.18.0.0/15", "192.0.2.0/24"), rt, be)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		mappedDrop,
		"accept via ranet0",
		"accept via lo",
		"accept via dummy0",
		"drop ipv4 source 192.0.2.0/24",
		"drop ipv4 source 198.18.0.0/15",
		"drop ipv6 source 3fff::/20",
	}
	if got := be.specs(); !slices.Equal(got, want) {
		t.Errorf("installed %q, want %q", got, want)
	}
	if !f.Stats().Ready || f.Stats().Installed != len(want)+entryRules {
		t.Errorf("the pass reports %+v, want ready with %d rules", f.Stats(), len(want)+entryRules)
	}
	be = &fakeBorder{}
	f, err = startBorderFilter(overlay(t, "198.18.0.0/15"), rt, be)
	if err != nil {
		t.Fatal(err)
	}
	if got := be.specs(); len(got) == 0 || got[0] != mappedDrop {
		t.Errorf("an IPv4-only overlay installed %q, want %s first", got, mappedDrop)
	}
	// its drops are the IPv4 overlay's, the entry chain's and the mapped one,
	// with no overlay drop of IPv6
	kinds := []egress.BorderDrop{
		{Reason: "overlay_source", Family: "ipv4"}, {Reason: "mesh_entry", Family: "ipv4"}, {Reason: "mesh_entry", Family: "ipv6"},
		{Reason: "mapped_source", Family: "ipv6"},
	}
	if got := f.Stats().Kinds; !slices.Equal(got, kinds) {
		t.Errorf("an IPv4-only overlay writes the drops %v, want %v", got, kinds)
	}
}

// The entry chain lets a packet leave by the tun only as a reply, toward a
// link-local or multicast IPv6 destination, from a source this node owns or
// toward a none class's destination, family by family, and drops the rest,
// counted. A node with no overlay holds the entry chain alone, and its chains
// and sets are made again whole on every rewrite with or without one.
func TestEntryChainRunsWithAndWithoutTheBorder(t *testing.T) {
	want := []string{
		"return via other than ranet0",
		"return a reply",
		"return ipv6 to fe80::/10",
		"return ipv6 to ff00::/8",
		"return ipv4 source @owned4",
		"return ipv6 source @owned6",
		"return ipv4 to @none4",
		"return ipv6 to @none6",
		"drop ipv4 entering the mesh",
		"drop ipv6 entering the mesh",
	}
	for _, cfg := range []*egress.Border{overlay(t), nil} {
		be := &fakeBorder{}
		f, err := startBorderFilter(cfg, borderRuntime(nil), be)
		if err != nil {
			t.Fatal(err)
		}
		var entry []string
		for _, rule := range be.held {
			if !slices.Contains(be.specs(), rule.Spec) {
				entry = append(entry, rule.Spec)
			}
		}
		if !slices.Equal(entry, want) {
			t.Errorf("with overlay %v the entry chain holds %q, want %q", cfg, entry, want)
		}
		if bordered := len(be.specs()) != 0; bordered != (cfg != nil) {
			t.Errorf("with overlay %v the antispoof chain holds %q", cfg, be.specs())
		}
		if be.entries()[1] != "apply" || !f.ready {
			t.Errorf("with overlay %v the start went %q", cfg, be.entries())
		}
	}
}

// The sets follow what the runtime derives, under a start that took over what
// an earlier one wrote as under the one that wrote it: a pass that finds them
// moved moves the moved ones alone, from what the filter holds, and rewrites no
// chain, a pass woken by the mesh's table that finds nothing moved reads
// nothing, and another writer's change to a set's elements has the whole filter
// rewritten
func TestBorderRefillsTheSetsThatMovedAlone(t *testing.T) {
	derived := egress.BorderSets{Owned: ranges("192.0.2.1/32")}
	rt := borderRuntime(nil)
	rt.Sets = func(*egress.Border) egress.BorderSets { return derived }
	be := &fakeBorder{}
	if _, err := startBorderFilter(nil, rt, be); err != nil {
		t.Fatal(err)
	}
	if got := be.sets[ownedSet+"4"]; !slices.Equal(got, derived.Owned) {
		t.Fatalf("the start wrote owned4 %v, want %v", got, derived.Owned)
	}
	mark := len(be.entries())
	f, err := startBorderFilter(nil, rt, be)
	if err != nil {
		t.Fatal(err)
	}
	if got := be.entries()[mark:]; !slices.Equal(got, []string{"rules"}) {
		t.Fatalf("the start that took the filter over went %q, want its read alone", got)
	}
	f.trigger = "routes"
	mark = len(be.entries())
	if err := f.reconcile(); err != nil || len(be.entries()) != mark {
		t.Errorf("a pass that found nothing moved went %q with %v", be.entries()[mark:], err)
	}
	derived.Owned = append(derived.Owned, ranges("2001:db8::/48")...)
	derived.None = ranges("203.0.113.0/24")
	if err := f.reconcile(); err != nil {
		t.Fatal(err)
	}
	if got, want := be.entries()[mark:], []string{"rules", "fill none4 owned6", "rules"}; !slices.Equal(got, want) || !f.ready {
		t.Errorf("a pass with two sets moved went %q, ready %v, want %q", got, f.ready, want)
	}
	be.mu.Lock()
	be.sets[noneSet+"4"] = nil
	be.mu.Unlock()
	mark = len(be.entries())
	f.trigger = "changed"
	if err := f.reconcile(); err != nil {
		t.Fatal(err)
	}
	if got, want := be.entries()[mark:], []string{"rules", "apply", "rules"}; !slices.Equal(got, want) || !f.ready {
		t.Errorf("a pass after another writer emptied a set went %q, ready %v, want %q", got, f.ready, want)
	}
}

// the sets read by name as nftables sets, the word a debug read heads each
// with
func TestBorderSetsReadAsNftablesSets(t *testing.T) {
	got := borderSets{ownedSet + "6": ranges("2001:db8::/48"), ownedSet + "4": ranges("192.0.2.1/32")}.readings()
	if len(got) != 2 || got[0].Kind != "set" || got[0].Name != ownedSet+"4" || got[1].Kind != "set" || got[1].Name != ownedSet+"6" {
		t.Errorf("the sets read as %+v", got)
	}
}

// Each pass derives its sets from the configuration it writes the rules
// from, the one the last reload handed the filter, nil where overlay is
// not written
func TestBorderDerivesTheSetsFromTheConfigurationItRuns(t *testing.T) {
	var read []*egress.Border
	rt := borderRuntime(nil)
	rt.Sets = func(cfg *egress.Border) egress.BorderSets {
		read = append(read, cfg)
		return egress.BorderSets{}
	}
	if _, err := startBorderFilter(nil, rt, &fakeBorder{}); err != nil || len(read) != 1 || read[0] != nil {
		t.Fatalf("with no overlay the start derived the sets from %v, %v", read, err)
	}
	read = nil
	f, err := startBorderFilter(overlay(t), rt, &fakeBorder{})
	if err != nil {
		t.Fatal(err)
	}
	next := *overlay(t)
	next.Antispoof = egress.Antispoof{Interface: map[string]egress.AntispoofInterface{"eth1": {Exempt: prefixes(t, "198.18.1.0/24")}}}
	next.Own, next.Addresses = []netip.Prefix{netip.MustParsePrefix("198.18.1.0/25")}, []netip.Prefix{netip.MustParsePrefix("198.18.1.200/32")}
	if err := f.setConfig(&next); err != nil {
		t.Fatal(err)
	}
	if err := f.reconcile(); err != nil {
		t.Fatal(err)
	}
	if len(read) != 2 || read[1] == nil || !reflect.DeepEqual(*read[1], next) {
		t.Errorf("the pass after the reload derived the sets from %+v, want %+v", read, next)
	}
}

// A carve-out is accepted from its own link ahead of the overlay's drops and
// behind the drop of the mesh's prefixes inside any carve-out of its family,
// which a family with no carve-out leaves out, and each one coming and going
// is reported once, at warning and at info, with an event
func TestBorderCarveOutIsAcceptedFromItsLinkAndReportedOnce(t *testing.T) {
	var lines strings.Builder
	logtest.SetDefault(t, slog.New(slog.NewTextHandler(&lines, nil)))
	bus := events.New()
	lease := egress.CarveOut{Link: "eth0", Prefix: netip.MustParsePrefix("198.18.0.0/24")}
	derived := egress.BorderSets{CarveOuts: []egress.CarveOut{lease}, Carved: ranges("198.18.0.5/32")}
	rt := borderRuntime(bus)
	rt.Sets = func(*egress.Border) egress.BorderSets { return derived }
	be := &fakeBorder{}
	f, err := startBorderFilter(overlay(t), rt, be)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		mappedDrop,
		"accept via ranet0",
		"accept via lo",
		"drop ipv4 source @carved4",
		"accept via eth0 source 198.18.0.0/24",
		"drop ipv4 source 198.18.0.0/15",
		"drop ipv6 source 3fff::/20",
	}
	if got := be.specs(); !slices.Equal(got, want) {
		t.Errorf("installed %q, want %q", got, want)
	}
	if got := be.sets[carvedSet+"4"]; !slices.Equal(got, derived.Carved) {
		t.Errorf("carved4 holds %v, want %v", got, derived.Carved)
	}
	if got := f.Stats().CarveOuts; !slices.Equal(got, derived.CarveOuts) {
		t.Errorf("the status names the carve-outs %v, want %v", got, derived.CarveOuts)
	}
	f.reconcile()
	derived = egress.BorderSets{}
	f.reconcile()
	f.reconcile()
	if got := be.specs(); slices.Contains(got, "drop ipv4 source @carved4") {
		t.Errorf("with the carve-out gone the chain holds %q, its carved drop among them", got)
	}
	var got []string
	for _, event := range bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "antispoof.carve" }, 0) {
		got = append(got, event.Attrs["link"]+" "+event.Attrs["prefix"]+" "+event.Attrs["carved"])
	}
	if want := []string{"eth0 198.18.0.0/24 true", "eth0 198.18.0.0/24 false"}; !slices.Equal(got, want) {
		t.Errorf("recorded antispoof.carve %q, want %q", got, want)
	}
	if strings.Count(lines.String(), "level=WARN msg=\"antispoof carves the overlay for a link that holds part of it\"") != 1 ||
		strings.Count(lines.String(), "level=INFO msg=\"antispoof no longer carves the overlay for a link\"") != 1 {
		t.Errorf("the carve-out was not logged once each way:\n%s", lines.String())
	}
}

// Another node's prefix coming to overlap an exemption is reported once, at
// warning with an event naming the exemption, the prefix, its part the carved
// sets take, the peer it is routed via and the selected route's router-id,
// and its end at info with no event
func TestBorderExemptionConflictIsReportedOnce(t *testing.T) {
	var lines strings.Builder
	logtest.SetDefault(t, slog.New(slog.NewTextHandler(&lines, nil)))
	bus := events.New()
	p := netip.MustParsePrefix
	conflict := egress.ExemptConflict{Exemption: egress.Exemption{Interface: "eth1", Prefix: p("198.18.0.0/25")}, Prefix: p("198.18.0.64/28"), Carved: p("198.18.0.64/28"), Via: "example/peer", RouterID: "0102030405060708"}
	derived := egress.BorderSets{Carved: ranges("198.18.0.64/28"), Conflicts: []egress.ExemptConflict{conflict}}
	rt := borderRuntime(bus)
	rt.Sets = func(*egress.Border) egress.BorderSets { return derived }
	cfg := overlay(t)
	cfg.Antispoof = egress.Antispoof{Interface: map[string]egress.AntispoofInterface{"eth1": {Exempt: []schema.Prefix{schema.MustPrefix("198.18.0.0/25")}}}}
	f, err := startBorderFilter(cfg, rt, &fakeBorder{})
	if err != nil {
		t.Fatal(err)
	}
	f.reconcile()
	derived = egress.BorderSets{}
	f.reconcile()
	f.reconcile()
	var got []string
	for _, event := range bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "antispoof.conflict" }, 0) {
		got = append(got, strings.Join([]string{event.Attrs["exemption"], event.Attrs["interface"], event.Attrs["prefix"], event.Attrs["carved"], event.Attrs["routed_via"], event.Attrs["router_id"]}, " "))
	}
	if want := []string{"198.18.0.0/25 eth1 198.18.0.64/28 198.18.0.64/28 example/peer 0102030405060708"}; !slices.Equal(got, want) {
		t.Errorf("recorded antispoof.conflict %q, want %q", got, want)
	}
	if strings.Count(lines.String(), "level=WARN msg=\"antispoof drops part of an exemption, since another node's prefix holds it\"") != 1 ||
		strings.Count(lines.String(), "level=INFO msg=\"antispoof no longer drops part of an exemption for another node's prefix\"") != 1 {
		t.Errorf("the conflict was not logged once each way:\n%s", lines.String())
	}
}

// A conflict read through routes from two sources at once, whose route then
// moves to another peer and another router-id between two passes, and which a
// second source joins again, drops what it dropped, so the filter reports it
// once, the event naming the first route it read, and logs its end once, when
// the carved sets no longer hold it
func TestBorderExemptionConflictMovingItsRouteIsReportedOnce(t *testing.T) {
	var lines strings.Builder
	logtest.SetDefault(t, slog.New(slog.NewTextHandler(&lines, nil)))
	bus := events.New()
	p := netip.MustParsePrefix
	conflict := egress.ExemptConflict{Exemption: egress.Exemption{Interface: "eth1", Prefix: p("198.18.0.0/25")}, Prefix: p("198.18.0.64/28"), Carved: p("198.18.0.64/28"), Via: "example/peer-a", RouterID: "0102030405060708"}
	// the same drop the first pass reads through a route from another source too
	alongside := conflict
	alongside.Via = "example/peer-c"
	derived := egress.BorderSets{Carved: ranges("198.18.0.64/28"), Conflicts: []egress.ExemptConflict{conflict, alongside}}
	rt := borderRuntime(bus)
	rt.Sets = func(*egress.Border) egress.BorderSets { return derived }
	cfg := overlay(t)
	cfg.Antispoof = egress.Antispoof{Interface: map[string]egress.AntispoofInterface{"eth1": {Exempt: []schema.Prefix{schema.MustPrefix("198.18.0.0/25")}}}}
	f, err := startBorderFilter(cfg, rt, &fakeBorder{})
	if err != nil {
		t.Fatal(err)
	}
	moved := conflict
	moved.Via, moved.RouterID = "example/peer-b", "0807060504030201"
	derived.Conflicts = []egress.ExemptConflict{moved}
	f.reconcile()
	f.reconcile()
	if strings.Contains(lines.String(), "antispoof no longer drops part of an exemption") {
		t.Errorf("the filter logged the end of a drop whose route moved while the carved sets hold it:\n%s", lines.String())
	}
	joined := moved
	joined.Via = "example/peer-c"
	derived.Conflicts = []egress.ExemptConflict{moved, joined}
	f.reconcile()
	derived = egress.BorderSets{}
	f.reconcile()
	var got []string
	for _, event := range bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "antispoof.conflict" }, 0) {
		got = append(got, event.Attrs["routed_via"]+" "+event.Attrs["router_id"])
	}
	if want := []string{"example/peer-a 0102030405060708"}; !slices.Equal(got, want) {
		t.Errorf("recorded antispoof.conflict %q for one drop whose route moved, want %q", got, want)
	}
	if strings.Count(lines.String(), "level=WARN msg=\"antispoof drops part of an exemption, since another node's prefix holds it\"") != 1 ||
		strings.Count(lines.String(), "level=INFO msg=\"antispoof no longer drops part of an exemption for another node's prefix\"") != 1 {
		t.Errorf("a drop whose route moved was not logged once each way:\n%s", lines.String())
	}
}

// Another node's prefix inside one exemption written under two interfaces is
// two drops, each reported once, and the end of one is logged while the other
// stays
func TestBorderExemptionConflictUnderTwoInterfacesIsTwoReports(t *testing.T) {
	var lines strings.Builder
	logtest.SetDefault(t, slog.New(slog.NewTextHandler(&lines, nil)))
	bus := events.New()
	p := netip.MustParsePrefix
	on := func(name string) egress.ExemptConflict {
		return egress.ExemptConflict{Exemption: egress.Exemption{Interface: name, Prefix: p("198.18.0.0/25")}, Prefix: p("198.18.0.64/28"), Carved: p("198.18.0.64/28"), Via: "example/peer"}
	}
	derived := egress.BorderSets{Carved: ranges("198.18.0.64/28"), Conflicts: []egress.ExemptConflict{on("eth1"), on("eth2")}}
	rt := borderRuntime(bus)
	rt.Sets = func(*egress.Border) egress.BorderSets { return derived }
	cfg := overlay(t)
	cfg.Antispoof = egress.Antispoof{Interface: map[string]egress.AntispoofInterface{
		"eth1": {Exempt: []schema.Prefix{schema.MustPrefix("198.18.0.0/25")}},
		"eth2": {Exempt: []schema.Prefix{schema.MustPrefix("198.18.0.0/25")}},
	}}
	f, err := startBorderFilter(cfg, rt, &fakeBorder{})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, event := range bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "antispoof.conflict" }, 0) {
		got = append(got, event.Attrs["interface"])
	}
	if want := []string{"eth1", "eth2"}; !slices.Equal(got, want) {
		t.Errorf("one prefix under the exemption of eth1 and of eth2 recorded antispoof.conflict for %q, want %q", got, want)
	}
	started := lines.Len()
	derived.Conflicts = []egress.ExemptConflict{on("eth1")}
	f.reconcile()
	var ends []string
	for line := range strings.SplitSeq(lines.String()[started:], "\n") {
		if strings.Contains(line, "antispoof no longer drops part of an exemption") {
			ends = append(ends, line)
		}
	}
	if len(ends) != 1 || !strings.Contains(ends[0], "interface=eth2 prefix=198.18.0.64/28") {
		t.Errorf("eth2's drop went while eth1's stayed and the filter logged the ends %q:\n%s", ends, lines.String())
	}
}

// The chain drops a mapped source, accepts the inside, drops the carved sets'
// sources of each family with a carve-out or an exemption, accepts the
// carve-outs and then the exemptions, the shared ones first and then each
// interface's by name, each list in one order whatever order it was written
// in, and drops the overlay last. A family exempted with no carve-out holds
// its carved drop, and one neither carved nor exempted holds none.
func TestBorderAcceptsExemptionsBehindTheCarvedDropAndTheCarveOuts(t *testing.T) {
	cfg := overlay(t, "198.18.0.0/15", "3fff::/20")
	cfg.Antispoof = egress.Antispoof{
		Exempt: prefixes(t, "3fff:0:1::/48", "198.18.1.0/24"),
		Interface: map[string]egress.AntispoofInterface{
			"wl*":  {Exempt: prefixes(t, "198.18.3.0/24", "198.18.2.0/24")},
			"eth1": {Exempt: prefixes(t, "198.18.4.0/24")},
		},
	}
	lease := egress.CarveOut{Link: "eth0", Prefix: netip.MustParsePrefix("198.18.0.0/24")}
	rt := borderRuntime(nil)
	rt.Sets = func(*egress.Border) egress.BorderSets { return egress.BorderSets{CarveOuts: []egress.CarveOut{lease}} }
	be := &fakeBorder{}
	f, err := startBorderFilter(cfg, rt, be)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		mappedDrop,
		"accept via ranet0",
		"accept via lo",
		"drop ipv4 source @carved4",
		"drop ipv6 source @carved6",
		"accept via eth0 source 198.18.0.0/24",
		"accept exempt source 198.18.1.0/24",
		"accept exempt source 3fff:0:1::/48",
		"accept exempt via eth1 source 198.18.4.0/24",
		"accept exempt via wl* source 198.18.2.0/24",
		"accept exempt via wl* source 198.18.3.0/24",
		"drop ipv4 source 198.18.0.0/15",
		"drop ipv6 source 3fff::/20",
	}
	if got := be.specs(); !slices.Equal(got, want) || !f.ready {
		t.Errorf("installed %q, ready %v, want %q", got, f.ready, want)
	}
	for _, chain := range f.Debug().Chains {
		for _, rule := range chain.Rules {
			if strings.HasPrefix(rule.Spec, "accept exempt") && (rule.Verdict != "accept" || rule.Reason != "exempt") {
				t.Errorf("%s reads verdict %q and reason %q, want accept and exempt", rule.Spec, rule.Verdict, rule.Reason)
			}
		}
	}
	// an IPv6 exemption alone carves IPv6 alone
	cfg = overlay(t, "198.18.0.0/15", "3fff::/20")
	cfg.Antispoof = egress.Antispoof{Interface: map[string]egress.AntispoofInterface{"eth1": {Exempt: prefixes(t, "3fff:0:1::/48")}}}
	be = &fakeBorder{}
	if _, err := startBorderFilter(cfg, borderRuntime(nil), be); err != nil {
		t.Fatal(err)
	}
	want = []string{
		mappedDrop,
		"accept via ranet0",
		"accept via lo",
		"drop ipv6 source @carved6",
		"accept exempt via eth1 source 3fff:0:1::/48",
		"drop ipv4 source 198.18.0.0/15",
		"drop ipv6 source 3fff::/20",
	}
	if got := be.specs(); !slices.Equal(got, want) {
		t.Errorf("with an IPv6 exemption alone installed %q, want %q", got, want)
	}
}

// A change of the host's links wakes a pass well inside a sweep: a lease
// overlapping the overlay that comes is carved, its accept and its carved drop
// written and its mesh prefixes in the carved set, and one that goes takes
// them with it
func TestBorderFollowsTheHostsLinksBetweenSweeps(t *testing.T) {
	lease := egress.BorderSets{CarveOuts: []egress.CarveOut{{Link: "eth0", Prefix: netip.MustParsePrefix("198.18.0.0/24")}}, Carved: ranges("198.18.0.5/32")}
	var mu sync.Mutex
	derived := egress.BorderSets{}
	network := make(chan struct{}, 1)
	rt := borderRuntime(nil)
	rt.Sets = func(*egress.Border) egress.BorderSets {
		mu.Lock()
		defer mu.Unlock()
		return derived
	}
	rt.Network = network
	be := &fakeBorder{}
	f, err := startBorderFilter(overlay(t), rt, be)
	if err != nil {
		t.Fatal(err)
	}
	f.sweep = lateSweep
	runBorder(t, f)
	carved := func() bool {
		be.mu.Lock()
		set := slices.Clone(be.sets[carvedSet+"4"])
		be.mu.Unlock()
		specs := be.specs()
		return slices.Contains(specs, "accept via eth0 source 198.18.0.0/24") && slices.Contains(specs, "drop ipv4 source @carved4") && slices.Equal(set, lease.Carved)
	}
	for _, step := range []struct {
		what string
		sets egress.BorderSets
		want bool
	}{{"a lease that came", lease, true}, {"a lease that went", egress.BorderSets{}, false}} {
		mu.Lock()
		derived = step.sets
		mu.Unlock()
		network <- struct{}{}
		for deadline := time.Now().Add(PassWait); carved() != step.want; time.Sleep(passPoll) {
			if time.Now().After(deadline) {
				t.Fatalf("after %s the chain holds %q, carved %v, want carved %v", step.what, be.specs(), carved(), step.want)
			}
		}
	}
}

// Validation runs in this package, so an overlay list sent by a control plane
// is judged by the rules a written one is
func TestBorderRefusesWhatWouldNotFilter(t *testing.T) {
	for _, one := range []struct {
		name string
		cfg  *egress.Border
		want string
	}{
		{"an empty overlay", &egress.Border{}, "overlay is empty, so the antispoof filter would pass every forged mesh source"},
		{"an entry that is not a prefix", &egress.Border{Overlay: []schema.Prefix{{}}}, "is not a prefix"},
		{"bits below the length", &egress.Border{Overlay: []schema.Prefix{schema.MustPrefix("198.18.0.1/15")}}, "has bits set below its prefix length"},
		{"an IPv4 prefix written as IPv6", overlay(t, "::ffff:198.18.0.0/111"), "written as IPv6, so write it as 198.18.0.0/15"},
		{"every IPv4 address", overlay(t, "0.0.0.0/0"), "covers every address of its family"},
		{"every IPv6 address", overlay(t, "::/0"), "covers every address of its family"},
		{"an IPv4 prefix under the floor", overlay(t, "8.0.0.0/7"), "is shorter than /8 for IPv4 or /12 for IPv6"},
		{"an IPv6 prefix under the floor", overlay(t, "2000::/11"), "is shorter than /8 for IPv4 or /12 for IPv6"},
		{"an entry written twice", overlay(t, "198.18.0.0/15", "3fff::/20", "198.18.0.0/15"), "198.18.0.0/15 is written twice"},
	} {
		t.Run(one.name, func(t *testing.T) {
			f := newBorderFilter(overlay(t), borderRuntime(nil), &fakeBorder{})
			err := f.setConfig(one.cfg)
			if err == nil || !strings.Contains(err.Error(), one.want) {
				t.Fatalf("refused with %v, want a message containing %q", err, one.want)
			}
			if got := f.Capability(); len(got.Overlay) != 2 {
				t.Errorf("a refused reload left the filter at %v, want the overlay it ran", got)
			}
			if err := one.cfg.Validate(); err == nil || !strings.Contains(err.Error(), one.want) {
				t.Errorf("Validate refused with %v, want a message containing %q", err, one.want)
			}
		})
	}
	// each floor is the shortest prefix taken, not the longest refused
	if err := overlay(t, "10.0.0.0/8", "2000::/12", "192.0.2.7/32", "3fff::7/128").Validate(); err != nil {
		t.Errorf("an overlay at the floors and at full length was refused: %v", err)
	}
}

// The filter runs only with a device inside the mesh, the tun at least, since
// a chain with no accept would drop the mesh's own traffic on every hop
func TestBorderNeedsTheDevicesInsideTheMesh(t *testing.T) {
	_, err := NewBorderFilter(overlay(t), egress.BorderRuntime{})
	if err == nil || !strings.Contains(err.Error(), "needs the devices inside the mesh") {
		t.Fatalf("NewBorderFilter returned %v, want the missing inside list refused", err)
	}
}

// A node that asked for the filter does not start without it: the first pass
// runs before NewBorderFilter returns, and a chain that will not install or
// does not read back as written refuses the start, which withdraws the chains
// the pass made and leaves any other: those it found, which the log names as
// left, and whatever is there where the first read failed, which it names
// nothing of. The log names the filter withdrawn only where its chains went,
// which a first write that failed on a host with none leaves out.
func TestNewBorderRefusesAChainItCannotReadBack(t *testing.T) {
	for _, one := range []struct {
		name      string
		be        *fakeBorder
		want      string
		withdrawn int
		named     bool
		gone      bool
	}{
		{"a chain the host will not take", &fakeBorder{failApply: true}, "could not be installed in nftables table inet ranet3 chains antispoof and entry: its chains read back other than they were written, and the write failed: no", 1, false, false},
		{"a chain that reads back otherwise", &fakeBorder{garble: true}, "is not ready, since its chains read back other than they were written", 1, false, true},
		{"found chains the host will not let be rewritten", &fakeBorder{failApply: true, fault: "its chain antispoof is missing"}, "its chain antispoof is missing, and the write failed: no", 0, true, false},
		{"a table the first read cannot list", &fakeBorder{failRules: true}, "list rules: no", 0, false, false},
	} {
		t.Run(one.name, func(t *testing.T) {
			var lines strings.Builder
			logtest.SetDefault(t, slog.New(slog.NewTextHandler(&lines, nil)))
			bus := events.New()
			f, err := startBorderFilter(overlay(t), borderRuntime(bus), one.be)
			if err == nil || !strings.Contains(err.Error(), one.want) {
				t.Fatalf("the start returned %v, want a refusal containing %q", err, one.want)
			}
			if f != nil {
				t.Error("a refused start handed back a filter")
			}
			if one.be.withdrawn != one.withdrawn {
				t.Errorf("the refused start withdrew %d times, want %d", one.be.withdrawn, one.withdrawn)
			}
			if named := strings.Contains(lines.String(), "antispoof filter is leaving the chains it found"); named != one.named {
				t.Errorf("the refused start named the chains it found as left %t, want %t:\n%s", named, one.named, lines.String())
			}
			if gone := strings.Contains(lines.String(), "antispoof filter withdrawn"); gone != one.gone {
				t.Errorf("the refused start named the filter withdrawn %t, want %t:\n%s", gone, one.gone, lines.String())
			}
			if moves := readyMoves(bus); slices.Contains(moves, "true") {
				t.Errorf("the refused start reported the antispoof filter ready: %q", moves)
			}
		})
	}
	bus := events.New()
	be := &fakeBorder{}
	if _, err := startBorderFilter(overlay(t), borderRuntime(bus), be); err != nil {
		t.Fatal(err)
	}
	if got, moves := be.entries(), readyMoves(bus); !slices.Equal(got, []string{"rules", "apply", "rules"}) || !slices.Equal(moves, []string{"true"}) {
		t.Errorf("the start went %q with readiness moving %q, want a pass that installs and reads back, then ready", got, moves)
	}
}

// A filter closed before it ran reports itself not ready, withdraws its chains and sets
// its first pass made, and leaves those the pass found, whether it took them
// over as they were or rewrote them
func TestBorderClosedBeforeItRanLeavesOnlyTheTableItFound(t *testing.T) {
	for _, one := range []struct {
		name      string
		found     func(*fakeBorder)
		withdrawn int
	}{
		{"none found", func(*fakeBorder) {}, 1},
		{"one taken over", func(be *fakeBorder) {
			if _, err := startBorderFilter(overlay(t), borderRuntime(nil), be); err != nil {
				t.Fatal(err)
			}
		}, 0},
		{"one rewritten", func(be *fakeBorder) { be.fault = "its table holds no chain" }, 0},
	} {
		t.Run(one.name, func(t *testing.T) {
			be := &fakeBorder{}
			one.found(be)
			bus := events.New()
			f, err := startBorderFilter(overlay(t), borderRuntime(bus), be)
			if err != nil {
				t.Fatal(err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			if be.withdrawn != one.withdrawn {
				t.Errorf("the filter closed before it ran withdrew %d times, want %d", be.withdrawn, one.withdrawn)
			}
			if got, want := readyMoves(bus), []string{"true", "false"}; !slices.Equal(got, want) {
				t.Errorf("the antispoof filter's readiness moved %q, want %q", got, want)
			}
		})
	}
}

// A pass that rewrote the chain or failed is recorded with what woke it, and
// a quiet one is not
func TestBorderRecordsThePassesThatDidSomething(t *testing.T) {
	bus := events.New()
	be := &fakeBorder{}
	f := newBorderFilter(overlay(t), borderRuntime(bus), be)
	f.trigger = "sweep"
	f.reconcile()
	f.reconcile()
	be.held = nil
	be.failApply = true
	f.reconcile()
	var got [][]string
	for _, event := range bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "antispoof.pass" }, 0) {
		if event.Attrs["took"] == "" || event.Attrs["trigger"] != "sweep" {
			t.Errorf("a pass was recorded without its trigger or duration: %+v", event)
		}
		got = append(got, []string{event.Attrs["installed"], event.Attrs["err"]})
	}
	// the mapped drop, the two inside accepts and the overlay's two drops, with no carve-out and so no carved drop
	if want := [][]string{{fmt.Sprint(5 + entryRules), ""}, {"0", "its chains read back other than they were written, and the write failed: no"}}; !slices.EqualFunc(got, want, slices.Equal) {
		t.Errorf("the antispoof filter recorded %q, want %q", got, want)
	}
}

// orphanedFix ends the fault the readback of table inet ranet3 notes where it
// outlived its owner under the persist flag
const orphanedFix = "only deleting the table clears another, which takes every chain in it, those of a kill switch too, and can open the host: nft delete table inet ranet3"

// A rewrite the host refuses over a fault the readback found names both in
// the pass's error, which errors.Is still reads as the refusal, in Stats and
// in the readiness reason
func TestBorderFailedRewriteKeepsTheReadbacksFault(t *testing.T) {
	const fault = "its table carries flags 0x4, where none are written and 0x1 is dormant, and " + orphanedFix
	be := &fakeBorder{failApply: true, fault: fault, stuck: true}
	f := newBorderFilter(overlay(t), borderRuntime(nil), be)
	err := f.reconcile()
	want := fault + ", and the write failed: no"
	if !errors.Is(err, errApplyRefused) || err.Error() != want {
		t.Errorf("the pass returned %v, want %q wrapping the refusal", err, want)
	}
	if stats := f.Stats(); stats.Ready || stats.Unready != "a pass failed: "+want || stats.Err != want {
		t.Errorf("the pass reports ready %v with %q and the error %q, want not ready with the pass's error", stats.Ready, stats.Unready, stats.Err)
	}
}

// Each pass reads the drop counters and records what each drop its rules
// write took since the pass before, once, and only on a pass in which one
// moved, and logs nothing of it. With no IPv6 carve-out the chain writes no
// IPv6 carved drop, which neither the record nor the status names.
func TestBorderReportsDropsOncePerPass(t *testing.T) {
	var lines strings.Builder
	logtest.SetDefault(t, slog.New(slog.NewTextHandler(&lines, nil)))
	bus := events.New()
	be := &fakeBorder{}
	// an IPv4 carve-out, so the chain holds the IPv4 carved drop
	rt := borderRuntime(bus)
	rt.Sets = func(*egress.Border) egress.BorderSets {
		return egress.BorderSets{CarveOuts: []egress.CarveOut{{Link: "eth0", Prefix: netip.MustParsePrefix("198.18.0.0/24")}}}
	}
	f := newBorderFilter(overlay(t), rt, be)
	f.reconcile()
	be.setCount("drop ipv4 source 198.18.0.0/15", 3)
	f.reconcile()
	f.reconcile()
	be.setCount("drop ipv4 source 198.18.0.0/15", 5)
	be.setCount("drop ipv6 source 3fff::/20", 2)
	be.setCount("drop ipv4 source @carved4", 1)
	be.setCount("drop ipv6 entering the mesh", 4)
	be.setCount(mappedDrop, 6)
	// another writer flushed the chain, so this pass lists, rewrites and reads back
	be.mu.Lock()
	be.held = nil
	be.mu.Unlock()
	f.reconcile()
	var got []string
	for _, event := range bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "antispoof.dropped" }, 0) {
		var counts []string
		for _, kind := range egress.BorderDropKinds {
			count, ok := event.Attrs[kind.Name()]
			if !ok {
				count = "-"
			}
			counts = append(counts, count)
		}
		got = append(got, strings.Join(counts, " "))
	}
	if want := []string{"3 0 0 - 0 0 0", "2 2 1 - 0 4 6"}; !slices.Equal(got, want) {
		t.Errorf("recorded antispoof.dropped %q, want %q", got, want)
	}
	if kinds, want := f.Stats().Kinds, slices.Delete(slices.Clone(egress.BorderDropKinds[:]), 3, 4); !slices.Equal(kinds, want) {
		t.Errorf("the last pass writes the drops %v, want %v", kinds, want)
	}
	// the event and the counters carry the drops, so no pass logs them
	if strings.Contains(lines.String(), "dropped packets") {
		t.Errorf("a pass logged the drops:\n%s", lines.String())
	}
	if want := (egress.BorderDrops{5, 2, 1, 0, 0, 4, 6}); f.Stats().Dropped != want {
		t.Errorf("the last pass reports %+v dropped, want %+v", f.Stats().Dropped, want)
	}
}

// A counter below its last reading is a chain rewritten in between, which
// starts its counters from zero, so what it reads is all new
func TestBorderDropsAfterARewriteCountFromZero(t *testing.T) {
	was := egress.BorderDrops{10, 4}
	now := egress.BorderDrops{2, 6}
	if got, want := dropsSince(now, was), (egress.BorderDrops{2, 2}); got != want {
		t.Errorf("read %+v since %+v as %+v, want %+v", now, was, got, want)
	}
}

// Another writer changing the filter's chains wakes it, and it reports the
// border not ready before the pass that puts the chain back and ready again
// after it, with no sweep due
func TestAnotherWritersChangeTakesTheBorderDownUntilThePassRestoresIt(t *testing.T) {
	bus := events.New()
	be := &fakeBorder{changed: make(chan struct{}, 1)}
	f, err := startBorderFilter(overlay(t), borderRuntime(bus), be)
	if err != nil {
		t.Fatal(err)
	}
	f.sweep = lateSweep
	runBorder(t, f)
	be.mu.Lock()
	be.held = nil
	be.mu.Unlock()
	mark := len(be.entries())
	be.changed <- struct{}{}
	waitForPass(t, bus, "changed")
	if got, want := be.entries()[mark:], []string{"rules", "apply", "rules"}; !slices.Equal(got, want) {
		t.Errorf("after the change the antispoof filter went %q, want %q", got, want)
	}
	if got, want := readyMoves(bus), []string{"true", "false", "true"}; !slices.Equal(got, want) {
		t.Errorf("the antispoof filter's readiness moved %q, want %q", got, want)
	}
}

// A change of another writer's that a pass has already put right leaves the
// antispoof filter ready: the pass the change wakes reads the filter back as
// written, so its readiness never moves and it writes nothing. A not ready
// report for it would be a second loss for a change a pass already read and
// repaired, as when a sweep pass that repaired a deleted table runs ahead of
// the change's wake.
func TestChangeAPassHasAlreadyPutRightKeepsTheBorderReady(t *testing.T) {
	bus := events.New()
	be := &fakeBorder{changed: make(chan struct{}, 1)}
	f, err := startBorderFilter(overlay(t), borderRuntime(bus), be)
	if err != nil {
		t.Fatal(err)
	}
	f.sweep = lateSweep
	runBorder(t, f)
	mark, before := len(be.entries()), f.Stats().At
	be.changed <- struct{}{}
	// a pass that writes nothing records no event, and its stats mark its end
	for deadline := time.Now().Add(PassWait); f.Stats().At.Equal(before); time.Sleep(passPoll) {
		if time.Now().After(deadline) {
			t.Fatal("the change woke no pass")
		}
	}
	if got, want := be.entries()[mark:], []string{"rules"}; !slices.Equal(got, want) {
		t.Errorf("after a change a pass had already put right the antispoof filter went %q, want %q", got, want)
	}
	if got, want := readyMoves(bus), []string{"true"}; !slices.Equal(got, want) {
		t.Errorf("for a change a pass had already put right the antispoof filter's readiness moved %q, want %q", got, want)
	}
}

// A change the pass it wakes reads back makes status and debug not ready
// before that pass writes the changed chains again, then both become ready
// when that pass repairs them
func TestBorderChangePublishesReadinessBeforeRewrite(t *testing.T) {
	bus := events.New()
	be := &fakeBorder{changed: make(chan struct{}, 1)}
	f, err := startBorderFilter(overlay(t), borderRuntime(bus), be)
	if err != nil {
		t.Fatal(err)
	}
	before := f.Stats()
	f.sweep = lateSweep
	entered, resume := make(chan struct{}), make(chan struct{})
	var paused atomic.Bool
	be.applying = func() {
		if !paused.Swap(true) {
			close(entered)
			<-resume
		}
	}
	runBorder(t, f)
	release := sync.OnceFunc(func() { close(resume) })
	t.Cleanup(release)
	be.mu.Lock()
	be.held = nil
	be.mu.Unlock()
	be.changed <- struct{}{}
	select {
	case <-entered:
	case <-time.After(PassWait):
		t.Fatal("the change did not wake a pass that rewrites the filter")
	}
	stats, debug := f.Stats(), f.Debug()
	if stats.Ready || debug.Ready || stats.Unready != "another writer changed its table" || debug.Unready != stats.Unready || stats.At != before.At || stats.Installed != before.Installed {
		t.Errorf("before the rewrite status is %+v and debug readiness is %v (%q), want not ready with the previous pass's counts", stats, debug.Ready, debug.Unready)
	}
	release()
	waitForPass(t, bus, "changed")
	if stats, debug := f.Stats(), f.Debug(); !stats.Ready || !debug.Ready || stats.Unready != "" || debug.Unready != "" {
		t.Errorf("after repair status is ready %v (%q), debug ready %v (%q)", stats.Ready, stats.Unready, debug.Ready, debug.Unready)
	}
}

// A rule another writer put in the chain, read back with no comment wherever
// it sits, the chain's rules in another order, and a table or a chain whose
// settings read back other than written each make the pass rewrite them,
// after which the filter reads ready. A chain nf_tables will not change in
// place is rewritten by deleting the chain first. A setting the rewrite cannot
// put back leaves the filter not ready, naming it.
func TestBorderRewritesWhatReadsBackOtherThanWritten(t *testing.T) {
	be := &fakeBorder{}
	f, err := startBorderFilter(overlay(t), borderRuntime(nil), be)
	if err != nil {
		t.Fatal(err)
	}
	const dormant = "its table carries flags 0x1, where none are written and 0x1 is dormant"
	for _, change := range []struct {
		name  string
		apply func()
		pass  []string
	}{
		{"a rule with no comment at the head of the chain", func() { be.held = append([]Installed{{}}, be.held...) }, []string{"rules", "apply", "rules"}},
		{"a rule with no comment at the tail of the chain", func() { be.held = append(be.held, Installed{}) }, []string{"rules", "apply", "rules"}},
		{"the chain's rules in another order", func() { slices.Reverse(be.held) }, []string{"rules", "apply", "rules"}},
		{"a table set dormant", func() { be.fault = dormant }, []string{"rules", "apply", "rules"}},
		{"the chain made again at another priority", func() { be.fault = "its chain antispoof reads back at priority 0" }, []string{"rules", "apply", "rules"}},
	} {
		be.mu.Lock()
		change.apply()
		be.mu.Unlock()
		mark := len(be.entries())
		if err := f.reconcile(); err != nil {
			t.Fatalf("%s: %v", change.name, err)
		}
		if got := be.entries()[mark:]; !slices.Equal(got, change.pass) || !f.ready {
			t.Errorf("%s: the pass went %q and left the filter ready %v, want %q and ready", change.name, got, f.ready, change.pass)
		}
	}
	be.mu.Lock()
	be.fault, be.stuck = dormant, true
	be.mu.Unlock()
	if err := f.reconcile(); err != nil {
		t.Fatal(err)
	}
	if f.ready || f.unready != dormant || f.Stats().Unready != dormant {
		t.Errorf("a table the rewrite leaves dormant reads ready %v, unready %q", f.ready, f.unready)
	}
}

// Notifications the backend lost wake a pass with no sweep due. Where that pass
// reads the filter back as written it leaves the border ready, since another
// table's large transaction overflows the socket as readily as a flush of this
// one, and where it finds whatever a lost deletion took it reports the border
// not ready before the write that puts the chains back and ready again after
// it, as the change's own pass would.
func TestMissedNotificationsWakeABorderPassThatReportsOnlyWhatItReadsBack(t *testing.T) {
	for name, lost := range map[string]struct {
		deleted       bool
		writes, moves []string
	}{
		"nothing changed": {false, []string{"rules"}, []string{"true"}},
		"a lost deletion": {true, []string{"rules", "apply", "rules"}, []string{"true", "false", "true"}},
	} {
		t.Run(name, func(t *testing.T) {
			bus := events.New()
			be := &fakeBorder{missed: make(chan struct{}, 1)}
			f, err := startBorderFilter(overlay(t), borderRuntime(bus), be)
			if err != nil {
				t.Fatal(err)
			}
			f.sweep = lateSweep
			runBorder(t, f)
			if lost.deleted {
				be.mu.Lock()
				be.held = nil
				be.mu.Unlock()
			}
			mark, before := len(be.entries()), f.Stats().At
			be.missed <- struct{}{}
			// a pass that writes nothing records no event, and its stats mark its end
			for deadline := time.Now().Add(PassWait); f.Stats().At.Equal(before); time.Sleep(passPoll) {
				if time.Now().After(deadline) {
					t.Fatal("the lost notifications woke no pass")
				}
			}
			if got := be.entries()[mark:]; !slices.Equal(got, lost.writes) {
				t.Errorf("after the lost notifications the antispoof filter went %q, want %q", got, lost.writes)
			}
			if got := readyMoves(bus); !slices.Equal(got, lost.moves) {
				t.Errorf("after the lost notifications the antispoof filter's readiness moved %q, want %q", got, lost.moves)
			}
		})
	}
}

// Another writer deleting the filter's table is reported, the border not ready
// and then ready again, whichever wake brings the pass that reads the deletion
// back: a sweep's pass or a pass lost notifications woke, run ahead of the
// change's own wake, reports it as the change's pass would
func TestAnotherWritersDeletionTakesTheBorderDownWhicheverPassReadsItBack(t *testing.T) {
	for name, ahead := range map[string]struct {
		sweep time.Duration
		// wake wakes the pass ahead of the change's, where no sweep does
		wake func(*fakeBorder)
	}{
		"a sweep's pass":           {sweep: sweepEvery},
		"lost notifications' pass": {sweep: lateSweep, wake: func(be *fakeBorder) { be.missed <- struct{}{} }},
	} {
		t.Run(name, func(t *testing.T) {
			bus := events.New()
			be := &fakeBorder{changed: make(chan struct{}, 1), missed: make(chan struct{}, 1)}
			f, err := startBorderFilter(overlay(t), borderRuntime(bus), be)
			if err != nil {
				t.Fatal(err)
			}
			f.sweep = ahead.sweep
			runBorder(t, f)
			wait := func(what string, ok func() bool) {
				t.Helper()
				for deadline := time.Now().Add(PassWait); !ok(); time.Sleep(passPoll) {
					if time.Now().After(deadline) {
						t.Fatalf("timed out waiting for %s, the readiness moving %q and the host going %q", what, readyMoves(bus), be.entries())
					}
				}
			}
			wait("the filter ready", func() bool { return slices.Contains(readyMoves(bus), "true") })
			mark := len(readyMoves(bus))
			be.mu.Lock()
			applied := be.applied
			be.held = nil
			be.mu.Unlock()
			if ahead.wake != nil {
				ahead.wake(be)
			}
			wait("the pass ahead of the change's to put the chains back", func() bool {
				be.mu.Lock()
				defer be.mu.Unlock()
				return be.applied > applied
			})
			be.changed <- struct{}{}
			wait("the deletion reported, the border not ready and then ready again", func() bool {
				moved := readyMoves(bus)[mark:]
				down := slices.Index(moved, "false")
				return down >= 0 && slices.Contains(moved[down:], "true")
			})
		})
	}
}

// A reload hands the filter a new overlay, and the run goroutine rewrites the
// chain at once rather than at the next sweep. The old chain the reload's pass
// reads back otherwise is no other writer's change, so the filter stays ready
// throughout.
func TestBorderReloadRewritesTheChainInPlace(t *testing.T) {
	bus := events.New()
	be := &fakeBorder{}
	f, err := startBorderFilter(overlay(t), borderRuntime(bus), be)
	if err != nil {
		t.Fatal(err)
	}
	f.sweep = lateSweep
	runBorder(t, f)
	if err := f.setConfig(overlay(t, "192.0.2.0/24")); err != nil {
		t.Fatal(err)
	}
	waitForPass(t, bus, "reload")
	want := []string{mappedDrop, "accept via ranet0", "accept via lo", "drop ipv4 source 192.0.2.0/24"}
	if got := be.specs(); !slices.Equal(got, want) {
		t.Errorf("after the reload the chain holds %q, want %q", got, want)
	}
	if got := readyMoves(bus); !slices.Equal(got, []string{"true"}) {
		t.Errorf("over the reload the filter's readiness moved %q, want it ready throughout", got)
	}
	if stats := f.Stats(); !stats.Ready || stats.Unready != "" {
		t.Errorf("after the reload the filter reads ready %v (%q), want ready", stats.Ready, stats.Unready)
	}
}

// A pass reports another writer's change only where the host no longer holds
// the rules the last pass read back ready, whatever woke it and whatever the
// rules ask for now. A reload stores its rules before the run goroutine takes
// its wake, so whichever wake comes first, the change's, a sweep's, lost
// notifications', the reload's own or a move of the routes, the network or
// the reconciler's report, brings the pass that reads the old chains back
// otherwise against the new rules. That pass judges its one read against the
// last ready rules too: where the old chains read back as written against
// them, as after a change a sweep's pass already put right, it leaves the
// filter ready, and where another writer changed or deleted them it takes the
// border down before the write that puts the new chains in. A retry's pass
// reads the same, though no retry comes over a ready filter. A filter the last
// pass left not ready for a cause of its own keeps that cause as its reason
// through the write, and reads ready after it.
func TestBorderReportsDamageToTheLastReadyRulesAloneWhateverTheWake(t *testing.T) {
	for _, old := range []struct {
		name string
		// refused refuses the sweep's rewrite, so the filter is not ready when the rules change
		refused bool
		change  func(be *fakeBorder)
		// moves is the readiness the pass moves, and down whether it reads not
		// ready for another writer's change at its write
		moves []string
		down  bool
	}{
		{name: "the old chains as written"},
		{name: "the old chains changed", change: func(be *fakeBorder) { be.held = append([]Installed{{}}, be.held...) }, moves: []string{"false", "true"}, down: true},
		{name: "the old table deleted", change: func(be *fakeBorder) { be.held, be.sets = nil, nil }, moves: []string{"false", "true"}, down: true},
		{name: "a filter not ready, the old table deleted", refused: true, moves: []string{"true"}},
	} {
		for _, trigger := range []string{"changed", "sweep", "retry", "missed", "reload", "routes", "network", "kernel"} {
			t.Run(old.name+", "+trigger, func(t *testing.T) {
				bus := events.New()
				be := &fakeBorder{}
				f, err := startBorderFilter(overlay(t), borderRuntime(bus), be)
				if err != nil {
					t.Fatal(err)
				}
				// another writer deletes the table, and a sweep's pass reads it ahead of the change's wake
				be.mu.Lock()
				be.held, be.failApply = nil, old.refused
				be.mu.Unlock()
				f.trigger = "sweep"
				swept := []string{"true", "false", "true"}
				if err := f.reconcile(); old.refused {
					swept = swept[:2]
					if err == nil {
						t.Fatal("a sweep's pass the host refused the rewrite of reported no error")
					}
				} else if err != nil {
					t.Fatal(err)
				}
				if got := readyMoves(bus); !slices.Equal(got, swept) {
					t.Fatalf("the sweep's pass over the deletion moved readiness %q, want %q", got, swept)
				}
				be.mu.Lock()
				be.failApply = false
				if old.change != nil {
					old.change(be)
				}
				be.mu.Unlock()
				before := f.Stats()
				var at egress.BorderStats
				be.applying = func() { at = f.Stats() }
				mark, read := len(readyMoves(bus)), len(be.entries())
				// the reload stores its rules before the run goroutine takes the wake
				f.config.Store(overlay(t, "192.0.2.0/24"))
				f.trigger = trigger
				if err := f.reconcile(); err != nil {
					t.Fatal(err)
				}
				if got := readyMoves(bus)[mark:]; !slices.Equal(got, old.moves) {
					t.Errorf("the %s pass moved readiness %q, want %q", trigger, got, old.moves)
				}
				if got := be.entries()[read:]; !slices.Equal(got, rewrite) {
					t.Errorf("the %s pass went %q, want %q", trigger, got, rewrite)
				}
				switch {
				case old.down:
					if at.Ready || at.Unready != "another writer changed its table" {
						t.Errorf("at the %s pass's write the filter reads ready %v (%q), want not ready for another writer's change", trigger, at.Ready, at.Unready)
					}
				case old.refused:
					if at.Ready || at.Unready != before.Unready {
						t.Errorf("at the %s pass's write the filter reads ready %v (%q), want not ready for its refused write (%q)", trigger, at.Ready, at.Unready, before.Unready)
					}
				case !at.Ready:
					t.Errorf("at the %s pass's write the filter reads not ready (%q), want ready", trigger, at.Unready)
				}
				want := []string{mappedDrop, "accept via ranet0", "accept via lo", "drop ipv4 source 192.0.2.0/24"}
				if got := be.specs(); !slices.Equal(got, want) {
					t.Errorf("after the %s pass the chain holds %q, want %q", trigger, got, want)
				}
				if stats := f.Stats(); !stats.Ready {
					t.Errorf("after the %s pass the filter reads not ready (%q), want ready", trigger, stats.Unready)
				}
			})
		}
	}
}

// A pass whose rules and sets both changed since the last ready pass, as a
// reload or a move of the routes or the network gives, judges its one read
// against the rules and the sets that pass wrote, not the sets it derives now:
// old chains and sets as written leave the filter ready through the write that
// puts the new ones in, and old chains, a set or a table another writer changed
// take the border down before that write and up after it, whichever wake brings
// the pass. A retry's pass reads the same, though no retry comes over a ready
// filter.
func TestBorderJudgesARulesAndSetsChangeAgainstWhatTheLastReadyPassWrote(t *testing.T) {
	for _, old := range []struct {
		name   string
		change func(be *fakeBorder)
		// moves is the readiness the pass moves, none where it reads ready at its write
		moves []string
	}{
		{name: "the old chains and sets as written"},
		{name: "the old chains changed", change: func(be *fakeBorder) { be.held = append([]Installed{{}}, be.held...) }, moves: []string{"false", "true"}},
		{name: "an old set another writer flushed", change: func(be *fakeBorder) { be.sets[ownedSet+"4"] = nil }, moves: []string{"false", "true"}},
		{name: "the old table deleted", change: func(be *fakeBorder) { be.held, be.sets = nil, nil }, moves: []string{"false", "true"}},
	} {
		for _, trigger := range []string{"changed", "sweep", "retry", "missed", "reload", "routes", "network", "kernel"} {
			t.Run(old.name+", "+trigger, func(t *testing.T) {
				bus := events.New()
				be := &fakeBorder{}
				derived := egress.BorderSets{Owned: ranges("198.51.100.1/32"), None: ranges("203.0.113.0/24")}
				rt := borderRuntime(bus)
				rt.Sets = func(*egress.Border) egress.BorderSets { return derived }
				f, err := startBorderFilter(overlay(t), rt, be)
				if err != nil {
					t.Fatal(err)
				}
				if stats := f.Stats(); !stats.Ready {
					t.Fatalf("the first pass reads not ready (%q)", stats.Unready)
				}
				be.mu.Lock()
				if old.change != nil {
					old.change(be)
				}
				be.mu.Unlock()
				var at egress.BorderStats
				be.applying = func() { at = f.Stats() }
				mark, read := len(readyMoves(bus)), len(be.entries())
				// the pass's rules and its sets both move: a new overlay, and a set the routes give
				f.config.Store(overlay(t, "192.0.2.0/24"))
				derived.None = ranges("203.0.113.0/24", "2001:db8::/48")
				f.trigger = trigger
				if err := f.reconcile(); err != nil {
					t.Fatal(err)
				}
				if got := readyMoves(bus)[mark:]; !slices.Equal(got, old.moves) {
					t.Errorf("the %s pass over %s moved readiness %q, want %q", trigger, old.name, got, old.moves)
				}
				if got := be.entries()[read:]; !slices.Equal(got, rewrite) {
					t.Errorf("the %s pass over %s went %q, want %q", trigger, old.name, got, rewrite)
				}
				switch {
				case old.moves == nil && !at.Ready:
					t.Errorf("at the %s pass's write over %s the filter reads not ready (%q), want ready", trigger, old.name, at.Unready)
				case old.moves != nil && (at.Ready || at.Unready != "another writer changed its table"):
					t.Errorf("at the %s pass's write over %s the filter reads ready %v (%q), want not ready for another writer's change", trigger, old.name, at.Ready, at.Unready)
				}
				be.mu.Lock()
				none6 := slices.Clone(be.sets[noneSet+"6"])
				be.mu.Unlock()
				if want := ranges("2001:db8::/48"); !slices.Equal(none6, want) {
					t.Errorf("after the %s pass over %s the host's set %s6 holds %v, want %v", trigger, old.name, noneSet, none6, want)
				}
				if stats := f.Stats(); !stats.Ready {
					t.Errorf("after the %s pass over %s the filter reads not ready (%q), want ready", trigger, old.name, stats.Unready)
				}
			})
		}
	}
}

// Another writer's change to a ready filter is reported, the border not ready
// from the readback before the write that puts the chains back and ready again
// after it, whichever wake brings the pass that reads it back: the change's
// own, a sweep's, lost notifications', a reload's that asks for the rules as
// they were, and a move of the routes, the network or the reconciler's report
// that moves a set. A retry's pass reads the same, though no retry comes over
// a ready filter. A move that moves no set over a ready filter reads nothing,
// and the next sweep or change reads the change back.
func TestAnotherWritersChangeToAReadyBorderIsReportedWhicheverPassReadsItBack(t *testing.T) {
	for _, change := range []struct {
		name string
		make func(be *fakeBorder)
	}{
		{"a rule with no comment at the head of the chain", func(be *fakeBorder) { be.held = append([]Installed{{}}, be.held...) }},
		{"the table deleted", func(be *fakeBorder) { be.held, be.sets = nil, nil }},
	} {
		for _, trigger := range []string{"changed", "sweep", "retry", "missed", "reload", "routes", "network", "kernel"} {
			t.Run(change.name+", "+trigger, func(t *testing.T) {
				bus := events.New()
				be := &fakeBorder{}
				derived := egress.BorderSets{Owned: ranges("192.0.2.1/32"), None: ranges("203.0.113.0/24")}
				rt := borderRuntime(bus)
				rt.Sets = func(*egress.Border) egress.BorderSets { return derived }
				f, err := startBorderFilter(nil, rt, be)
				if err != nil {
					t.Fatal(err)
				}
				be.mu.Lock()
				change.make(be)
				be.mu.Unlock()
				if trigger == "routes" || trigger == "network" || trigger == "kernel" {
					derived.None = ranges("203.0.113.0/24", "2001:db8::/48")
				}
				var at egress.BorderStats
				be.applying = func() { at = f.Stats() }
				mark, read := len(readyMoves(bus)), len(be.entries())
				f.trigger = trigger
				if err := f.reconcile(); err != nil {
					t.Fatal(err)
				}
				if got := be.entries()[read:]; !slices.Equal(got, rewrite) {
					t.Errorf("the %s pass over %s went %q, want %q", trigger, change.name, got, rewrite)
				}
				if at.Ready || at.Unready != "another writer changed its table" {
					t.Errorf("at the %s pass's write the filter reads ready %v (%q), want not ready for another writer's change", trigger, at.Ready, at.Unready)
				}
				if got, want := readyMoves(bus)[mark:], []string{"false", "true"}; !slices.Equal(got, want) {
					t.Errorf("the %s pass over %s moved readiness %q, want %q", trigger, change.name, got, want)
				}
			})
		}
	}
}

// A read that cannot be judged against the last ready rules fails the pass as a
// read that fails does: the pass writes nothing and reads not ready for the
// failed pass, never for another writer's change, which nothing showed, and
// the retry that reads the host again puts the new chains in
func TestBorderReadNotJudgedAgainstTheLastReadyRulesFailsThePass(t *testing.T) {
	bus := events.New()
	be := &fakeBorder{}
	f, err := startBorderFilter(overlay(t), borderRuntime(bus), be)
	if err != nil {
		t.Fatal(err)
	}
	be.mu.Lock()
	be.failLast = true
	be.mu.Unlock()
	mark, read := len(readyMoves(bus)), len(be.entries())
	f.config.Store(overlay(t, "192.0.2.0/24"))
	f.trigger = "reload"
	if err := f.reconcile(); err == nil {
		t.Fatal("a pass whose read failed reported no error")
	}
	if got := be.entries()[read:]; !slices.Equal(got, []string{"rules"}) {
		t.Errorf("the pass whose read failed went %q, want the read alone", got)
	}
	if stats := f.Stats(); stats.Ready || !strings.HasPrefix(stats.Unready, "a pass failed: list rules: ") {
		t.Errorf("after the failed read the filter reads ready %v (%q), want not ready for the failed pass", stats.Ready, stats.Unready)
	}
	be.mu.Lock()
	be.failLast = false
	be.mu.Unlock()
	f.trigger = "retry"
	if err := f.reconcile(); err != nil {
		t.Fatal(err)
	}
	if got, want := readyMoves(bus)[mark:], []string{"false", "true"}; !slices.Equal(got, want) {
		t.Errorf("over the failed read and its retry the readiness moved %q, want %q", got, want)
	}
	want := []string{mappedDrop, "accept via ranet0", "accept via lo", "drop ipv4 source 192.0.2.0/24"}
	if got := be.specs(); !slices.Equal(got, want) {
		t.Errorf("after the retry the chain holds %q, want %q", got, want)
	}
}

// A filter not ready for a cause of its own, a write the host refused, keeps
// that cause as its reason through a pass that reads the chains back otherwise
// than written, as its own refused write left them, which is no other writer's
// change: status and debug say what failed at that pass's write too, and the
// readiness moves only where the pass reads the filter ready
func TestBorderNotReadyForItsOwnFailedWriteNamesNoOtherWriter(t *testing.T) {
	bus := events.New()
	be := &fakeBorder{}
	f, err := startBorderFilter(overlay(t), borderRuntime(bus), be)
	if err != nil {
		t.Fatal(err)
	}
	// a reload whose write the host refuses leaves the old chains, which read back otherwise against the new rules
	be.mu.Lock()
	be.failApply = true
	be.mu.Unlock()
	f.config.Store(overlay(t, "192.0.2.0/24"))
	f.trigger = "reload"
	if err := f.reconcile(); err == nil {
		t.Fatal("a reload the host refused the write of reported no error")
	}
	failed := f.Stats().Unready
	if f.ready || !strings.HasPrefix(failed, "a pass failed: ") {
		t.Fatalf("after its refused write the filter reads ready %v (%q), want not ready for the failed pass", f.ready, failed)
	}
	mark := len(readyMoves(bus))
	type reading struct {
		ready   bool
		unready string
	}
	var at []reading
	be.applying = func() {
		stats, debug := f.Stats(), f.Debug()
		at = append(at, reading{stats.Ready || debug.Ready, stats.Unready}, reading{stats.Ready || debug.Ready, debug.Unready})
	}
	for _, refused := range []bool{true, false} {
		be.mu.Lock()
		be.failApply = refused
		be.mu.Unlock()
		f.trigger = "retry"
		if err := f.reconcile(); (err != nil) != refused {
			t.Fatalf("the retry's pass the host refused the write of %v answered %v", refused, err)
		}
	}
	want := []reading{{false, failed}, {false, failed}, {false, failed}, {false, failed}}
	if !slices.Equal(at, want) {
		t.Errorf("at each retry's write status and debug read %+v, want %+v", at, want)
	}
	if got, want := readyMoves(bus)[mark:], []string{"true"}; !slices.Equal(got, want) {
		t.Errorf("over the retries the readiness moved %q, want %q", got, want)
	}
}

// A pass that fails is tried again on the backoff rather than at the next sweep
func TestBorderRetriesAFailedPass(t *testing.T) {
	bus := events.New()
	be := &fakeBorder{changed: make(chan struct{}, 1)}
	f, err := startBorderFilter(overlay(t), borderRuntime(bus), be)
	if err != nil {
		t.Fatal(err)
	}
	f.sweep = lateSweep
	be.mu.Lock()
	be.held, be.failApply = nil, true
	be.mu.Unlock()
	runBorder(t, f)
	be.changed <- struct{}{}
	waitForPass(t, bus, "retry")
}

// A backend that asks for a sweep of its own, as pf's does, gets it, and one
// that asks for none sweeps every egress.DefaultSweep
func TestBorderSweepsAsItsBackendAsks(t *testing.T) {
	for every, want := range map[time.Duration]time.Duration{0: egress.DefaultSweep, 5 * time.Second: 5 * time.Second} {
		if f := newBorderFilter(overlay(t), borderRuntime(nil), &fakeBorder{every: every}); f.sweep != want {
			t.Errorf("a backend asking for %v sweeps every %v, want %v", every, f.sweep, want)
		}
	}
}

// A filter that stops reports the border not ready and withdraws its chains and sets,
// and Run returns the withdrawal's error
func TestBorderStopsNotReadyAndWithdraws(t *testing.T) {
	for _, failing := range []bool{false, true} {
		bus := events.New()
		be := &fakeBorder{}
		f, err := startBorderFilter(overlay(t), borderRuntime(bus), be)
		if err != nil {
			t.Fatal(err)
		}
		be.failWithdraw = failing
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		err = f.Run(ctx)
		if failing != (err != nil) {
			t.Errorf("a withdrawal failing %v stopped with %v", failing, err)
		}
		entries := be.entries()
		if got := entries[len(entries)-1]; got != "withdraw" {
			t.Errorf("the antispoof filter stopped by %q, want the withdrawal", got)
		}
		if got, want := readyMoves(bus), []string{"true", "false"}; !slices.Equal(got, want) {
			t.Errorf("the antispoof filter's readiness moved %q, want %q", got, want)
		}
	}
}

// A stop the daemon asked for, a close before Run, of chains the first pass
// made or found, and a stop for the mesh's failure log the filter not ready at
// info, since none is a fault of the filter, and another writer's change still
// logs it not ready at warn
func TestBorderLogsItsStopAtInfo(t *testing.T) {
	notReady := func(lines, level string) int {
		return strings.Count(lines, "level="+level+" msg=\"antispoof filter not ready\"")
	}
	closing := func(f *BorderFilter) error { return f.Close() }
	for _, c := range []struct {
		name  string
		found bool
		stop  func(*BorderFilter) error
	}{
		{"stop", false, func(f *BorderFilter) error {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			return f.Run(ctx)
		}},
		{"close before run", false, closing},
		{"close before run of chains found", true, closing},
		{"mesh failure", false, func(f *BorderFilter) error {
			ctx, cancel := context.WithCancelCause(context.Background())
			cancel(meshkernel.ErrMeshFailed)
			return f.Run(ctx)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			var lines strings.Builder
			logtest.SetDefault(t, slog.New(slog.NewTextHandler(&lines, nil)))
			be := &fakeBorder{}
			if c.found {
				// an earlier filter's pass leaves the chains for this one's first read to find
				if _, err := startBorderFilter(overlay(t), borderRuntime(nil), be); err != nil {
					t.Fatal(err)
				}
			}
			f, err := startBorderFilter(overlay(t), borderRuntime(events.New()), be)
			if err != nil {
				t.Fatal(err)
			}
			if err := c.stop(f); err != nil {
				t.Fatal(err)
			}
			if notReady(lines.String(), "INFO") != 1 || notReady(lines.String(), "WARN") != 0 {
				t.Errorf("the %s logged the filter not ready other than once at info:\n%s", c.name, lines.String())
			}
		})
	}

	var lines strings.Builder
	logtest.SetDefault(t, slog.New(slog.NewTextHandler(&lines, nil)))
	be := &fakeBorder{changed: make(chan struct{}, 1)}
	f, err := startBorderFilter(overlay(t), borderRuntime(events.New()), be)
	if err != nil {
		t.Fatal(err)
	}
	f.sweep = lateSweep
	ctx, cancel := context.WithCancel(context.Background())
	// the pass the change wakes ends the run, so Run returns on this goroutine
	f.rt.Sets = func(*egress.Border) egress.BorderSets {
		cancel()
		return egress.BorderSets{}
	}
	// the change took the filter's rules, which the pass reads back
	be.held = nil
	be.changed <- struct{}{}
	if err := f.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if notReady(lines.String(), "WARN") != 1 || notReady(lines.String(), "INFO") != 1 {
		t.Errorf("another writer's change then the stop logged the filter not ready other than once at warn and once at info:\n%s", lines.String())
	}
}

// A filter stopped for the mesh's failure or a refused start reports itself not
// ready and leaves its chains and sets, with a warning that names the failure,
// and one stopped for any other cause withdraws them
func TestBorderLeavesItsTableOnlyWhenStoppedForAFailure(t *testing.T) {
	const leaving = `level=WARN msg="antispoof filter is leaving its chains after `
	for _, test := range []struct {
		cause error
		// failure is the warning's word for a cause that leaves the table, empty for one that does not
		failure string
	}{
		{meshkernel.ErrMeshFailed, "the mesh failed"},
		{fmt.Errorf("stop: %w", meshkernel.ErrMeshFailed), "the mesh failed"},
		{meshkernel.ErrStartRefused, "the start was refused"},
		{nil, ""},
		{errors.New("another cause"), ""},
	} {
		var lines strings.Builder
		logtest.SetDefault(t, slog.New(slog.NewTextHandler(&lines, nil)))
		bus := events.New()
		be := &fakeBorder{}
		f, err := startBorderFilter(overlay(t), borderRuntime(bus), be)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancelCause(context.Background())
		cancel(test.cause)
		if err := f.Run(ctx); err != nil {
			t.Errorf("a filter stopped for %v returned %v", test.cause, err)
		}
		if left, want := be.withdrawn == 0, test.failure != ""; left != want {
			t.Errorf("a filter stopped for %v left its table %v, want %v", test.cause, left, want)
		}
		warned := 0
		if test.failure != "" {
			warned = 1
		}
		if strings.Count(lines.String(), leaving) != warned || strings.Count(lines.String(), leaving+test.failure+`"`) != warned {
			t.Errorf("a filter stopped for %v logged other than %d warnings that it leaves its chains after %q:\n%s", test.cause, warned, test.failure, lines.String())
		}
		if got, want := readyMoves(bus), []string{"true", "false"}; !slices.Equal(got, want) {
			t.Errorf("the antispoof filter's readiness moved %q for %v, want %q", got, test.cause, want)
		}
	}
}

// A debug read lays the filter held now beside the one the configuration asks
// for: each chain with its hook and priority, each desired rule with its
// counters or as not held yet, then any rule held that the configuration does
// not ask for, and the sets as the last pass asked for them
func TestBorderDebugReadsTheChainBesideTheDesiredOne(t *testing.T) {
	be := &fakeBorder{}
	f, err := startBorderFilter(overlay(t), borderRuntime(nil), be)
	if err != nil {
		t.Fatal(err)
	}
	be.setCount("drop ipv4 source 198.18.0.0/15", 12)
	be.setCount("", 3)
	be.mu.Lock()
	be.held = slices.DeleteFunc(be.held, func(rule Installed) bool { return rule.Spec == "accept via lo" })
	be.held = append(be.held, Installed{Spec: "drop ipv4 source 192.0.2.0/24"}, Installed{})
	be.mu.Unlock()
	debug := f.Debug()
	if debug.Where != "nftables table inet ranet3 chains antispoof and entry" || !debug.Ready {
		t.Errorf("the debug read reports %+v", debug)
	}
	var got []string
	for _, chain := range debug.Chains {
		priority := "none"
		if chain.Priority != nil {
			priority = fmt.Sprint(*chain.Priority)
		}
		got = append(got, fmt.Sprintf("chain %s %s %s", chain.Name, chain.Hook, priority))
		for _, rule := range chain.Rules {
			got = append(got, fmt.Sprintf("%s|%s|%s|%s|%v|%d", rule.Spec, rule.Verdict, rule.Reason, rule.Family, rule.Held, rule.Packets))
		}
	}
	for _, set := range debug.Sets {
		got = append(got, fmt.Sprintf("set %s %v", set.Name, set.Elements))
	}
	want := []string{
		"chain antispoof prerouting -300",
		mappedDrop + "|drop|mapped_source|ipv6|true|0",
		"accept via ranet0|accept|inside||true|0",
		"accept via lo|accept|inside||false|0",
		"drop ipv4 source 198.18.0.0/15|drop|overlay_source|ipv4|true|12",
		"drop ipv6 source 3fff::/20|drop|overlay_source|ipv6|true|0",
		"chain entry postrouting 110",
		"return via other than ranet0|return|outside||true|0",
		"return a reply|return|reply||true|0",
		"return ipv6 to fe80::/10|return|link_local|ipv6|true|0",
		"return ipv6 to ff00::/8|return|link_local|ipv6|true|0",
		"return ipv4 source @owned4|return|owned|ipv4|true|0",
		"return ipv6 source @owned6|return|owned|ipv6|true|0",
		"return ipv4 to @none4|return|none|ipv4|true|0",
		"return ipv6 to @none6|return|none|ipv6|true|0",
		"drop ipv4 entering the mesh|drop|mesh_entry|ipv4|true|0",
		"drop ipv6 entering the mesh|drop|mesh_entry|ipv6|true|0",
		"chain   none",
		"drop ipv4 source 192.0.2.0/24|drop|||true|0",
		"a rule with no comment||||true|3",
		"set carved4 []", "set carved6 []", "set none4 []", "set none6 []", "set owned4 []", "set owned6 []",
	}
	if !slices.Equal(got, want) {
		t.Errorf("the debug read lists\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

type borderSnapshot struct {
	*fakeBorder
	snapshot []Installed
}

func (b *borderSnapshot) Read([]BorderRule) (chainReadback, error) {
	return chainReadback{rules: b.snapshot}, nil
}

func TestBorderDebugPreservesRuleCopies(t *testing.T) {
	for _, c := range []struct {
		name, spec, verdict, reason, family string
		first, second                       uint64
	}{
		{"accept before", "accept via lo", "accept", "inside", "", 91, 7},
		{"accept after", "accept via lo", "accept", "inside", "", 7, 91},
		{"drop before", "drop ipv6 source 3fff::/20", "drop", "overlay_source", "ipv6", 91, 7},
		{"drop after", "drop ipv6 source 3fff::/20", "drop", "overlay_source", "ipv6", 7, 91},
	} {
		t.Run(c.name, func(t *testing.T) {
			be := &borderSnapshot{fakeBorder: &fakeBorder{only: func(rule BorderRule) bool { return rule.String() == c.spec }}}
			f, err := startBorderFilter(overlay(t), borderRuntime(nil), be)
			if err != nil {
				t.Fatal(err)
			}
			be.snapshot = []Installed{
				{Spec: c.spec, Chain: BorderChain, Packets: c.first, Bytes: c.first * 100},
				{Spec: "drop ipv4 source 192.0.2.0/24", Chain: BorderChain, Packets: 13, Bytes: 1300},
				{Spec: "drop ipv4 source 192.0.2.0/24", Chain: BorderChain, Packets: 29, Bytes: 2900},
				{Spec: c.spec, Chain: BorderChain, Packets: c.second, Bytes: c.second * 100},
			}
			want := []egress.BorderChainReading{
				{Name: BorderChain, Hook: "prerouting", Priority: new(-300), Rules: []egress.BorderReading{
					{Spec: c.spec, Verdict: c.verdict, Reason: c.reason, Family: c.family, Held: true, Packets: c.first, Bytes: c.first * 100},
				}},
				{Rules: []egress.BorderReading{
					{Spec: "drop ipv4 source 192.0.2.0/24", Verdict: "drop", Held: true, Packets: 13, Bytes: 1300},
					{Spec: "drop ipv4 source 192.0.2.0/24", Verdict: "drop", Held: true, Packets: 29, Bytes: 2900},
					{Spec: c.spec, Verdict: c.verdict, Held: true, Packets: c.second, Bytes: c.second * 100},
				}},
			}
			for range 2 {
				if got := f.Debug().Chains; !reflect.DeepEqual(got, want) {
					t.Errorf("debug rules = %+v, want %+v", got, want)
				}
			}
		})
	}
}

func TestBorderDebugMatchesTheHeldChain(t *testing.T) {
	be := &borderSnapshot{fakeBorder: &fakeBorder{only: func(rule BorderRule) bool { return rule.String() == "accept via lo" }}}
	f, err := startBorderFilter(overlay(t), borderRuntime(nil), be)
	if err != nil {
		t.Fatal(err)
	}
	be.snapshot = []Installed{{Spec: "accept via lo", Chain: "entry", Packets: 7, Bytes: 700}}
	want := []egress.BorderChainReading{
		{Name: BorderChain, Hook: "prerouting", Priority: new(-300), Rules: []egress.BorderReading{
			{Spec: "accept via lo", Verdict: "accept", Reason: "inside"},
		}},
		{Rules: []egress.BorderReading{
			{Spec: "accept via lo", Verdict: "accept", Held: true, Packets: 7, Bytes: 700},
		}},
	}
	if got := f.Debug().Chains; !reflect.DeepEqual(got, want) {
		t.Errorf("debug rules = %+v, want %+v", got, want)
	}
}

func TestPfBorderDebugNamesShortenedLabels(t *testing.T) {
	const prefix = "3fff:abc:ffff:ffff:ffff:ffff:ffff:ffff/128"
	const spec = "accept via en0 source " + prefix
	for _, c := range []struct {
		name          string
		before, loop  bool
		first, second uint64
		extra         string
	}{
		{"copy after", false, false, 7, 91, spec},
		{"copy at head", true, false, 91, 7, spec},
		{"loopback before", true, true, 7, 91, "accept via lo0"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, p, _ := pfFilter(t, nil, overlay(t), func() egress.BorderSets {
				return egress.BorderSets{CarveOuts: []egress.CarveOut{{Link: "en0", Prefix: netip.MustParsePrefix(prefix)}}}
			})
			rules, _, _ := f.desired()
			carved := slices.IndexFunc(rules, func(rule BorderRule) bool { return rule.Class == BorderCarveOut })
			if carved < 0 || p.rules[carved].Rule.Label != "accept via en0 carve-out 1" {
				t.Fatal("carve-out has no shortened label")
			}
			p.mu.Lock()
			p.rules[carved].Packets, p.rules[carved].Bytes = 7, 700
			from, at := carved, len(p.rules)
			if c.before {
				at = 0
			}
			if c.loop {
				from, at = 0, carved
			}
			duplicate := p.rules[from]
			duplicate.Packets, duplicate.Bytes = 91, 9100
			p.rules = slices.Insert(p.rules, at, duplicate)
			p.mu.Unlock()
			got := f.Debug().Chains
			if len(got) != 2 {
				t.Fatalf("debug chains = %+v, want desired and extra rules", got)
			}
			for _, row := range got[0].Rules {
				if !row.Held {
					t.Errorf("held rule %q reads not held", row.Spec)
				}
			}
			want := egress.BorderReading{Spec: spec, Verdict: "accept", Reason: "carve_out", Family: "ipv6",
				Held: true, Packets: c.first, Bytes: c.first * 100}
			if row := got[0].Rules[carved]; row != want {
				t.Errorf("carve-out = %+v, want %+v", row, want)
			}
			extra := []egress.BorderReading{{Spec: c.extra, Verdict: "accept", Held: true, Packets: c.second, Bytes: c.second * 100}}
			if !slices.Equal(got[1].Rules, extra) {
				t.Errorf("extra rules = %+v, want %+v", got[1].Rules, extra)
			}
		})
	}
}

func TestPfBorderRejectsDamagedRuleOrder(t *testing.T) {
	for _, damage := range []string{"none", "duplicate", "missing", "swapped"} {
		t.Run(damage, func(t *testing.T) {
			f, p, _ := pfFilter(t, nil, overlay(t), func() egress.BorderSets {
				return egress.BorderSets{CarveOuts: []egress.CarveOut{{
					Link: "en0", Prefix: netip.MustParsePrefix("3fff:abc:ffff:ffff:ffff:ffff:ffff:ffff/128"),
				}}}
			})
			rules, sets, _ := f.desired()
			carved := slices.IndexFunc(rules, func(rule BorderRule) bool { return rule.Class == BorderCarveOut })
			if carved < 0 {
				t.Fatal("no desired carve-out")
			}
			p.mu.Lock()
			switch damage {
			case "duplicate":
				p.rules = slices.Insert(p.rules, carved, p.rules[0])
			case "missing":
				p.rules = slices.Delete(p.rules, carved, carved+1)
			case "swapped":
				p.rules[0], p.rules[carved] = p.rules[carved], p.rules[0]
			}
			p.mu.Unlock()
			read, err := f.be.Rules(rules, sets)
			if err != nil {
				t.Fatal(err)
			}
			faulty := damage != "none"
			if (read.fault != "") != faulty {
				t.Fatalf("readback fault = %q, want faulty %v", read.fault, faulty)
			}
			t.Logf("readback fault: %q", read.fault)
			loads := p.loads()
			f.trigger = "sweep"
			if err := f.reconcile(); err != nil {
				t.Fatal(err)
			}
			if faulty {
				loads++
			}
			if got := p.loads(); got != loads || !f.Stats().Ready {
				t.Errorf("pass left %d loads and ready %v, want %d and true", got, f.Stats().Ready, loads)
			}
		})
	}
}

// A backend that writes the antispoof chain alone, the tun's inside rule
// folded into its drops and the mapped drop left to the stack, holds those
// rules, which status and debug list alone, reports the carve-outs and each
// exemption's conflict, and heads the debug read's chain as it says
func TestBorderListsOnlyTheRulesItsBackendWrites(t *testing.T) {
	bus := events.New()
	p := netip.MustParsePrefix
	lease := egress.CarveOut{Link: "eth0", Prefix: p("198.18.0.0/24")}
	conflict := egress.ExemptConflict{Exemption: egress.Exemption{Prefix: p("198.18.0.0/25")}, Prefix: p("198.18.0.64/28"), Carved: p("198.18.0.64/28"), Via: "example/peer"}
	rt := borderRuntime(bus)
	rt.Sets = func(*egress.Border) egress.BorderSets {
		return egress.BorderSets{CarveOuts: []egress.CarveOut{lease}, Conflicts: []egress.ExemptConflict{conflict}}
	}
	be := &fakeBorder{only: func(rule BorderRule) bool {
		return rule.Chain() == BorderChain && rule.Class != BorderMapped && rule.Device != rt.Tun
	}}
	f, err := startBorderFilter(overlay(t), rt, be)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"accept via lo", "drop ipv4 source @carved4", "accept via eth0 source 198.18.0.0/24", "drop ipv4 source 198.18.0.0/15", "drop ipv6 source 3fff::/20"}
	if !slices.Equal(be.allSpecs(), want) {
		t.Errorf("the backend holds %q, want %q", be.allSpecs(), want)
	}
	if got := f.Stats(); !got.Ready || got.Installed != len(want) || !slices.Equal(got.CarveOuts, []egress.CarveOut{lease}) {
		t.Errorf("the status reads %+v, want ready with %d rules and the carve-out", got, len(want))
	}
	if n := len(bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "antispoof.conflict" }, 0)); n != 1 {
		t.Errorf("recorded %d antispoof.conflict, want one", n)
	}
	if n := len(bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "antispoof.carve" }, 0)); n != 1 {
		t.Errorf("recorded %d antispoof.carve, want one", n)
	}
	debug := f.Debug()
	if len(debug.Chains) != 1 || debug.Chains[0].Name != BorderChain || debug.Chains[0].Hook != "prerouting" || len(debug.Chains[0].Rules) != len(want) {
		t.Errorf("the debug read lists %+v, want the antispoof chain's %d rules", debug.Chains, len(want))
	}
}

// A readback whose rules read as written and which says the filter is not
// ready otherwise holds the filter not ready with its reason, and is never a
// reason to rewrite
func TestBorderNotReadyBesideItsRulesRewritesNothing(t *testing.T) {
	be := &fakeBorder{}
	f, err := startBorderFilter(overlay(t), borderRuntime(nil), be)
	if err != nil {
		t.Fatal(err)
	}
	be.mu.Lock()
	be.unready = "the host has stopped its filter"
	be.mu.Unlock()
	f.trigger = "sweep"
	if err := f.reconcile(); err != nil {
		t.Fatal(err)
	}
	if got := f.Stats(); got.Ready || got.Unready != "the host has stopped its filter" {
		t.Errorf("the status reads ready %v, unready %q", got.Ready, got.Unready)
	}
	if be.applied != 1 {
		t.Errorf("the pass applied %d times, want only the start's", be.applied)
	}
	be.mu.Lock()
	be.unready = ""
	be.mu.Unlock()
	if err := f.reconcile(); err != nil || !f.Stats().Ready {
		t.Errorf("the pass after reads ready %v (%v)", f.Stats().Ready, err)
	}
}

// exemptRules is the exemptions' rules of rules, each as its String
func exemptRules(rules []BorderRule) []string {
	var out []string
	for _, rule := range rules {
		if rule.Class == BorderExempt {
			out = append(out, rule.String())
		}
	}
	return out
}

// On a backend that matches exact names alone an exemption under a name
// ending in * is one rule per link the name matches, in the links' order: none
// for a name matching no link, none on the mesh's tun or lo under a name
// matching them, and one where an exact name and a wildcard name the same link
// and prefix. A link that comes changes the rules on the pass it wakes, which
// rewrites the filter. A backend that matches the wildcard itself writes the
// name as given.
func TestWildcardExemptionIsOneRulePerLinkWhereNamesAreExact(t *testing.T) {
	cfg := overlay(t)
	cfg.Antispoof = egress.Antispoof{Interface: map[string]egress.AntispoofInterface{
		"eth*":   {Exempt: prefixes(t, "198.18.1.0/24")},
		"eth0":   {Exempt: prefixes(t, "198.18.1.0/24", "198.18.2.0/24")},
		"wl*":    {Exempt: prefixes(t, "198.18.3.0/24")},
		"ranet*": {Exempt: prefixes(t, "198.18.4.0/24")},
		"l*":     {Exempt: prefixes(t, "198.18.5.0/24")},
	}}
	links := []string{"eth0", "eth1", "lo", "ranet0"}
	rt := borderRuntime(nil)
	rt.Sets = func(*egress.Border) egress.BorderSets { return egress.BorderSets{Links: slices.Clone(links)} }
	be := &fakeBorder{exact: true}
	f, err := startBorderFilter(cfg, rt, be)
	if err != nil {
		t.Fatal(err)
	}
	rules, _, _ := f.desired()
	want := []string{
		"accept exempt via eth0 source 198.18.1.0/24", "accept exempt via eth1 source 198.18.1.0/24",
		"accept exempt via eth0 source 198.18.2.0/24",
	}
	if got := exemptRules(rules); !slices.Equal(got, want) {
		t.Errorf("the exemptions' rules are %q, want %q", got, want)
	}
	links = append(links, "eth2")
	f.trigger = "network"
	if err := f.reconcile(); err != nil {
		t.Fatal(err)
	}
	if be.applied != 2 || !slices.Contains(be.allSpecs(), "accept exempt via eth2 source 198.18.1.0/24") || !f.Stats().Ready {
		t.Errorf("the link's pass applied %d times in all and holds %q", be.applied, be.allSpecs())
	}

	f, err = startBorderFilter(cfg, rt, &fakeBorder{})
	if err != nil {
		t.Fatal(err)
	}
	rules, _, _ = f.desired()
	want = []string{
		"accept exempt via eth* source 198.18.1.0/24", "accept exempt via eth0 source 198.18.1.0/24", "accept exempt via eth0 source 198.18.2.0/24",
		"accept exempt via l* source 198.18.5.0/24", "accept exempt via ranet* source 198.18.4.0/24", "accept exempt via wl* source 198.18.3.0/24",
	}
	if got := exemptRules(rules); !slices.Equal(got, want) {
		t.Errorf("where the backend matches the wildcard the exemptions' rules are %q, want %q", got, want)
	}
}

// An exemption under the exact name of a device inside the mesh writes no
// rule, on pf for the mesh's utun7 and lo0, where a pass would end pf's
// evaluation of what arrives there, and on a backend that matches the name
// itself for the tun and lo. The start warns of each once, a pass of none,
// and a reload of the one it brings in alone.
func TestExemptionNamingADeviceInsideWritesNoRule(t *testing.T) {
	var lines strings.Builder
	logtest.SetDefault(t, slog.New(slog.NewTextHandler(&lines, nil)))
	said := func() int {
		return strings.Count(lines.String(), "antispoof leaves out an exemption naming a device inside the mesh, where no overlay or carved drop applies")
	}
	cfg := gateway(t)
	cfg.Antispoof.Interface["utun7"] = egress.AntispoofInterface{Exempt: prefixes(t, "192.0.2.96/28")}
	cfg.Antispoof.Interface["lo0"] = egress.AntispoofInterface{Exempt: prefixes(t, "192.0.2.112/28")}
	f, p, _ := pfFilter(t, nil, cfg, gatewaySets)
	rules, _, _ := f.desired()
	want := []string{
		"accept exempt source 192.0.2.32/27", "accept exempt via en0 source 3fff:10:1::/48", "accept exempt via en1 source 3fff:10:1::/48",
		"accept exempt via en1 source 192.0.2.64/26",
	}
	if got := exemptRules(rules); !slices.Equal(got, want) {
		t.Errorf("the exemptions' rules are %q, want %q", got, want)
	}
	if text := p.text(t); strings.Contains(text, "on utun7 ") || strings.Count(text, "on lo0 ") != 1 {
		t.Errorf("the anchor holds a pass on a device inside the mesh:\n%s", text)
	}
	if said() != 2 || !strings.Contains(lines.String(), "interface=utun7 prefix=192.0.2.96/28") || !strings.Contains(lines.String(), "interface=lo0 prefix=192.0.2.112/28") {
		t.Errorf("the start warned %d times, want once of each:\n%s", said(), lines.String())
	}
	f.trigger = "sweep"
	if err := f.reconcile(); err != nil || said() != 2 {
		t.Errorf("a pass warned %d times in all (%v), want the start's 2", said(), err)
	}
	reloaded := *cfg
	reloaded.Antispoof.Interface = maps.Clone(cfg.Antispoof.Interface)
	reloaded.Antispoof.Interface["lo0"] = egress.AntispoofInterface{Exempt: prefixes(t, "192.0.2.112/28", "192.0.2.16/28")}
	if err := f.setConfig(&reloaded); err != nil || said() != 3 || !strings.Contains(lines.String(), "interface=lo0 prefix=192.0.2.16/28") {
		t.Errorf("a reload bringing in lo0's 192.0.2.16/28 warned %d times in all (%v), want once more:\n%s", said(), err, lines.String())
	}

	linux := overlay(t)
	linux.Antispoof = egress.Antispoof{Interface: map[string]egress.AntispoofInterface{
		"ranet0": {Exempt: prefixes(t, "198.18.1.0/24")},
		"lo":     {Exempt: prefixes(t, "198.18.2.0/24")},
		"eth0":   {Exempt: prefixes(t, "198.18.3.0/24")},
	}}
	matched, err := startBorderFilter(linux, borderRuntime(nil), &fakeBorder{})
	if err != nil {
		t.Fatal(err)
	}
	rules, _, _ = matched.desired()
	if got := exemptRules(rules); !slices.Equal(got, []string{"accept exempt via eth0 source 198.18.3.0/24"}) {
		t.Errorf("where the backend matches the name itself the exemptions' rules are %q", got)
	}
}
