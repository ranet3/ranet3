// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package srv6

import (
	"net/netip"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/schema"
)

// The file spellings of the two, for an entry of the capability itself.
func sprefix(s string) schema.Prefix { return schema.MustPrefix(s) }
func saddr(s string) schema.Addr     { return schema.MustAddr(s) }

// steering is one entry as the file spells it: the selector, the outer source
// and the segments it visits.
func steering(from, to string, source string, path ...string) Steer {
	entry := Steer{Source: saddr(source)}
	if from != "" {
		entry.From = sprefix(from)
	}
	if to != "" {
		entry.To = sprefix(to)
	}
	for _, hop := range path {
		entry.Via = append(entry.Via, saddr(hop))
	}
	return entry
}

func policy(source string, path ...string) Policy {
	segments := make([]netip.Addr, 0, len(path))
	for _, hop := range path {
		segments = append(segments, addr(hop))
	}
	return Policy{Source: addr(source), Path: segments}
}

// A nil table steers nothing and answers every question without a caller
// having to ask whether it exists, because most nodes configure none.
func TestNoSteeringTableClaimsNothing(t *testing.T) {
	var absent *SteerTable
	if absent.Lookup(addr("2001:db8::1"), addr("2001:db8::2")) != nil {
		t.Error("a nil table claimed a packet")
	}
	if absent.Overhead() != 0 || absent.Entries() != nil {
		t.Error("a nil table reported entries")
	}
	table, err := NewSteerTable(nil, schema.Addr{})
	if err != nil || table != nil {
		t.Errorf("an empty configuration produced %v (%v), want no table at all", table, err)
	}
}

// The table is keyed the way the forwarding table is keyed, so the selector
// such a tool uses, everything sourced from this node's announced address, reaches
// exactly the packets it reaches there.
func TestSourceSelectorClaimsOnlyItsOwnTraffic(t *testing.T) {
	announced := policy("3fff:b:0:100::1", "3fff:b:0:206::1")
	table, err := NewSteerTable([]Steer{
		steering("3fff:a::203:0:113:10/128", "", "3fff:b:0:100::1", "3fff:b:0:206::1"),
	}, schema.Addr{})
	if err != nil {
		t.Fatal(err)
	}
	if got := table.Lookup(addr("3fff:a::203:0:113:10"), addr("2001:4860:4860::8888")); got == nil {
		t.Fatal("the announced address was not claimed")
	} else if !slices.Equal(got.Path, announced.Path) {
		t.Errorf("the claimed policy is %v", got.Path)
	}
	if got := table.Lookup(addr("3fff:a::203:0:113:11"), addr("2001:4860:4860::8888")); got != nil {
		t.Errorf("another node's address was claimed by %s", got)
	}
	if table.Overhead() != Overhead(1) || len(table.Entries()) != 1 {
		t.Errorf("the table reports overhead %d over %d entries", table.Overhead(), len(table.Entries()))
	}
	if entries := table.Entries(); len(entries) != 1 || entries[0] != "from 3fff:a::203:0:113:10/128 via 3fff:b:0:206::1" {
		t.Errorf("the table reads as %v", entries)
	}
}

// An entry that selects on nothing would claim the encapsulated packets this
// node has just produced, which would then be encapsulated again.
func TestSteeringRefusesWhatWouldClaimItsOwnEncapsulation(t *testing.T) {
	const source, exit = "3fff:b:0:100::1", "3fff:b:0:206::1"
	for name, entry := range map[string]Steer{
		"no selector":    steering("", "", source, exit),
		"no segments":    steering("2001:db8::/32", "", source),
		"a v4 source":    steering("10.0.0.0/8", "", "203.0.113.10", exit),
		"a v4 segment":   steering("2001:db8::/32", "", source, "203.0.113.10"),
		"mixed families": steering("2001:db8::/32", "10.0.0.0/8", source, exit),
		// A v4-mapped prefix goes into the IPv6 half of the trie while a v4
		// packet is looked up in the v4 half, so it would never match.
		"a v4-mapped selector": steering("", "::ffff:10.0.0.0/104", source, exit),
		// A selector carrying bits below its length steers a whole prefix
		// where one address was meant, and says nothing.
		"host bits under a length": steering("2001:db8::1/32", "", source, exit),
		// A zero-length source selects what leaving it out selects. A
		// destination counting as a default is the loader's to refuse.
		"a zero-length source":    steering("::/0", "", source, exit),
		"a zero-length v4 source": steering("0.0.0.0/0", "", source, exit),
		"two zero-length halves":  steering("::/0", "::/0", source, exit),
		// Neither the entry nor the block names an outer source, so there is
		// nothing to send the encapsulation from.
		"no source at all": {From: sprefix("2001:db8::/32"), Via: []schema.Addr{saddr(exit)}},
		// A selector that is set and is not a prefix, an address under a
		// length it cannot carry, has no spelling, so no file can write the
		// entry back. Read as left out, it steered on the other half alone.
		"a destination that is not a prefix": {From: sprefix("0.0.0.0/1"),
			To: schema.PrefixFrom(netip.PrefixFrom(addr("0.0.0.0"), 33)), Source: saddr(source), Via: []schema.Addr{saddr(exit)}},
		"a source that is not a prefix": {From: schema.PrefixFrom(netip.PrefixFrom(addr("2001:db8::"), 200)),
			To: sprefix("2001:db8::/32"), Source: saddr(source), Via: []schema.Addr{saddr(exit)}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := NewSteerTable([]Steer{entry}, schema.Addr{}); err == nil {
				t.Errorf("%s was accepted", name)
			}
		})
	}
}

// An entry naming no source of its own takes the block's.
func TestSteeringEntryInheritsTheBlockSource(t *testing.T) {
	entry := Steer{From: sprefix("2001:db8::/32"), Via: []schema.Addr{saddr("3fff:b:0:206::1")}}
	table, err := NewSteerTable([]Steer{entry}, saddr("3fff:b:0:100::1"))
	if err != nil {
		t.Fatal(err)
	}
	got := table.Lookup(addr("2001:db8::5"), addr("2001:4860:4860::8888"))
	if got == nil || got.Source != addr("3fff:b:0:100::1") {
		t.Errorf("the entry was steered from %v", got)
	}
}

// Each policy keeps the selector its entry wrote, a half it left out as the
// zero prefix, and the policies and the entries list them in the order they
// were written, each table its own, the one a reload swaps in included
func TestSteeringPoliciesKeepTheirSelectorsInTheOrderWritten(t *testing.T) {
	const source = "3fff:b:0:100::1"
	written := []Steer{
		steering("", "203.0.113.0/24", source, "3fff:b:0:206::1"),
		steering("2001:db8::/32", "", source, "3fff:b:0:206::1", "3fff:b:0:406::1"),
		steering("192.0.2.1/32", "198.51.100.0/24", source, "3fff:b:0:406::1"),
	}
	for name, entries := range map[string][]Steer{"as written": written, "as a reload rewrites them": {written[2], written[0]}} {
		t.Run(name, func(t *testing.T) {
			table, err := NewSteerTable(entries, schema.Addr{})
			if err != nil {
				t.Fatal(err)
			}
			policies, lines := table.Policies(), table.Entries()
			if len(policies) != len(entries) || len(lines) != len(entries) {
				t.Fatalf("%d entries read back as %d policies and %d lines", len(entries), len(policies), len(lines))
			}
			for i, entry := range entries {
				policy := policies[i]
				if policy.From != entry.From.Prefix || policy.To != entry.To.Prefix || policy.String() != lines[i] {
					t.Errorf("entry %d, %s, reads back as from %v to %v, %q", i, lines[i], policy.From, policy.To, policy.String())
				}
			}
			policies[0].Path[0] = addr("3fff:ffff::1")
			if again := table.Policies(); again[0].Path[0] == policies[0].Path[0] {
				t.Error("a policy handed out shares its path with the table")
			}
		})
	}
}

// Two entries selecting the same packets are a configuration whose halves
// disagree, and the trie keeps one of them while a diagnostic prints both. The
// local segment table and the rule list both refuse the same shape.
func TestSteeringRefusesTwoEntriesWithOneSelector(t *testing.T) {
	const source = "3fff:b:0:100::1"
	first := steering("2001:db8::/32", "", source, "3fff:b:0:206::1")
	second := steering("2001:db8::/32", "", source, "3fff:b:0:406::1")
	for name, entries := range map[string][]Steer{
		"written the same way": {first, second},
		// The check is keyed on what the trie stores rather than on what was
		// written, so a second entry can never replace a first while a
		// diagnostic reports both.
		"one carrying a source of its own": {
			first,
			Steer{From: sprefix("2001:db8::/32"), Source: saddr(source), Via: []schema.Addr{saddr("3fff:b:0:406::1")}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := NewSteerTable(entries, schema.Addr{}); err == nil {
				t.Error("two entries selecting the same packets were accepted")
			}
		})
	}
}

// Of two tables that both claim a packet, the narrower policy is the one that
// one table with both entries would have returned. Of two with one selector,
// which no table holds, it is the one with capture.
func TestNarrowerPolicyIsTheOneOneTableReturns(t *testing.T) {
	const block = "3fff::2"
	from, to := addr("192.0.2.7"), addr("198.51.100.8")
	entries := []Steer{
		steering("192.0.2.0/24", "", block, "3fff:b:0:206::1"),
		steering("192.0.2.7/32", "", block, "3fff:b:0:206::2"),
		steering("", "198.51.0.0/16", block, "3fff:b:0:206::3"),
		steering("192.0.2.7/32", "198.51.0.0/16", block, "3fff:b:0:206::4"),
		steering("", "198.51.100.0/24", block, "3fff:b:0:206::5"),
		steering("192.0.2.0/24", "198.51.100.0/24", block, "3fff:b:0:206::6"),
	}
	claims := func(entries ...Steer) *Policy {
		t.Helper()
		table, err := NewSteerTable(entries, schema.Addr{})
		if err != nil {
			t.Fatal(err)
		}
		policy := table.Lookup(from, to)
		if policy == nil {
			t.Fatalf("%v claim nothing, so this proves nothing", table.Entries())
		}
		return policy
	}
	for i, one := range entries {
		for j, other := range entries {
			left, right := claims(one), claims(other)
			want := i != j && claims(one, other).String() == left.String()
			if got := left.Narrower(right); got != want {
				t.Errorf("%s goes ahead of %s: %t, want %t", left, right, got, want)
			}
		}
	}
	plain, captured := *claims(entries[2]), *claims(entries[2])
	captured.Capture = true
	if !captured.Narrower(&plain) || plain.Narrower(&captured) || captured.Narrower(&captured) {
		t.Error("of one selector the policy with capture does not go ahead alone")
	}
	if policy := claims(entries[0]); !policy.Narrower(nil) || (*Policy)(nil).Narrower(policy) || (*Policy)(nil).Narrower(nil) {
		t.Error("a policy does not go ahead of none, or none goes ahead")
	}
}

func TestTableOfPoliciesClaimsAsTheOneTheyCameFrom(t *testing.T) {
	from, err := NewSteerTable([]Steer{
		steering("", "198.51.100.0/24", "3fff::2", "3fff:b:0:206::1"),
		steering("192.0.2.0/24", "198.51.100.0/24", "3fff::2", "3fff:b:0:206::1", "3fff:b:0:406::1"),
		steering("3fff:a::/64", "", "3fff::2", "3fff:b:0:306::3"),
	}, schema.Addr{})
	if err != nil {
		t.Fatal(err)
	}
	kept := TableOf(from.WithRefusal().Policies()[1:])
	if !slices.Equal(kept.Entries(), from.Entries()[1:]) || kept.Overhead() != Overhead(2) || kept.Default() != nil || kept.RefusesDefault() {
		t.Errorf("the table of the last two lists %v at %d bytes, default %v, refusal %t", kept.Entries(), kept.Overhead(), kept.Default(), kept.RefusesDefault())
	}
	checkSteeringPolicy(t, kept.Lookup(addr("192.0.2.7"), addr("198.51.100.8")), from.Lookup(addr("192.0.2.7"), addr("198.51.100.8")))
	checkSteeringPolicy(t, kept.Lookup(addr("3fff:a::7"), addr("2001:db8::8")), from.Lookup(addr("3fff:a::7"), addr("2001:db8::8")))
	if got := kept.Lookup(addr("203.0.113.7"), addr("198.51.100.8")); got != nil {
		t.Errorf("the entry left out still claims by %s", got)
	}
	if TableOf(nil) != nil {
		t.Error("no policies made a table")
	}
}

// a default policy leaves the table it was added to as it was, the trie's answers and entries alike, and the trie never returns it
// its overhead counts in the table's where it is the longest list, a nil table takes one, and a path CheckPath refuses is refused
func TestDefaultPolicyStandsBesideTheTrie(t *testing.T) {
	source, exit := netip.MustParseAddr("3fff::2"), netip.MustParseAddr("3fff:b:0:306::3")
	table, err := NewSteerTable([]Steer{steering("3fff:a::1/128", "", "3fff::2", "3fff:b:0:206::1")}, schema.Addr{})
	if err != nil {
		t.Fatal(err)
	}
	path := []netip.Addr{netip.MustParseAddr("3fff:b:0:406::4"), exit}
	with, err := table.WithDefault(source, path)
	if err != nil {
		t.Fatal(err)
	}
	if table.Default() != nil || table.Overhead() != Overhead(1) {
		t.Errorf("adding a default changed the table it was added to: default %v, overhead %d", table.Default(), table.Overhead())
	}
	if got := with.Default(); got == nil || got.Source != source || !slices.Equal(got.Path, path) || got.String() != "default via 3fff:b:0:406::4,3fff:b:0:306::3" {
		t.Errorf("the default is %+v", got)
	}
	path[0] = exit
	if with.Default().Path[0] == exit {
		t.Error("the default shares the caller's path")
	}
	if with.Overhead() != Overhead(2) || !slices.Equal(with.Entries(), table.Entries()) {
		t.Errorf("with the default the table costs %d bytes and lists %v", with.Overhead(), with.Entries())
	}
	if with.Lookup(netip.MustParseAddr("3fff:a::1"), netip.MustParseAddr("2001:db8::9")) == nil || with.Lookup(source, netip.MustParseAddr("2001:db8::9")) != nil {
		t.Error("the trie answers otherwise with the default beside it")
	}
	alone, err := (*SteerTable)(nil).WithDefault(source, path[1:])
	if err != nil || alone.Default() == nil || alone.Overhead() != Overhead(1) || alone.Lookup(source, exit) != nil || len(alone.Entries()) != 0 {
		t.Errorf("a default on no table is %+v, %v", alone, err)
	}
	for _, refused := range [][]netip.Addr{nil, {netip.MustParseAddr("192.0.2.1")}, make([]netip.Addr, MaxSegments+1)} {
		if _, err := table.WithDefault(source, refused); err == nil {
			t.Errorf("a default along %v was taken", refused)
		}
	}
	if _, err := table.WithDefault(netip.MustParseAddr("192.0.2.2"), path); err == nil {
		t.Error("a default sent from an IPv4 source was taken")
	}
}

// a policy a table built encapsulates as the package's AppendEncapsulated does, the entry's and the default's alike
// one written as a literal took no constructor's check, so its own path check still refuses what CheckPath refuses
func TestPolicyEncapsulatesAsTheFunctionDoes(t *testing.T) {
	source := addr("3fff::2")
	path := []netip.Addr{addr("3fff:b:0:406::4"), addr("3fff:b:0:306::3")}
	table, err := NewSteerTable([]Steer{steering("3fff:a::1/128", "", "3fff::2", "3fff:b:0:206::1")}, schema.Addr{})
	if err != nil {
		t.Fatal(err)
	}
	table, err = table.WithDefault(source, path)
	if err != nil {
		t.Fatal(err)
	}
	for _, inner := range [][]byte{innerV6("steered"), innerV4("steered")} {
		for _, built := range []*Policy{table.Lookup(addr("3fff:a::1"), addr("2001:db8::9")), table.Default()} {
			want, err := AppendEncapsulated([]byte("front"), inner, built.Source, built.Path)
			if err != nil {
				t.Fatal(err)
			}
			got, err := built.AppendEncapsulated([]byte("front"), inner)
			if err != nil || !slices.Equal(got, want) {
				t.Errorf("%s encapsulated %x (%v), want %x", built, got, err, want)
			}
		}
	}
	for name, literal := range map[string]Policy{
		"no segments":     policy("3fff::2"),
		"an IPv4 segment": {Source: source, Path: []netip.Addr{addr("192.0.2.1")}},
		"a multicast one": policy("3fff::2", "ff02::1"),
		"an IPv4 source":  {Source: addr("192.0.2.2"), Path: path},
		"17 segments":     {Source: source, Path: make([]netip.Addr, MaxSegments+1)},
	} {
		if got, err := literal.AppendEncapsulated([]byte("front"), innerV6("refused")); err == nil || string(got) != "front" {
			t.Errorf("a literal policy with %s encapsulated %x (%v)", name, got, err)
		}
	}
}

func TestSteeringRefusalWithoutEntries(t *testing.T) {
	checkRefusalTransitions(t, nil, 0, func(t *testing.T, table *SteerTable) {
		lines, policies := table.Entries(), table.Policies()
		if len(lines) != 0 || len(policies) != 0 {
			t.Errorf("a table without entries lists %v and %v", lines, policies)
		}
		if (policies == nil) != (table == nil) {
			t.Errorf("Policies() == nil is %t, want %t", policies == nil, table == nil)
		}
		if got := table.Lookup(addr("192.0.2.7"), addr("198.51.100.8")); got != nil {
			t.Errorf("the empty IPv4 trie returned %v", got)
		}
		if got := table.Lookup(addr("3fff:a::203:0:113:10"), addr("3fff:a::1")); got != nil {
			t.Errorf("the empty IPv6 trie returned %v", got)
		}
	})
}

func TestSteeringRefusalKeepsExplicitSelectors(t *testing.T) {
	entries := []Steer{
		steering("3fff:a::203:0:113:10/128", "", "3fff:b:0:100::1", "3fff:b:0:206::1"),
		steering("192.0.2.0/24", "198.51.100.0/24", "3fff::2", "3fff:b:0:206::1", "3fff:b:0:406::1"),
		steering("3fff:a::203:0:113:10/128", "3fff:a::1/128", "3fff::2", "3fff:b:0:306::3"),
		steering("", "198.51.100.0/24", "3fff:b:0:100::1", "3fff:b:0:406::4"),
	}
	lines := []string{
		"from 3fff:a::203:0:113:10/128 via 3fff:b:0:206::1",
		"from 192.0.2.0/24 to 198.51.100.0/24 via 3fff:b:0:206::1,3fff:b:0:406::1",
		"from 3fff:a::203:0:113:10/128 to 3fff:a::1/128 via 3fff:b:0:306::3",
		"to 198.51.100.0/24 via 3fff:b:0:406::4",
	}
	want := make([]Policy, len(entries))
	for i, entry := range entries {
		want[i] = entry.policy(schema.Addr{})
		want[i].name = lines[i]
	}
	table, err := NewSteerTable(entries, schema.Addr{})
	if err != nil {
		t.Fatal(err)
	}
	checkRefusalTransitions(t, table, 48+16*2, func(t *testing.T, snapshot *SteerTable) {
		if snapshot == nil || snapshot.table == nil {
			t.Fatal("the explicit trie is missing")
		}
		checkCopies := func() ([]Policy, []string) {
			t.Helper()
			policies, names := snapshot.Policies(), snapshot.Entries()
			if len(policies) != len(want) || !slices.Equal(names, lines) {
				t.Fatalf("got %d policies and %v, want %d and %v", len(policies), names, len(want), lines)
			}
			for i := range policies {
				checkSteeringPolicy(t, &policies[i], &want[i])
			}
			return policies, names
		}
		policies, names := checkCopies()
		for i := range policies {
			if len(policies[i].Path) != 0 {
				policies[i].Path[0] = addr("3fff:ffff::1")
			}
			policies[i].Source = netip.Addr{}
			names[i] = ""
		}
		checkCopies()

		for _, lookup := range []struct {
			from, to string
			want     *Policy
		}{
			{"192.0.2.7", "198.51.100.8", &want[1]},
			{"203.0.113.7", "198.51.100.8", &want[3]},
			{"192.0.2.7", "203.0.113.8", nil},
			{"3fff:a::203:0:113:10", "3fff:a::1", &want[2]},
			{"3fff:a::203:0:113:10", "2001:4860:4860::8888", &want[0]},
			{"3fff:a::203:0:113:11", "3fff:a::1", nil},
		} {
			t.Run(lookup.from+" to "+lookup.to, func(t *testing.T) {
				checkSteeringPolicy(t, snapshot.Lookup(addr(lookup.from), addr(lookup.to)), lookup.want)
			})
		}
	})
}

func checkRefusalTransitions(t *testing.T, base *SteerTable, explicit int, checkEntries func(*testing.T, *SteerTable)) {
	t.Helper()
	long := policy("3fff::2", "3fff:b:0:406::4", "3fff:b:0:406::1", "3fff:b:0:306::3")
	long.name = "default via 3fff:b:0:406::4,3fff:b:0:406::1,3fff:b:0:306::3"
	short := policy("3fff:b:0:100::1", "3fff:b:0:206::1")
	short.name = "default via 3fff:b:0:206::1"
	withPath := func(table *SteerTable, want *Policy) *SteerTable {
		t.Helper()
		path := slices.Clone(want.Path)
		next, err := table.WithDefault(want.Source, path)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(path, want.Path) {
			t.Fatalf("WithDefault changed the caller's path from %v to %v", want.Path, path)
		}
		path[0] = addr("3fff:ffff::1")
		return next
	}

	direct := base.WithRefusal()
	original := withPath(base, &long)
	refused := original.WithRefusal()
	if got := refused.Default(); got != nil || !refused.RefusesDefault() {
		t.Fatalf("replacing the long path left default %v and refusal %t", got, refused.RefusesDefault())
	}
	for _, invalid := range []struct {
		source netip.Addr
		path   []netip.Addr
	}{
		{short.Source, nil},
		{short.Source, []netip.Addr{addr("192.0.2.1")}},
		{short.Source, []netip.Addr{addr("ff02::1")}},
		{short.Source, slices.Repeat([]netip.Addr{addr("3fff:b:0:206::1")}, MaxSegments+1)},
		{addr("192.0.2.2"), []netip.Addr{addr("3fff:b:0:206::1")}},
	} {
		if got, err := refused.WithDefault(invalid.source, invalid.path); err == nil || got != nil {
			t.Errorf("invalid path %v from %s returned %v, %v", invalid.path, invalid.source, got, err)
		}
		if !refused.RefusesDefault() || refused.Default() != nil {
			t.Fatalf("invalid path %v from %s changed the refusal", invalid.path, invalid.source)
		}
	}
	repeated := refused.WithRefusal()
	withShort := withPath(repeated, &short)
	withLong := withPath(direct, &long)

	for _, state := range []struct {
		name     string
		table    *SteerTable
		refuses  bool
		path     *Policy
		overhead int
	}{
		{"no default", base, false, nil, explicit},
		{"direct refusal", direct, true, nil, explicit},
		{"original path", original, false, &long, 48 + 16*3},
		{"removed path", refused, true, nil, explicit},
		{"repeated refusal", repeated, true, nil, explicit},
		{"short path after repetition", withShort, false, &short, max(explicit, 48+16)},
		{"long path after refusal", withLong, false, &long, 48 + 16*3},
	} {
		t.Run(state.name, func(t *testing.T) {
			if got := state.table.RefusesDefault(); got != state.refuses {
				t.Errorf("RefusesDefault returned %t, want %t", got, state.refuses)
			}
			checkSteeringPolicy(t, state.table.Default(), state.path)
			checkSteeringMTU(t, state.table, state.overhead, MinimumIPv6MTU+state.overhead)
			checkEntries(t, state.table)
		})
	}
}
