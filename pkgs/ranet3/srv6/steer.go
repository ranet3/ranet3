// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package srv6

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"ranet3.com/pkgs/ranet3/sadr"
	"ranet3.com/pkgs/ranet3/schema"
)

// This file is the sending half of steering: which of this node's own packets
// go through a segment list, and which list.
//
// It is keyed as the forwarding table is, by source and destination prefix
// together through the same trie, so the two tables answer one question the
// same way.

// Policy is one steering decision: the outer source an encapsulation is sent
// from, and the segments the packet visits in order.
type Policy struct {
	// From and To are the selector as the entry wrote it, the zero prefix for
	// a half it left out
	From, To netip.Prefix
	Source   netip.Addr
	// Path is in the order the packet visits, so an operator writes the
	// waypoints and then the exit.
	Path []netip.Addr
	// Capture has the reconciler lead what the host sends to To into the tun.
	// The table steers alike without it.
	Capture bool
	// name is the line a diagnostic prints, built once so a report costs no
	// formatting per read.
	name string
	// checked is a path and source CheckPath took when the table was built,
	// which AppendEncapsulated then trusts rather than checking again a packet at a time,
	// so Source and Path of a policy a table built are not written after its construction
	checked bool
}

func (p *Policy) String() string {
	if p == nil {
		return "none"
	}
	return p.name
}

// Overhead is the bytes this policy adds in front of every packet it steers.
func (p *Policy) Overhead() int {
	if p == nil {
		return 0
	}
	return Overhead(len(p.Path))
}

// Narrower reports whether p goes ahead of than for a packet both select, by
// the longer To, or by the longer From behind the same To, as a table's own
// entries do. Of two with one selector, which no table holds, the one with
// Capture goes ahead of one without. No policy at all goes ahead of none.
func (p *Policy) Narrower(than *Policy) bool {
	if p == nil || than == nil {
		return p != nil
	}
	order := cmp.Or(
		cmp.Compare(p.destination().Bits(), than.destination().Bits()),
		cmp.Compare(p.From.Bits(), than.From.Bits()))
	return order > 0 || order == 0 && p.Capture && !than.Capture
}

// destination is the prefix the trie keys p by. The trie has no entry for "any
// destination", so an entry that names only a source takes the zero-length
// prefix of the family its source is in. An invalid source needs no such
// treatment: the trie already reads one as matching every address.
func (p *Policy) destination() netip.Prefix {
	if p.To.IsValid() {
		return p.To
	}
	return anyDestination(p.From)
}

// AppendEncapsulated appends inner, encapsulated under p, to dst, as the package's AppendEncapsulated does
// a policy a table built skips the path check its constructor already ran, and one written as a literal keeps it
func (p *Policy) AppendEncapsulated(dst, inner []byte) ([]byte, error) {
	if !p.checked {
		return AppendEncapsulated(dst, inner, p.Source, p.Path)
	}
	return appendEncapsulated(dst, inner, p.Source, p.Path)
}

// Steer is one entry of the cap.segment capability, parsed straight out of the
// file: which of this node's own packets go through a segment list, and which
// list.
type Steer struct {
	// From and To select the packets. An omitted prefix matches every address
	// of the family the other one names, and an entry naming neither would
	// steer this node's own underlay into its own tunnel, so it is refused.
	From schema.Prefix `yaml:"from,omitempty" json:"from,omitzero" toml:"from,omitempty"`
	To   schema.Prefix `yaml:"to,omitempty" json:"to,omitzero" toml:"to,omitempty"`
	// Source overrides the block's own outer source for this entry alone.
	Source schema.Addr `yaml:"source,omitempty" json:"source,omitzero" toml:"source,omitempty"`
	// Via is the segments the packet visits, in that order, so an operator
	// writes the waypoints and then the exit.
	Via []schema.Addr `yaml:"via" json:"via" toml:"via"`
	// Capture has the kernel send what this host sends to To into the mesh,
	// where it would take a route of the host's own shorter than To.
	Capture bool `yaml:"capture,omitempty" json:"capture,omitempty" toml:"capture,omitempty"`
}

// policy is the entry as the dataplane takes it, the block's source filled in
// where the entry names none.
func (s Steer) policy(fallback schema.Addr) Policy {
	source := s.Source
	if !source.IsValid() {
		source = fallback
	}
	path := make([]netip.Addr, 0, len(s.Via))
	for _, hop := range s.Via {
		path = append(path, hop.Addr)
	}
	return Policy{From: s.From.Prefix, To: s.To.Prefix, Source: source.Addr, Path: path, Capture: s.Capture}
}

// SteerTable is an immutable snapshot. A nil table has no entries or default.
// Callers must leave the policies returned by Lookup and Default unchanged.
type SteerTable struct {
	table         *sadr.Table[*Policy]
	policies      []*Policy // in configuration order
	entryOverhead int

	// The default is a checked path, a refusal, or neither.
	path          *Policy
	refuseDefault bool
}

// NewSteerTable builds the table, refusing an entry that cannot mean what it
// says. source is the block's own outer source, which an entry naming none
// inherits.
func NewSteerTable(entries []Steer, source schema.Addr) (*SteerTable, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	out := &SteerTable{table: new(sadr.Table[*Policy])}
	seen := make(map[[2]netip.Prefix]bool, len(entries))
	for _, entry := range entries {
		from, to := entry.From.Prefix, entry.To.Prefix
		policy := entry.policy(source)
		if !policy.Source.IsValid() {
			return nil, fmt.Errorf("srv6: cap.segment steer %s names no source, its own or the block's", steerName(entry, &policy))
		}
		if err := CheckPath(policy.Source, policy.Path); err != nil {
			return nil, err
		}
		// Only a selector nobody wrote is left out. One that is set and is
		// not a prefix has no spelling, so no file can write the entry back,
		// and reading it as left out would steer on the other half alone.
		for _, prefix := range [2]netip.Prefix{from, to} {
			if prefix != (netip.Prefix{}) && !prefix.IsValid() {
				return nil, fmt.Errorf("srv6: cap.segment steer %s carries a selector a file cannot spell", steerName(entry, &policy))
			}
		}
		if !from.IsValid() && !to.IsValid() {
			// Every packet this node sends is matched, the babel traffic that
			// carries the mesh's own routing included, so the steering would
			// take out the adjacency that makes its own segments reachable.
			return nil, fmt.Errorf("srv6: a cap.segment steer entry selecting neither from nor to would steer every packet this node sends")
		}
		if from.IsValid() && to.IsValid() && from.Addr().Is4() != to.Addr().Is4() {
			return nil, fmt.Errorf("srv6: cap.segment steer from %s to %s names two address families", from, to)
		}
		for _, named := range [2]struct {
			field  string
			prefix netip.Prefix
		}{{"from", from}, {"to", to}} {
			prefix := named.prefix
			if !prefix.IsValid() {
				continue
			}
			if prefix.Addr().Is4In6() {
				return nil, fmt.Errorf("srv6: cap.segment steer %s %s is a v4-mapped prefix, which no packet is looked up under", named.field, prefix)
			}
			// Refused rather than masked. Masking a host address written with
			// the wrong length steers a whole prefix where one address was
			// meant, and says nothing.
			if prefix.Masked() != prefix {
				return nil, fmt.Errorf("srv6: cap.segment steer %s %s has bits set below its prefix length", named.field, prefix)
			}
			// a zero-length source selects what leaving it out selects, and a
			// to counting as a default is the loader's to refuse, since that
			// predicate reads the overlay
			if named.field == "from" && prefix.Bits() == 0 {
				return nil, fmt.Errorf("srv6: cap.segment steer %s %s selects every address of its family, the same as leaving %s out: name the prefix this entry steers", named.field, prefix, named.field)
			}
		}
		// Keyed on what the trie is keyed on rather than on what was written,
		// so a second entry can never quietly overwrite a first while a
		// diagnostic goes on reporting both.
		selector := [2]netip.Prefix{from, policy.destination()}
		if seen[selector] {
			return nil, fmt.Errorf("srv6: two cap.segment steer entries select %s", steerName(entry, &policy))
		}
		seen[selector] = true
		policy.name = steerName(entry, &policy)
		policy.checked = true
		out.add(&policy)
	}
	return out, nil
}

// TableOf returns a table without a default of policies that Policies of
// another gave, no two with one selector, or nil for none.
func TableOf(policies []Policy) *SteerTable {
	if len(policies) == 0 {
		return nil
	}
	out := (*SteerTable)(nil).withoutDefault()
	for _, policy := range policies {
		out.add(&policy)
	}
	return out
}

// add is for a table nobody else holds yet.
func (t *SteerTable) add(policy *Policy) {
	t.policies = append(t.policies, policy)
	t.entryOverhead = max(t.entryOverhead, policy.Overhead())
	t.table.Set(policy.From, policy.destination(), policy)
}

// steerName is the line a diagnostic prints for one entry, in the order an
// operator wrote it.
func steerName(entry Steer, policy *Policy) string {
	selector := "any"
	switch {
	case entry.From.IsValid() && entry.To.IsValid():
		selector = fmt.Sprintf("from %s to %s", entry.From, entry.To)
	case entry.From.IsValid():
		selector = "from " + entry.From.String()
	case entry.To.IsValid():
		selector = "to " + entry.To.String()
	}
	return fmt.Sprintf("%s via %s", selector, joinPath(policy.Path))
}

// joinPath is a path as a diagnostic prints it, its segments in order and comma separated
func joinPath(path []netip.Addr) string {
	hops := make([]string, 0, len(path))
	for _, segment := range path {
		hops = append(hops, segment.String())
	}
	return strings.Join(hops, ",")
}

// anyDestination is the zero-length prefix of one address family, which is
// how the trie spells "every destination".
func anyDestination(source netip.Prefix) netip.Prefix {
	if source.Addr().Is4() {
		return netip.PrefixFrom(netip.AddrFrom4([4]byte{}), 0)
	}
	return netip.PrefixFrom(netip.AddrFrom16([16]byte{}), 0)
}

// Lookup is the entry's policy for one packet, or nil for one no entry
// steers, the default policy aside. It reads the same immutable trie
// snapshot the forwarding table reads, without locking.
func (t *SteerTable) Lookup(source, destination netip.Addr) *Policy {
	if t == nil {
		return nil
	}
	policy, ok := t.table.Lookup(source, destination)
	if !ok {
		return nil
	}
	return policy
}

func (t *SteerTable) withoutDefault() *SteerTable {
	if t == nil {
		return &SteerTable{table: new(sadr.Table[*Policy])}
	}
	return &SteerTable{
		table:         t.table,
		policies:      t.policies,
		entryOverhead: t.entryOverhead,
	}
}

// WithDefault returns a new snapshot with its own copy of path as the default.
func (t *SteerTable) WithDefault(source netip.Addr, path []netip.Addr) (*SteerTable, error) {
	if err := CheckPath(source, path); err != nil {
		return nil, fmt.Errorf("exit path: %w", err)
	}
	out := t.withoutDefault()
	out.path = &Policy{Source: source, Path: slices.Clone(path), checked: true}
	out.path.name = "default via " + joinPath(out.path.Path)
	return out, nil
}

// WithRefusal replaces the default with a refusal in a new snapshot.
func (t *SteerTable) WithRefusal() *SteerTable {
	out := t.withoutDefault()
	out.refuseDefault = true
	return out
}

// RefusesDefault distinguishes a refusal from an absent default.
func (t *SteerTable) RefusesDefault() bool {
	return t != nil && t.refuseDefault
}

// Default returns the checked path, or nil for a refusal or no default.
func (t *SteerTable) Default() *Policy {
	if t == nil {
		return nil
	}
	return t.path
}

// Overhead is the most any entry or the default policy here adds in front of
// a packet.
func (t *SteerTable) Overhead() int {
	if t == nil {
		return 0
	}
	return max(t.entryOverhead, t.path.Overhead())
}

// CheckMTU is the MTU a device of this size runs at once the longest segment
// list has been taken off it, and zero for a table that steers nothing, which
// leaves the device's own default. Taking the list off the MTU is ordinary
// tunnel behavior. The alternative is a packet arriving that cannot be
// encapsulated and going out unsteered, a hole in the steering rather than a
// smaller MSS.
//
// A list long enough to take the device under the minimum IPv6 requires is
// refused rather than installed: the device would come up unable to carry a
// packet the protocol says every link must, and the failure reads as
// unreachable hosts rather than as a configuration this node would not run.
// One piece of arithmetic, called both where the file is read and where the
// device is made, so the two cannot disagree about which file loads.
func (t *SteerTable) CheckMTU(device int) (int, error) {
	overhead := t.Overhead()
	if overhead == 0 {
		return 0, nil
	}
	if device < t.LeastMTU() {
		return 0, fmt.Errorf("srv6: the longest segment list for cap.segment steer or the exit path takes %d bytes, leaving a %d byte device under the %d byte minimum IPv6 requires",
			overhead, device-overhead, MinimumIPv6MTU)
	}
	return device - overhead, nil
}

// LeastMTU is the least MTU that carries a packet of the minimum IPv6 requires behind the longest segment list
func (t *SteerTable) LeastMTU() int { return MinimumIPv6MTU + t.Overhead() }

// Policies is every entry's policy in the order it was configured, each a
// copy, the default policy aside, for a diagnostic to print field by field
func (t *SteerTable) Policies() []Policy {
	if t == nil {
		return nil
	}
	out := make([]Policy, 0, len(t.policies))
	for _, policy := range t.policies {
		copied := *policy
		copied.Path = slices.Clone(policy.Path)
		out = append(out, copied)
	}
	return out
}

// Entries is the table as it was configured, one line for each of Policies,
// for a diagnostic to print
func (t *SteerTable) Entries() []string {
	if t == nil {
		return nil
	}
	out := make([]string, 0, len(t.policies))
	for _, policy := range t.policies {
		out = append(out, policy.name)
	}
	return out
}
