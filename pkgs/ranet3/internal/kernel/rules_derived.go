// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"cmp"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"

	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/sadr"
	"ranet3.com/pkgs/ranet3/schema"
)

// derivedRules is the policy rules routing.md's "Policy rules on Linux" lists,
// for the mesh's table id, the overlay and this node's own prefixes, in both
// families. Each nop comes ahead of the goto that lands on it, so a pass adding
// them in this order holds a goto with nothing to land on only where the add of
// its nop failed. The kernel passes such a goto over, as it would a missing
// one, so the underlay's marked packets meet the block's lookups until a later
// pass adds the nop.
//
// 5420 suppresses a route as long as the family's floor less one or shorter,
// the length of a route that counts as a default by its length, but never an
// unreachable, blackhole or prohibit one.
// routing.md's "Where a lookup ends on Linux" gives where each lookup ends.
//
// Mode 2 (exit.on) adds 5405, 5435 and 5440 to each family the tun holds an
// overlay address of, and a family it holds none of runs mode off's rules.
// Mode 3 sets exit.on too, so every rule this comment gives for mode 2 holds
// for it.
// Neither 5405 nor 5435 selects a source overlapping the overlay or this
// node's own prefixes: 5405 comes ahead of 5430, so an overlay address on lo,
// or an address in a LAN this node announces, would otherwise leave by main
// where mode off sends it into the mesh. A selector overlapping either is left
// out whole. One that a carve-out holds whole and no entry of the mesh's table
// inside that carve-out holds is not left out for the overlay, since the link's
// neighbors hold its addresses.
//
// Unless fallback is explicitly "uplink", the mode adds two more rules in
// both families (exit.fallback), even in a family without an overlay address
// on the tun.
//   - 5445 looks main up to each of this node's own prefixes and each
//     carve-out the mesh's table throws, which its lookups pass on, so the host
//     reaches its own prefix beyond the gateway and a carved link's neighbors
//   - 5450 fails as unreachable every unmarked lookup of the host's own
//     traffic and of what it forwards from each link forward expands to that
//     no rule above answered, so a connect meets ENETUNREACH at once while
//     the mesh holds no default, where the filter's drop alone would leave it
//     waiting
//
// While the kill switch's chains do not hold (exit.unheld) it leaves 5405
// and 5435 out, so the host's own unmarked lookups from the uplink's addresses
// and networks meet 5440, 5445 and 5450 rather than main, but for a route of
// main longer than /0, which 5410 still takes.
//
// An exit's own flows (exit.ownFlows) have ownFlowRules in place of every rule
// from 5405 to 5450 this comment gives for a mode but 5410 and 5420.
//
// Each captured steer entry adds capturedRules, whatever the mode.
func derivedRules(id schema.TableID, overlay []schema.Prefix, own []netip.Prefix, exit exitView) []Rule {
	var out []Rule
	for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
		floor := schema.MinSubnetBits4
		if family == FamilyIPv6 {
			floor = schema.MinSubnetBits6
		}
		out = append(out,
			Rule{Family: family, Priority: priorityOverlayEnd, action: actionNop},
			Rule{Family: family, Priority: priorityMeshEnd, action: actionNop},
			Rule{Family: family, Priority: priorityUnderlayPastOverlay, FWMark: schema.UnderlayMark, action: actionGoto, target: priorityOverlayEnd},
		)
		for _, prefix := range familyPrefixes(family, SchemaPrefixes(overlay)) {
			out = append(out, Rule{Family: family, Priority: priorityOverlay, To: schema.PrefixFrom(prefix), Table: id})
		}
		out = append(out, Rule{Family: family, Priority: priorityUnderlayPastMesh, FWMark: schema.UnderlayMark, action: actionGoto, target: priorityMeshEnd})
		addresses, networks := exit.sources(family, SchemaPrefixes(overlay), own)
		for _, address := range addresses {
			out = append(out, Rule{Family: family, Priority: priorityUplinkSource, From: schema.PrefixFrom(address), IIF: linuxLoopback, Table: schema.TableMain})
		}
		out = append(out,
			Rule{Family: family, Priority: priorityMain, Table: schema.TableMain, suppress: SuppressUpTo(0)},
			Rule{Family: family, Priority: priorityMesh, Table: id, suppress: SuppressUpTo(floor - 1)},
		)
		host := exit.host(family, overlay, own)
		out = append(out, capturedRules(family, host, exit)...)
		if exit.ownFlows() {
			if exit.ports != (Ports{}) && !slices.Contains(exit.unaddressed, family) {
				out = append(out, ownFlowRules(id, family, host, exit.ports)...)
			}
			continue
		}
		if !exit.ownWaits {
			for _, prefix := range outermost(familyPrefixes(family, own)) {
				out = append(out, Rule{Family: family, Priority: priorityOwn, From: schema.PrefixFrom(prefix), Table: id})
			}
		}
		if !exit.on {
			continue
		}
		if !slices.Contains(exit.unaddressed, family) {
			for _, network := range networks {
				out = append(out, Rule{Family: family, Priority: priorityLinkSource, From: schema.PrefixFrom(network), IIF: linuxLoopback, Table: schema.TableMain})
			}
			out = append(out, Rule{Family: family, Priority: priorityCatchAll, IIF: linuxLoopback, Table: id})
			for _, link := range exit.forwarded {
				out = append(out, Rule{Family: family, Priority: priorityCatchAll, IIF: link, Table: id})
			}
		}
		if !exit.fallback {
			continue
		}
		for _, prefix := range familyPrefixes(family, exit.own) {
			out = append(out, Rule{Family: family, Priority: priorityOwnPastMesh, To: schema.PrefixFrom(prefix), Table: schema.TableMain})
		}
		out = append(out, Rule{Family: family, Priority: priorityRefused, IIF: linuxLoopback, action: actionUnreachable})
		for _, link := range exit.forwarded {
			out = append(out, Rule{Family: family, Priority: priorityRefused, IIF: link, action: actionUnreachable})
		}
	}
	return out
}

// ownFlowRules is one family's rules from 5429 to 5440 on an exit whose own new flows take a path. They lead into the mesh's table
// only TCP and UDP the host sends itself, from no source yet or from one of host, its own prefixes inside the overlay, and from ports,
// the range the host gives a flow that asks for no port. Every other lookup goes on to main, as on an exit with no path: what the
// exit forwards, what a service answers from a port outside that range, and BGP. Without such a prefix the source a connect gets is
// another program's address, which 5430 does not take, so the family has no rule.
func ownFlowRules(id schema.TableID, family Family, host []netip.Prefix, ports Ports) []Rule {
	if len(host) == 0 {
		return nil
	}
	return hostLead{family: family, table: id,
		past: priorityHostPastMesh, sourced: priorityOwn, foreign: priorityLinkSource, unsourced: priorityCatchAll, end: priorityMeshEnd}.rules(host, true, ports)
}

// hostLead is one family's place in the rules for lookups of table that only the host's own sends take, to one destination or, with
// the zero to, to any.
type hostLead struct {
	family Family
	to     schema.Prefix
	table  schema.TableID
	// The gotos go in at past and foreign, the lookups at sourced and unsourced, and end is the nop the gotos jump to.
	past, sourced, foreign, unsourced, end uint32
}

// rules leads what the host sends from each prefix of sources and, where unsourced, from no source yet. The zero ports lead all of
// it, and a range only TCP and UDP from it that is no BGP.
//
// A connect that names no source is looked up again from the source the first lookup gave it, over IPv4 while it has no port yet
// (ip_route_connect), and one that asked for its port at the connect alone is over IPv6 too (tcp_v6_connect). No range of a rule holds
// port 0, so past takes TCP from each port outside ports beyond every lookup of table, whatever its source, and the lookups name no
// port for TCP. Port 65535, which no range can end at, counts with ports.
//
// An IPv4 lookup with no source compares as from 0.0.0.0 and an IPv6 one matches no rule that names a source, so IPv4's unsourced
// names that address, and IPv6's stands behind two gotos that take every source there is.
func (l hostLead) rules(sources []netip.Prefix, unsourced bool, ports Ports) []Rule {
	lookup := func(priority uint32, from schema.Prefix, flow Flow) Rule {
		return Rule{Family: l.family, Priority: priority, To: l.to, From: from, IIF: linuxLoopback, flow: flow, Table: l.table}
	}
	past := func(priority uint32, from schema.Prefix, flow Flow) Rule {
		return Rule{Family: l.family, Priority: priority, To: l.to, From: from, IIF: linuxLoopback, flow: flow, action: actionGoto, target: l.end}
	}
	flows := []Flow{{}}
	var out []Rule
	if ports != (Ports{}) {
		flows = []Flow{{Proto: protocolTCP}, {Proto: protocolUDP, Sport: ports}}
		out = append(out, past(l.past, schema.Prefix{}, Flow{Proto: protocolTCP, Dport: Ports{portBGP, portBGP}}))
		if ports.First > 1 {
			out = append(out, past(l.past, schema.Prefix{}, Flow{Proto: protocolTCP, Sport: Ports{1, ports.First - 1}}))
		}
		if ports.Last < lastRulePort {
			out = append(out, past(l.past, schema.Prefix{}, Flow{Proto: protocolTCP, Sport: Ports{ports.Last + 1, lastRulePort}}))
		}
	}
	for _, prefix := range sources {
		for _, flow := range flows {
			out = append(out, lookup(l.sourced, schema.PrefixFrom(prefix), flow))
		}
	}
	if !unsourced {
		return out
	}
	none := schema.PrefixFrom(noSource4)
	if l.family == FamilyIPv6 {
		none = schema.Prefix{}
		for _, half := range []netip.Prefix{netip.MustParsePrefix("::/1"), netip.MustParsePrefix("8000::/1")} {
			out = append(out, past(l.foreign, schema.PrefixFrom(half), Flow{}))
		}
	}
	for _, flow := range flows {
		out = append(out, lookup(l.unsourced, none, flow))
	}
	return out
}

// noSource4 is the source an IPv4 lookup compares as while it has none
var noSource4 = netip.PrefixFrom(netip.IPv4Unspecified(), 32)

// restsOn is each rule of derived that rule, a lookup of ownFlowRules or of a captured entry, needs ahead of it: the gotos that take
// other traffic past it and the nop they land on, without which Linux passes them over, and for a lookup of no source yet those of its
// flow and destination that take the same connect once it has one. An entry's needs those that keep the marked underlay out of the tun
// and main's longer routes ahead too, which stand for a chosen exit before its default goes in. It is none for every other rule.
func restsOn(rule Rule, derived []Rule) []Rule {
	end := uint32(priorityMeshEnd)
	captured := isCapturedRule(rule)
	switch {
	case rule.action != actionLookup:
		return nil
	case captured:
		end = priorityCapturedEnd
	case rule.flow == (Flow{}):
		return nil
	}
	return slices.DeleteFunc(slices.Clone(derived), func(ahead Rule) bool {
		lands := ahead.Priority == end
		jumps := ahead.action == actionGoto && ahead.target == end && ahead.Priority < rule.Priority && ahead.To == rule.To
		sourced := rule.Priority == priorityCatchAll && ahead.Priority == priorityOwn || rule.Priority == priorityCapturedUnsourced && ahead.Priority == priorityCapturedOwn
		sourced = sourced && ahead.To == rule.To && ahead.flow == rule.flow
		keeps := captured && slices.Contains([]uint32{priorityUnderlayPastMesh, priorityMain, priorityMeshEnd}, ahead.Priority)
		return ahead.Family != rule.Family || !lands && !jumps && !sourced && !keeps
	})
}

// isSwitchRule reports whether rule is one derivedRules writes under fallback =
// "none" alone, 5445 to one prefix or 5450 for one link, with nothing beside
func isSwitchRule(rule Rule) bool {
	switch rule.Priority {
	case priorityOwnPastMesh:
		return rule.To.IsValid() && rule == Rule{Family: rule.Family, Priority: priorityOwnPastMesh, To: rule.To, Table: schema.TableMain}
	case priorityRefused:
		return rule.IIF != "" && rule == Rule{Family: rule.Family, Priority: priorityRefused, IIF: rule.IIF, action: actionUnreachable}
	}
	return false
}

// isSourceRule reports whether rule, one of the reconciler's own, looks main up for a source on the uplink, 5405 or 5435, whose
// gotos on an exit it is not
func isSourceRule(rule Rule) bool {
	return rule.action == actionLookup && (rule.Priority == priorityUplinkSource || rule.Priority == priorityLinkSource)
}

// downRules is the pair of down rules of each prefix of overlay, the down set where overlay is as heldOverlay leaves it: for each
// prefix of length n, in its family, 32765 refusing it and 32764 looking main up to it for a route of length n or longer, the refusal
// first, the order a stop adds them in, so once the refusal's add succeeds no
// lookup to the prefix meets 32764 alone and leaves by a shorter route of main. familyPrefixes holds no /0, so
// n-1 is never negative.
func downRules(overlay []schema.Prefix) []Rule {
	var out []Rule
	for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
		for _, prefix := range familyPrefixes(family, SchemaPrefixes(overlay)) {
			to := schema.PrefixFrom(prefix)
			out = append(out,
				Rule{Family: family, Priority: priorityDownRefused, To: to, action: actionUnreachable},
				Rule{Family: family, Priority: priorityDownMain, To: to, Table: schema.TableMain, suppress: SuppressUpTo(prefix.Bits() - 1)},
			)
		}
	}
	return out
}

// heldOverlay is the prefixes of overlay the down set holds: each but one a
// carve-out of carved equals, which gets no hold while the node runs
// (overlayHolds), so its addresses go onto the carve-out's link while down as
// they do then
func heldOverlay(overlay []schema.Prefix, carved []netip.Prefix) []schema.Prefix {
	return slices.DeleteFunc(slices.Clone(overlay), func(prefix schema.Prefix) bool {
		destination, ok := canonicalPrefix(prefix.Prefix)
		return ok && slices.Contains(carved, destination)
	})
}

// downSet is the down set a stop writes, of the overlay in force against the
// host's network as the watch last read it, so a carve-out the watch sees come
// or go while the node is down moves it at the next stopped pass
func (r *Reconciler) downSet() []Rule {
	return downRules(heldOverlay(r.rt.Overlay, r.readNetwork().carved))
}

// holdsOverlay reports whether the kernel, as the last route listing and its
// writes left it, holds for every source the hold of wanted, the routes that
// pass was handed, at the prefix of each refusal of down. A route the pass is
// deleting, a throw and the mesh's own route hold nothing.
func (r *Reconciler) holdsOverlay(down []Rule, wanted []Route) bool {
	at := make(map[netip.Prefix]bool, len(wanted))
	for _, route := range wanted {
		if !route.Source.IsValid() && route.Unreachable && r.installed[route] {
			at[route.Destination] = true
		}
	}
	return !slices.ContainsFunc(down, func(rule Rule) bool { return rule.Priority == priorityDownRefused && !at[rule.To.Prefix] })
}

// heldPairs counts the distinct overlay prefixes whose pair of down rules, the
// refusal at 32765 and the lookup of main at 32764, is among rules, a second
// copy of either counting nothing more
func heldPairs(rules []Rule) int {
	refused, looked := map[schema.Prefix]bool{}, map[schema.Prefix]bool{}
	for _, rule := range rules {
		if !isDownRule(rule) {
			continue
		}
		switch rule.Priority {
		case priorityDownRefused:
			refused[rule.To] = true
		case priorityDownMain:
			looked[rule.To] = true
		}
	}
	held := 0
	for to := range refused {
		if looked[to] {
			held++
		}
	}
	return held
}

// isDownRule reports whether rule is one of the down set of its own
// destination, which a stop left for this overlay or an earlier one
func isDownRule(rule Rule) bool {
	return rule.To.Prefix.IsValid() && slices.Contains(downRules([]schema.Prefix{rule.To}), rule)
}

// withdrawOrder is the order a withdrawal deletes rules in: from the last
// priority to the first, each nop just after the goto that lands on it. A
// marked lookup then jumps over the rules between a goto and its nop for as
// long as the goto stands, and every rule that looks main up goes ahead of
// 5110.
func withdrawOrder(rules []Rule) []Rule {
	// at is the priority a rule goes at, each nop's that of its goto, and after it
	// derivedRules writes three nops, 5190 for 5100, 5490 for 5400 and 5418 for 5411, and a fourth needs its case here, or
	// it goes at its own priority, ahead of the rules its goto jumps over
	at := func(rule Rule) (uint32, int) {
		switch rule.Priority {
		case priorityOverlayEnd:
			return priorityUnderlayPastOverlay, 1
		case priorityMeshEnd:
			return priorityUnderlayPastMesh, 1
		case priorityCapturedEnd:
			return priorityCapturedPast, 1
		}
		return rule.Priority, 0
	}
	out := slices.Clone(rules)
	slices.SortStableFunc(out, func(a, b Rule) int {
		ap, an := at(a)
		bp, bn := at(b)
		return cmp.Or(cmp.Compare(bp, ap), cmp.Compare(an, bn))
	})
	return out
}

// WarnHeldOverlay warns once, for a start that runs no reconciler to remove
// them, of each rule of overlay's down set under the default protocol that a
// stop left, with the command that deletes it, and removes nothing. Only linux
// holds policy rules.
func WarnHeldOverlay(overlay []schema.Prefix) {
	dumped, err := DumpRules()
	if errors.Is(err, ErrUnsupported) {
		return
	}
	if err != nil {
		slog.Warn("kernel could not list the policy rules to find a down set an earlier instance may have left", "err", err)
		return
	}
	warnOfDownSet(dumped, overlay)
}

// warnOfDownSet is WarnHeldOverlay's warning, of the rules of overlay's down
// set that dumped holds
func warnOfDownSet(dumped []DumpedRule, overlay []schema.Prefix) {
	var rules, fix []string
	for _, rule := range downRules(overlay) {
		if !slices.Contains(dumped, rule.dumped(DefaultProtocol)) {
			continue
		}
		version := "4"
		if rule.Family == FamilyIPv6 {
			version = "6"
		}
		rules = append(rules, fmt.Sprintf("%s protocol %d", rule, DefaultProtocol))
		fix = append(fix, fmt.Sprintf("ip -%s rule del priority %d to %s protocol %d", version, rule.Priority, rule.To, DefaultProtocol))
	}
	if len(rules) > 0 {
		slog.Warn("kernel found rules an earlier instance left to hold overlay prefixes, which refuse each prefix whose 32765 rule stands until they are deleted",
			"rules", strings.Join(rules, ", "), "fix", strings.Join(fix, " && "))
	}
}

// exitView is mode 2 or 3 as a pass derives its rules: the host's links
// outside the mesh as the network watch reads them, the names forward expands
// to among them (see expandForward), the carve-outs of those links, the
// destinations of the mesh's table, and each family the tun holds no overlay
// address of. The zero value is mode off. A selected or held exit sets
// fallback unless the mode specifies "uplink". Only when fallback is set
// does a pass read own (the prefixes the mesh's table throws) and unheld
// (the switch's chains do not hold). lan lists the additional LAN prefixes.
// anExit is a node that is an exit itself, and ports the range of the host's
// new flows there, the zero value where it could not be read.
// ownWaits holds back 5430 on an exit that left its path while a default is
// still in the mesh's table.
// captured is the captured steer entries, steer the table their rules look up,
// and uncaptured each family they get no rule in, since the tun holds no
// overlay address of it or bringSteer found the table not to lead there, all
// three whatever the mode.
type exitView struct {
	on          bool
	network     NetworkState
	forwarded   []string
	carved      []netip.Prefix
	table       []netip.Prefix
	unaddressed []Family
	fallback    bool
	own         []netip.Prefix
	lan         []netip.Prefix
	unheld      bool
	anExit      bool
	ports       Ports
	ownWaits    bool
	captured    []CapturedEntry
	steer       schema.TableID
	uncaptured  []Family
}

// host is one family's prefixes of own that the rules for the host's sends
// name as a source, on an exit those inside the overlay alone
func (v exitView) host(family Family, overlay []schema.Prefix, own []netip.Prefix) []netip.Prefix {
	prefixes := familyPrefixes(family, own)
	if v.anExit {
		// ahead of outermost, since a prefix outside may hold an address of the overlay
		prefixes = slices.DeleteFunc(prefixes, func(prefix netip.Prefix) bool { return !schema.InsideOverlay(prefix, overlay) })
	}
	return outermost(prefixes)
}

// ownFlows reports whether the mode leads an exit's own new flows alone. An exit
// takes no fallback = "none", so a table that asks for it is the first of a
// reload that makes a leaf an exit, and keeps the leaf's rules until the second.
func (v exitView) ownFlows() bool { return v.on && v.anExit && !v.fallback }

// thrown is the destination of each throw of the mirror's desired routes that
// holds no source, each of this node's own prefixes outside the overlay that
// counts as no default and each carve-out whose own prefix the mesh's table
// does not hold for every source. A source-specific one is left out,
// so the host's own unmarked lookup from its source the mesh's table passes on
// meets 5450.
func thrown(desired []Route) []netip.Prefix {
	var out []netip.Prefix
	for _, route := range desired {
		if route.Throw && !route.Source.IsValid() {
			out = append(out, route.Destination)
		}
	}
	return out
}

// sources is the selectors of one family's 5405 and 5435: each address of a
// link outside the mesh as a host prefix, and each connected network shorter
// than a host prefix and each point-to-point far end outside those networks of
// a link forward leaves out, masked, each sorted and once, none refused. Mode
// off, a family the tun holds no overlay address of and fallback = "none"
// while the switch's chains do not hold have none, and neither have an exit's
// own flows.
func (v exitView) sources(family Family, overlay, own []netip.Prefix) (addresses, networks []netip.Prefix) {
	if !v.on || v.ownFlows() || slices.Contains(v.unaddressed, family) || v.fallback && v.unheld {
		return nil, nil
	}
	links := v.network.IPv4.Links
	if family == FamilyIPv6 {
		links = v.network.IPv6.Links
	}
	for _, link := range links {
		forwarded := slices.Contains(v.forwarded, link.Name)
		for _, peer := range link.Peers {
			// a far end inside a network of its own link takes that network's rule
			inside := slices.ContainsFunc(link.Prefixes, func(prefix netip.Prefix) bool {
				return prefix.Bits() < prefix.Addr().BitLen() && encloses(prefix, peer)
			})
			if !forwarded && !inside {
				networks = append(networks, peer)
			}
		}
		for _, prefix := range link.Prefixes {
			address := prefix.Addr()
			addresses = append(addresses, netip.PrefixFrom(address, address.BitLen()))
			// a host prefix's network is its address, which 5405 already selects
			if !forwarded && prefix.Bits() < address.BitLen() {
				networks = append(networks, prefix)
			}
		}
	}
	own = familyPrefixes(family, own)
	refused := func(selector netip.Prefix) bool { return v.refused(selector, overlay, own) }
	return slices.DeleteFunc(familyPrefixes(family, addresses), refused), slices.DeleteFunc(familyPrefixes(family, networks), refused)
}

// refused reports whether 5405 and 5435 leave a selector out: one overlapping
// the overlay, unless the link holds it, or one overlapping this node's own
// prefixes, whose sources 5430 sends into the mesh in every mode
func (v exitView) refused(selector netip.Prefix, overlay, own []netip.Prefix) bool {
	return slices.ContainsFunc(overlay, selector.Overlaps) && !v.linkHolds(selector) ||
		slices.ContainsFunc(own, selector.Overlaps)
}

// linkHolds reports whether a carve-out holds a selector whole and no entry of
// the mesh's table inside that carve-out does, since the link's neighbors hold
// such a carve-out's addresses and the mesh holds the rest. An entry wider than
// the carve-out, an exit's default among them, is the route the carve-out
// takes the link's addresses back from, so linkHolds passes over it.
func (v exitView) linkHolds(selector netip.Prefix) bool {
	return slices.ContainsFunc(v.carved, func(carve netip.Prefix) bool {
		return encloses(carve, selector) && !slices.ContainsFunc(v.table, func(entry netip.Prefix) bool { return encloses(carve, entry) && encloses(entry, selector) })
	})
}

// SchemaPrefixes is prefixes as netip holds them, in order
func SchemaPrefixes(prefixes []schema.Prefix) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(prefixes))
	for _, prefix := range prefixes {
		out = append(out, prefix.Prefix)
	}
	return out
}

// familyPrefixes is the prefixes of one family longer than /0, masked, each
// once and in order, as a rule's selector reads back
func familyPrefixes(family Family, prefixes []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, prefix := range prefixes {
		if prefix, ok := canonicalPrefix(prefix); ok && prefix.Bits() > 0 && familyOf(prefix.Addr()) == family {
			out = append(out, prefix)
		}
	}
	slices.SortFunc(out, comparePrefixes)
	return slices.Compact(out)
}

// outermost is distinct prefixes less each one another of them holds, in order
// 5430's rules share a priority and a table, so a held prefix's rule selects no source its holder's does not
func outermost(prefixes []netip.Prefix) []netip.Prefix {
	return slices.DeleteFunc(slices.Clone(prefixes), func(inner netip.Prefix) bool {
		return slices.ContainsFunc(prefixes, func(outer netip.Prefix) bool { return outer != inner && encloses(outer, inner) })
	})
}

// ownPrefixes is this node's own prefixes as the snapshot holds them, the
// sources OwnedSources owns less three kinds: a prefix the mesh cannot carry,
// which a class schema.Unroutable names holds whole, a LAN cap.egress
// advertises, whose hosts are no sources of this node's own, and a
// source-specific announcement D from S, which under RFC 9079 section 4's
// destination-first lookup routes D to this node only for packets from S, so a
// reply to D from outside S never comes back through the mesh.
func (r *Reconciler) ownPrefixes(snapshot []sadr.Route[*netstack.Peer]) []netip.Prefix {
	var out []netip.Prefix
	for _, entry := range ownedEntries(snapshot, r.rt.Overlay) {
		prefix := entry.Destination
		if _, whole := schema.Unroutable(prefix); !entry.Source.IsValid() && !whole && !slices.Contains(r.rt.Advertised, prefix) {
			out = append(out, prefix)
		}
	}
	return out
}
