// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package kernel

import (
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/netip"
	"slices"
	"strings"
	"syscall"
	"testing"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/internal/pbt"
	"ranet3.com/pkgs/ranet3/sadr"
	"ranet3.com/pkgs/ranet3/schema"
)

// fibRoute is one route of a table as the model of Linux holds it
type fibRoute struct {
	destination, source netip.Prefix
	metric              uint32
	// device is the link a unicast route leaves by, empty for a throw or an unreachable route
	device             string
	throw, unreachable bool
	// prefsrc is the source a send of the host's own with none yet takes from the route
	prefsrc netip.Addr
}

// fibPacket is one lookup: a packet's source, its destination, its mark and the
// link it arrived on, empty for the host's own lookup, which the kernel makes
// with the loopback link as its input. An unspecified source is one that is not
// chosen yet, and so is the source port 0 of TCP.
type fibPacket struct {
	source, destination netip.Addr
	mark                uint32
	iif                 string
	proto               uint8
	sport, dport        uint16
}

// input is the link the kernel gives p's lookup as its input
func (p fibPacket) input() string { return cmp.Or(p.iif, linuxLoopback) }

func (p fibPacket) String() string {
	return fmt.Sprintf("from %s to %s mark %#x iif %s protocol %d from port %d to port %d", p.source, p.destination, p.mark, p.input(), p.proto, p.sport, p.dport)
}

// fib is the model of Linux's policy routing: the rules in the order the
// kernel walks them, and the tables they look up
type fib struct {
	rules  []Rule
	tables map[schema.TableID][]fibRoute
}

// lookup is a table's answer for p, as fib_table_lookup and fib6_lookup give it
// the longest destination wins, then for IPv6 the longest source among the
// routes whose source holds p's, a node whose sources all miss giving way to a
// shorter destination as fib6_backtrack does, then the lowest metric
func lookup(routes []fibRoute, p fibPacket) (fibRoute, bool) {
	var best fibRoute
	found := false
	for _, route := range routes {
		if !route.destination.Contains(p.destination) || route.source.IsValid() && !route.source.Contains(p.source) {
			continue
		}
		if !found || cmp.Or(
			cmp.Compare(route.destination.Bits(), best.destination.Bits()),
			cmp.Compare(sourceBits(route), sourceBits(best)),
			cmp.Compare(best.metric, route.metric),
		) > 0 {
			best, found = route, true
		}
	}
	return best, found
}

func sourceBits(route fibRoute) int {
	if !route.source.IsValid() {
		return -1
	}
	return route.source.Bits()
}

// matches is fib_rule_match and the families' match for one rule
// a rule naming a mark and no mask matches the mark exactly, as the kernel's
// default mask of all ones does
// an IPv6 lookup with no source matches no rule that names one (fib6_rule_match)
func matches(rule Rule, p fibPacket) bool {
	if familyOf(p.destination) != rule.Family {
		return false
	}
	if rule.To.IsValid() && !rule.To.Contains(p.destination) || rule.From.IsValid() && !rule.From.Contains(p.source) {
		return false
	}
	if rule.From.IsValid() && p.source == netip.IPv6Unspecified() {
		return false
	}
	if rule.IIF != "" && rule.IIF != p.input() {
		return false
	}
	if rule.flow.Proto != 0 && rule.flow.Proto != p.proto || !inPorts(rule.flow.Sport, p.sport) || !inPorts(rule.flow.Dport, p.dport) {
		return false
	}
	mask := rule.FWMask
	if rule.FWMark != 0 && mask == 0 {
		mask = ^uint32(0)
	}
	return (rule.FWMark^p.mark)&mask == 0
}

// inPorts reports a port that a rule's ports select, all of them where it names
// none
func inPorts(ports Ports, port uint16) bool {
	return ports == (Ports{}) || ports.First <= port && port <= ports.Last
}

// walk is fib_rules_lookup over the rules, which each name a family
// a goto continues at the first rule of its target's priority and is passed over
// while it has none, a nop continues, an unreachable rule ends the walk, and a
// lookup that finds no route or a throw continues. An unreachable route ends
// the walk unsuppressed, and a
// unicast route ends it unless its length is at or under the rule's suppress
// length. It answers the device, "unreachable", or "none" past the last rule.
func (f fib) walk(p fibPacket) string {
	device, _ := f.walkRoute(p)
	return device
}

// walkRoute is walk with the route that ends the walk on a device
func (f fib) walkRoute(p fibPacket) (string, fibRoute) {
	for i := 0; i < len(f.rules); i++ {
		rule := f.rules[i]
		if !matches(rule, p) {
			continue
		}
		switch rule.action {
		case actionGoto:
			if target := slices.IndexFunc(f.rules, func(r Rule) bool { return r.Family == rule.Family && r.Priority == rule.target }); target > i {
				i = target - 1
			}
			continue
		case actionNop:
			continue
		case actionUnreachable:
			return "unreachable", fibRoute{}
		}
		route, ok := lookup(f.tables[rule.Table], p)
		switch {
		case !ok, route.throw:
			continue
		case route.unreachable:
			return "unreachable", fibRoute{}
		}
		if bits, set := rule.suppress.Bits(); set && route.destination.Bits() <= bits {
			continue
		}
		return route.device, route
	}
	return "none", fibRoute{}
}

// only is f with the rules keep takes
func (f fib) only(keep func(Rule) bool) fib {
	return fib{rules: slices.DeleteFunc(slices.Clone(f.rules), func(rule Rule) bool { return !keep(rule) }), tables: f.tables}
}

const (
	tunDevice      = "tun"
	tailnetTable   = schema.TableID(52)
	lateTable      = schema.TableID(99)
	earlyTable     = schema.TableID(300)
	ownProtocolEnd = priorityMeshEnd
)

// uplink is the host's address on its uplink, which a drawn table of the mesh
// can cover, such as by 198.51.100.0/25 or 128.0.0.0/1
var uplink = map[bool]netip.Addr{false: netip.MustParseAddr("198.51.100.10"), true: netip.MustParseAddr("2001:db8:a::10")}

// hostWith is a host with main's default and connected network through eth0,
// the routes more adds to each table, a LAN through eth1 in main, a tailnet's
// table, and two foreign tables, and the rules of each family rules gives with
// main's at 32766
func hostWith(more map[schema.TableID][]netip.Prefix, rules func(Family) []Rule) fib {
	host := fib{tables: map[schema.TableID][]fibRoute{}}
	for _, v6 := range []bool{false, true} {
		defaultRoute := netip.PrefixFrom(netip.IPv4Unspecified(), 0)
		if v6 {
			defaultRoute = netip.PrefixFrom(netip.IPv6Unspecified(), 0)
		}
		bits := map[bool]int{false: 24, true: 64}[v6]
		host.tables[schema.TableMain] = append(host.tables[schema.TableMain],
			fibRoute{destination: defaultRoute, device: "eth0"},
			fibRoute{destination: netip.PrefixFrom(uplink[v6], bits).Masked(), device: "eth0"},
		)
	}
	for table, device := range map[schema.TableID]string{schema.TableMain: "eth1", tailnetTable: "tailscale0", lateTable: "wg0", earlyTable: "eth2"} {
		for _, destination := range more[table] {
			if table == schema.TableMain && destination.Bits() == 0 {
				continue
			}
			host.tables[table] = append(host.tables[table], fibRoute{destination: destination, device: device})
		}
	}
	for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
		host.rules = append(host.rules, rules(family)...)
		host.rules = append(host.rules, Rule{Family: family, Priority: 32766, Table: schema.TableMain})
	}
	return host
}

// foreignGoto is the priority of another program's goto, after its rule at 100
// and ahead of ranet3's rules
const foreignGoto = 5050

// gotoTargets are where another program's goto may jump: a priority of
// ranet3's, one of another program's rules, and one where no rule sits, which
// the kernel passes over, as it does mode 2's priorities in mode off
var gotoTargets = []uint32{
	priorityUnderlayPastOverlay, priorityOverlay, priorityOverlayEnd, 5270, 5300, priorityUnderlayPastMesh,
	priorityUplinkSource, priorityMain, priorityMesh, priorityOwn, priorityLinkSource, priorityCatchAll, priorityOwnPastMesh, priorityRefused,
	priorityMeshEnd, 5500,
}

// drawHost draws the tables and the rules another program holds beside
// ranet3's: up to two routes of each family in each table, and in each family
// a rule ahead of ranet3's at 100 selecting a destination, a goto at 5050 to
// one of gotoTargets, a tailnet's at 5270 between ranet3's two blocks, and one
// past them at 5500, each now and then
func drawHost(tc hegel.TestCase) fib {
	more := map[schema.TableID][]netip.Prefix{}
	for _, table := range []schema.TableID{schema.TableMain, tailnetTable, lateTable, earlyTable} {
		for _, v6 := range []bool{false, true} {
			more[table] = append(more[table], hegel.Draw(tc, hegel.Lists(nearPrefixes(v6)).MaxSize(2))...)
		}
	}
	return hostWith(more, func(family Family) []Rule {
		var out []Rule
		if hegel.Draw(tc, hegel.Booleans()) {
			to := hegel.Draw(tc, nearPrefixes(family == FamilyIPv6))
			out = append(out, Rule{Family: family, Priority: 100, To: schema.PrefixFrom(to), Table: earlyTable})
		}
		if hegel.Draw(tc, hegel.WeightedBooleans(0.25)) {
			out = append(out, Rule{Family: family, Priority: foreignGoto, action: actionGoto, target: hegel.Draw(tc, hegel.SampledFrom(gotoTargets))})
		}
		if hegel.Draw(tc, hegel.Booleans()) {
			out = append(out, Rule{Family: family, Priority: 5270, Table: tailnetTable})
		}
		if hegel.Draw(tc, hegel.Booleans()) {
			out = append(out, Rule{Family: family, Priority: 5500, Table: lateTable})
		}
		return out
	})
}

// addressIn draws an address of prefix, its host bits drawn
func addressIn(tc hegel.TestCase, prefix netip.Prefix) netip.Addr {
	address := prefix.Addr().AsSlice()
	var random [16]byte
	binary.BigEndian.PutUint64(random[:8], hegel.Draw(tc, hegel.Integers[uint64](0, math.MaxUint64)))
	binary.BigEndian.PutUint64(random[8:], hegel.Draw(tc, hegel.Integers[uint64](0, math.MaxUint64)))
	for i := range address {
		keep := min(max(prefix.Bits()-8*i, 0), 8)
		mask := byte(0xff << (8 - keep))
		address[i] = address[i]&mask | random[i]&^mask
	}
	out, _ := netip.AddrFromSlice(address)
	return out
}

// overlays draws the overlay: up to two prefixes of mesh space, each as long as
// Border.Validate takes or longer, MinSourceBits4 or MinSourceBits6
func overlays() hegel.Generator[[]schema.Prefix] {
	return hegel.Composite(func(tc hegel.TestCase) []schema.Prefix {
		var out []schema.Prefix
		for range hegel.Draw(tc, hegel.Integers(0, 2)) {
			v6 := hegel.Draw(tc, hegel.Booleans())
			bases, least := []string{"10.0.0.0", "192.0.2.0"}, schema.MinSourceBits4
			if v6 {
				bases, least = []string{"3fff::", "2001:db8::"}, schema.MinSourceBits6
			}
			base := netip.MustParseAddr(hegel.Draw(tc, hegel.SampledFrom(bases)))
			out = append(out, schema.PrefixFrom(netip.PrefixFrom(base, hegel.Draw(tc, edges(least, base.BitLen()))).Masked()))
		}
		return out
	})
}

// interpreted is one drawn host: ranet3's table and runtime, the reconciler's
// capture decision, the host's other tables and rules, and the model holding them with
// ranet3's derived rules and mirror
type interpreted struct {
	routes, ordinary *netstack.RouteTable
	rt               Runtime
	capture          bool
	exit             bool
	// own is this node's own prefixes as routing.md's policy rules name them,
	// sources every prefix of a Local or an Assigned entry, and assigned the
	// addresses cap.table assigns
	own, sources, assigned []netip.Prefix
	host                   fib
	kernel                 fib
	desired                []Route
	mode                   exitView
	selection              exitDraw
	pathUp                 bool
}

var (
	interpretedSID    = netip.MustParseAddr("3fff:8::46")
	interpretedSource = netip.MustParseAddr("3fff::1")
)

// exitInputs names each input that turns a node into an exit, drawn outright
// beside none: an egress segment, a prefix that counts which cap.egress
// advertises, and one cap.route announces
var exitInputs = []string{"none", "an egress segment", "a counted advertisement", "a counted announcement"}

// drawInterpreted draws a host and builds its kernel from the reconciler's own derivation, with the families the tun holds no
// overlay address of that the caller names
func drawInterpreted(t *testing.T, ht *hegel.T) func(unaddressed []Family) interpreted {
	return drawInterpretedIn(t, ht, drawExitMode)
}

// drawInterpretedIn is drawInterpreted with its mode drawn by mode
func drawInterpretedIn(t *testing.T, ht *hegel.T, mode func(*hegel.T, []schema.Prefix) exitView) func(unaddressed []Family) interpreted {
	overlay := hegel.Draw(ht, overlays())
	var entries []mirrorEntry
	for _, entry := range hegel.Draw(ht, mirrorEntries()) {
		if entry.value == netstack.Assigned {
			// cap.table assigns an address, which the host's local table answers before any rule
			address := addressIn(ht, entry.destination)
			entry.source, entry.destination = netip.Prefix{}, netip.PrefixFrom(address, address.BitLen())
		}
		entries = append(entries, entry)
	}
	// a learned split or default of each family now and then, which the drawn entries seldom are
	for _, v6 := range []bool{false, true} {
		if hegel.Draw(ht, hegel.Booleans()) {
			base, floor := netip.MustParseAddr("64.0.0.0"), schema.MinSubnetBits4
			if v6 {
				base, floor = netip.MustParseAddr("2000::"), schema.MinSubnetBits6
			}
			split := netip.PrefixFrom(base, hegel.Draw(ht, edges(0, floor))).Masked()
			entries = append(entries, mirrorEntry{destination: split, value: learned})
		}
	}
	// a quarter of the time an IPv6 overlay prefix of /12 to /15 with a learned route inside it no longer than 5420's
	// suppress length, which 5110 alone answers and which counts as no default for lying inside the overlay
	if hegel.Draw(ht, hegel.WeightedBooleans(0.25)) {
		bits := hegel.Draw(ht, hegel.Integers(schema.MinSourceBits6, schema.MinSubnetBits6-1))
		wide := netip.PrefixFrom(netip.MustParseAddr("3fff::"), bits).Masked()
		overlay = append(overlay, schema.PrefixFrom(wide))
		inside := netip.PrefixFrom(wide.Addr(), hegel.Draw(ht, hegel.Integers(bits, schema.MinSubnetBits6-1)))
		entries = append(entries, mirrorEntry{destination: inside, value: learned})
	}
	advertised := map[netip.Prefix]bool{}
	for _, entry := range entries {
		if entry.value == netstack.Local && !entry.source.IsValid() && hegel.Draw(ht, hegel.WeightedBooleans(0.25)) {
			advertised[entry.destination.Masked()] = true
		}
	}
	// most of the time a LAN of this node's and a learned half that counts, and half the time a LAN cap.egress
	// advertises beside them, the lookups whose way past 5430 an exit's inputs and an advertised LAN decide
	if hegel.Draw(ht, hegel.WeightedBooleans(0.75)) {
		entries = append(entries, mirrorEntry{destination: prefix("198.51.100.0/25"), value: netstack.Local}, mirrorEntry{destination: prefix("128.0.0.0/1"), value: learned})
		if hegel.Draw(ht, hegel.Booleans()) {
			entries = append(entries, mirrorEntry{destination: prefix("198.51.100.128/25"), value: netstack.Local})
			advertised[prefix("198.51.100.128/25")] = true
		}
	}
	// half the time own prefixes that nest, an address cap.table assigns inside a prefix this node announces in each family
	if hegel.Draw(ht, hegel.Booleans()) {
		entries = append(entries,
			mirrorEntry{destination: prefix("198.51.100.0/26"), value: netstack.Local}, mirrorEntry{destination: prefix("198.51.100.9/32"), value: netstack.Assigned},
			mirrorEntry{destination: prefix("2001:db8:70::/60"), value: netstack.Local}, mirrorEntry{destination: prefix("2001:db8:70::1/128"), value: netstack.Assigned},
		)
	}
	egressSegment := false
	// a node that is no exit half the time, the one node whose 5430 sends a counted route's packets to the mesh
	input := exitInputs[0]
	if hegel.Draw(ht, hegel.Booleans()) {
		input = hegel.Draw(ht, hegel.SampledFrom(exitInputs[1:]))
	}
	switch input {
	case "an egress segment":
		egressSegment = true
	case "a counted advertisement", "a counted announcement":
		counted := hegel.Draw(ht, hegel.SampledFrom([]netip.Prefix{prefix("0.0.0.0/0"), prefix("0.0.0.0/1"), prefix("::/0"), prefix("2000::/3")}))
		entries = append(entries, mirrorEntry{destination: counted, value: netstack.Local})
		advertised[counted] = input == "a counted advertisement"
	}
	capture := hegel.Draw(ht, hegel.WeightedBooleans(0.75))
	host, drawn := drawHost(ht), mode(ht, overlay)
	d := exitDraw{change: hegel.Draw(ht, edges[uint64](1, math.MaxUint64))}
	if drawn.on {
		d.state = hegel.Draw(ht, pbt.Spanning(sampleAuto, sampleList))
		d.fallback = FallbackUplink
		if drawn.fallback {
			d.fallback = fallbackSpellings[hegel.Draw(ht, pbt.Spanning(0, 1))]
		}
	} else {
		d.state = hegel.Draw(ht, pbt.Spanning(sampleOff, sampleNone))
	}
	if d.hasPath() {
		d.source, d.sids = interpretedSource, []netip.Addr{interpretedSID}
		if d.state == sampleList {
			d.sids = []netip.Addr{reloadSID, interpretedSID}
			entries = append(entries, mirrorEntry{destination: netip.PrefixFrom(reloadSID, 128), value: learned})
		}
		hop := mirrorEntry{destination: netip.PrefixFrom(interpretedSID, 128), value: learned}
		switch hegel.Draw(ht, pbt.Spanning(0, 4)) {
		case 0:
			entries = append(entries, hop)
		case 1:
			hop.source = netip.PrefixFrom(d.source, 128)
			entries = append(entries, hop)
		case 2:
			hop.destination = netip.PrefixFrom(interpretedSID, 48).Masked()
			entries = append(entries, hop)
		case 3:
			hop.source = netip.PrefixFrom(reloadSource, 128)
			entries = append(entries, hop)
		}
	} else {
		source := prefix("3fff:100::/40")
		within := []netip.Prefix{prefix("3fff:200::/40"), source}[hegel.Draw(ht, pbt.Spanning(0, 1))]
		address := addressIn(ht, within)
		entries = append(entries, mirrorEntry{source: source, destination: prefix("::/0"), value: learned},
			mirrorEntry{destination: netip.PrefixFrom(address, address.BitLen()), value: netstack.Assigned})
	}
	return func(unaddressed []Family) interpreted {
		m := drawn
		m.unaddressed = unaddressed
		return interpretExit(t, ht, overlay, entries, advertised, egressSegment, capture, host, m, d)
	}
}

// exitLink is a link outside the mesh a drawn host holds now and then, with
// its address in each family
type exitLink struct{ name, v4, v6 string }

func drawExitMode(ht *hegel.T, overlay []schema.Prefix) exitView {
	mode := drawExitLinks(ht, overlay)
	mode.on = hegel.Draw(ht, hegel.Booleans())
	mode.fallback = mode.on && hegel.Draw(ht, hegel.Booleans())
	mode.ports = hegel.Draw(ht, hegel.SampledFrom([]Ports{{32768, 60999}, {1024, 65534}, {1, 1024}, {}}))
	return mode
}

func drawExitLinks(ht *hegel.T, overlay []schema.Prefix) exitView {
	var mode exitView
	for _, v6 := range []bool{false, true} {
		bits := map[bool]int{false: 24, true: 64}[v6]
		links := []Link{{Name: "eth0", Prefixes: []netip.Prefix{netip.PrefixFrom(uplink[v6], bits)}}}
		for _, link := range []exitLink{{"br-1a", "203.0.113.129/26", "2001:db8:17::1/64"}, {"eth1", "203.0.113.65/26", "2001:db8:50::1/64"}} {
			if hegel.Draw(ht, hegel.Booleans()) {
				links = append(links, Link{Name: link.name, Prefixes: []netip.Prefix{netip.MustParsePrefix(map[bool]string{false: link.v4, true: link.v6}[v6])}})
			}
		}
		if hegel.Draw(ht, hegel.Booleans()) {
			// a point-to-point link, as the reader gives one: IPv4 holds its address alone and routes the far end's network, IPv6 the reverse
			links = append(links, map[bool]Link{
				false: {Name: "ppp0", Prefixes: []netip.Prefix{netip.MustParsePrefix("203.0.113.1/32")}, Peers: []netip.Prefix{netip.MustParsePrefix("203.0.113.16/28")}},
				true:  {Name: "ppp0", Prefixes: []netip.Prefix{netip.MustParsePrefix("2001:db8:60::1/64")}, Peers: []netip.Prefix{netip.MustParsePrefix("2001:db8:61::1/128")}},
			}[v6])
		}
		var held []netip.Prefix
		for _, prefix := range overlay {
			if prefix.Addr().Is6() == v6 {
				held = append(held, prefix.Masked())
			}
		}
		if len(held) > 0 && hegel.Draw(ht, hegel.Booleans()) {
			within := hegel.Draw(ht, hegel.SampledFrom(held))
			address := addressIn(ht, within)
			link := Link{Name: Loopback, Prefixes: []netip.Prefix{netip.PrefixFrom(address, address.BitLen())}}
			if hegel.Draw(ht, hegel.Booleans()) {
				// a network holding the overlay prefix, or one inside it
				floor := map[bool]int{false: schema.MinSubnetBits4, true: schema.MinSubnetBits6}[v6]
				link = Link{Name: "dummy0", Prefixes: []netip.Prefix{netip.PrefixFrom(address, hegel.Draw(ht, hegel.Integers(max(within.Bits()-4, floor), address.BitLen())))}}
			}
			links = append(links, link)
		}
		if v6 {
			mode.network.IPv6.Links = links
		} else {
			mode.network.IPv4.Links = links
		}
	}
	for _, name := range []string{"br-1a", "eth1", "ppp0", "docker0"} {
		if hegel.Draw(ht, hegel.Booleans()) {
			mode.forwarded = append(mode.forwarded, name)
		}
	}
	return mode
}

func interpret(t *testing.T, overlay []schema.Prefix, entries []mirrorEntry, advertised map[netip.Prefix]bool, egressSegment, capture bool, host fib, mode exitView, sids []netip.Addr) interpreted {
	d := exitDraw{state: sampleOff, change: 1}
	if mode.on {
		d.state, d.fallback = sampleAuto, FallbackUplink
		if mode.fallback {
			d.fallback = FallbackNone
		}
		if len(sids) != 0 {
			d.state, d.source, d.sids = samplePath, interpretedSource, sids
		}
	}
	return interpretExit(t, t, overlay, entries, advertised, egressSegment, capture, host, mode, d)
}

func interpretExit(t *testing.T, ht testing.TB, overlay []schema.Prefix, entries []mirrorEntry, advertised map[netip.Prefix]bool, egressSegment, capture bool, host fib, mode exitView, d exitDraw) interpreted {
	routes := netstack.NewRouteTable()
	routes.SetOverlay(overlay)
	for _, entry := range entries {
		routes.Set(entry.source, entry.destination, entry.value)
	}
	rt := Runtime{Interface: "ranet0", Overlay: overlay, EgressSegment: egressSegment}
	counts := func(prefix netip.Prefix) bool { return schema.CapturesTheMachine(prefix, overlay) }
	var own, sources, assigned []netip.Prefix
	for _, entry := range routes.Snapshot() {
		destination := entry.Destination.Masked()
		// Advertised is the LANs cap.egress advertises, which the daemon passes from its configuration whatever entry the
		// table holds for the prefix
		if advertised[destination] {
			rt.Advertised = append(rt.Advertised, destination)
		}
		switch entry.Value {
		case netstack.Assigned:
			sources, assigned = append(sources, destination), append(assigned, entry.Destination)
			if !classWhole(destination) && !counts(destination) && !advertised[destination] {
				own = append(own, destination)
			}
		case netstack.Local:
			sources = append(sources, destination)
			if entry.Source.IsValid() {
				sources = append(sources, entry.Source.Masked())
			}
			if !advertised[destination] {
				rt.Announced = append(rt.Announced, destination)
			}
			// D from S routes D to this node only from S, and a LAN cap.egress advertises holds hosts behind it
			if !entry.Source.IsValid() && !advertised[destination] && !counts(destination) && !classWhole(destination) {
				own = append(own, destination)
			}
		}
	}
	exit := rt.EgressSegment || slices.ContainsFunc(rt.Advertised, counts) || slices.ContainsFunc(rt.Announced, counts)
	mode.on, mode.fallback, mode.anExit = d.enabled(), d.protects(), exit
	table := d.apply(Table{}, mode.forwarded).Normalized()
	d.check(ht, table)
	if mode.on {
		forward := slices.Clone(mode.forwarded)
		slices.Sort(forward)
		if !slices.Equal(table.Mode().Forward, slices.Compact(forward)) {
			ht.Fatalf("exit forwards %v, rule view forwards %v", table.Mode().Forward, mode.forwarded)
		}
	}
	pathUp := d.hasPath() && capture
	for _, sid := range d.sids {
		_, verdict, match := routes.Resolve(d.source, sid)
		if verdict != netstack.RoutePeer || match.Bits != 128 {
			pathUp = false
		}
	}
	slices.SortFunc(assigned, comparePrefixes)
	reconciler := newReconciler(table, rt, assigned, routes, &sourcingKernel{fakeKernel: newFakeKernel(t)})
	// the tun's listing holds each address cap.table assigns
	reconciler.capture, reconciler.tun = capture, assigned
	snapshot := routes.Snapshot()
	ordinary := netstack.NewRouteTable()
	ordinary.SetOverlay(overlay)
	for _, entry := range snapshot {
		if entry.Source.Bits() > 0 && !counts(entry.Destination) || leftOut(entry, assigned) {
			continue
		}
		ordinary.Set(entry.Source, entry.Destination, entry.Value)
	}
	desired := reconciler.desired(snapshot, reconciler.readNetwork())
	switch {
	case pathUp:
		checkCountedRoutes(ht, desired, overlay, prefix("0.0.0.0/0"), prefix("::/0"))
	case d.hasPath() || d.declines() || !capture || exit:
		checkCountedRoutes(ht, desired, overlay)
	}
	if mode.fallback {
		mode.own = thrown(desired)
	}
	tables := maps.Clone(host.tables)
	mainRoutes := slices.Clone(tables[schema.TableMain])
	for _, link := range mode.links() {
		for _, prefix := range link.Prefixes {
			if link.Name != Loopback {
				mainRoutes = append(mainRoutes, fibRoute{destination: prefix.Masked(), device: link.Name})
			}
		}
		for _, peer := range link.Peers {
			mainRoutes = append(mainRoutes, fibRoute{destination: peer, device: link.Name})
		}
	}
	tables[schema.TableMain] = mainRoutes
	for _, route := range desired {
		tables[DefaultTable] = append(tables[DefaultTable], fibRoute{
			destination: route.Destination, source: route.Source, metric: route.Metric,
			device: map[bool]string{false: tunDevice, true: ""}[route.Throw || route.Unreachable],
			throw:  route.Throw, unreachable: route.Unreachable, prefsrc: route.Prefsrc,
		})
	}
	host.tables = tables
	kernel := fib{rules: slices.Concat(host.rules, derivedRules(DefaultTable, overlay, reconciler.ownPrefixes(snapshot), mode)), tables: tables}
	slices.SortStableFunc(kernel.rules, func(a, b Rule) int { return cmp.Compare(a.Priority, b.Priority) })
	return interpreted{routes: routes, ordinary: ordinary, rt: rt, capture: capture, exit: exit, own: own, sources: sources, assigned: assigned, host: host, kernel: kernel, desired: desired, mode: mode,
		selection: d, pathUp: pathUp}
}

// leftOut is a learned ::/0 whose source, longer than ::/0, holds the
// unspecified address but not every IPv6 address of assigned, the tun's, or
// where it holds none
func leftOut(entry sadr.Route[*netstack.Peer], assigned []netip.Prefix) bool {
	if entry.Destination.Bits() != 0 || entry.Source.Bits() <= 0 || !entry.Source.Contains(netip.IPv6Unspecified()) {
		return false
	}
	inside, outside := 0, 0
	for _, address := range assigned {
		switch {
		case address.Addr().Is4() || address.Addr().IsLinkLocalUnicast():
		case entry.Source.Contains(address.Addr()):
			inside++
		default:
			outside++
		}
	}
	return inside == 0 || outside > 0
}

// links is every link of v's network, both families'
func (v exitView) links() []Link {
	return slices.Concat(v.network.IPv4.Links, v.network.IPv6.Links)
}

// unspecifiedSpace and unspecifiedSpace6 are where a route holding the
// unspecified address counts as a default at any length while 5420 suppresses
// by length alone, a space no host is numbered from though linux routes a
// packet to it, which packets leaves out
var (
	unspecifiedSpace  = netip.MustParsePrefix("0.0.0.0/8")
	unspecifiedSpace6 = netip.MustParsePrefix("::/16")
)

// packets draws lookups of either family: from a prefix of a Local or an
// Assigned entry, from the uplink's address or from anywhere near the drawn
// prefixes, to an entry of ranet3's table, a prefix of the overlay or anywhere
// near the drawn prefixes but an address of the host's own, which lookedUp
// leaves out, unmarked, under ranet3's mark or under kube-proxy's 0x4000,
// which shares bits with it, as the host's own lookup or arriving on a link,
// forwarded or not. A source is also drawn from an address of a link outside
// the mesh or its network. It adds an unmarked lookup from the uplink's
// address into each prefix of the overlay, and one from each prefix of a
// Local or an Assigned entry to each entry that counts as a default, the
// lookups whose way past 5430 an exit's inputs and an advertised LAN decide,
// which the draws seldom pair, and the same from each link's address and its
// network, the host's own and arriving on the link, which mode 2 decides. It
// adds a lookup from and into each own prefix the mirror throws under
// fallback = "none", the host's own and arriving on each link forward names,
// which 5445 decides. Where an exit's own flows take the mode it adds each of
// these once more as a flow of a protocol with its ports, from its source or
// from none yet.
func (h interpreted) packets(ht *hegel.T) []fibPacket {
	var out []fibPacket
	inputs := []string{"", "", "eth0", "br-1a", "eth1", "ppp0", "docker0", "dummy0"}
	for range hegel.Draw(ht, hegel.Integers(1, 24)) {
		v6 := hegel.Draw(ht, hegel.Booleans())
		// inside an entry of ranet3's table or a prefix of the overlay half the time, which near prefixes alone seldom reach
		var entries []netip.Prefix
		for _, entry := range h.routes.Snapshot() {
			if entry.Destination.Addr().Is6() == v6 && entry.Value != netstack.Assigned {
				entries = append(entries, entry.Destination)
			}
		}
		for _, prefix := range h.rt.Overlay {
			if prefix.Addr().Is6() == v6 {
				entries = append(entries, prefix.Masked())
			}
		}
		within := hegel.Draw(ht, nearPrefixes(v6))
		if len(entries) > 0 && hegel.Draw(ht, hegel.Booleans()) {
			within = hegel.Draw(ht, hegel.SampledFrom(entries))
		}
		p := fibPacket{
			destination: addressIn(ht, within),
			mark:        hegel.Draw(ht, hegel.SampledFrom([]uint32{0, 0, schema.UnderlayMark, 0x4000})),
			iif:         hegel.Draw(ht, hegel.SampledFrom(inputs)),
		}
		sources := slices.DeleteFunc(slices.Clone(h.sources), func(prefix netip.Prefix) bool { return prefix.Addr().Is6() != v6 })
		var links []netip.Prefix
		for _, link := range h.mode.links() {
			links = append(links, slices.DeleteFunc(slices.Concat(link.Prefixes, link.Peers), func(prefix netip.Prefix) bool { return prefix.Addr().Is6() != v6 })...)
		}
		switch choice := hegel.Draw(ht, hegel.Integers(0, 4)); {
		case choice <= 1 && len(sources) > 0:
			p.source = addressIn(ht, hegel.Draw(ht, hegel.SampledFrom(sources)))
		case choice == 2 && len(links) > 0:
			link := hegel.Draw(ht, hegel.SampledFrom(links))
			p.source = link.Addr()
			if hegel.Draw(ht, hegel.Booleans()) {
				p.source = addressIn(ht, link.Masked())
			}
		case choice <= 3:
			p.source = uplink[v6]
		default:
			p.source = addressIn(ht, hegel.Draw(ht, nearPrefixes(v6)))
		}
		if h.lookedUp(p) {
			out = append(out, p)
		}
	}
	for _, prefix := range h.rt.Overlay {
		if p := (fibPacket{source: uplink[prefix.Addr().Is6()], destination: addressIn(ht, prefix.Masked())}); h.lookedUp(p) {
			out = append(out, p)
		}
	}
	for _, source := range h.sources {
		for _, entry := range h.routes.Snapshot() {
			if entry.Destination.Addr().Is6() == source.Addr().Is6() && schema.CapturesTheMachine(entry.Destination, h.rt.Overlay) {
				if p := (fibPacket{source: addressIn(ht, source), destination: addressIn(ht, entry.Destination)}); h.lookedUp(p) {
					out = append(out, p)
				}
			}
		}
	}
	for _, own := range h.mode.own {
		for _, iif := range append([]string{""}, h.mode.forwarded...) {
			if p := (fibPacket{source: addressIn(ht, own), destination: addressIn(ht, own), iif: iif}); h.lookedUp(p) {
				out = append(out, p)
			}
		}
	}
	for _, link := range h.mode.links() {
		for _, prefix := range slices.Concat(link.Prefixes, link.Peers) {
			for _, entry := range h.routes.Snapshot() {
				if entry.Destination.Addr().Is6() != prefix.Addr().Is6() || !schema.CapturesTheMachine(entry.Destination, h.rt.Overlay) {
					continue
				}
				for _, p := range []fibPacket{
					{source: prefix.Addr(), destination: addressIn(ht, entry.Destination)},
					{source: addressIn(ht, prefix.Masked()), destination: addressIn(ht, entry.Destination)},
					{source: addressIn(ht, prefix.Masked()), destination: addressIn(ht, entry.Destination), iif: link.Name},
				} {
					if h.lookedUp(p) {
						out = append(out, p)
					}
				}
			}
		}
	}
	if !h.mode.ownFlows() {
		return out
	}
	var flows []fibPacket
	for _, proto := range []uint8{protocolTCP, protocolUDP, 1} {
		for _, sport := range []uint16{0, 22, portBGP, 1024, 40000, 61000, 65535} {
			for _, dport := range []uint16{443, portBGP} {
				flows = append(flows, fibPacket{proto: proto, sport: sport, dport: dport})
			}
		}
	}
	for _, p := range slices.Clone(out) {
		// twice as many as there are flows, the second half of them with no source yet
		at := hegel.Draw(ht, hegel.Integers(0, 2*len(flows)-1))
		p.proto, p.sport, p.dport = flows[at/2].proto, flows[at/2].sport, flows[at/2].dport
		if at%2 == 1 {
			p.source = netip.IPv4Unspecified()
			if p.destination.Is6() {
				p.source = netip.IPv6Unspecified()
			}
		}
		out = append(out, p)
	}
	return out
}

// lookedUp reports a packet whose way routing.md's tables write out: no
// address of a class, to which ranet3's data path forwards nothing, no
// unspecified space, where 5420 answers a route that counts by its length, and
// no address of the host's own, its uplink's, a link's or one cap.table
// assigns, which the host's local table answers and the model holds no local
// table for
func (h interpreted) lookedUp(p fibPacket) bool {
	return classOf(p.destination) == "" && !unspecifiedSpace.Contains(p.destination) && !unspecifiedSpace6.Contains(p.destination) &&
		p.destination != uplink[p.destination.Is6()] &&
		!slices.ContainsFunc(h.assigned, func(address netip.Prefix) bool { return address.Contains(p.destination) }) &&
		!slices.ContainsFunc(h.mode.links(), func(link Link) bool {
			return slices.ContainsFunc(link.Prefixes, func(prefix netip.Prefix) bool { return prefix.Addr() == p.destination })
		})
}

// inOverlay reports address inside a prefix of the overlay
func (h interpreted) inOverlay(address netip.Addr) bool {
	return slices.ContainsFunc(h.rt.Overlay, func(prefix schema.Prefix) bool { return prefix.Contains(address) })
}

// modeTwo reports p of a family mode 2 adds a leaf's rules to, one the tun holds
// an overlay address of
func (h interpreted) modeTwo(p fibPacket) bool {
	return h.mode.on && !h.mode.ownFlows() && !slices.Contains(h.mode.unaddressed, familyOf(p.destination))
}

// ownSend reports p a new flow of an exit's own, which alone its mode takes: a
// lookup of the host's own for UDP from the ports of new flows, and for TCP that
// 5429 does not send past, which is no BGP and has no port yet or one of those,
// 65535 among them. A family has it while the tun holds an overlay address of it
// and one of this node's own prefixes lies in the overlay.
func (h interpreted) ownSend(p fibPacket, landing uint32) bool {
	if !h.mode.ownFlows() || h.mode.ports == (Ports{}) || slices.Contains(h.mode.unaddressed, familyOf(p.destination)) ||
		p.input() != linuxLoopback || !slices.ContainsFunc(h.own, func(prefix netip.Prefix) bool {
		return familyOf(prefix.Addr()) == familyOf(p.destination) && schema.InsideOverlay(prefix, h.rt.Overlay)
	}) {
		return false
	}
	switch p.proto {
	case protocolTCP:
		return landing > priorityHostPastMesh || p.dport != portBGP && (p.sport == 0 || p.sport == 65535 || inPorts(h.mode.ports, p.sport))
	case protocolUDP:
		return inPorts(h.mode.ports, p.sport)
	}
	return false
}

// ownInside reports source inside one of this node's own prefixes of the overlay
func (h interpreted) ownInside(source netip.Addr) bool {
	return slices.ContainsFunc(h.own, func(prefix netip.Prefix) bool {
		return prefix.Contains(source) && schema.InsideOverlay(prefix, h.rt.Overlay)
	})
}

// uplinkSource reports p the host's own lookup in mode 2 from an address of a
// link outside the mesh that neither the overlay nor an own prefix holds, which
// 5405 takes
func (h interpreted) uplinkSource(p fibPacket) bool {
	return h.modeTwo(p) && p.input() == linuxLoopback && !h.inOverlay(p.source) && !h.owns(p, 0) && slices.ContainsFunc(h.mode.links(), func(link Link) bool {
		return slices.ContainsFunc(link.Prefixes, func(prefix netip.Prefix) bool { return prefix.Addr() == p.source })
	})
}

// linkSource reports p the host's own lookup in mode 2 from a connected
// network shorter than a host prefix or a point-to-point far end of a link
// forward leaves out that shares no address with the overlay or an own prefix,
// which 5435 takes
func (h interpreted) linkSource(p fibPacket) bool {
	if !h.modeTwo(p) || p.input() != linuxLoopback {
		return false
	}
	taken := slices.Clone(h.own)
	for _, prefix := range h.rt.Overlay {
		taken = append(taken, prefix.Prefix)
	}
	for _, link := range h.mode.links() {
		if slices.Contains(h.mode.forwarded, link.Name) {
			continue
		}
		var networks []netip.Prefix
		for _, prefix := range link.Prefixes {
			if prefix.Bits() < prefix.Addr().BitLen() {
				networks = append(networks, prefix.Masked())
			}
		}
		for _, network := range append(networks, link.Peers...) {
			// a network and a taken prefix share an address exactly where one holds the other's first
			shares := slices.ContainsFunc(taken, func(o netip.Prefix) bool { return o.Contains(network.Addr()) || network.Contains(o.Masked().Addr()) })
			if network.Contains(p.source) && !shares {
				return true
			}
		}
	}
	return false
}

// caughtAll reports p a lookup 5440 takes: in mode 2 the host's own or one
// arriving on a link forward expands to, and of an exit's own flows one with no
// source yet. An IPv6 one with a source comes there only past 5435.
func (h interpreted) caughtAll(p fibPacket, landing uint32) bool {
	if h.ownSend(p, landing) {
		return p.source.IsUnspecified() || p.source.Is6() && landing > priorityLinkSource
	}
	return h.modeTwo(p) && (p.input() == linuxLoopback || slices.Contains(h.mode.forwarded, p.iif))
}

// pastOwn is where p goes past 5430: from main at 5435, from the mirror at
// 5440 where it holds a route for p, under fallback = "none" from main at 5445
// to an own prefix the mirror throws and unreachable at 5450 for the host's
// own and a forwarded link's, in either family, and otherwise by another
// program's rules past ranet3's
func (h interpreted) pastOwn(p fibPacket, landing, past uint32) string {
	if landing <= priorityLinkSource && h.linkSource(p) {
		if route, ok := lookup(h.host.tables[schema.TableMain], p); ok {
			return route.device
		}
	}
	if landing <= priorityCatchAll && h.caughtAll(p, landing) {
		if route, ok := lookup(h.kernel.tables[DefaultTable], p); ok && !route.throw {
			return answer(route)
		}
	}
	if h.mode.on && h.mode.fallback {
		thrown := slices.ContainsFunc(h.mode.own, func(prefix netip.Prefix) bool { return prefix.Contains(p.destination) })
		if route, ok := lookup(h.host.tables[schema.TableMain], p); ok && thrown && landing <= priorityOwnPastMesh {
			return route.device
		}
		if landing <= priorityRefused && (p.input() == linuxLoopback || slices.Contains(h.mode.forwarded, p.iif)) {
			return "unreachable"
		}
	}
	return h.others(p, past, math.MaxUint32)
}

// owns reports a lookup 5430 takes, one from a source inside one of this node's
// own prefixes, and of an exit's own flows from one in the overlay
func (h interpreted) owns(p fibPacket, landing uint32) bool {
	if p.source == netip.IPv6Unspecified() {
		return false
	}
	if h.mode.ownFlows() {
		return h.ownSend(p, landing) && h.ownInside(p.source)
	}
	return slices.ContainsFunc(h.own, func(prefix netip.Prefix) bool { return prefix.Contains(p.source) })
}

// others is where the rules of another program at priorities from lo up to hi
// send p, its goto left to landing
func (h interpreted) others(p fibPacket, lo, hi uint32) string {
	return h.host.only(func(rule Rule) bool { return rule.action != actionGoto && rule.Priority >= lo && rule.Priority < hi }).walk(p)
}

// landing is the priority another program's goto ahead of ranet3's rules
// lands p on, or zero where no goto takes p, or where its target holds no rule
// of p's family and the kernel passes it over
func (h interpreted) landing(p fibPacket) uint32 {
	for _, rule := range h.host.rules {
		if rule.action != actionGoto || rule.Priority >= priorityUnderlayPastOverlay || !matches(rule, p) {
			continue
		}
		if slices.ContainsFunc(h.kernel.rules, func(r Rule) bool { return r.Family == rule.Family && r.Priority == rule.target }) {
			return rule.target
		}
	}
	return 0
}

// overlayOf is the length of the longest overlay prefix holding destination,
// each of which gets a hold, or -1 where none does
func (h interpreted) overlayOf(destination netip.Addr) int {
	held := -1
	for _, prefix := range h.rt.Overlay {
		if prefix.Contains(destination) {
			held = max(held, prefix.Bits())
		}
	}
	return held
}

// answer is where a route of the mirror ends a lookup
func answer(route fibRoute) string {
	if route.unreachable {
		return "unreachable"
	}
	return route.device
}

// expected is where routing.md's tables of the routes and the policy rules the
// reconciler installs send p, written out rather than walked: at 5110 an
// overlay destination from ranet3's own lookup, since each overlay prefix gets
// a hold, every other overlay destination from the mirror's longest match, and a destination outside the
// overlay from ranet3's own lookup, as "Where a lookup ends on Linux" gives it.
// Mode 2, in a family the tun holds an overlay address of, sends the host's own
// lookup from a link's address to main ahead of 5410, and past 5430 one from a
// network forward leaves out to main, and the host's own and a forwarded
// link's to the mirror. Under fallback = "none", in either family, a lookup
// left goes to main for an own prefix the mirror throws, and the host's own and
// a forwarded link's are unreachable otherwise. On an exit under "uplink" 5430
// and 5440 take its own new flows alone (ownSend).
func (h interpreted) expected(p fibPacket) string {
	if before := h.others(p, 0, priorityUnderlayPastOverlay); before != "none" {
		return before
	}
	landing := h.landing(p)
	reaches := func(priority uint32) bool { return priority >= landing }
	marked := p.mark == schema.UnderlayMark
	_, verdict, match := h.ordinary.Resolve(p.source, p.destination)
	held := h.overlayOf(p.destination)
	inside := held >= 0
	mirror := h.kernel.tables[DefaultTable]
	// 5100's goto takes a marked lookup past 5110, and so does another program's goto landing past it
	if inside && reaches(priorityOverlay) && !(marked && reaches(priorityUnderlayPastOverlay)) {
		// the overlay's hold outranks an entry wider than the overlay prefix
		if verdict == netstack.RoutePeer && !match.Counted && match.Bits >= held {
			return tunDevice
		}
		return "unreachable"
	}
	if between := h.others(p, max(landing, priorityUnderlayPastOverlay), priorityUnderlayPastMesh); between != "none" {
		return between
	}
	past := max(landing, ownProtocolEnd+1)
	if marked && reaches(priorityUnderlayPastMesh) {
		return h.others(p, past, math.MaxUint32)
	}
	if reaches(priorityUplinkSource) && h.uplinkSource(p) {
		if route, ok := lookup(h.host.tables[schema.TableMain], p); ok {
			return route.device
		}
	}
	if route, ok := lookup(h.host.tables[schema.TableMain], p); ok && (route.destination.Bits() > 0 || route.unreachable) && reaches(priorityMain) {
		return answer(route)
	}
	mesh, own := reaches(priorityMesh), reaches(priorityOwn) && h.owns(p, landing)
	if inside {
		// past 5110 an overlay destination meets the mirror at 5420 and 5430 as any other does, the overlay's hold among its routes
		suppress := schema.MinSubnetBits4 - 1
		if p.destination.Is6() {
			suppress = schema.MinSubnetBits6 - 1
		}
		if route, ok := lookup(mirror, p); ok && !route.throw && (mesh && (route.unreachable || route.destination.Bits() > suppress) || own) {
			return answer(route)
		}
		return h.pastOwn(p, landing, past)
	}
	installed := h.capture && !h.exit && !h.selection.hasPath() && !h.selection.declines()
	switch {
	case verdict == netstack.RoutePeer && (mesh && !match.Counted || own && (!match.Counted || installed)):
		return tunDevice
	case verdict == netstack.RouteHeld && !match.Counted && (mesh || own):
		return "unreachable"
	case verdict == netstack.RouteHeld && own && installed:
		if _, under, _ := h.withoutCountedHolds().Resolve(p.source, p.destination); under == netstack.RoutePeer {
			return tunDevice
		}
	case own && h.pathUp && (verdict == netstack.RouteNone || match.Counted):
		// 5430 meets the steered default of p's family where the table holds no route but one that counts
		return tunDevice
	}
	// 5440 meets the steered default through the mirror in pastOwn
	return h.pastOwn(p, landing, past)
}

// withoutCountedHolds is ranet3's table less every hold that counts as a default, as the mirror leaves them out
func (h interpreted) withoutCountedHolds() *netstack.RouteTable {
	out := netstack.NewRouteTable()
	out.SetOverlay(h.rt.Overlay)
	for _, entry := range h.ordinary.Snapshot() {
		if entry.Value == netstack.Unreachable && schema.CapturesTheMachine(entry.Destination, h.rt.Overlay) {
			continue
		}
		out.Set(entry.Source, entry.Destination, entry.Value)
	}
	return out
}

// Linux's rule walk over the derived rules, routing.md's "Policy rules on
// Linux", and the mirror's table,
// beside a host's own tables, another program's lookups ahead of, between and
// past ranet3's blocks and its goto ahead of them, sends every packet lookedUp
// keeps where routing.md's tables say, on an exit by each of its inputs and on
// a node that is none, in mode off, in mode 2 and in mode 3 under each
// fallback, the last two with the tun holding an overlay address of each family
// and holding none of either in turn, mode 3's mirror holding no route that
// counts but the two steered defaults while its path is up. 5430 holds no
// selector a different one of its selectors holds for the same flow, and still
// takes a lookup from every source some own prefix holds, nested own prefixes
// among them.
func TestRuleWalkSendsEveryPacketWhereTheRulesSay(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		build := drawInterpreted(t, ht)
		packets := build(nil).packets(ht)
		for _, unaddressed := range [][]Family{nil, {FamilyIPv4}, {FamilyIPv6}} {
			h := build(unaddressed)
			for _, rule := range h.kernel.rules {
				if rule.Priority != priorityOwn {
					continue
				}
				if slices.ContainsFunc(h.kernel.rules, func(o Rule) bool {
					return o.Priority == priorityOwn && o != rule && o.Family == rule.Family && o.flow == rule.flow && holds(o.From.Prefix, rule.From.Prefix)
				}) {
					ht.Fatalf("5430 selects %s, which another of its selectors holds, from own prefixes %v", rule.From, h.own)
				}
			}
			for _, p := range packets {
				if got, want := h.kernel.walk(p), h.expected(p); got != want {
					ht.Fatalf("%s went to %s, want %s\nranet3's table:\n%s\nexit %v, capture allowed %v, own %v, mode 2 %v forwarding %v over %v, unaddressed %v, mode 3 %v with the path up %v\nthe mirror:\n%v\nthe rules:\n%s",
						p, got, want, strings.Join(h.routes.Debug(), "\n"), h.exit, h.capture, h.own, h.mode.on, h.mode.forwarded, h.mode.links(), h.mode.unaddressed, h.selection.hasPath(), h.pathUp, h.desired, rulesText(h.kernel.rules))
				}
			}
		}
	})
}

func TestRuleWalkUsesOnlyTheSelectedDefaults(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		spelling := fallbackSpellings[hegel.Draw(ht, pbt.Spanning(0, len(fallbackSpellings)-1))]
		local := []mirrorEntry{at(netstack.Local, "192.0.2.0/26"), at(netstack.Local, "203.0.113.192/27"), at(netstack.Local, "2001:db8:c::/48")}
		root := prefix("0.0.0.0/0")
		learnedRoot := []mirrorEntry{{destination: root, value: learned}, at(netstack.Unreachable, "0.0.0.0/1"), at(netstack.Unreachable, "128.0.0.0/1")}
		first := mirrorEntry{destination: netip.PrefixFrom(reloadSID, 128), value: learned}
		last := mirrorEntry{source: netip.PrefixFrom(interpretedSource, 128), destination: netip.PrefixFrom(interpretedSID, 128), value: learned}
		wrong := last
		wrong.source = netip.PrefixFrom(reloadSource, 128)
		broader := mirrorEntry{destination: netip.PrefixFrom(interpretedSID, 48).Masked(), value: learned}
		splits := []mirrorEntry{learnedAt("0.0.0.0/1"), learnedAt("128.0.0.0/1"), {source: shapeS, destination: prefix("::/0"), value: learned}}
		for _, unaddressed := range [][]Family{nil, {FamilyIPv4}, {FamilyIPv6}} {
			mode := namedForwarding
			mode.unaddressed = unaddressed
			build := func(d exitDraw, capture bool, entries []mirrorEntry) interpreted {
				return interpretExit(t, ht, namedOverlay, slices.Concat(local, entries), nil, false, capture, plainHost(false), mode, d)
			}
			for _, state := range []int{sampleOff, sampleNone, sampleAuto, sampleHeld} {
				d := exitDraw{state: state, fallback: spelling, change: 1}
				h := build(d, true, learnedRoot)
				learns := state == sampleOff || state == sampleAuto
				if learns {
					checkCountedRoutes(ht, h.desired, namedOverlay, root)
				} else {
					checkCountedRoutes(ht, h.desired, namedOverlay)
				}
				h.checkOwnDefault(ht, learns)
				build(d, true, nil).checkExitMiss(ht)
			}
			d := exitDraw{state: sampleList, fallback: spelling, change: 1, source: interpretedSource, sids: []netip.Addr{reloadSID, interpretedSID}}
			for _, test := range []struct {
				entries []mirrorEntry
				capture bool
				up      bool
			}{
				{[]mirrorEntry{first, last}, true, true},
				{append(slices.Clone(splits), first, last), true, true},
				{[]mirrorEntry{first, broader}, true, false},
				{[]mirrorEntry{first}, true, false},
				{[]mirrorEntry{first, wrong}, true, false},
				{append(slices.Clone(splits), first), true, false},
				{[]mirrorEntry{first, last}, false, false},
			} {
				h := build(d, test.capture, test.entries)
				if h.pathUp != test.up {
					ht.Fatalf("path from %s along %v is up %v, want %v with capture %v over %v", d.source, d.sids, h.pathUp, test.up, test.capture, test.entries)
				}
				h.checkOwnDefault(ht, test.up)
				if !test.up {
					h.checkExitMiss(ht)
				}
			}
		}
	})
}

func (h interpreted) checkOwnDefault(ht *hegel.T, carries bool) {
	p := from("192.0.2.5", "198.18.0.9")
	p.iif = "eth1"
	want, end := "none", "eth0"
	if carries {
		want, end = tunDevice, tunDevice
	}
	if got := h.kernel.only(func(r Rule) bool { return r.Priority == priorityOwn }).walk(p); got != want {
		ht.Fatalf("5430 sent %s to %s, want %s for %+v", p, got, want, h.selection)
	}
	if got, model := h.kernel.walk(p), h.expected(p); got != end || model != end {
		ht.Fatalf("own source %s went to %s, model %s, want %s for %+v", p, got, model, end, h.selection)
	}
}

func (h interpreted) checkExitMiss(ht *hegel.T) {
	want := "eth0"
	if h.selection.protects() {
		want = "unreachable"
	}
	for _, iif := range []string{"", "br-1a"} {
		for _, p := range []fibPacket{from("0.0.0.0", "198.18.0.9"), from("::", "2001:db8:d::1")} {
			p.iif = iif
			if got, model := h.kernel.walk(p), h.expected(p); got != want || model != want {
				ht.Fatalf("miss %s went to %s, model %s, want %s for %+v", p, got, model, want, h.selection)
			}
			if h.selection.protects() && h.kernel.only(func(r Rule) bool { return r.Priority == priorityRefused }).walk(p) != "unreachable" {
				ht.Fatalf("5450 did not refuse %s for %+v", p, h.selection)
			}
		}
		for _, p := range []fibPacket{from("0.0.0.0", "203.0.113.200"), from("::", "2001:db8:c::1")} {
			p.iif = iif
			if got, model := h.kernel.walk(p), h.expected(p); got != "eth0" || model != "eth0" {
				ht.Fatalf("thrown prefix %s went to %s, model %s, want main for %+v", p, got, model, h.selection)
			}
			if h.selection.protects() && h.kernel.only(func(r Rule) bool { return r.Priority == priorityOwnPastMesh }).walk(p) != "eth0" {
				ht.Fatalf("5445 did not send %s to main for %+v", p, h.selection)
			}
		}
	}
}

// sourcingKernel is the fake holding routes as linux's table does: one route a
// key whatever its preferred source, which it refuses where the link does not
// hold the address or took it since the last listing, as linux refuses a
// tentative one, drops where the address leaves, and rewrites in place
type sourcingKernel struct {
	*fakeKernel
	fresh    map[netip.Addr]bool
	replaced int
	// vanishes has a route leave ahead of its replace, as another program takes it
	vanishes bool
}

// errInvalidSource is linux's answer to a preferred source it cannot use
var errInvalidSource = errors.New("invalid source address")

func (k *sourcingKernel) AddAddr(address netip.Prefix) error {
	if err := k.fakeKernel.AddAddr(address); err != nil {
		return err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.fresh == nil {
		k.fresh = map[netip.Addr]bool{}
	}
	k.fresh[address.Addr()] = true
	return nil
}

// Addrs is the listing. An address assigned before one that answers is no longer tentative after it, and one that fails
// leaves the address tentative.
func (k *sourcingKernel) Addrs() ([]netip.Prefix, error) {
	held, err := k.fakeKernel.Addrs()
	if err == nil {
		k.mu.Lock()
		clear(k.fresh)
		k.mu.Unlock()
	}
	return held, err
}

// DelAddr takes address off the link and off every route that prefers it, as linux does
func (k *sourcingKernel) DelAddr(address netip.Prefix) error {
	if err := k.fakeKernel.DelAddr(address); err != nil {
		return err
	}
	k.unprefer(address.Addr())
	return nil
}

// usable reports an address a route may prefer, called with mu held
func (k *sourcingKernel) usable(address netip.Addr) bool {
	for held := range k.addrs {
		if held.Addr() == address {
			return !k.fresh[address]
		}
	}
	return !address.IsValid()
}

// atKey is the route held at route's key, whatever its preferred source,
// called with mu held
func (k *sourcingKernel) atKey(route Route) (Route, bool) {
	for held := range k.routes {
		key := held
		key.Prefsrc = route.Prefsrc
		if key == route {
			return held, true
		}
	}
	return Route{}, false
}

func (k *sourcingKernel) AddRoute(route Route) error {
	k.mu.Lock()
	usable := k.usable(route.Prefsrc)
	_, taken := k.atKey(route)
	k.mu.Unlock()
	if !usable {
		return errInvalidSource
	}
	if taken {
		return errRouteSkipped
	}
	return k.fakeKernel.AddRoute(route)
}

func (k *sourcingKernel) replaceRoute(route Route) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := k.failAdd[route]; err != nil {
		return err
	}
	if !k.usable(route.Prefsrc) {
		return errInvalidSource
	}
	held, ok := k.atKey(route)
	delete(k.routes, held)
	if !ok || k.vanishes {
		return syscall.ENOENT
	}
	k.routes[route] = true
	k.replaced++
	return nil
}

// leave takes address off the link as another writer does, and off every route
// that prefers it
func (k *sourcingKernel) leave(address netip.Prefix) {
	k.byHand(address, false)
	k.unprefer(address.Addr())
}

// unprefer clears address from every route that prefers it
func (k *sourcingKernel) unprefer(address netip.Addr) {
	k.mu.Lock()
	defer k.mu.Unlock()
	for held := range k.routes {
		if held.Prefsrc == address {
			delete(k.routes, held)
			held.Prefsrc = netip.Addr{}
			k.routes[held] = true
		}
	}
}

// unsourcedWay is where a send of the host's own ends and the source it carries
type unsourcedWay struct {
	device string
	source netip.Addr
}

// unsourced is each way the kernel may send a datagram to destination from a
// socket bound to no address (ip6_dst_lookup_tail). It looks destination up
// from the unspecified address, and where that ends on a link it keeps the
// route and gives the datagram the route's preferred source, or else an address
// of the link. Where the lookup fails it takes an address of any link and looks
// up again from it.
func (h interpreted) unsourced(destination netip.Addr) []unsourcedWay {
	device, route := h.kernel.walkRoute(fibPacket{source: netip.IPv6Unspecified(), destination: destination})
	failed := device == "unreachable" || device == "none"
	if !failed && route.prefsrc.IsValid() {
		return []unsourcedWay{{device, route.prefsrc}}
	}
	on := map[string][]netip.Addr{}
	for _, address := range h.assigned {
		if address.Addr().Is6() {
			on[tunDevice] = append(on[tunDevice], address.Addr())
		}
	}
	for _, link := range h.mode.network.IPv6.Links {
		for _, prefix := range link.Prefixes {
			on[link.Name] = append(on[link.Name], prefix.Addr())
		}
	}
	candidates := on[device]
	if failed || len(candidates) == 0 {
		candidates = slices.Concat(slices.Collect(maps.Values(on))...)
	}
	var out []unsourcedWay
	for _, source := range candidates {
		if failed {
			out = append(out, unsourcedWay{h.kernel.walk(fibPacket{source: source, destination: destination}), source})
		} else {
			out = append(out, unsourcedWay{device, source})
		}
	}
	return out
}

// sourcedShapes are the learned IPv6 routes that count drawn below: from
// shapeS, which owned addresses may lie in, from shapeOther, which none does,
// and from shapeInside, inside shapeS. shapeOutside, where an owned address
// outside shapeS may lie, sorts below it.
var (
	shapeS        = prefix("3fff:100::/40")
	shapeOther    = prefix("3fff:500::/40")
	shapeInside   = prefix("3fff:100:ff::/48")
	shapeOutside  = prefix("3fff:80::/40")
	exitOther     = &netstack.Peer{ID: "example/other"}
	bothHalves    = []string{"::/1", "8000::/1"}
	sourcedShapes = map[string][]mirrorEntry{
		"::/0 from S":                   shapesAt([]string{"::/0"}, shapeS),
		"::/0 from S and another":       shapesAt([]string{"::/0"}, shapeS, shapeOther),
		"the halves from S and another": shapesAt(bothHalves, shapeS, shapeOther),
		"2000::/3 from S and another":   shapesAt([]string{"2000::/3"}, shapeS, shapeOther),
		"the halves from S and inside":  shapesAt(bothHalves, shapeS, shapeInside),
	}
)

// shapesAt is a learned entry at each destination from each source, the first
// source's to learned and the rest's to exitOther
func shapesAt(destinations []string, sources ...netip.Prefix) []mirrorEntry {
	var out []mirrorEntry
	for _, destination := range destinations {
		for i, source := range sources {
			out = append(out, mirrorEntry{source: source, destination: prefix(destination), value: []*netstack.Peer{learned, exitOther}[min(i, 1)]})
		}
	}
	return out
}

// A datagram of the host's own from a socket bound to no address enters the tun
// only from an address cap.table assigns that the mesh's table routes to a peer
// through a route that counts, and only while capture is allowed. In mode 2 it
// does enter wherever such an address exists and ::/0 stands with no source or
// from a source holding an address of cap.table's. Past a split default by
// source alone it may enter under fallback = "none", where the kill switch
// refuses the first lookup and Linux asks again from the source it then picks.
// Each case holds one of sourcedShapes, now and then beside ::/0 from S and
// beside one with no source, and one to three owned addresses inside S, outside
// it or inside a source inside it. A destination on a link's network is left to
// main's route for it and skipped.
func TestSendWithNoSourceGoesWhereTheMeshRoutesIt(t *testing.T) {
	names := slices.Sorted(maps.Keys(sourcedShapes))
	pbt.Check(t, func(ht *hegel.T) {
		overlay := hegel.Draw(ht, overlays())
		entries := slices.Clone(sourcedShapes[hegel.Draw(ht, hegel.SampledFrom(names))])
		rootFromS := mirrorEntry{source: shapeS, destination: prefix("::/0"), value: learned}
		if !slices.Contains(entries, rootFromS) && hegel.Draw(ht, hegel.Booleans()) {
			entries = append(entries, rootFromS)
		}
		if hegel.Draw(ht, hegel.Booleans()) {
			entries = append(entries, learnedAt("::/0"))
		}
		for range hegel.Draw(ht, hegel.Integers(1, 3)) {
			address := addressIn(ht, hegel.Draw(ht, hegel.SampledFrom([]netip.Prefix{shapeS, shapeOutside, shapeInside})))
			entries = append(entries, mirrorEntry{destination: netip.PrefixFrom(address, address.BitLen()), value: netstack.Assigned})
		}
		mode := drawExitLinks(ht, overlay)
		capture := hegel.Draw(ht, hegel.WeightedBooleans(0.75))
		var destinations []netip.Prefix
		for _, entry := range entries {
			if entry.value != netstack.Assigned && !slices.Contains(destinations, entry.destination) {
				destinations = append(destinations, entry.destination)
			}
		}
		var probes []netip.Addr
		for _, within := range destinations {
			probes = append(probes, addressIn(ht, within))
		}
		d := exitDraw{state: sampleAuto, change: 1}
		for _, spelling := range fallbackSpellings {
			d.fallback = spelling
			h := interpretExit(t, ht, overlay, entries, nil, false, capture, plainHost(false), mode, d)
			rooted := slices.ContainsFunc(entries, func(entry mirrorEntry) bool {
				return entry.value != netstack.Assigned && entry.destination == prefix("::/0") && (!entry.source.IsValid() ||
					slices.ContainsFunc(h.assigned, func(address netip.Prefix) bool { return entry.source.Contains(address.Addr()) }))
			})
			for _, destination := range probes {
				if h.inOverlay(destination) || !h.lookedUp(fibPacket{destination: destination}) || slices.ContainsFunc(h.mode.network.IPv6.Links, func(link Link) bool {
					return slices.ContainsFunc(slices.Concat(link.Prefixes, link.Peers), func(network netip.Prefix) bool { return network.Masked().Contains(destination) })
				}) {
					continue
				}
				h.checkUnsourced(ht, destination, rooted)
			}
		}
	})
}

func (h interpreted) checkUnsourced(ht *hegel.T, destination netip.Addr, rooted bool) {
	var routed []netip.Addr
	for _, address := range h.assigned {
		if _, verdict, match := h.routes.Resolve(address.Addr(), destination); address.Addr().Is6() && verdict == netstack.RoutePeer && match.Counted {
			routed = append(routed, address.Addr())
		}
	}
	carried := h.capture && len(routed) > 0 && rooted
	first := h.kernel.walk(fibPacket{source: netip.IPv6Unspecified(), destination: destination})
	retry := h.selection.protects() && (first == "unreachable" || first == "none")
	ways := h.unsourced(destination)
	if len(ways) == 0 {
		ht.Fatalf("no source candidates for %s", destination)
	}
	for _, way := range ways {
		into := way.device == tunDevice
		if !into && carried || into && (!h.capture || !slices.Contains(routed, way.source)) || into && !carried && !retry {
			ht.Fatalf("a send with no source to %s goes to %s from %s, the mesh routing it from %v, capture allowed %v, fallback %q, first lookup %s\nranet3's table:\n%s\nthe mirror:\n%v\nthe rules:\n%s",
				destination, way.device, way.source, routed, h.capture, h.selection.fallback, first, strings.Join(h.routes.Debug(), "\n"), h.desired, rulesText(h.kernel.rules))
		}
	}
}

// Beside a learned default from a source holding the tun's address, a send with
// no source to a host on a link of this node's keeps main's route for the link
// at 5410 under either fallback, and one beyond the link enters the tun
func TestUnboundSendToLANHostStaysOutOfTun(t *testing.T) {
	refusing := namedForwarding
	refusing.fallback = true
	entries := []mirrorEntry{at(netstack.Assigned, "3fff:5::5/128"), {source: prefix("3fff:5::/48"), destination: prefix("::/0"), value: learned}}
	for name, mode := range map[string]exitView{"uplink": namedForwarding, "none": refusing} {
		h := interpret(t, namedOverlay, entries, nil, false, true, plainHost(false), mode, nil)
		if !slices.Contains(h.desired, unsourcedDefault(addr("3fff:5::5"))) {
			t.Fatalf("%s: the mirror holds no route from the unspecified source: %v", name, h.desired)
		}
		for p, want := range map[fibPacket]string{from("::", "2001:db8:50::2"): "eth1", from("::", "2001:db8:c::1"): tunDevice} {
			if got := h.kernel.walk(p); got != want {
				t.Errorf("%s: %s went to %s, want %s\nthe mirror:\n%v", name, p, got, want, h.desired)
			}
		}
	}
}

// In mode off a learned ::/0 from ::/2 carries a send bound to the tun's address
// inside the source and a LAN's forwarded packet from this node's own prefix
// there. While the tun holds an address outside the source the route is left
// out, and both leave by the uplink.
func TestModeOffLeavesOutDefaultWhoseSourceMissesTunAddress(t *testing.T) {
	bound := fibPacket{source: addr("3fff:5::5"), destination: addr("2001:db8:c::1")}
	forwarded := fibPacket{source: addr("3fff:5:1::20"), destination: addr("2001:db8:c::1"), iif: "eth1"}
	entries := []mirrorEntry{at(netstack.Assigned, "3fff:5::5/128"), at(netstack.Local, "3fff:5:1::/64"), {source: prefix("::/2"), destination: prefix("::/0"), value: learned}}
	for _, test := range []struct {
		name    string
		outside bool
		want    string
	}{{"every address of the tun inside the source", false, tunDevice}, {"one outside it", true, "eth0"}} {
		held := slices.Clone(entries)
		if test.outside {
			held = append(held, at(netstack.Assigned, "fd00::1/128"))
		}
		h := interpret(t, namedOverlay, held, nil, false, true, plainHost(false), exitView{network: namedForwarding.network}, nil)
		for _, p := range []fibPacket{bound, forwarded} {
			if got := h.kernel.walk(p); got != test.want {
				t.Errorf("%s: %s went to %s, want %s\nthe mirror:\n%v", test.name, p, got, test.want, h.desired)
			}
		}
		if slices.ContainsFunc(h.desired, isUnsourcedDefault) {
			t.Errorf("%s: mode off wants a route from the unspecified source: %v", test.name, h.desired)
		}
	}
}

// plainHost is a host with main's default and connected network through eth0,
// and a tailnet's rule at 5270 whose table holds both defaults where tailnet says
func plainHost(tailnet bool) fib {
	if !tailnet {
		return hostWith(nil, func(Family) []Rule { return nil })
	}
	return hostWith(map[schema.TableID][]netip.Prefix{tailnetTable: {prefix("0.0.0.0/0"), prefix("::/0")}}, func(family Family) []Rule {
		return []Rule{{Family: family, Priority: 5270, Table: tailnetTable}}
	})
}

// learnedAt is a learned entry at destination
func learnedAt(destination string) mirrorEntry {
	return mirrorEntry{destination: prefix(destination), value: learned}
}

// at is an entry of value at destination
func at(value *netstack.Peer, destination string) mirrorEntry {
	return mirrorEntry{destination: prefix(destination), value: value}
}

// from is an unmarked lookup of the host's own
func from(source, destination string) fibPacket {
	return fibPacket{source: netip.MustParseAddr(source), destination: netip.MustParseAddr(destination)}
}

var (
	// namedOverlay is the overlay of the walk's named cases and of the rows
	namedOverlay = []schema.Prefix{schema.MustPrefix("192.0.2.0/24"), schema.MustPrefix("3fff::/20")}
	// namedForwarding is mode 2 over a bridge forward names and a LAN through
	// eth1 it leaves out, an overlay address on the loopback, and on dummy0 a
	// network about the overlay
	namedForwarding = exitView{on: true, forwarded: []string{"br-1a"}, network: NetworkState{
		IPv4: NetworkFamily{Links: []Link{
			{Name: "br-1a", Prefixes: []netip.Prefix{prefix("203.0.113.129/26")}},
			{Name: "eth0", Prefixes: []netip.Prefix{prefix("198.51.100.10/24")}},
			{Name: "eth1", Prefixes: []netip.Prefix{prefix("203.0.113.65/26")}},
			{Name: Loopback, Prefixes: []netip.Prefix{prefix("192.0.2.1/32")}},
		}},
		IPv6: NetworkFamily{Links: []Link{
			{Name: "br-1a", Prefixes: []netip.Prefix{prefix("2001:db8:17::1/64")}},
			{Name: "dummy0", Prefixes: []netip.Prefix{prefix("3fff::10/48")}},
			{Name: "eth0", Prefixes: []netip.Prefix{prefix("2001:db8:a::10/64")}},
			{Name: "eth1", Prefixes: []netip.Prefix{prefix("2001:db8:50::1/64")}},
		}},
	}}
	// namedDefaults is a learned default and a mesh subnet of each family
	namedDefaults = []mirrorEntry{learnedAt("0.0.0.0/0"), learnedAt("::/0"), learnedAt("203.0.113.0/27"), learnedAt("2001:db8:300::/64")}
)

// the walk's named cases, each where both the walk and the rules written out send it
func TestRuleWalkNamedCases(t *testing.T) {
	overlay, forwarding, defaultsAndSubnets := namedOverlay, namedForwarding, namedDefaults
	marked := func(p fibPacket, mark uint32) fibPacket { p.mark = mark; return p }
	arriving := func(link string, p fibPacket) fibPacket { p.iif = link; return p }
	flow := func(proto uint8, sport, dport uint16, p fibPacket) fibPacket {
		p.proto, p.sport, p.dport = proto, sport, dport
		return p
	}
	refusing := forwarding
	refusing.fallback = true
	// an exit that reads the ports of its new flows
	exiting := forwarding
	exiting.ports = Ports{32768, 60999}
	// a subnet router announcing the LAN through eth1 it holds an address in
	routerLinks := NetworkState{
		IPv4: NetworkFamily{Links: []Link{
			{Name: "eth0", Prefixes: []netip.Prefix{prefix("198.51.100.10/24")}},
			{Name: "eth1", Prefixes: []netip.Prefix{prefix("203.0.113.65/26")}},
		}},
		IPv6: NetworkFamily{Links: []Link{
			{Name: "eth0", Prefixes: []netip.Prefix{prefix("2001:db8:a::10/64")}},
			{Name: "eth1", Prefixes: []netip.Prefix{prefix("2001:db8:50::1/64")}},
		}},
	}
	router := append(slices.Clone(defaultsAndSubnets), at(netstack.Local, "203.0.113.64/26"), at(netstack.Local, "2001:db8:50::/64"))
	// the router's own packets from its LAN address, to another node's subnet and to the internet, which 5430 sends into the mesh
	fromTheLAN := map[fibPacket]string{
		from("203.0.113.65", "203.0.113.9"): tunDevice, from("203.0.113.65", "203.0.113.200"): tunDevice,
		from("2001:db8:50::1", "2001:db8:300::9"): tunDevice, from("2001:db8:50::1", "2001:db8:c::1"): tunDevice,
	}
	// mode 3's lookups with its path up, the internet host 203.0.113.40 lying in no network of the fixture's, which either fallback answers alike
	modeThreeUp := map[fibPacket]string{
		// the host's own to the internet from a source it does not own, at 5440
		from("192.0.2.77", "203.0.113.40"): tunDevice, from("3fff::77", "2001:db8:c::1"): tunDevice,
		// a forwarded packet from an overlay source of this node's own, at 5430, where the LAN's reaches no rule of ranet3's
		arriving("eth1", from("192.0.2.5", "203.0.113.40")): tunDevice, arriving("eth1", from("203.0.113.66", "203.0.113.40")): "eth0",
		// a LAN destination at 5410, and a mesh subnet at 5420
		from("192.0.2.5", "203.0.113.66"): "eth1", from("192.0.2.5", "203.0.113.10"): tunDevice,
		from("3fff::77", "2001:db8:50::2"): "eth1", from("3fff::77", "2001:db8:300::1"): tunDevice,
		// the bridge forward names, at 5440
		arriving("br-1a", from("203.0.113.130", "203.0.113.40")): tunDevice,
	}
	for name, c := range map[string]struct {
		entries []mirrorEntry
		// advertised is the LANs cap.egress advertises
		advertised map[netip.Prefix]bool
		tailnet    bool
		// overlay stands in for the one above where it is set
		overlay       []schema.Prefix
		mode          exitView
		egressSegment bool
		sids          []netip.Addr
		packets       map[fibPacket]string
	}{
		"mode 3 under fallback = \"uplink\" with its path up, the exits' learned defaults withheld and the steered defaults in their place": {
			entries: append(slices.Clone(defaultsAndSubnets), learnedAt("3fff:8::46/128"), at(netstack.Local, "192.0.2.0/26")),
			mode:    forwarding,
			sids:    []netip.Addr{interpretedSID},
			packets: modeThreeUp,
		},
		"mode 3 under fallback = \"none\" with its path up, the exits' learned defaults withheld and the steered defaults in their place": {
			entries: append(slices.Clone(defaultsAndSubnets), learnedAt("3fff:8::46/128"), at(netstack.Local, "192.0.2.0/26")),
			mode:    refusing,
			sids:    []netip.Addr{interpretedSID},
			packets: modeThreeUp,
		},
		"mode 3 under fallback = \"uplink\" with its path up and the tun holding no IPv4 overlay address, which runs mode off's IPv4 rules": {
			entries: append(slices.Clone(defaultsAndSubnets), learnedAt("3fff:8::46/128"), at(netstack.Local, "192.0.2.0/26")),
			mode:    exitView{on: true, network: forwarding.network, forwarded: forwarding.forwarded, unaddressed: []Family{FamilyIPv4}},
			sids:    []netip.Addr{interpretedSID},
			packets: map[fibPacket]string{
				// the host's own and the bridge's IPv4 to the internet by main, and toward a mesh subnet from the uplink's address into the tun at 5420
				from("0.0.0.0", "203.0.113.40"): "eth0", from("198.51.100.10", "203.0.113.40"): "eth0",
				arriving("br-1a", from("203.0.113.130", "203.0.113.40")): "eth0",
				from("198.51.100.10", "203.0.113.10"):                    tunDevice,
				// a source of this node's own meets the steered IPv4 default at 5430
				from("192.0.2.5", "203.0.113.40"): tunDevice, arriving("eth1", from("192.0.2.5", "203.0.113.40")): tunDevice,
				// IPv6 keeps 5440
				from("3fff::77", "2001:db8:c::1"): tunDevice, arriving("br-1a", from("2001:db8:17::2", "2001:db8:c::1")): tunDevice,
			},
		},
		"mode 3 under fallback = \"none\" with its path up and the tun holding no IPv4 overlay address, which runs mode off's IPv4 rules with 5445 and 5450": {
			entries: append(slices.Clone(defaultsAndSubnets), learnedAt("3fff:8::46/128"), at(netstack.Local, "192.0.2.0/26")),
			mode:    exitView{on: true, network: forwarding.network, forwarded: forwarding.forwarded, unaddressed: []Family{FamilyIPv4}, fallback: true},
			sids:    []netip.Addr{interpretedSID},
			packets: map[fibPacket]string{
				// 5450 for the host's own and the bridge's IPv4 to the internet, with no 5440 to take them to the steered default
				from("0.0.0.0", "203.0.113.40"): "unreachable", from("198.51.100.10", "203.0.113.40"): "unreachable",
				arriving("br-1a", from("203.0.113.130", "203.0.113.40")): "unreachable",
				from("198.51.100.10", "203.0.113.10"):                    tunDevice,
				// a source of this node's own meets the steered IPv4 default at 5430
				from("192.0.2.5", "203.0.113.40"): tunDevice, arriving("eth1", from("192.0.2.5", "203.0.113.40")): tunDevice,
				// IPv6 keeps 5440
				from("3fff::77", "2001:db8:c::1"): tunDevice, arriving("br-1a", from("2001:db8:17::2", "2001:db8:c::1")): tunDevice,
			},
		},
		"mode 3 under fallback = \"uplink\" with its path down, the steered defaults withheld as every route that counts is": {
			entries: append(slices.Clone(defaultsAndSubnets), at(netstack.Local, "192.0.2.0/26")),
			mode:    forwarding,
			sids:    []netip.Addr{interpretedSID},
			packets: map[fibPacket]string{
				from("192.0.2.77", "203.0.113.40"): "eth0", from("3fff::77", "2001:db8:c::1"): "eth0",
				arriving("eth1", from("192.0.2.5", "203.0.113.40")): "eth0",
				from("192.0.2.5", "203.0.113.10"):                   tunDevice,
			},
		},
		"mode 3 under fallback = \"none\" with its path down, the steered defaults withheld and the host's own refused at 5450": {
			entries: append(slices.Clone(defaultsAndSubnets), at(netstack.Local, "192.0.2.0/26")),
			mode:    refusing,
			sids:    []netip.Addr{interpretedSID},
			packets: map[fibPacket]string{
				from("192.0.2.77", "203.0.113.40"): "unreachable", from("3fff::77", "2001:db8:c::1"): "unreachable",
				arriving("br-1a", from("203.0.113.130", "203.0.113.40")): "unreachable",
				arriving("eth1", from("192.0.2.5", "203.0.113.40")):      "eth0",
				from("192.0.2.5", "203.0.113.10"):                        tunDevice,
			},
		},
		"mode 2's lookups from the links' addresses and networks, the host's own and arriving on a link": {
			entries: defaultsAndSubnets,
			mode:    forwarding,
			packets: map[fibPacket]string{
				// 5405 ahead of 5420's subnet, so a socket bound to the uplink's address leaves by it
				from("198.51.100.10", "203.0.113.9"): "eth0", from("2001:db8:a::10", "2001:db8:300::1"): "eth0",
				// 5440 for the host's own, from the tun's address
				from("192.0.2.5", "203.0.113.40"): tunDevice, from("3fff::5", "2001:db8:c::1"): tunDevice,
				// 5435 for the reverse path of the LAN's reply by the uplink, and 5440 for the bridge's through the tun
				from("203.0.113.66", "203.0.113.40"): "eth0", from("2001:db8:50::2", "2001:db8:c::1"): "eth0",
				from("203.0.113.130", "203.0.113.40"): tunDevice, from("2001:db8:17::2", "2001:db8:c::1"): tunDevice,
				// 5440 for the forwarded bridge's packets and not the LAN's
				arriving("br-1a", from("203.0.113.130", "203.0.113.40")): tunDevice, arriving("br-1a", from("2001:db8:17::2", "2001:db8:c::1")): tunDevice,
				arriving("eth1", from("203.0.113.66", "203.0.113.40")): "eth0", arriving("eth1", from("2001:db8:50::2", "2001:db8:c::1")): "eth0",
				// 5405 and 5435 for the host's own lookups alone
				arriving("br-1a", from("198.51.100.10", "203.0.113.9")): tunDevice, arriving("br-1a", from("203.0.113.66", "203.0.113.40")): tunDevice,
			},
		},
		"an overlay address on lo and a network about the overlay on dummy0, which mode 2 sends nowhere by main": {
			entries: defaultsAndSubnets,
			mode:    forwarding,
			packets: map[fibPacket]string{
				from("192.0.2.1", "203.0.113.9"): tunDevice, from("3fff::10", "2001:db8:300::1"): tunDevice,
				from("3fff::99", "2001:db8:c::1"): tunDevice,
			},
		},
		// an unbound socket's first lookup carries no source, and a connected one's second the uplink's address the first picked
		// toward the mesh's subnet 5420 answers the second, which in a family the tun holds an overlay address of 5405 sends by main
		"mode 2 with the tun holding no IPv4 overlay address, which runs mode off's IPv4 rules": {
			entries: defaultsAndSubnets,
			mode:    exitView{on: true, network: forwarding.network, forwarded: forwarding.forwarded, unaddressed: []Family{FamilyIPv4}},
			packets: map[fibPacket]string{
				from("0.0.0.0", "203.0.113.40"): "eth0", from("198.51.100.10", "203.0.113.40"): "eth0",
				arriving("br-1a", from("203.0.113.130", "203.0.113.40")):   "eth0",
				from("198.51.100.10", "203.0.113.9"):                       tunDevice,
				from("::", "2001:db8:c::1"):                                tunDevice,
				arriving("br-1a", from("2001:db8:17::2", "2001:db8:c::1")): tunDevice,
				from("2001:db8:a::10", "2001:db8:300::1"):                  "eth0",
			},
		},
		"mode 2 with the tun holding no IPv6 overlay address, which runs mode off's IPv6 rules": {
			entries: defaultsAndSubnets,
			mode:    exitView{on: true, network: forwarding.network, forwarded: forwarding.forwarded, unaddressed: []Family{FamilyIPv6}},
			packets: map[fibPacket]string{
				from("::", "2001:db8:c::1"): "eth0", from("2001:db8:a::10", "2001:db8:c::1"): "eth0",
				arriving("br-1a", from("2001:db8:17::2", "2001:db8:c::1")): "eth0",
				from("2001:db8:a::10", "2001:db8:300::1"):                  tunDevice,
				from("0.0.0.0", "203.0.113.40"):                            tunDevice,
				arriving("br-1a", from("203.0.113.130", "203.0.113.40")):   tunDevice,
				from("198.51.100.10", "203.0.113.9"):                       "eth0",
			},
		},
		"mode 2 on an exit, whose mirror withholds the defaults, so 5440 finds none": {
			entries:       defaultsAndSubnets,
			mode:          forwarding,
			egressSegment: true,
			packets: map[fibPacket]string{
				from("192.0.2.5", "203.0.113.40"): "eth0", from("3fff::5", "2001:db8:c::1"): "eth0",
				arriving("br-1a", from("203.0.113.130", "203.0.113.40")): "eth0",
				from("192.0.2.5", "203.0.113.9"):                         tunDevice,
			},
		},
		"mode 3 on an exit with its path up, which its own new flows alone take": {
			entries:       append(slices.Clone(defaultsAndSubnets), learnedAt("3fff:8::46/128"), at(netstack.Local, "192.0.2.0/26"), at(netstack.Local, "3fff::/64")),
			mode:          exiting,
			egressSegment: true,
			sids:          []netip.Addr{interpretedSID},
			packets: map[fibPacket]string{
				// with no source yet at 5440, and from the overlay address it gets then at 5430
				flow(protocolTCP, 0, 443, from("0.0.0.0", "203.0.113.40")): tunDevice, flow(protocolTCP, 0, 443, from("192.0.2.5", "203.0.113.40")): tunDevice,
				flow(protocolTCP, 0, 443, from("::", "2001:db8:c::1")): tunDevice, flow(protocolTCP, 40000, 443, from("3fff::5", "2001:db8:c::1")): tunDevice,
				flow(protocolUDP, 40000, 53, from("0.0.0.0", "203.0.113.40")): tunDevice, flow(protocolUDP, 40000, 53, from("3fff::5", "2001:db8:c::1")): tunDevice,
				// what a service answers, BGP, a protocol with no ports, and a source of the uplink's
				flow(protocolTCP, 22, 40000, from("192.0.2.5", "203.0.113.40")): "eth0", flow(protocolUDP, 53, 40000, from("3fff::5", "2001:db8:c::1")): "eth0",
				flow(protocolTCP, 40000, portBGP, from("192.0.2.5", "203.0.113.40")): "eth0", flow(protocolTCP, 0, portBGP, from("::", "2001:db8:c::1")): "eth0",
				from("192.0.2.5", "203.0.113.40"): "eth0", from("::", "2001:db8:c::1"): "eth0",
				flow(protocolTCP, 40000, 443, from("198.51.100.10", "203.0.113.40")): "eth0", flow(protocolTCP, 40000, 443, from("2001:db8:a::10", "2001:db8:c::1")): "eth0",
				// what it forwards, from its own overlay addresses too
				arriving("eth1", flow(protocolTCP, 40000, 443, from("192.0.2.5", "203.0.113.40"))):      "eth0",
				arriving("br-1a", flow(protocolTCP, 40000, 443, from("203.0.113.130", "203.0.113.40"))): "eth0",
			},
		},
		"mode 3 on an exit that holds no IPv4 prefix of its own in the overlay, whose own IPv4 flows stay on main": {
			entries:       append(slices.Clone(defaultsAndSubnets), learnedAt("3fff:8::46/128"), at(netstack.Local, "3fff::/64")),
			mode:          exiting,
			egressSegment: true,
			sids:          []netip.Addr{interpretedSID},
			packets:       map[fibPacket]string{flow(protocolTCP, 0, 443, from("0.0.0.0", "203.0.113.40")): "eth0", flow(protocolTCP, 0, 443, from("::", "2001:db8:c::1")): tunDevice},
		},
		"a subnet router's LAN address in mode 2, which 5405 leaves to 5430": {
			entries: router,
			mode:    exitView{on: true, network: routerLinks},
			packets: fromTheLAN,
		},
		"a subnet router's LAN address in mode 2 forwarding the LAN": {
			entries: router,
			mode:    exitView{on: true, network: routerLinks, forwarded: []string{"eth1"}},
			packets: fromTheLAN,
		},
		"a subnet router's LAN address in mode off": {
			entries: router,
			mode:    exitView{network: routerLinks},
			packets: fromTheLAN,
		},
		"mode 2 under fallback = \"none\" with the defaults present": {
			entries: append(slices.Clone(defaultsAndSubnets), at(netstack.Local, "203.0.113.192/27"), at(netstack.Local, "2001:db8:c::/48")),
			mode:    refusing,
			packets: map[fibPacket]string{
				from("192.0.2.5", "198.18.0.9"): tunDevice, from("3fff::5", "2001:db8:d::1"): tunDevice,
				arriving("br-1a", from("203.0.113.130", "198.18.0.9")): tunDevice,
				// 5445 for an own prefix the mirror throws, beyond the gateway
				from("192.0.2.5", "203.0.113.200"): "eth0", from("3fff::5", "2001:db8:c::1"): "eth0",
				arriving("br-1a", from("203.0.113.130", "203.0.113.200")): "eth0",
			},
		},
		"mode 2 under fallback = \"none\" with the defaults retracted": {
			entries: []mirrorEntry{learnedAt("203.0.113.0/27"), learnedAt("2001:db8:300::/64"), at(netstack.Local, "203.0.113.192/27"), at(netstack.Local, "2001:db8:c::/48")},
			mode:    refusing,
			packets: map[fibPacket]string{
				// 5450 for the host's own and the bridge's, and not for the LAN forward leaves out
				from("192.0.2.5", "198.18.0.9"): "unreachable", from("3fff::5", "2001:db8:d::1"): "unreachable",
				arriving("br-1a", from("203.0.113.130", "198.18.0.9")): "unreachable", arriving("br-1a", from("2001:db8:17::2", "2001:db8:d::1")): "unreachable",
				arriving("eth1", from("203.0.113.66", "198.18.0.9")): "eth0", arriving("eth1", from("2001:db8:50::2", "2001:db8:d::1")): "eth0",
				// the subnets the mesh still holds, the own prefixes, the LAN, and 5405 and 5435, whose packets the filter refuses beyond the LAN
				from("192.0.2.5", "203.0.113.9"): tunDevice, from("3fff::5", "2001:db8:300::1"): tunDevice,
				from("192.0.2.5", "203.0.113.200"): "eth0", from("3fff::5", "2001:db8:c::1"): "eth0",
				from("192.0.2.5", "203.0.113.70"): "eth1", from("3fff::5", "2001:db8:50::9"): "eth1",
				from("198.51.100.10", "198.18.0.9"): "eth0", from("203.0.113.66", "198.18.0.9"): "eth0",
			},
		},
		"mode 2 under fallback = \"none\" with the tun holding no IPv4 overlay address, which runs mode off's IPv4 rules with 5445 and 5450": {
			entries: append(slices.Clone(defaultsAndSubnets), at(netstack.Local, "203.0.113.192/27"), at(netstack.Local, "2001:db8:c::/48")),
			mode:    exitView{on: true, network: forwarding.network, forwarded: forwarding.forwarded, unaddressed: []Family{FamilyIPv4}, fallback: true},
			packets: map[fibPacket]string{
				// 5450 for the host's own, from any source, and the bridge's, with no 5440 to take them to the mesh's default
				from("0.0.0.0", "198.18.0.9"): "unreachable", from("198.51.100.10", "198.18.0.9"): "unreachable",
				arriving("br-1a", from("203.0.113.130", "198.18.0.9")): "unreachable",
				arriving("eth1", from("203.0.113.66", "198.18.0.9")):   "eth0",
				// 5445 for an own prefix the mirror throws, and 5420 for the mesh's subnet
				from("0.0.0.0", "203.0.113.200"): "eth0", from("198.51.100.10", "203.0.113.9"): tunDevice,
				from("3fff::5", "2001:db8:d::1"): tunDevice,
			},
		},
		"mode off over the same links": {
			entries: defaultsAndSubnets,
			mode:    exitView{network: forwarding.network, forwarded: forwarding.forwarded},
			packets: map[fibPacket]string{
				from("198.51.100.10", "203.0.113.9"): tunDevice, from("192.0.2.5", "203.0.113.40"): "eth0",
				arriving("br-1a", from("203.0.113.130", "203.0.113.40")): "eth0",
			},
		},
		"the floors": {
			entries: []mirrorEntry{learnedAt("2.0.0.0/7"), learnedAt("4.0.0.0/8"), learnedAt("2400::/15"), learnedAt("2600::/16")},
			packets: map[fibPacket]string{
				from("198.51.100.10", "2.0.0.1"): "eth0", from("198.51.100.10", "4.0.0.1"): tunDevice,
				from("2001:db8:a::10", "2400::1"): "eth0", from("2001:db8:a::10", "2600::1"): tunDevice,
			},
		},
		"a counted route for this node's own source": {
			entries: []mirrorEntry{at(netstack.Local, "203.0.113.0/24"), learnedAt("0.0.0.0/0"), at(netstack.Local, "3fff:1::/48"), learnedAt("::/0")},
			packets: map[fibPacket]string{
				from("203.0.113.5", "198.18.0.1"): tunDevice, from("198.51.100.10", "198.18.0.1"): "eth0",
				from("3fff:1::5", "2001:db8:c::1"): tunDevice, from("2001:db8:a::10", "2001:db8:c::1"): "eth0",
			},
		},
		"a hold of a counted route": {
			entries: []mirrorEntry{at(netstack.Unreachable, "0.0.0.0/1"), at(netstack.Unreachable, "2000::/3")},
			packets: map[fibPacket]string{from("198.51.100.10", "64.0.0.1"): "eth0", from("2001:db8:a::10", "2001:db8:c::1"): "eth0"},
		},
		"the marks": {
			entries: []mirrorEntry{learnedAt("192.0.2.0/25"), learnedAt("3fff::/32")},
			packets: map[fibPacket]string{
				marked(from("198.51.100.10", "192.0.2.1"), schema.UnderlayMark): "eth0",
				marked(from("198.51.100.10", "192.0.2.1"), 0x4000):              tunDevice,
				from("198.51.100.10", "192.0.2.1"):                              tunDevice,
				marked(from("2001:db8:a::10", "3fff::1"), schema.UnderlayMark):  "eth0",
				from("2001:db8:a::10", "3fff::1"):                               tunDevice,
			},
		},
		"the overlay ahead of a tailnet": {
			entries: []mirrorEntry{learnedAt("192.0.2.0/25"), learnedAt("3fff::/32")},
			tailnet: true,
			packets: map[fibPacket]string{
				from("198.51.100.10", "192.0.2.1"): tunDevice, from("198.51.100.10", "192.0.2.200"): "unreachable",
				from("198.51.100.10", "203.0.113.9"): "tailscale0",
				from("2001:db8:a::10", "3fff::1"):    tunDevice, from("2001:db8:a::10", "3fff:f::1"): "unreachable",
			},
		},
		"a source-specific announcement of this node's": {
			entries: []mirrorEntry{{source: prefix("2001:db8:a::/48"), destination: prefix("2001:db8:5::/48"), value: netstack.Local}, learnedAt("::/0")},
			packets: map[fibPacket]string{
				from("2001:db8:5::7", "2001:db8:c::1"): "eth0", from("2001:db8:a::10", "2001:db8:5::1"): "eth0",
			},
		},
		"this node's own prefixes": {
			entries: []mirrorEntry{at(netstack.Local, "203.0.113.0/24"), at(netstack.Local, "192.0.2.128/25"), at(netstack.Local, "2001:db8:c::/48")},
			packets: map[fibPacket]string{
				from("198.51.100.10", "203.0.113.9"): "eth0", from("198.51.100.10", "192.0.2.200"): "unreachable",
				from("2001:db8:a::10", "2001:db8:c::1"): "eth0",
			},
		},
		// the table holds the address cap.table assigns in place of the LAN's entry, and the LAN stays advertised, no
		// prefix of this node's own, so 5430 takes no lookup from it and main sends one toward the learned half
		"an advertised LAN whose prefix cap.table assigns": {
			entries:    []mirrorEntry{at(netstack.Local, "10.0.0.0/32"), at(netstack.Assigned, "10.0.0.0/32"), learnedAt("128.0.0.0/1")},
			advertised: map[netip.Prefix]bool{prefix("10.0.0.0/32"): true},
			overlay:    []schema.Prefix{schema.MustPrefix("10.0.0.0/8")},
			packets:    map[fibPacket]string{from("10.0.0.0", "128.0.0.0"): "eth0"},
		},
	} {
		border := overlay
		if c.overlay != nil {
			border = c.overlay
		}
		h := interpret(t, border, c.entries, c.advertised, c.egressSegment, true, plainHost(c.tailnet), c.mode, c.sids)
		for p, want := range c.packets {
			if got := h.kernel.walk(p); got != want {
				t.Errorf("%s: %s went to %s, want %s\nthe mirror:\n%v", name, p, got, want, h.desired)
			}
			if got := h.expected(p); got != want {
				t.Errorf("%s: the rules written out send %s to %s, want %s", name, p, got, want)
			}
		}
	}
}

func rulesText(rules []Rule) string {
	lines := make([]string, 0, len(rules))
	for _, rule := range rules {
		lines = append(lines, rule.String())
	}
	return strings.Join(lines, "\n")
}
