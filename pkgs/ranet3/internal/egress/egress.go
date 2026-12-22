// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

// Package egress holds the cap.egress and cap.antispoof capabilities as a file
// writes them and the node validates them, the Exit every backend carrying
// cap.egress sits behind, and the reports the node reads from the antispoof
// filter. cap.egress is the one action behind an exit node and a subnet
// router: an exit advertises a default and a subnet router the prefixes behind
// it, and both end at the same translation. Nothing here makes a system call,
// and of the backends it imports internal/pf alone, for the Enabler a pf
// reading carries.
package egress

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"ranet3.com/pkgs/ranet3/schema"
)

// FamilyIPv4 and FamilyIPv6 name the two families by Linux's AF_INET and
// AF_INET6. darwin's AF_INET6 is 30, so on darwin they are labels alone.
const (
	FamilyIPv4 uint8 = 2
	FamilyIPv6 uint8 = 10
)

// Egress is the cap.egress capability: this node carries other nodes' traffic
// out of the mesh, the one action behind an exit node and a subnet router.
// Writing the block turns it on. There is no enable field to forget.
type Egress struct {
	// Advertise names the prefixes this node offers to carry: 0.0.0.0/0 and
	// ::/0 for an exit node, the prefixes behind it for a subnet router. It
	// decides which prefixes are announced, and which families the rules keyed
	// on the mesh device cover, which beside an egress segment are both
	// (Translated).
	Advertise []schema.Prefix `yaml:"advertise,omitempty" json:"advertise,omitempty" toml:"advertise,omitempty"`
	// Translate is the classes the mesh's sources leave under: a source takes
	// the class of the longest From covering it, and auto where none covers
	// it, whether its packet came through an advertised prefix or an egress
	// segment. See Class.
	Translate []Class `yaml:"translate,omitempty" json:"translate,omitempty" toml:"translate,omitempty"`
	// Return translates the other direction too, a packet arriving from one of
	// the advertised prefixes and leaving through the mesh. A subnet router
	// needs it where the mesh has no route back to the LAN. An exit node does
	// not: nothing sits behind it to start a flow. Writing the block, empty or
	// not, turns it on, and nil is off.
	Return *Return `yaml:"return,omitempty" json:"return,omitempty" toml:"return,omitempty"`
	// Share is how many flows of one mesh source address under a class that
	// translates the exit counts in each family, every protocol's (RFC 6888
	// REQ-4), before it refuses that source's next new one. exit-nodes.md, "Each
	// source's share of the flows", gives what it counts. Each address of a
	// routed prefix holds a share of its own. A source under none holds none.
	// Zero uses DefaultShare. A host whose connection table holds less than a
	// share for each source it serves takes a smaller one, and an exit serving a
	// leaf that translates a LAN behind its one mesh address a larger.
	Share uint32 `yaml:"share,omitempty" json:"share,omitempty" toml:"share,omitempty"`
	// Sweep is the period of the exit's pass, which reads again what each
	// family's readiness rests on and announces the families ready, and on the
	// kernel exit also reinstalls chains somebody removed. Zero uses
	// DefaultSweep, and any other value under schema.MinPassInterval is refused.
	Sweep schema.Duration `yaml:"sweep,omitempty" json:"sweep,omitempty" toml:"sweep,omitempty"`
}

// Return is the source of the In direction, which ReturnSource resolves
type Return struct {
	// To holds at most one address of each family
	To []schema.Addr `yaml:"to,omitempty" json:"to,omitempty" toml:"to,omitempty"`
}

// Normalized is the capability as the translator runs it: the share and the
// sweep the file left out filled in, an omitted list and an empty one the
// same, each list in one order, and a class of auto from 0.0.0.0/0 or ::/0 left
// out, since leaving it out says the same. Two configurations are compared
// through this rather than as they were written, so neither such a class nor
// the order a list was written in is a change, and neither costs a restart.
//
// No order is meaningful. The advertised prefixes decide which prefixes are
// announced and which families the rules cover (Translated), and both are sets.
// The classes are taken by the longest From covering a source, which Classes
// orders them by, and the addresses of return by their family.
func (e Egress) Normalized() Egress {
	if len(e.Advertise) == 0 {
		e.Advertise = nil
	} else {
		e.Advertise = slices.SortedFunc(slices.Values(e.Advertise), schema.ComparePrefix)
	}
	if e.Share == 0 {
		e.Share = DefaultShare
	}
	if e.Sweep == 0 {
		e.Sweep = schema.Duration(DefaultSweep)
	}
	e.Translate = slices.DeleteFunc(slices.Clone(e.Translate), func(class Class) bool {
		return class.From.Bits() == 0 && class.To == Translation{Auto: true}
	})
	if len(e.Translate) == 0 {
		e.Translate = nil
	} else {
		slices.SortFunc(e.Translate, func(a, b Class) int { return schema.ComparePrefix(a.From, b.From) })
	}
	if e.Return != nil {
		e.Return = &Return{To: slices.SortedFunc(slices.Values(e.Return.To), func(a, b schema.Addr) int { return a.Compare(b.Addr) })}
	}
	return e
}

// Validate refuses a capability that cannot mean anything, in the package that
// knows what its fields mean. It runs at load, so a mistake costs a refusal to
// start rather than an exit that advertises and drops. An empty advertise list
// is an exit serving only the traffic steered to its egress segment, which
// Serves judges, since whether a node has one is not in this block.
func (e Egress) Validate() error {
	if e.Return != nil && len(e.Advertise) == 0 {
		return errors.New("egress: cap.egress return is set and advertise is empty, so there is no prefix to translate from")
	}
	// a prefix with bits below its length is refused rather than masked, which would advertise a whole prefix where one address was written
	// and one spelling IPv4 as IPv6 rather than unmapped, which an IPv6 rule would translate for a family no packet on the wire carries,
	// and one with no read address, since the mesh drops every packet through it before an exit
	if err := schema.CheckPrefixes("egress: cap.egress advertise", e.Advertise, unread); err != nil {
		return err
	}
	froms := make([]schema.Prefix, 0, len(e.Translate))
	for _, class := range e.Translate {
		froms = append(froms, class.From)
	}
	if err := schema.CheckPrefixes("egress: cap.egress translate from", froms, nil); err != nil {
		return err
	}
	for _, class := range e.Translate {
		if err := class.check(); err != nil {
			return err
		}
	}
	for _, family := range []uint8{FamilyIPv4, FamilyIPv6} {
		if err := e.checkTranslated(family); err != nil {
			return err
		}
	}
	if err := e.checkNamedReturn(); err != nil {
		return err
	}
	if e.Share > MaxShare {
		return fmt.Errorf("egress: cap.egress share %d is past %d, the most entries the host's connection table can be set to hold, so it would refuse nothing",
			e.Share, MaxShare)
	}
	if e.Sweep < 0 {
		return fmt.Errorf("egress: cap.egress sweep %s is negative", e.Sweep)
	}
	if e.Sweep > 0 && e.Sweep.Duration() < schema.MinPassInterval {
		return fmt.Errorf("egress: cap.egress sweep %s is shorter than %s", e.Sweep, schema.MinPassInterval)
	}
	return nil
}

// checkNamedReturn refuses an address of return no packet could leave under, or
// one of a family another address or no advertised prefix is of, and one of
// return or of a class that return would take and the mesh forwards nothing from
func (e Egress) checkNamedReturn() error {
	if e.Return == nil {
		return nil
	}
	const name = "egress: cap.egress.return to"
	held := map[uint8]schema.Addr{}
	for _, to := range e.Return.To {
		if err := checkSource(name, to.Addr); err != nil {
			return err
		}
		family := AddressFamily(to.Addr)
		if other, twice := held[family]; twice {
			return fmt.Errorf("%s names %s and %s, and it takes at most one %s address", name, other, to, FamilyName(family))
		}
		held[family] = to
		if !slices.Contains(e.families(), family) {
			return fmt.Errorf("%s names %s and cap.egress advertise holds no %s prefix, so nothing is translated to it", name, to, FamilyName(family))
		}
	}
	for _, family := range e.families() {
		if source, how := e.namedReturn(family); source.IsValid() {
			if err := checkForwarded(how, source); err != nil {
				return err
			}
		}
	}
	return nil
}

// checkForwarded refuses a source of the In direction the mesh forwards no
// packet from, by how return comes by it. Only what enters the mesh meets this:
// a class can name such an address, which the host can hold, for packets out of
// the mesh
func checkForwarded(how string, source netip.Addr) error {
	if sourceless(netip.PrefixFrom(source, source.BitLen())) {
		return fmt.Errorf("egress: cap.egress.return %s %s, a source the mesh forwards no packet from, so name another in cap.egress.return to", how, source)
	}
	return nil
}

func unread(prefix netip.Prefix) string {
	if _, ok := ReadAddress(prefix); ok {
		return ""
	}
	return "holds no address the mesh forwards a unicast packet to, so no packet through it reaches an exit"
}

// Serves refuses a capability that would translate nothing and offer nothing:
// one advertising no prefix on a node with no segment delivering to egress,
// which steered reports.
func (e Egress) Serves(steered bool) error {
	if len(e.Advertise) == 0 && !steered {
		return errors.New("egress: cap.egress advertise is empty and no segment here delivers to egress, so this node would translate nothing and offer nothing: name the prefixes it carries, or 0.0.0.0/0 and ::/0 for an exit node")
	}
	return nil
}

// Translated is the address families a translator of this capability covers:
// those it advertises, and both beside an egress segment.
func (e Egress) Translated(steered bool) []uint8 {
	if steered {
		return []uint8{FamilyIPv4, FamilyIPv6}
	}
	return e.families()
}

// families is the address families this configuration advertises, derived
// from its prefixes, which Translated widens to both beside an egress segment
func (e Egress) families() []uint8 {
	var out []uint8
	for _, prefix := range e.Advertise {
		family := FamilyIPv6
		if prefix.Addr().Is4() {
			family = FamilyIPv4
		}
		if !slices.Contains(out, family) {
			out = append(out, family)
		}
	}
	slices.Sort(out)
	return out
}

// SourceLimit is the share in force, which every backend writes and reports
func (e Egress) SourceLimit() int { return int(e.Normalized().Share) }

// SweepInterval is the interval in force
func (e Egress) SweepInterval() time.Duration { return e.Normalized().Sweep.Duration() }

// FamilyName is family as a log line and an operator's message name it
func FamilyName(family uint8) string {
	if family == FamilyIPv4 {
		return "ipv4"
	}
	return "ipv6"
}

// CheckReturn refuses what New refuses of the In direction's source under the
// families the capability advertises: where neither return nor its class from
// every address names one, such a family with no mesh address among mesh,
// several to pick from, or one the mesh forwards nothing from
func (e Egress) CheckReturn(mesh []netip.Addr) error {
	for _, family := range e.families() {
		if _, err := e.ReturnSource(family, mesh); err != nil {
			return err
		}
	}
	return nil
}

// ReturnSource is the address the In direction translates to for one family:
// the address of return, else that of the family's class covering every source,
// else this node's own mesh address of that family among mesh. A node with
// several is refused rather than picked from, because the choice decides which
// address every flow out of this node's LAN appears as and guessing it would
// change under an unrelated edit to the address list. A source the mesh
// forwards nothing from is refused wherever it comes from.
func (e Egress) ReturnSource(family uint8, mesh []netip.Addr) (netip.Addr, error) {
	if e.Return == nil {
		return netip.Addr{}, nil
	}
	source, how := e.namedReturn(family)
	if !source.IsValid() {
		switch candidates := MeshSources(family, mesh); len(candidates) {
		case 1:
			source, how = candidates[0], "takes this node's one "+FamilyName(family)+" mesh address"
		case 0:
			return netip.Addr{}, fmt.Errorf("egress: return is set and this node carries no %s mesh address to translate to, so name one in cap.egress.return to",
				FamilyName(family))
		default:
			return netip.Addr{}, fmt.Errorf("egress: return is set and this node carries %d %s mesh addresses (%s), so name the one to translate to in cap.egress.return to",
				len(candidates), FamilyName(family), joinAddrs(candidates))
		}
	}
	if err := checkForwarded(how, source); err != nil {
		return netip.Addr{}, err
	}
	return source, nil
}

// namedReturn is the address the file names for family's In direction and how
// return comes by it, return's own or that of the family's class covering every
// source, and invalid where neither names one
func (e Egress) namedReturn(family uint8) (netip.Addr, string) {
	for _, to := range e.Return.To {
		if AddressFamily(to.Addr) == family {
			return to.Addr, "to names"
		}
	}
	every := everySource(family)
	for _, class := range e.Translate {
		if class.From.Prefix == every && class.To.Addr.IsValid() {
			return class.To.Addr, "takes from cap.egress translate class " + every.String() + " the address"
		}
	}
	return netip.Addr{}, ""
}

// MeshSources is the addresses of family among mesh that a reply can be sent
// to, in order and each once: the In direction's source where neither return
// nor a class names one, and the sources this node's own traffic out of
// another link leaves from, each under its class
func MeshSources(family uint8, mesh []netip.Addr) []netip.Addr {
	var out []netip.Addr
	for _, address := range mesh {
		if AddressFamily(address) == family && address.IsGlobalUnicast() {
			out = append(out, address)
		}
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return slices.Compact(out)
}

// everySource is the prefix of family covering every address, 0.0.0.0/0 or ::/0
func everySource(family uint8) netip.Prefix {
	if family == FamilyIPv4 {
		return netip.PrefixFrom(netip.IPv4Unspecified(), 0)
	}
	return netip.PrefixFrom(netip.IPv6Unspecified(), 0)
}

func joinAddrs(addresses []netip.Addr) string {
	text := make([]string, 0, len(addresses))
	for _, address := range addresses {
		text = append(text, address.String())
	}
	return strings.Join(text, ", ")
}

// AddressFamily is the family of address, FamilyIPv4 or FamilyIPv6
func AddressFamily(address netip.Addr) uint8 {
	if address.Is4() {
		return FamilyIPv4
	}
	return FamilyIPv6
}
