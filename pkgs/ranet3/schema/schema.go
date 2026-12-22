// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

// Package schema holds the scalar spellings a configuration file is written
// in, a duration, a prefix, an address, a routing table and one announcement.
// It also holds the prefix rules more than one capability reads and the mark
// the underlay's sockets carry.
// Every capability takes its fields from here, which fixes one spelling per
// scalar wherever it appears and gives a later generator or DSL one definition
// of each to target. A configuration file commits to these spellings, and
// changing one changes what an operator may already have written down.
//
// # What a caller uses
//
// [Duration], [Prefix], [Addr], [TableID] and [Announce] are the vocabulary
// itself. A capability declares them by value in its own struct, beside the
// yaml, json and toml tags that name the key. [ParsePrefix], [ParseAddr] and
// the Must forms build one from a literal, [PrefixFrom] and [AddrFrom] carry
// in a value [net/netip] already parsed, and [ComparePrefix] and [CompareAddr]
// put a list whose order the subsystem does not read into one order, which is
// how two files writing the same set compare equal across a reload.
//
// This package imports nothing else in this repository, so a capability
// package takes it without taking the daemon. It does import one thing
// outside it that a caller inherits: [Scalar] takes a [yaml.Node], and each
// scalar here answers [yaml.Unmarshaler], so a package defining a capability
// of its own takes go.yaml.in/yaml/v3 along with this one. That is a
// commitment rather than an accident. Changing decoders changes Scalar's
// signature, so the choice is made here once and every capability in the tree
// spells a malformed value the same way, with the line number and the shape
// the file actually held.
//
// # Adding a scalar
//
// A capability with a scalar of its own, a behavior or a link quality, writes
// the methods below on it. The three encoders this tree reads and writes
// dispatch differently, and a method left out is found by an operator rather
// than by the compiler.
//
//   - UnmarshalText and UnmarshalYAML. BurntSushi/toml asks a type for
//     [encoding.TextUnmarshaler] and never for [yaml.Unmarshaler]. yaml.v3
//     asks for its own first and falls back to UnmarshalText for a scalar,
//     whose error then carries no line. It refuses a mapping or a sequence
//     written where the word belongs as a type mismatch, or reads a mapping
//     into the fields of a type wrapping a struct. [Scalar] is the yaml half.
//     It hands a scalar to the text half with its line and refuses any other
//     node by what it is. Both decoders then read the same spellings, and only
//     the wrapping differs.
//   - MarshalText, which yaml.v3, BurntSushi/toml and encoding/json all write
//     a word through. A type whose written form is a mapping rather than a
//     word takes MarshalYAML alone, and [Announce] records why. A type
//     embedding a [net/netip] value also takes an AppendText that calls its
//     MarshalText, since encoding/json and log/slog's text handler take the
//     AppendText the embedding promotes ahead of a MarshalText.
//   - IsZero, when the type wraps a struct. yaml.v3 decides omitempty for a
//     struct by asking for IsZero and otherwise walking the exported fields,
//     and a [net/netip] value exports none, so a prefix holding 10.0.0.0/8 is
//     dropped on the way out rather than written. encoding/json fails the
//     other way around: omitempty never drops a struct at all, so a struct
//     field here spells its json tag omitzero rather than omitempty, the one
//     option under which json asks for IsZero.
//   - UnmarshalJSON, when a file may write the value as a bare number, as it
//     may a table or a disabled timer. encoding/json hands a number to a text
//     unmarshaler as an error rather than as its digits, while the other two
//     decoders pass the digits through the text half, so without it the
//     control plane refuses a value every file takes. [TableID] and
//     [Duration] write it through one helper, which reads a number by the
//     digits written.
//
// Each of the first three has cost this tree a round of debugging already.
package schema

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"go.yaml.in/yaml/v3"
)

// Duration is an interval as Go spells one, "4s" or "1h30m". A bare zero is
// taken too, so a disabled timer reads as "0" rather than as "0s".
type Duration time.Duration

// Duration is the interval itself, for a caller doing arithmetic on it.
func (d Duration) Duration() time.Duration { return time.Duration(d) }

func (d Duration) String() string { return time.Duration(d).String() }

func (d *Duration) UnmarshalText(text []byte) error {
	// ParseDuration takes a bare "0" and nothing else without a unit, which is
	// the spelling an operator writes for a disabled timer. A zero written as
	// any other integer is taken as well, because the toml decoder hands
	// "0x0" over as the number it is and so takes it whatever this says, and
	// the yaml decoder passes the same word through as written.
	if number, err := strconv.ParseInt(string(text), 0, 64); err == nil && number == 0 {
		*d = 0
		return nil
	}
	parsed, err := time.ParseDuration(string(text))
	if err != nil {
		return err
	}
	*d = Duration(parsed)
	return nil
}

func (d Duration) MarshalText() ([]byte, error) { return []byte(d.String()), nil }

// UnmarshalJSON takes a zero written as a bare number as well as a string,
// which is how every file decoder reads one: without it the wire refused the
// disabled timer a file writes as 0.
func (d *Duration) UnmarshalJSON(data []byte) error {
	return scalarJSON(data, "a duration such as 4s", d)
}

func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	// Value is empty for a mapping or a sequence, so without the check the
	// error is `invalid duration ""` with nothing pointing at the line.
	return Scalar(value, "a duration such as 4s", d)
}

// Prefix is a CIDR prefix, "203.0.113.10/32" or "2001:db8::/48".
type Prefix struct{ netip.Prefix }

// PrefixFrom carries a parsed prefix into the file's spelling of one.
func PrefixFrom(prefix netip.Prefix) Prefix { return Prefix{prefix} }

func ParsePrefix(s string) (Prefix, error) {
	prefix, err := netip.ParsePrefix(s)
	if err != nil {
		return Prefix{}, err
	}
	if canonical := prefix.String(); canonical != s {
		return Prefix{}, fmt.Errorf("prefix %q is not canonical, write %q", s, canonical)
	}
	return Prefix{prefix}, nil
}

// MustPrefix is ParsePrefix for a literal written in this tree. Only tests call
// it, those of cmd/ranet3, internal/babel, internal/client, internal/config,
// internal/egress, internal/egress/kernel, internal/kernel, internal/netstack,
// schema and srv6.
func MustPrefix(s string) Prefix { return Prefix{netip.MustParsePrefix(s)} }

// IsZero decides whether an omitempty field is written out. It is spelled out
// because yaml.v3 judges emptiness by walking a struct's exported fields, and
// every field of a netip.Prefix is private, so without this every prefix in the
// tree reads as empty and is dropped on the way out.
//
// Only the prefix nobody wrote is zero. One that is set and is not a prefix,
// an address under a length it cannot carry, is written and refused like any
// other value with no spelling: the toml encoder never asks IsZero, so reading
// it as zero had yaml and json drop what toml refused.
func (p Prefix) IsZero() bool { return p.Prefix == netip.Prefix{} }

func (p *Prefix) UnmarshalText(text []byte) error {
	parsed, err := ParsePrefix(string(text))
	if err != nil {
		return err
	}
	*p = parsed
	return nil
}

func (p Prefix) MarshalText() ([]byte, error) {
	if !p.IsValid() {
		return nil, fmt.Errorf("schema: a prefix carrying no address has no spelling")
	}
	return []byte(p.String()), nil
}

// AppendText is MarshalText for encoding/json and log/slog's text handler,
// which prefer an AppendText to a MarshalText. Embedding promotes
// netip.Prefix's, which spells what MarshalText refuses.
func (p Prefix) AppendText(b []byte) ([]byte, error) {
	text, err := p.MarshalText()
	if err != nil {
		return b, err
	}
	return append(b, text...), nil
}

func (p *Prefix) UnmarshalYAML(value *yaml.Node) error {
	return Scalar(value, "a prefix such as 2001:db8::/48", p)
}

// ComparePrefix orders two prefixes, by address and then by length. It is a
// total order over every value the type takes, the zero one included, since
// netip orders an invalid address before every valid one.
//
// It is here rather than in each capability because a capability needs it for
// one reason only: to put a list whose order the subsystem does not read into
// one order, so that two files writing the same set compare equal and a reload
// is not refused over the order somebody happened to write them in.
func ComparePrefix(a, b Prefix) int {
	return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
}

// CompareAddr orders two addresses, and is there for the same reason.
func CompareAddr(a, b Addr) int { return a.Addr.Compare(b.Addr) }

// CheckPrefixes refuses the first entry of a list of prefixes a file may not
// write, as subject followed by the entry and why: one that is not a prefix,
// has bits set below its length or spells IPv4 as IPv6, then one extra words
// a reason for, then one written twice. Every list of prefixes a capability
// holds refuses its entries in these words.
func CheckPrefixes(subject string, list []Prefix, extra func(netip.Prefix) string) error {
	for i, entry := range list {
		prefix := entry.Prefix
		var reason string
		switch {
		case !prefix.IsValid():
			return fmt.Errorf("%s entry %d is not a prefix", subject, i+1)
		case prefix.Masked() != prefix:
			reason = "has bits set below its prefix length"
		case prefix.Addr().Is4In6():
			reason = fmt.Sprintf("is an IPv4 prefix written as IPv6, so write it as %s", netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96))
		case extra != nil && extra(prefix) != "":
			reason = extra(prefix)
		case slices.ContainsFunc(list[:i], func(other Prefix) bool { return other.Prefix == prefix }):
			reason = "is written twice"
		default:
			continue
		}
		return fmt.Errorf("%s %s %s", subject, prefix, reason)
	}
	return nil
}

// BelowSourceFloor reports a prefix shorter than its family's floor for a list
// of the mesh's own sources
func BelowSourceFloor(prefix netip.Prefix) bool {
	if prefix.Addr().Is4() {
		return prefix.Bits() < MinSourceBits4
	}
	return prefix.Bits() < MinSourceBits6
}

// CapturesTheMachine reports a prefix that, routed out of the tun, takes this
// machine's own traffic rather than a prefix of it, given the overlay
// a configuration writes. Such a prefix counts as a default, and a node advertising
// one is an exit for its family. Two arms.
//
//   - Outside the overlay and shorter than the family's floor, MinSubnetBits4
//     or MinSubnetBits6. That is how a default that does not replace the
//     host's own is written, 0.0.0.0/1 with 128.0.0.0/1 or ::/1 with
//     8000::/1, the spelling wg-quick and the tunnels on darwin use, and how a
//     split internet is, four /2s or 2000::/3, which capture a host's traffic
//     as a default does and, once retracted, cut it off through their holds.
//     A neighbor can announce any of them: the Update decoder bounds a prefix
//     length only at 32 and 128. A prefix inside the overlay, each address of
//     it in some entry, counts nothing under this arm: the overlay is the space
//     the mesh numbers its own nodes from, and a route inside it carries traffic
//     to mesh addresses alone, however wide. On linux the policy rule at 5110
//     looks the overlay up in the mesh's table, ahead of the reconciler's
//     lookup of main at 5410, and routing.md's "Where a lookup ends on Linux"
//     gives where such a lookup ends. The antispoof filter reads the overlay as
//     the same union.
//
//   - Any prefix containing the family's unspecified address, however small.
//     That is the darwin kernel's own trigger, which
//     TestDarwinStrandsABoundSocketOnlyThroughTheZeroAddress keeps: a socket
//     bound with IP_BOUND_IF loses a destination exactly when the tun's
//     unscoped routes best-match both that destination and the all-zeros
//     address of its family. The scoped lookup falls back to a longest-prefix
//     match on the unspecified address and requires the answer to be on the
//     bound interface, so a route as small as 0.0.0.0/24 out of the tun takes
//     the fallback away. 0.0.0.0/24 with 192.0.2.0/24 strands, but 64.0.0.0/2
//     with 192.0.2.0/24 does not.
//
// The second arm makes this a property of the set rather than of one route: no
// set can cover a family without some member containing that family's zero
// address, so holding those back breaks every full cover and restores the
// kernel's fallback.
func CapturesTheMachine(prefix netip.Prefix, overlay []Prefix) bool {
	if HoldsUnspecified(prefix) {
		return true
	}
	floor := MinSubnetBits6
	if prefix.Addr().Is4() {
		floor = MinSubnetBits4
	}
	return prefix.Bits() < floor && !insideOverlay(prefix.Masked(), overlay)
}

// Exit names why a node is an exit, which withholds every route
// CapturesTheMachine counts and never runs cap.exit: the first prefix cap.egress
// advertises that it counts, the first cap.route announces that it counts, and
// an egress segment of cap.segment. Its zero value is a node that is none.
type Exit struct {
	Advertised, Announced netip.Prefix
	EgressSegment         bool
}

// ExitOf names why a node advertising and announcing these prefixes, holding
// an egress segment or not, is an exit under overlay
func ExitOf(advertised, announced []netip.Prefix, egressSegment bool, overlay []Prefix) Exit {
	counts := func(prefix netip.Prefix) bool { return CapturesTheMachine(prefix, overlay) }
	exit := Exit{EgressSegment: egressSegment}
	if at := slices.IndexFunc(advertised, counts); at >= 0 {
		exit.Advertised = advertised[at]
	}
	if at := slices.IndexFunc(announced, counts); at >= 0 {
		exit.Announced = announced[at]
	}
	return exit
}

// Is reports a node that is an exit
func (e Exit) Is() bool { return e.Advertised.IsValid() || e.Announced.IsValid() || e.EgressSegment }

// InsideOverlay reports each address of prefix lying in some entry of the
// overlay, the test CapturesTheMachine makes
func InsideOverlay(prefix netip.Prefix, overlay []Prefix) bool {
	return insideOverlay(prefix.Masked(), overlay)
}

// insideOverlay reports each address of a masked prefix lying in some entry of
// the overlay
func insideOverlay(prefix netip.Prefix, overlay []Prefix) bool {
	split := false
	for _, entry := range overlay {
		if entry.Bits() <= prefix.Bits() && entry.Contains(prefix.Addr()) {
			return true
		}
		split = split || prefix.Contains(entry.Addr())
	}
	if !split {
		return false
	}
	// an entry lies within the prefix and covers only part of it, which leaves
	// each half to be covered on its own
	high := prefix.Addr().AsSlice()
	high[prefix.Bits()/8] |= 0x80 >> (prefix.Bits() % 8)
	upper, _ := netip.AddrFromSlice(high)
	return insideOverlay(netip.PrefixFrom(prefix.Addr(), prefix.Bits()+1), overlay) &&
		insideOverlay(netip.PrefixFrom(upper, prefix.Bits()+1), overlay)
}

// HoldsUnspecified reports a prefix holding its family's all-zeros address.
func HoldsUnspecified(prefix netip.Prefix) bool { return prefix.Masked().Addr().IsUnspecified() }

// Unroutable names, as a clause following the prefix, a class of addresses the
// mesh forwards no unicast packet from or to: when one or more classes cover
// every address of prefix, whole is true. Otherwise it names the first class
// in order holding one of its addresses, empty for none. A list of the mesh's
// own addresses takes no prefix holding any such address, and the host's routes
// into the mesh take no route covered whole, since the data path forwards no
// unicast packet anywhere in it.
func Unroutable(prefix netip.Prefix) (reason string, whole bool) {
	prefix = prefix.Masked()
	for _, class := range unroutableClasses {
		switch {
		// a class holding the prefix whole names it ahead of one holding a part,
		// since the limited broadcast lies in class E
		case class.Bits() <= prefix.Bits() && class.Contains(prefix.Addr()):
			return class.reason, true
		case reason == "" && class.Overlaps(prefix):
			reason = class.reason
		}
	}
	if reason == "" {
		return "", false
	}
	return reason, unroutableWhole(prefix)
}

// unroutableWhole checks coverage by splitting only prefixes that overlap a
// class but are not contained in one.
func unroutableWhole(prefix netip.Prefix) bool {
	overlaps := false
	for _, class := range unroutableClasses {
		if class.Bits() <= prefix.Bits() && class.Contains(prefix.Addr()) {
			return true
		}
		overlaps = overlaps || class.Overlaps(prefix)
	}
	if !overlaps || prefix.Bits() == prefix.Addr().BitLen() {
		return false
	}
	bits := prefix.Bits() + 1
	upper := prefix.Addr()
	if upper.Is4() {
		bytes := upper.As4()
		bytes[(bits-1)/8] |= 1 << (7 - (bits-1)%8)
		upper = netip.AddrFrom4(bytes)
	} else {
		bytes := upper.As16()
		bytes[(bits-1)/8] |= 1 << (7 - (bits-1)%8)
		upper = netip.AddrFrom16(bytes)
	}
	return unroutableWhole(netip.PrefixFrom(prefix.Addr(), bits)) &&
		unroutableWhole(netip.PrefixFrom(upper, bits))
}

// unroutableClasses are the classes Unroutable names, in its order: RFC 1122
// section 3.2.1.3, RFC 1112 section 4 and RFC 3927 for IPv4, RFC 4291 sections
// 2.4 and 2.5.5.2 for IPv6
var unroutableClasses = []struct {
	netip.Prefix
	reason string
}{
	{netip.MustParsePrefix("0.0.0.0/8"), "holds addresses of this network, 0.0.0.0/8, which name the sender's own network"},
	{netip.MustParsePrefix("127.0.0.0/8"), "holds loopback addresses, 127.0.0.0/8, which belong to the host"},
	{netip.MustParsePrefix("169.254.0.0/16"), "holds link-local addresses, 169.254.0.0/16, which name the link they arrive on"},
	{netip.MustParsePrefix("224.0.0.0/4"), "holds multicast addresses, 224.0.0.0/4, which name a group rather than a host"},
	{netip.MustParsePrefix("255.255.255.255/32"), "holds the limited broadcast address 255.255.255.255, which names every host of the link"},
	{netip.MustParsePrefix("240.0.0.0/4"), "holds class E addresses, 240.0.0.0/4, which are reserved and name no host"},
	{netip.MustParsePrefix("::/128"), "holds the unspecified address ::, which names no host"},
	{netip.MustParsePrefix("::1/128"), "holds the loopback address ::1, which belongs to the host"},
	{netip.MustParsePrefix("::ffff:0:0/96"), "holds IPv4-mapped addresses, ::ffff:0:0/96, which stand for IPv4 addresses inside a host"},
	{netip.MustParsePrefix("fe80::/10"), "holds link-local addresses, fe80::/10, which name the link they arrive on"},
	{netip.MustParsePrefix("ff00::/8"), "holds multicast addresses, ff00::/8, which name a group rather than a host"},
}

// Addr is one address, with no prefix length and no zone. Every field written
// as one names a host, a segment or a source and never a link, so a zone is
// refused by name rather than carried somewhere it means nothing.
type Addr struct{ netip.Addr }

// AddrFrom carries a parsed address into the file's spelling of one. An
// address carrying a zone has no spelling, and every marshaller refuses it.
// Only tests call it, those of internal/client, internal/config,
// internal/egress, internal/egress/egresstest, internal/egress/kernel,
// internal/kernel, internal/netstack, schema and srv6.
func AddrFrom(address netip.Addr) Addr { return Addr{address} }

func ParseAddr(s string) (Addr, error) {
	address, err := netip.ParseAddr(s)
	if err != nil {
		return Addr{}, err
	}
	if address.Zone() != "" {
		return Addr{}, fmt.Errorf("address %q carries a zone, and an address written here names no link", s)
	}
	if canonical := address.String(); canonical != s {
		return Addr{}, fmt.Errorf("address %q is not canonical, write %q", s, canonical)
	}
	return Addr{address}, nil
}

// MustAddr is ParseAddr for a literal written in this tree. Only tests call it,
// those of internal/client, internal/config, internal/egress,
// internal/egress/kernel, internal/kernel, internal/netstack, schema and srv6.
func MustAddr(s string) Addr {
	address, err := ParseAddr(s)
	if err != nil {
		panic(err)
	}
	return address
}

// IsZero is Prefix.IsZero for an address, and is there for the same reason.
func (a Addr) IsZero() bool { return !a.IsValid() }

func (a *Addr) UnmarshalText(text []byte) error {
	parsed, err := ParseAddr(string(text))
	if err != nil {
		return err
	}
	*a = parsed
	return nil
}

func (a Addr) MarshalText() ([]byte, error) {
	if !a.IsValid() {
		return nil, fmt.Errorf("schema: an address carrying no value has no spelling")
	}
	// Refused rather than written, since no decoder here reads one back.
	if a.Zone() != "" {
		return nil, fmt.Errorf("schema: address %s carries a zone, which has no spelling", a.Addr)
	}
	return []byte(a.String()), nil
}

// AppendText is Prefix.AppendText for an address, and is there for the same
// reason.
func (a Addr) AppendText(b []byte) ([]byte, error) {
	text, err := a.MarshalText()
	if err != nil {
		return b, err
	}
	return append(b, text...), nil
}

func (a *Addr) UnmarshalYAML(value *yaml.Node) error {
	return Scalar(value, "an address such as 2001:db8::1", a)
}

// TableID is a routing table. A file writes it as a number, and String names
// the tables the kernel reserves, so a debug view of a rule reads "main"
// rather than 254.
type TableID uint32

// Reserved table numbers, from linux/rtnetlink.h. Named here rather than taken
// from x/sys so this package still builds on every platform.
const (
	TableDefault TableID = 253
	TableMain    TableID = 254
	TableLocal   TableID = 255
)

func (t TableID) String() string {
	switch t {
	case TableMain:
		return "main"
	case TableLocal:
		return "local"
	case TableDefault:
		return "default"
	}
	return strconv.FormatUint(uint64(t), 10)
}

func (t *TableID) UnmarshalText(text []byte) error {
	// Read as a signed integer and held to the range of a table, because the
	// toml decoder hands an integer over as the number it is: a toml file
	// writing "+200" or "-0" reaches this as 200 or 0, and the yaml decoder
	// passes the same words through as written.
	number, err := strconv.ParseInt(string(text), 0, 64)
	if err != nil || number < 0 || number > math.MaxUint32 {
		return fmt.Errorf("table %q is not a number", text)
	}
	*t = TableID(number)
	return nil
}

func (t TableID) MarshalText() ([]byte, error) {
	return strconv.AppendUint(nil, uint64(t), 10), nil
}

// UnmarshalJSON is Duration.UnmarshalJSON for a table
func (t *TableID) UnmarshalJSON(data []byte) error {
	return scalarJSON(data, "a table as a number", t)
}

func (t *TableID) UnmarshalYAML(value *yaml.Node) error {
	return Scalar(value, "a table as a number", t)
}

// Announce is one prefix a node puts into the mesh, either bare or carrying
// the source prefix it is reachable from:
//
//	announce:
//	  - 2001:db8::/48
//	  - { prefix: "::/0", from: 2001:db8::/48 }
//
// What the pair may say is decided where the announcement is made.
type Announce struct {
	Prefix Prefix `yaml:"prefix" json:"prefix" toml:"prefix"`
	From   Prefix `yaml:"from,omitempty" json:"from,omitzero" toml:"from,omitempty"`
}

func (a Announce) String() string {
	if !a.From.IsValid() {
		return a.Prefix.String()
	}
	return a.Prefix.String() + " from " + a.From.String()
}

func (a *Announce) UnmarshalText(text []byte) error {
	// The bare spelling alone. A mapping reaches whichever decoder can carry
	// one, UnmarshalYAML under yaml.v3 and UnmarshalTOML under toml.
	return a.Prefix.UnmarshalText(text)
}

func (a *Announce) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind == yaml.ScalarNode {
		return Scalar(value, "an announcement", a)
	}
	if value.Kind != yaml.MappingNode {
		return fmt.Errorf("line %d: an announcement is a prefix or a prefix and from mapping, not %s", value.Line, nodeKind(value.Kind))
	}
	// Walked by hand rather than decoded into a helper struct: a nested
	// decoder does not inherit the outer one's rejection of unknown fields.
	// The walk makes two more of the strict decoder's moves on a mapping. It
	// refuses a key written twice, where taking the last would announce
	// something the file names alongside another, and it reads through an
	// alias, in a key as in a value. A merge key, which the decoder takes as
	// well, is refused here as an unknown field rather than followed.
	//
	// A key written as an alias is compared by the name its anchor gives it,
	// and a refusal names the line the key is written on rather than the
	// anchor's, which may sit in another mapping altogether. A key written
	// twice is then refused at its second spelling, naming its first.
	read := make(map[string]int, 2)
	for i := 0; i+1 < len(value.Content); i += 2 {
		written := value.Content[i]
		key, item := Followed(written), Followed(value.Content[i+1])
		if line, twice := read[key.Value]; twice {
			return fmt.Errorf("line %d: mapping key %q already defined at line %d", written.Line, key.Value, line)
		}
		read[key.Value] = written.Line
		target, err := a.field(key.Value)
		if err != nil {
			return fmt.Errorf("line %d: %w", written.Line, err)
		}
		if err := target.UnmarshalYAML(item); err != nil {
			return err
		}
	}
	return a.complete()
}

// UnmarshalTOML takes the same two spellings under the other decoder, which
// hands over the value it decoded rather than a node. A type implementing this
// is told nothing about unknown keys either, so the walk below refuses them the
// way the yaml walk does.
func (a *Announce) UnmarshalTOML(data any) error { return a.decoded(data, "table") }

// UnmarshalJSON takes the two spellings under encoding/json, which is how the
// control plane reads an announcement. Without it json takes the bare form
// through UnmarshalText and refuses the mapping outright, so the file and the
// wire form would be two schemas rather than one. The decoded value is the
// same pair of shapes the toml decoder hands over, so the walk is shared.
func (a *Announce) UnmarshalJSON(data []byte) error {
	var written any
	if err := json.Unmarshal(data, &written); err != nil {
		return err
	}
	return a.decoded(written, "object")
}

// decoded walks the mapping form for a decoder that hands over a value rather
// than a node. shape names a mapping the way that decoder's own documentation
// does, so a refusal names the thing the operator was writing.
func (a *Announce) decoded(data any, shape string) error {
	switch value := data.(type) {
	case string:
		return a.UnmarshalText([]byte(value))
	case map[string]any:
		// prefix first, which is the order the yaml walk takes and the order
		// Routes.Validate checks in, so an entry whose prefix and from are
		// both wrong names the same half whichever decoder read it. The rest
		// is sorted, so an entry with two typos names the same one every time.
		for _, key := range append([]string{"prefix", "from"}, otherKeys(value)...) {
			written, present := value[key]
			if !present {
				continue
			}
			target, err := a.field(key)
			if err != nil {
				return err
			}
			text, ok := written.(string)
			if !ok {
				return fmt.Errorf("announce %s is %T, and a prefix is written as a string", key, written)
			}
			if err := target.UnmarshalText([]byte(text)); err != nil {
				return err
			}
		}
		return a.complete()
	}
	return fmt.Errorf("an announcement is a prefix or a prefix and from %s, not %T", shape, data)
}

// otherKeys is every key an announcement does not name, in one order.
func otherKeys(value map[string]any) []string {
	out := make([]string, 0, len(value))
	for key := range value {
		if key != "prefix" && key != "from" {
			out = append(out, key)
		}
	}
	slices.Sort(out)
	return out
}

func (a *Announce) field(name string) (*Prefix, error) {
	switch name {
	case "prefix":
		return &a.Prefix, nil
	case "from":
		return &a.From, nil
	}
	return nil, fmt.Errorf("announce: unknown field %q", name)
}

func (a *Announce) complete() error {
	if !a.Prefix.IsValid() {
		return fmt.Errorf("announce: prefix is required")
	}
	return nil
}

// MarshalYAML writes the shorter of the two spellings, so a rendered
// announcement reads the way an operator writes one.
//
// There is deliberately no MarshalText beside it: the toml encoder takes a text
// marshaler ahead of a struct's own fields, and an announcement carrying a
// source has no text form, so the source would be dropped on the way out.
func (a Announce) MarshalYAML() (any, error) {
	if a.From.IsZero() {
		// Through the prefix's own marshaller, which refuses a prefix with no
		// spelling rather than writing the "invalid Prefix" String gives.
		return a.Prefix, nil
	}
	return struct {
		Prefix Prefix `yaml:"prefix"`
		From   Prefix `yaml:"from"`
	}{a.Prefix, a.From}, nil
}

// Scalar decodes one yaml scalar through the text half, so both decoders read
// the same spellings and only the wrapping differs. It is exported because a
// capability package with a scalar of its own, a behavior or a link quality,
// needs the same dispatch and the same refusal for a mapping written where a
// word belongs.
func Scalar(value *yaml.Node, want string, target interface{ UnmarshalText([]byte) error }) error {
	if value.Kind != yaml.ScalarNode {
		return fmt.Errorf("line %d: %s is a scalar, not %s", value.Line, want, nodeKind(value.Kind))
	}
	if err := target.UnmarshalText([]byte(value.Value)); err != nil {
		return fmt.Errorf("line %d: %w", value.Line, err)
	}
	return nil
}

// scalarJSON is Scalar for encoding/json: a string goes through the text half,
// and so does a bare number, by the digits written, the same digits the yaml
// decoder hands the text half for the same document read from a .json file.
// null leaves the value as it was, as encoding/json does for a text
// unmarshaler, and anything else is refused by what it is.
func scalarJSON(data []byte, want string, target interface{ UnmarshalText([]byte) error }) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var written any
	if err := decoder.Decode(&written); err != nil {
		return err
	}
	switch value := written.(type) {
	case nil:
		return nil
	case string:
		return target.UnmarshalText([]byte(value))
	case json.Number:
		return target.UnmarshalText([]byte(value))
	}
	return fmt.Errorf("%s is written as a string or a number, not %T", want, written)
}

// Followed is the node an alias names, which the decoder reads in its place
// before it hands a node to an unmarshaler, and which a walk of the same
// document has to read the same way.
func Followed(node *yaml.Node) *yaml.Node {
	for node.Kind == yaml.AliasNode && node.Alias != nil {
		node = node.Alias
	}
	return node
}

func nodeKind(kind yaml.Kind) string {
	switch kind {
	case yaml.MappingNode:
		return "a mapping"
	case yaml.SequenceNode:
		return "a sequence"
	case yaml.AliasNode:
		return "an alias"
	}
	return "a document"
}
