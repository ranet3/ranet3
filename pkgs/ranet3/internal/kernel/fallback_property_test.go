// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/nftables"
	"ranet3.com/pkgs/ranet3/internal/pbt"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestFallbackWithdrawalByCause(t *testing.T) {
	// The columns are an enabled refusal, a stopped refusal and an uplink.
	policy := []struct {
		cause error
		keep  [3]bool
	}{
		{context.Canceled, [3]bool{}},
		{ErrRestart, [3]bool{true, false, false}},
		{ErrMeshFailed, [3]bool{true, true, false}},
		{ErrStartRefused, [3]bool{true, false, false}},
	}
	said := logged(t)
	pbt.Check(t, func(ht *hegel.T) {
		row := policy[hegel.Draw(ht, pbt.Spanning(0, len(policy)-1))]
		column := hegel.Draw(ht, pbt.Spanning(0, 2))
		mode := &ExitMode{Fallback: FallbackNone}
		if column == 2 {
			mode.Fallback = FallbackUplink
		}
		r, k := recordedFallback(t, mode)
		r.enabled.Store(column != 1)
		r.fallbackClear = hegel.Draw(ht, hegel.Booleans())
		r.fallbackState = hegel.Draw(ht, hegel.SampledFrom([]FallbackState{"", FallbackNotHolding, FallbackHolding, FallbackPassing}))
		standing := hegel.Draw(ht, pbt.Spanning(0, 3))
		switch standing {
		case 1, 2:
			k.fallback = &fallbackSets{tun: r.rt.Interface}
			if standing == 2 {
				k.spoiled = "another writer changed a set"
			}
		case 3:
			k.fallback = &fallbackSets{}
			k.spoiled = "one chain"
		}
		var want []string
		left := k.fallback
		verified := false
		switch {
		case r.fallbackClear:
		case row.keep[column]:
			want = []string{"list switch"}
			verified = left != nil && row.cause != ErrMeshFailed && slices.Contains([]FallbackState{FallbackHolding, FallbackPassing}, r.fallbackState)
		default:
			want, left = []string{"delete switch"}, nil
		}
		said.Reset()
		if err := r.withdraw(row.cause); err != nil {
			ht.Fatal(err)
		}
		if calls := switchCalls(k.taken()); !slices.Equal(calls, want) || k.fallback != left || strings.Contains(said.String(), "last recorded as read back as written") != verified {
			ht.Fatalf("stop for %v under policy %d made %v, want %v, switch kept %v, want %v, verified %v:\n%s", row.cause, column, calls, want, k.fallback != nil, left != nil, verified, said)
		}
	})
}

// switchPacket is one packet at a chain's hook as the chain reads it
type switchPacket struct {
	// oif is the device of the route the packet leaves by, and iif the one it
	// arrived on or, for a tunnel's outer packet at postrouting, the tunnel,
	// empty for the host's own
	oif, iif            string
	mark                uint32
	source, destination netip.Addr
	// hops is its hop limit, l4 its transport protocol, and icmpType and
	// icmpCode its first two bytes past the network header
	hops, l4, icmpType, icmpCode uint8
	// tracked is a packet conntrack holds an entry for, reply one of the
	// entry's reply direction, protocol the entry's transport protocol and
	// port the destination port of its original direction
	tracked, reply bool
	protocol       uint8
	port           uint16
	related        bool
	ctOriginal     netip.Addr
	ctReply        netip.Addr
	// local is a destination the fib types local, an address of the host's
	// own as NAT at output may give a packet whose first route left by another
	// link, as a lookup bound to one link sends out of it a packet to an
	// address another link holds, or as a rule ahead of the local table
	// forwards a packet
	local bool
}

func (p switchPacket) String() string {
	ct := "untracked"
	if p.tracked {
		ct = fmt.Sprintf("tracked reply %v protocol %d original port %d", p.reply, p.protocol, p.port)
	}
	return fmt.Sprintf("oif %q iif %q mark %#x from %s to %s local %v hop limit %d protocol %d type %d code %d related %v original %s reply %s %s", p.oif, p.iif, p.mark, p.source, p.destination, p.local, p.hops, p.l4, p.icmpType, p.icmpCode, p.related, p.ctOriginal, p.ctReply, ct)
}

// switchConfig is one drawn host: its links outside the mesh with their
// connected networks, the links forward expands to and its own prefixes the
// mesh's table throws, inbound's services as the pass hands them to the
// switch, and inbound's entries as written
type switchConfig struct {
	view     exitView
	services []Service
	entries  []Service
}

// switchModel is the independent policy for the three hooks. Forward traffic
// sourced from a thrown own prefix may leave only through a carve-out, a
// listed inbound reply, or a related error whose flow endpoints are outside.
func switchModel(c switchConfig, p switchPacket, hook uint32) bool {
	v6 := p.destination.Is6()
	switch {
	case p.oif == Loopback || p.oif == switchTun:
		return true
	case p.mark == schema.UnderlayMark:
		return true
	}
	if hook == unix.NF_INET_FORWARD {
		switch {
		case p.iif == Loopback || slices.Contains(c.view.forwarded, p.iif):
			return true
		case !slices.ContainsFunc(c.view.own, func(prefix netip.Prefix) bool { return prefix.Contains(p.source) }):
			return true
		}
	}
	switch {
	case hook != unix.NF_INET_FORWARD && p.iif != "" && p.iif != Loopback && !slices.Contains(c.view.forwarded, p.iif) && !p.local:
		return true
	case hook != unix.NF_INET_FORWARD && v6 && p.l4 == unix.IPPROTO_ICMPV6 && 133 <= p.icmpType && p.icmpType <= 136 && p.hops == 255:
		return true
	case hook != unix.NF_INET_FORWARD && p.iif == "" && v6 && p.l4 == unix.IPPROTO_ICMPV6 && p.icmpType == 2, hook != unix.NF_INET_FORWARD && p.iif == "" && !v6 && p.l4 == unix.IPPROTO_ICMP && p.icmpType == 3 && p.icmpCode == 4:
		return true
	case hook == unix.NF_INET_LOCAL_OUT && p.local:
		return true
	}
	if onTheLAN(c.view.links(), c.view.forwarded, c.view.lan, exitPassOverlay, p.destination) {
		return true
	}
	if slices.ContainsFunc(switchLocal, func(local netip.Prefix) bool { return local.Contains(p.destination) }) {
		return true
	}
	if slices.ContainsFunc(c.view.own, func(prefix netip.Prefix) bool {
		return !schema.InsideOverlay(prefix, exitPassOverlay) && prefix.Contains(p.destination)
	}) {
		return true
	}
	if p.tracked && p.reply && slices.ContainsFunc(c.entries, func(s Service) bool {
		protocol := map[string]uint8{"tcp": unix.IPPROTO_TCP, "udp": unix.IPPROTO_UDP}[s.Protocol]
		return protocol == p.protocol && s.First <= p.port && p.port <= s.Last
	}) {
		return true
	}
	if hook == unix.NF_INET_FORWARD && p.tracked && p.related &&
		!slices.ContainsFunc(c.view.own, func(prefix netip.Prefix) bool { return prefix.Contains(p.ctOriginal) || prefix.Contains(p.ctReply) }) {
		if !v6 && p.l4 == unix.IPPROTO_ICMP && slices.Contains([]uint8{3, 11, 12}, p.icmpType) {
			return true
		}
		if v6 && p.l4 == unix.IPPROTO_ICMPV6 && 1 <= p.icmpType && p.icmpType <= 4 {
			return true
		}
	}
	return false
}

// switchPrivate is the ranges an address of a connected network counts as the
// LAN inside without lan listing it: RFC 1918's, RFC 3927's, RFC 4291's
// link-local and RFC 4193's
var switchPrivate = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("fc00::/7"),
}

// onTheLAN reports destination an address outside overlay of a connected
// network of links that does not count as capturing the machine, of a link of
// forwarded or inside switchPrivate or a prefix of listed
func onTheLAN(links []Link, forwarded []string, listed []netip.Prefix, overlay []schema.Prefix, destination netip.Addr) bool {
	holds := func(prefix netip.Prefix) bool { return prefix.Contains(destination) }
	if slices.ContainsFunc(overlay, func(o schema.Prefix) bool { return holds(o.Prefix) }) {
		return false
	}
	private := slices.ContainsFunc(switchPrivate, holds) || slices.ContainsFunc(listed, holds)
	for _, link := range links {
		if !private && !slices.Contains(forwarded, link.Name) {
			continue
		}
		for _, prefix := range link.Prefixes {
			network := prefix.Masked()
			if !schema.CapturesTheMachine(network, overlay) && network.Contains(destination) {
				return true
			}
		}
	}
	return false
}

// switchLocal is link-local, multicast and the limited broadcast, which the
// chain passes by any link
var switchLocal = []netip.Prefix{
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("224.0.0.0/4"), netip.MustParsePrefix("255.255.255.255/32"),
	netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("ff00::/8"),
}

// switchTun is the drawn host's tun
const switchTun = "ranet3"

// switchSet is one set a rule reads, with the elements it is filled with
type switchSet struct {
	set      nftables.Set
	elements []nftables.Interval
}

// switchSets is every set a rule of s reads, by the ID its lookup names it by
func switchSets(t testing.TB, s fallbackSets, rules []fallbackRule) map[uint32]switchSet {
	t.Helper()
	out := map[uint32]switchSet{}
	elements := s.elements()
	for _, set := range fallbackNamed {
		out[set.ID] = switchSet{set, elements[set.Name]}
	}
	for _, rule := range rules {
		if rule.anonymous == nil {
			continue
		}
		if _, taken := out[rule.anonymous.ID]; taken {
			t.Fatalf("two sets carry the ID %d", rule.anonymous.ID)
		}
		out[rule.anonymous.ID] = switchSet{*rule.anonymous, rule.members}
	}
	return out
}

// header is the packet's network header as far as the chain reads it, its hop
// limit and destination at the offsets the family puts them, and transport the
// first bytes past it
func (p switchPacket) header() []byte {
	if p.destination.Is4() {
		header := make([]byte, 20)
		header[0], header[8], header[9] = 0x45, p.hops, p.l4
		copy(header[12:], p.source.AsSlice())
		copy(header[16:], p.destination.AsSlice())
		return header
	}
	header := make([]byte, 40)
	header[0], header[6], header[7] = 0x60, p.l4, p.hops
	copy(header[24:], p.destination.AsSlice())
	copy(header[8:], p.source.AsSlice())
	return header
}

func (p switchPacket) transport() []byte { return []byte{p.icmpType, p.icmpCode, 0, 0, 0, 0, 0, 0} }

// switchIndex is the index of the device a forwarded packet arrived on, any
// device's alike to a rule comparing it with zero
const switchIndex = 7

// evaluate runs the chain's encoded rules in order over p as nf_tables does:
// the first rule to reach a verdict decides, a load or a comparison that fails
// ends a rule undecided, and a packet no rule decides meets the accept
// policy. It fails the test on any expression or attribute it does not model.
func evaluate(t testing.TB, rules []fallbackRule, sets map[uint32]switchSet, p switchPacket) bool {
	t.Helper()
	for _, rule := range rules {
		if code, decided := evaluateRule(t, rule.expressions, sets, p); decided {
			return code == nftables.Accept
		}
	}
	return true
}

func evaluateRule(t testing.TB, expressions [][]byte, sets map[uint32]switchSet, p switchPacket) (uint32, bool) {
	t.Helper()
	var register []byte
	for _, expression := range expressions {
		elements := nftables.Nested(expression)
		if len(elements) != 1 || elements[0].Kind != unix.NFTA_LIST_ELEM {
			t.Fatalf("an expression is no list element: %x", expression)
		}
		var name string
		fields := map[uint16][]byte{}
		for _, field := range nftables.Nested(elements[0].Value) {
			switch field.Kind {
			case unix.NFTA_EXPR_NAME:
				name = unix.ByteSliceToString(field.Value)
			case unix.NFTA_EXPR_DATA:
				for _, inner := range nftables.Nested(field.Value) {
					fields[inner.Kind] = inner.Value
				}
			}
		}
		for field := range fields {
			if !slices.Contains(switchModeled[name], field) {
				t.Fatalf("a %q expression carries attribute %d, which the evaluator does not model", name, field)
			}
		}
		switch name {
		case "meta":
			switchRegister(t, name, fields[unix.NFTA_META_DREG])
			switch key := switchBE32(t, fields[unix.NFTA_META_KEY]); key {
			case unix.NFT_META_OIFNAME:
				register = nftables.InterfaceName(p.oif)
			case unix.NFT_META_IIFNAME:
				register = nftables.InterfaceName(p.iif)
			case unix.NFT_META_IIF:
				var index uint32
				if p.iif != "" {
					index = switchIndex
				}
				register = binary.NativeEndian.AppendUint32(nil, index)
			case unix.NFT_META_MARK:
				register = binary.NativeEndian.AppendUint32(nil, p.mark)
			case unix.NFT_META_NFPROTO:
				register = []byte{map[bool]uint8{true: unix.NFPROTO_IPV4, false: unix.NFPROTO_IPV6}[p.destination.Is4()]}
			case unix.NFT_META_L4PROTO:
				register = []byte{p.l4}
			default:
				t.Fatalf("meta loads key %d, which the evaluator does not model", key)
			}
		case "payload":
			switchRegister(t, name, fields[unix.NFTA_PAYLOAD_DREG])
			header := p.header()
			switch base := switchBE32(t, fields[unix.NFTA_PAYLOAD_BASE]); base {
			case unix.NFT_PAYLOAD_NETWORK_HEADER:
			case unix.NFT_PAYLOAD_TRANSPORT_HEADER:
				header = p.transport()
			default:
				t.Fatalf("payload loads from base %d, neither the network nor the transport header", base)
			}
			offset, length := int(switchBE32(t, fields[unix.NFTA_PAYLOAD_OFFSET])), int(switchBE32(t, fields[unix.NFTA_PAYLOAD_LEN]))
			if offset+length > len(header) {
				return 0, false
			}
			register = slices.Clone(header[offset : offset+length])
		case "ct":
			switchRegister(t, name, fields[unix.NFTA_CT_DREG])
			// a packet with no entry ends the rule at every key the chain reads
			if !p.tracked {
				return 0, false
			}
			direction, directed := fields[unix.NFTA_CT_DIRECTION]
			switch key := switchBE32(t, fields[unix.NFTA_CT_KEY]); {
			case key == unix.NFT_CT_STATE && !directed:
				var state uint32 = 1 << 1
				if p.related {
					state = 1 << 2
				}
				register = binary.NativeEndian.AppendUint32(nil, state)
			case (key == unix.NFT_CT_SRC_IP || key == unix.NFT_CT_SRC_IP6) && directed:
				address := p.ctOriginal
				if bytes.Equal(direction, []byte{nftables.CTReply}) {
					address = p.ctReply
				} else if !bytes.Equal(direction, []byte{nftables.CTOriginal}) {
					t.Fatalf("ct loads an unknown direction %x", direction)
				}
				register = address.AsSlice()
			case key == unix.NFT_CT_DIRECTION && !directed:
				register = []byte{map[bool]uint8{true: nftables.CTReply, false: nftables.CTOriginal}[p.reply]}
			case key == unix.NFT_CT_PROTOCOL && !directed:
				register = []byte{p.protocol}
			case key == unix.NFT_CT_PROTO_DST && directed && bytes.Equal(direction, []byte{nftables.CTOriginal}):
				register = binary.BigEndian.AppendUint16(nil, p.port)
			default:
				t.Fatalf("ct loads key %d with direction %x, which the evaluator does not model", key, direction)
			}
		case "bitwise":
			switchRegister(t, name, fields[unix.NFTA_BITWISE_SREG])
			switchRegister(t, name, fields[unix.NFTA_BITWISE_DREG])
			mask, xor := switchValue(fields[unix.NFTA_BITWISE_MASK]), switchValue(fields[unix.NFTA_BITWISE_XOR])
			if len(register) != int(switchBE32(t, fields[unix.NFTA_BITWISE_LEN])) || len(register) != len(mask) || len(mask) != len(xor) {
				t.Fatalf("bitwise mask %x xor %x do not fit %x", mask, xor, register)
			}
			for i := range register {
				register[i] = register[i]&mask[i] ^ xor[i]
			}
		case "cmp":
			switchRegister(t, name, fields[unix.NFTA_CMP_SREG])
			want := switchValue(fields[unix.NFTA_CMP_DATA])
			if len(want) == 0 || len(want) > len(register) {
				t.Fatalf("cmp of %d bytes against a %d byte register", len(want), len(register))
			}
			equal := bytes.Equal(register[:len(want)], want)
			switch op := switchBE32(t, fields[unix.NFTA_CMP_OP]); op {
			case unix.NFT_CMP_EQ:
				if !equal {
					return 0, false
				}
			case unix.NFT_CMP_NEQ:
				if equal {
					return 0, false
				}
			default:
				t.Fatalf("cmp with operator %d, which the evaluator does not model", op)
			}
		case "lookup":
			switchRegister(t, name, fields[unix.NFTA_LOOKUP_SREG])
			held, ok := sets[switchBE32(t, fields[unix.NFTA_LOOKUP_SET_ID])]
			if !ok || unix.ByteSliceToString(fields[unix.NFTA_LOOKUP_SET]) != held.set.Name {
				t.Fatalf("lookup names the set %q by ID %d, which no set of the table is", fields[unix.NFTA_LOOKUP_SET], switchBE32(t, fields[unix.NFTA_LOOKUP_SET_ID]))
			}
			length := int(held.set.KeyLen)
			if len(register) < length {
				t.Fatalf("lookup of a %d byte key in a %d byte register", length, len(register))
			}
			key := register[:length]
			found := slices.ContainsFunc(held.elements, func(interval nftables.Interval) bool {
				return bytes.Compare(interval.First, key) <= 0 && bytes.Compare(key, interval.Last) <= 0
			})
			invert := false
			if flags, ok := fields[unix.NFTA_LOOKUP_FLAGS]; ok {
				invert = switchBE32(t, flags)&unix.NFT_LOOKUP_F_INV != 0
			}
			if found == invert {
				return 0, false
			}
		case "fib":
			switchRegister(t, name, fields[unix.NFTA_FIB_DREG])
			if result, flags := switchBE32(t, fields[unix.NFTA_FIB_RESULT]), switchBE32(t, fields[unix.NFTA_FIB_FLAGS]); result != unix.NFT_FIB_RESULT_ADDRTYPE || flags != unix.NFTA_FIB_F_DADDR {
				t.Fatalf("fib asks for result %d by flags %#x, which the evaluator does not model", result, flags)
			}
			kind := uint32(unix.RTN_UNICAST)
			if p.local {
				kind = unix.RTN_LOCAL
			}
			register = binary.NativeEndian.AppendUint32(nil, kind)
		case "counter":
		case "immediate":
			if dreg := switchBE32(t, fields[unix.NFTA_IMMEDIATE_DREG]); dreg != unix.NFT_REG_VERDICT {
				t.Fatalf("immediate loads register %d, not the verdict", dreg)
			}
			for _, data := range nftables.Nested(fields[unix.NFTA_IMMEDIATE_DATA]) {
				for _, field := range nftables.Nested(data.Value) {
					if data.Kind == unix.NFTA_DATA_VERDICT && field.Kind == unix.NFTA_VERDICT_CODE {
						return switchBE32(t, field.Value), true
					}
				}
			}
			t.Fatal("immediate carries no verdict code")
		default:
			t.Fatalf("a rule holds a %q expression, which the evaluator does not model", name)
		}
	}
	return 0, false
}

// switchModeled is the attributes the evaluator reads of each expression
var switchModeled = map[string][]uint16{
	"meta":      {unix.NFTA_META_KEY, unix.NFTA_META_DREG},
	"payload":   {unix.NFTA_PAYLOAD_DREG, unix.NFTA_PAYLOAD_BASE, unix.NFTA_PAYLOAD_OFFSET, unix.NFTA_PAYLOAD_LEN},
	"ct":        {unix.NFTA_CT_KEY, unix.NFTA_CT_DREG, unix.NFTA_CT_DIRECTION},
	"bitwise":   {unix.NFTA_BITWISE_SREG, unix.NFTA_BITWISE_DREG, unix.NFTA_BITWISE_LEN, unix.NFTA_BITWISE_MASK, unix.NFTA_BITWISE_XOR},
	"cmp":       {unix.NFTA_CMP_SREG, unix.NFTA_CMP_OP, unix.NFTA_CMP_DATA},
	"lookup":    {unix.NFTA_LOOKUP_SET, unix.NFTA_LOOKUP_SET_ID, unix.NFTA_LOOKUP_SREG, unix.NFTA_LOOKUP_FLAGS},
	"fib":       {unix.NFTA_FIB_DREG, unix.NFTA_FIB_RESULT, unix.NFTA_FIB_FLAGS},
	"counter":   {},
	"immediate": {unix.NFTA_IMMEDIATE_DREG, unix.NFTA_IMMEDIATE_DATA},
}

func switchRegister(t testing.TB, name string, value []byte) {
	t.Helper()
	if got := switchBE32(t, value); got != unix.NFT_REG_1 {
		t.Fatalf("%s names register %d where every expression of the chain shares register 1", name, got)
	}
}

func switchBE32(t testing.TB, value []byte) uint32 {
	t.Helper()
	if len(value) != 4 {
		t.Fatalf("a 32 bit attribute of %d bytes", len(value))
	}
	return binary.BigEndian.Uint32(value)
}

// switchValue is the bytes of an NFTA_DATA_VALUE nested in an attribute
func switchValue(attribute []byte) []byte {
	for _, inner := range nftables.Nested(attribute) {
		if inner.Kind == unix.NFTA_DATA_VALUE {
			return inner.Value
		}
	}
	return nil
}

// switchNetworks is the connected networks a drawn link may hold: public ones,
// one inside the overlay, one of each family wider than an overlay prefix
// with its gateway outside it, one of each family that counts as capturing
// the machine, the IPv6 one holding an overlay prefix, private and unique
// local ones, and one holding a private range
var switchNetworks = []netip.Prefix{
	netip.MustParsePrefix("198.51.100.10/25"), netip.MustParsePrefix("198.51.100.200/26"), netip.MustParsePrefix("203.0.113.70/31"),
	netip.MustParsePrefix("192.0.2.9/28"), netip.MustParsePrefix("192.0.0.1/22"), netip.MustParsePrefix("198.51.100.10/7"),
	netip.MustParsePrefix("2001:db8:a::10/64"), netip.MustParsePrefix("2001:db8:b::1/127"), netip.MustParsePrefix("3fff::9/64"),
	netip.MustParsePrefix("3fff:3000::1/18"), netip.MustParsePrefix("3ff0::1/12"), netip.MustParsePrefix("2001:db8::1/14"),
	netip.MustParsePrefix("10.1.2.3/16"), netip.MustParsePrefix("172.31.255.1/24"), netip.MustParsePrefix("172.1.2.3/8"),
	netip.MustParsePrefix("fd00:1::1/64"),
}

// switchListed is the prefixes a drawn lan may list: a public network a link
// may hold, a part of one, one holding one, one no drawn link holds, and a
// part outside the overlay of a network wider than an overlay prefix
var switchListed = []netip.Prefix{
	netip.MustParsePrefix("198.51.100.0/25"), netip.MustParsePrefix("198.51.100.192/27"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("2001:db8:a::/64"), netip.MustParsePrefix("2001:db8:c::/48"), netip.MustParsePrefix("172.0.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/23"), netip.MustParsePrefix("3fff:2000::/19"),
}

// switchOwn is the own prefixes a drawn host may throw
var switchOwn = []netip.Prefix{
	netip.MustParsePrefix("203.0.113.0/26"), netip.MustParsePrefix("203.0.113.128/32"), netip.MustParsePrefix("192.0.2.0/25"),
	netip.MustParsePrefix("2001:db8:5::/48"), netip.MustParsePrefix("2001:db8:6::1/128"), netip.MustParsePrefix("3fff:1::/64"),
}

// switchLinks is the links outside the mesh a drawn host may have
var switchLinks = []string{"eth0", "eth1", "docker0"}

// drawSwitch draws a host: each link with up to two networks, in the family
// list each network's family puts it in, a subset of the links forwarded, a
// subset of switchOwn thrown, a subset of switchListed listed and inbound's
// entries
func drawSwitch(tc *hegel.T) (switchConfig, bool) {
	var view exitView
	view.on, view.fallback = true, true
	for _, name := range switchLinks {
		var v4, v6 []netip.Prefix
		for range hegel.Draw(tc, pbt.Spanning(0, 2)) {
			network := switchNetworks[hegel.Draw(tc, pbt.Spanning(0, len(switchNetworks)-1))]
			if network.Addr().Is4() {
				v4 = append(v4, network)
			} else {
				v6 = append(v6, network)
			}
		}
		view.network.IPv4.Links = append(view.network.IPv4.Links, Link{Name: name, Prefixes: v4})
		view.network.IPv6.Links = append(view.network.IPv6.Links, Link{Name: name, Prefixes: v6})
	}
	view.forwarded = pbt.Subset(tc, switchLinks, 0, len(switchLinks))
	view.own = pbt.Subset(tc, switchOwn, 0, len(switchOwn))
	view.lan = pbt.Subset(tc, switchListed, 0, len(switchListed))
	mode := ExitMode{Fallback: FallbackNone, Inbound: drawnInbound(tc)}
	if mode.Validate() != nil {
		return switchConfig{}, false
	}
	c := switchConfig{view: view, services: mode.Normalized().Services()}
	for _, entry := range mode.Inbound {
		c.entries = append(c.entries, entryOf(tc, entry))
	}
	return c, true
}

// prefixEdges is each address at a boundary of prefix: its first and last and
// one past each
func prefixEdges(prefix netip.Prefix) []netip.Addr {
	first := prefix.Masked().Addr()
	last := lastAddress(prefix.Masked())
	out := []netip.Addr{first, last}
	if before := first.Prev(); before.IsValid() {
		out = append(out, before)
	}
	if after := last.Next(); after.IsValid() {
		out = append(out, after)
	}
	return out
}

// destinations is every address the drawn packets go to: each boundary of a
// drawn network and the gateway past its first address, of an own prefix, an
// overlay prefix and each link-local, multicast and broadcast range, and a
// host of the internet of each family
func (c switchConfig) destinations() []netip.Addr {
	var out []netip.Addr
	for _, links := range [][]Link{c.view.network.IPv4.Links, c.view.network.IPv6.Links} {
		for _, link := range links {
			for _, network := range link.Prefixes {
				out = append(out, network.Masked().Addr().Next())
				out = append(out, prefixEdges(network)...)
			}
		}
	}
	for _, prefix := range slices.Concat(c.view.own, c.view.lan, switchPrivate, SchemaPrefixes(exitPassOverlay)) {
		out = append(out, prefixEdges(prefix)...)
	}
	for _, local := range append(slices.Clone(linkLocal4), linkLocal6...) {
		out = append(out, prefixEdges(local)...)
	}
	return append(out, netip.MustParseAddr("203.0.113.9"), netip.MustParseAddr("2001:db8:f::9"))
}

// ports is every port a drawn reply's flow was opened to: each boundary of a
// listed range and one past each
func (c switchConfig) ports() []uint16 {
	out := []uint16{22}
	for _, s := range c.entries {
		out = append(out, s.First, s.Last, s.First-1, s.Last+1)
	}
	return out
}

// switchMarks is the marks a drawn packet carries: none, the underlay's, its
// neighbors, one sharing its bits, and Tailscale's bypass mark
var switchMarks = []uint32{0, schema.UnderlayMark, schema.UnderlayMark - 1, schema.UnderlayMark + 1, schema.UnderlayMark | 0x100, 0x80000}

// The chain the switch writes, run as nf_tables runs its encoded expressions
// over the sets the pass fills, gives every drawn packet the verdict the
// switch's lines give it, on drawn hosts: a packet into the tun or lo, carrying
// the underlay's mark or a neighbor of it, forwarded from a link forward
// leaves out or names or sent by the host, to each boundary of a connected
// network, the private and link-local ranges, the prefixes lan lists, the own
// prefixes, link-local, multicast and the broadcast and one past it, and
// tracked as each direction of a flow to each boundary of a listed range and
// one past it, of either protocol, its destination typed local or not, a
// quarter of them Packet Too Big or fragmentation needed.
func TestFallbackChainGivesEachPacketTheVerdictOfItsLines(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		c, valid := drawSwitch(ht)
		if !valid {
			return
		}
		s := c.view.fallbackSetsOf(switchTun, exitPassOverlay, c.services, nil, nil)
		destinations, ports := c.destinations(), c.ports()
		devices := slices.Concat([]string{Loopback, switchTun, switchTun + "0"}, switchLinks)
		incoming := slices.Concat([]string{"", "", "docker1", Loopback}, switchLinks)
		for i, chain := range fallbackChains[:2] {
			rules, err := s.rules(i)
			if err != nil {
				ht.Fatal(err)
			}
			sets := switchSets(ht, s, rules)
			for range 20 {
				p := switchPacket{
					oif:         devices[hegel.Draw(ht, pbt.Spanning(0, len(devices)-1))],
					iif:         incoming[hegel.Draw(ht, pbt.Spanning(0, len(incoming)-1))],
					mark:        switchMarks[hegel.Draw(ht, pbt.Spanning(0, len(switchMarks)-1))],
					destination: destinations[hegel.Draw(ht, pbt.Spanning(0, len(destinations)-1))],
					hops:        []uint8{1, 64, 254, 255}[hegel.Draw(ht, pbt.Spanning(0, 3))],
					l4:          []uint8{unix.IPPROTO_TCP, unix.IPPROTO_UDP, unix.IPPROTO_ICMP, unix.IPPROTO_ICMPV6}[hegel.Draw(ht, pbt.Spanning(0, 3))],
					icmpType:    switchICMPTypes[hegel.Draw(ht, pbt.Spanning(0, len(switchICMPTypes)-1))],
					icmpCode:    []uint8{0, 3, 4, 5}[hegel.Draw(ht, pbt.Spanning(0, 3))],
					tracked:     hegel.Draw(ht, pbt.Spanning(0, 3)) > 0,
					reply:       hegel.Draw(ht, pbt.Spanning(0, 1)) == 1,
					protocol:    []uint8{unix.IPPROTO_TCP, unix.IPPROTO_UDP, unix.IPPROTO_ICMP}[hegel.Draw(ht, pbt.Spanning(0, 2))],
					port:        ports[hegel.Draw(ht, pbt.Spanning(0, len(ports)-1))],
					local:       hegel.Draw(ht, pbt.Spanning(0, 1)) == 1,
				}
				if hegel.Draw(ht, pbt.Spanning(0, 3)) == 0 {
					// a Packet Too Big or a fragmentation needed of the destination's family, which the lines take from the host alone
					p.l4, p.icmpType, p.icmpCode = unix.IPPROTO_ICMPV6, 2, 0
					if p.destination.Is4() {
						p.l4, p.icmpType, p.icmpCode = unix.IPPROTO_ICMP, 3, 4
					}
				}
				if chain.Hook == unix.NF_INET_LOCAL_OUT {
					p.iif = ""
				}
				if got, want := evaluate(ht, rules, sets, p), switchModel(c, p, chain.Hook); got != want {
					ht.Fatalf("the chain %s gives %s accept %v, where its lines give %v, on a host of\n%s", chain.Name, p, got, want, c)
				}
			}
		}
	})
}

// The forward policy applies to every drawn host's own prefixes, including
// sources inside overlay that self4 and self6 deliberately do not hold.
func TestFallbackRoutedChainGivesEachPacketTheVerdictOfItsLines(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		c, valid := drawSwitch(ht)
		if !valid {
			return
		}
		s := c.view.fallbackSetsOf(switchTun, exitPassOverlay, c.services, nil, c.view.own)
		rules, err := s.rules(2)
		if err != nil {
			ht.Fatal(err)
		}
		sets := switchSets(ht, s, rules)
		check := func(name string, p switchPacket) {
			if got, want := evaluate(ht, rules, sets, p), switchModel(c, p, unix.NF_INET_FORWARD); got != want {
				ht.Fatalf("%s: routed gives %s accept %v, policy %v, on a host of\n%s", name, p, got, want, c)
			}
		}
		for _, family := range []struct {
			far, lan, link netip.Addr
			l4             uint8
			eligible       []uint8
			excluded       []uint8
		}{
			{netip.MustParseAddr("203.0.113.251"), netip.MustParseAddr("198.51.100.20"), netip.MustParseAddr("169.254.1.1"),
				unix.IPPROTO_ICMP, []uint8{3, 11, 12}, []uint8{4, 5}},
			{netip.MustParseAddr("2001:db8:ffff::1"), netip.MustParseAddr("2001:db8:a::20"), netip.MustParseAddr("fe80::1"),
				unix.IPPROTO_ICMPV6, []uint8{1, 2, 3, 4}, []uint8{5, 6}},
		} {
			var inside netip.Addr
			for _, prefix := range c.view.own {
				if prefix.Addr().Is4() == family.far.Is4() && (!inside.IsValid() || schema.InsideOverlay(prefix, exitPassOverlay)) {
					inside = prefix.Masked().Addr()
				}
			}
			if !inside.IsValid() {
				continue
			}
			p := switchPacket{
				oif: "eth0", iif: "docker1", source: inside, destination: family.far,
				tracked: true, related: true, ctOriginal: family.far, ctReply: family.far,
				l4: family.l4, icmpType: family.eligible[0],
			}
			for _, kind := range family.eligible {
				p.icmpType = kind
				for _, code := range []uint8{0, 4, 7} {
					p.icmpCode = code
					check("eligible type and code", p)
				}
			}
			for _, kind := range family.excluded {
				p.icmpType = kind
				check("excluded type", p)
			}
			p.icmpType = family.eligible[0]
			p.tracked = false
			check("no connection", p)
			p.tracked, p.related = true, false
			check("not related", p)
			p.related, p.ctOriginal = true, inside
			check("original endpoint inside", p)
			p.ctOriginal, p.ctReply = family.far, inside
			check("reply endpoint inside", p)
			p.ctReply = family.far
			p.source, p.tracked = family.far, false
			check("outside source", p)
			p.source, p.iif = inside, Loopback
			check("loopback input", p)
			if len(c.view.forwarded) > 0 {
				p.iif = c.view.forwarded[0]
				check("named forwarded input", p)
			}
			p.iif, p.oif = "docker1", switchTun
			check("tunnel output", p)
			p.oif, p.mark = "eth0", schema.UnderlayMark
			check("underlay mark", p)
			p.mark, p.destination = 0, family.lan
			check("LAN", p)
			p.destination = family.link
			check("link local", p)
			p.destination = inside
			check("own destination", p)
			p.destination = family.far
			for _, service := range c.entries {
				p.tracked, p.reply, p.protocol, p.port = true, true, map[string]uint8{"tcp": unix.IPPROTO_TCP, "udp": unix.IPPROTO_UDP}[service.Protocol], service.First
				p.ctReply = inside
				check("listed inbound reply", p)
			}
		}
	})
}

var switchICMPTypes = []uint8{1, 2, 3, 4, 132, 133, 134, 135, 136, 137}

func (c switchConfig) String() string {
	var lines []string
	for _, links := range [][]Link{c.view.network.IPv4.Links, c.view.network.IPv6.Links} {
		for _, link := range links {
			if len(link.Prefixes) > 0 {
				lines = append(lines, fmt.Sprintf("  link %s %v", link.Name, link.Prefixes))
			}
		}
	}
	lines = append(lines, fmt.Sprintf("  forwarded %v own %v lan %v services %v", c.view.forwarded, c.view.own, c.view.lan, c.services))
	return strings.Join(lines, "\n")
}

// carvedOut reports p one the switch lets leave by a link outside the mesh:
// carrying the underlay's mark, or to the LAN as onTheLAN reads it, to
// link-local, multicast or the limited broadcast, or to an own prefix the
// mirror throws
func (h interpreted) carvedOut(p fibPacket) bool {
	if p.mark == schema.UnderlayMark || slices.ContainsFunc(switchLocal, func(local netip.Prefix) bool { return local.Contains(p.destination) }) {
		return true
	}
	if slices.ContainsFunc(h.mode.own, func(own netip.Prefix) bool { return own.Contains(p.destination) }) {
		return true
	}
	return onTheLAN(h.mode.links(), h.mode.forwarded, h.mode.lan, h.rt.Overlay, p.destination)
}

// switchTunnelLink is a kernel tunnel of the host's own outside the mesh,
// which its outer packets carry as their input link at postrouting
const switchTunnelLink = "gre1"

// switchState is h's kernel in one state of the switch
type switchState struct {
	name   string
	kernel fib
}

// switchStates is h's kernel with the defaults present, as derived, with them
// retracted, the mirror less each route into the tun that counts as a default,
// and with the tun gone, the mirror less every route into it
func (h interpreted) switchStates() []switchState {
	without := func(drop func(fibRoute) bool) fib {
		tables := maps.Clone(h.kernel.tables)
		tables[DefaultTable] = slices.DeleteFunc(slices.Clone(tables[DefaultTable]), drop)
		return fib{rules: h.kernel.rules, tables: tables}
	}
	return []switchState{
		{"the defaults present", h.kernel},
		{"the defaults retracted", without(func(route fibRoute) bool {
			return route.device == tunDevice && schema.CapturesTheMachine(route.destination, h.rt.Overlay)
		})},
		{"the tun gone", without(func(route fibRoute) bool { return route.device == tunDevice })},
	}
}

// walkListed is the prefixes a drawn lan may list beside drawExitMode's links:
// the uplink's networks, br-1a's IPv4 one, and a part of eth1's
var walkListed = []netip.Prefix{
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8:a::/64"),
	netip.MustParsePrefix("203.0.113.128/26"), netip.MustParsePrefix("203.0.113.96/27"),
}

// Linux's rule walk over the derived rules under fallback = "none", in mode 2
// and in mode 3, composed with the chain the switch writes run as nf_tables runs
// it, lets out by a link
// outside the mesh only what carvedOut names, of every drawn packet of the
// host's own, its destination typed local or not, and forwarded from
// a link forward names, with the defaults present, retracted and with the tun
// gone, the tun holding an overlay address of each family and holding none of
// either in turn, beside another program's rules and tables, with a subset of
// walkListed listed by lan, to each boundary of the links' networks, the own
// prefixes and the listed ones
func TestFallbackWalkAndChainLetOutOnlyTheCarveOuts(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		build := drawInterpretedIn(t, ht, func(ht *hegel.T, overlay []schema.Prefix) exitView {
			mode := drawExitMode(ht, overlay)
			mode.on, mode.fallback = true, true
			mode.lan = pbt.Subset(ht, walkListed, 0, len(walkListed))
			return mode
		})
		h := build(nil)
		s := h.mode.fallbackSetsOf(tunDevice, h.rt.Overlay, nil, nil, nil)
		// the lines of the switch's chain at hook, none where it writes no chain there
		at := func(hook uint32) []fallbackRule {
			i := slices.IndexFunc(fallbackChains, func(chain nftables.Chain) bool { return chain.Hook == hook })
			if i < 0 {
				return nil
			}
			rules, err := s.rules(i)
			if err != nil {
				ht.Fatal(err)
			}
			return rules
		}
		postrouting, output := at(unix.NF_INET_POST_ROUTING), at(unix.NF_INET_LOCAL_OUT)
		postSets, outputSets := switchSets(ht, s, postrouting), switchSets(ht, s, output)
		// a packet of the host's own meets the chain at output with no input link, and the one at postrouting with none or, sent
		// through a kernel tunnel of its own, with the tunnel's, and a forwarded packet meets the one at postrouting alone. lookedUp
		// leaves out a destination of the host's own, but a lookup bound to the link a packet leaves by passes over the route of an
		// address another link holds, so the host's own packet meets the chains with its destination typed local too. Typed local
		// it passes output's fib line and its tunneled copy fails the forwarded line at postrouting, typed otherwise the reverse, so
		// each type alone meets one of the two lines.
		passes := func(p fibPacket, device string) bool {
			out := switchPacket{oif: device, iif: p.iif, mark: p.mark, destination: p.destination}
			if p.iif != "" {
				return evaluate(ht, postrouting, postSets, out)
			}
			for _, local := range []bool{false, true} {
				out.local = local
				tunneled := out
				tunneled.iif = switchTunnelLink
				if evaluate(ht, output, outputSets, out) && (evaluate(ht, postrouting, postSets, out) || evaluate(ht, postrouting, postSets, tunneled)) {
					return true
				}
			}
			return false
		}
		packets := h.packets(ht)
		var boundaries []netip.Addr
		for _, link := range h.mode.links() {
			for _, prefix := range link.Prefixes {
				boundaries = append(boundaries, prefixEdges(prefix)...)
			}
		}
		for _, prefix := range slices.Concat(h.mode.own, h.mode.lan) {
			boundaries = append(boundaries, prefixEdges(prefix)...)
		}
		for _, destination := range boundaries {
			if p := (fibPacket{source: uplink[destination.Is6()], destination: destination}); h.lookedUp(p) {
				packets = append(packets, p)
			}
		}
		for _, unaddressed := range [][]Family{nil, {FamilyIPv4}, {FamilyIPv6}} {
			h := build(unaddressed)
			for _, state := range h.switchStates() {
				for _, p := range packets {
					if p.iif != "" && !slices.Contains(h.mode.forwarded, p.iif) {
						continue
					}
					device := state.kernel.walk(p)
					if device == tunDevice || device == "unreachable" || device == "none" {
						continue
					}
					if passes(p, device) && !h.carvedOut(p) {
						ht.Fatalf("with %s and the tun holding no overlay address of %v, %s leaves by %s and the chain passes it\nranet3's table:\n%s\nown %v, forwarding %v over %v\nthe rules:\n%s",
							state.name, unaddressed, p, device, strings.Join(h.routes.Debug(), "\n"), h.mode.own, h.mode.forwarded, h.mode.links(), rulesText(state.kernel.rules))
					}
				}
			}
		}
	})
}
