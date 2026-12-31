// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"cmp"
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/schema"
)

// flowLabRules is the rules of an exit under a path in takenLab's namespace, with new flows from flowPorts, and beside the tun's own
// addresses a prefix of each family that the exit forwards for
func flowLabRules() []DumpedRule {
	own := []netip.Prefix{prefix("192.0.2.1/32"), prefix("192.0.2.64/26"), prefix("3fff::1/128"), prefix("3fff:0:0:1::/64")}
	overlay := []schema.Prefix{schema.MustPrefix("192.0.2.0/24"), schema.MustPrefix("3fff::/48")}
	var out []DumpedRule
	for _, rule := range derivedRules(takenTable, overlay, own, exitView{on: true, anExit: true, ports: flowPorts}) {
		out = append(out, rule.dumped(unix.RTPROT_STATIC))
	}
	return out
}

// flowLabHost is a destination in family that only a default holds, the tun's own address and the uplink's
func flowLabHost(family Family) (internet, own, uplink netip.Addr) {
	if family == FamilyIPv4 {
		return addr("203.0.113.200"), addr("192.0.2.1"), addr("198.51.100.2")
	}
	return addr("2001:db8:ffff::10"), addr("3fff::1"), addr("2001:db8:1::2")
}

// ask is the table of the kernel's answer to s on its way to dst
func (l *takenLab) ask(t *testing.T, s flowSend, dst netip.Addr) (uint32, error) {
	t.Helper()
	var arrival uint32
	if s.iif != linuxLoopback {
		link, err := l.conn.link(0, s.iif)
		if err != nil {
			t.Fatalf("look up %s: %v", s.iif, err)
		}
		arrival = link.index
	}
	flags := uint32(unix.RTM_F_FIB_MATCH)
	if dst.Is4() {
		flags |= unix.RTM_F_LOOKUP_TABLE
	}
	body := netlink.PutAttr(routeRequest(s.from, dst, arrival, 0, s.mark, flags), unix.RTA_IP_PROTO, []byte{s.proto})
	if s.sport != 0 {
		body = netlink.PutAttr(body, unix.RTA_SPORT, binary.BigEndian.AppendUint16(nil, s.sport))
	}
	if s.dport != 0 {
		body = netlink.PutAttr(body, unix.RTA_DPORT, binary.BigEndian.AppendUint16(nil, s.dport))
	}
	reply, err := routeAnswer(l.conn, body, dst)
	if err != nil {
		return 0, err
	}
	route, _, err := decodeMatchedRoute(reply)
	return route.Table, err
}

// cut deletes the route of table to each destination
func (l *takenLab) cut(t *testing.T, table uint8, destinations ...string) {
	t.Helper()
	for _, text := range destinations {
		destination := prefix(text)
		body := make([]byte, unix.SizeofRtMsg)
		body[0], body[1], body[4], body[6] = unix.AF_INET6, uint8(destination.Bits()), table, unix.RT_SCOPE_NOWHERE
		if destination.Addr().Is4() {
			body[0] = unix.AF_INET
		}
		body = netlink.PutAttr(body, unix.RTA_DST, netlink.AddressBytes(destination.Addr()))
		if _, err := l.conn.execute(unix.RTM_DELROUTE, unix.NLM_F_ACK, body); err != nil {
			t.Fatalf("delete %s of table %d: %v", destination, table, err)
		}
	}
}

// The kernel answers each lookup of a connect, with no source, with the source it chose and with the port it chose, from one table,
// whether main holds a default or not. With the path gone each goes to the uplink, so a connect whose path goes between two lookups
// ends there too, and without an uplink it is refused.
func TestNetlinkExitPathConnectEndsInOneTable(t *testing.T) {
	lab := openRuleLab(t, flowLabRules())
	up, err := lab.conn.link(0, "up0")
	if err != nil {
		t.Fatalf("look up up0: %v", err)
	}
	check := func(state string, path, uplink bool) {
		t.Helper()
		for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
			internet, own, _ := flowLabHost(family)
			for _, bound := range []uint16{0, 22, flowPorts.First, flowPorts.Last, 61000, 65535} {
				var want uint32
				var refused error
				switch service := bound == 22 || bound == 61000; {
				case path && !service:
					want = takenTable
				case uplink:
					want = unix.RT_TABLE_MAIN
				default:
					refused = unix.ENETUNREACH
				}
				for _, look := range []flowSend{
					{linuxLoopback, netip.Addr{}, 0, protocolTCP, bound, 443},
					{linuxLoopback, own, 0, protocolTCP, bound, 443},
					{linuxLoopback, own, 0, protocolTCP, cmp.Or(bound, flowPorts.First), 443},
				} {
					if got, err := lab.ask(t, look, internet); got != want || !errors.Is(err, refused) {
						t.Errorf("%s, %s, a connect bound to port %d: %+v is answered from table %d, %v, want %d, %v", state, family, bound, look, got, err, want, refused)
					}
				}
			}
		}
	}
	check("the path beside an uplink", true, true)
	lab.cut(t, unix.RT_TABLE_MAIN, "0.0.0.0/0", "::/0")
	check("the path with no uplink", true, false)
	lab.cut(t, takenTable, "0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1", "::/0", "::/1", "8000::/1")
	check("neither", false, false)
	writeBatchRoute(t, lab.conn, unix.RT_TABLE_MAIN, prefix("0.0.0.0/0"), batchHop{index: up.index, gateway: addr("198.51.100.1")})
	writeBatchRoute(t, lab.conn, unix.RT_TABLE_MAIN, prefix("::/0"), batchHop{index: up.index, gateway: addr("2001:db8:1::1")})
	check("the path gone beside an uplink", false, true)
}

// A send that carries the underlay's mark is answered from main where the same send without it takes the path, and the goto at 5400 is
// what keeps it there
func TestNetlinkExitPathLeavesTheUnderlayToMain(t *testing.T) {
	rules := flowLabRules()
	lab := openRuleLab(t, rules)
	for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
		internet, own, _ := flowLabHost(family)
		at := slices.IndexFunc(rules, func(rule DumpedRule) bool { return rule.Family == family && rule.Priority == priorityUnderlayPastMesh })
		if at < 0 {
			t.Fatalf("%s holds no rule at %d", family, priorityUnderlayPastMesh)
		}
		for _, plain := range []flowSend{
			{linuxLoopback, netip.Addr{}, 0, protocolTCP, 0, 443},
			{linuxLoopback, netip.Addr{}, 0, protocolUDP, 40000, 4500},
			{linuxLoopback, own, 0, protocolTCP, 40000, 443},
			{linuxLoopback, own, 0, protocolUDP, 40000, 4500},
		} {
			marked := plain
			marked.mark = schema.UnderlayMark
			answers := func(step string, send flowSend, want uint32) {
				t.Helper()
				if got, err := lab.ask(t, send, internet); got != want || err != nil {
					t.Errorf("%s, %s: %+v is answered from table %d, %v, want %d", family, step, send, got, err, want)
				}
			}
			answers("unmarked", plain, takenTable)
			answers("marked", marked, unix.RT_TABLE_MAIN)
			lab.without(t, rules[at], func() { answers("marked, without the goto", marked, takenTable) })
		}
	}
}

// What the exit forwards, what its services answer, BGP, an error it sends and a send from its uplink's address are answered from main
// beside a path that its own new flows take
func TestNetlinkExitPathLeavesWhatOthersSendToMain(t *testing.T) {
	lab := openRuleLab(t, flowLabRules())
	for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
		internet, own, uplink := flowLabHost(family)
		icmp, behind := uint8(unix.IPPROTO_ICMP), addr("192.0.2.70")
		if family == FamilyIPv6 {
			icmp, behind = unix.IPPROTO_ICMPV6, addr("3fff:0:0:1::70")
		}
		for _, c := range []struct {
			name string
			send flowSend
		}{
			{"a forwarded segment", flowSend{"lan0", behind, 0, protocolTCP, 40000, 443}},
			{"a forwarded datagram", flowSend{"lan0", behind, 0, protocolUDP, 40000, 53}},
			{"a service's answer", flowSend{linuxLoopback, own, 0, protocolTCP, 22, 40000}},
			{"a service's datagram", flowSend{linuxLoopback, own, 0, protocolUDP, 53, 40000}},
			{"a BGP session that names nothing", flowSend{linuxLoopback, netip.Addr{}, 0, protocolTCP, 0, portBGP}},
			{"a BGP session from the overlay address", flowSend{linuxLoopback, own, 0, protocolTCP, 40000, portBGP}},
			{"an echo that names nothing", flowSend{linuxLoopback, netip.Addr{}, 0, icmp, 0, 0}},
			{"an error from the overlay address", flowSend{linuxLoopback, own, 0, icmp, 0, 0}},
			{"a connect from the uplink's address", flowSend{linuxLoopback, uplink, 0, protocolTCP, 40000, 443}},
		} {
			if got, err := lab.ask(t, c.send, internet); got != unix.RT_TABLE_MAIN || err != nil {
				t.Errorf("%s, %s is answered from table %d, %v, want main", family, c.name, got, err)
			}
		}
		if got, err := lab.ask(t, flowSend{linuxLoopback, own, 0, protocolTCP, 40000, 443}, internet); got != takenTable || err != nil {
			t.Errorf("%s, a new flow of the exit's own is answered from table %d, %v, want %d", family, got, err, takenTable)
		}
	}
}
