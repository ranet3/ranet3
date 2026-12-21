// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package netstack

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/packet"
)

func TestExitDeclinedReadAnswerEligibility(t *testing.T) {
	udp := udpPacket(ownSource[4], transitNowhere[4], 100, false)
	fragment := bytes.Clone(udp)
	binary.BigEndian.PutUint16(fragment[6:8], 1)
	fragment = withTTL(fragment, fragment[8])

	for _, c := range []struct {
		name    string
		raw     []byte
		outcome TraceOutcome
	}{
		{"ipv4/unreachable", declineIneligibleICMP(4, 3), TraceNotAnswerable},
		{"ipv4/source_quench", declineIneligibleICMP(4, 4), TraceNotAnswerable},
		{"ipv4/redirect", declineIneligibleICMP(4, 5), TraceNotAnswerable},
		{"ipv4/time_exceeded", declineIneligibleICMP(4, 11), TraceNotAnswerable},
		{"ipv4/parameter_problem", declineIneligibleICMP(4, 12), TraceNotAnswerable},
		{"ipv4/echo", declineIneligibleICMP(4, 8), TraceSent},
		{"ipv4/noninitial_fragment", fragment, TraceNotAnswerable},
		{"ipv4/offset_zero", udp, TraceSent},
		{"ipv6/unreachable", declineIneligibleICMP(6, 1), TraceNotAnswerable},
		{"ipv6/packet_too_big", declineIneligibleICMP(6, 2), TraceNotAnswerable},
		{"ipv6/time_exceeded", declineIneligibleICMP(6, 3), TraceNotAnswerable},
		{"ipv6/parameter_problem", declineIneligibleICMP(6, 4), TraceNotAnswerable},
		{"ipv6/type_127", declineIneligibleICMP(6, 127), TraceNotAnswerable},
		{"ipv6/echo", declineIneligibleICMP(6, 128), TraceSent},
		// A link-local redirect source would stop at the scope check before exit selection.
		{"ipv6/redirect", declineIneligibleICMP(6, 137), TraceNotAnswerable},
	} {
		for _, counted := range []bool{false, true} {
			for _, traced := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/counted=%t/traced=%t", c.name, counted, traced), func(t *testing.T) {
					declineIneligibleRead(t, c.raw, counted, traced, c.outcome)
				})
			}
		}
	}
}

func declineIneligibleICMP(family int, kind byte) []byte {
	src, dst := ownSource[family], transitNowhere[family]
	var raw, message []byte
	var pseudo uint32
	if family == 4 {
		raw = icmpv4Error(src, dst, 100)
		message = raw[20:]
	} else {
		raw = icmpv6Error(src, dst, 100)
		message = raw[40:]
		pseudo = pseudoSum(raw, 40, raw[6])
	}
	message[0], message[1] = kind, 0
	binary.BigEndian.PutUint16(message[2:], 0)
	binary.BigEndian.PutUint16(message[2:], ^uint16(packet.Sum(pseudo, message)))
	return raw
}

func declineIneligibleRead(t *testing.T, raw []byte, counted, traced bool, outcome TraceOutcome) {
	t.Helper()
	family := int(raw[0] >> 4)
	switch {
	case family == 4 && raw[9] == 1:
		if sum := packet.Sum(0, raw[20:]); sum != 0xffff {
			t.Fatalf("the ICMPv4 input sums to %#04x, want 0xffff", sum)
		}
	case family == 6 && raw[6] == 58:
		if sum := packet.Sum(pseudoSum(raw, 40, 58), raw[40:]); sum != 0xffff {
			t.Fatalf("the ICMPv6 input with its pseudo-header sums to %#04x, want 0xffff", sum)
		}
	}
	src, dst := ownSource[family], transitNowhere[family]
	match := Match{Counted: counted}
	m, dev := heldMesh(t, 1, nil)
	m.SetAnswerSources(AnswerSources{})
	m.SetAnswerTTL(64)
	m.SetSteering(m.Steering().WithRefusal())
	build := func(tb testing.TB, peers namedPeers) (*Mesh, *recordingDevice) {
		tb.Helper()
		var peer *Peer
		verdict := RouteNone
		if counted {
			peer = peers.peer(tb, "exit")
			peer.SetMTU(tracedMTU)
			m.Routes.Set(netip.Prefix{}, netip.PrefixFrom(dst, 0).Masked(), peer)
			verdict = RoutePeer
		}
		if p, v, entry := m.Routes.Resolve(src, dst); p != peer || v != verdict || entry != match {
			tb.Fatalf("the read resolved to %v through %+v, want %v through %+v (peer matches %t)", v, entry, verdict, match, p == peer)
		}
		return m, dev
	}

	input := bytes.Clone(raw)
	got := readOn(t, build, input, traced)
	if !bytes.Equal(input, raw) {
		t.Error("the read changed the original packet")
	}
	if got.toward != "" || got.to != "" || len(got.sent) != 0 {
		t.Errorf("the declined read selected %q and sent %d packets to %q", got.toward, len(got.sent), got.to)
	}
	// Prediction leaves the outcome at TraceNoAnswer even when the builder will refuse the packet.
	want := Explanation{Decision: TraceAnswer, Reason: "exit_declined", Answer: "prohibited", Match: match}
	if got.explained != want {
		t.Errorf("ExplainRead gave %+v, want %+v", got.explained, want)
	}
	counts := TransitCounters{ExitDeclined: 1}
	if outcome == TraceSent {
		counts.Answered = 1
	}
	if got.counted != counts {
		t.Errorf("the read counted %+v, want %+v", got.counted, counts)
	}
	if traced {
		if len(got.records) != 1 {
			t.Errorf("the trace recorded %d decisions, want one", len(got.records))
		} else if r := got.records[0]; r.Arrival != TraceArrivedTUN || r.Source != src || r.Destination != dst ||
			r.Decision != TraceAnswer || r.Reason != "exit_declined" || r.Answer != "prohibited" || r.Outcome != outcome ||
			r.From != "" || r.Next != "" || r.Segment != (netip.Addr{}) || r.Fragments != 0 {
			t.Errorf("the trace recorded %+v, want a prohibited answer from the declined read with outcome %v", r, outcome)
		}
	}
	if outcome == TraceNotAnswerable {
		untouched(t, m)
		if len(got.written) != 0 {
			t.Errorf("the ineligible read wrote %d packets to the tun, want none", len(got.written))
		}
		return
	}
	if held(t, &m.icmpLimit) != 1 || m.icmpLimit.node.full.Load() == 0 {
		t.Error("the eligible read did not draw from both ICMP limits")
	}
	if len(got.written) != 1 {
		t.Fatalf("the eligible read wrote %d packets to the tun, want one", len(got.written))
	}
	if family == 4 {
		checkICMPv4(t, got.written[0], raw, dst, 3, 13, 0)
	} else {
		checkICMPv6(t, got.written[0], raw, dst, 1, 1, 0)
	}
}
