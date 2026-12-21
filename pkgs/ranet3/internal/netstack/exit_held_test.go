// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package netstack

import (
	"bytes"
	"net/netip"
	"testing"
)

func TestExitRefusalToAddressesTheTunHolds(t *testing.T) {
	loopback := segAddr("::1")
	m, _ := heldRead("::1/128", false, false)(t, namedPeers{})
	entries := m.Steering()
	policy := entries.Lookup(ownSource[6], loopback)
	if policy == nil || len(policy.Path) != 1 {
		t.Fatal("the entry for the held loopback address needs one segment")
	}
	refusal := entries.WithRefusal()
	match := Match{Bits: 2, Counted: true}
	held := []netip.Addr{edgeInternet[4], edgeInternet[6], loopback}
	sources := map[int]netip.Addr{4: segAddr("169.254.1.1"), 6: segAddr("fe80::1")}
	reads := []struct {
		name              string
		src, dst          netip.Addr
		martian, explicit bool
	}{
		{"IPv4 unspecified", netip.IPv4Unspecified(), edgeInternet[4], true, false},
		{"IPv6 unspecified", netip.IPv6Unspecified(), edgeInternet[6], true, false},
		{"IPv4 martian source", sources[4], edgeInternet[4], true, false},
		{"IPv4 ordinary", ownSource[4], edgeInternet[4], false, false},
		{"IPv6 martian source", sources[6], edgeInternet[6], true, false},
		{"IPv6 ordinary", ownSource[6], edgeInternet[6], false, false},
		{"IPv6 martian destination with entry", ownSource[6], loopback, true, true},
	}
	for _, mode := range []struct {
		name           string
		refuse, traced bool
	}{
		{"no default", false, true},
		{"refusal", true, true},
		{"untraced refusal", true, false},
	} {
		table := entries
		if mode.refuse {
			table = refusal
		}
		for _, read := range reads {
			t.Run(mode.name+"/"+read.name, func(t *testing.T) {
				src, dst := read.src, read.dst
				var mesh *Mesh
				build := func(tb testing.TB, peers namedPeers) (*Mesh, *recordingDevice) {
					var dev *recordingDevice
					mesh, dev = heldMesh(tb, 1, nil)
					mesh.SetSteering(table)
					mesh.SetTunAddresses(held)
					mesh.SetAnswerTTL(64)
					mesh.Routes.Set(netip.Prefix{}, hostPrefix(policy.Path[0]), peers.peer(tb, "segment"))
					for _, addr := range held {
						mesh.Routes.Set(netip.Prefix{}, netip.PrefixFrom(addr, match.Bits).Masked(), Local)
					}
					// even a host route to the unspecified address counts as a default
					ownHosts(mesh, sources, map[int]netip.Addr{4: netip.IPv4Unspecified(), 6: netip.IPv6Unspecified()})
					if _, v, back := mesh.Routes.Resolve(dst, src); v != RouteLocal || back.Counted != src.IsUnspecified() {
						t.Fatalf("reverse route to %s got verdict %v and match %+v", src, v, back)
					}
					if peer, verdict, got := mesh.Routes.Resolve(src, dst); peer != nil || verdict != RouteLocal || got != match {
						t.Fatalf("the held destination resolved to %v through %s with %+v, want local with %+v", verdict, peerID(peer), got, match)
					}
					if !mesh.holdsAddress(dst) || mesh.inOverlay(dst) || martian(src, dst) != read.martian {
						t.Fatalf("unexpected address classification for %s to %s", src, dst)
					}
					if !mesh.SteeringEnabled() || (table.Lookup(src, dst) != nil) != read.explicit {
						t.Fatalf("unexpected steering entry for %s to %s", src, dst)
					}
					return mesh, dev
				}
				raw := udpPacket(src, dst, 100, false)
				if src.Is6() {
					raw = withTransportSum(raw, false)
				}
				got := readOn(t, build, bytes.Clone(raw), mode.traced)
				if s, p := mesh.SegmentCounters(), mesh.PathCounters(); s.Steered != 0 || s.Unrouted != 0 || p != (PathCounters{}) {
					t.Errorf("the read counted %+v for segments and %+v for the path", s, p)
				}
				declineHeldResult(t, got, raw, match, mode.refuse && !read.martian, mode.traced)
			})
		}
	}
}

func declineHeldResult(t *testing.T, got readResult, raw []byte, match Match, declined, traced bool) {
	t.Helper()
	src, dst, _, _ := addrsOf(raw)
	want := Explanation{Decision: TraceDeliver, Match: match}
	counts := TransitCounters{Delivered: 1}
	outcome := TraceNoAnswer
	if src.IsUnspecified() {
		want = Explanation{Decision: TraceDrop, Reason: "unowned_source", Match: match}
		counts = TransitCounters{UnownedSource: 1}
	} else if declined {
		want = Explanation{Decision: TraceAnswer, Reason: "exit_declined", Answer: "prohibited", Match: match}
		counts = TransitCounters{ExitDeclined: 1, Answered: 1}
		outcome = TraceSent
	}
	if got.to != "" || len(got.sent) != 0 || got.toward != "" {
		t.Errorf("sent %d packets to %q and predicted peer %q, want no peer", len(got.sent), got.to, got.toward)
	}
	if got.explained != want {
		t.Errorf("ExplainRead gave %+v, want %+v", got.explained, want)
	}
	if got.counted != counts {
		t.Errorf("the read counted %+v, want %+v", got.counted, counts)
	}
	if traced {
		declineHeldTrace(t, got.records, src, dst, want, outcome)
	}
	if src.IsUnspecified() {
		if len(got.written) != 0 {
			t.Errorf("the tun received %d packets from an unspecified source, want none", len(got.written))
		}
		return
	}
	if len(got.written) != 1 {
		t.Fatalf("the tun received %d packets, want one", len(got.written))
	}
	switch {
	case !declined:
		if !bytes.Equal(got.written[0], raw) {
			t.Error("the tun did not receive the original packet unchanged")
		}
	case dst.Is4():
		checkICMPv4(t, got.written[0], raw, dst, 3, 13, 0)
	default:
		checkICMPv6(t, got.written[0], raw, dst, 1, 1, 0)
	}
}

func declineHeldTrace(t *testing.T, records []TraceRecord, src, dst netip.Addr, want Explanation, outcome TraceOutcome) {
	t.Helper()
	if len(records) != 1 {
		t.Fatalf("got %d trace records, want one", len(records))
	}
	r := records[0]
	if r.Arrival != TraceArrivedTUN || r.Source != src || r.Destination != dst || r.Protocol != 17 ||
		r.From != "" || r.Next != "" || r.Segment.IsValid() || r.Fragments != 0 ||
		r.Decision != want.Decision || r.Reason != want.Reason || r.Answer != want.Answer || r.Outcome != outcome {
		t.Errorf("got trace %+v, want a tun read from %s to %s with %+v and outcome %v", r, src, dst, want, outcome)
	}
}
