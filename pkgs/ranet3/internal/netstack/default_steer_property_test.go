// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package netstack

import (
	"bytes"
	"net/netip"
	"slices"
	"testing"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/pbt"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

// steerEntry is one entry of the model's table, its value aside
type steerEntry struct{ source, destination netip.Prefix }

// modelMatch is the entry RFC 9079 section 4 prefers for a packet from source to destination among entries, by
// "destination-first ordering, where routing table entry R1 is preferred to routing table entry R2 when either R1's destination prefix is more specific than R2's
// or the destination prefixes are equal and R1's source prefix is more specific than R2's", an entry with no source prefix matching every source
func modelMatch(entries []steerEntry, source, destination netip.Addr) (steerEntry, bool) {
	sourceBits := func(e steerEntry) int {
		if !e.source.IsValid() {
			return -1
		}
		return e.source.Bits()
	}
	best, found := steerEntry{}, false
	for _, e := range entries {
		if !e.destination.Contains(destination) || e.source.IsValid() && !e.source.Contains(source) {
			continue
		}
		if !found || e.destination.Bits() > best.destination.Bits() || e.destination.Bits() == best.destination.Bits() && sourceBits(e) > sourceBits(best) {
			best, found = e, true
		}
	}
	return best, found
}

// modelSteered is transit section 5.5's three steps for a packet no cap.segment steer entry claims, with section 5.5's overlay case
// the path takes a destination outside the overlay that no entry covers, or whose preferred entry counts as a default
func modelSteered(entries []steerEntry, overlay []schema.Prefix, source, destination netip.Addr) bool {
	for _, prefix := range overlay {
		if prefix.Contains(destination) {
			return false
		}
	}
	e, found := modelMatch(entries, source, destination)
	return !found || schema.CapturesTheMachine(e.destination, overlay)
}

// modelUnowned is the owned-source rule for a source outside the overlay that no entry of this node's own covers, while an exit path is set
// forged where the entry a reply from destination to source prefers routes it elsewhere and counts as no default, RFC 3704 section 2.2's strict check
// else unowned where the packet would leave the mesh through an exit: the entry it prefers counts as a default, inside the overlay or not,
// or no entry covers a destination outside the overlay, which the path takes
func modelUnowned(entries []steerEntry, overlay []schema.Prefix, source, destination netip.Addr) (forged, unowned bool) {
	if reply, found := modelMatch(entries, destination, source); found && !schema.CapturesTheMachine(reply.destination, overlay) {
		return true, false
	}
	if e, found := modelMatch(entries, source, destination); found {
		return false, schema.CapturesTheMachine(e.destination, overlay)
	}
	return false, !slices.ContainsFunc(overlay, func(prefix schema.Prefix) bool { return prefix.Contains(destination) })
}

type defaultSteerRoute struct {
	steerEntry
	via *Peer
}

type defaultSteerRead struct{ source, destination netip.Addr }

type defaultSteerState string

const (
	modelExitOff     defaultSteerState = "off"
	modelExitPath    defaultSteerState = "path"
	modelExitRefusal defaultSteerState = "refusal"
)

// A counted winner requires an owned source even inside the overlay.
// On a miss only a real path can take a read out of the mesh.
func (r defaultSteerRead) selectPeer(entries []steerEntry, next map[steerEntry]*Peer, state defaultSteerState, waypoint *Peer, counts *TransitCounters) *Peer {
	source, destination := r.source, r.destination
	e, found := modelMatch(entries, source, destination)
	if source == edgeLAN[4] || source == edgeLAN[6] || source == edgeNeighbor[4] || source == edgeNeighbor[6] {
		forged, leavesWithPath := modelUnowned(entries, transitOverlay, source, destination)
		if forged {
			return nil
		}
		if leavesWithPath && (found || state == modelExitPath) {
			counts.UnownedSource++
			return nil
		}
	}
	if modelSteered(entries, transitOverlay, source, destination) {
		switch state {
		case modelExitPath:
			return waypoint
		case modelExitRefusal:
			counts.ExitDeclined++
			return nil
		}
	}
	via := next[e]
	if via == Local || via == Assigned || via == Unreachable {
		return nil
	}
	return via
}

func checkDefaultSteerReads(t *testing.T, fatalf func(string, ...any), routes []defaultSteerRoute, reads []defaultSteerRead) {
	t.Helper()
	m, peer, _, waypoint := pathMesh(t)
	var entries []steerEntry
	next := make(map[steerEntry]*Peer)
	record := func(e steerEntry, via *Peer) {
		entries = append(entries, e)
		next[e] = via
	}
	record(steerEntry{destination: hostPrefix(pathVia[0])}, waypoint)
	for _, family := range []int{4, 6} {
		for _, host := range []netip.Addr{transitSender[family], transitFar[family]} {
			record(steerEntry{destination: hostPrefix(host)}, peer)
		}
		record(steerEntry{destination: hostPrefix(transitOwn[family])}, Local)
		record(steerEntry{destination: hostPrefix(edgeAssigned[family])}, Assigned)
		record(steerEntry{destination: hostPrefix(transitHeldHost[family])}, Unreachable)
		record(steerEntry{destination: edgeSubnet[family]}, peer)
	}
	for _, r := range routes {
		record(r.steerEntry, r.via)
		m.Routes.Set(r.source, r.destination, r.via)
	}
	packets := make([][]byte, len(reads))
	for i, r := range reads {
		packets[i] = udpPacket(r.source, r.destination, 100, false)
	}

	path := m.Steering()
	var steered uint64
	var counts TransitCounters
	for _, state := range []defaultSteerState{modelExitOff, modelExitRefusal, modelExitPath} {
		switch state {
		case modelExitOff:
			m.SetSteering(nil)
		case modelExitPath:
			m.SetSteering(path)
		case modelExitRefusal:
			m.SetSteering(path.WithRefusal())
		}
		b := classifiedBatch(m, packets...)
		for i, r := range reads {
			want := r.selectPeer(entries, next, state, waypoint, &counts)
			if b.peers[i] != want {
				fatalf("%s sent a read from %s to %s to %v, want %v under %v", state, r.source, r.destination, b.peers[i], want, routes)
			}
			raw, sent := packets[i], b.packets[i]
			switch want {
			case nil:
				if sent != nil {
					fatalf("%s queued %x for a read from %s to %s the model drops", state, sent, r.source, r.destination)
				}
			case waypoint:
				steered++
				overhead := srv6.Overhead(len(pathVia))
				if len(sent) != overhead+len(raw) ||
					netip.AddrFrom16([16]byte(sent[8:24])) != pathSource || netip.AddrFrom16([16]byte(sent[24:40])) != pathVia[0] ||
					!slices.Equal(steeredPath(sent), pathVia) || !bytes.Equal(sent[overhead:], raw) {
					fatalf("a read from %s to %s the model steers left as %x", r.source, r.destination, sent)
				}
			default:
				if !bytes.Equal(sent, raw) {
					fatalf("%s changed a read from %s to %s to %x under %v", state, r.source, r.destination, sent, routes)
				}
			}
		}
		if got := m.SegmentCounters(); got.Steered != steered || got.Unrouted != 0 {
			fatalf("%s counted %d packets steered and %d unrouted, the model steers %d and routes them all", state, got.Steered, got.Unrouted, steered)
		}
		if got := m.PathCounters(); got != (PathCounters{Steered: steered}) {
			fatalf("%s counted the path %+v, the model steers %d along it and routes them all", state, got, steered)
		}
		if got := m.TransitCounters(); got.UnownedSource != counts.UnownedSource || got.ExitDeclined != counts.ExitDeclined {
			fatalf("%s counted %+v, want %d unowned and %d declined for %v under %v", state, got, counts.UnownedSource, counts.ExitDeclined, reads, routes)
		}
	}
}

func TestDefaultSteerTakesExactlyWhatTheModelSends(t *testing.T) {
	learned := [][]string{
		{"0.0.0.0/0", "::/0"},
		{"0.0.0.0/1"}, {"128.0.0.0/1"}, {"::/1"}, {"8000::/1"},
		{"0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/2"},
		{"::/2", "4000::/2", "8000::/2", "c000::/2"},
		{"192.0.0.0/2"}, {"::/2"},
		{"2000::/3"},
		{"203.0.113.128/25", "2001:db8:5::/48"},
		{"203.0.113.0/24", "2001:db8::/32"},
	}
	sourced := []steerEntry{
		{segPrefix("192.0.2.0/24"), segPrefix("0.0.0.0/0")},
		{segPrefix("3fff::/20"), segPrefix("::/0")},
		{segPrefix("198.51.100.0/24"), segPrefix("0.0.0.0/0")},
		{segPrefix("2001:db8:100::/48"), segPrefix("::/0")},
	}
	destinations := []netip.Addr{
		segAddr("203.0.113.9"), segAddr("203.0.113.130"), segAddr("198.51.100.9"), segAddr("192.0.2.3"), segAddr("192.0.2.5"),
		segAddr("2001:db8::9"), segAddr("2001:db8:5::1"), segAddr("3fff::3"), segAddr("3fff::5"),
	}
	exit := (&recordingPeer{}).peer(t, "exit")
	for _, family := range []int{4, 6} {
		outside, inside := edgeInternet[family], transitUnrouted[family]
		all := netip.PrefixFrom(outside, 0).Masked()
		quarter := netip.PrefixFrom(outside, 2).Masked()
		for _, via := range []*Peer{exit, Unreachable, Local} {
			routes := []defaultSteerRoute{
				{steerEntry{hostPrefix(transitOwn[family]), all}, exit},
				{steerEntry{hostPrefix(transitOwn[family]), quarter}, via},
				{steerEntry{hostPrefix(edgeLAN[family]), all}, via},
				{steerEntry{hostPrefix(edgeAssigned[family]), hostPrefix(outside)}, exit},
				{steerEntry{hostPrefix(edgeAssigned[family]), all}, via},
			}
			for _, dst := range []netip.Addr{outside, inside} {
				for _, src := range []netip.Addr{transitOwn[family], edgeAssigned[family], edgeLAN[family], edgeNeighbor[family]} {
					checkDefaultSteerReads(t, t.Fatalf, routes, []defaultSteerRead{{src, dst}})
				}
			}
		}
		for _, dst := range []netip.Addr{outside, inside} {
			for _, src := range []netip.Addr{transitOwn[family], edgeLAN[family]} {
				checkDefaultSteerReads(t, t.Fatalf, nil, []defaultSteerRead{{src, dst}})
			}
		}
	}

	pbt.Check(t, func(ht *hegel.T) {
		var routes []defaultSteerRoute
		value := func() *Peer {
			if hegel.Draw(ht, hegel.WeightedBooleans(1.0/4)) {
				return Unreachable
			}
			return exit
		}
		for _, group := range pbt.Subset(ht, learned, 0, 4) {
			for _, prefix := range group {
				routes = append(routes, defaultSteerRoute{steerEntry{destination: segPrefix(prefix)}, value()})
			}
		}
		for _, e := range pbt.Subset(ht, sourced, 0, len(sourced)) {
			routes = append(routes, defaultSteerRoute{e, value()})
		}
		var reads []defaultSteerRead
		for _, destination := range pbt.Subset(ht, destinations, 1, len(destinations)) {
			family := 6
			if destination.Is4() {
				family = 4
			}
			for _, source := range []map[int]netip.Addr{transitOwn, edgeAssigned, edgeLAN, edgeNeighbor} {
				reads = append(reads, defaultSteerRead{source[family], destination})
			}
		}
		checkDefaultSteerReads(t, ht.Fatalf, routes, reads)
	})
}
