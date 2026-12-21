// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package netstack

import (
	"bytes"
	"log/slog"
	"net/netip"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/logtest"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

// pathVia is an exit path as the tests write it, a waypoint whose /128 a peer routes and then an exit's egress segment, and pathSource the outer source, this node's IPv6 overlay address
var (
	pathVia    = []netip.Addr{segAddr("3fff:7::1"), segAddr("3fff:8::46")}
	pathSource = transitOwn[6]
)

// pathSteering is a steering table holding the exit path alone, or beside entries where some are given
func pathSteering(tb testing.TB, entries ...srv6.Steer) *srv6.SteerTable {
	tb.Helper()
	trie, err := srv6.NewSteerTable(entries, schema.AddrFrom(pathSource))
	if err != nil {
		tb.Fatal(err)
	}
	table, err := trie.WithDefault(pathSource, pathVia)
	if err != nil {
		tb.Fatal(err)
	}
	return table
}

// pathMesh is edgeMesh in mode 3 with a mesh subnet beyond its peer, each of prefixes routed to an exit, and the waypoint's /128 to a peer of its own
// it returns the mesh, its peer, the exit and the waypoint
func pathMesh(tb testing.TB, prefixes ...string) (*Mesh, *Peer, *Peer, *Peer) {
	tb.Helper()
	m, peer, exit := edgeLeaf(tb, prefixes...)
	waypoint := (&recordingPeer{}).peer(tb, "waypoint")
	m.Routes.Set(netip.Prefix{}, netip.PrefixFrom(pathVia[0], 128), waypoint)
	m.SetSteering(pathSteering(tb))
	return m, peer, exit, waypoint
}

// classifiedBatch classifies packets as one read off the tun and returns the read
func classifiedBatch(m *Mesh, packets ...[]byte) *outboundBatch {
	b := newOutboundBatch(len(packets))
	fill(b, packets...)
	m.classify(b)
	return b
}

// checkAlongPath fails unless sent is raw encapsulated along pathVia from pathSource, its routing header pushed for every segment, RFC 8986 section 5.1
func checkAlongPath(tb testing.TB, sent, raw []byte) {
	tb.Helper()
	path := steeredPath(sent)
	if path == nil {
		tb.Fatal("the packet sent is no segment routed packet")
	}
	source, destination := netip.AddrFrom16([16]byte(sent[8:24])), netip.AddrFrom16([16]byte(sent[24:40]))
	if source != pathSource || destination != pathVia[0] || !slices.Equal(path, pathVia) {
		tb.Fatalf("the packet went from %s to %s along %v, want from %s along %v", source, destination, path, pathSource, pathVia)
	}
	if !bytes.Equal(sent[len(sent)-len(raw):], raw) || len(sent) != len(raw)+srv6.Overhead(len(pathVia)) {
		tb.Fatal("the packet sent does not carry the packet read whole behind the path's header")
	}
}

// steeredPath is the segment list of sent, a packet this node encapsulated, in the order the packet visits it
// it reads the SRH an encapsulation writes behind the fixed header, RFC 8754 section 2, and is nil for a packet carrying none there
func steeredPath(sent []byte) []netip.Addr {
	if len(sent) < 48 || sent[0]>>4 != 6 || sent[6] != 43 || sent[42] != 4 {
		return nil
	}
	count := int(sent[44]) + 1
	if len(sent) < 48+16*count {
		return nil
	}
	path := make([]netip.Addr, 0, count)
	for i := count - 1; i >= 0; i-- {
		path = append(path, netip.AddrFrom16([16]byte(sent[48+16*i:])))
	}
	return path
}

// a host packet toward the internet that no entry covers, or only an entry counting as a default, an exit's default, a /1 half, a /2, one held or one from a source prefix
// leaves to the waypoint encapsulated along the path, in both families, and is counted steered
func TestDefaultSteerTakesWhatOnlyADefaultOrNothingCovers(t *testing.T) {
	for name, prefixes := range map[string][]string{
		"no entry":                  nil,
		"another exit's default":    {"0.0.0.0/0", "::/0"},
		"a pair of halves":          {"0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"},
		"four quarters":             countedShapes[2].prefixes,
		"a default from an overlay": {},
	} {
		for _, family := range []int{4, 6} {
			m, _, _, waypoint := pathMesh(t, prefixes...)
			if name == "a default from an overlay" {
				m.Routes.Set(segPrefix(map[int]string{4: "192.0.2.0/24", 6: "3fff::/20"}[family]), segPrefix(map[int]string{4: "0.0.0.0/0", 6: "::/0"}[family]), (&recordingPeer{}).peer(t, "exit"))
			}
			raw := udpPacket(transitOwn[family], edgeInternet[family], 100, false)
			b := classifiedBatch(m, raw)
			if b.peers[0] != waypoint {
				t.Fatalf("under %s an IPv%d packet to the internet went to %v, want the waypoint", name, family, b.peers[0])
			}
			checkAlongPath(t, b.packets[0], raw)
			if got := m.SegmentCounters().Steered; got != 1 {
				t.Errorf("under %s an IPv%d packet to the internet was counted steered %d times", name, family, got)
			}
		}
	}
	for _, family := range []int{4, 6} {
		m, _, _, waypoint := pathMesh(t)
		m.Routes.Set(netip.Prefix{}, segPrefix(map[int]string{4: "0.0.0.0/0", 6: "::/0"}[family]), Unreachable)
		raw := udpPacket(transitOwn[family], edgeInternet[family], 100, false)
		if b := classifiedBatch(m, raw); b.peers[0] != waypoint {
			t.Errorf("under a held default an IPv%d packet to the internet went to %v, want the waypoint", family, b.peers[0])
		}
	}
}

// a host packet the table answers through an entry not counting as a default is followed as the mesh's own route, never along the path
// to an overlay host and a mesh subnet beyond a peer, under an exit's default too, to a held host, to an address of this node's own
// and one to an overlay address, which an exit would refuse, follows the exit's default where one covers it and is answered where none does
func TestDefaultSteerLeavesTheMeshItsOwnRoutes(t *testing.T) {
	for _, family := range []int{4, 6} {
		m, peer, exit, _ := pathMesh(t, "0.0.0.0/0", "::/0")
		went := classifiedTo(m,
			udpPacket(transitOwn[family], transitFar[family], 100, false),
			udpPacket(transitOwn[family], edgeSubnetHost[family], 100, false),
			udpPacket(transitOwn[family], transitHeldHost[family], 100, false),
			udpPacket(transitOwn[family], edgeAssigned[family], 100, false),
			udpPacket(transitOwn[family], transitUnrouted[family], 100, false),
		)
		if want := []*Peer{peer, peer, nil, nil, exit}; !slices.Equal(went, want) {
			t.Errorf("IPv%d reads to an overlay host, a mesh subnet, a held host, its own address and an unrouted overlay address went to %v, want %v", family, went, want)
		}
		if got := m.SegmentCounters().Steered; got != 0 {
			t.Errorf("IPv%d reads the mesh routes were steered %d times", family, got)
		}

		bare, _, _, _ := pathMesh(t)
		if went := classifiedTo(bare, udpPacket(transitOwn[family], transitUnrouted[family], 100, false)); went[0] != nil || bare.SegmentCounters().Steered != 0 {
			t.Errorf("IPv%d a read to an overlay address no entry covers went to %v, steered %d times", family, went[0], bare.SegmentCounters().Steered)
		}
	}
}

// along the path a read toward no entry leaves the mesh only from a source of this node's own, as one toward a default does
// its own overlay address and one cap.table assigns it go along the path, a host on its LAN and a neighbor on a forwarded link are dropped and counted unowned_source
// and the same sources reach a subnet the mesh routes and an overlay host, in both families
// without the path a read from a host on its LAN toward no entry is answered as before, not counted unowned_source
func TestDefaultSteerTakesNoReadFromASourceThisNodeDoesNotOwn(t *testing.T) {
	for _, family := range []int{4, 6} {
		m, peer, _, waypoint := pathMesh(t)
		cases := []struct {
			name        string
			source, to  netip.Addr
			destination *Peer
		}{
			{"this node's overlay address to the internet", transitOwn[family], edgeInternet[family], waypoint},
			{"an address cap.table assigns to the internet", edgeAssigned[family], edgeInternet[family], waypoint},
			{"a host on its LAN to the internet", edgeLAN[family], edgeInternet[family], nil},
			{"a neighbor to the internet", edgeNeighbor[family], edgeInternet[family], nil},
			{"a host on its LAN to a subnet the mesh routes", edgeLAN[family], edgeSubnetHost[family], peer},
			{"a neighbor to an overlay host", edgeNeighbor[family], transitFar[family], peer},
		}
		var packets [][]byte
		for _, c := range cases {
			packets = append(packets, udpPacket(c.source, c.to, 100, false))
		}
		went := classifiedTo(m, packets...)
		for i, c := range cases {
			if went[i] != c.destination {
				t.Errorf("IPv%d a read from %s, %s, went to %v, want %v", family, c.source, c.name, went[i], c.destination)
			}
		}
		if got := m.TransitCounters(); got != (TransitCounters{UnownedSource: 2}) {
			t.Errorf("IPv%d the read counted %+v, want 2 from an unowned source", family, got)
		}
		if got := m.SegmentCounters().Steered; got != 2 {
			t.Errorf("IPv%d the read was counted steered %d times, want 2", family, got)
		}

		bare, _, _ := edgeLeaf(t)
		if went := classifiedTo(bare, udpPacket(edgeLAN[family], edgeInternet[family], 100, false)); went[0] != nil || bare.TransitCounters().UnownedSource != 0 {
			t.Errorf("IPv%d without the path a read from a host on its LAN toward no entry went to %v and counted %+v", family, went[0], bare.TransitCounters())
		}
	}
}

// the path never takes a read toward an overlay address, so one no entry covers from a source this node does not own does not leave the mesh
// and is answered into the tun as without the path, host unreachable over IPv4 and no route over IPv6, counted no_route and never unowned_source
// while the same source's read toward the internet is still dropped as unowned_source, in both families
func TestDefaultSteerAnswersAnUnownedReadTowardAnOverlayAddressNoEntryCovers(t *testing.T) {
	for _, family := range []int{4, 6} {
		for _, path := range []bool{false, true} {
			m, dev := recordingMesh(t)
			m.SetOverlay(transitOverlay)
			ownHosts(m, transitOwn)
			if path {
				m.SetSteering(pathSteering(t))
			}
			raw := udpPacket(edgeLAN[family], transitUnrouted[family], 100, false)
			b, written := classifyOne(m, dev, raw)
			if b.peers[0] != nil || len(written) != 1 {
				t.Fatalf("IPv%d with the path %v a read from a host on its LAN to an unrouted overlay address went to %v and wrote %d packets into the tun", family, path, b.peers[0], len(written))
			}
			if family == 6 {
				checkICMPv6(t, written[0], raw, transitUnrouted[6], 1, 0, 0)
			} else {
				checkICMPv4(t, written[0], raw, transitUnrouted[4], 3, 1, 0)
			}
			if got := m.TransitCounters(); got != (TransitCounters{NoRoute: 1, Answered: 1}) {
				t.Errorf("IPv%d with the path %v the read to an unrouted overlay address counted %+v, want it no_route and answered", family, path, got)
			}
			if !path {
				continue
			}
			b, written = classifyOne(m, dev, udpPacket(edgeLAN[family], edgeInternet[family], 100, false))
			if b.peers[0] != nil || len(written) != 0 {
				t.Errorf("IPv%d a read from a host on its LAN to the internet went to %v and wrote %d packets into the tun", family, b.peers[0], len(written))
			}
			if got := m.TransitCounters(); got != (TransitCounters{NoRoute: 1, Answered: 1, UnownedSource: 1}) {
				t.Errorf("IPv%d the read to the internet counted %+v, want it dropped from an unowned source", family, got)
			}
			if got := m.SegmentCounters().Steered; got != 0 {
				t.Errorf("IPv%d reads from an unowned source were steered %d times", family, got)
			}
		}
	}
}

// peerID is the peer a test prints, its ID or none
func peerID(p *Peer) string {
	if p == nil {
		return "none"
	}
	return p.ID
}

// a read is judged by the steering table in force as it begins, by the owned-source arm and by the steer alike
// so a reload that adds the path while the read is classified, here on its first packet's drop, steers none of its later packets:
// a read from this node's own address toward the internet is answered as with no path, and one from a host on its LAN is not
// taken along the path the arm never judged it for
func TestDefaultSteerJudgesAReadByTheTableItBeganWith(t *testing.T) {
	m, _, _ := edgeLeaf(t)
	waypoint := (&recordingPeer{}).peer(t, "waypoint")
	m.Routes.Set(netip.Prefix{}, segPrefix("3fff:7::/64"), waypoint)
	m.events = func(kind, _ string, _ ...slog.Attr) {
		if kind == "netstack.transit.dropped" {
			m.SetSteering(pathSteering(t))
		}
	}
	went := classifiedTo(m, udpPacket(transitSender[6], edgeInternet[6], 100, false),
		udpPacket(transitOwn[6], edgeInternet[6], 100, false), udpPacket(edgeLAN[6], edgeInternet[6], 100, false))
	if m.Steering().Default() == nil {
		t.Fatal("the first packet's drop did not install the path, so this proves nothing")
	}
	for i, from := range []string{"this node's own address", "a host on its LAN"} {
		if went[i+1] != nil {
			t.Errorf("a read from %s went to %s, with the path installed after the read began", from, peerID(went[i+1]))
		}
	}
	if got := m.SegmentCounters().Steered; got != 0 {
		t.Errorf("%d packets of the read were steered, with the path installed after the read began", got)
	}
}

// a read that began with the path keeps it to the read's end when the path goes midway, so a read from this node's own
// address toward the internet still goes along the path
func TestDefaultSteerKeepsThePathAReadBeganWith(t *testing.T) {
	m, _, _, waypoint := pathMesh(t)
	m.events = func(kind, _ string, _ ...slog.Attr) {
		if kind == "netstack.transit.dropped" {
			m.SetSteering(nil)
		}
	}
	went := classifiedTo(m, udpPacket(transitSender[6], edgeInternet[6], 100, false), udpPacket(transitOwn[6], edgeInternet[6], 100, false))
	if m.Steering() != nil {
		t.Fatal("the first packet's drop did not take the path away, so this proves nothing")
	}
	if went[1] != waypoint {
		t.Errorf("a read from this node's own address went to %s, with the path taken away after the read began", peerID(went[1]))
	}
}

func TestDefaultSteerSwapsRefusalBetweenBatches(t *testing.T) {
	path := pathSteering(t)
	refusal := (*srv6.SteerTable)(nil).WithRefusal()
	for _, c := range []struct {
		name          string
		before, after *srv6.SteerTable
	}{
		{"nil to refusal", nil, refusal},
		{"refusal to nil", refusal, nil},
		{"path to refusal", path, refusal},
		{"refusal to path", refusal, path},
	} {
		t.Run(c.name, func(t *testing.T) {
			m, dev := recordingMesh(t)
			m.SetOverlay(transitOverlay)
			peers := namedPeers{}
			exit, waypoint := peers.peer(t, "exit"), peers.peer(t, "waypoint")
			m.Routes.Set(netip.Prefix{}, hostPrefix(transitSender[6]), exit)
			m.Routes.Set(netip.Prefix{}, hostPrefix(pathVia[0]), waypoint)
			m.Routes.Set(netip.Prefix{}, hostPrefix(transitOwn[6]), Local)
			m.Routes.Set(netip.Prefix{}, hostPrefix(edgeAssigned[6]), Assigned)
			m.Routes.Set(hostPrefix(edgeAssigned[6]), segPrefix("::/0"), exit)
			m.SetSteering(c.before)
			swapped := false
			m.events = func(kind, _ string, attrs ...slog.Attr) {
				if kind != "netstack.transit.dropped" || swapped {
					return
				}
				if !slices.ContainsFunc(attrs, slog.String("src", transitSender[6].String()).Equal) || m.Steering() != c.before {
					t.Fatal("the first drop was not the forged read under the initial table")
				}
				m.SetSteering(c.after)
				swapped = true
			}

			var counts TransitCounters
			var paths PathCounters
			var direct, via [][]byte
			for i, table := range []*srv6.SteerTable{c.before, c.after} {
				// The hop limit identifies the batch in the peers' recordings.
				read := func(src netip.Addr) []byte {
					return withTTL(udpPacket(src, edgeInternet[6], 100, false), byte(64-i))
				}
				assigned, own, lan := read(edgeAssigned[6]), read(transitOwn[6]), read(edgeLAN[6])
				reads := [][]byte{read(transitSender[6]), assigned, own, lan}
				dev.writes = make(chan recordedWrite, 2*len(reads))
				b := classifiedBatch(m, reads...)
				if !swapped || m.Steering() != c.after {
					t.Fatal("the first drop did not install the next table")
				}

				counts.Forged++
				var want []*Peer
				var quotes [][]byte
				var code byte
				switch table {
				case nil:
					want = []*Peer{nil, exit, nil, nil}
					direct = [][]byte{assigned}
					quotes, code = [][]byte{own, lan}, 0
					counts.NoRoute += 2
					counts.Answered += 2
				case path:
					want = []*Peer{nil, waypoint, waypoint, nil}
					via = [][]byte{assigned, own}
					counts.UnownedSource++
					paths.Steered += 2
				case refusal:
					want = []*Peer{nil, nil, nil, nil}
					quotes, code = [][]byte{assigned, own, lan}, 1
					counts.ExitDeclined += 3
					counts.Answered += 3
				}
				for j, peer := range want {
					r := b.reads[j]
					if !bytes.Equal(b.slab[r.Offset:r.Offset+r.Size], reads[j]) {
						t.Errorf("batch %d read %d changed during classification", i+1, j+1)
					}
					if b.peers[j] != peer {
						t.Fatalf("batch %d read %d went to %s, want %s", i+1, j+1, peerID(b.peers[j]), peerID(peer))
					}
				}
				m.outboundJobs, m.outboundFree = make(chan *outboundBatch, 1), make(chan *outboundBatch, 1)
				m.dispatchOutbound(b)
				close(m.outboundJobs)
				m.outboundWorkerWG.Add(1)
				m.outboundWorker()

				if got := m.TransitCounters(); got != counts {
					t.Errorf("after batch %d transit counted %+v, want %+v", i+1, got, counts)
				}
				if got := m.PathCounters(); got != paths {
					t.Errorf("after batch %d the path counted %+v, want %+v", i+1, got, paths)
				}
				if got := m.SegmentCounters(); got.Steered != paths.Steered || got.Unrouted != 0 {
					t.Errorf("after batch %d segments counted %+v, want %d steered and none unrouted", i+1, got, paths.Steered)
				}
				var written [][]byte
				for len(dev.writes) != 0 {
					written = append(written, (<-dev.writes).packets...)
				}
				if len(written) != len(quotes) {
					t.Fatalf("batch %d wrote %d packets into the tun, want %d", i+1, len(written), len(quotes))
				}
				for j, raw := range quotes {
					checkICMPv6(t, written[j], raw, edgeInternet[6], 1, code, 0)
				}
			}
			if got := peers["exit"].packets(t); !slices.EqualFunc(got, direct, bytes.Equal) {
				t.Errorf("the exit received %x, want %x", got, direct)
			}
			sent := peers["waypoint"].packets(t)
			if len(sent) != len(via) {
				t.Fatalf("the waypoint received %d packets, want %d", len(sent), len(via))
			}
			for i, raw := range via {
				checkAlongPath(t, sent[i], raw)
			}
		})
	}
}

// a cap.segment steer entry claims a packet ahead of the path, and ranet3 disable steering stops the entries and leaves the path, so the packet goes along the path then
// the path's own count takes the packet the path steered and not the one the entry did, which the total counts both of
func TestDefaultSteerComesAfterTheEntriesAndOutlastsTheirStop(t *testing.T) {
	m, _, _, waypoint := pathMesh(t)
	entryPeer := (&recordingPeer{}).peer(t, "entry's segment")
	m.Routes.Set(netip.Prefix{}, segPrefix("3fff:9::/64"), entryPeer)
	m.SetSteering(pathSteering(t, srv6.Steer{To: schema.PrefixFrom(hostPrefix(edgeInternet[6])), Via: []schema.Addr{schema.MustAddr("3fff:9::1")}}))
	raw := udpPacket(transitOwn[6], edgeInternet[6], 100, false)
	if went := classifiedTo(m, raw); went[0] != entryPeer {
		t.Errorf("a packet a cap.segment steer entry claims went to %v, want the entry's first segment", went[0])
	}
	if got := m.PathCounters(); got != (PathCounters{}) {
		t.Errorf("a packet the entry steered counted %+v for the path", got)
	}
	m.SetSteeringEnabled(false)
	b := classifiedBatch(m, raw)
	if b.peers[0] != waypoint {
		t.Fatalf("with steering stopped the packet went to %v, want the path's waypoint", b.peers[0])
	}
	checkAlongPath(t, b.packets[0], raw)
	if got, total := m.PathCounters(), m.SegmentCounters().Steered; got != (PathCounters{Steered: 1}) || total != 2 {
		t.Errorf("the path counted %+v of %d steered, want one of two", got, total)
	}
}

// the path's own counts are of one path: they stay over a table that keeps it and over a refusal in between, and another path starts them over,
// while the totals go on
func TestPathCountsStartOverForAnotherPath(t *testing.T) {
	m, _, _, _ := pathMesh(t)
	shorter := pathVia[len(pathVia)-1:]
	m.Routes.Set(netip.Prefix{}, netip.PrefixFrom(shorter[0], 128), (&recordingPeer{}).peer(t, "the shorter path's segment"))
	tableOf := func(source netip.Addr, path []netip.Addr, entries ...srv6.Steer) *srv6.SteerTable {
		trie, err := srv6.NewSteerTable(entries, schema.AddrFrom(pathSource))
		if err != nil {
			t.Fatal(err)
		}
		table, err := trie.WithDefault(source, path)
		if err != nil {
			t.Fatal(err)
		}
		return table
	}
	raw := udpPacket(transitOwn[6], edgeInternet[6], 100, false)
	total := uint64(0)
	for _, step := range []struct {
		name  string
		table *srv6.SteerTable
		want  uint64
	}{
		{"the path", tableOf(pathSource, pathVia), 1},
		{"a new table with it", tableOf(pathSource, pathVia, srv6.Steer{To: schema.MustPrefix("2001:db8:77::/48"), Via: []schema.Addr{schema.MustAddr("3fff:9::1")}}), 2},
		{"another path", tableOf(pathSource, shorter), 1},
		{"the first path again", tableOf(pathSource, pathVia), 1},
		{"another source", tableOf(pathSource.Next(), pathVia), 1},
	} {
		// a move refuses a default in between
		m.SetSteering(m.Steering().WithRefusal())
		before := m.PathCounters()
		m.SetSteering(step.table)
		if got := m.PathCounters(); step.want == 1 && got != (PathCounters{}) || step.want != 1 && got != before {
			t.Errorf("%s starts at %+v behind %+v", step.name, got, before)
		}
		classifiedBatch(m, raw)
		total++
		if got, steered := m.PathCounters(), m.SegmentCounters().Steered; got != (PathCounters{Steered: step.want}) || steered != total {
			t.Errorf("%s counts %+v of %d steered, want %d of %d", step.name, got, steered, step.want, total)
		}
	}
}

// a read is checked before the path takes it, so one from another node's address toward the internet is dropped as forged rather than steered
// and one carrying a routing header is dropped for it rather than wrapped in another
func TestDefaultSteerTakesOnlyWhatTheChecksPass(t *testing.T) {
	m, _, _, _ := pathMesh(t)
	plain := udpPacket(transitOwn[6], edgeInternet[6], 100, false)
	went := classifiedTo(m,
		udpPacket(transitSender[6], edgeInternet[6], 100, false),
		udpPacket(transitSender[4], edgeInternet[4], 100, false),
		withRouting(plain, 4),
	)
	if !slices.Equal(went, make([]*Peer, 3)) {
		t.Errorf("a forged read in each family and one with an SRH went to %v", went)
	}
	if got := m.TransitCounters(); got != (TransitCounters{Forged: 2, RoutingHeader: 1}) {
		t.Errorf("the reads counted %+v", got)
	}
	if got := m.SegmentCounters().Steered; got != 0 {
		t.Errorf("reads the checks dropped were steered %d times", got)
	}
}

// with no route to the path's first segment a host packet the path takes is answered into the tun with destination unreachable, no route, from its destination
// and counted unrouted, in the totals and the path's own, in both families, whether no entry covers the segment or a hold does
func TestDefaultSteerWithNoRouteToTheFirstSegmentIsAnswered(t *testing.T) {
	for _, prefixes := range [][]string{nil, {"3fff:7::/64"}} {
		for _, family := range []int{4, 6} {
			m, dev := recordingMesh(t)
			m.SetOverlay(transitOverlay)
			ownHosts(m, transitOwn)
			for _, prefix := range prefixes {
				m.Routes.Set(netip.Prefix{}, segPrefix(prefix), Unreachable)
			}
			m.SetSteering(pathSteering(t))
			raw := udpPacket(transitOwn[family], edgeInternet[family], 100, false)
			b, written := classifyOne(m, dev, raw)
			if b.peers[0] != nil || len(written) != 1 {
				t.Fatalf("under %v an IPv%d packet with no route to its first segment went to %v and wrote %d packets into the tun", prefixes, family, b.peers[0], len(written))
			}
			if family == 6 {
				checkICMPv6(t, written[0], raw, edgeInternet[6], 1, 0, 0)
			} else {
				checkICMPv4(t, written[0], raw, edgeInternet[4], 3, 0, 0)
			}
			if got := m.SegmentCounters(); got.Steered != 1 || got.Unrouted != 1 {
				t.Errorf("under %v an IPv%d packet with no route to its first segment counted %+v", prefixes, family, got)
			}
			if got := m.PathCounters(); got != (PathCounters{Steered: 1, Unrouted: 1}) {
				t.Errorf("under %v an IPv%d packet with no route to its first segment counted %+v for the path", prefixes, family, got)
			}
		}
	}
}

// a host packet the path takes whose first segment only another exit's default covers is answered and counted unrouted as one with no route to it
// since that exit would egress it where the segment lies outside the overlay and answer it inside, in both families
func TestDefaultSteerWithOnlyAnotherExitsDefaultToTheFirstSegmentIsAnswered(t *testing.T) {
	reports := unroutedReports(t)
	for _, segment := range []netip.Addr{segAddr("2001:db8:0:6::3"), segAddr("3fff:8::46")} {
		for _, family := range []int{4, 6} {
			reports.Reset()
			m, dev := recordingMesh(t)
			m.SetOverlay(transitOverlay)
			ownHosts(m, transitOwn)
			exit := (&recordingPeer{}).peer(t, "exit")
			m.Routes.Set(netip.Prefix{}, segPrefix("0.0.0.0/0"), exit)
			m.Routes.Set(netip.Prefix{}, segPrefix("::/0"), exit)
			table, err := (*srv6.SteerTable)(nil).WithDefault(pathSource, []netip.Addr{segment})
			if err != nil {
				t.Fatal(err)
			}
			m.SetSteering(table)
			raw := udpPacket(transitOwn[family], edgeInternet[family], 100, false)
			b, written := classifyOne(m, dev, raw)
			if b.peers[0] != nil || len(written) != 1 {
				t.Fatalf("along %s an IPv%d packet went to %v and wrote %d packets into the tun", segment, family, peerID(b.peers[0]), len(written))
			}
			if family == 6 {
				checkICMPv6(t, written[0], raw, edgeInternet[6], 1, 0, 0)
			} else {
				checkICMPv4(t, written[0], raw, edgeInternet[4], 3, 0, 0)
			}
			if got := m.PathCounters(); got != (PathCounters{Steered: 1, Unrouted: 1}) {
				t.Errorf("along %s an IPv%d packet counted %+v for the path", segment, family, got)
			}
			if got := m.SegmentCounters(); got.Steered != 1 || got.Unrouted != 1 {
				t.Errorf("along %s an IPv%d packet counted %+v", segment, family, got)
			}
			reportedAs(t, reports, segment, "only through a route that counts as a default")
		}
	}
}

// unroutedReports gathers, as text, what the log writes while t runs
func unroutedReports(t *testing.T) *bytes.Buffer {
	t.Helper()
	var out bytes.Buffer
	logtest.SetDefault(t, slog.New(slog.NewTextHandler(&out, nil)))
	return &out
}

// reportedAs checks that reports name segment as an unrouted first segment by verdict
func reportedAs(t *testing.T, reports *bytes.Buffer, segment netip.Addr, verdict string) {
	t.Helper()
	for _, want := range []string{`msg="the first segment of a steered packet is unrouted"`, " segment=" + segment.String() + ` verdict="` + verdict + `"`} {
		if !bytes.Contains(reports.Bytes(), []byte(want)) {
			t.Errorf("the log reads %q, want it to hold %q", reports.String(), want)
		}
	}
}

// a host packet the path takes whose first segment only another node's subnet covers, a route counting as no default, beside another exit's default,
// is answered and counted unrouted as one with no route to it, since the node behind the subnet and not the exit the path names would take the read,
// for a segment outside the overlay and one inside it, in both families
func TestDefaultSteerWithOnlyAnotherNodesSubnetToTheFirstSegmentIsAnswered(t *testing.T) {
	reports := unroutedReports(t)
	for segment, subnet := range map[netip.Addr]string{segAddr("2001:db8:0:6::3"): "2001:db8:0:6::/64", segAddr("3fff:8::46"): "3fff:8::/64"} {
		for _, family := range []int{4, 6} {
			reports.Reset()
			m, dev := recordingMesh(t)
			m.SetOverlay(transitOverlay)
			ownHosts(m, transitOwn)
			exit, other := (&recordingPeer{}).peer(t, "exit"), (&recordingPeer{}).peer(t, "subnet")
			m.Routes.Set(netip.Prefix{}, segPrefix("0.0.0.0/0"), exit)
			m.Routes.Set(netip.Prefix{}, segPrefix("::/0"), exit)
			m.Routes.Set(netip.Prefix{}, segPrefix(subnet), other)
			table, err := (*srv6.SteerTable)(nil).WithDefault(pathSource, []netip.Addr{segment})
			if err != nil {
				t.Fatal(err)
			}
			m.SetSteering(table)
			raw := udpPacket(transitOwn[family], edgeInternet[family], 100, false)
			b, written := classifyOne(m, dev, raw)
			if b.peers[0] != nil || len(written) != 1 {
				t.Fatalf("along %s under %s an IPv%d packet went to %v and wrote %d packets into the tun", segment, subnet, family, peerID(b.peers[0]), len(written))
			}
			if family == 6 {
				checkICMPv6(t, written[0], raw, edgeInternet[6], 1, 0, 0)
			} else {
				checkICMPv4(t, written[0], raw, edgeInternet[4], 3, 0, 0)
			}
			if got := m.PathCounters(); got != (PathCounters{Steered: 1, Unrouted: 1}) {
				t.Errorf("along %s under %s an IPv%d packet counted %+v for the path", segment, subnet, family, got)
			}
			reportedAs(t, reports, segment, "no route of its own")
		}
	}
}
