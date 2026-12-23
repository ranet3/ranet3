// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/esp"
	"ranet3.com/pkgs/ranet3/internal/babel"
	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/transport"
)

// Metrics writes the Prometheus text exposition format, by hand rather than
// through a client library so the dependency list stays short.
//
// The kernel and border series hold the last pass of the reconciler that
// writes each as that pass read it, and the egress series the record the
// exit's last pass or last stop stored (exit-nodes.md, "Watching it"), but for
// the count of the prefixes the configuration advertises and the userspace
// exit's refused counts and held slots. Those, and every other series, are
// read from live state at scrape time.
func (c *Client) Metrics(w io.Writer) {
	stats := c.speaker.Stats()
	sessions := c.sessions.paths()

	fmt.Fprint(w, "# HELP ranet3_babel_neighbor_up Whether a babel neighbor is alive.\n")
	fmt.Fprint(w, "# TYPE ranet3_babel_neighbor_up gauge\n")
	for _, neighbor := range stats.Neighbors {
		fmt.Fprintf(w, "ranet3_babel_neighbor_up{peer=\"%s\"} %d\n", label(neighbor.Peer), boolValue(neighbor.Alive))
	}
	fmt.Fprint(w, "# HELP ranet3_babel_neighbor_cost Link cost to a babel neighbor, where 65535 is infinity.\n")
	fmt.Fprint(w, "# TYPE ranet3_babel_neighbor_cost gauge\n")
	for _, neighbor := range stats.Neighbors {
		fmt.Fprintf(w, "ranet3_babel_neighbor_cost{peer=\"%s\"} %d\n", label(neighbor.Peer), neighbor.Cost)
	}
	fmt.Fprint(w, "# HELP ranet3_babel_routes_received Routes learned from one neighbor, selected or not.\n")
	fmt.Fprint(w, "# TYPE ranet3_babel_routes_received gauge\n")
	for _, neighbor := range stats.Neighbors {
		fmt.Fprintf(w, "ranet3_babel_routes_received{peer=\"%s\"} %d\n", label(neighbor.Peer), neighbor.Routes)
	}
	fmt.Fprint(w, "# HELP ranet3_peer_send_dropped_total Packets a peer did not send: no room in its budget, the peer closing, its outbound SA unable to give out a sequence range, or the delay through its queue staying above the target.\n")
	fmt.Fprint(w, "# TYPE ranet3_peer_send_dropped_total counter\n")
	for _, neighbor := range stats.Neighbors {
		fmt.Fprintf(w, "ranet3_peer_send_dropped_total{peer=\"%s\"} %d\n", label(neighbor.Peer), neighbor.Dropped)
	}
	fmt.Fprint(w, "# HELP ranet3_peer_send_delay_dropped_total Packets of ranet3_peer_send_dropped_total a peer dropped from the head of its queue because the delay through it stayed above the target.\n")
	fmt.Fprint(w, "# TYPE ranet3_peer_send_delay_dropped_total counter\n")
	for _, neighbor := range stats.Neighbors {
		fmt.Fprintf(w, "ranet3_peer_send_delay_dropped_total{peer=\"%s\"} %d\n", label(neighbor.Peer), neighbor.DelayDropped)
	}
	fmt.Fprint(w, "# HELP ranet3_peer_send_failed_total Packets a peer sealed and the transport then lost, but for a path MTU probe the host refused as past the path.\n")
	fmt.Fprint(w, "# TYPE ranet3_peer_send_failed_total counter\n")
	for _, neighbor := range stats.Neighbors {
		fmt.Fprintf(w, "ranet3_peer_send_failed_total{peer=\"%s\"} %d\n", label(neighbor.Peer), neighbor.SendFailed)
	}
	renderReassembly(w, stats.Neighbors)
	fmt.Fprint(w, "# HELP ranet3_babel_routes_selected Routes currently installed in the forwarding table.\n")
	fmt.Fprint(w, "# TYPE ranet3_babel_routes_selected gauge\n")
	fmt.Fprintf(w, "ranet3_babel_routes_selected %d\n", stats.Selected)
	fmt.Fprint(w, "# HELP ranet3_babel_route_changes_total Times selection moved a prefix to another next hop, to none or from none, and selected learned routes this node displaced by taking a prefix as its own.\n")
	fmt.Fprint(w, "# TYPE ranet3_babel_route_changes_total counter\n")
	fmt.Fprintf(w, "ranet3_babel_route_changes_total %d\n", stats.RouteChanges)
	fmt.Fprint(w, "# HELP ranet3_babel_log_dropped_total Log lines the Babel speaker dropped because the lines waiting for a log that took none filled its queue.\n")
	fmt.Fprint(w, "# TYPE ranet3_babel_log_dropped_total counter\n")
	fmt.Fprintf(w, "ranet3_babel_log_dropped_total %d\n", stats.LogDropped)
	fmt.Fprint(w, "# HELP ranet3_babel_prefixes_refused_total Routes refused because the Babel route table held as many prefixes as it takes.\n")
	fmt.Fprint(w, "# TYPE ranet3_babel_prefixes_refused_total counter\n")
	fmt.Fprintf(w, "ranet3_babel_prefixes_refused_total %d\n", stats.PrefixesRefused)
	fmt.Fprint(w, "# HELP ranet3_babel_origins_refused_total Routes refused because the Babel source table had no room for their origin.\n")
	fmt.Fprint(w, "# TYPE ranet3_babel_origins_refused_total counter\n")
	fmt.Fprintf(w, "ranet3_babel_origins_refused_total %d\n", stats.OriginsRefused)
	fmt.Fprint(w, "# HELP ranet3_babel_routes_originated Prefixes this node announces itself.\n")
	fmt.Fprint(w, "# TYPE ranet3_babel_routes_originated gauge\n")
	fmt.Fprintf(w, "ranet3_babel_routes_originated %d\n", stats.Originated)
	fmt.Fprint(w, "# HELP ranet3_handoff_holddowns_total Holds started on direct links.\n")
	fmt.Fprint(w, "# TYPE ranet3_handoff_holddowns_total counter\n")
	fmt.Fprintf(w, "ranet3_handoff_holddowns_total %d\n", stats.Handoff.Holddowns)
	fmt.Fprint(w, "# HELP ranet3_handoff_signaled_total Local loss notices on direct links, and notices of a session that a trust document or the configuration forbids.\n")
	fmt.Fprint(w, "# TYPE ranet3_handoff_signaled_total counter\n")
	for _, cause := range []string{"link_down", "address_removed", "session_forbidden"} {
		fmt.Fprintf(w, "ranet3_handoff_signaled_total{cause=%q} %d\n", cause, stats.Handoff.Signaled[cause])
	}
	fmt.Fprint(w, "# HELP ranet3_handoff_routes_refused_total Updates refused on direct links.\n")
	fmt.Fprint(w, "# TYPE ranet3_handoff_routes_refused_total counter\n")
	for _, reason := range []string{"source_specific", "default", "exit", "outside", "covering", "third_party", "unbound", "limit"} {
		fmt.Fprintf(w, "ranet3_handoff_routes_refused_total{reason=%q} %d\n", reason, stats.Handoff.RoutesRefused[reason])
	}
	c.sessions.direct.render(w)

	fmt.Fprint(w, "# HELP ranet3_session_up Whether an IKE session is established for one path.\n")
	fmt.Fprint(w, "# TYPE ranet3_session_up gauge\n")
	for _, path := range sessions {
		fmt.Fprintf(w, "ranet3_session_up{path=\"%s\"} 1\n", label(path))
	}
	fmt.Fprint(w, "# HELP ranet3_sessions Established IKE sessions.\n")
	fmt.Fprint(w, "# TYPE ranet3_sessions gauge\n")
	fmt.Fprintf(w, "ranet3_sessions %d\n", len(sessions))

	fmt.Fprint(w, "# HELP ranet3_ike_cookie_answers_total COOKIE answers sent by the responder. A rising count means a half-open threshold was reached by many peers at once or a flood.\n")
	fmt.Fprint(w, "# TYPE ranet3_ike_cookie_answers_total counter\n")
	fmt.Fprintf(w, "ranet3_ike_cookie_answers_total %d\n", c.cookieAnswers.Load())

	// Authenticated and validated, which is not the same as delivered: the
	// count includes babel control packets the speaker consumed, RFC 4303
	// section 2.6 dummy packets that carry nothing, and packets a closing mesh
	// discards.
	fmt.Fprint(w, "# HELP ranet3_esp_inbound_packets_total ESP packets that authenticated and passed validation, including babel control traffic and dummy packets.\n")
	fmt.Fprint(w, "# TYPE ranet3_esp_inbound_packets_total counter\n")
	fmt.Fprintf(w, "ranet3_esp_inbound_packets_total %d\n", c.inboundPackets.Load())
	fmt.Fprint(w, "# HELP ranet3_esp_inbound_dropped_total ESP packets a session took and dropped, by the check that dropped them.\n")
	fmt.Fprint(w, "# TYPE ranet3_esp_inbound_dropped_total counter\n")
	for _, drop := range c.inboundDropCauses().Causes() {
		fmt.Fprintf(w, "ranet3_esp_inbound_dropped_total{cause=%q} %d\n", drop.Label, drop.Packets)
	}
	fmt.Fprint(w, "# HELP ranet3_esp_inbound_ce_total ESP packets whose inner ECT packet left CE because a hop on the underlay marked their datagram CE.\n")
	fmt.Fprint(w, "# TYPE ranet3_esp_inbound_ce_total counter\n")
	fmt.Fprintf(w, "ranet3_esp_inbound_ce_total %d\n", c.inboundCE.Load())
	fmt.Fprint(w, "# HELP ranet3_esp_inbound_ecn_unused_total ESP packets whose inner and outer ECN fields were a combination RFC 6040 section 4.2 lists as currently unused, the dropped ones among them.\n")
	fmt.Fprint(w, "# TYPE ranet3_esp_inbound_ecn_unused_total counter\n")
	fmt.Fprintf(w, "ranet3_esp_inbound_ecn_unused_total %d\n", c.inboundECNUnused.Load())

	fmt.Fprint(w, "# HELP ranet3_tun_reads_truncated_total Reads off the tun that lost the tail of a GSO frame, because the frame split into more packets than one read holds.\n")
	fmt.Fprint(w, "# TYPE ranet3_tun_reads_truncated_total counter\n")
	fmt.Fprintf(w, "ranet3_tun_reads_truncated_total %d\n", c.Mesh.TUNReadsTruncated())
	fmt.Fprint(w, "# HELP ranet3_tun_frames_refused_total Frames read off the tun that the device could not decode into packets.\n")
	fmt.Fprint(w, "# TYPE ranet3_tun_frames_refused_total counter\n")
	fmt.Fprintf(w, "ranet3_tun_frames_refused_total %d\n", c.Mesh.TUNFramesRefused())
	fmt.Fprint(w, "# HELP ranet3_tun_writes_failed_total Writes to the tun that the device refused, each of up to a batch of packets.\n")
	fmt.Fprint(w, "# TYPE ranet3_tun_writes_failed_total counter\n")
	fmt.Fprintf(w, "ranet3_tun_writes_failed_total %d\n", c.Mesh.TUNWritesFailed())

	c.renderPathMTU(w)
	c.renderSenders(w)
	c.renderReceiveCounters(w)
	c.renderReceiveStorage(w)
	c.renderPairSockets(w)
	c.renderSegmentCounters(w)
	c.renderTransitCounters(w)
	c.renderKernel(w)
	c.renderEgress(w)
	c.renderBorder(w)
}

// renderBorder writes the antispoof filter's readiness and the packets each
// drop it writes counted as its last pass read them, and nothing on a node
// that runs no filter
func (c *Client) renderBorder(w io.Writer) {
	border := c.borderStatus()
	if border == nil || border.UnenforcedOn != "" {
		return
	}
	fmt.Fprint(w, "# HELP ranet3_antispoof_ready Whether the antispoof filter's rules and sets read back as the configuration asks.\n")
	fmt.Fprint(w, "# TYPE ranet3_antispoof_ready gauge\n")
	fmt.Fprintf(w, "ranet3_antispoof_ready %d\n", boolValue(border.Ready))
	fmt.Fprint(w, "# HELP ranet3_antispoof_dropped_packets_total Packets the antispoof filter dropped, arriving from outside the mesh with an overlay source no exemption passes or a mesh source inside a carve-out or an exemption, arriving on any device with an IPv4-mapped IPv6 source, or kept out of the tun by the entry chain, as of its last pass. A rewrite of its chains starts them from zero.\n")
	fmt.Fprint(w, "# TYPE ranet3_antispoof_dropped_packets_total counter\n")
	for _, kind := range egress.BorderDropKinds {
		if count, ok := border.Dropped[kind.Name()]; ok {
			fmt.Fprintf(w, "ranet3_antispoof_dropped_packets_total{reason=\"%s\",family=\"%s\"} %d\n", kind.Reason, kind.Family, count)
		}
	}
}

// renderReassembly writes what became of the Babel packets each neighbor's session sent in fragments
// a neighbor whose session sent none has no samples, so the series name exactly the neighbors whose stacks cut their packets
func renderReassembly(w io.Writer, neighbors []babel.NeighborStat) {
	fragmenting := slices.DeleteFunc(slices.Clone(neighbors), func(neighbor babel.NeighborStat) bool {
		return neighbor.Fragments == babel.FragmentStats{}
	})
	fmt.Fprint(w, "# HELP ranet3_babel_reassembled_total Babel packets a neighbor's session sent in fragments that this node put back together and read.\n")
	fmt.Fprint(w, "# TYPE ranet3_babel_reassembled_total counter\n")
	for _, neighbor := range fragmenting {
		fmt.Fprintf(w, "ranet3_babel_reassembled_total{peer=\"%s\"} %d\n", label(neighbor.Peer), neighbor.Fragments.Read)
	}
	fmt.Fprint(w, "# HELP ranet3_babel_reassembled_largest_bytes The largest of them, a whole IPv6 packet with its headers.\n")
	fmt.Fprint(w, "# TYPE ranet3_babel_reassembled_largest_bytes gauge\n")
	for _, neighbor := range fragmenting {
		fmt.Fprintf(w, "ranet3_babel_reassembled_largest_bytes{peer=\"%s\"} %d\n", label(neighbor.Peer), neighbor.Fragments.Largest)
	}
	fmt.Fprint(w, "# HELP ranet3_babel_reassembly_dropped_total Babel packets a neighbor's session sent in fragments that this node dropped rather than read, by reason: a fragment overlapping another, a first fragment without the UDP header, a malformed fragment, a datagram still incomplete after its time, one that gave its place or its storage to another of the same neighbor, or one refused while the neighbor's other datagrams, all younger than 1 second, held every place or the storage it needed.\n")
	fmt.Fprint(w, "# TYPE ranet3_babel_reassembly_dropped_total counter\n")
	for _, neighbor := range fragmenting {
		for i, reason := range babel.FragmentDrops {
			fmt.Fprintf(w, "ranet3_babel_reassembly_dropped_total{peer=\"%s\",reason=\"%s\"} %d\n", label(neighbor.Peer), reason, neighbor.Fragments.Dropped[i])
		}
	}
}

// renderPathMTU writes the node's packet too big answers, the ICMP errors it withheld, its lowerings of a SYN or SYN-ACK's MSS and how the
// sessions' probes of their path MTU ended
func (c *Client) renderPathMTU(w io.Writer) {
	fmt.Fprint(w, "# HELP ranet3_packet_too_big_sent_total Packet too big over IPv6 and fragmentation needed over IPv4 with DF this node sent: to packets past the budget of the session they were for, and the userspace exit's own to a leaf's datagram its host refused to send as larger than the path MTU it holds.\n")
	fmt.Fprint(w, "# TYPE ranet3_packet_too_big_sent_total counter\n")
	fmt.Fprintf(w, "ranet3_packet_too_big_sent_total %d\n", c.Mesh.TooBigAnswered())
	source, node := c.Mesh.ICMPWithheld()
	fmt.Fprint(w, "# HELP ranet3_icmp_withheld_total ICMP errors this node did not send, by the limit that withheld them: the bucket of the source of the packet answered, or the cap over every answer.\n")
	fmt.Fprint(w, "# TYPE ranet3_icmp_withheld_total counter\n")
	fmt.Fprintf(w, "ranet3_icmp_withheld_total{limit=\"source\"} %d\n", source)
	fmt.Fprintf(w, "ranet3_icmp_withheld_total{limit=\"node\"} %d\n", node)
	fmt.Fprint(w, "# HELP ranet3_mss_clamped_total Lowerings of the MSS of a TCP SYN or SYN-ACK to what a session carries, a forwarded one lowered to the session it arrived on and again to its next one counting twice.\n")
	fmt.Fprint(w, "# TYPE ranet3_mss_clamped_total counter\n")
	fmt.Fprintf(w, "ranet3_mss_clamped_total %d\n", c.Mesh.MSSClamped())
	fmt.Fprint(w, "# HELP ranet3_pmtu_probes_total Probes of the sessions' path MTU that left, by result: acked, or lost when no Ack came within the probe timeout.\n")
	fmt.Fprint(w, "# TYPE ranet3_pmtu_probes_total counter\n")
	fmt.Fprintf(w, "ranet3_pmtu_probes_total{result=\"acked\"} %d\n", c.probes.acked.Load())
	fmt.Fprintf(w, "ranet3_pmtu_probes_total{result=\"lost\"} %d\n", c.probes.lost.Load())
}

// renderSenders writes how each session's sender releases packets, waits for the head of its queue and sees its data batches sealed
// as histograms whose buckets are the powers of two of their unit, in packets and in seconds
func (c *Client) renderSenders(w io.Writer) {
	type sender struct {
		path  string
		stats netstack.SendStats
	}
	var senders []sender
	for _, live := range c.sessions.snapshot() {
		senders = append(senders, sender{live.path, live.pmtu.peer.SendStats()})
	}
	slices.SortFunc(senders, func(a, b sender) int { return strings.Compare(a.path, b.path) })
	for _, series := range []struct {
		name, help string
		of         func(netstack.SendStats) netstack.Histogram
		bound      func(i int) string
		sum        func(uint64) string
	}{
		{"ranet3_peer_send_release_packets", "Packets a peer's sender handed the transport between two of its waits, on its queue or on the head of its queue to be sealed.",
			func(s netstack.SendStats) netstack.Histogram { return s.Releases },
			func(i int) string { return strconv.FormatUint(1<<i, 10) }, func(sum uint64) string { return strconv.FormatUint(sum, 10) }},
		{"ranet3_peer_send_head_wait_seconds", "Time a peer's sender waited for the head of its queue to be sealed.",
			func(s netstack.SendStats) netstack.Histogram { return s.HeadWaits }, waitBound, waitSum},
		{"ranet3_peer_send_seal_seconds", "Time a peer's data batch took from its reservation to its seal.",
			func(s netstack.SendStats) netstack.Histogram { return s.Seals }, waitBound, waitSum},
	} {
		fmt.Fprintf(w, "# HELP %s %s\n", series.name, series.help)
		fmt.Fprintf(w, "# TYPE %s histogram\n", series.name)
		for _, s := range senders {
			h := series.of(s.stats)
			var count uint64
			for i, n := range h.Counts {
				count += n
				le := "+Inf"
				if i < len(h.Counts)-1 {
					le = series.bound(i)
				}
				fmt.Fprintf(w, "%s_bucket{peer=\"%s\",le=\"%s\"} %d\n", series.name, label(s.path), le, count)
			}
			fmt.Fprintf(w, "%s_sum{peer=\"%s\"} %s\n", series.name, label(s.path), series.sum(h.Sum))
			fmt.Fprintf(w, "%s_count{peer=\"%s\"} %d\n", series.name, label(s.path), count)
		}
	}
}

// waitBound is the bound of a wait histogram's bucket i in seconds, and waitSum a sum of its observations in seconds
func waitBound(i int) string { return waitSum(1 << i) }

func waitSum(units uint64) string {
	return strconv.FormatFloat((time.Duration(units) * netstack.WaitUnit).Seconds(), 'g', -1, 64)
}

// renderEgress writes the exit node and subnet router capability. A node that
// carries nothing for anybody writes none of it, as with the reconciler.
//
// The advertised and announced counts are separate series rather than one
// gauge and a label, because their difference is the alert: a prefix is
// announced only while its family is ready, its chains, set and timeout
// objects reading back as written, the kernel forwarding it, the host holding
// every address its classes translate to and, where its lookups run, routing
// a translated packet and its reply the way the translation needs, so
// announced below advertised is this node declining to attract traffic it
// would drop, and no peer can see that from its own end.
func (c *Client) renderEgress(w io.Writer) {
	status := c.exitStatus()
	if !status.Enabled {
		return
	}
	// The rules', the translation's and connection tracking's series only for
	// an exit that installs rules, since zeros there would read as an exit
	// installing nothing
	rules := status.Userspace == nil
	if rules {
		fmt.Fprint(w, "# HELP ranet3_egress_rules_installed Rules the host holds in this node's chains as the exit's last pass or stop read them back. The count is zero where a pass could not read them back or a stop could not after writing them. A stop that has neither written nor read them back keeps the count of the record before it.\n")
		fmt.Fprint(w, "# TYPE ranet3_egress_rules_installed gauge\n")
		fmt.Fprintf(w, "ranet3_egress_rules_installed %d\n", status.Installed)
	}
	fmt.Fprint(w, "# HELP ranet3_egress_prefixes Prefixes this node offers to carry, and the ones it is announcing: announcing fewer is this node withholding the prefixes of a family that is not ready, for the reason ranet3 status gives.\n")
	fmt.Fprint(w, "# TYPE ranet3_egress_prefixes gauge\n")
	fmt.Fprintf(w, "ranet3_egress_prefixes{state=\"advertised\"} %d\n", len(status.Advertise))
	fmt.Fprintf(w, "ranet3_egress_prefixes{state=\"announced\"} %d\n", len(status.Announced))
	if rules {
		fmt.Fprint(w, "# HELP ranet3_egress_flows_total Connections the translation rules have rewritten. A nat chain is consulted once per connection, so this counts flows rather than packets.\n")
		fmt.Fprint(w, "# TYPE ranet3_egress_flows_total counter\n")
		fmt.Fprintf(w, "ranet3_egress_flows_total %d\n", status.Flows)
		fmt.Fprint(w, "# HELP ranet3_egress_untranslated_flows_total Connections a class of none left under the source they carry, counted once per connection as the flows are.\n")
		fmt.Fprint(w, "# TYPE ranet3_egress_untranslated_flows_total counter\n")
		fmt.Fprintf(w, "ranet3_egress_untranslated_flows_total %d\n", status.Untranslated)
	}
	fmt.Fprint(w, "# HELP ranet3_egress_refused_total Packets refused past their source's share of the flows through this node, each retry of a refused flow counted, answered host unreachable over IPv4 and administratively prohibited over IPv6.\n")
	fmt.Fprint(w, "# TYPE ranet3_egress_refused_total counter\n")
	fmt.Fprintf(w, "ranet3_egress_refused_total{family=\"ipv4\"} %d\n", status.Refused.IPv4)
	fmt.Fprintf(w, "ranet3_egress_refused_total{family=\"ipv6\"} %d\n", status.Refused.IPv6)
	if u := status.Userspace; u != nil && u.Host != nil {
		fmt.Fprint(w, "# HELP ranet3_egress_host_held Held slots of the userspace exit, one for each TCP connection whose relay has ended and whose host socket did not read closed then, each counted in its source's share and against the host ports until the exit gives it back.\n")
		fmt.Fprint(w, "# TYPE ranet3_egress_host_held gauge\n")
		fmt.Fprintf(w, "ranet3_egress_host_held %d\n", u.Host.Held)
	}
	if rules {
		fmt.Fprint(w, "# HELP ranet3_egress_dropped_total Packets out of the mesh, and into it under return, dropped because no flow is tracked for them, which a rule that translates would otherwise send on under their own source.\n")
		fmt.Fprint(w, "# TYPE ranet3_egress_dropped_total counter\n")
		fmt.Fprintf(w, "ranet3_egress_dropped_total{family=\"ipv4\"} %d\n", status.Dropped.IPv4)
		fmt.Fprintf(w, "ranet3_egress_dropped_total{family=\"ipv6\"} %d\n", status.Dropped.IPv6)
	}
	// each left out while the host's connection tracking is unread, as before its module has loaded
	if status.ConntrackCount != nil {
		fmt.Fprint(w, "# HELP ranet3_egress_conntrack_entries Entries the host's connection tracking table holds, which each source's share of the flows comes out of.\n")
		fmt.Fprint(w, "# TYPE ranet3_egress_conntrack_entries gauge\n")
		fmt.Fprintf(w, "ranet3_egress_conntrack_entries %d\n", *status.ConntrackCount)
	}
	if status.ConntrackMax != nil {
		fmt.Fprint(w, "# HELP ranet3_egress_conntrack_max The most entries the host's connection tracking table takes, net.netfilter.nf_conntrack_max, which a pass reads and this node never writes.\n")
		fmt.Fprint(w, "# TYPE ranet3_egress_conntrack_max gauge\n")
		fmt.Fprintf(w, "ranet3_egress_conntrack_max %d\n", *status.ConntrackMax)
	}
	if rules {
		fmt.Fprint(w, "# HELP ranet3_egress_conflicts Other source translation at the same hook at this node's priority or below, which can run ahead of this node's, and the first chain to claim a connection keeps it.\n")
		fmt.Fprint(w, "# TYPE ranet3_egress_conflicts gauge\n")
		fmt.Fprintf(w, "ranet3_egress_conflicts %d\n", len(status.Conflicts))
	}
	fmt.Fprint(w, "# HELP ranet3_egress_pass_timestamp_seconds When the exit's last pass or stop stored its record, and zero before the first one has.\n")
	fmt.Fprint(w, "# TYPE ranet3_egress_pass_timestamp_seconds gauge\n")
	fmt.Fprintf(w, "ranet3_egress_pass_timestamp_seconds %d\n", unixOrZero(status.PassAt))
	fmt.Fprint(w, "# HELP ranet3_egress_pass_failed Whether the record the exit's last pass or stop stored holds an error.\n")
	fmt.Fprint(w, "# TYPE ranet3_egress_pass_failed gauge\n")
	fmt.Fprintf(w, "ranet3_egress_pass_failed %d\n", boolValue(status.Err != ""))
	ready := status.Ready
	fmt.Fprint(w, "# HELP ranet3_egress_ready Whether this node carries a family out of the mesh translated, which egress of that family waits for in both modes.\n")
	fmt.Fprint(w, "# TYPE ranet3_egress_ready gauge\n")
	fmt.Fprintf(w, "ranet3_egress_ready{family=\"ipv4\"} %d\n", boolValue(slices.Contains(ready, "ipv4")))
	fmt.Fprintf(w, "ranet3_egress_ready{family=\"ipv6\"} %d\n", boolValue(slices.Contains(ready, "ipv6")))
}

// The dataplane is this process rather than the kernel, so a scrape is the
// only place from which a steered path that stopped working can be seen.
//
// What this node did for a peer and what it did with its own traffic are
// separate series, because they fail for different reasons. A rising dropped
// means peers are sending packets this node will not act on, and a rising
// steer_dropped means this node's own
// policy is pointing somewhere the mesh cannot reach.
func (c *Client) renderSegmentCounters(w io.Writer) {
	segments := c.Mesh.SegmentCounters()
	fmt.Fprint(w, "# HELP ranet3_segments_forwarded_total Packets an End behavior sent on to their next segment.\n")
	fmt.Fprint(w, "# TYPE ranet3_segments_forwarded_total counter\n")
	fmt.Fprintf(w, "ranet3_segments_forwarded_total %d\n", segments.Forwarded)
	fmt.Fprint(w, "# HELP ranet3_segments_delivered_total Packets an End.DT46 behavior took the outer header off and handed to the forwarding decision, counted before it writes them to the tun, hands them to the exit, forwards, answers or drops them.\n")
	fmt.Fprint(w, "# TYPE ranet3_segments_delivered_total counter\n")
	fmt.Fprintf(w, "ranet3_segments_delivered_total %d\n", segments.Delivered)
	fmt.Fprint(w, "# HELP ranet3_segments_dropped_total Packets addressed to one of this node's segments that it refused or would not act on, and packets End rewrote that went no further.\n")
	fmt.Fprint(w, "# TYPE ranet3_segments_dropped_total counter\n")
	fmt.Fprintf(w, "ranet3_segments_dropped_total %d\n", segments.Dropped)
	fmt.Fprint(w, "# HELP ranet3_segments_answered_total ICMP errors sent for dropped packets, which is the half of the dropped ones whose sender was told why.\n")
	fmt.Fprint(w, "# TYPE ranet3_segments_answered_total counter\n")
	fmt.Fprintf(w, "ranet3_segments_answered_total %d\n", segments.Answered)
	fmt.Fprint(w, "# HELP ranet3_segments_egressed_total Packets an egress segment handed to the exit to leave the mesh.\n")
	fmt.Fprint(w, "# TYPE ranet3_segments_egressed_total counter\n")
	fmt.Fprintf(w, "ranet3_segments_egressed_total %d\n", segments.Egressed)
	fmt.Fprint(w, "# HELP ranet3_segments_refused_total Packets a local SID refused, for an outer source outside overlay other than an IPv4-mapped IPv6 source at any SID or, at an egress segment, for an outer source outside its allow list's entries inside overlay or an inner source outside the list, or an inner packet from a source other than an IPv4-mapped IPv6 one to a destination other than a multicast destination or the limited broadcast, but a Not-ECT one that arrived under an outer CE, that no router forwards, that the mesh routes no reply to or whose destination the mesh routes itself or overlay holds, which are among the dropped ones and never answered.\n")
	fmt.Fprint(w, "# TYPE ranet3_segments_refused_total counter\n")
	fmt.Fprintf(w, "ranet3_segments_refused_total %d\n", segments.Refused)
	fmt.Fprint(w, "# HELP ranet3_segments_not_ready_total Packets an egress segment let through and dropped because their family was not ready.\n")
	fmt.Fprint(w, "# TYPE ranet3_segments_not_ready_total counter\n")
	fmt.Fprintf(w, "ranet3_segments_not_ready_total %d\n", segments.NotReady)
	fmt.Fprint(w, "# HELP ranet3_segments_ecn_unused_total Packets an End.DT46 behavior decapsulated whose inner and outer ECN fields were a combination RFC 6040 section 4.2 lists as currently unused, the dropped ones among them.\n")
	fmt.Fprint(w, "# TYPE ranet3_segments_ecn_unused_total counter\n")
	fmt.Fprintf(w, "ranet3_segments_ecn_unused_total %d\n", segments.ECNUnused)
	fmt.Fprint(w, "# HELP ranet3_steered_total This node's own packets a steering policy encapsulated.\n")
	fmt.Fprint(w, "# TYPE ranet3_steered_total counter\n")
	fmt.Fprintf(w, "ranet3_steered_total %d\n", segments.Steered)
	fmt.Fprint(w, "# HELP ranet3_steer_dropped_total Packets a steering policy claimed and this node did not send: too large to encapsulate, or with no route to their first segment.\n")
	fmt.Fprint(w, "# TYPE ranet3_steer_dropped_total counter\n")
	fmt.Fprintf(w, "ranet3_steer_dropped_total{reason=\"too_large\"} %d\n", segments.Unsteered)
	fmt.Fprintf(w, "ranet3_steer_dropped_total{reason=\"no_route\"} %d\n", segments.Unrouted)
}

// renderTransitCounters writes the counters of the forwarding decision, of the checks of a read off the tun and of an egress segment's drop of an inner packet to a multicast destination or the limited broadcast that its allow list let through, but a Not-ECT one that arrived under an outer CE, as one series, decision saying what became of a packet and reason why one was dropped
// reason is empty for the decisions that are no drop
func (c *Client) renderTransitCounters(w io.Writer) {
	writeTransitCounters(w, control.TransitCounters(c.Mesh.TransitCounters()))
}

func writeTransitCounters(w io.Writer, transit control.TransitCounters) {
	fmt.Fprint(w, "# HELP ranet3_transit_packets_total Packets the forwarding decision took, reads off the tun it dropped and an egress segment's inner packets to a multicast destination or the limited broadcast that its allow list let through, but a Not-ECT one that arrived under an outer CE, by what became of them, forwarded, delivered or dropped by reason, and the ICMP errors about them, about an egress segment's inner packets of a family not ready and about the packets the userspace exit answers itself, each sent, found no source for, or due and not sent.\n")
	fmt.Fprint(w, "# TYPE ranet3_transit_packets_total counter\n")
	fmt.Fprintf(w, "ranet3_transit_packets_total{decision=\"forwarded\",reason=\"\"} %d\n", transit.Forwarded)
	fmt.Fprintf(w, "ranet3_transit_packets_total{decision=\"delivered\",reason=\"\"} %d\n", transit.Delivered)
	for _, drop := range transit.Drops() {
		fmt.Fprintf(w, "ranet3_transit_packets_total{decision=\"dropped\",reason=\"%s\"} %d\n", drop.Label, drop.Packets)
	}
	fmt.Fprintf(w, "ranet3_transit_packets_total{decision=\"answered\",reason=\"\"} %d\n", transit.Answered)
	fmt.Fprintf(w, "ranet3_transit_packets_total{decision=\"unanswered\",reason=\"\"} %d\n", transit.Unanswered)
	fmt.Fprintf(w, "ranet3_transit_packets_total{decision=\"unsent\",reason=\"\"} %d\n", transit.Unsent)
}

// renderKernel writes the route reconciler's last pass, the half of a node
// that bird_protocol_* reported for kbabel4 and kbabel6 while BIRD still ran
// here. A node whose reconciler is off writes none of it, rather than four
// zeroes that read as a reconciler doing nothing.
func (c *Client) renderKernel(w io.Writer) {
	kernel := c.kernel()
	if !kernel.Enabled {
		return
	}
	fmt.Fprint(w, "# HELP ranet3_kernel_routes_installed Routes the kernel holds for this reconciler as of its last pass.\n")
	fmt.Fprint(w, "# TYPE ranet3_kernel_routes_installed gauge\n")
	fmt.Fprintf(w, "ranet3_kernel_routes_installed %d\n", kernel.Installed)
	fmt.Fprint(w, "# HELP ranet3_kernel_routes_skipped Routes the platform refused in the last pass, cover members left out with their family, and zero routes a cover installs as nothing.\n")
	fmt.Fprint(w, "# TYPE ranet3_kernel_routes_skipped gauge\n")
	fmt.Fprintf(w, "ranet3_kernel_routes_skipped %d\n", kernel.Skipped)
	fmt.Fprint(w, "# HELP ranet3_kernel_pass_timestamp_seconds When the last pass finished, and zero before the first one has.\n")
	fmt.Fprint(w, "# TYPE ranet3_kernel_pass_timestamp_seconds gauge\n")
	fmt.Fprintf(w, "ranet3_kernel_pass_timestamp_seconds %d\n", unixOrZero(kernel.PassAt))
	fmt.Fprint(w, "# HELP ranet3_kernel_pass_failed Whether the last pass reported an error.\n")
	fmt.Fprint(w, "# TYPE ranet3_kernel_pass_failed gauge\n")
	fmt.Fprintf(w, "ranet3_kernel_pass_failed %d\n", boolValue(kernel.Err != ""))
	// under cap.exit fallback = "none" alone, the one setting that runs the switch
	if kernel.Exit != nil && kernel.Exit.Fallback != nil {
		writeFallback(w, *kernel.Exit.Fallback)
	}
	writeTaken(w, c.lookups())
}

// writeFallback writes the kill switch as the last pass left it, 1 while it is holding or passing
func writeFallback(w io.Writer, fallback control.KernelFallback) {
	holding := fallback.State == string(kernel.FallbackHolding) || fallback.State == string(kernel.FallbackPassing)
	fmt.Fprint(w, "# HELP ranet3_kernel_fallback_holding Whether the kill switch of cap.exit fallback none read back as written at its last read, on Linux with each of its rules at 5450 standing, whether it holds the host's traffic or passes into the tun what a route of the mesh takes.\n")
	fmt.Fprint(w, "# TYPE ranet3_kernel_fallback_holding gauge\n")
	fmt.Fprintf(w, "ranet3_kernel_fallback_holding %d\n", boolValue(holding))
	if fallback.Dropped == nil {
		return
	}
	fmt.Fprint(w, "# HELP ranet3_kernel_fallback_dropped_packets_total Packets the last lines of the kill switch's chains dropped, as the last read of the chains that succeeded found them, which a rewrite of the chains starts from zero, absent until a read of this process succeeds.\n")
	fmt.Fprint(w, "# TYPE ranet3_kernel_fallback_dropped_packets_total counter\n")
	fmt.Fprintf(w, "ranet3_kernel_fallback_dropped_packets_total %d\n", fallback.Dropped.Packets)
}

func writeTaken(w io.Writer, lookups []kernel.Lookup) {
	for _, gauge := range []struct {
		name, help string
		underlay   bool
	}{
		{"ranet3_kernel_overlay_taken", "Overlay holds whose address the last pass whose batch answered found taken, for each family it asked.", false},
		{"ranet3_kernel_underlay_taken", "Sends of live sessions whose lookup under the underlay's mark the last pass whose batch answered found answered through the tun, for each family it asked. Each lookup carries the source and interface its send carries.", true},
	} {
		asked := map[kernel.Family]bool{}
		taken := map[kernel.Family]int{}
		for _, lookup := range lookups {
			if lookup.Underlay() == gauge.underlay {
				asked[lookup.Family] = true
				taken[lookup.Family] += boolValue(lookup.Taken)
			}
		}
		if len(asked) == 0 {
			continue
		}
		fmt.Fprintf(w, "# HELP %s %s\n", gauge.name, gauge.help)
		fmt.Fprintf(w, "# TYPE %s gauge\n", gauge.name)
		for _, family := range []kernel.Family{kernel.FamilyIPv4, kernel.FamilyIPv6} {
			if asked[family] {
				fmt.Fprintf(w, "%s{family=\"%s\"} %d\n", gauge.name, family, taken[family])
			}
		}
	}
}

// unixOrZero is the unix time of a pass or an exit's stop, and zero rather
// than a negative number before the first one, since the zero time predates
// the epoch by two millennia and an alert reading "older than five minutes"
// would be true of it either way.
func unixOrZero(at time.Time) int64 {
	if at.IsZero() {
		return 0
	}
	return at.Unix()
}

// hubs is the underlay's and those of the exchanges in the mesh
func (c *Client) hubs() []*transport.Hub {
	hubs := []*transport.Hub{c.hub}
	if d := c.sessions.direct; d != nil {
		hubs = append(hubs, d.ipv4.Hub, d.ipv6.Hub)
	}
	return hubs
}

// refusals counts the datagrams all hubs refused by cause
func (c *Client) refusals() (counts [len(transport.RefusalCauses)]uint64) {
	for _, hub := range c.hubs() {
		for i, count := range hub.Refusals() {
			counts[i] += count
		}
	}
	return counts
}

// receiveDropped counts the datagrams all hubs dropped, those of the exchanges carrying no ESP to drop
func (c *Client) receiveDropped() control.ReceiveDropped {
	dropped := c.hub.Dropped()
	for _, hub := range c.hubs()[1:] {
		dropped.IKEQueue += hub.Dropped().IKEQueue
	}
	return control.ReceiveDropped(dropped)
}

// renderReceiveCounters writes the three the hub keeps. They are separate
// series on purpose: a rising dropped means this node is behind on receive,
// which is the only signal there is for that, and its cause label names the check that dropped. A rising refused means somebody
// is sending it datagrams it has nowhere to put. Keepalives are the RFC
// 3948 section 2.3 datagrams a NATed peer sends to hold its mapping open,
// which are expected rather than unwanted. Anyone who can reach the port can
// raise any of them, so none is a fault by itself, and mixing them would make
// the first two unreadable.
func (c *Client) renderReceiveCounters(w io.Writer) {
	fmt.Fprint(w, "# HELP ranet3_receive_dropped_total Inbound datagrams received for a session and dropped, by the check that dropped them.\n")
	fmt.Fprint(w, "# TYPE ranet3_receive_dropped_total counter\n")
	for _, drop := range c.receiveDropped().Causes() {
		fmt.Fprintf(w, "ranet3_receive_dropped_total{cause=%q} %d\n", drop.Label, drop.Datagrams)
	}

	fmt.Fprint(w, "# HELP ranet3_receive_refused_total Inbound datagrams nothing here wanted, by cause.\n")
	fmt.Fprint(w, "# TYPE ranet3_receive_refused_total counter\n")
	refusals := c.refusals()
	for i, cause := range transport.RefusalCauses {
		fmt.Fprintf(w, "ranet3_receive_refused_total{cause=%q} %d\n", cause, refusals[i])
	}

	fmt.Fprint(w, "# HELP ranet3_receive_keepalives_total Inbound RFC 3948 NAT keepalives, ignored on arrival.\n")
	fmt.Fprint(w, "# TYPE ranet3_receive_keepalives_total counter\n")
	fmt.Fprintf(w, "ranet3_receive_keepalives_total %d\n", c.hub.Keepalives())
}

// renderReceiveStorage writes the hub's receive storage against its bound, each count read once
func (c *Client) renderReceiveStorage(w io.Writer) {
	storage := c.hub.ReceiveStorage()
	for _, gauge := range []struct {
		name, help string
		value      int64
	}{
		{"ranet3_receive_held_bytes", "Receive storage the batches queued for the sessions or on their way to the tun hold.", storage.Held},
		{"ranet3_receive_held_peak_bytes", "The most receive storage the sessions held at once since startup.", storage.HeldPeak},
		{"ranet3_receive_budget_bytes", "Receive storage the sessions share evenly, which a session past its share borrows from while the sessions hold at most it.", storage.Budget},
		{"ranet3_receive_ceiling_bytes", "The most receive storage the sessions hold at once, twice the budget.", storage.Ceiling},
		{"ranet3_receive_sessions", "Sessions that took an ESP SPI, among which the budget is shared.", storage.Sessions},
	} {
		fmt.Fprintf(w, "# HELP %s %s\n", gauge.name, gauge.help)
		fmt.Fprintf(w, "# TYPE %s gauge\n", gauge.name)
		fmt.Fprintf(w, "%s %d\n", gauge.name, gauge.value)
	}
}

// renderPairSockets writes the sockets the hub holds connected to one busy peer each, under the prefix of their transport.pair events
// a fallback and a failed connect each leave the peer's sends on the shared socket, which carries them, until the next sweep
func (c *Client) renderPairSockets(w io.Writer) {
	sockets, fallbacks, failed := c.hub.PairSockets(), c.hub.PairFallbacks(), c.hub.PairConnectsFailed()
	fmt.Fprint(w, "# HELP ranet3_transport_pair_sockets Sockets open or opening that are connected to one busy peer each.\n")
	fmt.Fprint(w, "# TYPE ranet3_transport_pair_sockets gauge\n")
	fmt.Fprintf(w, "ranet3_transport_pair_sockets %d\n", sockets)

	fmt.Fprint(w, "# HELP ranet3_transport_pair_fallbacks_total Sockets connected to one peer that a send or a read failed on, whose pairs went back to the shared socket.\n")
	fmt.Fprint(w, "# TYPE ranet3_transport_pair_fallbacks_total counter\n")
	fmt.Fprintf(w, "ranet3_transport_pair_fallbacks_total %d\n", fallbacks)

	fmt.Fprint(w, "# HELP ranet3_transport_pair_connects_failed_total Connects of a socket to one busy peer that failed, whose pairs stayed on the shared socket.\n")
	fmt.Fprint(w, "# TYPE ranet3_transport_pair_connects_failed_total counter\n")
	fmt.Fprintf(w, "ranet3_transport_pair_connects_failed_total %d\n", failed)
}

// MetricsHandler serves Metrics, for mounting next to the pprof endpoint.
func (c *Client) MetricsHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		c.Metrics(w)
	})
}

// label escapes a label value the way the Prometheus text exposition format
// defines it, which is three sequences and no others: a backslash, a double
// quote and a newline. Go's %q escapes every rune unicode.IsPrint rejects, as
// \t or \u00a0, and a scrape carrying one of those is refused whole rather
// than in part, so one tab or non-breaking space pasted into an organization
// or common name takes every series on the node out of monitoring. The values
// here are built from those names and from the identity a peer asserts.
func label(value string) string {
	var b strings.Builder
	for _, r := range value {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func boolValue(b bool) int {
	if b {
		return 1
	}
	return 0
}

// paths is every path holding a live session, sorted so a scrape is stable.
func (s *sessionSet) paths() []string {
	s.mu.Lock()
	paths := make([]string, 0, len(s.live))
	for path := range s.live {
		paths = append(paths, path)
	}
	s.mu.Unlock()
	slices.Sort(paths)
	return paths
}

// countInbound is called once per decrypted batch rather than once per packet,
// so the hot path pays one atomic add per batch and nothing per packet. The
// refused half is noteInboundDropped's, which counts and reports together: two
// callers adding to one counter is how a batch gets counted twice.
func (c *Client) countInbound(delivered int) {
	if delivered > 0 {
		c.inboundPackets.Add(uint64(delivered))
	}
}

// espDrops is the error the result of a packet matches for each check a session drops an ESP packet at, in the order of control.InboundDropCauses' fields, which name each as the cause label of ranet3_esp_inbound_dropped_total does
// the last takes every error none of the others matches
var espDrops = [...]error{errUnknownSPI, esp.ErrShort, esp.ErrSequenceZero, esp.ErrTooOld, esp.ErrReplayed, esp.ErrAuthentication, esp.ErrTrailer, esp.ErrByteLimit, errTunnelPayload, errECNDropped, nil}

// espDropOf is the place in espDrops of the check that dropped a packet with err
// it runs for each packet dropped on the session's one emitter, which a flood of replayed or forged datagrams keeps busy,
// so the error and the one it wraps, which is how every check reports, are compared to each check's first,
// and only an error neither matches walks its chain for each check
func espDropOf(err error) int {
	checks := espDrops[:len(espDrops)-1]
	if i := slices.Index(checks, err); i >= 0 {
		return i
	}
	if i := slices.Index(checks, errors.Unwrap(err)); i >= 0 {
		return i
	}
	for i, dropped := range checks {
		if errors.Is(err, dropped) {
			return i
		}
	}
	return len(espDrops) - 1
}

// inboundDropCauses is the packets the sessions dropped by the check that dropped them, as ranet3 status and the metrics read them
func (c *Client) inboundDropCauses() control.InboundDropCauses {
	var n [len(espDrops)]uint64
	for i := range n {
		n[i] = c.inboundDropped[i].Load()
	}
	return control.InboundDropCauses{NoSA: n[0], Short: n[1], ZeroSequence: n[2], TooOld: n[3], Replayed: n[4], Authentication: n[5],
		Trailer: n[6], ByteLimit: n[7], Payload: n[8], ECN: n[9], Other: n[10]}
}

// inboundDrops is the packets one batch of a session dropped, counted by the place in espDrops of the check that dropped each
type inboundDrops struct {
	count  int
	counts [len(espDrops)]int
	// last is the error of the last packet dropped, cause the place of its check, spi and seq its ESP header's and index its place among the batch's results, which a report names
	last     error
	cause    int
	spi, seq uint32
	index    int
	// hold is the batch's hold, whose received batches a report reads the socket of the last packet dropped from
	hold netstack.Hold
}

// note counts result, the batch's result i, dropped with err
func (d *inboundDrops) note(i int, result *inboundDecrypted, err error) {
	d.cause = espDropOf(err)
	d.count++
	d.counts[d.cause]++
	d.last = err
	d.spi, d.seq = result.Header()
	d.index = i
}

// noteInboundDropped counts the ESP packets one batch of a session dropped under
// the checks that dropped them, and reports the last of them at most once an
// interval with its check, SPI and sequence number and the socket its datagram
// came on.
//
// The inbound SPI is cleartext in every datagram, so anyone who has seen one
// can send datagrams that are refused at the replay check, before any crypto,
// and a line per batch is a line per datagram. That write is synchronous, on
// the one goroutine that also hands babel its packets, and it takes the
// process-wide log mutex that babel, IKE and the kernel reconciler share.
// Hub.noteDrop and installRoute are the same limiter for the same reason.
func (c *Client) noteInboundDropped(peer string, drops *inboundDrops) {
	for cause, n := range drops.counts {
		if n > 0 {
			c.inboundDropped[cause].Add(uint64(n))
		}
	}
	now := int64(time.Since(c.started))
	previous := c.dropReported.Load()
	if now-previous < int64(espDropReportInterval) || !c.dropReported.CompareAndSwap(previous, now) {
		return
	}
	socket := ""
	if held, _ := drops.hold.(*delivery); held != nil {
		socket = held.socket(drops.index)
	}
	causes := control.InboundDropCauses{}.Causes()
	slog.Warn("esp inbound packets dropped", "peer", peer, "cause", causes[drops.cause].Label, "spi", fmt.Sprintf("%08x", drops.spi), "seq", drops.seq,
		"socket", socket, "dropped_total", c.inboundDroppedTotal(), "err", drops.last)
}

// inboundDroppedTotal is the packets the sessions dropped, every check's together
func (c *Client) inboundDroppedTotal() uint64 {
	return c.inboundDropCauses().Total()
}
