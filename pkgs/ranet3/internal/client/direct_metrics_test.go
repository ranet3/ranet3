// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"log/slog"
	"maps"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/internal/babel"
	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/handoff"
	"ranet3.com/pkgs/ranet3/transport"
)

// a session that is forbidden counts under a cause of its own and starts no hold
func TestMetricsCountForbiddenDirectSessions(t *testing.T) {
	c := testClient(t)
	h := c.speaker.AddDirectPeer(sinkPeer(t, "direct"), directThird, 0)
	t.Cleanup(h.Close)
	for _, count := range []string{"0", "1"} {
		var out strings.Builder
		c.Metrics(&out)
		for _, line := range []string{`ranet3_handoff_signaled_total{cause="session_forbidden"} ` + count, "ranet3_handoff_holddowns_total 0"} {
			if !strings.Contains(out.String(), "\n"+line+"\n") {
				t.Errorf("missing metric %s", line)
			}
		}
		h.Unselect(babel.SessionForbidden)
	}
}

// a packet of an exchange that is refused counts with the datagrams the underlay's hub refuses, in the metrics and the status
func TestRefusedPacketOfAnExchangeCounts(t *testing.T) {
	c := testClient(t)
	setServingConfig(c, &config.Config{Node: nodeSpec(1).id})
	setServingIndex(c, signedIndex(t, signedRecord(t, nodeSpec(1).id, nodeSpec(1).keys, nodeSpec(1).overlay)))
	before := c.Status().ESP.ReceiveRefused
	for _, own := range nodeSpec(1).overlay {
		to := netip.MustParseAddr(own)
		from := to.Next()
		if !c.sessions.direct.deliver(udpPacket(from, to, transport.OverlayPort, transport.OverlayPort, make([]byte, 1300))) {
			t.Fatalf("the hub left the packet to %s", to)
		}
	}
	var out strings.Builder
	c.Metrics(&out)
	if line := `ranet3_receive_refused_total{cause="oversize"} 2`; !strings.Contains(out.String(), "\n"+line+"\n") {
		t.Errorf("missing metric %s", line)
	}
	if got := c.Status().ESP.ReceiveRefused; got != before+2 {
		t.Errorf("the status has %d refused datagrams, want %d", got, before+2)
	}
}

var directSeries = regexp.MustCompile(`(?m)^ranet3_handoff_(attempts_total\{result|sessions_ended_total\{cause)="([a-z_]+)"\} (\d+)$`)

// counted is the results of attempts and the causes of ends in the metrics of the node that are not zero, and how many of each there are with a zero
func (n *directNode) counted(t *testing.T) (results, causes map[string]int, series int) {
	t.Helper()
	var out strings.Builder
	n.direct.render(&out)
	results, causes = make(map[string]int), make(map[string]int)
	for _, line := range directSeries.FindAllStringSubmatch(out.String(), -1) {
		series++
		count, err := strconv.Atoi(line[3])
		if err != nil {
			t.Fatal(err)
		}
		if count > 0 {
			map[bool]map[string]int{true: results, false: causes}[strings.HasPrefix(line[1], "attempts")][line[2]] = count
		}
	}
	return results, causes, series
}

// each attempt has one result in the metrics of its end and the same one in the events, whose start came before it
func TestMetricsCountEachAttemptOnce(t *testing.T) {
	during := func(step int, change func(m *directMesh)) func(m *directMesh) {
		return func(m *directMesh) {
			m.wire(m.t)
			m.within(func() {
				m.passed = func(message exchangeMessage) {
					if directSteps[step].is(message, m.nodes[0]) {
						change(m)
					}
				}
			})
		}
	}
	for name, test := range map[string]struct {
		ahead     func(m *directMesh)
		near, far map[string]int
	}{
		"a session":      {near: map[string]int{"session": 1}, far: map[string]int{"session": 1}},
		"no shared link": {ahead: func(m *directMesh) { m.setLink(m.nodes[1], "3fff:2::2/64") }, near: map[string]int{"failed": 1}, far: map[string]int{"failed": 1}},
		"a configured session at the other end": {ahead: func(m *directMesh) { m.nodes[1].configures(m.t, m.nodes[0]) },
			near: map[string]int{"refused": 1}, far: map[string]int{"turned_away": 1}},
		"a configured session at this end": {ahead: during(stepQuestion+2, func(m *directMesh) { m.nodes[0].configures(m.t, m.nodes[1]) }),
			near: map[string]int{"configured_session": 1}, far: map[string]int{"failed": 1}},
		"a document": {ahead: during(stepQuestion+2, func(m *directMesh) {
			m.sign(append(m.records(), signedRecord(m.t, directThird, m.nodes[1].keys, nil))...)
		}), near: map[string]int{"forbidden": 1}, far: map[string]int{"forbidden": 1}},
		"a lost address": {ahead: during(stepQuestion+2, func(m *directMesh) {
			m.setLinks(m.nodes[0], nil)
			m.nodes[0].direct.networkChanged()
		}), near: map[string]int{"network": 1}, far: map[string]int{"failed": 1}},
		"an address that went ahead of the answer": {ahead: during(stepQuestion+1, func(m *directMesh) { m.setLinks(m.nodes[0], nil) }),
			near: map[string]int{"network": 1}, far: map[string]int{"failed": 1}},
		"a node that leaves": {ahead: during(stepQuestion, func(m *directMesh) { go m.nodes[0].stops() }),
			near: map[string]int{"leaving": 1}, far: map[string]int{"failed": 1}},
		"no route for a message": {ahead: func(m *directMesh) {
			m.nodes[0].direct.transmit = func(netip.Addr, []byte) error { return errNoRoute }
		}, near: map[string]int{"no_route": 1}},
		"no refusal left at the other end": {ahead: func(m *directMesh) {
			m.nodes[1].configures(m.t, m.nodes[0])
			for refused := true; refused; {
				arrived, _ := m.nodes[1].direct.table.Admit(m.nodes[0].id, true, 0)
				refused = arrived != nil
			}
		}, near: map[string]int{"failed": 1}, far: map[string]int{"turned_away": 1}},
		"no route at all": {ahead: func(m *directMesh) { m.nodes[0].speaker.via = "" }},
		"both at once": {ahead: func(m *directMesh) { m.nodes[1].demands <- m.nodes[0].in6() },
			near: map[string]int{"session": 1, "turned_away": 1}, far: map[string]int{"session": 1, "crossed": 1}},
	} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			m := newDirectMesh(t, nodeSpecs(2)...)
			near, far := m.nodes[0], m.nodes[1]
			for _, n := range m.nodes {
				n.direct.transmit = func(_ netip.Addr, raw []byte) error { m.carry([][]byte{raw}); return nil }
			}
			m.flight = messageFlight
			if test.ahead != nil {
				test.ahead(m)
			}
			m.starts(t)
			near.wants(far.in6())
			time.Sleep(30 * time.Second)
			synctest.Wait()
			for n, want := range map[*directNode]map[string]int{near: test.near, far: test.far} {
				results, _, series := n.counted(t)
				if !maps.Equal(results, want) || series != len(stopResults)+2+len(endingCauses) {
					t.Errorf("%s counts %v in %d series, want %v", n.id, results, series, want)
				}
				other := map[*directNode]*directNode{near: far, far: near}[n]
				// open is how many attempts of each role began and have not ended, as the events go by
				ended, open := make(map[string]int), make(map[string]int)
				for _, event := range n.events.Recorded(func(kind, _ string, _ []slog.Attr) bool { return strings.HasPrefix(kind, "handoff.attempt.") }, 0) {
					role, result := event.Attrs["role"], event.Attrs["result"]
					if event.Peer != directPath(other.id, n.id) {
						t.Errorf("%s has an event of an attempt with %s", n.id, event.Peer)
					}
					if event.Kind == "handoff.attempt.started" {
						open[role]++
						continue
					}
					if open[role]--; open[role] < 0 {
						t.Errorf("%s has an end as %s ahead of the start in the role %s", n.id, result, role)
					}
					// near alone asks, but for the attempt of far that gives way
					if want := ikeRole(n == near || result == stopResults[byCrossing]); role != want {
						t.Errorf("%s has an end as %s in the role %s, want %s", n.id, result, role, want)
					}
					ended[result]++
				}
				for result, count := range ended {
					if results[result] != count {
						t.Errorf("%s has %d ends as %s in the events", n.id, count, result)
					}
				}
				delete(results, resultTurnedAway)
				maps.DeleteFunc(open, func(_ string, count int) bool { return count == 0 })
				if len(open) != 0 || len(ended) != len(results) {
					t.Errorf("%s has the ends %v in the events, and %v began and never ended", n.id, ended, open)
				}
			}
		}))
	}
}

// a session has one end in the metrics and in the events, whichever of its two ends it comes from, and the gauge has those that go on
func TestMetricsCountEachSessionOnce(t *testing.T) {
	for name, test := range map[string]struct {
		change    func(m *directMesh)
		wait      time.Duration
		near, far string
	}{
		"none":                             {change: func(*directMesh) {}, wait: 30 * time.Second},
		"no route":                         {change: func(m *directMesh) { m.nodes[0].speaker.withdraws(); m.nodes[1].speaker.withdraws() }, wait: 30 * time.Second, near: "unused", far: "unused"},
		"no payload":                       {change: func(m *directMesh) { m.nodes[0].sent.Store(true); m.nodes[1].sent.Store(true) }, wait: 12 * time.Minute, near: "used", far: "used"},
		"a configured session at this end": {change: func(m *directMesh) { m.nodes[0].configures(m.t, m.nodes[1]) }, wait: 5 * time.Second, near: "dropped", far: "unused"},
		"lists without its PRF": {change: func(m *directMesh) {
			m.nodes[0].lists(ike.Crypto{IKE: ike.IKESuites{PRF: []string{"sha256"}}})
			m.nodes[0].sessions.resuite()
		}, wait: 5 * time.Second, near: "dropped", far: "unused"},
		"a lost address": {change: func(m *directMesh) {
			for _, n := range m.nodes {
				m.setLinks(n, nil)
				n.direct.networkChanged()
			}
		}, wait: 5 * time.Second, near: "dropped", far: "dropped"},
	} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			m, near, far := directPair(t, 0)
			test.change(m)
			time.Sleep(test.wait)
			synctest.Wait()
			for n, cause := range map[*directNode]string{near: test.near, far: test.far} {
				_, causes, _ := n.counted(t)
				want := make(map[string]int)
				if cause != "" {
					want[cause] = 1
				}
				var out strings.Builder
				n.direct.render(&out)
				if held := strings.Contains(out.String(), "\nranet3_handoff_sessions 1\n"); !maps.Equal(causes, want) || held != (cause == "") {
					t.Errorf("%s counts the ends %v, want %v, and a session held: %t", n.id, causes, want, held)
				}
				for _, event := range recorded(n.events, "handoff.session.ended") {
					if causes[event.Attrs["cause"]]--; event.Peer != directPath(m.nodes[0].id, m.nodes[1].id) && event.Peer != directPath(m.nodes[1].id, m.nodes[0].id) {
						t.Errorf("the end is recorded under %q", event.Peer)
					}
				}
				for cause, left := range causes {
					if left != 0 {
						t.Errorf("%s has %d ends as %s more in the metrics than in the events", n.id, left, cause)
					}
				}
			}
		}))
	}
}

// what the limits on key exchanges leave unanswered counts, and a node without direct sessions has no series of them
func TestMetricsCountLimitedExchanges(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m := newDirectMesh(t, nodeSpecs(2)...)
		near, far := m.nodes[0], m.nodes[1]
		m.runs(t)
		far.sessions.mu.Lock()
		for range 3 {
			far.direct.limit.Take(near.id, far.direct.now())
		}
		far.sessions.mu.Unlock()
		near.wants(far.in6())
		if len(m.of(near, ike.IKE_SA_INIT)) != 1 {
			t.Fatal("no first message left")
		}
		far.direct.taggedRequests().Add(3)
		var out, none strings.Builder
		far.direct.render(&out)
		for _, line := range []string{"ranet3_handoff_exchanges_limited_total 1", "ranet3_handoff_tagged_requests_total 3"} {
			if !strings.Contains(out.String(), "\n"+line+"\n") {
				t.Errorf("missing metric %s", line)
			}
		}
		var absent *direct
		if absent.render(&none); none.Len() != 0 || absent.taggedRequests() != nil {
			t.Error("a node without direct sessions counts them")
		}
	})(t)
}

// a dial on the link that comes after the attempt it belongs to counts at the responder of configured sessions
func TestMetricsCountALateDialOnTheLink(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m := newDirectMesh(t, nodeSpecs(2)...)
		m.wire(t)
		m.flight = messageFlight
		near, far := m.nodes[0], m.nodes[1]
		m.within(func() {
			m.passed = func(message exchangeMessage) {
				if directSteps[stepQuestion+1].is(message, near) {
					far.givesUp(t, near)
				}
			}
		})
		ctx, stop := context.WithCancel(t.Context())
		accepting := make(chan struct{})
		go func() {
			defer close(accepting)
			_, _ = far.acceptPeers(ctx)
		}()
		t.Cleanup(func() { stop(); <-accepting })
		m.runs(t)
		near.wants(far.in6())
		time.Sleep(time.Second)
		synctest.Wait()
		var out strings.Builder
		if far.direct.render(&out); !strings.Contains(out.String(), "\nranet3_handoff_tagged_requests_total 1\n") {
			t.Errorf("the late dial is not in the metrics:\n%s", out.String())
		}
	})(t)
}

// each reason and each end has a name of its own
func TestResultsAndCausesHaveNames(t *testing.T) {
	seen := map[string]bool{resultSession: true, resultTurnedAway: true}
	for _, name := range append(stopResults[:], endingCauses[:]...) {
		if name == "" || seen[name] {
			t.Errorf("%q names two of them, or none", name)
		}
		seen[name] = true
	}
	if len(stopResults) != int(byRefusal)+1 || len(endingCauses) != int(handoff.Used)+1 {
		t.Error("a reason or an end has no name")
	}
}
