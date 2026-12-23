// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/bubble"
)

// about is the row of the other node in the view of n, and fails the test where the view has another one beside it
func (n *directNode) about(t *testing.T, other *directNode) (row control.HandoffNode, there bool) {
	t.Helper()
	view := n.DebugHandoff()
	if len(view) == 0 {
		return row, false
	}
	if len(view) != 1 || view[0].Node != other.id.String() {
		t.Errorf("%s has %+v in its view, want %s alone", n.id, view, other.id)
	}
	return view[0], true
}

// the view has an attempt at both ends with the stage it is in, and nothing of it once its exchange is closed
func TestHandoffViewFollowsAnAttempt(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		specs := nodeSpecs(2)
		for i := range specs {
			specs[i].link = specs[i].link[:1]
		}
		m := newDirectMesh(t, specs...)
		m.wire(t)
		m.flight = messageFlight
		near, far := m.nodes[0], m.nodes[1]
		if view := near.DebugHandoff(); view == nil || len(view) != 0 {
			t.Errorf("a node that did nothing has the view %+v", view)
		}
		type seen struct{ near, far string }
		// two messages can arrive at once
		var looking sync.Mutex
		var stages []seen
		closing := false
		stage := func(n, other *directNode) string {
			row, _ := n.about(t, other)
			if row.Session != nil {
				for _, a := range row.Attempts {
					if closing = true; a.Stage != control.HandoffClosing {
						t.Errorf("%s has the attempt %+v beside the session it led to", n.id, a)
					}
				}
				return "session"
			}
			if len(row.Attempts) != 1 {
				return ""
			}
			a := row.Attempts[0]
			role := ikeRole(n == near)
			linked := a.Link == "lan" && a.Address == netip.MustParsePrefix(n.link[0]).Addr()
			if a.Role != role || a.Own != n.in6() || a.Other != other.in6() || linked != (a.Stage == control.HandoffLink) || (a.Age == nil) != (a.Stage == control.HandoffProof && n == far) {
				t.Errorf("%s has the attempt %+v", n.id, a)
			}
			return a.Stage
		}
		m.within(func() {
			m.passed = func(exchangeMessage) {
				looking.Lock()
				defer looking.Unlock()
				if at := (seen{stage(near, far), stage(far, near)}); len(stages) == 0 || stages[len(stages)-1] != at {
					stages = append(stages, at)
				}
			}
		})
		m.runs(t)
		near.wants(far.in6())
		time.Sleep(25 * time.Second)
		synctest.Wait()
		const proof, question, link = control.HandoffProof, control.HandoffQuestion, control.HandoffLink
		for _, want := range []seen{{proof, ""}, {proof, proof}, {question, question}, {question, link}, {link, link}} {
			if !slices.Contains(stages, want) {
				t.Errorf("the two ends were never at %+v, but at %+v", want, stages)
			}
		}
		if !closing {
			t.Error("no attempt was in the view beside its session")
		}
		for _, n := range m.nodes {
			other := m.nodes[0]
			if n == near {
				other = far
			}
			live := n.directWith(other.id)
			row, _ := n.about(t, other)
			if s := row.Session; len(row.Attempts) != 0 || s == nil || s.Path != directPath(other.id, n.id) || s.Link != "lan" || s.Address != live.session.Mux().Endpoint().Local() || time.Duration(s.Age) != time.Since(live.adopted) || s.Down || s.Hosts != 1 {
				t.Errorf("%s has %+v of a session", n.id, row)
			}
		}
	})(t)
}

// looks is how many times the view is read in a row beside an attempt, so that some of them fall between any two steps of the attempt
const looks = 2000

// the view can be read at any moment of an attempt, at either end
func TestHandoffViewBesideAnAttempt(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m := newDirectMesh(t, nodeSpecs(2)...)
		m.flight = messageFlight
		var looking sync.WaitGroup
		m.within(func() {
			m.passed = func(exchangeMessage) {
				for _, n := range m.nodes {
					looking.Go(func() {
						for range looks {
							n.DebugHandoff()
						}
					})
				}
			}
		})
		m.runs(t)
		near, far := m.nodes[0], m.nodes[1]
		near.wants(far.in6())
		time.Sleep(5 * time.Second)
		looking.Wait()
		paired(t, near, far)
	})(t)
}

// an attempt that is over is closing for as long as its exchange waits for an answer to its Delete, whatever stage it came to
func TestHandoffViewTellsThatAnAttemptIsOver(t *testing.T) {
	for name, test := range map[string]struct {
		ahead func(m *directMesh)
		// last is the last message that arrives
		last int
		// then ends the attempt of the node over, or nothing does but the silence
		then func(m *directMesh)
		over int
		at   time.Duration
	}{
		"no shared link":        {ahead: func(m *directMesh) { m.setLink(m.nodes[1], "3fff:2::2/64") }, last: stepQuestion + 1, at: time.Second},
		"a dial without answer": {ahead: func(m *directMesh) { m.wire(m.t) }, last: stepQuestion + 1, at: linkDial + time.Second},
		"a configured session":  {last: stepProved, then: func(m *directMesh) { m.nodes[1].configures(m.t, m.nodes[0]) }, over: 1, at: time.Second},
	} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			m := newDirectMesh(t, nodeSpecs(2)...)
			if test.ahead != nil {
				test.ahead(m)
			}
			m.within(func() {
				m.passed = func(message exchangeMessage) {
					if directSteps[test.last].is(message, m.nodes[0]) {
						m.within(func() { m.lose = func(exchangeMessage) bool { return true } })
					}
				}
			})
			m.runs(t)
			start, n, other := time.Now(), m.nodes[test.over], m.nodes[1-test.over]
			m.nodes[0].wants(m.nodes[1].in6())
			if test.then != nil {
				test.then(m)
			}
			after(start, test.at)
			row, _ := n.about(t, other)
			if len(row.Attempts) != 1 || row.Attempts[0].Stage != control.HandoffClosing {
				t.Errorf("%s has %+v, want one attempt that is closing", n.id, row)
			}
			after(start, test.at+answerWait)
			if row, _ := n.about(t, other); len(row.Attempts) != 0 {
				t.Errorf("%s still has %+v", n.id, row)
			}
		}))
	}
}

// a node with a wait after a failure or a refusal has it in the view, and one that refuses another's exchange has that exchange
func TestHandoffViewTellsWhyNothingGoes(t *testing.T) {
	for name, test := range map[string]struct {
		ahead       func(t *testing.T, m *directMesh)
		wait, delay time.Duration
		turned      bool
	}{
		"no shared link":       {ahead: func(_ *testing.T, m *directMesh) { m.setLink(m.nodes[1], "203.0.113.2/24") }, wait: 62 * time.Second, delay: 62 * time.Second},
		"a configured session": {ahead: func(t *testing.T, m *directMesh) { m.nodes[1].configures(t, m.nodes[0]) }, wait: 62 * time.Second, turned: true},
	} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			m := newDirectMesh(t, nodeSpecs(2)...)
			m.flight = messageFlight
			near, far := m.nodes[0], m.nodes[1]
			test.ahead(t, m)
			var turned atomic.Bool
			m.within(func() {
				m.passed = func(exchangeMessage) {
					if row, _ := far.about(t, near); len(row.Attempts) == 1 && row.Attempts[0].Stage == control.HandoffRefusal {
						turned.Store(true)
					}
				}
			})
			m.runs(t)
			near.wants(far.in6())
			time.Sleep(5 * time.Second)
			synctest.Wait()
			row, _ := near.about(t, far)
			if wait := time.Duration(row.Wait); row.Session != nil || len(row.Attempts) != 0 || row.Destination != far.in6() || time.Duration(row.Delay) != test.delay || wait > test.wait-4*time.Second || wait < test.wait-6*time.Second {
				t.Errorf("the end that asked has %+v, want a wait of about %s and the delay %s", row, test.wait, test.delay)
			}
			if turned.Load() != test.turned {
				t.Errorf("the end that answered had a refusal in its view: %t", turned.Load())
			}
		}))
	}
}

// the view agrees with the routes in use, through a loss of the link, its hold and the proof after it
func TestHandoffViewAgreesWithTheRoutes(t *testing.T) {
	speaking(func(t *testing.T) {
		m, near, far := speakingPair(t)
		check := func(when string, down, waiting bool, hold, left time.Duration) {
			t.Helper()
			row, _ := near.about(t, far)
			s := row.Session
			if s == nil {
				t.Fatalf("%s: no session", when)
			}
			uses := near.over(far.in6()) == near.directWith(far.id).direct.peer
			if s.Hosts != len(far.overlay) || (s.InUse == s.Hosts) != uses || s.InUse != 0 && !uses || s.Down != down || s.Waiting != waiting || time.Duration(s.Hold) != hold || time.Duration(s.Left).Round(time.Second) != left {
				t.Errorf("%s: the session is %+v and in use: %t", when, *s, uses)
			}
		}
		check("ahead of a loss", false, false, 0, 0)
		up, lost := near.links, time.Now()
		m.setLinks(near, unplugged(up))
		near.direct.networkChanged()
		check("link down", true, true, 10*time.Second, 10*time.Second)
		after(lost, 4*time.Second)
		m.setLinks(near, up)
		near.direct.networkChanged()
		check("link up", false, true, 10*time.Second, 6*time.Second)
		after(lost, 9*time.Second)
		check("proved in the hold", false, false, 10*time.Second, time.Second)
		after(lost, 11*time.Second)
		check("hold over", false, false, 10*time.Second, 0)
		meet(t, near, far)
	})(t)
}

// a node without direct sessions has an empty view
func TestHandoffViewOfANodeWithoutDirectSessions(t *testing.T) {
	if view := testClient(t).DebugHandoff(); view == nil || len(view) != 0 {
		t.Errorf("the view is %+v", view)
	}
}
