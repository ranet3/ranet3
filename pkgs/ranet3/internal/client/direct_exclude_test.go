// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/internal/babel"
	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/transport"
)

// excludes has the node's link.direct.exclude hold names, as a reload does
func (n *directNode) excludes(names ...string) {
	n.sessions.publishAndRevoke(nil, func() {
		cfg := *n.config()
		cfg.Link.Direct.Exclude = names
		n.serving.Store(&servingState{cfg: &cfg, index: n.index()})
	})
}

// the interfaces of sharesTwoLinks by their index
const exchangeIndex, lanIndex = 1, 2

// sharesTwoLinks has the two nodes of m share an exchange, which has the default route, and a LAN, with addresses of one family on both
func sharesTwoLinks(m *directMesh, family int) {
	for i, n := range m.nodes {
		m.setLinks(n, map[string]fakeLink{
			"exchange": link(exchangeIndex, sharedLink, fmt.Sprintf([]string{"3fff:9::%d/64", "203.0.113.%d/24"}[family], i+1)),
			"lan":      link(lanIndex, sharedLink, n.link[family]),
		})
		m.link.Arrive(n.hub, lanIndex)
	}
}

// two nodes that share an exchange and a LAN have their session on the LAN once either of them excludes the exchange, one that comes later included
func TestExcludedInterfaceCarriesNoDirectSession(t *testing.T) {
	for family, name := range []string{"IPv6", "IPv4"} {
		for _, test := range []struct {
			name     string
			excludes []int
			entry    string
			late     bool
			on       string
		}{
			{"neither end excludes it", nil, "", false, "exchange"},
			{"the end that asks", []int{0}, "exchange", false, "lan"},
			{"the end that is asked", []int{1}, "exchange", false, "lan"},
			{"both ends by a wildcard", []int{0, 1}, "exch*", false, "lan"},
			{"the end that asks, ahead of the interface", []int{0}, "exchange", true, "lan"},
			{"the end that is asked, ahead of the interface", []int{1}, "exchange", true, "lan"},
		} {
			t.Run(name+", "+test.name, bubble.Run(func(t *testing.T) {
				m := newDirectMesh(t, nodeSpecs(2)...)
				near, far := m.nodes[0], m.nodes[1]
				sharesTwoLinks(m, family)
				both := []map[string]fakeLink{near.links, far.links}
				for _, i := range test.excludes {
					if test.late {
						m.setLinks(m.nodes[i], map[string]fakeLink{"lan": both[i]["lan"]})
					}
					m.nodes[i].excludes(test.entry)
				}
				m.runs(t)
				if test.late {
					for _, i := range test.excludes {
						m.setLinks(m.nodes[i], both[i])
						m.nodes[i].direct.networkChanged()
					}
				}
				near.wants(far.in6())
				at, answered := paired(t, near, far)
				for i, live := range []*liveSession{at, answered} {
					if got, want := live.direct.attempt.link, both[i][test.on]; got != (directLink{test.on, want.index, want.addresses[0].Addr()}) {
						t.Errorf("%s has the session at %v, want %v on %s", m.nodes[i].id, got, want.addresses[0], test.on)
					}
				}
			}))
		}
	}
}

// a node whose one link is excluded asks nobody, and one that asks it learns of no address there
func TestNodeWithoutAnotherLinkHasNoDirectSession(t *testing.T) {
	for which, name := range []string{"the end that would ask", "the end that is asked"} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			m := newDirectMesh(t, nodeSpecs(2)...)
			m.wire(t)
			near, far := m.nodes[0], m.nodes[1]
			m.nodes[which].excludes("lan")
			m.runs(t)
			near.wants(far.in6())
			after(time.Now(), 22*time.Second)
			sent := m.sent()
			if asked := len(sent) != 0; asked != (which == 1) {
				t.Errorf("the node was asked: %t", asked)
			}
			if slices.ContainsFunc(sent, func(message exchangeMessage) bool { return message.link }) {
				t.Error("a message went over the link")
			}
			if near.directWith(far.id) != nil || far.directWith(near.id) != nil {
				t.Error("a session is held")
			}
		}))
	}
}

// a request for the address of a permitted interface that comes in on an excluded one, or on one without a name, is counted and draws nothing
func TestRequestOverAnExcludedInterfaceDrawsNothing(t *testing.T) {
	cause := slices.Index(transport.RefusalCauses[:], "interface")
	for family, name := range []string{"IPv6", "IPv4"} {
		for on, held := range map[int]bool{exchangeIndex: false, lanIndex: true, 7: false} {
			t.Run(fmt.Sprintf("%s, on interface %d", name, on), bubble.Run(func(t *testing.T) {
				m := newDirectMesh(t, nodeSpecs(2)...)
				near, far := m.nodes[0], m.nodes[1]
				sharesTwoLinks(m, family)
				far.excludes("exchange")
				m.link.Arrive(far.hub, on)
				m.runs(t)
				near.wants(far.in6())
				after(time.Now(), 22*time.Second)
				if got, refused := near.directWith(far.id) != nil, far.hub.Refusals()[cause]; got != held || refused == 0 != held {
					t.Errorf("a session is held: %t, want %t, and %d requests count as refused for their interface", got, held, refused)
				}
				far.left(t)
			}))
		}
	}
}

// an exclusion that comes once a node read its interfaces and ahead of its choice ends the attempt there, ahead of any message on the link and without a failure
func TestExclusionAheadOfTheChoiceEndsTheAttempt(t *testing.T) {
	for which, step := range []int{stepQuestion + 1, stepQuestion} {
		t.Run([]string{"the end that asked", "the end that answers"}[which], bubble.Run(func(t *testing.T) {
			m := newDirectMesh(t, nodeSpecs(2)...)
			m.wire(t)
			// so the end that answers has read its interfaces for its observers ahead of the question
			m.flight = messageFlight
			near, far, moves, other := m.nodes[0], m.nodes[1], m.nodes[which], m.nodes[1-which]
			var comes atomic.Bool
			moves.direct.interfaceOf = func(name string) (*net.Interface, error) {
				if comes.CompareAndSwap(true, false) {
					moves.excludes("lan")
				}
				return moves.interfaceOf(name)
			}
			m.within(func() {
				m.passed = func(message exchangeMessage) {
					if directSteps[step].is(message, near) {
						comes.Store(true)
					}
				}
			})
			m.runs(t)
			near.wants(far.in6())
			after(time.Now(), 22*time.Second)
			if len(moves.config().Link.Direct.Exclude) == 0 {
				t.Fatal("the exclusion never came")
			}
			if slices.ContainsFunc(m.sent(), func(message exchangeMessage) bool { return message.link }) {
				t.Error("a message went over the link")
			}
			if near.directWith(far.id) != nil || far.directWith(near.id) != nil {
				t.Error("a session is held")
			}
			moves.left(t)
			if moves.failed(t, other) {
				t.Error("the attempt counts as a failure")
			}
		}))
	}
}

// a list that comes once a node read its interfaces for the question and ahead of the question has it name the address of the other link alone
func TestExclusionAheadOfTheQuestionKeepsTheAddressBack(t *testing.T) {
	for family, name := range []string{"IPv6", "IPv4"} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			m := newDirectMesh(t, nodeSpecs(2)...)
			near, far := m.nodes[0], m.nodes[1]
			sharesTwoLinks(m, family)
			var comes atomic.Bool
			near.direct.interfaceOf = func(name string) (*net.Interface, error) {
				if comes.CompareAndSwap(true, false) {
					near.excludes("exchange")
				}
				return near.interfaceOf(name)
			}
			m.within(func() {
				m.passed = func(message exchangeMessage) {
					if directSteps[stepProved].is(message, near) {
						comes.Store(true)
					}
				}
			})
			m.runs(t)
			near.wants(far.in6())
			if len(near.config().Link.Direct.Exclude) == 0 {
				t.Fatal("the exclusion never came")
			}
			// the end that is asked takes the first address it shares, which is that of the exchange where the question names it
			at, _ := paired(t, near, far)
			if on := at.direct.attempt.link.name; on != "lan" {
				t.Errorf("the session is on %s, want lan", on)
			}
			if results, _, _ := near.counted(t); !maps.Equal(results, map[string]int{"session": 1}) {
				t.Errorf("the attempt counts as %v, want a session", results)
			}
		}))
	}
}

// a question that got lost goes out again with the addresses it names, so a list that comes in between and matches an interface of theirs ends the attempt ahead of that
// it is no failure, and the next demand has its session on the other link
func TestExclusionStopsTheRepeatOfAQuestion(t *testing.T) {
	for family, name := range []string{"IPv6", "IPv4"} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			m := newDirectMesh(t, nodeSpecs(2)...)
			near, far := m.nodes[0], m.nodes[1]
			sharesTwoLinks(m, family)
			lost := 0
			m.within(func() {
				m.lose = func(message exchangeMessage) bool {
					if lost != 0 || !directSteps[stepQuestion].is(message, near) {
						return false
					}
					lost++
					return true
				}
			})
			m.runs(t)
			near.wants(far.in6())
			if lost != 1 {
				t.Fatal("no question got lost")
			}
			time.Sleep(time.Second)
			came := time.Now()
			near.excludes("exchange")
			// the other end can hold the place of the first exchange up to here
			after(came, 24*time.Second)
			for _, message := range m.sent() {
				if message.by == near && !message.at.Before(came) {
					t.Errorf("%s after the exclusion the node sent a message of exchange type %d with %d octets", message.at.Sub(came), message.kind, message.size)
				}
			}
			near.left(t)
			if results, _, _ := near.counted(t); !maps.Equal(results, map[string]int{"forbidden": 1}) {
				t.Errorf("the attempt counts as %v, want forbidden", results)
			}
			near.wants(far.in6())
			at, _ := paired(t, near, far)
			if on := at.direct.attempt.link.name; on != "lan" {
				t.Errorf("the session is on %s, want lan", on)
			}
		}))
	}
}

// a list that leaves the question no address forbids the attempt, whether it comes ahead of the read of the interfaces or during it, and an address that went is a change of the network
// no question goes out in any of them, and none is a failure
func TestQuestionWithoutAnAddressTellsWhy(t *testing.T) {
	excluded := func(m *directMesh) { m.nodes[0].excludes("lan") }
	for name, test := range map[string]struct {
		// proved runs once the exchange is proved, and read as the node reads its interfaces behind that
		proved, read func(m *directMesh)
		want         string
	}{
		"a list ahead of the read": {proved: excluded, want: "forbidden"},
		"a list during the read":   {read: excluded, want: "forbidden"},
		"an address that went":     {proved: func(m *directMesh) { m.setLinks(m.nodes[0], nil) }, want: "network"},
	} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			m := newDirectMesh(t, nodeSpecs(2)...)
			m.wire(t)
			m.flight = messageFlight
			near, far := m.nodes[0], m.nodes[1]
			var proved, reads atomic.Bool
			near.direct.interfaceOf = func(name string) (*net.Interface, error) {
				if reads.CompareAndSwap(true, false) && test.read != nil {
					test.read(m)
				}
				return near.interfaceOf(name)
			}
			m.within(func() {
				m.passed = func(message exchangeMessage) {
					if !directSteps[stepProved].is(message, near) || !proved.CompareAndSwap(false, true) {
						return
					}
					if test.proved != nil {
						test.proved(m)
					}
					reads.Store(true)
				}
			})
			m.runs(t)
			near.wants(far.in6())
			after(time.Now(), 22*time.Second)
			if !proved.Load() || test.read != nil && reads.Load() {
				t.Fatal("the change never came")
			}
			// the Delete of the exchange has the Message ID of the question and no address in it
			if slices.ContainsFunc(m.sent(), func(message exchangeMessage) bool {
				return directSteps[stepQuestion].is(message, near) && message.size > bareSize
			}) {
				t.Error("a question went out")
			}
			if results, _, _ := near.counted(t); !maps.Equal(results, map[string]int{test.want: 1}) {
				t.Errorf("the attempt counts as %v, want %s", results, test.want)
			}
			if near.failed(t, far) {
				t.Error("the attempt counts as a failure")
			}
			near.left(t)
		}))
	}
}

// once the two have chosen a link, a list that matches another interface whose address the question named leaves the dial alone
func TestExclusionOfAnotherNamedInterfaceLeavesTheDialAlone(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m := newDirectMesh(t, nodeSpecs(2)...)
		m.wire(t)
		m.flight = messageFlight
		near, far := m.nodes[0], m.nodes[1]
		links := maps.Clone(near.links)
		links["spare"] = link(2, sharedLink, "3fff:9::1/64")
		m.setLinks(near, links)
		var came atomic.Bool
		m.within(func() {
			m.passed = func(message exchangeMessage) {
				if directSteps[stepQuestion+2].is(message, near) && came.CompareAndSwap(false, true) {
					near.excludes("spare")
				}
			}
		})
		m.runs(t)
		near.wants(far.in6())
		after(time.Now(), 10*time.Second)
		if !came.Load() {
			t.Fatal("the exclusion never came")
		}
		if results, _, _ := near.counted(t); !maps.Equal(results, map[string]int{"session": 1}) {
			t.Errorf("the attempt counts as %v, want a session", results)
		}
		at, _ := paired(t, near, far)
		if on := at.direct.attempt.link.name; on != "lan" {
			t.Errorf("the session is on %s, want lan", on)
		}
	})(t)
}

// an address that moves to an interface the list matches, with no reload and between the question that names it and the answer, is still there, so the list ends the attempt and not the network
func TestAddressMovedToAnExcludedInterfaceIsForbidden(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		m := newDirectMesh(t, nodeSpecs(2)...)
		m.wire(t)
		m.flight = messageFlight
		near, far := m.nodes[0], m.nodes[1]
		near.excludes("spare")
		moved := map[string]fakeLink{"spare": near.links["lan"]}
		var came atomic.Bool
		m.within(func() {
			m.passed = func(message exchangeMessage) {
				if directSteps[stepQuestion+1].is(message, near) && came.CompareAndSwap(false, true) {
					m.setLinks(near, moved)
				}
			}
		})
		m.runs(t)
		near.wants(far.in6())
		after(time.Now(), 22*time.Second)
		if !came.Load() {
			t.Fatal("the address never moved")
		}
		if results, _, _ := near.counted(t); !maps.Equal(results, map[string]int{"forbidden": 1}) {
			t.Errorf("the attempt counts as %v, want forbidden", results)
		}
		near.left(t)
	})(t)
}

// an exclusion that comes between the question and its answer loses no address, so the attempt ends as forbidden and the next demand has its session on the other link without a delay
func TestExclusionAheadOfTheAnswerStartsNoDelay(t *testing.T) {
	for family, name := range []string{"IPv6", "IPv4"} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			m := newDirectMesh(t, nodeSpecs(2)...)
			m.flight = messageFlight
			near, far := m.nodes[0], m.nodes[1]
			sharesTwoLinks(m, family)
			var came atomic.Bool
			m.within(func() {
				m.passed = func(message exchangeMessage) {
					if directSteps[stepQuestion+1].is(message, near) && came.CompareAndSwap(false, true) {
						near.excludes("exchange")
					}
				}
			})
			m.runs(t)
			near.wants(far.in6())
			// the other end can hold the place of the first exchange up to here
			after(time.Now(), 25*time.Second)
			if results, _, _ := near.counted(t); !maps.Equal(results, map[string]int{"forbidden": 1}) {
				t.Errorf("the attempt counts as %v, want forbidden", results)
			}
			near.wants(far.in6())
			after(time.Now(), 10*time.Second)
			at, _ := paired(t, near, far)
			if on := at.direct.attempt.link.name; on != "lan" {
				t.Errorf("the session is on %s, want lan", on)
			}
		}))
	}
}

// a session on an interface that a reload excludes ends without a hold or a failure at that end, whichever end asked for it, and an entry for another interface leaves it alone
func TestExclusionEndsTheSessionOnItsInterface(t *testing.T) {
	for entry, ends := range map[string]bool{"lan": true, "l*": true, "la": false, "wlan": false} {
		for which, end := range []string{"the end that asked", "the end that answered"} {
			t.Run(entry+" at "+end, bubble.Run(func(t *testing.T) {
				m, _, _ := directPair(t, 0)
				moves, other := m.nodes[which], m.nodes[1-which]
				live := moves.directWith(other.id)
				moves.excludes(entry)
				synctest.Wait()
				var losses []babel.LinkLoss
				if ends {
					losses = []babel.LinkLoss{babel.SessionForbidden}
				}
				handle := moves.speaker.registered()[0]
				if held := moves.directWith(other.id) == live; held == ends || live.session.Mux().IsClosed() != ends || handle.closed != ends || !slices.Equal(handle.losses, losses) {
					t.Errorf("the session is held: %t, its neighbor is closed: %t, and the speaker was told %v, want %v", held, handle.closed, handle.losses, losses)
				}
				if ends && moves.failed(t, other) {
					t.Error("the end counts as a failure")
				}
			}))
		}
	}
}

func TestExclusionWithoutAnInterfaceIsLogged(t *testing.T) {
	links := []net.Interface{{Name: "lan"}, {Name: "ens4"}}
	for name, test := range map[string]struct {
		exclude []string
		err     error
		want    string
	}{
		"no entry":                 {err: errors.New("nobody asks")},
		"each entry matches":       {exclude: []string{"lan", "ens*"}},
		"one does not":             {exclude: []string{"lan", "esn4"}, want: `lists "esn4", which`},
		"two do not":               {exclude: []string{"esn4", "lan", "w*"}, want: `lists "esn4" and "w*", which`},
		"the host names none":      {exclude: []string{"lan"}, err: errors.New("no list"), want: "no list"},
		"a wildcard with no match": {exclude: []string{"lan4*"}, want: `lists "lan4*", which`},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := &config.Config{}
			cfg.Link.Direct.Exclude = test.exclude
			written := capturedLog(t)
			warnUnmatchedExclusions(cfg, func() ([]net.Interface, error) { return links, test.err })
			lines := written.lines(config.DirectExcludeKey)
			if test.want == "" && len(lines) != 0 || test.want != "" && (len(lines) != 1 || !strings.Contains(lines[0], test.want)) {
				t.Errorf("logged %q, want %q in one line", lines, test.want)
			}
		})
	}
}

// a start and each reload that is taken log an entry that matches no interface once, the reload names the key where the list changed, and a refused one logs nothing
func TestStartAndReloadLogAnExclusionWithoutAnInterface(t *testing.T) {
	c, path, _, bus := reloadOf(t, func(*config.Config) {})
	written := capturedLog(t)
	logged := func(when string, want int) {
		t.Helper()
		if got := written.lines(config.DirectExcludeKey); len(got) != want {
			t.Errorf("%s the log holds %q, want %d lines", when, got, want)
		}
	}
	refused := *c.config()
	refused.Link.Port++
	refused.Link.Direct.Exclude = []string{"absent0", "absent*"}
	writeConfig(t, path, &refused)
	if err := c.ReloadFrom(path); err == nil {
		t.Fatal("a reload changing link.port was taken")
	}
	logged("after a refused reload", 0)
	next := *c.config()
	for i, test := range []struct {
		exclude []string
		applied string
	}{
		{[]string{"absent0", "absent*"}, config.DirectExcludeKey},
		{[]string{"absent*", "absent0"}, ""},
		{[]string{"absent0"}, config.DirectExcludeKey},
	} {
		next.Link.Direct.Exclude = test.exclude
		writeConfig(t, path, &next)
		if err := c.ReloadFrom(path); err != nil {
			t.Fatal(err)
		}
		logged(fmt.Sprintf("after reload %d", i+1), i+1)
		if got := lastReload(t, bus)["applied"]; got != test.applied {
			t.Errorf("reload %d applied %q, want %q", i+1, got, test.applied)
		}
	}
	warnStart(&next, exitSelection{}, exitRecord{}, events.New())
	logged("after a start", 4)
}
