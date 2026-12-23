// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package handoff

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
)

const (
	// roleProof is how long an exchange takes to prove its requester, within which two of them cross
	roleProof = 2 * time.Second
	// roleDial is how long an attempt takes that fails on the link
	roleDial = 12 * time.Second
	// roleSteady is a burst that outlasts every run
	roleSteady = 10_000_000 * time.Second
	// roleDials is long enough for the longest row by one end to end twice
	roleDials = 16
	// rolePeriods and roleLags are the steps between two burst periods and two lags in seconds
	// a run over every case sets both to 1
	rolePeriods = 61
	roleLags    = 5
)

var roleLevels = [...]time.Duration{0, 62 * time.Second, 124 * time.Second, 248 * time.Second, 496 * time.Second, 992 * time.Second, 1200 * time.Second}

// roleCase is two ends whose exchanges work and whose dials fail, or make sessions that carry nothing
// each sends one packet a second in bursts, and the second end's bursts begin reply later
// the end that answers counts a failure lag after the other
type roleCase struct {
	levels                     [2]int
	lag, period, length, reply time.Duration
	// swapped is whether the second end prefers the other of two networks
	swapped bool
	// silent is whether the first network completes exchanges and carries no payload
	silent bool
}

type roleDialed struct {
	end, network int
	at           time.Duration
}

// packet is the first one of an end at or after at
func (c roleCase) packet(end int, at time.Duration) time.Duration {
	offset := time.Duration(end) * c.reply
	for burst := max(0, (at-offset)/c.period); ; burst++ {
		start := burst*c.period + offset
		packet := start
		if at > start {
			packet += (at - start + time.Second - 1) / time.Second * time.Second
		}
		if packet < start+max(c.length, time.Second) {
			return packet
		}
	}
}

// model calculates the dials of c from the delays alone
func (c roleCase) model(count int) []roleDialed {
	type end struct {
		delay, since time.Duration
		dialed       bool
		order        []int
	}
	ends := [2]end{{delay: roleLevels[c.levels[0]], order: []int{0, 1}}, {delay: roleLevels[c.levels[1]], order: []int{0, 1}}}
	if c.swapped {
		ends[1].order = []int{1, 0}
	}
	var failed [2]int
	var out []roleDialed
	now := time.Duration(0)
	for range count {
		var asks [2]time.Duration
		for i, e := range ends {
			if e.dialed {
				asks[i] = c.packet(i, max(now, e.since+e.delay+30*time.Second)) + 10*time.Second
			} else {
				asks[i] = c.packet(i, max(now, e.since+e.delay))
			}
		}
		who := 1
		if asks[0] < asks[1]+roleProof {
			who = 0
		}
		network := ends[who].order[0]
		out = append(out, roleDialed{who, network, asks[who]})
		for i := range ends {
			at := asks[who] + roleDial
			if i != who {
				at += c.lag
			}
			e := &ends[i]
			if e.delay != 0 && at-e.since < time.Hour {
				e.delay = min(2*e.delay, 1200*time.Second)
			} else {
				e.delay = 62 * time.Second
			}
			e.since, e.dialed = at, i == who && !(c.silent && network == 0)
		}
		if failed[network]++; failed[network] == 2 {
			failed[network] = 0
			for i := range ends {
				ends[i].order = []int{1 - network, network}
			}
		}
		now = asks[who] + roleDial + c.lag
	}
	return out
}

// run drives two tables through c, packet by packet
func (c roleCase) run(t *testing.T, count int) []roleDialed {
	ids := [2]identity.Identity{lower, higher}
	hosts := [2]Host{
		host(family("eth0", "eth0 192.0.2.10/25", "eth1 192.0.2.138/25"), Family{}),
		host(family("eth0", "eth0 192.0.2.20/25", "eth1 192.0.2.148/25"), Family{}),
	}
	if c.swapped {
		hosts[1].IPv4.Default = "eth1"
	}
	var tables [2]*Table
	var sessions [2]*Session
	var packets [2]time.Duration
	for i := range tables {
		tables[i] = NewTable(ids[i])
		if level := roleLevels[c.levels[i]]; level != 0 {
			tables[i].node(ids[1-i], 0).holdoff = Holdoff{delay: level}
		}
		packets[i] = c.packet(i, 0)
	}

	type event struct {
		at time.Duration
		do func()
	}
	var events []event
	var out []roleDialed
	var now time.Duration
	later := func(at time.Duration, do func()) {
		place, _ := slices.BinarySearchFunc(events, at, func(e event, at time.Duration) int {
			if e.at <= at {
				return -1
			}
			return 1
		})
		events = slices.Insert(events, place, event{at, do})
	}
	ask := func(i int) {
		a := tables[i].Ask(now, func(identity.Identity) bool { return sessions[i] == nil })
		if a == nil {
			return
		}
		began := now
		later(began+roleProof, func() {
			if a.over {
				return
			}
			j := 1 - i
			tables[i].Proved(a, now)
			listed := tables[i].List(a, hosts[i], now)
			arrived, ended := tables[j].Admit(ids[i], false, now)
			if ended != nil {
				tables[j].Release(ended)
			}
			if arrived.Answer != Addresses {
				tables[i].Refused(a, now)
				tables[i].Release(a)
				tables[j].Release(arrived)
				return
			}
			chosen, _ := tables[j].Choose(arrived, hosts[j], listed)
			pair, _, ok := tables[i].Accept(a, hosts[i], chosen.Remote, chosen.Local, now)
			if !ok {
				t.Fatalf("%+v: end %d was given %+v", c, i, chosen)
			}
			network := slices.Index([]string{"eth0", "eth1"}, pair.Link)
			out = append(out, roleDialed{i, network, began})
			var attempts [2]*Attempt
			attempts[i], attempts[j] = a, arrived
			for end, attempt := range attempts {
				at := began + roleDial
				if end == j {
					at += c.lag
				}
				if c.silent && network == 0 {
					sessions[end] = tables[end].Adopt(attempt, false, now)
					tables[end].Release(attempt)
				}
				later(at, func() {
					if sessions[end] != nil {
						tables[end].End(sessions[end], Unused, now)
						sessions[end] = nil
						return
					}
					tables[end].Fail(attempt, now)
					tables[end].Release(attempt)
				})
			}
		})
	}
	for len(out) < count {
		then := min(packets[0], packets[1])
		for _, table := range tables {
			if at, ok := table.Next(now); ok {
				then = min(then, at)
			}
		}
		now = then
		if len(events) > 0 && events[0].at <= now {
			first := events[0]
			events = events[1:]
			now = first.at
			first.do()
			continue
		}
		for i, table := range tables {
			if packets[i] == now {
				next := now + time.Second
				if table.Demand(ids[1-i], wanted, now) == Delayed {
					// the packets early in a delay change nothing, and the later ones have to change nothing
					next = max(next, now+table.nodes[ids[1-i]].holdoff.Remaining(now)-2*time.Second)
				}
				packets[i] = c.packet(i, next)
			}
			ask(i)
		}
	}
	return out
}

// check compares the tables with the model and returns the run
func (c roleCase) check(t *testing.T, count int) []roleDialed {
	t.Helper()
	got, want := c.run(t, count), c.model(count)
	if !slices.Equal(got, want) {
		t.Fatalf("%+v:\ngot  %v\nwant %v", c, got, want)
	}
	return got
}

// longestRow is the most dials in a row by one end and the longest time from the first of them to the other end's
func longestRow(run []roleDialed) (int, time.Duration) {
	most, longest, first := 0, time.Duration(0), 0
	for n, dial := range run {
		if dial.end != run[first].end {
			longest = max(longest, dial.at-run[first].at)
			first = n
		}
		most = max(most, n-first+1)
	}
	return most, longest
}

func TestRolesOfSteadyTraffic(t *testing.T) {
	c := roleCase{period: roleSteady, length: roleSteady, reply: 100 * time.Millisecond}
	for level, want := range map[int]string{
		0: "a0 b74 a211 b471 a980 b1984 a3197 b4409 a5622 b6834",
		1: "a0 a114 a290 a590 a1138 a2182 b3394 a4607 b5819 a7032",
		2: "a0 a114 a290 a590 a1138 a2182 b3394 a4607 b5819 a7032",
		6: "a0 a114 a290 a590 a1138 a2182 b3394 a4607 b5819 a7032",
	} {
		c.levels[1] = level
		var got []string
		for _, dial := range c.check(t, 10) {
			got = append(got, fmt.Sprintf("%c%.0f", 'a'+dial.end, dial.at.Seconds()))
		}
		if text := strings.Join(got, " "); text != want {
			t.Errorf("the second end at %v dials %s, want %s", roleLevels[level], text, want)
		}
	}

	most, equal, longest := 0, 0, time.Duration(0)
	for first := range roleLevels {
		for second := range roleLevels {
			for lag := 0; lag <= 20; lag += roleLags {
				c.levels, c.lag = [2]int{first, second}, time.Duration(lag)*time.Second
				run := c.check(t, roleDials)
				row, took := longestRow(run)
				most, longest = max(most, row), max(longest, took)
				if first == second {
					equal = max(equal, row)
					if n := slices.IndexFunc(run, func(d roleDialed) bool { return d.at >= time.Hour }); first == 0 && n != 7 {
						t.Fatalf("%d attempts in the first hour with a lag of %v, want 7", n, c.lag)
					}
				}
			}
		}
	}
	if most != 6 || equal != 1 || longest.Round(time.Second) != 3415*time.Second {
		t.Errorf("one end dials %d times in a row, %d at equal delays, over %v, want 6, 1 and 3415s", most, equal, longest)
	}
}

func TestRolesOfBursts(t *testing.T) {
	var periods []time.Duration
	for period := 15 * time.Second; period < 1300*time.Second; period += rolePeriods * time.Second {
		periods = append(periods, period)
	}
	for period := 1300 * time.Second; period <= 4*time.Hour; period += rolePeriods * 100 * time.Second {
		periods = append(periods, period)
	}
	cases, most := 0, 0
	for _, period := range periods {
		for _, length := range []time.Duration{time.Second, 30 * time.Second, 120 * time.Second} {
			if length > period {
				continue
			}
			for _, levels := range [][2]int{{0, 0}, {0, 6}, {1, 2}, {6, 6}} {
				for _, lag := range []time.Duration{0, 10 * time.Second, 20 * time.Second} {
					cases++
					row, _ := longestRow(roleCase{levels: levels, lag: lag, period: period, length: length, reply: 100 * time.Millisecond}.check(t, roleDials))
					most = max(most, row)
				}
			}
		}
	}
	t.Logf("%d cases", cases)
	if most != 6 {
		t.Errorf("one end dials %d times in a row, want 6", most)
	}
}

// the ends change roles where the return comes in time, and past that the tables still match the model
func TestRolesOfLaterReturns(t *testing.T) {
	for _, period := range []time.Duration{60 * time.Second, 410 * time.Second, 15 * time.Minute, 30 * time.Minute, 14_300 * time.Second} {
		for _, reply := range []time.Duration{time.Second, 5 * time.Second, 8 * time.Second, 15 * time.Second} {
			for _, levels := range [][2]int{{0, 0}, {0, 6}, {1, 2}, {6, 6}} {
				run := roleCase{levels: levels, period: period, length: time.Second, reply: reply}.check(t, 12)
				if row, _ := longestRow(run); reply <= 8*time.Second && row > 6 {
					t.Errorf("one end dials %d times in a row with levels %v, period %v and a return after %v", row, levels, period, reply)
				}
			}
		}
	}
}

// whichever end and network alone works has its turn, also beside a network whose sessions carry nothing
func TestRolesOfTwoPairs(t *testing.T) {
	for _, silent := range []bool{false, true} {
		most := 0
		for first := range roleLevels {
			for second := range roleLevels {
				for _, lag := range []time.Duration{0, 10 * time.Second, 20 * time.Second} {
					for _, period := range []time.Duration{roleSteady, 100 * time.Second, 900 * time.Second, 1230 * time.Second, 5000 * time.Second, 7200 * time.Second} {
						for _, swapped := range []bool{false, true} {
							c := roleCase{levels: [2]int{first, second}, lag: lag, period: period, length: 30 * time.Second, reply: 100 * time.Millisecond, swapped: swapped, silent: silent}
							if period == roleSteady {
								c.length = roleSteady
							}
							missing := map[[2]int]bool{{0, 1}: true, {1, 1}: true}
							if !silent {
								missing[[2]int{0, 0}], missing[[2]int{1, 0}] = true, true
							}
							for n, dial := range c.check(t, 12) {
								if delete(missing, [2]int{dial.end, dial.network}); len(missing) == 0 {
									most = max(most, n+1)
									break
								}
							}
							if len(missing) != 0 {
								t.Fatalf("%+v: 12 dials left out %v", c, missing)
							}
						}
					}
				}
			}
		}
		if most != 9 {
			t.Errorf("with silent %t each end had its turn after %d dials, want 9", silent, most)
		}
	}
}
