// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package handoff

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
)

var (
	officeHost = host(family("eth0", "eth0 192.0.2.10/24"), Family{})
	peerHost   = host(family("eth0", "eth0 192.0.2.20/24"), Family{})
	emptyHost  = Host{Overlay: testOverlay}
)

// signedAddresses is the two single addresses of a node in the overlay
var signedAddresses = []netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2")}

// dial has a proved at now and gives it a pair
func dial(t *testing.T, table *Table, a *Attempt, now time.Duration) {
	t.Helper()
	table.List(a, officeHost, now)
	if _, _, ok := table.Accept(a, officeHost, officeHost.Held[0], peerHost.Held[0], now); !ok {
		t.Fatal("the pair is refused")
	}
}

// adopt makes a session of an attempt this end begins at now
func adopt(t *testing.T, table *Table, id identity.Identity, now time.Duration) *Session {
	t.Helper()
	a := begin(t, table, id, now)
	dial(t, table, a, now)
	s := table.Adopt(a, false, now)
	if s == nil {
		t.Fatal("the session is refused")
	}
	table.Release(a)
	return s
}

// raise counts failures with id at now
func raise(table *Table, id identity.Identity, now time.Duration, times int) {
	for range times {
		table.node(id, now).holdoff.Fail(now)
	}
}

// answer admits id and answers its question with a pair
func answer(t *testing.T, table *Table, id identity.Identity, now time.Duration) *Attempt {
	t.Helper()
	a := admit(t, table, id, Addresses, now)
	if _, ok := table.Choose(a, peerHost, officeHost.Held); !ok {
		t.Fatal("no pair is chosen")
	}
	return a
}

func admit(t *testing.T, table *Table, id identity.Identity, want Answer, now time.Duration) *Attempt {
	t.Helper()
	a, ended := table.Admit(id, false, now)
	if a == nil || a.Answer != want || ended != nil {
		t.Fatalf("at %v the exchange of %v got %+v and ended %+v, want answer %d", now, id, a, ended, want)
	}
	return a
}

func fail(table *Table, a *Attempt, now time.Duration) {
	table.Fail(a, now)
	table.Release(a)
}

func checkDemand(t *testing.T, table *Table, id identity.Identity, now time.Duration, want Want) {
	t.Helper()
	if got := table.Demand(id, wanted, now); got != want {
		t.Fatalf("a demand at %v came to %d, want %d", now, got, want)
	}
}

func checkNext(t *testing.T, table *Table, now, want time.Duration) {
	t.Helper()
	if got, ok := table.Next(now); !ok || got != want {
		t.Fatalf("at %v the next ask is at %v, %t, want %v", now, got, ok, want)
	}
}

func checkIdle(t *testing.T, table *Table, now time.Duration) {
	t.Helper()
	if at, ok := table.Next(now); ok {
		t.Fatalf("at %v an ask waits for %v, want none", now, at)
	}
	if a := table.Ask(now, always); a != nil {
		t.Fatalf("at %v this end asks %v, want nothing", now, a.Node)
	}
}

// checkAskAt has this end ask at at and not before
func checkAskAt(t *testing.T, table *Table, id identity.Identity, now, at time.Duration) *Attempt {
	t.Helper()
	checkNext(t, table, now, at)
	if a := table.Ask(at-time.Nanosecond, always); a != nil {
		t.Fatalf("this end asks before %v", at)
	}
	a := table.Ask(at, always)
	if a == nil || a.Node != id {
		t.Fatalf("at %v this end asks %+v, want %v", at, a, id)
	}
	return a
}

func TestEndThatDialedWaitsLonger(t *testing.T) {
	table := NewTable(lower)
	a := begin(t, table, higher, 0)
	dial(t, table, a, 0)
	const failed = 12 * time.Second
	fail(table, a, failed)
	checkDemand(t, table, higher, failed+62*time.Second, Delayed)
	checkDemand(t, table, higher, failed+92*time.Second-time.Nanosecond, Delayed)
	checkIdle(t, table, failed+92*time.Second)

	at := failed + 95*time.Second
	checkDemand(t, table, higher, at, Asks)
	checkDemand(t, table, higher, at+5*time.Second, Asks)
	a = checkAskAt(t, table, higher, at+5*time.Second, at+10*time.Second)

	// the wait outlives the delay
	dial(t, table, a, at)
	fail(table, a, at)
	checkDemand(t, table, higher, at+3*time.Hour, Asks)
	checkAskAt(t, table, higher, at+3*time.Hour, at+3*time.Hour+10*time.Second)
}

func TestSessionThatFailsTakesTheWaitingAsk(t *testing.T) {
	table := NewTable(lower)
	s := adopt(t, table, higher, 0)
	table.nodes[higher].dialed = true
	const at = 5 * time.Minute
	checkDemand(t, table, higher, at, Asks)
	table.End(s, Used, at+5*time.Second)
	checkIdle(t, table, at+10*time.Second)
	checkDemand(t, table, higher, at+10*time.Second, Delayed)
}

func TestEndThatAnsweredWaitsItsDelay(t *testing.T) {
	table := NewTable(higher)
	const failed = 22 * time.Second
	fail(table, answer(t, table, lower, 0), failed)
	checkDemand(t, table, lower, failed+62*time.Second-time.Nanosecond, Delayed)
	begin(t, table, lower, failed+62*time.Second)
}

func TestWhoDialedLast(t *testing.T) {
	for _, tc := range []struct {
		name string
		do   func(t *testing.T, table *Table, now time.Duration)
		want bool
	}{
		{"the other end's dial failed", func(t *testing.T, table *Table, now time.Duration) {
			fail(table, answer(t, table, higher, now), now)
		}, false},
		{"the other end's dial made a session", func(t *testing.T, table *Table, now time.Duration) {
			table.Adopt(answer(t, table, higher, now), false, now)
		}, false},
		{"this end's dial made a session", func(t *testing.T, table *Table, now time.Duration) {
			table.Demand(higher, wanted, now)
			a := table.Ask(now+10*time.Second, always)
			dial(t, table, a, now+11*time.Second)
			table.Adopt(a, false, now+12*time.Second)
		}, false},
		{"this end's exchange failed before a dial", func(t *testing.T, table *Table, now time.Duration) {
			table.Demand(higher, wanted, now)
			fail(table, table.Ask(now+10*time.Second, always), now+20*time.Second)
		}, true},
		{"the other end's exchange found no pair", func(t *testing.T, table *Table, now time.Duration) {
			a := admit(t, table, higher, Addresses, now)
			table.Choose(a, emptyHost, officeHost.Held)
			fail(table, a, now)
		}, true},
		{"an older session ended", func(t *testing.T, table *Table, now time.Duration) {
			a := answer(t, table, higher, now)
			s := table.Adopt(a, false, now)
			table.Release(a)
			a = begin(t, table, higher, now+time.Minute)
			dial(t, table, a, now+time.Minute)
			fail(table, a, now+time.Minute)
			table.End(s, Unused, now+2*time.Minute)
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			table := NewTable(lower)
			a := begin(t, table, higher, 0)
			dial(t, table, a, 0)
			fail(table, a, 12*time.Second)
			tc.do(t, table, time.Hour)
			if got := table.nodes[higher].dialed; got != tc.want {
				t.Fatalf("this end waits longer: %t, want %t", got, tc.want)
			}
		})
	}
}

func TestWhatRaisesTheDelay(t *testing.T) {
	const now = time.Minute
	for _, tc := range []struct {
		name string
		do   func(t *testing.T, table *Table)
		want bool
	}{
		{"the exchange failed", func(t *testing.T, table *Table) { table.Fail(begin(t, table, higher, now), now) }, true},
		{"no question came", func(t *testing.T, table *Table) { table.Fail(admit(t, table, higher, Addresses, now), now) }, false},
		{"a question that finds no pair", func(t *testing.T, table *Table) {
			a := admit(t, table, higher, Addresses, now)
			table.Choose(a, emptyHost, officeHost.Held)
			table.Fail(a, now)
		}, true},
		{"the answered dial failed", func(t *testing.T, table *Table) { table.Fail(answer(t, table, higher, now), now) }, true},
		{"the other end refused", func(t *testing.T, table *Table) {
			a := begin(t, table, higher, now)
			table.Refused(a, now)
			table.Fail(a, now)
		}, false},
		{"this end canceled", func(t *testing.T, table *Table) {
			a := begin(t, table, higher, now)
			if table.Cancel(higher) != a || table.Cancel(higher) != nil {
				t.Fatal("the attempt is not canceled once")
			}
			table.Fail(a, now)
		}, false},
		{"a configured session is held", func(t *testing.T, table *Table) {
			a := begin(t, table, higher, now)
			dial(t, table, a, now)
			if table.Adopt(a, true, now) != nil {
				t.Fatal("a direct session is adopted beside a configured one")
			}
			table.Fail(a, now)
		}, false},
		{"no pair was chosen before the session", func(t *testing.T, table *Table) {
			a := begin(t, table, higher, now)
			table.List(a, officeHost, now)
			if table.Adopt(a, false, now) != nil {
				t.Fatal("a session without a pair is adopted")
			}
			table.Fail(a, now)
		}, true},
		{"the exchange was closed without an outcome", func(t *testing.T, table *Table) {
			a := begin(t, table, higher, now)
			dial(t, table, a, now)
			table.Release(a)
			table.Fail(a, now)
			if table.Adopt(a, false, now) != nil {
				t.Fatal("a session is adopted after its exchange was closed")
			}
		}, false},
		{"no route came", func(t *testing.T, table *Table) {
			table.End(adopt(t, table, higher, now), Unused, now+20*time.Second)
		}, true},
		{"a session never carried payload", func(t *testing.T, table *Table) {
			table.End(adopt(t, table, higher, now), Unused, now+11*time.Minute)
		}, true},
		{"a session carried payload for less than 10 minutes", func(t *testing.T, table *Table) {
			table.End(adopt(t, table, higher, now), Used, now+10*time.Minute-time.Nanosecond)
		}, true},
		{"a session carried payload for 10 minutes", func(t *testing.T, table *Table) {
			table.End(adopt(t, table, higher, now), Used, now+10*time.Minute)
		}, false},
		{"a session was dropped", func(t *testing.T, table *Table) {
			s := adopt(t, table, higher, now)
			table.End(s, Dropped, now+time.Second)
			table.End(s, Unused, now+time.Second)
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			table := NewTable(lower)
			tc.do(t, table)
			n := table.nodes[higher]
			if raised := n != nil && n.holdoff.Remaining(now) > 0; raised != tc.want {
				t.Fatalf("the delay is raised: %t, want %t", raised, tc.want)
			}
		})
	}
}

func TestSessionOfEndedAttemptIsRefused(t *testing.T) {
	table := NewTable(lower)
	a := begin(t, table, higher, 0)
	dial(t, table, a, 0)
	table.Cancel(higher)
	if table.Adopt(a, false, 0) != nil {
		t.Fatal("the session of a canceled attempt is adopted")
	}
}

func TestWaitAfterRefusal(t *testing.T) {
	table := NewTable(lower)
	a := begin(t, table, higher, 0)
	table.Refused(a, time.Second)
	table.Release(a)
	const over = 63 * time.Second
	checkDemand(t, table, higher, over-time.Nanosecond, Delayed)
	// a change of the network does not shorten it
	if ended := table.Change(officeHost, over-time.Nanosecond); ended != nil {
		t.Fatalf("a change ended %v", ended)
	}
	checkAskAt(t, table, higher, over-time.Nanosecond, over)

	// a longer delay stays
	table = NewTable(lower)
	raise(table, higher, 0, 3)
	table.nodes[higher].recent = time.Minute
	table.Change(officeHost, 30*time.Second)
	a = table.Ask(30*time.Second, always)
	table.Refused(a, 31*time.Second)
	table.Release(a)
	checkDemand(t, table, higher, 248*time.Second-time.Nanosecond, Delayed)
	begin(t, table, higher, 248*time.Second)
}

func TestNetworkChangeAsksRegardlessOfTheDelay(t *testing.T) {
	const demanded = 30 * time.Second
	for _, tc := range []struct {
		name string
		age  time.Duration
		want bool
	}{
		{"soon after a demand", 5 * time.Second, true},
		{"last moment of a demand", time.Minute - time.Nanosecond, true},
		{"after a demand counts", time.Minute, false},
		{"61 seconds after a demand", 61 * time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			table := NewTable(lower)
			raise(table, higher, 0, 2)
			checkDemand(t, table, higher, demanded, Delayed)
			checkIdle(t, table, demanded)
			table.Change(officeHost, demanded+tc.age)
			if !tc.want {
				checkIdle(t, table, demanded+tc.age)
				return
			}
			fail(table, checkAskAt(t, table, higher, demanded+tc.age, demanded+tc.age), demanded+tc.age)
			checkIdle(t, table, 24*time.Hour)
			if left := table.nodes[higher].holdoff.Remaining(demanded + tc.age); left != 248*time.Second {
				t.Fatalf("the delay is %v after the third failure, want 248s", left)
			}
		})
	}
}

func TestNetworkChangesSoonAfterEachOther(t *testing.T) {
	table := NewTable(lower)
	raise(table, higher, 0, 1)
	checkDemand(t, table, higher, 0, Delayed)
	table.Change(officeHost, 0)
	fail(table, checkAskAt(t, table, higher, 0, 0), time.Second)
	table.Change(officeHost, 2*time.Second)
	table.Change(officeHost, 9*time.Second)
	a := checkAskAt(t, table, higher, 9*time.Second, 10*time.Second)
	table.List(a, officeHost, 12*time.Second)
	fail(table, a, 14*time.Second)
	checkIdle(t, table, 24*time.Second)
	table.Change(officeHost, 25*time.Second)
	table.Change(officeHost, 33*time.Second)
	checkAskAt(t, table, higher, 33*time.Second, 34*time.Second)
}

func TestNetworkChangeWaitsForTheOldPlace(t *testing.T) {
	for _, tc := range []struct {
		name  string
		prove func(t *testing.T, table *Table, now time.Duration) *Attempt
	}{
		{"this end asked", func(t *testing.T, table *Table, now time.Duration) *Attempt {
			a := begin(t, table, higher, now-time.Second)
			dial(t, table, a, now)
			return a
		}},
		{"the other end asked", func(t *testing.T, table *Table, now time.Duration) *Attempt {
			checkDemand(t, table, higher, now-time.Second, Asks)
			return answer(t, table, higher, now)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			table := NewTable(lower)
			const proved = time.Minute
			a := tc.prove(t, table, proved)
			ended := table.Change(emptyHost, proved+time.Second)
			if !slices.Equal(ended, []*Attempt{a}) {
				t.Fatalf("the change ended %v, want the attempt", ended)
			}
			fail(table, a, proved+2*time.Second)
			// a packet does not ask earlier either
			checkDemand(t, table, higher, proved+12*time.Second, Delayed)
			table.Change(officeHost, proved+20*time.Second)
			checkAskAt(t, table, higher, proved+20*time.Second, proved+22*time.Second)
			if table.nodes[higher].holdoff != (Holdoff{}) {
				t.Fatal("the attempt from an address that is gone counts as a failure")
			}
		})
	}
}

func TestNetworkChangeKeepsOtherAttempts(t *testing.T) {
	table := NewTable(lower)
	a := begin(t, table, higher, 0)
	if ended := table.Change(emptyHost, time.Second); ended != nil {
		t.Fatalf("a change ended %v, which has no pair", ended)
	}
	dial(t, table, a, time.Second)
	grown := host(family("eth1", "eth0 192.0.2.10/24", "eth1 198.51.100.10/24"), Family{})
	if ended := table.Change(grown, 2*time.Second); ended != nil {
		t.Fatalf("a change ended %v, whose address stays", ended)
	}
	other := host(family("eth1", "eth1 192.0.2.10/24"), Family{})
	if ended := table.Change(other, 3*time.Second); !slices.Equal(ended, []*Attempt{a}) {
		t.Fatalf("a change ended %v, want the attempt whose address moved to another interface", ended)
	}
}

// every copy of the exchange's IKE_AUTH answer is lost, and then the network changes
func TestNetworkChangeCanMeetAnUnknownPlace(t *testing.T) {
	asking, answering := NewTable(lower), NewTable(higher)
	a := begin(t, asking, higher, 0)
	unknown := admit(t, answering, lower, Addresses, time.Second)
	fail(asking, a, 12*time.Second)

	asking.Change(officeHost, 13*time.Second)
	a = checkAskAt(t, asking, higher, 13*time.Second, 13*time.Second)
	refusal := admit(t, answering, lower, Busy, 14*time.Second)
	asking.List(a, officeHost, 14*time.Second)
	asking.Refused(a, 14*time.Second)
	asking.Release(a)
	answering.Release(refusal)
	fail(answering, unknown, 21*time.Second)

	checkDemand(t, asking, higher, 39*time.Second, Delayed)
	asking.Change(officeHost, 40*time.Second)
	checkAskAt(t, asking, higher, 40*time.Second, 76*time.Second)
	admit(t, answering, lower, Addresses, 77*time.Second)
}

func TestPlaceOfTheAnsweringEnd(t *testing.T) {
	table := NewTable(lower)
	table.Release(admit(t, table, higher, Addresses, 0))
	checkDemand(t, table, higher, 10*time.Second-time.Nanosecond, UnderWay)
	table.Release(admit(t, table, higher, Busy, 10*time.Second-time.Nanosecond))
	a := admit(t, table, higher, Addresses, 10*time.Second)
	table.Release(admit(t, table, higher, Busy, 31*time.Second))
	table.Release(a)
	admit(t, table, higher, Addresses, 31*time.Second)
}

func TestPlaceOfTheAskingEnd(t *testing.T) {
	table := NewTable(lower)
	a := begin(t, table, higher, 0)
	table.Fail(a, time.Second)
	checkDemand(t, table, higher, 2*time.Second, UnderWay)
	table.Release(admit(t, table, higher, Busy, 2*time.Second))
	table.Release(a)
	admit(t, table, higher, Addresses, 2*time.Second)
}

func TestOnePlaceForEachNode(t *testing.T) {
	table := NewTable(higher)
	admit(t, table, lower.At("office"), Addresses, 0)
	checkDemand(t, table, lower, time.Second, UnderWay)
	admit(t, table, lower.At("home"), Busy, time.Second)
}

func TestAttemptsThatCross(t *testing.T) {
	for _, others := range []int{0, 31} {
		for _, lowerFirst := range []bool{true, false} {
			first, second := NewTable(lower), NewTable(higher)
			for n := range others {
				admit(t, first, numbered(n), Addresses, 0)
				admit(t, second, numbered(n), Addresses, 0)
			}
			low, high := begin(t, first, higher, 0), begin(t, second, lower, 0)

			atHigher := func() {
				arrived, ended := second.Admit(lower, false, time.Second)
				want := high
				if !lowerFirst {
					// the lower name's refusal ended it already
					want = nil
				}
				if arrived == nil || arrived.Answer != Addresses || ended != want {
					t.Fatalf("the higher name answers %+v and ends %+v, want %+v", arrived, ended, want)
				}
				if second.places[lower] != arrived || len(second.places) != others+1 {
					t.Fatalf("the place did not pass, %d are held", len(second.places))
				}
			}
			atLower := func() { first.Release(admit(t, first, higher, Busy, time.Second)) }
			if lowerFirst {
				atHigher()
				atLower()
				second.Fail(high, 2*time.Second)
				second.Refused(high, 2*time.Second)
			} else {
				atLower()
				second.Refused(high, time.Second)
				atHigher()
			}
			second.Release(high)
			if first.places[higher] != low || low.over || second.places[lower] == nil {
				t.Fatal("the attempt of the lower name does not go on")
			}
			if n := second.nodes[lower]; n.holdoff != (Holdoff{}) || (n.wait < 62*time.Second) != lowerFirst {
				t.Fatalf("the attempt that gave way leaves %+v", *n)
			}
			dial(t, first, low, 2*time.Second)
			if first.Adopt(low, false, 3*time.Second) == nil {
				t.Fatal("the session of the lower name is refused")
			}
		}
	}
}

func TestConfiguredSessionIsAnsweredFirst(t *testing.T) {
	table := NewTable(higher)
	begin(t, table, lower, 0)
	a, ended := table.Admit(lower, true, time.Second)
	if a == nil || a.Answer != ConfiguredSession || ended != nil {
		t.Fatalf("answered %+v and ended %+v, want the configured session", a, ended)
	}
}

func TestNoSessionNoAsk(t *testing.T) {
	table := NewTable(lower)
	checkDemand(t, table, higher, 0, Asks)
	if a := table.Ask(0, func(identity.Identity) bool { return false }); a != nil {
		t.Fatalf("this end asks %v though it is not ready", a.Node)
	}
	checkIdle(t, table, 0)
}

func TestRefusedExchangeGetsNothing(t *testing.T) {
	table := NewTable(higher)
	admit(t, table, lower, Addresses, 0)
	a := admit(t, table, lower, Busy, 0)
	if pair, ok := table.Choose(a, peerHost, officeHost.Held); ok {
		t.Fatalf("a refused exchange is given %+v", pair)
	}
	a.own = local{"eth0", netip.MustParsePrefix("192.0.2.20/24")}
	if table.Adopt(a, false, 0) != nil {
		t.Fatal("a refused exchange makes a session")
	}
}

func TestPlacesAreLimited(t *testing.T) {
	table := NewTable(lower)
	var held []*Attempt
	for n := range 32 {
		if n%2 == 0 {
			held = append(held, begin(t, table, numbered(n), 0))
		} else {
			held = append(held, admit(t, table, numbered(n), Addresses, 0))
		}
	}
	table.Release(admit(t, table, numbered(32), Busy, 0))
	checkDemand(t, table, higher, 0, Asks)
	checkIdle(t, table, 0)

	// the place of an answering end lasts 10 seconds, that of an asking one until its exchange is closed
	table.Release(held[1])
	checkNext(t, table, time.Second, 10*time.Second)
	table.Release(held[0])
	checkNext(t, table, time.Second, 0)
	if a := table.Ask(time.Second, always); a == nil || a.Node != higher {
		t.Fatalf("this end asks %+v with a free place", a)
	}
	table.Release(admit(t, table, numbered(32), Busy, time.Second))
}

func TestAskWaitsForAPlaceWhileItsDemandCounts(t *testing.T) {
	for _, tc := range []struct {
		again, free time.Duration
		want        bool
	}{
		{0, time.Minute - time.Nanosecond, true},
		{0, time.Minute, false},
		{time.Second, time.Minute, true},
	} {
		table := NewTable(lower)
		var held []*Attempt
		for n := range 32 {
			held = append(held, admit(t, table, numbered(n), Addresses, 0))
		}
		checkDemand(t, table, higher, 0, Asks)
		checkDemand(t, table, higher, tc.again, Asks)
		table.Release(held[0])
		if a := table.Ask(tc.free, always); (a != nil) != tc.want {
			t.Fatalf("a place is free at %v after a demand at %v, and this end asks %+v", tc.free, tc.again, a)
		}
	}
}

// an ask that found no place does not come back with a demand after a pause
func TestAskEndsWithItsDemand(t *testing.T) {
	for _, tc := range []struct {
		name  string
		pause time.Duration
		// asks is when this end asks after the last demand
		asks time.Duration
	}{
		{"demands follow each other", time.Minute - time.Nanosecond, 0},
		{"a pause between them", time.Minute, 10 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			table := NewTable(lower)
			raise(table, higher, 0, 1)
			table.nodes[higher].dialed = true
			var held []*Attempt
			for n := range 32 {
				held = append(held, admit(t, table, numbered(n), Addresses, 0))
			}
			const first = time.Hour
			checkDemand(t, table, higher, first, Asks)
			table.Release(held[0])
			checkDemand(t, table, higher, first+tc.pause, Asks)
			if a := table.Ask(first+tc.pause, always); (a != nil) != (tc.asks == 0) {
				t.Fatalf("this end asks %+v at the demand", a)
			}
			if a := table.Ask(first+tc.pause+10*time.Second-time.Nanosecond, always); a != nil {
				t.Fatal("this end asks before its wait is over")
			}
			if a := table.Ask(first+tc.pause+10*time.Second, always); (a != nil) != (tc.asks != 0) {
				t.Fatalf("this end asks %+v after its wait", a)
			}
		})
	}

	table := NewTable(lower)
	raise(table, higher, 0, 3)
	var held []*Attempt
	for n := range 32 {
		held = append(held, admit(t, table, numbered(n), Addresses, 0))
	}
	checkDemand(t, table, higher, 30*time.Second, Delayed)
	table.Change(officeHost, 31*time.Second)
	table.Release(held[0])
	checkIdle(t, table, 90*time.Second)
	checkDemand(t, table, higher, 90*time.Second, Delayed)
	checkIdle(t, table, 90*time.Second)
}

func TestRefusalsAreLimited(t *testing.T) {
	table := NewTable(lower)
	for n := range 32 {
		admit(t, table, numbered(n), Addresses, 0)
	}
	var waiting []*Attempt
	for n := range 32 {
		a, _ := table.Admit(numbered(32+n), n%2 == 0, 0)
		if a == nil || a.Answer == Addresses {
			t.Fatalf("exchange %d got %+v, want a refusal", n, a)
		}
		waiting = append(waiting, a)
	}
	if a, _ := table.Admit(numbered(64), false, 0); a != nil {
		t.Fatalf("a refusal past the limit waits: %+v", a)
	}
	if a, _ := table.Admit(numbered(64), true, 0); a != nil {
		t.Fatalf("a refusal past the limit waits: %+v", a)
	}
	table.Release(waiting[0])
	table.Release(waiting[0])
	admit(t, table, numbered(64), Busy, 0)
	if a, _ := table.Admit(numbered(65), false, 0); a != nil {
		t.Fatal("one release makes room for two")
	}
}

func TestExchangePastTheLimitChangesNoAttempt(t *testing.T) {
	table := NewTable(lower)
	table.refusals = maxRefusals
	a := begin(t, table, higher, 0)
	if arrived, ended := table.Admit(higher, false, 0); arrived != nil || ended != nil || a.over {
		t.Fatalf("got %+v and ended %+v, want the exchange closed and the attempt untouched", arrived, ended)
	}
	// one that gets a place is not counted
	admit(t, table, numbered(1), Addresses, 0)
}

// fill gives table the entries of as many nodes as it takes, each wanted at now, and has it refuse one more
func fill(t *testing.T, table *Table, now time.Duration) {
	t.Helper()
	for n := 0; len(table.nodes) < 1024; n++ {
		checkDemand(t, table, numbered(n), now, Asks)
	}
	checkDemand(t, table, numbered(2000), now, Full)
}

func TestFullTableAdmitsNoStranger(t *testing.T) {
	table := NewTable(lower)
	fill(t, table, 0)
	a := admit(t, table, higher, Busy, 59*time.Second)
	if pair, ok := table.Choose(a, peerHost, officeHost.Held); ok || len(table.places) != 0 || table.refusals != 1 {
		t.Fatalf("an exchange without an entry gets %+v, %d places and %d refusals", pair, len(table.places), table.refusals)
	}
	if listed := table.List(a, officeHost, 59*time.Second); listed != nil {
		t.Fatalf("an exchange without an entry lists %v", listed)
	}
	table.Release(a)
	if a, _ := table.Admit(higher, true, 59*time.Second); a == nil || a.Answer != ConfiguredSession {
		t.Fatalf("a full table answers %+v beside a configured session", a)
	}

	// once the demands are over it takes new nodes again
	a = answer(t, table, higher, time.Minute)
	fail(table, a, time.Minute)
	checkDemand(t, table, higher, 122*time.Second-time.Nanosecond, Delayed)
	begin(t, table, higher, 122*time.Second)
}

// the full table does not know the proof of the other end, whose place still stands when this end asks
func TestFullTableAsksTooEarly(t *testing.T) {
	// refused is a full table that refused the attempt of another one at 59 seconds
	refused := func(t *testing.T) (full, other *Table, finish func()) {
		full, other = NewTable(higher), NewTable(lower)
		fill(t, full, 0)
		a := begin(t, other, higher, 58*time.Second)
		refusal := admit(t, full, lower, Busy, 59*time.Second)
		other.List(a, officeHost, 59*time.Second)
		return full, other, func() {
			other.Refused(a, 62*time.Second)
			other.Release(a)
			full.Release(refusal)
		}
	}
	for _, tc := range []struct {
		name string
		// waiting is how many refusals the other end has
		waiting     int
		asked, busy []int
		// second is which of the two addresses the second attempt goes to
		second int
	}{
		{"one Busy", 31, []int{60, 122, 184, 308, 556, 1052, 2044, 3244}, []int{60}, 0},
		{"one failure", 32, []int{60, 122, 246, 494, 990, 1982, 3182}, nil, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			full, other, finish := refused(t)
			var waiting []*Attempt
			for n := range tc.waiting {
				a, _ := other.Admit(numbered(n), true, 59*time.Second)
				waiting = append(waiting, a)
			}
			var asked, busy []int
			var picked []netip.Addr
			for now := time.Minute; now < 62*time.Minute; now += time.Second {
				if now == 62*time.Second {
					finish()
					for _, a := range waiting {
						other.Release(a)
					}
				}
				full.Demand(lower, wanted, now)
				a := full.Ask(now, always)
				if a == nil {
					continue
				}
				asked, picked = append(asked, int(now/time.Second)), append(picked, full.Pick(a, signedAddresses))
				if arrived, _ := other.Admit(higher, false, now); arrived != nil {
					full.List(a, officeHost, now)
					if arrived.Answer == Busy {
						busy = append(busy, int(now/time.Second))
						full.Refused(a, now)
					}
					fail(other, arrived, now)
				}
				fail(full, a, now)
			}
			if !slices.Equal(asked, tc.asked) || !slices.Equal(busy, tc.busy) || picked[1] != signedAddresses[tc.second] {
				t.Fatalf("this end asks at %v, goes to %v and is refused at %v, want %v and %v", asked, picked, busy, tc.asked, tc.busy)
			}
		})
	}

	t.Run("the demand ends in the wait", func(t *testing.T) {
		full, other, finish := refused(t)
		a := begin(t, full, lower, time.Minute)
		full.List(a, officeHost, time.Minute)
		admit(t, other, higher, Busy, time.Minute)
		full.Refused(a, time.Minute)
		full.Release(a)
		finish()
		full.Change(officeHost, 65*time.Second)
		checkIdle(t, full, 65*time.Second)
		checkDemand(t, full, lower, 122*time.Second-time.Nanosecond, Delayed)
		begin(t, full, lower, 122*time.Second)
	})
}

func TestFullTableKeepsWhatCounts(t *testing.T) {
	for _, tc := range []struct {
		name string
		do   func(t *testing.T, table *Table)
		// over is when the entry can go, or never
		over time.Duration
	}{
		{"a demand", func(t *testing.T, table *Table) { checkDemand(t, table, higher, 0, Asks) }, time.Minute},
		{"a failure within the hour", func(_ *testing.T, table *Table) { raise(table, higher, 0, 1) }, time.Hour},
		{"a refusal", func(t *testing.T, table *Table) {
			a := begin(t, table, higher, 0)
			table.Refused(a, time.Second)
			table.Release(a)
		}, 63 * time.Second},
		{"the other end's place", func(t *testing.T, table *Table) {
			table.Release(admit(t, table, higher, Addresses, 0))
		}, 22 * time.Second},
		{"an own address that went", func(t *testing.T, table *Table) {
			a := begin(t, table, higher, 0)
			table.List(a, officeHost, 0)
			table.Accept(a, emptyHost, officeHost.Held[0], peerHost.Held[0], 0)
			table.Release(a)
		}, time.Hour},
		{"an attempt for a network change", func(t *testing.T, table *Table) {
			table.Release(begin(t, table, higher, 0))
			table.Change(officeHost, 59*time.Second)
			table.Release(checkAskAt(t, table, higher, 59*time.Second, 59*time.Second))
		}, 69 * time.Second},
		{"an attempt", func(t *testing.T, table *Table) { admit(t, table, higher, Addresses, 0) }, never},
		{"a session", func(t *testing.T, table *Table) { adopt(t, table, higher, 0) }, never},
		{"a session that was dropped", func(t *testing.T, table *Table) {
			table.End(adopt(t, table, higher, 0), Dropped, 0)
		}, time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			table := NewTable(lower)
			tc.do(t, table)
			if tc.over == never {
				fill(t, table, 24*time.Hour)
				return
			}
			fill(t, table, tc.over-time.Nanosecond)
			checkDemand(t, table, numbered(2000), tc.over, Asks)
			if table.nodes[higher] != nil || len(table.nodes) != 1024 {
				t.Fatalf("the entry of another node went, and %d are left", len(table.nodes))
			}
		})
	}
}

// two sessions without payload while other nodes press on the table
func TestFullTableKeepsTheLevelOfASession(t *testing.T) {
	table := NewTable(lower)
	table.End(adopt(t, table, higher, 0), Unused, 20*time.Second)
	const again = 82 * time.Second
	s := adopt(t, table, higher, again)
	fill(t, table, again+5*time.Minute)
	const over = again + 10*time.Minute
	table.End(s, Unused, over)
	checkDemand(t, table, higher, over+124*time.Second-time.Nanosecond, Delayed)
	begin(t, table, higher, over+124*time.Second)
}

// steady traffic to a caller whose host no longer has the address it listed
func TestAnswerWithAnAddressThatWent(t *testing.T) {
	covered := officeHost
	covered.Overlay = []netip.Prefix{netip.MustParsePrefix("192.0.2.10/32")}
	for name, h := range map[string]Host{"gone": emptyHost, "covered by the overlay": covered} {
		t.Run(name, func(t *testing.T) {
			table := NewTable(lower)
			var asked []int
			for now := time.Duration(0); now < time.Hour; now += time.Second {
				table.Demand(higher, wanted, now)
				a := table.Ask(now, always)
				if a == nil {
					continue
				}
				asked = append(asked, int(now/time.Second))
				table.List(a, officeHost, now)
				if pair, lost, ok := table.Accept(a, h, officeHost.Held[0], peerHost.Held[0], now); ok || !lost {
					t.Fatalf("accepted %+v, or with its address: %t", pair, !lost)
				}
				fail(table, a, now)
			}
			if want := []int{0, 62, 186, 434, 930, 1922, 3122}; !slices.Equal(asked, want) {
				t.Fatalf("this end asks at %v, want %v", asked, want)
			}
			n := table.nodes[higher]
			if n.holdoff != (Holdoff{}) || n.failures != nil || n.dialed {
				t.Fatalf("an address that went counts as a failure: %+v", *n)
			}
			table.Change(officeHost, time.Hour)
			checkDemand(t, table, higher, time.Hour, Asks)
			checkAskAt(t, table, higher, time.Hour, time.Hour)
		})
	}
}

// the end that dialed last waits longer for a new session alone, not for an address that went
func TestDialedWaitIsNotForAnAddressThatWent(t *testing.T) {
	table := NewTable(lower)
	a := begin(t, table, higher, 0)
	dial(t, table, a, 0)
	fail(table, a, 12*time.Second)
	checkDemand(t, table, higher, time.Hour, Asks)
	const gone = time.Hour + 10*time.Second
	a = checkAskAt(t, table, higher, time.Hour, gone)
	table.List(a, officeHost, gone)
	table.Accept(a, emptyHost, officeHost.Held[0], peerHost.Held[0], gone)
	table.Release(a)
	checkDemand(t, table, higher, gone+62*time.Second-time.Nanosecond, Delayed)
	checkDemand(t, table, higher, gone+62*time.Second, Asks)
}

func TestEveryCallTakesTheNode(t *testing.T) {
	office, home := higher.At("office"), higher.At("home")
	table := NewTable(lower)
	table.End(adopt(t, table, higher, 0), Unused, time.Second)
	checkDemand(t, table, office, 30*time.Second, Delayed)
	if len(table.nodes) != 1 || table.nodes[higher].recent != 90*time.Second {
		t.Fatalf("the demand for an endpoint makes %d entries", len(table.nodes))
	}
	a := begin(t, table, higher, 63*time.Second)
	if table.Cancel(home) != a {
		t.Fatal("the attempt is not canceled by an endpoint of its node")
	}
}

// the failure of an attempt moves this end on to another address of the node, and no other end of one does
func TestFailureMovesOnToAnotherAddress(t *testing.T) {
	for _, tc := range []struct {
		name string
		// do ends a, which this end began at 0
		do   func(t *testing.T, table *Table, a *Attempt)
		want int
	}{
		{"a failure", func(_ *testing.T, table *Table, a *Attempt) { table.Fail(a, 0) }, 1},
		{"a failure on the link", func(t *testing.T, table *Table, a *Attempt) {
			dial(t, table, a, 0)
			table.Fail(a, 0)
			table.Fail(a, 0)
		}, 1},
		{"a refusal", func(_ *testing.T, table *Table, a *Attempt) { table.Refused(a, 0) }, 0},
		{"a cancellation", func(_ *testing.T, table *Table, a *Attempt) { table.Cancel(higher) }, 0},
		{"an own address that went", func(_ *testing.T, table *Table, a *Attempt) {
			table.List(a, officeHost, 0)
			table.Accept(a, emptyHost, officeHost.Held[0], peerHost.Held[0], 0)
			table.Fail(a, 0)
		}, 0},
		{"a configured session", func(t *testing.T, table *Table, a *Attempt) {
			dial(t, table, a, 0)
			table.Adopt(a, true, 0)
			table.Fail(a, 0)
		}, 0},
		{"a session", func(t *testing.T, table *Table, a *Attempt) {
			dial(t, table, a, 0)
			table.End(table.Adopt(a, false, 0), Used, 10*time.Minute)
		}, 0},
		{"no outcome", func(*testing.T, *Table, *Attempt) {}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			table := NewTable(lower)
			a := begin(t, table, higher, 0)
			first := table.Pick(a, signedAddresses)
			tc.do(t, table, a)
			table.Release(a)
			// one the other end began says nothing of an address
			fail(table, answer(t, table, higher, time.Hour), time.Hour)
			if next := table.Pick(begin(t, table, higher, 2*time.Hour), signedAddresses); first != signedAddresses[0] || next != signedAddresses[tc.want] {
				t.Fatalf("the attempts go to %s and %s, want %s and %s", first, next, signedAddresses[0], signedAddresses[tc.want])
			}
		})
	}
}

// an address that failed waits for each other one, whatever the traffic goes to by then, for as long as there is a route to it and until it led to a session
func TestAddressThatFailedComesLast(t *testing.T) {
	a, b, c := netip.MustParseAddr("2001:db8::a"), netip.MustParseAddr("2001:db8::b"), netip.MustParseAddr("2001:db8::c")
	every := []netip.Addr{a, b, c}
	type step struct {
		demanded netip.Addr
		routed   []netip.Addr
		picked   netip.Addr
		// works is whether it leads to a session that carries payload
		works bool
	}
	for name, steps := range map[string][]step{
		"the same traffic":           {{a, every, a, false}, {a, every, b, false}, {a, every, c, false}, {a, every, a, false}, {a, every, b, false}},
		"traffic to the second one":  {{b, every, b, false}, {b, every, a, false}},
		"traffic that changes":       {{a, every, a, false}, {b, every, b, false}, {a, every, c, false}, {b, every, a, false}, {a, every, b, false}},
		"traffic between two":        {{a, every[:2], a, false}, {b, every[:2], b, false}, {b, every[:2], a, false}, {a, every[:2], b, false}},
		"traffic to an unrouted one": {{a, every[1:], b, false}, {a, every[1:], c, false}, {a, every, a, false}},
		"a route that is back":       {{a, every, a, false}, {a, every[1:], b, false}, {a, every, a, false}, {a, every, c, false}},
		"one that works again":       {{a, every, a, false}, {a, every, b, true}, {b, every, b, false}, {b, every, c, false}, {b, every, a, true}, {a, every, a, false}},
		"one that works, a new one":  {{a, every[:2], a, false}, {a, every[:2], b, false}, {a, every[:2], a, true}, {a, every, a, false}},
	} {
		t.Run(name, func(t *testing.T) {
			table := NewTable(lower)
			for i, step := range steps {
				// each delay is over and forgotten by then
				now := time.Duration(i) * 3 * time.Hour
				if want := table.Demand(higher, step.demanded, now); want != Asks {
					t.Fatalf("demand %d draws %d", i, want)
				}
				attempt := table.Ask(now+dialedWait, always)
				if picked := table.Pick(attempt, step.routed); picked != step.picked {
					t.Fatalf("attempt %d goes to %s, want %s", i, picked, step.picked)
				}
				if step.works {
					dial(t, table, attempt, now+dialedWait)
					table.End(table.Adopt(attempt, false, now+dialedWait), Used, now+time.Hour)
				}
				fail(table, attempt, now+dialedWait)
			}
		})
	}
}

func TestRetain(t *testing.T) {
	table := NewTable(lower)
	raise(table, higher, 0, 1)
	raise(table, numbered(1), 0, 1)
	checkDemand(t, table, numbered(2), 0, Asks)
	table.Retain(func(id identity.Identity) bool { return id == higher })
	if len(table.nodes) != 1 || table.nodes[higher].holdoff.Remaining(0) != 62*time.Second {
		t.Fatalf("%d nodes are left", len(table.nodes))
	}
	checkIdle(t, table, 0)

	// the outcomes of a node that is gone find what they need
	a := answer(t, table, numbered(3), 0)
	s := adopt(t, table, numbered(4), 0)
	table.Retain(func(identity.Identity) bool { return false })
	fail(table, a, 0)
	table.End(s, Unused, 0)
	if len(table.nodes) != 0 {
		t.Fatalf("%d nodes came back", len(table.nodes))
	}
}

func TestAskOrder(t *testing.T) {
	table := NewTable(lower)
	checkDemand(t, table, numbered(3), 0, Asks)
	checkDemand(t, table, numbered(2), time.Second, Asks)
	checkDemand(t, table, numbered(1), time.Second, Asks)
	for _, want := range []int{3, 1, 2} {
		if a := table.Ask(time.Second, always); a == nil || a.Node != numbered(want) {
			t.Fatalf("this end asks %+v, want node %d", a, want)
		}
	}
	checkIdle(t, table, time.Second)
}

func TestAttemptTakesTheLastDestination(t *testing.T) {
	table := NewTable(lower)
	last := netip.MustParseAddr("3fff::2")
	table.Demand(higher, wanted, 0)
	table.Demand(higher, last, 0)
	if a := table.Ask(0, always); a == nil || a.Destination != last {
		t.Fatalf("this end asks %+v, want destination %v", a, last)
	}
}

func TestKeptTellsWaitAndDelay(t *testing.T) {
	table := NewTable(lower)
	if kept := table.Kept(0); len(kept) != 0 {
		t.Fatalf("an empty table keeps %v", kept)
	}
	want := func(name string, now time.Duration, want ...Kept) {
		t.Helper()
		kept := table.Kept(now)
		got, held := kept[higher]
		if held != (len(want) == 1) || len(kept) != len(want) || held && got != want[0] {
			t.Errorf("%s: kept %+v, want %+v", name, kept, want)
		}
	}
	s := adopt(t, table, higher, 0)
	want("a session", time.Hour, Kept{Destination: wanted})
	if !table.End(s, Dropped, time.Hour) || table.End(s, Unused, time.Hour) {
		t.Error("another end than the first one counts")
	}
	want("after its end", time.Hour)
	a := begin(t, table, higher, 2*time.Hour)
	want("an attempt", 3*time.Hour, Kept{Destination: wanted})
	dial(t, table, a, 3*time.Hour)
	fail(table, a, 3*time.Hour)
	// the end that dialed waits dialedDelay longer
	want("after a failure", 3*time.Hour+2*time.Second, Kept{Destination: wanted, Wait: 90 * time.Second, Delay: 62 * time.Second})
	want("after its delay", 3*time.Hour+2*time.Minute, Kept{Destination: wanted, Delay: 62 * time.Second})
	a = answer(t, table, higher, 3*time.Hour+2*time.Minute)
	s = table.Adopt(a, false, 3*time.Hour+2*time.Minute)
	table.Release(a)
	want("a session past the hour the delay counts for", 4*time.Hour+time.Minute, Kept{Destination: wanted})
	table.End(s, Used, 5*time.Hour)
	want("after the end of that one", 5*time.Hour)
}

// the wait ends at the ask that is due, and where none is, as soon as a demand would ask
func TestKeptWaitsForTheAskThatIsDue(t *testing.T) {
	const failed = 12 * time.Second
	failure := func(t *testing.T, table *Table) {
		a := begin(t, table, higher, 0)
		dial(t, table, a, 0)
		fail(table, a, failed)
	}
	for name, tc := range map[string]struct {
		do func(t *testing.T, table *Table)
		// now is when the view is read, and wait what it says
		now, wait time.Duration
	}{
		"a failure at the end that dialed":  {failure, 20 * time.Second, failed + firstDelay + dialedDelay - 20*time.Second},
		"a network change after a failure":  {func(t *testing.T, table *Table) { failure(t, table); table.Change(officeHost, 30*time.Second) }, 30 * time.Second, 0},
		"a change while the place can last": {func(t *testing.T, table *Table) { failure(t, table); table.Change(officeHost, 13*time.Second) }, 13 * time.Second, answeredPlace - 13*time.Second},
		"a second change soon after the first": {func(t *testing.T, table *Table) {
			failure(t, table)
			table.Change(officeHost, 30*time.Second)
			fail(table, checkAskAt(t, table, higher, 30*time.Second, 30*time.Second), 31*time.Second)
			table.Change(officeHost, 33*time.Second)
		}, 33 * time.Second, 30*time.Second + changeInterval - 33*time.Second},
		"a change whose demand no longer counts": {func(t *testing.T, table *Table) {
			failure(t, table)
			table.Change(officeHost, demandLife)
		}, demandLife, failed + firstDelay + dialedDelay - demandLife},
		"a change after a refusal": {func(t *testing.T, table *Table) {
			a := begin(t, table, higher, 0)
			table.Refused(a, 0)
			table.Release(a)
			checkDemand(t, table, higher, 20*time.Second, Delayed)
			table.Change(officeHost, 20*time.Second)
		}, 20 * time.Second, refusedWait - 20*time.Second},
		"a demand while each place is taken": {func(t *testing.T, table *Table) {
			for n := range maxPlaces {
				table.Release(admit(t, table, numbered(n), Addresses, 0))
			}
			checkDemand(t, table, higher, 0, Asks)
		}, 4 * time.Second, leastPlace - 4*time.Second},
		"return traffic of the end that dialed": {func(t *testing.T, table *Table) {
			failure(t, table)
			checkDemand(t, table, higher, 2*time.Minute, Asks)
		}, 2*time.Minute + 4*time.Second, dialedWait - 4*time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			table := NewTable(lower)
			tc.do(t, table)
			if kept, ok := table.Kept(tc.now)[higher]; !ok || kept.Wait != tc.wait {
				t.Errorf("at %v the table keeps %+v, want a wait of %v", tc.now, kept, tc.wait)
			}
		})
	}
}
