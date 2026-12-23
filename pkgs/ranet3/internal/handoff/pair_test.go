// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package handoff

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
)

var testOverlay = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("3fff::/20")}

// link reads a name and its addresses, as in "eth0 192.0.2.10/24"
func link(text string) Link {
	fields := strings.Fields(text)
	l := Link{Name: fields[0]}
	for _, prefix := range fields[1:] {
		l.Prefixes = append(l.Prefixes, netip.MustParsePrefix(prefix))
	}
	return l
}

func family(name string, links ...string) Family {
	f := Family{Default: name}
	for _, text := range links {
		f.Links = append(f.Links, link(text))
	}
	return f
}

// host holds the addresses of its links alone
func host(v4, v6 Family) Host {
	h := Host{IPv4: v4, IPv6: v6, Overlay: testOverlay}
	for _, l := range slices.Concat(v4.Links, v6.Links) {
		for _, prefix := range l.Prefixes {
			h.Held = append(h.Held, prefix.Addr())
		}
	}
	return h
}

func addresses(text string) []netip.Addr {
	var out []netip.Addr
	for field := range strings.FieldsSeq(text) {
		out = append(out, netip.MustParseAddr(field))
	}
	return out
}

func always(identity.Identity) bool { return true }

var (
	lower  = identity.MustParse("example/a")
	higher = identity.MustParse("example/b")
	wanted = netip.MustParseAddr("3fff::1")
)

// begin has t ask id at now
func begin(t *testing.T, table *Table, id identity.Identity, now time.Duration) *Attempt {
	t.Helper()
	if want := table.Demand(id, wanted, now); want != Asks {
		t.Fatalf("a demand for %v at %v came to %d, want %d", id, now, want, Asks)
	}
	a := table.Ask(now, always)
	if a == nil || a.Node != id || a.Destination != wanted {
		t.Fatalf("at %v this end asks %+v, want %v", now, a, id)
	}
	return a
}

func checkList(t *testing.T, table *Table, id identity.Identity, h Host, want string) {
	t.Helper()
	if got := table.List(&Attempt{entry: table.node(id, 0)}, h, 0); !slices.Equal(got, addresses(want)) {
		t.Fatalf("listed %v, want %s", got, want)
	}
}

func TestNamesHost(t *testing.T) {
	for _, tc := range []struct {
		network, address string
		want             bool
	}{
		{"192.0.2.0/24", "192.0.2.0", false},
		{"192.0.2.0/24", "192.0.2.1", true},
		{"192.0.2.0/24", "192.0.2.254", true},
		{"192.0.2.0/24", "192.0.2.255", false},
		{"192.0.2.0/24", "198.51.100.1", false},
		{"192.0.2.0/24", "192.0.2.127", true},
		{"192.0.2.0/25", "192.0.2.127", false},
		{"192.0.2.4/30", "192.0.2.4", false},
		{"192.0.2.4/30", "192.0.2.5", true},
		{"192.0.2.4/30", "192.0.2.7", false},
		{"192.0.2.4/31", "192.0.2.4", true},
		{"192.0.2.4/31", "192.0.2.5", true},
		{"192.0.2.4/32", "192.0.2.4", false},
		{"255.255.255.0/24", "255.255.255.255", false},
		{"2001:db8::/64", "2001:db8::", false},
		{"2001:db8::/64", "2001:db8::1", true},
		{"2001:db8::/64", "2001:db8::ffff:ffff:ffff:ffff", true},
		{"2001:db8::/64", "2001:db8:0:1::1", false},
		{"2001:db8::/64", "2001:db8::1%eth0", false},
		{"2001:db8::/127", "2001:db8::", true},
		{"2001:db8::/127", "2001:db8::1", true},
		{"2001:db8::/128", "2001:db8::", false},
		{"fd00::/64", "fd00::1", true},
		{"fe80::/64", "fe80::1", false},
		{"ff02::/64", "ff02::1", false},
		{"169.254.0.0/16", "169.254.1.1", false},
		{"224.0.0.0/24", "224.0.0.1", false},
		{"127.0.0.0/8", "127.0.0.1", false},
		{"::/64", "::1", false},
		{"::/0", "::ffff:192.0.2.1", true},
		{"192.0.2.0/24", "::ffff:192.0.2.1", false},
		{"203.0.113.0/24", "203.0.113.1", false},
		{"3fff::/64", "3fff::1", false},
	} {
		h := Host{Overlay: testOverlay}
		if got := h.names(netip.MustParseAddr(tc.address), netip.MustParsePrefix(tc.network)); got != tc.want {
			t.Errorf("%s names a host of %s: %t, want %t", tc.address, tc.network, got, tc.want)
		}
	}
}

func TestListOrder(t *testing.T) {
	var bridges []string
	for n := range 10 {
		bridges = append(bridges, fmt.Sprintf("br%d 192.0.2.%d/28", n, 16*n+1))
	}
	for _, tc := range []struct {
		name   string
		v4, v6 Family
		want   string
	}{
		{"nothing", Family{}, Family{}, ""},
		{
			"default route first",
			family("wlan0", "eth0 192.0.2.10/24", "wlan0 198.51.100.10/24"),
			Family{}, "198.51.100.10 192.0.2.10",
		},
		{
			"a default route for each family",
			family("wlan0", "eth0 192.0.2.10/24", "wlan0 198.51.100.10/24"),
			family("eth0", "eth0 2001:db8::10/64", "wlan0 2001:db8:1::10/64"),
			"2001:db8::10 198.51.100.10 2001:db8:1::10 192.0.2.10",
		},
		{
			"one of each family before a second",
			family("eth0", "eth0 192.0.2.10/25 192.0.2.140/25", "wlan0 198.51.100.10/24"),
			family("eth0", "eth0 2001:db8::10/64 2001:db8:1::10/64"),
			"2001:db8::10 192.0.2.10 198.51.100.10 2001:db8:1::10",
		},
		{
			"ten bridges",
			family("eth0", append(bridges, "eth0 198.51.100.10/24")...),
			family("eth0", "eth0 2001:db8::10/64"),
			"2001:db8::10 198.51.100.10 192.0.2.1 192.0.2.17",
		},
		{
			"first IPv6 address of a network",
			Family{}, family("eth0", "eth0 2001:db8::10/64 2001:db8::20/64", "wlan0 2001:db8::30/64"),
			"2001:db8::10 2001:db8::30",
		},
		{
			"unusable addresses",
			family("eth0", "eth0 192.0.2.0/24 192.0.2.255/24 192.0.2.9/32 169.254.1.1/16 203.0.113.9/24", "eth1 192.0.2.10/24"),
			family("eth0", "eth0 fe80::1/64 3fff::1/64 2001:db8::/64"),
			"192.0.2.10",
		},
		{"no usable address", family("eth0", "eth0 192.0.2.9/32 169.254.1.1/16"), family("eth0", "eth0 fe80::1/64 3fff::1/64"), ""},
		{
			"one address on several networks",
			family("eth0", "eth0 192.0.2.10/28 192.0.2.10/24", "eth1 192.0.2.10/25", "eth2 198.51.100.10/24"),
			family("eth0", "eth0 2001:db8::10/64 2001:db8::10/124", "eth1 2001:db8:1::10/64", "eth2 2001:db8:2::10/64"),
			"2001:db8::10 192.0.2.10 2001:db8:1::10 2001:db8:2::10",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := host(tc.v4, tc.v6)
			checkList(t, NewTable(lower), higher, h, tc.want)
			if h.Usable() != (tc.want != "") {
				t.Fatalf("host is usable: %t", h.Usable())
			}
		})
	}
}

func TestChoose(t *testing.T) {
	h := host(
		family("eth0", "eth0 192.0.2.20/25", "eth1 198.51.100.20/24", "eth2 198.51.100.21/25", "eth3 203.0.113.20/24"),
		family("eth0", "eth0 2001:db8::20/64"),
	)
	h.Held = append(h.Held, netip.MustParseAddr("192.0.2.99"))
	for _, tc := range []struct {
		name, listed, own, remote, link string
	}{
		{"first listed address on a network here", "192.0.2.210 2001:db8::10 192.0.2.10", "2001:db8::20", "2001:db8::10", "eth0"},
		{"order of the list alone", "198.51.100.10 192.0.2.10", "198.51.100.20", "198.51.100.10", "eth1"},
		{"held here", "192.0.2.20 192.0.2.99 198.51.100.10", "198.51.100.20", "198.51.100.10", "eth1"},
		{"edges of this end's network", "192.0.2.0 192.0.2.127 2001:db8:: 192.0.2.10", "192.0.2.20", "192.0.2.10", "eth0"},
		{"edge of one network and host of another", "198.51.100.127", "198.51.100.20", "198.51.100.127", "eth1"},
		{"overlay", "203.0.113.10", "", "", ""},
		{"none shared", "192.0.2.210 2001:db8:1::10", "", "", ""},
		{"fifth address", "192.0.2.201 192.0.2.202 192.0.2.203 192.0.2.204 192.0.2.10", "", "", ""},
		{"nothing listed", "", "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var want Pair
			if tc.own != "" {
				want = Pair{tc.link, netip.MustParseAddr(tc.own), netip.MustParseAddr(tc.remote)}
			}
			table := NewTable(higher)
			a, _ := table.Admit(lower, false, 0)
			got, ok := table.Choose(a, h, addresses(tc.listed))
			if got != want || ok != (tc.own != "") {
				t.Fatalf("chose %+v, %t, want %+v", got, ok, want)
			}
		})
	}
}

func TestAccept(t *testing.T) {
	h := host(family("eth0", "eth0 192.0.2.10/25", "eth1 198.51.100.10/24"), Family{})
	moved := host(family("eth0", "eth0 198.51.100.11/24", "eth1 192.0.2.10/25"), Family{})
	gone := host(family("eth1", "eth0 192.0.2.11/25", "eth1 198.51.100.10/24"), Family{})
	covered := h
	covered.Overlay = []netip.Prefix{netip.MustParsePrefix("192.0.2.8/29")}
	// an address of the same network that comes later in life and first in order
	joined := host(Family{}, family("eth0", "eth0 2001:db8::5/64 2001:db8::10/64"))
	grown := host(family("eth0", "eth0 192.0.2.10/25", "eth1 198.51.100.10/24", "eth2 192.0.2.210/25"), Family{})
	h.IPv6 = family("eth0", "eth0 2001:db8::10/64")
	for _, tc := range []struct {
		name, own, remote string
		host              Host
		// link is empty where the pair is refused
		link    string
		failure bool
	}{
		{"good pair", "192.0.2.10", "192.0.2.20", h, "eth0", true},
		{"address no interface has", "192.0.2.11", "192.0.2.20", h, "", true},
		{"address that was not listed", "192.0.2.210", "192.0.2.220", grown, "", true},
		{"other end off this network", "192.0.2.10", "198.51.100.20", h, "", true},
		{"edge of the network", "192.0.2.10", "192.0.2.127", h, "", true},
		{"this end's own address", "192.0.2.10", "198.51.100.10", h, "", true},
		{"own address on another interface now", "192.0.2.10", "192.0.2.20", moved, "eth1", true},
		{"own address gone", "192.0.2.10", "192.0.2.20", gone, "", false},
		{"own address in the overlay now", "192.0.2.10", "192.0.2.20", covered, "", false},
		{"no link of the family now", "192.0.2.10", "192.0.2.20", joined, "", false},
		{"another address joined the network", "2001:db8::10", "2001:db8::20", joined, "eth0", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			table := NewTable(lower)
			a := begin(t, table, higher, 0)
			table.List(a, h, 0)
			pair, lost, ok := table.Accept(a, tc.host, netip.MustParseAddr(tc.own), netip.MustParseAddr(tc.remote), 0)
			var want Pair
			if tc.link != "" {
				want = Pair{tc.link, netip.MustParseAddr(tc.own), netip.MustParseAddr(tc.remote)}
			}
			if pair != want || ok != (tc.link != "") {
				t.Fatalf("accepted %+v, %t, want %+v", pair, ok, want)
			}
			// what this host lost is no failure
			if lost == tc.failure {
				t.Fatalf("the own address is lost: %t", lost)
			}
			table.Fail(a, time.Second)
			if raised := table.nodes[higher].holdoff.Remaining(time.Second) > 0; raised != tc.failure {
				t.Fatalf("the delay is raised: %t, want %t", raised, tc.failure)
			}
		})
	}
}

// one address is on a small and a larger network, on one interface or on two
func TestAddressOnTwoNetworks(t *testing.T) {
	for _, tc := range []struct {
		name string
		host Host
		link string
	}{
		{"one interface", host(family("eth0", "eth0 192.0.2.10/28 192.0.2.10/24"), Family{}), "eth0"},
		{"two interfaces", host(family("eth0", "eth0 192.0.2.10/28", "eth1 192.0.2.10/24"), Family{}), "eth1"},
		{"IPv6", host(Family{}, family("eth0", "eth0 2001:db8::10/124", "eth1 2001:db8::10/64")), "eth1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			own, remote := tc.host.Held[0], netip.MustParseAddr("192.0.2.100")
			if own.Is6() {
				remote = netip.MustParseAddr("2001:db8::100")
			}
			want := Pair{tc.link, own, remote}
			table := NewTable(lower)
			a := begin(t, table, higher, 0)
			if listed := table.List(a, tc.host, 0); !slices.Equal(listed, []netip.Addr{own}) {
				t.Fatalf("listed %v, want %v once", listed, own)
			}
			if pair, _, ok := table.Accept(a, tc.host, own, remote, 0); !ok || pair != want {
				t.Fatalf("accepted %+v, %t, want %+v", pair, ok, want)
			}
			// the attempt goes on while the network it uses stays
			if ended := table.Change(tc.host, time.Second); ended != nil {
				t.Fatalf("a change that keeps the address ends %+v", ended[0])
			}
			answering := NewTable(higher)
			arrived := admit(t, answering, lower, Addresses, 0)
			if pair, ok := answering.Choose(arrived, tc.host, []netip.Addr{remote}); !ok || pair != want {
				t.Fatalf("chose %+v, %t, want %+v", pair, ok, want)
			}
		})
	}
}

// a second list of one attempt takes the place of the first
func TestListAgain(t *testing.T) {
	two := host(family("eth0", "eth0 192.0.2.10/24", "eth1 198.51.100.10/24"), Family{})
	table := NewTable(lower)
	a := begin(t, table, higher, 0)
	table.List(a, officeHost, 0)
	second := host(family("eth1", "eth1 198.51.100.10/24"), Family{})
	if listed := table.List(a, second, 0); !slices.Equal(listed, second.Held) {
		t.Fatalf("listed %v, want %v", listed, second.Held)
	}
	if pair, _, ok := table.Accept(a, two, officeHost.Held[0], peerHost.Held[0], 0); ok {
		t.Fatalf("accepted %+v, which the second list leaves out", pair)
	}
}

// the caller can change the list it got, and the attempt still takes an answer to each address of it
func TestListedAddressesAreTheCallersOwn(t *testing.T) {
	table := NewTable(lower)
	a := begin(t, table, higher, 0)
	clear(table.List(a, officeHost, 0))
	if pair, _, ok := table.Accept(a, officeHost, officeHost.Held[0], peerHost.Held[0], 0); !ok {
		t.Errorf("accepted %+v, %t, want the address it listed", pair, ok)
	}
}

// a session can have its attempt beside it for as long as it lasts
func TestReleasedAttemptKeepsNoListedAddress(t *testing.T) {
	table := NewTable(lower)
	a := begin(t, table, higher, 0)
	dial(t, table, a, 0)
	if s := table.Adopt(a, false, 0); s == nil || a.listed == nil {
		t.Fatalf("a session came: %t, of an attempt that lists %v", s != nil, a.listed)
	}
	table.Release(a)
	if a.listed != nil {
		t.Errorf("the attempt still lists %v", a.listed)
	}
}

func TestEndedAttemptTellsNoAddress(t *testing.T) {
	first, second := NewTable(lower), NewTable(higher)
	a := begin(t, first, higher, 0)
	listed := first.List(a, officeHost, 0)
	arrived, _ := second.Admit(lower, false, 0)
	first.Cancel(higher)
	second.Cancel(lower)
	if again := first.List(a, officeHost, 5*time.Second); again != nil {
		t.Fatalf("lists %v", again)
	}
	if pair, ok := second.Choose(arrived, peerHost, listed); ok || pair != (Pair{}) {
		t.Fatalf("chooses %+v", pair)
	}
	if pair, lost, ok := first.Accept(a, officeHost, officeHost.Held[0], peerHost.Held[0], 0); ok || lost || pair != (Pair{}) {
		t.Fatalf("accepts %+v", pair)
	}
	// the other end proved itself all the same, and holds a place from then on
	first.Proved(a, 5*time.Second)
	first.Release(a)
	checkDemand(t, first, higher, 27*time.Second-time.Nanosecond, Delayed)
	checkDemand(t, first, higher, 27*time.Second, Asks)
}

// attempts runs one attempt between two hosts for each letter, whose first end is the lower name, and returns that end's pairs
// a and x are attempts it begins, b and y ones the other end begins
// a and b fail, x and y make a session without payload, and an upper case letter makes one that lasts
// each attempt begins two hours after the last
func attempts(t *testing.T, ends [2]*Table, hosts [2]Host, letters string) []Pair {
	t.Helper()
	var pairs []Pair
	for n, letter := range letters {
		now := time.Duration(n+1) * 2 * time.Hour
		asking := strings.IndexRune("abxyAB", letter) % 2
		answering, ids := 1-asking, [2]identity.Identity{lower, higher}
		ends[asking].Demand(ids[answering], wanted, now)
		at, _ := ends[asking].Next(now)
		a := ends[asking].Ask(at, always)
		arrived, _ := ends[answering].Admit(ids[asking], false, at)
		chosen, ok := ends[answering].Choose(arrived, hosts[answering], ends[asking].List(a, hosts[asking], at))
		if !ok {
			t.Fatalf("attempt %d found no pair", n)
		}
		pair, _, ok := ends[asking].Accept(a, hosts[asking], chosen.Remote, chosen.Local, at)
		if !ok {
			t.Fatalf("attempt %d was given %+v", n, chosen)
		}
		if asking == 1 {
			pair = chosen
		}
		pairs = append(pairs, pair)
		for end, attempt := range map[int]*Attempt{asking: a, answering: arrived} {
			switch {
			case letter < 'a':
				ends[end].End(ends[end].Adopt(attempt, false, at), Used, at+10*time.Minute)
			case letter >= 'x':
				ends[end].End(ends[end].Adopt(attempt, false, at), Unused, at+20*time.Second)
			default:
				ends[end].Fail(attempt, at+12*time.Second)
			}
			ends[end].Release(attempt)
		}
	}
	return pairs
}

func TestFailedAddressGoesBehind(t *testing.T) {
	first := host(family("eth0", "eth0 192.0.2.10/26", "eth1 192.0.2.74/26", "eth2 192.0.2.138/26"), Family{})
	second := host(family("eth0", "eth0 192.0.2.20/26", "eth1 192.0.2.84/26", "eth2 192.0.2.148/26"), Family{})
	for _, tc := range []struct{ name, letters, want string }{
		{"two failures in one role", "aaa", "10 10 74"},
		{"two failures in both roles", "aba", "10 10 74"},
		{"the longest ago comes first", "aaaaaaa", "10 10 74 74 138 138 10"},
		{"a count starts anew behind the others", "aaaaaaaaa", "10 10 74 74 138 138 10 10 74"},
		{"a success clears the count", "aAaaa", "10 10 10 10 74"},
		{"a success behind the others brings back", "aaaaaaAaaa", "10 10 74 74 138 138 10 10 10 74"},
		{"two sessions without payload", "xxAAA", "10 10 74 74 74"},
		{"two sessions without payload in both roles", "xyx", "10 10 74"},
		{"a failure and a session without payload", "axa", "10 10 74"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ends := [2]*Table{NewTable(lower), NewTable(higher)}
			var got []string
			for _, pair := range attempts(t, ends, [2]Host{first, second}, tc.letters) {
				got = append(got, strings.TrimPrefix(pair.Local.String(), "192.0.2."))
			}
			if text := strings.Join(got, " "); text != tc.want {
				t.Fatalf("tried %s, want %s", text, tc.want)
			}
		})
	}
}

// failures of the first address on both sides of one of the second still count together, and of a success there as well
func TestFailuresNeedNotFollowEachOther(t *testing.T) {
	first := host(family("eth0", "eth0 192.0.2.10/25", "eth1 192.0.2.138/25"), Family{})
	second := host(family("eth1", "eth0 192.0.2.20/25", "eth1 192.0.2.148/25"), Family{})
	for _, letters := range []string{"aba", "aBa"} {
		ends := [2]*Table{NewTable(lower), NewTable(higher)}
		pairs := attempts(t, ends, [2]Host{first, second}, letters)
		if pairs[0].Local != netip.MustParseAddr("192.0.2.10") || pairs[1].Local != netip.MustParseAddr("192.0.2.138") {
			t.Fatalf("the ends asked for %v, want one address each", pairs)
		}
		checkList(t, ends[0], higher, first, "192.0.2.138 192.0.2.10")
		checkList(t, ends[1], lower, second, "192.0.2.148 192.0.2.20")
	}
}

// the end that answers has two addresses on the one network of the other
func TestFailedAddressOfTheAnsweringEnd(t *testing.T) {
	first := host(family("eth0", "eth0 192.0.2.10/24"), Family{})
	second := host(family("eth0", "eth0 192.0.2.20/24", "eth1 192.0.2.21/24"), Family{})
	for _, letters := range []string{"aaaaa", "xxxxx"} {
		var got []string
		for _, pair := range attempts(t, [2]*Table{NewTable(lower), NewTable(higher)}, [2]Host{first, second}, letters) {
			got = append(got, strings.TrimPrefix(pair.Remote.String(), "192.0.2."))
		}
		if text := strings.Join(got, " "); text != "20 20 21 21 20" {
			t.Fatalf("answered with %s, want 20 20 21 21 20", text)
		}
	}
}

func TestRememberedAddresses(t *testing.T) {
	var links []string
	var f failures
	for n := range 9 {
		links = append(links, fmt.Sprintf("eth%d 192.0.2.%d/28", n, 16*n+1))
		f.add(netip.AddrFrom4([4]byte{192, 0, 2, byte(16*n + 1)}))
		f.add(netip.AddrFrom4([4]byte{192, 0, 2, byte(16*n + 1)}))
	}
	table := NewTable(lower)
	table.Demand(higher, wanted, 0)
	table.nodes[higher].failures = f
	h := host(family("", links...), Family{})
	checkList(t, table, higher, h, "192.0.2.1 192.0.2.17 192.0.2.33 192.0.2.49")
	if len(f) != 8 {
		t.Fatalf("remembered %d addresses, want 8", len(f))
	}
}

func TestNetworkChangeForgetsFailedAddresses(t *testing.T) {
	first := host(family("eth0", "eth0 192.0.2.10/25", "eth1 192.0.2.138/25"), Family{})
	second := host(family("eth0", "eth0 192.0.2.20/25", "eth1 192.0.2.148/25"), Family{})
	ends := [2]*Table{NewTable(lower), NewTable(higher)}
	attempts(t, ends, [2]Host{first, second}, "aaa")
	checkList(t, ends[0], higher, first, "192.0.2.138 192.0.2.10")
	ends[0].Change(first, 24*time.Hour)
	checkList(t, ends[0], higher, first, "192.0.2.10 192.0.2.138")
}
