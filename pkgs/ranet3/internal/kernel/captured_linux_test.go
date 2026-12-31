// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

var (
	// capturedLabTo is an entry's destination in each family, inside which takenLab's mesh has no route
	capturedLabTo  = map[Family]netip.Prefix{FamilyIPv4: prefix("203.0.113.64/26"), FamilyIPv6: prefix("2001:db8:c::/48")}
	capturedLabAny = []CapturedEntry{{To: capturedLabTo[FamilyIPv4]}, {To: capturedLabTo[FamilyIPv6]}}
	// capturedLabExit is the routes of takenLab's mesh table that lead a chosen exit's traffic into the tun
	capturedLabExit = []string{"0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1", "::/0", "::/1", "8000::/1"}
)

// capturedLabViews is capturedViews beside takenLab's uplink
func capturedLabViews() map[string]exitView {
	uplink := func(address string) NetworkFamily {
		return NetworkFamily{Default: DefaultRoute{Interface: "up0"}, Links: []Link{{Name: "up0", Prefixes: []netip.Prefix{prefix(address)}}}}
	}
	views := capturedViews()
	for name, view := range views {
		view.network = NetworkState{IPv4: uplink("198.51.100.2/25"), IPv6: uplink("2001:db8:1::2/64")}
		views[name] = view
	}
	return views
}

// openCapturedLab is takenLab's namespace under the rules of view and of entries, whose table leads into the tun
func openCapturedLab(t *testing.T, view exitView, entries []CapturedEntry) *takenLab {
	t.Helper()
	var rules []DumpedRule
	for _, rule := range derivedRules(takenTable, exitPassOverlay, []netip.Prefix{prefix("192.0.2.1/32"), prefix("3fff::1/128")}, withCaptured(view, entries)) {
		rules = append(rules, rule.dumped(unix.RTPROT_STATIC))
	}
	lab := openRuleLab(t, rules)
	lab.lead(t)
	return lab
}

// lead writes the tun's default of each family into the table of captured entries
func (l *takenLab) lead(t *testing.T) {
	t.Helper()
	tun, err := l.conn.link(0, "mesh0")
	if err != nil {
		t.Fatalf("look up mesh0: %v", err)
	}
	for _, destination := range []string{"0.0.0.0/0", "::/0"} {
		writeBatchRoute(t, l.conn, capturedTable, prefix(destination), batchHop{index: tun.index})
	}
}

// capturedFlow is each lookup of a connect and of a datagram: with no source, with the one it got and, for a connect, with its port
func capturedFlow(source netip.Addr) []flowSend {
	return []flowSend{
		{linuxLoopback, netip.Addr{}, 0, protocolTCP, 0, 443},
		{linuxLoopback, source, 0, protocolTCP, 0, 443},
		{linuxLoopback, source, 0, protocolTCP, flowPorts.First, 443},
		{linuxLoopback, netip.Addr{}, 0, protocolUDP, flowPorts.First, 53},
		{linuxLoopback, source, 0, protocolUDP, flowPorts.First, 53},
	}
}

// Every lookup of a new flow to an entry ends in the table that leads into the tun, whether an exit and an uplink are there or not. With
// the tun gone the rules of the entry refuse nothing, and the kill switch alone holds the flow back.
func TestNetlinkCapturedFlowEndsInOneTable(t *testing.T) {
	for name, view := range capturedLabViews() {
		t.Run(name, func(t *testing.T) {
			lab := openCapturedLab(t, view, capturedLabAny)
			check := func(state string, want uint32, refused error) {
				t.Helper()
				for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
					_, own, _ := flowLabHost(family)
					for _, look := range capturedFlow(own) {
						if got, err := lab.ask(t, look, capturedLabTo[family].Addr().Next()); got != want || !errors.Is(err, refused) {
							t.Errorf("%s, %s: %+v is answered from table %d, %v, want %d, %v", state, family, look, got, err, want, refused)
						}
					}
				}
			}
			check("beside an exit", capturedTable, nil)
			lab.cut(t, takenTable, capturedLabExit...)
			check("with no exit", capturedTable, nil)
			lab.cut(t, capturedTable, "0.0.0.0/0", "::/0")
			if view.fallback {
				check("the tun gone under the kill switch", 0, unix.ENETUNREACH)
			} else {
				check("the tun gone", unix.RT_TABLE_MAIN, nil)
			}
			lab.lead(t)
			lab.cut(t, unix.RT_TABLE_MAIN, "0.0.0.0/0", "::/0")
			check("with no uplink", capturedTable, nil)
		})
	}
}

// What the host forwards, the marked underlay and a send from the uplink's address go past an entry, and on an exit what its services
// answer, BGP and an echo do too
func TestNetlinkCapturedEntryLeavesOtherSendsToMain(t *testing.T) {
	for name, view := range capturedLabViews() {
		t.Run(name, func(t *testing.T) {
			lab := openCapturedLab(t, view, capturedLabAny)
			lab.cut(t, takenTable, capturedLabExit...)
			for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
				_, own, uplink := flowLabHost(family)
				icmp, behind := uint8(unix.IPPROTO_ICMP), addr("198.51.100.140")
				if family == FamilyIPv6 {
					icmp, behind = unix.IPPROTO_ICMPV6, addr("2001:db8:2::5")
				}
				for _, c := range []struct {
					name string
					send flowSend
					// leaf is whether the entry takes it on a node that is no exit
					leaf bool
				}{
					{"a forwarded segment", flowSend{"lan0", behind, 0, protocolTCP, 40000, 443}, false},
					{"a marked datagram", flowSend{linuxLoopback, netip.Addr{}, schema.UnderlayMark, protocolUDP, 40000, 4500}, false},
					{"a send from the uplink's address", flowSend{linuxLoopback, uplink, 0, protocolTCP, 40000, 443}, false},
					{"a service's answer", flowSend{linuxLoopback, own, 0, protocolTCP, 22, 40000}, true},
					{"a BGP session", flowSend{linuxLoopback, own, 0, protocolTCP, 40000, portBGP}, true},
					{"an echo", flowSend{linuxLoopback, own, 0, icmp, 0, 0}, true},
				} {
					want := uint32(unix.RT_TABLE_MAIN)
					if c.leaf && !view.anExit {
						want = capturedTable
					}
					if got, err := lab.ask(t, c.send, capturedLabTo[family].Addr().Next()); got != want || err != nil {
						t.Errorf("%s, %s is answered from table %d, %v, want %d", family, c.name, got, err, want)
					}
				}
			}
		})
	}
}

// A route of main longer than /0 goes ahead of an entry for what it holds, and ReadMainRoutes tells how much that is
func TestNetlinkMainsRoutesGoAheadOfACapturedEntry(t *testing.T) {
	lab := openCapturedLab(t, exitView{}, capturedLabAny)
	up, err := lab.conn.link(0, "up0")
	if err != nil {
		t.Fatalf("look up up0: %v", err)
	}
	for _, c := range []struct {
		name       string
		four, six  string
		holdsWhole bool
	}{
		{"half of every address", "128.0.0.0/1", "::/1", true},
		{"a shorter route", "203.0.113.0/24", "2001:db8::/32", true},
		{"an equal route", "203.0.113.64/26", "2001:db8:c::/48", true},
		{"a longer route", "203.0.113.64/28", "2001:db8:c:1::/64", false},
	} {
		for family, route := range map[Family]netip.Prefix{FamilyIPv4: prefix(c.four), FamilyIPv6: prefix(c.six)} {
			_, own, _ := flowLabHost(family)
			to, gateway := capturedLabTo[family], addr("198.51.100.1")
			if family == FamilyIPv6 {
				gateway = addr("2001:db8:1::1")
			}
			// held is an address that both hold, and beside the last one of the entry
			held, beside := to.Addr().Next(), lastAddress(to)
			want, over := MainRoutes{Over: route}, uint32(unix.RT_TABLE_MAIN)
			if !c.holdsWhole {
				held, want, over = route.Addr().Next(), MainRoutes{Inside: 1}, capturedTable
			}
			check := func(state string, address netip.Addr, table uint32) {
				t.Helper()
				for _, look := range capturedFlow(own) {
					if got, err := lab.ask(t, look, address); got != table || err != nil {
						t.Errorf("%s, %s: %+v to %s is answered from table %d, %v, want %d", c.name, state, look, address, got, err, table)
					}
				}
			}
			writeBatchRoute(t, lab.conn, unix.RT_TABLE_MAIN, route, batchHop{index: up.index, gateway: gateway})
			check("in main", held, unix.RT_TABLE_MAIN)
			check("in main", beside, over)
			if got, err := ReadMainRoutes([]netip.Prefix{to}); err != nil || !slices.Equal(got, []MainRoutes{want}) {
				t.Errorf("%s: main reads as %+v, %v for %s, want %+v", c.name, got, err, to, want)
			}
			lab.cut(t, unix.RT_TABLE_MAIN, route.String())
			check("gone", held, capturedTable)
		}
	}
}

// An entry leads into the tun where takenLab's mesh table refuses its destination, as one does for a route its peer took back
func TestNetlinkCapturedEntryGoesAheadOfAHold(t *testing.T) {
	held := map[Family]netip.Prefix{FamilyIPv4: prefix("203.0.113.128/26"), FamilyIPv6: prefix("2001:db8:200::/48")}
	for name, view := range capturedLabViews() {
		t.Run(name, func(t *testing.T) {
			lab := openCapturedLab(t, view, []CapturedEntry{{To: held[FamilyIPv4]}, {To: held[FamilyIPv6]}})
			for family, to := range held {
				_, own, _ := flowLabHost(family)
				for _, look := range capturedFlow(own) {
					if got, err := lab.ask(t, look, to.Addr().Next()); got != capturedTable || err != nil {
						t.Errorf("%s: %+v is answered from table %d, %v, want %d", family, look, got, err, capturedTable)
					}
				}
			}
		})
	}
}

// An entry with a source takes what is sent from there alone, and leads beside one to the same destination without a source
func TestNetlinkCapturedEntriesShareADestination(t *testing.T) {
	var sourced []CapturedEntry
	for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
		_, own, _ := flowLabHost(family)
		sourced = append(sourced, CapturedEntry{From: netip.PrefixFrom(own, own.BitLen()), To: capturedLabTo[family]})
	}
	for _, name := range []string{"a leaf", "an exit"} {
		for _, both := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, one without a source beside it %t", name, both), func(t *testing.T) {
				entries := sourced
				if both {
					entries = slices.Concat(sourced, capturedLabAny)
				}
				lab := openCapturedLab(t, capturedLabViews()[name], entries)
				lab.cut(t, takenTable, capturedLabExit...)
				for _, entry := range sourced {
					for _, look := range capturedFlow(entry.From.Addr()) {
						want := uint32(unix.RT_TABLE_MAIN)
						if both || look.from.IsValid() {
							want = capturedTable
						}
						if got, err := lab.ask(t, look, entry.To.Addr().Next()); got != want || err != nil {
							t.Errorf("%+v to %s is answered from table %d, %v, want %d", look, entry.To, got, err, want)
						}
					}
				}
			})
		}
	}
}

// sendOutOf sends marker from a socket bound to device, or to none where it is empty
func sendOutOf(device string, to netip.Addr, marker []byte) error {
	family := unix.AF_INET6
	if to.Is4() {
		family = unix.AF_INET
	}
	fd, err := unix.Socket(family, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if device != "" {
		if err := unix.BindToDevice(fd, device); err != nil {
			return err
		}
	}
	return unix.Sendto(fd, marker, 0, underlaySockaddr(to, underlayPort))
}

// A datagram to an entry goes into the tun, and one from a socket bound to the uplink's device leaves there
func TestNetlinkSendBoundToTheUplinkGoesPastACapturedEntry(t *testing.T) {
	for _, name := range []string{"a leaf", "a leaf with an exit chosen"} {
		t.Run(name, func(t *testing.T) {
			lab := openCapturedLab(t, capturedLabViews()[name], capturedLabAny)
			devices := map[string]uint32{}
			for _, device := range []string{"up0", "mesh0"} {
				link, err := lab.conn.link(0, device)
				if err != nil {
					t.Fatalf("look up %s: %v", device, err)
				}
				devices[device] = link.index
			}
			for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
				_, own, uplink := flowLabHost(family)
				// an IPv6 address sends nothing until addrconf's queued work ends its DAD, on a link of no DAD too
				for _, source := range []netip.Addr{own, uplink} {
					waitFor(t, func() bool {
						route, err := RouteGet(netip.Addr{}, source, "")
						return err == nil && route.Type == "local"
					})
				}
				for device, want := range map[string]string{"": "mesh0", "up0": "up0"} {
					marker := fmt.Appendf(nil, "%s bound to <%s>", family, device)
					left, err := leftBy(t, devices, marker, func() error { return sendOutOf(device, capturedLabTo[family].Addr().Next(), marker) })
					if left != want || err != nil {
						t.Errorf("a datagram %q left by %q, %v, want %q", marker, left, err, want)
					}
				}
			}
		})
	}
}

// On a leaf an answer from inside an entry passes a strict reverse path check of the tun, by the table of the entries alone
func TestNetlinkCapturedAnswerPassesAStrictReversePathCheck(t *testing.T) {
	lab := openCapturedLab(t, exitView{}, capturedLabAny)
	lab.cut(t, takenTable, capturedLabExit...)
	writeBatchSysctl(t, "ipv4/conf/mesh0/rp_filter", "1")
	_, own, _ := flowLabHost(FamilyIPv4)
	answer := flowSend{"mesh0", capturedLabTo[FamilyIPv4].Addr().Next(), 0, protocolTCP, 443, 40000}
	if got, err := lab.ask(t, answer, own); got != unix.RT_TABLE_LOCAL || err != nil {
		t.Errorf("the answer is looked up in table %d, %v, want the local one", got, err)
	}
	lab.cut(t, capturedTable, "0.0.0.0/0")
	if got, err := lab.ask(t, answer, own); !errors.Is(err, unix.EXDEV) && !errors.Is(err, unix.EINVAL) {
		t.Errorf("without the tun's default the answer is looked up in table %d, %v, want it refused", got, err)
	}
}

// watchedConn calls wrote behind each write of a rule or a route
type watchedConn struct {
	netlinkConn
	wrote func()
}

func (c *watchedConn) execute(kind, flags uint16, body []byte) ([]netlink.Message, error) {
	replies, err := c.netlinkConn.execute(kind, flags, body)
	switch kind {
	case unix.RTM_NEWRULE, unix.RTM_DELRULE, unix.RTM_NEWROUTE, unix.RTM_DELROUTE:
		c.wrote()
	}
	return replies, err
}

// capturedRun is a reconciler over a tun of the kernel's, whose captured entries a row changes between two passes
type capturedRun struct {
	*takenLab
	r        *Reconciler
	index    uint32
	captured Captured
	// wrote runs behind each write of a pass, and from is the source a flow gets in each family
	wrote func()
	from  map[Family]netip.Addr
}

// capturedUplink is the address of capturedHost's uplink in each family
var capturedUplink = map[Family]netip.Prefix{FamilyIPv4: prefix("198.51.100.2/25"), FamilyIPv6: prefix("2001:db8:1::2/64")}

// capturedHost is an empty namespace with an uplink that holds main's defaults
func capturedHost(t *testing.T) *takenLab {
	t.Helper()
	if os.Getuid() != 0 {
		t.Skip("the real netlink path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	conn, err := dialNetlink()
	if err != nil {
		t.Fatalf("dial rtnetlink: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := createLink(conn, "up0", "dummy"); err != nil {
		t.Fatalf("create the dummy up0: %v", err)
	}
	up, err := conn.link(0, "up0")
	if err != nil {
		t.Fatalf("look up up0: %v", err)
	}
	setLinkFlags(t, conn, up.index, unix.IFF_UP)
	for family, address := range capturedUplink {
		writeBatchAddress(t, conn, up.index, address)
		everything := ipv4Zero
		if family == FamilyIPv6 {
			everything = ipv6Zero
		}
		// the router is the address behind the uplink's own
		writeBatchRoute(t, conn, unix.RT_TABLE_MAIN, everything, batchHop{index: up.index, gateway: address.Addr().Next()})
	}
	return &takenLab{conn: conn}
}

// startCaptured opens a tun on host and a reconciler over it, with no entry yet
func startCaptured(t *testing.T, host *takenLab, announced []netip.Prefix) *capturedRun {
	t.Helper()
	const device = "ranetcap0"
	createTUN(t, device)
	tun, err := host.conn.link(0, device)
	if err != nil {
		t.Fatalf("look up %s: %v", device, err)
	}
	setLinkFlags(t, host.conn, tun.index, unix.IFF_UP)
	run := &capturedRun{takenLab: host, index: tun.index, wrote: func() {}, from: map[Family]netip.Addr{}}
	mesh := netstack.NewRouteTable()
	for _, own := range leadAddresses {
		mesh.Set(netip.Prefix{}, own.Prefix, netstack.Local)
		run.from[familyOf(own.Addr())] = own.Addr()
	}
	run.r, err = New(Table{Addresses: leadAddresses}, Runtime{
		Interface: device, Overlay: exitPassOverlay, Announced: announced, Sessions: func() int { return 1 },
		LocalPorts: func() (Ports, error) { return flowPorts, nil },
		Captured:   func() Captured { return run.captured },
	}, mesh)
	if err != nil {
		t.Fatalf("start the reconciler: %v", err)
	}
	t.Cleanup(func() { _ = run.r.plat.Close() })
	plat := run.r.plat.(*netlinkPlatform)
	plat.conn = &watchedConn{netlinkConn: plat.conn, wrote: func() { run.wrote() }}
	return run
}

// take hands the reconciler entries in place of those it has, and runs the pass that follows
func (c *capturedRun) take(t *testing.T, step string, entries ...CapturedEntry) {
	t.Helper()
	c.captured = Captured{Change: c.captured.Change + 1, Entries: entries}
	if report, err := c.r.reconcileTurn(); err != nil || report.Captured != c.captured.Change {
		t.Fatalf("%s: the pass reports change %d, %v, want %d", step, report.Captured, err, c.captured.Change)
	}
}

// ends checks that every lookup of a new flow to capturedInside ends in the table of its family
func (c *capturedRun) ends(t *testing.T, step string, four, six uint32) {
	t.Helper()
	for _, to := range capturedInside {
		want := four
		if to.Is6() {
			want = six
		}
		for _, look := range capturedFlow(c.from[familyOf(to)]) {
			if got, err := c.ask(t, look, to); got != want || err != nil {
				t.Errorf("%s: %+v to %s is answered from table %d, %v, want %d", step, look, to, got, err, want)
			}
		}
	}
}

// left is the rules of captured entries and the routes of their table that the kernel holds
func (c *capturedRun) left(t *testing.T) ([]DumpedRule, []Route) {
	t.Helper()
	rules, err := DumpRules()
	if err != nil {
		t.Fatalf("dump the rules: %v", err)
	}
	routes, err := c.r.plat.(tabler).inTable(capturedTable).Routes()
	if err != nil {
		t.Fatalf("list the table of captured entries: %v", err)
	}
	return slices.DeleteFunc(rules, func(rule DumpedRule) bool {
		return rule.Priority < priorityCapturedPast || rule.Priority > priorityCapturedEnd
	}), routes
}

var capturedNodes = map[string][]netip.Prefix{"a leaf": nil, "an exit": flowDefaults}

// The kernel reads each rule and default back as written, so a pass with nothing to do writes nothing. A reload that widens an entry
// leaves no moment behind any of its writes in which a flow to the part both hold misses the tun, and a stop leaves nothing.
func TestNetlinkWidenedCapturedEntryLeavesNoGap(t *testing.T) {
	for name, announced := range capturedNodes {
		t.Run(name, func(t *testing.T) {
			run := startCaptured(t, capturedHost(t), announced)
			run.take(t, "no entry")
			run.ends(t, "no entry", unix.RT_TABLE_MAIN, unix.RT_TABLE_MAIN)
			run.take(t, "the narrow entries", CapturedEntry{To: prefix("203.0.113.0/25")}, CapturedEntry{To: prefix("2001:db8:c::/49")})
			run.ends(t, "the narrow entries", capturedTable, capturedTable)

			writes := 0
			run.wrote = func() {
				writes++
				run.ends(t, fmt.Sprintf("behind write %d", writes), capturedTable, capturedTable)
			}
			if _, err := run.r.reconcileTurn(); err != nil || writes != 0 {
				t.Errorf("a pass with nothing to do wrote %d times, %v", writes, err)
			}
			run.take(t, "the wide entries", capturedAny...)
			if writes == 0 {
				t.Error("the reload wrote nothing, so this proves nothing")
			}
			run.wrote = func() {}

			if err := run.r.withdraw(nil); err != nil {
				t.Errorf("the stop: %v", err)
			}
			if rules, routes := run.left(t); len(rules) != 0 || len(routes) != 0 {
				t.Errorf("the stop left %+v and %v", rules, routes)
			}
		})
	}
}

// A killed daemon takes its tun along and leaves its rules, which refuse nothing then. The first pass of the next one, whose file holds
// no entry, takes them out.
func TestNetlinkCapturedRulesOfAKilledDaemonRefuseNothing(t *testing.T) {
	for name, announced := range capturedNodes {
		t.Run(name, func(t *testing.T) {
			host := capturedHost(t)
			killed := startCaptured(t, host, announced)
			killed.take(t, "the entries", capturedAny...)
			killed.ends(t, "the entries", capturedTable, capturedTable)

			body := make([]byte, unix.SizeofIfInfomsg)
			binary.NativeEndian.PutUint32(body[4:], killed.index)
			if _, err := host.conn.execute(unix.RTM_DELLINK, unix.NLM_F_ACK, body); err != nil {
				t.Fatalf("delete the tun: %v", err)
			}
			if rules, routes := killed.left(t); len(rules) == 0 || len(routes) != 0 {
				t.Fatalf("behind the kill the kernel holds %+v and %v, want the rules alone", rules, routes)
			}
			for family, address := range capturedUplink {
				killed.from[family] = address.Addr()
			}
			killed.ends(t, "behind the kill", unix.RT_TABLE_MAIN, unix.RT_TABLE_MAIN)

			next := startCaptured(t, host, announced)
			next.take(t, "the next start")
			if rules, routes := next.left(t); len(rules) != 0 || len(routes) != 0 {
				t.Errorf("the next start left %+v and %v", rules, routes)
			}
			next.ends(t, "the next start", unix.RT_TABLE_MAIN, unix.RT_TABLE_MAIN)
		})
	}
}

// A tun that loses its last IPv4 address loses its IPv4 default with it. The entry then refuses nothing in that family and leads the
// other one on, and the next pass brings both back.
func TestNetlinkCapturedEntryBesideALostAddress(t *testing.T) {
	run := startCaptured(t, capturedHost(t), nil)
	run.take(t, "the entries", capturedAny...)
	run.ends(t, "the entries", capturedTable, capturedTable)
	own := run.from[FamilyIPv4]
	body := (&netlinkPlatform{index: run.index}).addrMessage(netip.PrefixFrom(own, own.BitLen()))
	if _, err := run.conn.execute(unix.RTM_DELADDR, unix.NLM_F_ACK, body); err != nil {
		t.Fatalf("take %s off the tun: %v", own, err)
	}
	run.from[FamilyIPv4] = capturedUplink[FamilyIPv4].Addr()
	run.ends(t, "without the address", unix.RT_TABLE_MAIN, capturedTable)
	run.from[FamilyIPv4] = own
	if _, err := run.r.reconcileTurn(); err != nil {
		t.Errorf("the next pass: %v", err)
	}
	run.ends(t, "the next pass", capturedTable, capturedTable)
	for _, state := range run.r.Stats().Captured {
		if state.Fault != "" {
			t.Errorf("the next pass finds %+v", state)
		}
	}
}

// A default of another program in the table of captured entries, out of the uplink, takes none of their traffic: in either family no rule
// looks the table up while it is there, and the pass behind its end leads again
func TestNetlinkCapturedEntryBesideAForeignDefault(t *testing.T) {
	for family, gateway := range map[Family]netip.Addr{FamilyIPv4: addr("198.51.100.3"), FamilyIPv6: addr("2001:db8:1::3")} {
		t.Run(string(family), func(t *testing.T) {
			run := startCaptured(t, capturedHost(t), nil)
			up, err := run.conn.link(0, "up0")
			if err != nil {
				t.Fatalf("look up up0: %v", err)
			}
			everything := netip.PrefixFrom(gateway, 0).Masked()
			run.take(t, "the entries", capturedAny...)
			run.ends(t, "the entries", capturedTable, capturedTable)
			run.cut(t, capturedTable, everything.String())
			writeBatchRoute(t, run.conn, capturedTable, everything, batchHop{index: up.index, gateway: gateway})
			run.take(t, "beside the other default", capturedAny...)
			run.ends(t, "beside the other default", unix.RT_TABLE_MAIN, unix.RT_TABLE_MAIN)
			if rules, routes := run.left(t); len(rules) != 0 || len(routes) != 0 {
				t.Errorf("beside the other default the kernel holds %+v and %v", rules, routes)
			}
			run.cut(t, capturedTable, everything.String())
			run.take(t, "behind it", capturedAny...)
			run.ends(t, "behind it", capturedTable, capturedTable)
		})
	}
}
