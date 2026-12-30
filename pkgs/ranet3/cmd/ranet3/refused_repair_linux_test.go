// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package main

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/nftables"
)

const (
	// foundWhole and putBack are in the warning of a refused start, of a kill switch it read back as it has to be and of one it wrote again
	foundWhole = "it read back whole, and this start changed none of it"
	putBack    = "so this start wrote its chains and sets, which read back as written, and no rule of it"
	// keptSets leads the names in that warning of the sets whose members the start left though it would write others
	keptSets = " kept_sets="
	// saidToStand is in the error of a refused start whose kill switch stands
	saidToStand = "its kill switch stands, "
)

// switchWritten is each line of the kill switch's chains and each member of its sets, without handles and counts
func switchWritten(t *testing.T) map[string][]string {
	t.Helper()
	read, err := kernel.ReadFallback()
	if err != nil {
		t.Fatalf("read the kill switch: %v", err)
	}
	written := map[string][]string{}
	for _, rule := range read.Rules {
		written["chain "+rule.Chain] = append(written["chain "+rule.Chain], rule.Spec)
	}
	for _, set := range read.Sets {
		written["set "+set.Name] = slices.Sorted(slices.Values(set.Elements))
	}
	return written
}

// refusedAtFilter starts a daemon on f that is refused at its antispoof filter, and answers what it logged. It fails t unless the
// daemon exits with 1, warns of the kill switch it leaves with words, says in its error that it stands, and lets the lock go.
func refusedAtFilter(t *testing.T, f *daemonFiles, words string) string {
	t.Helper()
	next := startsNext(t, f, refusedFilter)
	endsNext(t, next, refusedFilter)
	said := next.said.String()
	if !strings.Contains(said, leftKillSwitch) || !strings.Contains(said, words) {
		t.Errorf("the refused start did not warn of the kill switch it leaves with %q:\n%s", words, said)
	}
	if !strings.Contains(said, saidToStand) {
		t.Errorf("the refused start's error does not say that its kill switch stands:\n%s", said)
	}
	if lock := locked(t); lock.Held {
		t.Errorf("past the refused start the lock reads %+v, want none", lock)
	}
	return said
}

// A refused start leaves a killed owner's whole kill switch as it stands, down to the handle of each line, and says that it read it back
// whole. The switch is closed all along, and the host keeps its LAN and answers for a service inbound lists.
func TestRefusedStartReadsAWholeKillSwitchBackAndChangesNone(t *testing.T) {
	ownNamespace(t, func(t *testing.T) {
		serveInbound(t)
		s, file := killedOwner(t, lanCaps)
		s.end.reaches(t, "precondition: past the owner's end", inboundPort)
		for start := 1; start <= 2; start++ {
			when := fmt.Sprintf("past refused start %d", start)
			// a start derives ahead of its mesh the same sets that the owner's last pass wrote, as long as the host's networks are the same
			if said := refusedAtFilter(t, s.owner.files, foundWhole); strings.Contains(said, keptSets) {
				t.Errorf("%s the start would have written other members than the owner's:\n%s", when, said)
			}
			s.keeps(t, when, false)
			if got := listed(); got != s.table {
				t.Errorf("%s the table is\n%s\nwant\n%s", when, got, s.table)
			}
			s.end.reaches(t, when, inboundPort)
		}
		clears(t, s.owner.files, file)
		if silent := s.end.silent(); len(silent) != 0 {
			t.Errorf("past a good start and its stop nothing arrives of the senders %q, want both to arrive", silent)
		}
	})
}

// A refused start completes a killed owner's kill switch of whose chains another writer took a part or let something out through, so it
// holds what the owner wrote and is closed again. The next refused start changes nothing. A switch whose last lines are all gone carries
// no mark, and no start takes it.
func TestRefusedStartCompletesAPartialKillSwitch(t *testing.T) {
	// the host's own packets meet the chains output and fallback both, so either alone holds them
	own := func(script string) func(*testing.T) {
		return func(t *testing.T) {
			t.Helper()
			for _, chain := range []string{"output", "fallback"} {
				nft(t, fmt.Sprintf(script, nftables.Table, chain))
			}
		}
	}
	for _, test := range []struct {
		name   string
		damage func(*testing.T)
		// closed is a switch that holds the host's own packets all the same
		closed bool
	}{
		{name: "the chain of what the host routes gone", closed: true, damage: func(t *testing.T) {
			nft(t, fmt.Sprintf("delete chain inet %s routed", nftables.Table))
		}},
		{name: "one chain of the host's own packets gone", closed: true, damage: func(t *testing.T) {
			nft(t, fmt.Sprintf("delete chain inet %s output", nftables.Table))
		}},
		{name: "both chains of the host's own packets gone", damage: own("delete chain inet %s %s")},
		{name: "both emptied", damage: own("flush chain inet %s %s")},
		{name: "a line ahead of both that passes all", damage: own("insert rule inet %s %s accept")},
	} {
		t.Run(test.name, func(t *testing.T) {
			ownNamespace(t, func(t *testing.T) {
				serveInbound(t)
				s, file := killedOwner(t, lanCaps)
				written := switchWritten(t)
				test.damage(t)
				// the sender bound to the uplink's address passes 5450, so the chains alone hold it
				if closed := slices.Contains(s.end.silent(), "bound"); closed != test.closed {
					t.Fatalf("precondition: past the damage the kill switch holds the bound sender %t, want %t", closed, test.closed)
				}
				refusedAtFilter(t, s.owner.files, putBack)
				if !test.closed {
					s.first = s.end.next()
				}
				if got := standingChains(t); len(got) != len(switchNames) {
					t.Errorf("past the refused start the kill switch's chains are %q, want three", got)
				} else {
					// a chain the start wrote again has a handle of its own
					s.chains = got
				}
				if got := switchWritten(t); !maps.EqualFunc(got, written, slices.Equal) {
					t.Errorf("past the refused start the kill switch holds %q, want %q as the owner wrote it", got, written)
				}
				s.keeps(t, "past the refused start", false)
				s.end.reaches(t, "past the refused start", inboundPort)

				table := listed()
				refusedAtFilter(t, s.owner.files, foundWhole)
				if got := listed(); got != table {
					t.Errorf("past the next refused start the table is\n%s\nwant\n%s", got, table)
				}
				clears(t, s.owner.files, file)
				if silent := s.end.silent(); len(silent) != 0 {
					t.Errorf("past a good start and its stop nothing arrives of the senders %q, want both to arrive", silent)
				}
			})
		})
	}
}

// A refused start leaves the members of the sets of a kill switch that stands and names each set it would write others for: a network
// taken out of the LAN stays refused, and one put in stays passed. It keeps them too where it writes the chains again. A start past the
// refusal writes its own.
func TestRefusedStartKeepsTheMembersOfAKillSwitchsSets(t *testing.T) {
	ownNamespace(t, func(t *testing.T) {
		s, _ := killedOwner(t, lanCaps)
		owners := switchWritten(t)
		nft(t, fmt.Sprintf("flush set inet %[1]s lan6; add element inet %[1]s lan4 { 192.0.2.128/25 }", nftables.Table))
		changed := switchWritten(t)
		if maps.EqualFunc(changed, owners, slices.Equal) {
			t.Fatalf("precondition: the kill switch's sets hold %q past the change too", owners)
		}
		for _, words := range []string{foundWhole, putBack} {
			if words == putBack {
				nft(t, fmt.Sprintf("delete chain inet %s routed", nftables.Table))
			}
			if said := refusedAtFilter(t, s.owner.files, words); !strings.Contains(said, keptSets+`"lan4, lan6"`) {
				t.Errorf("the refused start did not name lan4 and lan6 alone among the sets it kept:\n%s", said)
			}
			if got := switchWritten(t); !maps.EqualFunc(got, changed, slices.Equal) {
				t.Errorf("past the refused start the kill switch holds %q, want %q", got, changed)
			}
		}
		next := startsNext(t, s.owner.files, "")
		if got := switchWritten(t); !maps.EqualFunc(got, owners, slices.Equal) {
			t.Errorf("beside the next start the kill switch holds %q, want %q", got, owners)
		}
		endsNext(t, next, "")
	})
}

// A start refused beside a kill switch it does not manage, a live owner's or one without this node's mark, changes nothing of the table
// and no rule. It says why it does not manage that switch, and not that it leaves one of its own.
func TestRefusedStartLeavesAKillSwitchItDoesNotManage(t *testing.T) {
	for _, test := range []struct {
		name, why string
		// stands answers the switch, the files of the start beside it and what ends the switch
		stands func(*testing.T) (s *heldSwitch, f *daemonFiles, ends func())
	}{
		{name: "a live owner's", why: ownedElsewhere, stands: func(t *testing.T) (*heldSwitch, *daemonFiles, func()) {
			s := heldOwner(t)
			return s, secondFiles(t, leafCaps), func() { s.release(t) }
		}},
		{name: "one without this node's mark", why: noMark, stands: func(t *testing.T) (*heldSwitch, *daemonFiles, func()) {
			s, file := killedOwner(t, ownerCaps)
			// another program's last line drops as much and carries no mark
			endChains(t, "counter drop")
			s.read(t)
			return s, s.owner.files, func() { s.recovers(t, file) }
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			ownNamespace(t, func(t *testing.T) {
				s, f, ends := test.stands(t)
				next := startsNext(t, f, refusedFilter)
				endsNext(t, next, refusedFilter)
				if said := next.said.String(); !strings.Contains(said, test.why) || strings.Contains(said, leftKillSwitch) || strings.Contains(said, saidToStand) {
					t.Errorf("the refused start did not say that %s, or spoke of a kill switch it leaves:\n%s", test.why, said)
				}
				s.keeps(t, "past the refused start", true)
				if got := listed(); got != s.table {
					t.Errorf("past the refused start the table is\n%s\nwant\n%s", got, s.table)
				}
				ends()
			})
		})
	}
}

// beyondLAN gives the far end an address beyond the host's LAN in IPv6 as well, which the host's default route reaches, and answers its
// address there in each family
func (e *farEnd) beyondLAN(t *testing.T) [2]netip.Addr {
	t.Helper()
	far := netip.MustParsePrefix("2001:db8:2::1/128")
	link, err := net.InterfaceByName(uplinkLink)
	if err != nil {
		t.Fatal(err)
	}
	asks := func(ask func(netnstest.Netlink) error) error {
		conn, err := netnstest.OpenNetlink()
		if err != nil {
			return err
		}
		defer conn.Close()
		return ask(conn)
	}
	if err := errors.Join(
		e.there.Do(func() error {
			return asks(func(conn netnstest.Netlink) error { return conn.AddAddresses(farLink, far) })
		}),
		asks(func(conn netnstest.Netlink) error {
			return conn.RouteVia(link.Index, netip.PrefixFrom(netip.IPv6Unspecified(), 0), gatewayAddress6.Addr())
		}),
	); err != nil {
		t.Fatalf("precondition: put the far end beyond the LAN in IPv6: %v", err)
	}
	return [2]netip.Addr{farAddress.Addr(), far.Addr()}
}

// A refused start closes a host that had no kill switch. In both families nothing the host sends beyond its LAN arrives, neither on a
// connection opened ahead of the start nor on a new one, and from there the service inbound lists is reached and no other. The LAN is
// reached throughout. A good start and its stop open the host again.
func TestRefusedStartClosesAHostThatHadNoKillSwitch(t *testing.T) {
	ownNamespace(t, func(t *testing.T) {
		serveInbound(t)
		inbound6, err := net.Listen("tcp6", netip.AddrPortFrom(netip.IPv6Unspecified(), inboundPort).String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = inbound6.Close() })
		end := newFarEnd(t)
		far, host := end.beyondLAN(t), [2]netip.Addr{uplinkAddress.Addr(), uplinkAddress6.Addr()}
		f := writeDaemon(t, lanCaps)
		file, err := os.ReadFile(f.opts.configPath)
		if err != nil {
			t.Fatal(err)
		}

		// beyond is a service of the far end and unlisted one of the host that inbound does not list. A connection of the host to beyond, opened
		// ahead of every start, has the ends here and there.
		var beyond, unlisted [2]net.Listener
		var here, there [2]net.Conn
		for n := range far {
			if err := end.there.Do(func() (err error) {
				beyond[n], err = net.Listen("tcp", netip.AddrPortFrom(far[n], 0).String())
				return err
			}); err != nil {
				t.Fatalf("precondition: listen beyond the LAN: %v", err)
			}
			t.Cleanup(func() { _ = beyond[n].Close() })
			if unlisted[n], err = net.Listen("tcp", netip.AddrPortFrom(host[n], 0).String()); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = unlisted[n].Close() })
			if here[n], err = net.DialTimeout("tcp", beyond[n].Addr().String(), daemonSettle); err != nil {
				t.Fatalf("precondition: open a connection beyond the LAN: %v", err)
			}
			t.Cleanup(func() { _ = here[n].Close() })
			if there[n], err = beyond[n].Accept(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = there[n].Close() })
		}
		carries := func(n int, within time.Duration) error {
			if _, err := here[n].Write([]byte("x")); err != nil {
				return err
			}
			if err := there[n].SetReadDeadline(time.Now().Add(within)); err != nil {
				t.Fatal(err)
			}
			_, err := there[n].Read(make([]byte, 1))
			return err
		}
		opens := func(n int, within time.Duration) error {
			conn, err := net.DialTimeout("tcp", beyond[n].Addr().String(), within)
			if err != nil {
				return err
			}
			return conn.Close()
		}
		answers := func(n int, port uint16, within time.Duration) error {
			return end.there.Do(func() error {
				dialer := net.Dialer{Timeout: within, LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(far[n], 0))}
				conn, err := dialer.Dial("tcp", netip.AddrPortFrom(host[n], port).String())
				if err != nil {
					return err
				}
				return conn.Close()
			})
		}
		// stands fails t unless the host is open or closed as open says
		stands := func(when string, open bool) {
			t.Helper()
			within := daemonQuiet
			if open {
				within = daemonSettle
			}
			for n, family := range []kernel.Family{kernel.FamilyIPv4, kernel.FamilyIPv6} {
				for what, err := range map[string]error{
					"a connection opened ahead of every start carries a byte": carries(n, within),
					"a new connection beyond the LAN opens":                   opens(n, within),
					"a service inbound does not list answers beyond the LAN":  answers(n, unlisted[n].Addr().(*net.TCPAddr).AddrPort().Port(), within),
				} {
					if (err == nil) != open {
						t.Errorf("%s in %s %s: %t (%v), want %t", when, family, what, err == nil, err, open)
					}
				}
				if err := answers(n, inboundPort, daemonSettle); err != nil {
					t.Errorf("%s in %s the service inbound lists does not answer beyond the LAN: %v", when, family, err)
				}
			}
			end.reachesLAN(t, when)
		}

		stands("ahead of the refused start", true)
		for start, words := range []string{putBack, foundWhole} {
			when := fmt.Sprintf("past refused start %d", start+1)
			refusedAtFilter(t, f, words)
			stands(when, false)
			for _, leak := range end.leaks(t, end.next()) {
				t.Errorf("%s %s", when, leak)
			}
		}
		clears(t, f, file)
		if silent := end.silent(); len(silent) != 0 {
			t.Errorf("past a good start and its stop nothing arrives of the senders %q, want both to arrive", silent)
		}
		for n := range far {
			if err := opens(n, daemonSettle); err != nil {
				t.Errorf("past a good start and its stop no connection to %s opens: %v", far[n], err)
			}
		}
	})
}

// The commands in the warning of a refused start, run in the order it gives them, open the host again, and so does a start that asks for no
// switch, both beside the rules a killed owner left and behind chains the refused start wrote where no switch stood
func TestWaysPastARefusedStartOpenTheHost(t *testing.T) {
	for _, stood := range []struct {
		name, words string
		drop        func(*testing.T)
	}{
		{name: "a killed owner's switch", words: foundWhole, drop: func(*testing.T) {}},
		{name: "no switch", words: putBack, drop: func(t *testing.T) {
			deleteSwitchRules(t)
			deleteSwitchChains(t)
		}},
	} {
		for _, way := range []struct {
			name string
			run  func(t *testing.T, f *daemonFiles, said string)
		}{
			{name: "the commands of the warning", run: func(t *testing.T, _ *daemonFiles, said string) { runsPrinted(t, said, leftKillSwitch) }},
			{name: "a start that asks for no switch", run: func(t *testing.T, f *daemonFiles, _ string) {
				rewrite(t, f.opts.configPath, "fallback: none", "fallback: uplink")
				next := startsNext(t, f, "")
				waitTill(t, "the end of the kill switch", func() bool { return len(standingChains(t))+len(switchRules(dumpRules(t))) == 0 })
				endsNext(t, next, "")
			}},
		} {
			t.Run(stood.name+", "+way.name, func(t *testing.T) {
				ownNamespace(t, func(t *testing.T) {
					s, file := killedOwner(t, ownerCaps)
					f := s.owner.files
					stood.drop(t)
					said := refusedAtFilter(t, f, stood.words)
					namesSwitchRules(t, said, leftKillSwitch)
					for _, leak := range s.end.leaks(t, s.end.next()) {
						t.Errorf("precondition: past the refused start %s", leak)
					}
					way.run(t, f, said)
					if chains, rules := standingChains(t), switchRules(dumpRules(t)); len(chains) != 0 || len(rules) != 0 {
						t.Errorf("the way out left the kill switch's chains %q and rules %+v, want neither", chains, rules)
					}
					s.end.reachesLAN(t, "past the way out")
					if silent := s.end.silent(); len(silent) != 0 {
						t.Errorf("past the way out nothing arrives of the senders %q, want both to arrive", silent)
					}
					clears(t, f, file)
				})
			})
		}
	}
}
