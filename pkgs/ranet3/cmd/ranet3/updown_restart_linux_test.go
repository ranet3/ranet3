// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package main

import (
	"encoding/binary"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/internal/nftables"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestDaemonKeyedUpRefusalKeepsDownThroughRestart(t *testing.T) {
	claimNamespace(t)
	f := writeDaemon(t, "    sourced:\n      to: [fd5e:db8:10:2::/96]\n"+leafCaps)
	was := before(t)
	var bus atomic.Pointer[events.Bus]
	code := runAsync(f, watched(&bus))
	running := true
	t.Cleanup(func() {
		if running {
			signalSelf(t, syscall.SIGTERM)
			_ = exited(t, code)
		}
	})
	waitTill(t, "first start", func() bool { return recorded(&bus, "daemon.started") != 0 })
	waitTill(t, "first dial", func() bool { return f.dials.Load() != 0 })
	if status, answer := ask(t, f.opts.controlPath, http.MethodPost, control.PathDown, &control.Request{}); status != http.StatusOK {
		t.Fatalf("down answered %d %q", status, answer)
	}
	previous := f.dials.Load()
	// Refuse a fresh flag write without preventing removal of the old flag.
	// The old Up removed it before admission, then could not restore it after
	// the keyed refusal. A retained flag survives this blocked staging path.
	blockedFlagWrite := filepath.Join(f.opts.stateDir, "down.tmp")
	if err := os.Mkdir(blockedFlagWrite, 0o700); err != nil {
		t.Fatal(err)
	}
	conn, err := netlink.Dial(unix.NETLINK_ROUTE, netlink.Options{Timeout: daemonPrompt})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	destination := netip.MustParsePrefix("fd5e:db8:10:2::/96")
	foreign := []byte{unix.AF_INET6, 96, 0, 0, 201, unix.RTPROT_STATIC, unix.RT_SCOPE_UNIVERSE, unix.RTN_THROW, 0, 0, 0, 0}
	foreign = netlink.PutAttr(foreign, unix.RTA_DST, netlink.AddressBytes(destination.Addr()))
	if _, err := conn.Execute(unix.RTM_NEWROUTE, unix.NLM_F_REQUEST|unix.NLM_F_ACK|unix.NLM_F_CREATE|unix.NLM_F_EXCL, foreign); err != nil {
		t.Fatal(err)
	}
	seeded := true
	defer func() {
		if seeded {
			_, _ = conn.Execute(unix.RTM_DELROUTE, unix.NLM_F_REQUEST|unix.NLM_F_ACK, foreign)
		}
	}()
	if status, answer := ask(t, f.opts.controlPath, http.MethodPost, control.PathUp, &control.Request{}); status != http.StatusBadRequest ||
		!strings.Contains(answer, "foreign routes") {
		t.Fatalf("keyed up answered %d %q", status, answer)
	}
	if status, err := control.Dial(f.opts.controlPath).Status(); err != nil || status.Down == nil {
		t.Fatalf("after refusal: down %+v, %v", status.Down, err)
	}
	if _, err := os.Stat(filepath.Join(f.opts.stateDir, "down")); err != nil {
		t.Fatalf("refused up left no durable flag: %v", err)
	}
	if err := os.Remove(blockedFlagWrite); err != nil {
		t.Fatalf("remove the test's blocked flag staging path: %v", err)
	}
	if _, err := conn.Execute(unix.RTM_DELROUTE, unix.NLM_F_REQUEST|unix.NLM_F_ACK, foreign); err != nil {
		t.Fatal(err)
	}
	seeded = false
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	signalSelf(t, syscall.SIGTERM)
	if got := exited(t, code); got != 0 {
		t.Fatalf("first daemon exited %d", got)
	}
	running = false
	bus.Store(nil)
	code = runAsync(f, watched(&bus))
	running = true
	waitTill(t, "down restart", func() bool { return recorded(&bus, "daemon.started") != 0 })
	if status, err := control.Dial(f.opts.controlPath).Status(); err != nil || status.Down == nil {
		t.Errorf("restart after refused up: down %+v, %v", status.Down, err)
	}
	rules, err := kernel.DumpRules()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(rules, func(rule kernel.DumpedRule) bool {
		return rule.Protocol == kernel.DefaultProtocol && rule.Priority == 5404 && rule.To == destination
	}) || ownRoutes(t) != 0 {
		t.Errorf("down restart lost sourced host protection or installed routes: %v", rules)
	}
	time.Sleep(daemonQuiet)
	if got := f.dials.Load(); got != previous {
		t.Errorf("down restart dialed %d times", got-previous)
	}
	signalSelf(t, syscall.SIGTERM)
	if got := exited(t, code); got != 0 {
		t.Errorf("down restart exited %d", got)
	}
	running = false
	clearSourcedDownFixture(t, destination, rules)
	clearSourcedFilterFixture(t, destination, sourcedDownSource)
	leftNothing(t, f, was)
}

// sourcedDownSource is the one supported source network of the fixture's node,
// which its source refusal names and its forward refusal pairs with the
// destination
var sourcedDownSource = netip.MustParsePrefix("3fff:a::10/128")

// clearSourcedDownFixture removes only the three standing rules this fixture
// observed while down, the host main exception and the host and source
// refusals. A forwarded main exception stands only for an installed main
// route, so one read back here fails the fixture. The real stop retains the
// rules to protect the destination.
func clearSourcedDownFixture(t *testing.T, destination netip.Prefix, observed []kernel.DumpedRule) {
	t.Helper()
	source := sourcedDownSource
	var owned []kernel.DumpedRule
	for _, rule := range observed {
		if rule.Family != kernel.FamilyIPv6 || rule.Protocol != kernel.DefaultProtocol || rule.To != destination ||
			rule.Priority != 5401 && rule.Priority != 5404 {
			continue
		}
		bits, suppressed := rule.Suppress.Bits()
		if rule.OIF != "" || rule.FWMark != 0 || rule.FWMask != 0 || rule.L3mdev || rule.Invert || rule.Goto != 0 || rule.Unread != 0 ||
			!(rule.IIF == "lo" && !rule.From.IsValid() || rule.Priority == 5404 && rule.IIF == "" && rule.From == source) {
			t.Fatalf("refusing to delete an unexpected sourced rule: %+v", rule)
		}
		switch rule.Priority {
		case 5401:
			if rule.Action != "lookup" || rule.Table != unix.RT_TABLE_MAIN || !suppressed || bits != destination.Bits()-1 {
				t.Fatalf("refusing to delete an unexpected sourced lookup: %+v", rule)
			}
		case 5404:
			if rule.Action != "unreachable" || rule.Table != 0 || suppressed {
				t.Fatalf("refusing to delete an unexpected sourced refusal: %+v", rule)
			}
		}
		owned = append(owned, rule)
	}
	if len(owned) != 3 {
		t.Fatalf("observed %d sourced standing rules, want three before fixture cleanup", len(owned))
	}
	current, err := kernel.DumpRules()
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range owned {
		if !slices.Contains(current, rule) {
			t.Fatalf("sourced rule changed before fixture cleanup: %+v", rule)
		}
	}
	conn, err := netlink.Dial(unix.NETLINK_ROUTE, netlink.Options{Timeout: daemonPrompt})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Delete the main exceptions before the refusals, never opening a gap.
	for _, priority := range []uint32{5401, 5404} {
		for _, rule := range owned {
			if rule.Priority != priority {
				continue
			}
			body := make([]byte, unix.SizeofRtMsg)
			body[0], body[1] = unix.AF_INET6, uint8(destination.Bits())
			if rule.From.IsValid() {
				body[2] = uint8(rule.From.Bits())
			}
			if priority == 5401 {
				body[7] = unix.FR_ACT_TO_TBL
			} else {
				body[7] = unix.FR_ACT_UNREACHABLE
			}
			body = netlink.PutAttrU32(body, unix.FRA_PRIORITY, priority)
			if priority == 5401 {
				body = netlink.PutAttrU32(body, unix.FRA_TABLE, unix.RT_TABLE_MAIN)
				body = netlink.PutAttrU32(body, unix.FRA_SUPPRESS_PREFIXLEN, uint32(destination.Bits()-1))
			}
			body = netlink.PutAttr(body, unix.FRA_PROTOCOL, []byte{kernel.DefaultProtocol})
			body = netlink.PutAttr(body, unix.FRA_DST, netlink.AddressBytes(destination.Addr()))
			if rule.From.IsValid() {
				body = netlink.PutAttr(body, unix.FRA_SRC, netlink.AddressBytes(rule.From.Addr()))
			} else {
				body = netlink.PutAttrString(body, unix.FRA_IIFNAME, "lo")
			}
			if _, err := conn.Execute(unix.RTM_DELRULE, unix.NLM_F_REQUEST|unix.NLM_F_ACK, body); err != nil {
				t.Fatalf("delete sourced fixture rule %+v: %v", rule, err)
			}
		}
	}
	current, err = kernel.DumpRules()
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range owned {
		if slices.Contains(current, rule) {
			t.Errorf("sourced fixture rule still present after cleanup: %+v", rule)
		}
	}
}

// clearSourcedFilterFixture deletes the table nftables.Table once it holds the
// sourced forward refusal alone and as internal/kernel writes it for
// destination and source: the table with no flags, so not dormant, its two
// base chains at their hooks, types and priority, the check they go to, and
// each chain's lines in their order by what each does, the check's bound sets
// among them. A clean stop keeps the filter beside the refusals it guards, as
// the routing page's sourced routing section gives, so a filter that would
// pass a protected packet it was written to drop fails the fixture before the
// delete could hide it.
func clearSourcedFilterFixture(t *testing.T, destination, source netip.Prefix) {
	t.Helper()
	nft, err := nftables.Dial()
	if err != nil {
		t.Fatal(err)
	}
	defer nft.Close()
	// a dormant table keeps every chain, line and set as written and enforces none of them
	tables, err := nftables.Tables(nft, nftables.Table)
	if err != nil {
		t.Fatal(err)
	}
	flags, held := tables[unix.NFPROTO_INET]
	if !held {
		t.Fatalf("the down restart's stop left no table %s, where it keeps the sourced filter", nftables.Table)
	}
	if fault := nftables.FlagFault(nftables.Table, flags); fault != "" {
		t.Fatalf("the down restart's stop left the sourced filter otherwise than written: %s", fault)
	}
	// internal/kernel's fallbackPriority, the last place before a base chain's policy
	const priority = 2147483646
	check := "sourcedcheck"
	chains := []nftables.Chain{
		{Table: nftables.Table, Name: "sourced", Type: "filter", Hook: unix.NF_INET_FORWARD, Priority: priority},
		{Table: nftables.Table, Name: check, Hook: nftables.NoHook},
		{Table: nftables.Table, Name: "sourcedoutput", Type: "filter", Hook: unix.NF_INET_LOCAL_OUT, Priority: priority},
	}
	dumped, err := nft.Dump(nftables.Command(unix.NFT_MSG_GETCHAIN), nftables.PutNfgenmsg(nil, unix.NFPROTO_INET))
	if err != nil {
		t.Fatalf("dump the chains: %v", err)
	}
	var names []string
	for _, reply := range dumped {
		if table, name, _, _, _ := nftables.DecodeChain(reply); table == nftables.Table {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	if want := []string{"sourced", check, "sourcedoutput"}; !slices.Equal(names, want) {
		t.Fatalf("the down restart's stop left the chains %q in the table %s, want the sourced filter's %q alone", names, nftables.Table, want)
	}
	for _, reply := range dumped {
		for _, chain := range chains {
			if fault, _ := chain.Fault(reply); fault != "" {
				t.Fatalf("the down restart's stop left the sourced filter otherwise than written: %s", fault)
			}
		}
	}
	if held := readTable(t, nft); len(held.sets) != 0 || len(held.objects) != 0 {
		t.Fatalf("the down restart's stop left the sets %q and the objects %q beside the sourced filter in the table %s", held.sets, held.objects, nftables.Table)
	}
	jump := nftables.Goto(check)
	pair := func(from, to netip.Prefix) nftables.Line {
		return nftables.Line{
			Spec:        fmt.Sprintf("ip6 saddr %s ip6 daddr %s goto %s", from, to, check),
			Expressions: slices.Concat(nftables.NFProto(unix.NFPROTO_IPV6), nftables.SourcePrefix(from), nftables.DestinationPrefix(to), [][]byte{jump}),
		}
	}
	oif := func(name string) nftables.Line {
		return nftables.Line{
			Spec:        fmt.Sprintf("oifname %s accept", name),
			Expressions: append(nftables.MetaCompare(unix.NFT_META_OIFNAME, unix.NFT_CMP_EQ, name), nftables.Verdict(nftables.Accept)),
		}
	}
	lines := map[string][]nftables.Line{
		"sourced": {pair(source, destination), pair(destination, source)},
		check:     {oif(daemonTUN), oif(kernel.Loopback), sourcedDirectLine(nft), {Spec: "counter drop", Expressions: nftables.CountedDrop()}},
		"sourcedoutput": {{
			Spec: fmt.Sprintf("ip6 daddr %s meta mark != %#08x goto %s", destination, schema.UnderlayMark, check),
			Expressions: slices.Concat(nftables.NFProto(unix.NFPROTO_IPV6), nftables.DestinationPrefix(destination),
				nftables.MetaCompareValue(unix.NFT_META_MARK, unix.NFT_CMP_NEQ, binary.NativeEndian.AppendUint32(nil, schema.UnderlayMark)),
				[][]byte{jump}),
		}},
	}
	rules, err := nftables.TableRules(nft, unix.NFPROTO_INET, nftables.Table)
	if err != nil {
		t.Fatal(err)
	}
	for _, chain := range chains {
		if fault, err := nftables.ChainFault(chain.Name, lines[chain.Name], rules); fault != "" || err != nil {
			t.Fatalf("the down restart's stop left the sourced filter otherwise than written: %s (%v)", fault, err)
		}
	}
	if err := nft.Batch([]nftables.Request{nftables.DeleteTable(unix.NFPROTO_INET, nftables.Table)}); err != nil {
		t.Fatalf("delete the table %s: %v", nftables.Table, err)
	}
}

// sourcedDirectLine is the check's line that passes a packet whose route's
// next hop is its own destination, which only a route with no router gives. It
// compares the two a byte at a time through a set bound to the line for each
// byte, which holds a key for each value of that byte in both halves.
func sourcedDirectLine(nft *nftables.Conn) nftables.Line {
	// the next hop's register word, and the offset of an IPv6 header's destination
	const nexthop, destinationOffset = 4, 24
	var sets []nftables.Set
	var keys [][]nftables.Interval
	expressions := [][]byte{nftables.RouteNextHop6(nftables.Word(nexthop))}
	for at := 15; at >= 0; at-- {
		word, in := uint32(at/4), at%4
		if in == 3 {
			expressions = append(expressions,
				nftables.NetworkLoadInto(nftables.Word(0), destinationOffset+4*word, 4),
				nftables.BitwiseInto(nftables.Word(nexthop+word), nftables.Word(1), []byte{0xff, 0xff, 0xff, 0xff}))
		}
		mask := make([]byte, 8)
		mask[in], mask[4+in] = 0xff, 0xff
		set := nftables.Anonymous(nftables.Table, uint32(16-at), nftables.TypeInteger, 8, 0)
		var written []nftables.Interval
		for b := range 256 {
			key := make([]byte, 8)
			key[in], key[4+in] = byte(b), byte(b)
			written = append(written, nftables.Key(key))
		}
		sets, keys = append(sets, set), append(keys, written)
		expressions = append(expressions,
			nftables.BitwiseInto(nftables.Word(0), nftables.Word(2), mask),
			nftables.LookupFrom(set, nftables.Word(2), false))
	}
	expressions = append(expressions, nftables.Expression("counter", nil), nftables.Verdict(nftables.Accept))
	return nftables.Line{Spec: "ip6 daddr == rt ip6 nexthop counter accept", Expressions: expressions, Then: func(held nftables.Installed) (string, error) {
		names := nftables.LookupSets(held.Expressions)
		if len(names) != len(sets) {
			return fmt.Sprintf("the direct line looks up %v, where %d sets were written", names, len(sets)), nil
		}
		for i, name := range names {
			if slices.Contains(names[:i], name) {
				return fmt.Sprintf("the direct line looks up %s twice", name), nil
			}
			set := sets[i]
			set.Name = name
			if fault, err := set.ElementFault(nft, unix.NFPROTO_INET, keys[i]); fault != "" || err != nil {
				return fault, err
			}
		}
		return "", nil
	}}
}
