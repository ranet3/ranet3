// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/client"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// heldUplink is the uplink the held-address daemon row gives the namespace, its far end in a namespace of its own, and
// heldUplinkAddress its address in each family, whose network holds the gateway of the routes of main's the row writes
const (
	heldUplink    = "hup0"
	heldUplinkFar = "hupfar0"
)

var (
	heldUplinkAddress = map[int]netip.Prefix{4: netip.MustParsePrefix("198.51.100.10/24"), 6: netip.MustParsePrefix("2001:db8:5::10/64")}
	heldGateway       = map[int]netip.Addr{4: netip.MustParseAddr("198.51.100.1"), 6: netip.MustParseAddr("2001:db8:5::1")}
	heldDefault       = map[int]netip.Prefix{4: netip.MustParsePrefix("0.0.0.0/0"), 6: netip.MustParsePrefix("::/0")}
	// heldHost is the address a node of the signed document holds in each family, inside the signed overlay and outside
	// daemonOverlay, and heldCover the route of main's longer than /0 covering it by the uplink
	heldHost  = map[int]netip.Addr{4: netip.MustParseAddr("203.0.112.9"), 6: netip.MustParseAddr("3fff:a:f000::9")}
	heldCover = map[int]netip.Prefix{4: netip.MustParsePrefix("203.0.112.0/24"), 6: netip.MustParsePrefix("3fff:a:f000::/40")}
	// heldSource is the source prefix of the peer's source-specific routes, heldSourceHost the address of it the namespace
	// holds on the uplink, and heldSibling an address outside heldCover the peer routes from heldSource as well, which no
	// hold covers
	heldSource     = netip.MustParsePrefix("fd5e:db8:20:1::/64")
	heldSourceHost = netip.MustParsePrefix("fd5e:db8:20:1::1/64")
	heldSibling    = netip.MustParseAddr("3fff:a:f100::7")
)

// heldPeerPort is the port the peer of the sourced cell listens on, and heldPeerTUN its tun in the far namespace
const (
	heldPeerPort = 20005
	heldPeerTUN  = "hpeer0"
)

// heldCell is one configuration of the daemon restart row: the caps of the node's file, whether main routes each held
// address by the uplink through heldCover, whether main holds a default by the uplink, and whether a peer the daemon dials
// announces a source-specific route at the held IPv6 address
type heldCell struct {
	name            string
	caps            string
	cover, defaults bool
	sourced         bool
}

// exits reports a cell under cap.exit, mode 2 or 3, where 5405 looks main up for the host's own lookup from the uplink's
// address
func (c heldCell) exits() bool { return strings.Contains(c.caps, "exit:") }

// heldLookup is one lookup of a held address: its family, its source, invalid for none, and its destination
type heldLookup struct {
	family   int
	from, to netip.Addr
}

func (l heldLookup) String() string {
	from := "none"
	if l.from.IsValid() {
		from = l.from.String()
	}
	return fmt.Sprintf("ipv%d %s from %s", l.family, l.to, from)
}

// heldLookups is the cell's lookups of each held address: with no source and from the uplink's address in each family, and
// in the sourced cell from heldSourceHost too
func heldLookups(cell heldCell) []heldLookup {
	var out []heldLookup
	for _, family := range []int{4, 6} {
		out = append(out, heldLookup{family: family, to: heldHost[family]},
			heldLookup{family: family, from: heldUplinkAddress[family].Addr(), to: heldHost[family]})
	}
	if cell.sourced {
		out = append(out, heldLookup{family: 6, from: heldSourceHost.Addr(), to: heldHost[6]})
	}
	return out
}

// heldSample is one lookup and where it ended
type heldSample struct {
	heldLookup
	answer string
}

func (s heldSample) String() string { return fmt.Sprintf("%s: %s", s.heldLookup, s.answer) }

// heldAnswer names where a lookup from source to destination ends: refused by the hold's unreachable route (Fh) or by an
// unreachable rule or the lack of any route (Fn), out of the uplink by main's route, into the mesh by the tun, or anything
// else as it reads
func heldAnswer(source, destination netip.Addr) string {
	route, err := kernel.RouteGet(source, destination, "")
	switch {
	case errors.Is(err, unix.EHOSTUNREACH):
		return "Fh"
	case errors.Is(err, unix.ENETUNREACH):
		return "Fn"
	case err != nil:
		return "error " + err.Error()
	case route.Type == "unreachable":
		return "Fh"
	case len(route.NextHops) == 1 && route.NextHops[0].Device == heldUplink && route.Table == unix.RT_TABLE_MAIN:
		return "main " + route.Prefix.String()
	case len(route.NextHops) == 1 && route.NextHops[0].Device == daemonTUN:
		answer := "mesh " + route.Prefix.String()
		if route.Source.IsValid() {
			answer += " from " + route.Source.String()
		}
		return answer
	}
	return fmt.Sprintf("%+v", route)
}

// heldAnswers is each of lookups as it ends now
func heldAnswers(lookups []heldLookup) []heldSample {
	out := make([]heldSample, 0, len(lookups))
	for _, lookup := range lookups {
		out = append(out, heldSample{heldLookup: lookup, answer: heldAnswer(lookup.from, lookup.to)})
	}
	return out
}

// heldRefused reports an answer of the hold: its route, or the unreachable rule standing while the route does not answer
func heldRefused(answer string) bool { return answer == "Fh" || answer == "Fn" }

// heldEnds reports whether answer is where lookup ends in cell once the hold stands: refused, by the hold's route itself where
// no route of the host's competes or where the lookup comes from the source of the peer's held route, whose key the hold's
// route holds, and in the sourced cell by 5398 for an IPv6 lookup from any other source, which the mesh's table leaves
// unanswered while it holds the hold's route with no source (heldDuring).
func heldEnds(cell heldCell, lookup heldLookup, answer string) bool {
	switch {
	case !cell.cover && !cell.defaults || lookup.from == heldSourceHost.Addr():
		return answer == "Fh"
	case cell.sourced && lookup.family == 6:
		return answer == "Fn"
	}
	return heldRefused(answer)
}

// heldMeshRoute is a route of the mesh's table as a dump reads it: its type, destination and source
type heldMeshRoute struct {
	kind        uint8
	destination netip.Prefix
	source      netip.Prefix
}

func (r heldMeshRoute) String() string {
	from := "none"
	if r.source.IsValid() {
		from = r.source.String()
	}
	return fmt.Sprintf("type %d to %s from %s", r.kind, r.destination, from)
}

// heldMeshRoutes dumps the routes the mesh's table holds at address's host prefix
func heldMeshRoutes(t *testing.T, address netip.Addr) []heldMeshRoute {
	t.Helper()
	conn, err := netlink.Dial(unix.NETLINK_ROUTE, netlink.Options{Strict: true})
	if err != nil {
		t.Fatalf("dial rtnetlink: %v", err)
	}
	defer func() { _ = conn.Close() }()
	body := make([]byte, unix.SizeofRtMsg)
	body[0] = unix.AF_INET6
	if address.Is4() {
		body[0] = unix.AF_INET
	}
	replies, err := conn.Execute(unix.RTM_GETROUTE, unix.NLM_F_DUMP, netlink.PutAttrU32(body, unix.RTA_TABLE, kernel.DefaultTable))
	if err != nil {
		t.Fatalf("dump the mesh's table: %v", err)
	}
	host := netip.PrefixFrom(address, address.BitLen())
	var out []heldMeshRoute
	for _, message := range replies {
		// struct rtmsg: family, dst_len, src_len, tos, table, protocol, scope, type, then four bytes of flags
		if message.Kind != unix.RTM_NEWROUTE || len(message.Data) < unix.SizeofRtMsg {
			continue
		}
		route, table := heldMeshRoute{kind: message.Data[7]}, uint32(message.Data[4])
		for kind, value := range message.Attributes(unix.SizeofRtMsg) {
			switch kind {
			case unix.RTA_TABLE:
				if len(value) == 4 {
					table = binary.NativeEndian.Uint32(value)
				}
			case unix.RTA_DST:
				if read, ok := netip.AddrFromSlice(value); ok {
					route.destination = netip.PrefixFrom(read, int(message.Data[1]))
				}
			case unix.RTA_SRC:
				if read, ok := netip.AddrFromSlice(value); ok {
					route.source = netip.PrefixFrom(read, int(message.Data[2]))
				}
			}
		}
		if table == kernel.DefaultTable && route.destination == host {
			out = append(out, route)
		}
	}
	return out
}

// heldDuring is each of lookups as it ends now. In the sourced cell it dumps the mesh's table at the held IPv6 address right
// before the lookups and right after them, and fails the test unless both dumps hold the hold's unreachable route with no
// source beside the hold's unreachable route from heldSource, so an IPv6 lookup from another source that 5398 refuses is one
// the mesh's table left unanswered while the hold's route with no source stood in it.
func heldDuring(t *testing.T, cell heldCell, state string, lookups []heldLookup) []heldSample {
	t.Helper()
	if !cell.sourced {
		return heldAnswers(lookups)
	}
	host := netip.PrefixFrom(heldHost[6], 128)
	before := heldMeshRoutes(t, heldHost[6])
	samples := heldAnswers(lookups)
	after := heldMeshRoutes(t, heldHost[6])
	for _, dump := range [][]heldMeshRoute{before, after} {
		t.Logf("held %s %s mesh table at %s: %v", cell.name, state, host, dump)
		for _, want := range []heldMeshRoute{{kind: unix.RTN_UNREACHABLE, destination: host}, {kind: unix.RTN_UNREACHABLE, destination: host, source: heldSource}} {
			if !slices.Contains(dump, want) {
				t.Errorf("the %s daemon's mesh table holds %v at %s, without %v", state, dump, host, want)
			}
		}
	}
	return samples
}

// heldRuleEvent is a rule write of the reconciler's protocol the kernel reported: added or deleted, its family, priority,
// source and destination
type heldRuleEvent struct {
	added    bool
	family   int
	priority uint32
	from, to netip.Prefix
}

func (e heldRuleEvent) String() string {
	kind := "add"
	if !e.added {
		kind = "delete"
	}
	out := fmt.Sprintf("%s ipv%d %d", kind, e.family, e.priority)
	if e.from.IsValid() {
		out += " from " + e.from.String()
	}
	if e.to.IsValid() {
		out += " to " + e.to.String()
	}
	return out
}

// heldRuleEvents drains watch, a subscription to both families' rule groups, of the rule writes of kernel.DefaultProtocol it
// holds, in the order the kernel reported them
func heldRuleEvents(t *testing.T, watch *os.File) []heldRuleEvent {
	t.Helper()
	var out []heldRuleEvent
	var buf [64 << 10]byte
	for {
		n, _, err := unix.Recvfrom(int(watch.Fd()), buf[:], unix.MSG_DONTWAIT)
		if errors.Is(err, unix.EAGAIN) {
			return out
		}
		if err != nil {
			t.Fatalf("read the rule events: %v", err)
		}
		messages, err := netlink.ParseMessages(buf[:n])
		if err != nil {
			t.Fatal(err)
		}
		for _, message := range messages {
			// struct fib_rule_hdr: family, dst_len, src_len, tos, table, two reserved bytes, action, flags
			if (message.Kind != unix.RTM_NEWRULE && message.Kind != unix.RTM_DELRULE) || len(message.Data) < 12 {
				continue
			}
			event := heldRuleEvent{added: message.Kind == unix.RTM_NEWRULE, family: 4}
			if message.Data[0] == unix.AF_INET6 {
				event.family = 6
			}
			ours := false
			for kind, value := range message.Attributes(12) {
				switch {
				case kind == unix.FRA_PRIORITY && len(value) == 4:
					event.priority = binary.NativeEndian.Uint32(value)
				case kind == unix.FRA_PROTOCOL && len(value) == 1:
					ours = value[0] == kernel.DefaultProtocol
				case kind == unix.FRA_DST:
					if address, ok := netip.AddrFromSlice(value); ok {
						event.to = netip.PrefixFrom(address, int(message.Data[1]))
					}
				case kind == unix.FRA_SRC:
					if address, ok := netip.AddrFromSlice(value); ok {
						event.from = netip.PrefixFrom(address, int(message.Data[2]))
					}
				}
			}
			if ours {
				out = append(out, event)
			}
		}
	}
}

// heldStands reports whether rules hold, for each held address, each rule of priorities to the address alone: the lookup of
// the mesh's table at 5397 and the unreachable rule at 5398 of its pair
func heldStands(rules []kernel.DumpedRule, priorities ...uint32) bool {
	for _, family := range []int{4, 6} {
		key := netip.PrefixFrom(heldHost[family], heldHost[family].BitLen())
		for _, priority := range priorities {
			if !slices.ContainsFunc(rules, func(rule kernel.DumpedRule) bool {
				return rule.Protocol == kernel.DefaultProtocol && rule.Priority == priority && rule.To == key
			}) {
				return false
			}
		}
	}
	return true
}

// heldUplinkSource reports whether rules hold 5405's lookup of main from the uplink's address in family
func heldUplinkSource(rules []kernel.DumpedRule, family int) bool {
	from := netip.PrefixFrom(heldUplinkAddress[family].Addr(), heldUplinkAddress[family].Addr().BitLen())
	return slices.ContainsFunc(rules, func(rule kernel.DumpedRule) bool {
		return rule.Protocol == kernel.DefaultProtocol && rule.Priority == 5405 && rule.From == from
	})
}

// startHeldPeer runs, in the far namespace, the peer f's node dials: its endpoint on the far end of the uplink, its key a new
// one, its local overlay the signed one, so it holds no signed host address, announcing heldHost's IPv6 host prefix and
// heldSibling's from heldSource. document is the signed document f's node is to read, which it signs with the peer's
// endpoint and key in it. The peer stops when the test ends.
func startHeldPeer(t *testing.T, f *daemonFiles, far *netnstest.Thread, document trustdoc.Document) {
	t.Helper()
	if err := f.peer.Close(); err != nil {
		t.Fatal(err)
	}
	netnstest.OutsideAutomaticRange(t, heldPeerPort)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(f.opts.configPath)
	keyPath := filepath.Join(dir, "peer-key.pem")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	peerIP, daemonIP, key := heldGateway[4].String(), heldUplinkAddress[4].Addr().String(), base64.StdEncoding.EncodeToString(der)
	for i := range document.Nodes {
		node := &document.Nodes[i]
		switch node.Name {
		case "example/peer":
			node.Key = &key
			node.Endpoints = slices.Clone(node.Endpoints)
			node.Endpoints[0].Address, node.Endpoints[0].Port = &peerIP, heldPeerPort
		case "example/start":
			node.Endpoints = slices.Clone(node.Endpoints)
			node.Endpoints[0].Address = &daemonIP
		}
	}
	trust := filepath.Join(dir, "trust.cose")
	signDaemonTrust(t, trust, f.signer, document)
	peerConfig := filepath.Join(dir, "peer.yaml")
	body := fmt.Sprintf(`node: example/peer
auth:
  key: %s
  trust: %s
  authority: [%q]
link:
  port: %d
  tun: %s
  endpoints:
    - serial: "0"
      family: ip4
  listen: true
overlay: [%s]
cap:
  babel:
    hello: 200ms
    update: 400ms
  route:
    announce:
      - prefix: %s
        from: %s
      - prefix: %s
        from: %s
`, keyPath, trust, f.authority, heldPeerPort, heldPeerTUN, strings.Join(document.Overlay, ", "),
		netip.PrefixFrom(heldHost[6], 128), heldSource, netip.PrefixFrom(heldSibling, 128), heldSource)
	if err := os.WriteFile(peerConfig, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(peerConfig)
	if err != nil {
		t.Fatalf("the peer's node file is refused: %v", err)
	}
	var peer *client.Client
	if err := far.Do(func() error {
		conn, err := netnstest.OpenNetlink()
		if err != nil {
			return err
		}
		defer conn.Close()
		if err := conn.AddAddresses(heldUplinkFar, netip.PrefixFrom(heldGateway[4], heldUplinkAddress[4].Bits())); err != nil {
			return err
		}
		peer, err = client.New(cfg, t.TempDir(), events.New())
		return err
	}); err != nil {
		t.Fatalf("build the peer: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- far.Do(func() error { peer.Run(ctx); return nil }) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("the peer failed: %v", err)
			}
		case <-time.After(daemonSettle):
			t.Error("the peer did not stop")
		}
	})
}

// heldLearned reports whether f's daemon's speaker has selected the peer's source-specific route at heldHost's IPv6 host
// prefix, its next hop the peer, while the peer's route to heldSibling from heldSource reaches the tun
func heldLearned(f *daemonFiles) (bool, []control.Route) {
	routes, err := control.Dial(f.opts.controlPath).Routes()
	if err != nil {
		return false, nil
	}
	held, sibling := netip.PrefixFrom(heldHost[6], 128), netip.PrefixFrom(heldSibling, 128)
	var keys []control.Route
	for _, route := range routes {
		if route.From == heldSource && (route.Destination == held || route.Destination == sibling) {
			keys = append(keys, route)
		}
	}
	learned := slices.ContainsFunc(keys, func(route control.Route) bool {
		return route.Destination == held && route.Candidates > 0 && route.Via != ""
	}) && heldAnswer(heldSourceHost.Addr(), heldSibling) == "mesh "+sibling.String()+" from "+heldSource.String()
	return learned, keys
}

// A daemon whose signed document allocates a host address its local overlay leaves out holds that address, and a daemon
// started again over the same files rebuilds the hold from the document and hands it to its reconciler before the
// reconciler's first pass, in each of cell's configurations. Before any daemon runs, each lookup ends as the namespace's own
// routes leave it. With the first daemon running each is refused by the hold. It stops, which leaves the down set, and each
// lookup ends as it did before any daemon ran: while ranet3 is stopped, held addresses follow the host's own routes until
// the next start's release. The second daemon starts while a subscription records each rule write of the reconciler's
// protocol as the kernel reports it and a sampler runs every lookup without pause: the unreachable rule at 5398 and the
// lookup at 5397 of each held address come in ahead of the first delete of a rule of the down set, the release's commit
// point, ahead of 5410's lookup of main and, under cap.exit, ahead of 5405's lookup of main from the uplink's address, the
// unreachable rule ahead of the lookup, no rule of the pair is deleted, each sample before a lookup's first refusal ends as
// the stopped node's did, and every sample after it is refused. Once the start's release has ended, every lookup is refused
// as heldEnds gives. In the sourced cell the daemon's speaker selects the peer's source-specific route at the held IPv6 address
// while the lookup from its source ends at the hold and the peer's route to heldSibling from the same source reaches the
// tun, before the stop and after the restart. Each lookup and
// each rule write is logged as `held <cell> <state>: ...` for a script to read.
func heldRestart(t *testing.T, cell heldCell) {
	claimNamespace(t)
	far := netnstest.StartThread(t)
	conn, err := netnstest.OpenNetlink()
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.AddVeth(heldUplink, heldUplinkFar, 0, far.Path); err != nil {
		conn.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := netnstest.DelLink(heldUplink); err != nil {
			t.Errorf("remove the uplink: %v", err)
		}
	})
	if err := os.WriteFile("/proc/sys/net/ipv6/conf/"+heldUplink+"/accept_dad", []byte("0\n"), 0o644); err != nil {
		conn.Close()
		t.Fatal(err)
	}
	addresses := []netip.Prefix{heldUplinkAddress[4], heldUplinkAddress[6]}
	if cell.sourced {
		addresses = append(addresses, heldSourceHost)
	}
	err = errors.Join(conn.AddAddresses(heldUplink, addresses...), netnstest.BringUp(heldUplink),
		far.Do(func() error { return netnstest.BringUp(heldUplinkFar) }))
	if err == nil {
		var link *net.Interface
		if link, err = net.InterfaceByName(heldUplink); err == nil {
			for _, family := range []int{4, 6} {
				if cell.cover {
					err = errors.Join(err, conn.RouteVia(link.Index, heldCover[family], heldGateway[family]))
				}
				if cell.defaults {
					err = errors.Join(err, conn.RouteVia(link.Index, heldDefault[family], heldGateway[family]))
				}
			}
		}
	}
	conn.Close()
	if err != nil {
		t.Fatalf("give the namespace its uplink and main's routes: %v", err)
	}
	lookups := heldLookups(cell)
	before := heldAnswers(lookups)
	for _, sample := range before {
		t.Logf("held %s before ranet3: %s", cell.name, sample)
		want := "Fn"
		switch {
		case cell.cover:
			want = "main " + heldCover[sample.family].String()
		case cell.defaults:
			want = "main " + heldDefault[sample.family].String()
		}
		if sample.answer != want {
			t.Fatalf("before ranet3 %s, want %s, so the row shows nothing", sample, want)
		}
	}

	f := writeDaemon(t, cell.caps)
	key := f.document.Nodes[0].Key
	document := f.document
	document.Nodes = slices.Clone(document.Nodes)
	document.Overlay = []string{"203.0.112.0/23", "3fff:a::/32"}
	document.Nodes = append(document.Nodes, trustdoc.Node{Name: "example/held", Key: key, Endpoints: []trustdoc.Endpoint{},
		Addresses: []trustdoc.HostAddress{{Address: heldHost[4].String()}, {Address: heldHost[6].String()}}})
	if cell.sourced {
		startHeldPeer(t, f, far, document)
	} else {
		signDaemonTrust(t, filepath.Join(filepath.Dir(f.opts.configPath), "trust.cose"), f.signer, document)
	}

	var bus atomic.Pointer[events.Bus]
	code := runAsync(f, watched(&bus))
	running := true
	t.Cleanup(func() {
		if running {
			signalSelf(t, syscall.SIGTERM)
			_ = exited(t, code)
		}
	})
	rules := func() []kernel.DumpedRule {
		t.Helper()
		dumped, err := kernel.DumpRules()
		if err != nil {
			t.Fatal(err)
		}
		return dumped
	}
	released := func() bool {
		dumped := rules()
		return heldStands(dumped, 5397) && !slices.ContainsFunc(dumped, func(rule kernel.DumpedRule) bool {
			return rule.Protocol == kernel.DefaultProtocol && (rule.Priority == 32764 || rule.Priority == 32765)
		})
	}
	learned := func(state string) {
		t.Helper()
		if !cell.sourced {
			return
		}
		waitWithin(t, "the "+state+" daemon's routes from the peer", daemonPeerWait, func() bool { ok, _ := heldLearned(f); return ok })
		_, keys := heldLearned(f)
		for _, route := range keys {
			t.Logf("held %s %s route: %s from %s via %q, %d candidates, metric %d", cell.name, state, route.Destination, route.From, route.Via, route.Candidates, route.Metric)
		}
		t.Logf("held %s %s sibling: ipv6 %s from %s: %s", cell.name, state, heldSibling, heldSourceHost.Addr(), heldAnswer(heldSourceHost.Addr(), heldSibling))
	}
	waitTill(t, "the first daemon's hold of the signed host addresses", func() bool { return recorded(&bus, "daemon.started") != 0 && released() })
	if !heldStands(rules(), 5398) {
		t.Error("the running daemon's rules hold no unreachable rule at 5398 for a held address")
	}
	learned("running")
	for _, sample := range heldDuring(t, cell, "running", lookups) {
		t.Logf("held %s running: %s", cell.name, sample)
		if !heldEnds(cell, sample.heldLookup, sample.answer) {
			t.Errorf("the running daemon leaves %s", sample)
		}
	}
	signalSelf(t, syscall.SIGTERM)
	if got := exited(t, code); got != 0 {
		t.Fatalf("the first daemon exited %d after SIGTERM", got)
	}
	running = false
	stopped := heldAnswers(lookups)
	for i, sample := range stopped {
		t.Logf("held %s stopped: %s", cell.name, sample)
		if sample.answer != before[i].answer {
			t.Errorf("the stopped node leaves %s, where the host's own routes end it %s", sample, before[i].answer)
		}
	}

	watch, err := netlink.Subscribe("held-restart", unix.NETLINK_ROUTE, uint32(unix.RTMGRP_IPV4_RULE|1<<(unix.RTNLGRP_IPV6_RULE-1)), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer watch.Close()
	var (
		samples [][]heldSample
		mu      sync.Mutex
		done    = make(chan struct{})
		sampled sync.WaitGroup
	)
	sampled.Go(func() {
		for {
			select {
			case <-done:
				return
			default:
			}
			round := heldAnswers(lookups)
			mu.Lock()
			samples = append(samples, round)
			mu.Unlock()
		}
	})
	bus.Store(nil)
	code = runAsync(f, watched(&bus))
	running = true
	waitTill(t, "the restarted daemon's release with the hold", func() bool { return recorded(&bus, "daemon.started") != 0 && released() })
	time.Sleep(daemonQuiet)
	close(done)
	sampled.Wait()
	writes := heldRuleEvents(t, watch)

	firstAt := func(match func(heldRuleEvent) bool) int {
		return slices.IndexFunc(writes, match)
	}
	commit := firstAt(func(e heldRuleEvent) bool { return !e.added && (e.priority == 32764 || e.priority == 32765) })
	for i, e := range writes {
		t.Logf("held %s restart write %d: %s", cell.name, i+1, e)
	}
	if commit < 0 {
		t.Error("the restarted daemon deleted no rule of the down set, so its release never passed its commit point")
	}
	for _, family := range []int{4, 6} {
		key := netip.PrefixFrom(heldHost[family], heldHost[family].BitLen())
		uplink := netip.PrefixFrom(heldUplinkAddress[family].Addr(), heldUplinkAddress[family].Addr().BitLen())
		unreachable := firstAt(func(e heldRuleEvent) bool { return e.added && e.priority == 5398 && e.to == key })
		lookup := firstAt(func(e heldRuleEvent) bool { return e.added && e.priority == 5397 && e.to == key })
		main := firstAt(func(e heldRuleEvent) bool { return e.added && e.family == family && e.priority == 5410 })
		source := firstAt(func(e heldRuleEvent) bool { return e.added && e.priority == 5405 && e.from == uplink })
		t.Logf("held %s restart ipv%d: 5398 at write %d, 5397 at write %d, 5405 from the uplink at write %d, 5410 at write %d, the commit point at write %d",
			cell.name, family, unreachable+1, lookup+1, source+1, main+1, commit+1)
		switch {
		case unreachable < 0 || lookup < 0:
			t.Errorf("ipv%d: the restarted daemon never wrote the pair of %s", family, heldHost[family])
		case unreachable > lookup:
			t.Errorf("ipv%d: 5397 came in at write %d ahead of 5398 at write %d", family, lookup+1, unreachable+1)
		case commit >= 0 && lookup > commit:
			t.Errorf("ipv%d: the pair stood at write %d, past the release's commit point at write %d", family, lookup+1, commit+1)
		case main >= 0 && lookup > main:
			t.Errorf("ipv%d: the pair stood at write %d, past 5410's lookup of main at write %d", family, lookup+1, main+1)
		case source >= 0 && lookup > source:
			t.Errorf("ipv%d: the pair stood at write %d, past 5405's lookup of main from the uplink's address at write %d", family, lookup+1, source+1)
		}
		if cell.exits() && source < 0 {
			t.Errorf("ipv%d: the restarted daemon wrote no 5405 from %s, so the row does not meet 5405", family, uplink)
		}
		if !cell.exits() && source >= 0 {
			t.Errorf("ipv%d: the restarted daemon in mode off wrote 5405 at write %d", family, source+1)
		}
		if slices.ContainsFunc(writes, func(e heldRuleEvent) bool {
			return !e.added && e.to == key && (e.priority == 5397 || e.priority == 5398)
		}) {
			t.Errorf("ipv%d: the restarted daemon deleted a rule of the pair of %s", family, heldHost[family])
		}
	}
	for i, lookup := range lookups {
		var answers []string
		for _, round := range samples {
			answers = append(answers, round[i].answer)
		}
		refused := slices.IndexFunc(answers, heldRefused)
		t.Logf("held %s restart samples %s: %d lookups, the first refusal at lookup %d, ending %s before it", cell.name, lookup, len(answers), refused+1, stopped[i].answer)
		if refused < 0 {
			t.Errorf("%s: no sample of the restart was refused", lookup)
			continue
		}
		for j, answer := range answers[:refused] {
			if answer != stopped[i].answer {
				t.Errorf("%s: lookup %d of the restart ended %s ahead of the first refusal, where the stopped node ended it %s", lookup, j+1, answer, stopped[i].answer)
				break
			}
		}
		for j, answer := range answers[refused:] {
			if !heldRefused(answer) {
				t.Errorf("%s: lookup %d of the restart ended %s after the first refusal at lookup %d", lookup, refused+j+1, answer, refused+1)
				break
			}
		}
	}
	learned("restarted")
	standing := rules()
	if !heldStands(standing, 5398) {
		t.Error("the restarted daemon's rules hold no unreachable rule at 5398 for a held address")
	}
	for _, family := range []int{4, 6} {
		if got := heldUplinkSource(standing, family); got != cell.exits() {
			t.Errorf("ipv%d: 5405 from the uplink's address stands %v after the restart, want %v", family, got, cell.exits())
		}
	}
	for _, sample := range heldDuring(t, cell, "restarted", lookups) {
		t.Logf("held %s restarted: %s", cell.name, sample)
		if !heldEnds(cell, sample.heldLookup, sample.answer) {
			t.Errorf("the restarted daemon leaves %s", sample)
		}
	}
	signalSelf(t, syscall.SIGTERM)
	if got := exited(t, code); got != 0 {
		t.Errorf("the restarted daemon exited %d after SIGTERM", got)
	}
	running = false
}

// heldBabel is the cap.babel of the sourced cell, whose timers bring the peer's routes in within a second
const heldBabel = `
  babel:
    hello: 200ms
    update: 400ms
`

// TestDaemonRestartedHoldsASignedHostAheadOfItsFirstPass is the row in mode off, main routing each held address through a
// route longer than /0, which 5410 would answer
func TestDaemonRestartedHoldsASignedHostAheadOfItsFirstPass(t *testing.T) {
	heldRestart(t, heldCell{name: "off", cover: true})
}

// TestDaemonRestartedHoldsASignedHostUnderFallbackUplink is the row in mode 2 under fallback uplink, main holding a default by
// the uplink as well, so the start derives 5405 for the uplink's address
func TestDaemonRestartedHoldsASignedHostUnderFallbackUplink(t *testing.T) {
	heldRestart(t, heldCell{name: "2u", caps: "\n  exit:\n    fallback: uplink\n", cover: true, defaults: true})
}

// TestDaemonRestartedHoldsASignedHostUnderFallbackNone is the row in mode 2 under fallback none, with main's default
func TestDaemonRestartedHoldsASignedHostUnderFallbackNone(t *testing.T) {
	heldRestart(t, heldCell{name: "2n", caps: leafCaps, cover: true, defaults: true})
}

// TestDaemonRestartedHoldsASignedHostUnderAVia is the row in mode 3, its path a SID inside the overlay, with main's default
func TestDaemonRestartedHoldsASignedHostUnderAVia(t *testing.T) {
	heldRestart(t, heldCell{name: "3", caps: "\n  exit:\n    via: [3fff:a:5::1]\n", cover: true, defaults: true})
}

// TestDaemonRestartedHoldsASignedHostAlone is the row with no route of the host's to either held address, where only the
// hold's route answers
func TestDaemonRestartedHoldsASignedHostAlone(t *testing.T) {
	heldRestart(t, heldCell{name: "alone"})
}

// TestDaemonRestartedHoldsASignedHostUnderASelectedSourcedRoute is the row in mode off with main's covering route and a peer
// announcing a source-specific route at the held IPv6 address, which the daemon's speaker selects
func TestDaemonRestartedHoldsASignedHostUnderASelectedSourcedRoute(t *testing.T) {
	heldRestart(t, heldCell{name: "sourced", caps: heldBabel, cover: true, sourced: true})
}
