// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package main

import (
	"encoding/binary"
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
	// heldHost is the address a node of the signed document holds in each family, inside the signed overlay and outside
	// daemonOverlay, and heldCover the route of main's longer than /0 covering it by the uplink
	heldHost  = map[int]netip.Addr{4: netip.MustParseAddr("203.0.112.9"), 6: netip.MustParseAddr("3fff:a:f000::9")}
	heldCover = map[int]netip.Prefix{4: netip.MustParsePrefix("203.0.112.0/24"), 6: netip.MustParsePrefix("3fff:a:f000::/40")}
)

// heldSample is one lookup of a held address: its family, from the uplink's address or from none, and where it ended
type heldSample struct {
	family  int
	sourced bool
	answer  string
}

// heldAnswer names where a lookup of a held address from source ends: refused by the hold's unreachable route (Fh) or by an
// unreachable rule (Fn), out of the uplink by main's route, or anything else as it reads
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
	}
	return fmt.Sprintf("%+v", route)
}

// heldAnswers is each family's lookup of its held address with no source and from the uplink's address
func heldAnswers() []heldSample {
	var out []heldSample
	for _, family := range []int{4, 6} {
		for _, sourced := range []bool{false, true} {
			var source netip.Addr
			if sourced {
				source = heldUplinkAddress[family].Addr()
			}
			out = append(out, heldSample{family: family, sourced: sourced, answer: heldAnswer(source, heldHost[family])})
		}
	}
	return out
}

func (s heldSample) String() string {
	from := "none"
	if s.sourced {
		from = heldUplinkAddress[s.family].Addr().String()
	}
	return fmt.Sprintf("ipv%d %s from %s: %s", s.family, heldHost[s.family], from, s.answer)
}

// heldRuleEvent is a rule write of the reconciler's protocol the kernel reported: added or deleted, its family, priority
// and destination
type heldRuleEvent struct {
	added    bool
	family   int
	priority uint32
	to       netip.Prefix
}

func (e heldRuleEvent) String() string {
	kind := "add"
	if !e.added {
		kind = "delete"
	}
	return fmt.Sprintf("%s ipv%d %d to %s", kind, e.family, e.priority, e.to)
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
				}
			}
			if ours {
				out = append(out, event)
			}
		}
	}
}

// heldStands reports whether rules hold the pair of each held address: the unreachable rule at 5398 and the lookup of the mesh's
// table at 5397, each to the address alone
func heldStands(rules []kernel.DumpedRule) bool {
	for _, family := range []int{4, 6} {
		key := netip.PrefixFrom(heldHost[family], heldHost[family].BitLen())
		for _, priority := range []uint32{5397, 5398} {
			if !slices.ContainsFunc(rules, func(rule kernel.DumpedRule) bool {
				return rule.Protocol == kernel.DefaultProtocol && rule.Priority == priority && rule.To == key
			}) {
				return false
			}
		}
	}
	return true
}

// A daemon whose signed document allocates a host address its local overlay leaves out holds that address, and a daemon
// started again over the same files rebuilds the hold from the document and hands it to its reconciler before the
// reconciler's first pass. The namespace's main routes the address by the uplink through a route longer than /0, which a
// lookup with no source and one from the uplink's address meet before any daemon runs. With the first daemon running both
// are refused. It stops, which leaves the down set, and the lookups go as the stopped node leaves them. The second daemon
// starts while a subscription records each rule write of the reconciler's protocol as the kernel reports it and a sampler
// looks both addresses up without pause: the unreachable rule at 5398 and the lookup at 5397 of each held address come in
// ahead of the first delete of a rule of the down set, the release's commit point, and ahead of 5410's lookup of main, the
// unreachable rule ahead of the lookup, no rule of the pair is deleted, and once a family's lookups are refused no later
// sample of it goes by main. Once the start's release has ended every lookup is refused. Each lookup and each rule write
// is logged as `held <state>: ...` for a script to read.
func TestDaemonRestartedHoldsASignedHostAheadOfItsFirstPass(t *testing.T) {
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
	err = errors.Join(conn.AddAddresses(heldUplink, heldUplinkAddress[4], heldUplinkAddress[6]), netnstest.BringUp(heldUplink),
		far.Do(func() error { return netnstest.BringUp(heldUplinkFar) }))
	if err == nil {
		var link *net.Interface
		if link, err = net.InterfaceByName(heldUplink); err == nil {
			err = errors.Join(conn.RouteVia(link.Index, heldCover[4], heldGateway[4]), conn.RouteVia(link.Index, heldCover[6], heldGateway[6]))
		}
	}
	conn.Close()
	if err != nil {
		t.Fatalf("give the namespace its uplink and main's routes: %v", err)
	}
	for _, sample := range heldAnswers() {
		t.Logf("held before ranet3: %s", sample)
		if want := "main " + heldCover[sample.family].String(); sample.answer != want {
			t.Fatalf("before ranet3 %s, want %s, so the row shows nothing", sample, want)
		}
	}

	f := writeDaemon(t, "")
	key := f.document.Nodes[0].Key
	f.document.Overlay = []string{"203.0.112.0/23", "3fff:a::/32"}
	f.document.Nodes = append(f.document.Nodes, trustdoc.Node{Name: "example/held", Key: key, Endpoints: []trustdoc.Endpoint{},
		Addresses: []trustdoc.HostAddress{{Address: heldHost[4].String()}, {Address: heldHost[6].String()}}})
	signDaemonTrust(t, filepath.Join(filepath.Dir(f.opts.configPath), "trust.cose"), f.signer, f.document)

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
		return heldStands(dumped) && !slices.ContainsFunc(dumped, func(rule kernel.DumpedRule) bool {
			return rule.Protocol == kernel.DefaultProtocol && (rule.Priority == 32764 || rule.Priority == 32765)
		})
	}
	waitTill(t, "the first daemon's hold of the signed host addresses", func() bool { return recorded(&bus, "daemon.started") != 0 && released() })
	for _, sample := range heldAnswers() {
		t.Logf("held running: %s", sample)
		if sample.answer != "Fh" && sample.answer != "Fn" {
			t.Errorf("the running daemon leaves %s", sample)
		}
	}
	signalSelf(t, syscall.SIGTERM)
	if got := exited(t, code); got != 0 {
		t.Fatalf("the first daemon exited %d after SIGTERM", got)
	}
	running = false
	stopped := heldAnswers()
	for _, sample := range stopped {
		t.Logf("held stopped: %s", sample)
	}

	watch, err := netlink.Subscribe("held-restart", unix.NETLINK_ROUTE, uint32(unix.RTMGRP_IPV4_RULE|1<<(unix.RTNLGRP_IPV6_RULE-1)), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer watch.Close()
	var (
		samples []heldSample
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
			round := heldAnswers()
			mu.Lock()
			samples = append(samples, round...)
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
		t.Logf("held restart write %d: %s", i+1, e)
	}
	if commit < 0 {
		t.Error("the restarted daemon deleted no rule of the down set, so its release never passed its commit point")
	}
	for _, family := range []int{4, 6} {
		key := netip.PrefixFrom(heldHost[family], heldHost[family].BitLen())
		unreachable := firstAt(func(e heldRuleEvent) bool { return e.added && e.priority == 5398 && e.to == key })
		lookup := firstAt(func(e heldRuleEvent) bool { return e.added && e.priority == 5397 && e.to == key })
		main := firstAt(func(e heldRuleEvent) bool { return e.added && e.family == family && e.priority == 5410 })
		t.Logf("held restart ipv%d: 5398 at write %d, 5397 at write %d, 5410 at write %d, the commit point at write %d", family, unreachable+1, lookup+1, main+1, commit+1)
		switch {
		case unreachable < 0 || lookup < 0:
			t.Errorf("ipv%d: the restarted daemon never wrote the pair of %s", family, heldHost[family])
		case unreachable > lookup:
			t.Errorf("ipv%d: 5397 came in at write %d ahead of 5398 at write %d", family, lookup+1, unreachable+1)
		case commit >= 0 && lookup > commit:
			t.Errorf("ipv%d: the pair stood at write %d, past the release's commit point at write %d", family, lookup+1, commit+1)
		case main >= 0 && lookup > main:
			t.Errorf("ipv%d: the pair stood at write %d, past 5410's lookup of main at write %d", family, lookup+1, main+1)
		}
		if slices.ContainsFunc(writes, func(e heldRuleEvent) bool {
			return !e.added && e.to == key && (e.priority == 5397 || e.priority == 5398)
		}) {
			t.Errorf("ipv%d: the restarted daemon deleted a rule of the pair of %s", family, heldHost[family])
		}
	}
	for _, family := range []int{4, 6} {
		for _, sourced := range []bool{false, true} {
			var answers []string
			for _, sample := range samples {
				if sample.family == family && sample.sourced == sourced {
					answers = append(answers, sample.answer)
				}
			}
			refused := slices.IndexFunc(answers, func(answer string) bool { return answer == "Fh" || answer == "Fn" })
			byMain := 0
			for _, answer := range answers {
				if strings.HasPrefix(answer, "main ") {
					byMain++
				}
			}
			label := heldSample{family: family, sourced: sourced}
			t.Logf("held restart samples %s: %d lookups, %d by main, the first refusal at lookup %d", strings.TrimSuffix(label.String(), ": "), len(answers), byMain, refused+1)
			if refused < 0 {
				t.Errorf("%s: no sample of the restart was refused", label)
				continue
			}
			for i, answer := range answers[refused:] {
				if answer != "Fh" && answer != "Fn" {
					t.Errorf("%s: lookup %d of the restart ended %s after the first refusal at lookup %d", label, refused+i+1, answer, refused+1)
					break
				}
			}
		}
	}
	for _, sample := range heldAnswers() {
		t.Logf("held restarted: %s", sample)
		if sample.answer != "Fh" && sample.answer != "Fn" {
			t.Errorf("the restarted daemon leaves %s", sample)
		}
	}
	signalSelf(t, syscall.SIGTERM)
	if got := exited(t, code); got != 0 {
		t.Errorf("the restarted daemon exited %d after SIGTERM", got)
	}
	running = false
}
