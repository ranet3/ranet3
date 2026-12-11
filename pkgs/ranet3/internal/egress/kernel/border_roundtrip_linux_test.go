// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/nftables"
)

// What nf_tables takes of the antispoof filter's chains and hands back, against a real
// kernel in a namespace this test made and proved empty: every spec of both
// chains in order with its counter at zero, each chain's hook and priority,
// nft's own reading of the
// expressions where nft is installed, no wake from the filter's own writes,
// the chain put back by the pass that another writer wakes well inside a
// sweep by deleting the table, inserting an accept at the head of the chain
// or setting the table dormant, and no table left after the filter stops
func TestBorderRoundTrip(t *testing.T) {
	if runtime.GOOS != "linux" || os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	be, err := newBorderBackend(nil, egress.BorderRuntime{})
	if err != nil {
		t.Fatalf("open the antispoof filter's backend: %v", err)
	}
	conn, err := nftables.Dial()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if inetTables(t, conn) != 0 {
		t.Fatalf("the namespace already holds an inet table named %s", nftables.Table)
	}

	bus := events.New()
	rt := borderRuntime(bus)
	rt.Tun, rt.Inside = "ranet3", []string{"ranet3", "lo"}
	cfg := overlay(t, "198.18.0.0/15", "3fff::/20")
	cfg.Antispoof = egress.Antispoof{
		Exempt:    prefixes(t, "198.18.1.0/24"),
		Interface: map[string]egress.AntispoofInterface{"eth1": {Exempt: prefixes(t, "198.18.2.0/24")}, "wl*": {Exempt: prefixes(t, "3fff:0:2::/48")}},
	}
	f, err := startBorderFilter(cfg, rt, be)
	if err != nil {
		t.Fatalf("start the antispoof filter: %v", err)
	}
	desired, sets, _ := f.desired()
	read, err := be.Rules(desired, sets)
	if err != nil {
		t.Fatal(err)
	}
	held := read.rules
	if read.fault != "" {
		t.Fatalf("the kernel holds %v with the fault %q, want %v", held, read.fault, desired)
	}
	for _, rule := range held {
		if rule.Packets != 0 || rule.Bytes != 0 {
			t.Errorf("%s came back with %d packets and %d bytes in an empty namespace", rule.Spec, rule.Packets, rule.Bytes)
		}
	}
	for _, chain := range f.Debug().Chains {
		for _, rule := range chain.Rules {
			if !rule.Held {
				t.Errorf("a debug read through its own socket does not find %s", rule.Spec)
			}
		}
	}
	select {
	case <-be.Changed():
		t.Error("the filter's own install woke it")
	case <-time.After(quietFor):
	}

	replies, err := conn.Dump(nftables.Command(unix.NFT_MSG_GETCHAIN), nftables.PutNfgenmsg(nil, unix.NFPROTO_INET))
	if err != nil {
		t.Fatal(err)
	}
	chains := 0
	for _, reply := range replies {
		table, chain, kind, hook, priority := nftables.DecodeChain(reply)
		if table != nftables.Table {
			continue
		}
		chains++
		switch {
		case chain == BorderChain && kind == "filter" && hook == unix.NF_INET_PRE_ROUTING && priority == -450:
		case chain == EntryChain && kind == "filter" && hook == unix.NF_INET_POST_ROUTING && priority == 110:
		default:
			t.Errorf("the kernel holds a %q chain %s at hook %d priority %d, want a filter chain %s at prerouting priority -450 or %s at postrouting priority 110", kind, chain, hook, priority, BorderChain, EntryChain)
		}
	}
	if chains != 2 {
		t.Errorf("the kernel holds %d chains in table inet %s, want two", chains, nftables.Table)
	}

	// nft decodes the expressions itself, so an encoding it cannot read back
	// as the rule shows here as raw payload offsets
	if nft, err := exec.LookPath("nft"); err != nil {
		t.Log("nft is not installed, so the chain is not read back through it")
	} else {
		out, err := exec.Command(nft, "list", "table", "inet", nftables.Table).CombinedOutput()
		if err != nil {
			t.Fatalf("nft list table inet %s: %v\n%s", nftables.Table, err, out)
		}
		listing := string(out)
		if !strings.Contains(listing, "type filter hook prerouting priority raw; policy accept;") &&
			!strings.Contains(listing, "type filter hook prerouting priority -450; policy accept;") {
			t.Errorf("nft reads the chain otherwise:\n%s", listing)
		}
		for _, want := range []string{
			`iifname "ranet3" accept comment "accept via ranet3"`,
			`iifname "lo" accept comment "accept via lo"`,
			`ip saddr 198.18.0.0/15 counter packets 0 bytes 0 drop comment "drop ipv4 source 198.18.0.0/15"`,
			`ip saddr @carved4 counter packets 0 bytes 0 drop comment "drop ipv4 source @carved4"`,
			`ip saddr 198.18.1.0/24 accept comment "accept exempt source 198.18.1.0/24"`,
			`iifname "eth1" ip saddr 198.18.2.0/24 accept comment "accept exempt via eth1 source 198.18.2.0/24"`,
			`iifname "wl*" ip6 saddr 3fff:0:2::/48 accept comment "accept exempt via wl* source 3fff:0:2::/48"`,
			`ip6 saddr 3fff::/20 counter packets 0 bytes 0 drop comment "drop ipv6 source 3fff::/20"`,
			`oifname != "ranet3" return comment "return via other than ranet3"`,
			`ct direction reply return comment "return a reply"`,
			`ip saddr @owned4 return comment "return ipv4 source @owned4"`,
			`ip6 daddr @none6 return comment "return ipv6 to @none6"`,
			`counter packets 0 bytes 0 drop comment "drop ipv6 entering the mesh"`,
		} {
			if !strings.Contains(listing, want) {
				t.Errorf("nft does not read %s in:\n%s", want, listing)
			}
		}
	}

	// no sweep comes within notificationWait, so only a wake explains a pass
	f.sweep = lateSweep
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.Run(ctx) }()
	another, err := nftables.Dial()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = another.Close() })
	for _, change := range []struct {
		name    string
		request nftables.Request
	}{
		{"deleted the table", nftables.DeleteTable(unix.NFPROTO_INET, nftables.Table)},
		{"inserted an accept at the head of the chain", anotherWritersAccept(unix.NFPROTO_INET, BorderChain)},
		{"set the table dormant", dormantTable(unix.NFPROTO_INET)},
	} {
		mark := len(readyMoves(bus))
		if err := another.Batch([]nftables.Request{change.request}); err != nil {
			t.Fatalf("another writer %s: %v", change.name, err)
		}
		for deadline := time.Now().Add(notificationWait); ; time.Sleep(passPoll) {
			moved := readyMoves(bus)[mark:]
			if len(moved) >= 2 && moved[0] == "false" && moved[len(moved)-1] == "true" {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("after another writer %s the filter's readiness moved %q, want not ready and then ready", change.name, moved)
			}
		}
		// read on the test's own socket, since the running filter's passes use the backend's
		if read, err := readBorder(conn, desired, sets); err != nil || read.fault != "" {
			t.Fatalf("after another writer %s the kernel holds %v with the fault %q (%v), want %v", change.name, read.rules, read.fault, err, desired)
		}
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("stop the antispoof filter: %v", err)
	}
	if inetTables(t, conn) != 0 {
		t.Error("the inet table outlived the filter")
	}
	// a withdrawal of nothing is not an error, and removes nothing
	again, err := newBorderBackend(nil, egress.BorderRuntime{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = again.Close() })
	if removed, err := again.Withdraw(); err != nil || removed {
		t.Errorf("withdrawing from a host holding no table answered %t, %v, want nothing removed", removed, err)
	}
}

// inetTables counts the inet tables of this tool's name
func inetTables(t *testing.T, conn *nftables.Conn) int {
	t.Helper()
	tables, err := nftables.Tables(conn, nftables.Table)
	if err != nil {
		t.Fatalf("list inet tables: %v", err)
	}
	if _, held := tables[unix.NFPROTO_INET]; held {
		return 1
	}
	return 0
}

// A rule another writer puts in the antispoof chain with no comment, a line of
// either chain written again doing otherwise under its own comment, a line
// written again under another comment, the table set dormant, the chain's
// policy turned to drop, and the chain made again at another priority or as a
// regular chain each wake the filter, read back as other than the filter wrote
// them, and the next pass writes the table and the chain back, waking nothing,
// and reads them ready. The readback asks for a remake where nf_tables will
// not change a chain in place, and the pass then deletes that chain alone and
// makes it again. A chain another writer put in the table, and another inet
// table holding a rule under the filter's own spelling, stay out of the
// readback and the passes, and the withdrawal leaves the table to that chain.
func TestBorderRoundTripPutsBackWhatAnotherWriterChanged(t *testing.T) {
	if runtime.GOOS != "linux" || os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	nft, err := exec.LookPath("nft")
	if err != nil {
		t.Fatal("another writer's changes are made through nft, which is not on the path")
	}
	run := func(args ...string) string {
		t.Helper()
		out, err := exec.Command(nft, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("nft %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return string(out)
	}
	run("add", "table", "inet", "other")
	run("add", "chain", "inet", "other", BorderChain, "{ type filter hook prerouting priority 0; policy accept; }")
	run("add", "rule", "inet", "other", BorderChain, "accept")
	run("add", "rule", "inet", "other", BorderChain, "iifname", "eth0", "accept", "comment", `"accept via ranet3"`)
	run("add", "table", "inet", nftables.Table)
	run("add", "chain", "inet", nftables.Table, "extra")
	run("add", "rule", "inet", nftables.Table, "extra", "iifname", "eth0", "accept", "comment", `"accept via ranet3"`)
	be, err := newBorderBackend(nil, egress.BorderRuntime{})
	if err != nil {
		t.Fatalf("open the antispoof filter's backend: %v", err)
	}
	rt := borderRuntime(nil)
	rt.Inside = []string{"ranet3", "lo"}
	f, err := startBorderFilter(overlay(t, "198.18.0.0/15", "3fff::/20"), rt, be)
	if err != nil {
		t.Fatalf("start the antispoof filter beside another inet table: %v", err)
	}
	t.Cleanup(func() { _ = f.finish() })
	desired, sets, _ := f.desired()
	const foreign = `iifname "eth0" accept comment "accept via ranet3"`
	// replace is nft's replace of the line chain holds under comment by rule
	replace := func(chain, comment, rule string) []string {
		listing := run("-a", "list", "chain", "inet", nftables.Table, chain)
		handle := regexp.MustCompile(`comment "` + regexp.QuoteMeta(comment) + `" # handle (\d+)`).FindStringSubmatch(listing)
		if handle == nil {
			t.Fatalf("no line of chain %s is commented %q in:\n%s", chain, comment, listing)
		}
		return append([]string{"replace", "rule", "inet", nftables.Table, chain, "handle", handle[1]}, strings.Fields(rule)...)
	}
	for _, change := range []struct {
		name string
		args [][]string
		// replaced is a line replace takes in place, as chain, comment and the rule nft writes
		replaced [3]string
		// nft lists gone in the table while the change stands
		gone string
		// remade is whether the readback asks for the table made again
		remade bool
	}{
		{name: "an uncommented accept at the head of the chain", args: [][]string{{"insert", "rule", "inet", nftables.Table, BorderChain, "accept"}}, gone: "\t\taccept\n"},
		// a line edited under its own comment reads by its comment as written, so only its expressions tell
		{name: "the overlay's drop made an accept under its comment", replaced: [3]string{BorderChain, "drop ipv4 source 198.18.0.0/15", `meta nfproto ipv4 accept comment "drop ipv4 source 198.18.0.0/15"`},
			gone: `ipv4 accept comment "drop ipv4 source 198.18.0.0/15"`},
		{name: "the reply's return made the original direction's under its comment", replaced: [3]string{EntryChain, "return a reply", `ct direction original return comment "return a reply"`},
			gone: `ct direction original return comment "return a reply"`},
		// as many lines as written, one under another comment
		{name: "the overlay's drop written again under another comment", replaced: [3]string{BorderChain, "drop ipv4 source 198.18.0.0/15", `ip saddr 198.18.0.0/15 counter drop comment "another writer drops"`},
			gone: `comment "another writer drops"`},
		{"the table set dormant", [][]string{{"add", "table", "inet", nftables.Table, "{ flags dormant; }"}}, [3]string{}, "flags dormant", false},
		{"the chain's policy turned to drop", [][]string{{"chain", "inet", nftables.Table, BorderChain, "{ policy drop; }"}}, [3]string{}, "policy drop;", false},
		{"the chain made again at priority 0", [][]string{
			{"delete", "chain", "inet", nftables.Table, BorderChain},
			{"add", "chain", "inet", nftables.Table, BorderChain, "{ type filter hook prerouting priority 0; policy accept; }"},
		}, [3]string{}, "priority filter;", true},
		{"the chain made again as a regular chain", [][]string{
			{"delete", "chain", "inet", nftables.Table, BorderChain},
			{"add", "chain", "inet", nftables.Table, BorderChain},
		}, [3]string{}, "chain antispoof {\n\t}", true},
	} {
		if change.replaced[0] != "" {
			change.args = [][]string{replace(change.replaced[0], change.replaced[1], change.replaced[2])}
		}
		for _, args := range change.args {
			run(args...)
		}
		if listing := run("list", "table", "inet", nftables.Table); !strings.Contains(listing, change.gone) {
			t.Fatalf("%s: nft does not list %q in:\n%s", change.name, change.gone, listing)
		}
		if !woken(be.Changed()) {
			t.Errorf("%s: another writer's change did not wake the filter", change.name)
		}
		if read, err := be.Rules(desired, sets); err != nil || read.fault == "" || read.remake != change.remade {
			t.Errorf("%s: the readback finds the fault %q, remade %v, over %v (%v), want a difference, remade %v", change.name, read.fault, read.remake, read.rules, err, change.remade)
		}
		if err := f.reconcile(); err != nil {
			t.Fatalf("%s: the pass failed: %v", change.name, err)
		}
		read, err := be.Rules(desired, sets)
		if err != nil || read.fault != "" || !f.ready {
			t.Errorf("%s: after the pass the filter reads ready %v (%q) over %v with the fault %q (%v)", change.name, f.ready, f.unready, read.rules, read.fault, err)
		}
		listing := run("list", "table", "inet", nftables.Table)
		if strings.Contains(listing, change.gone) {
			t.Errorf("%s: after the pass nft still lists %q in:\n%s", change.name, change.gone, listing)
		}
		if !strings.Contains(listing, "chain extra {") || !strings.Contains(listing, foreign) {
			t.Errorf("%s: after a pass, another writer's chain in the table is gone:\n%s", change.name, listing)
		}
		select {
		case <-be.Changed():
			t.Errorf("%s: the filter's own pass woke it", change.name)
		case <-time.After(quietFor):
		}
	}
	if listing := run("list", "table", "inet", "other"); !strings.Contains(listing, foreign) {
		t.Errorf("the filter's passes reached another writer's table:\n%s", listing)
	}
	// withdrawn twice beside another writer's inet table and chain, the first
	// takes the filter's chains and sets and leaves the table to that chain, and
	// the second finds nothing of the filter's and deletes nothing
	for i := range 2 {
		removed, err := be.Withdraw()
		if err != nil {
			t.Fatalf("withdrawal %d beside another writer's inet table: %v", i+1, err)
		}
		if removed != (i == 0) {
			t.Errorf("withdrawal %d beside another writer's inet table reported the filter's chains removed %t", i+1, removed)
		}
	}
	if listing := run("list", "table", "inet", "other"); !strings.Contains(listing, foreign) {
		t.Errorf("the withdrawals reached another writer's table:\n%s", listing)
	}
	listing := run("list", "table", "inet", nftables.Table)
	if !strings.Contains(listing, "chain extra {") || strings.Contains(listing, BorderChain) || strings.Contains(listing, EntryChain) || strings.Contains(listing, "set ") {
		t.Errorf("the withdrawal left, beside another writer's chain:\n%s", listing)
	}
}

// borderCrashNamespace names, in the crash helper's environment, the network
// namespace it writes the filter in
const borderCrashNamespace = "RANET3_BORDER_CRASH_NAMESPACE"

const (
	// borderCrashHandshake bounds the wait for the crash helper to print
	// written
	borderCrashHandshake = 30 * time.Second
	// borderCrashTimeout is the crash helper's -test.timeout, which ends one
	// its parent never killed
	borderCrashTimeout = 2 * time.Minute
)

// A read given the rules the last pass read back ready judges the same dump
// against them too: chains written for those rules read back otherwise
// against new rules alone, and a set another writer flushed beside chains as
// written, chains another writer changed since or a table another writer
// deleted read back otherwise against both, a fault of the table or a set
// counting against the last ready rules as much as one of the chains
func TestBorderRoundTripJudgesOneReadAgainstTheLastReadyRulesToo(t *testing.T) {
	if runtime.GOOS != "linux" || os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	run := nftRun(t)
	be, err := newBorderBackend(nil, egress.BorderRuntime{})
	if err != nil {
		t.Fatalf("open the antispoof filter's backend: %v", err)
	}
	f, err := startBorderFilter(overlay(t, "198.18.0.0/15", "3fff::/20"), entryRuntime(nil), be)
	if err != nil {
		t.Fatalf("start the antispoof filter: %v", err)
	}
	t.Cleanup(func() { _ = f.finish() })
	last, sets, _ := f.desired()
	f.config.Store(overlay(t, "198.18.0.0/15"))
	rules, _, _ := f.desired()
	if read, err := be.Rules(last, sets); err != nil || read.fault != "" || read.lastFault != "" {
		t.Fatalf("the chains as written read fault %q and against no earlier rules %q (%v), want neither", read.fault, read.lastFault, err)
	}
	if read, err := be.Rules(rules, sets, last...); err != nil || read.fault == "" || read.lastFault != "" {
		t.Errorf("the chains as written read against new rules fault %q and against the earlier rules %q (%v), want the first alone", read.fault, read.lastFault, err)
	}
	run("flush", "set", "inet", nftables.Table, ownedSet+"4")
	if read, err := be.Rules(rules, sets, last...); err != nil || read.fault == "" || read.lastFault == "" {
		t.Errorf("a set another writer flushed beside the chains as written reads against new rules fault %q and against the earlier rules %q (%v), want both", read.fault, read.lastFault, err)
	}
	run("add", "element", "inet", nftables.Table, ownedSet+"4", "{ 192.0.2.7 }")
	if read, err := be.Rules(rules, sets, last...); err != nil || read.fault == "" || read.lastFault != "" {
		t.Fatalf("the set put back as written reads against new rules fault %q and against the earlier rules %q (%v), want the first alone", read.fault, read.lastFault, err)
	}
	run("insert", "rule", "inet", nftables.Table, BorderChain, "accept")
	if read, err := be.Rules(rules, sets, last...); err != nil || read.fault == "" || read.lastFault == "" {
		t.Errorf("chains another writer changed read against new rules fault %q and against the earlier rules %q (%v), want both", read.fault, read.lastFault, err)
	}
	run("delete", "table", "inet", nftables.Table)
	if read, err := be.Rules(rules, sets, last...); err != nil || read.fault == "" || read.lastFault == "" {
		t.Errorf("a table another writer deleted reads against new rules fault %q and against the earlier rules %q (%v), want both", read.fault, read.lastFault, err)
	}
}

// entrySets is sets of each kind in both families, for a filter whose sets a
// readback can find flushed
func entrySets(*egress.Border) egress.BorderSets {
	return egress.BorderSets{
		Owned: ranges("192.0.2.7/32", "2001:db8:7::/64"),
		None:  ranges("203.0.113.0/24", "2001:db8:9::/48"),
	}
}

// entryRuntime is a runtime on the tun ranet3 with entrySets
func entryRuntime(bus *events.Bus) egress.BorderRuntime {
	rt := borderRuntime(bus)
	rt.Tun, rt.Inside, rt.Sets = "ranet3", []string{"ranet3", "lo"}, entrySets
	return rt
}

// nftRun runs nft with args and returns what it lists
func nftRun(t *testing.T) func(args ...string) string {
	t.Helper()
	nft, err := exec.LookPath("nft")
	if err != nil {
		t.Fatal("another writer's changes are made through nft, which is not on the path")
	}
	return func(args ...string) string {
		t.Helper()
		out, err := exec.Command(nft, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("nft %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return string(out)
	}
}

// A set another writer flushes and a chain another writer empties each wake
// the filter, read back as other than it wrote them, and the next pass puts
// the elements and the rules back and reads them ready
func TestBorderRoundTripRefillsAFlushedSet(t *testing.T) {
	if runtime.GOOS != "linux" || os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	run := nftRun(t)
	be, err := newBorderBackend(nil, egress.BorderRuntime{})
	if err != nil {
		t.Fatalf("open the antispoof filter's backend: %v", err)
	}
	f, err := startBorderFilter(overlay(t, "198.18.0.0/15", "3fff::/20"), entryRuntime(nil), be)
	if err != nil {
		t.Fatalf("start the antispoof filter: %v", err)
	}
	t.Cleanup(func() { _ = f.finish() })
	desired, sets, _ := f.desired()
	for _, change := range []struct {
		name string
		args []string
		// nft lists listed in the table once the pass put it back
		listed string
	}{
		{"the set owned4 flushed", []string{"flush", "set", "inet", nftables.Table, ownedSet + "4"}, "192.0.2.7"},
		{"the set none6 flushed", []string{"flush", "set", "inet", nftables.Table, noneSet + "6"}, "2001:db8:9::/48"},
		{"the chain entry flushed", []string{"flush", "chain", "inet", nftables.Table, EntryChain}, `comment "return a reply"`},
	} {
		run(change.args...)
		if listing := run("list", "table", "inet", nftables.Table); strings.Contains(listing, change.listed) {
			t.Fatalf("%s: nft still lists %q in:\n%s", change.name, change.listed, listing)
		}
		if !woken(be.Changed()) {
			t.Errorf("%s: another writer's change did not wake the filter", change.name)
		}
		if read, err := be.Rules(desired, sets); err != nil || read.fault == "" {
			t.Errorf("%s: the readback finds the fault %q over %v (%v), want a difference", change.name, read.fault, read.rules, err)
		}
		if err := f.reconcile(); err != nil {
			t.Fatalf("%s: the pass failed: %v", change.name, err)
		}
		if read, err := be.Rules(desired, sets); err != nil || read.fault != "" || !f.ready {
			t.Errorf("%s: after the pass the filter reads ready %v (%q) over %v with the fault %q (%v)", change.name, f.ready, f.unready, read.rules, read.fault, err)
		}
		if listing := run("list", "table", "inet", nftables.Table); !strings.Contains(listing, change.listed) {
			t.Errorf("%s: after the pass nft does not list %q in:\n%s", change.name, change.listed, listing)
		}
	}
}

// A node with no overlay holds the entry chain alone, on a host holding no
// table as on one where a start with overlay left its antispoof chain, which
// its first pass takes away
func TestBorderRoundTripHoldsTheEntryChainAloneWithNoBorder(t *testing.T) {
	if runtime.GOOS != "linux" || os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	// on a host holding no table the first start makes one
	fresh, err := newBorderBackend(nil, egress.BorderRuntime{})
	if err != nil {
		t.Fatal(err)
	}
	first, err := startBorderFilter(nil, entryRuntime(nil), fresh)
	if err != nil {
		t.Fatalf("start the filter with no overlay on a host holding no table: %v", err)
	}
	if err := first.finish(); err != nil {
		t.Fatal(err)
	}
	earlier, err := newBorderBackend(nil, egress.BorderRuntime{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := startBorderFilter(overlay(t), entryRuntime(nil), earlier); err != nil {
		t.Fatalf("start a filter with overlay: %v", err)
	}
	// the earlier start ends without its withdrawal, as a crash ends it
	_ = earlier.Close()
	be, err := newBorderBackend(nil, egress.BorderRuntime{})
	if err != nil {
		t.Fatal(err)
	}
	f, err := startBorderFilter(nil, entryRuntime(nil), be)
	if err != nil {
		t.Fatalf("start the filter with no overlay: %v", err)
	}
	t.Cleanup(func() { _ = f.finish() })
	conn, err := nftables.Dial()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	replies, err := conn.Dump(nftables.Command(unix.NFT_MSG_GETCHAIN), nftables.PutNfgenmsg(nil, unix.NFPROTO_INET))
	if err != nil {
		t.Fatal(err)
	}
	var chains []string
	for _, reply := range replies {
		if table, chain, _, _, _ := nftables.DecodeChain(reply); table == nftables.Table {
			chains = append(chains, chain)
		}
	}
	if !slices.Equal(chains, []string{EntryChain}) {
		t.Errorf("table inet %s holds the chains %q, want %s alone", nftables.Table, chains, EntryChain)
	}
	desired, sets, _ := f.desired()
	if read, err := be.Rules(desired, sets); err != nil || read.fault != "" {
		t.Errorf("the kernel holds %v with the fault %q (%v), want %v", read.rules, read.fault, err, desired)
	}
	if got := f.Where(); got != "nftables table inet "+nftables.Table+" chain "+EntryChain {
		t.Errorf("the filter says it is in %s", got)
	}
}

// A start over a table holding a prerouting chain the filter does not write,
// named border, leaves that chain as another writer's, with overlay written
// and without it, the second over an entry chain and sets that read back
// exactly as the filter writes them. The filter's chains then read back ready
// beside it, as they would beside a chain at the same hook in another table.
func TestBorderRoundTripLeavesAnotherWritersChainInTheTable(t *testing.T) {
	if runtime.GOOS != "linux" || os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	run := nftRun(t)
	conn, err := nftables.Dial()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	for _, c := range []struct {
		name string
		cfg  *egress.Border
		want []string
	}{
		{"with overlay", overlay(t, "198.18.0.0/15", "3fff::/20"), []string{BorderChain, "border", EntryChain}},
		{"without overlay", nil, []string{"border", EntryChain}},
	} {
		// the entry chain and sets are the filter's, and the filter that wrote
		// them ends without its withdrawal, as a killed process ends it
		earlier, err := newBorderBackend(nil, egress.BorderRuntime{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := startBorderFilter(nil, entryRuntime(nil), earlier); err != nil {
			t.Fatalf("%s: write the entry chain: %v", c.name, err)
		}
		_ = earlier.Close()
		run("add", "chain", "inet", nftables.Table, "border", "{ type filter hook prerouting priority -300; policy accept; }")
		run("add", "rule", "inet", nftables.Table, "border", "iifname", "ranet3", "accept", "comment", `"accept via ranet3"`)
		run("add", "rule", "inet", nftables.Table, "border", "ip", "saddr", "198.18.0.0/15", "counter", "drop", "comment", `"drop ipv4 source 198.18.0.0/15"`)

		be, err := newBorderBackend(nil, egress.BorderRuntime{})
		if err != nil {
			t.Fatal(err)
		}
		f, err := startBorderFilter(c.cfg, entryRuntime(nil), be)
		if err != nil {
			t.Fatalf("%s: start the filter over a table with a stray chain: %v", c.name, err)
		}
		replies, err := conn.Dump(nftables.Command(unix.NFT_MSG_GETCHAIN), nftables.PutNfgenmsg(nil, unix.NFPROTO_INET))
		if err != nil {
			t.Fatal(err)
		}
		var chains []string
		for _, reply := range replies {
			if table, chain, _, _, _ := nftables.DecodeChain(reply); table == nftables.Table {
				chains = append(chains, chain)
			}
		}
		if !slices.Equal(slices.Sorted(slices.Values(chains)), c.want) {
			t.Errorf("%s: table inet %s holds the chains %q, want %q alone", c.name, nftables.Table, chains, c.want)
		}
		desired, sets, _ := f.desired()
		if read, err := be.Rules(desired, sets); err != nil || read.fault != "" || !f.ready {
			t.Errorf("%s: beside another writer's chain the filter reads ready %v (%q) over %v with the fault %q (%v)", c.name, f.ready, f.unready, read.rules, read.fault, err)
		}
		if err := f.finish(); err != nil {
			t.Fatal(err)
		}
		if listing := run("list", "table", "inet", nftables.Table); !strings.Contains(listing, `ip saddr 198.18.0.0/15 counter packets 0 bytes 0 drop comment "drop ipv4 source 198.18.0.0/15"`) {
			t.Errorf("%s: another writer's chain did not outlive the filter's withdrawal whole:\n%s", c.name, listing)
		}
		run("delete", "chain", "inet", nftables.Table, "border")
	}
}

// liveOwner and livePersistentOwner end the readback's fault for table inet
// ranet3 where a socket still open owns it, without the persist flag and with
// it
const (
	liveOwner           = "another program's open socket owns it until that program closes the socket or stops, which deletes the table"
	livePersistentOwner = "another program's open socket owns it until that program closes the socket or stops, after which its persist flag keeps it until nft delete table inet " + nftables.Table
)

// A start over table inet ranet3 another socket flagged keeps the read's
// diagnosis beside the rewrite's refusal in the error its pass returns and in
// its readiness, and deletes nothing of the table: one that outlived its owner
// under the persist flag refuses the rewrite with EOPNOTSUPP and names the
// delete that clears it, and one a socket still open owns refuses it with
// EPERM and says what that socket's close leaves of it
func TestBorderRoundTripKeepsTheFlaggedTablesDiagnosisBesideTheRewritesError(t *testing.T) {
	if runtime.GOOS != "linux" || os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	const owner, persist = 0x2, 0x4
	for _, c := range []struct {
		name      string
		flags     uint32
		live      bool
		errno     error
		diagnosis string
	}{
		{"an orphaned persistent table", owner | persist, false, unix.EOPNOTSUPP, orphanedFix},
		{"a table a live socket owns", owner, true, unix.EPERM, liveOwner},
		{"a persistent table a live socket owns", owner | persist, true, unix.EPERM, livePersistentOwner},
	} {
		t.Run(c.name, func(t *testing.T) {
			netnstest.EnterEmpty(t)
			setter, err := nftables.Dial()
			if err != nil {
				t.Fatal(err)
			}
			made := nftables.Request{Kind: nftables.Command(unix.NFT_MSG_NEWTABLE), Flags: unix.NLM_F_CREATE,
				Body: nftables.PutAttrBE32(netlink.PutAttrString(nftables.PutNfgenmsg(nil, unix.NFPROTO_INET), unix.NFTA_TABLE_NAME, nftables.Table), unix.NFTA_TABLE_FLAGS, c.flags)}
			if err := setter.Batch([]nftables.Request{made}); err != nil {
				_ = setter.Close()
				if errors.Is(err, unix.EOPNOTSUPP) && c.flags&persist != 0 {
					t.Skipf("kernel does not support persistent table flags %#x: %v", c.flags, err)
				}
				t.Fatalf("make the table with flags %#x: %v", c.flags, err)
			}
			if c.live {
				t.Cleanup(func() { _ = setter.Close() })
			} else if err := setter.Close(); err != nil {
				t.Fatal(err)
			}
			be, err := newBorderBackend(nil, egress.BorderRuntime{})
			if err != nil {
				t.Fatal(err)
			}
			f := newBorderFilter(overlay(t), entryRuntime(nil), be)
			t.Cleanup(func() { _ = f.Close() })
			err = f.reconcile()
			if !errors.Is(err, c.errno) || !strings.Contains(err.Error(), c.diagnosis) {
				t.Errorf("the pass returned %v, want %v beside %q", err, c.errno, c.diagnosis)
			}
			if stats := f.Stats(); f.ready || !strings.Contains(stats.Unready, c.diagnosis) || !strings.Contains(stats.Unready, c.errno.Error()) {
				t.Errorf("the filter reads ready %v with %q, want not ready with %q beside %q", f.ready, stats.Unready, c.diagnosis, c.errno.Error())
			}
			// the owner flag goes with its socket where the persist flag keeps the table
			want := c.flags
			if !c.live {
				want &^= owner
			}
			reader, err := nftables.Dial()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = reader.Close() })
			if tables, err := nftables.Tables(reader, nftables.Table); err != nil || len(tables) != 1 || tables[unix.NFPROTO_INET] != want {
				t.Errorf("after the pass the table is held with %v (%v), want it kept with the flags %#x", tables, err, want)
			}
		})
	}
}

// The close of the socket that owns table inet ranet3, which nf_tables
// notifies to no one, has a writer whose retry backed off to the sweep read
// the table as the close left it within releasedBudget, a few of the
// monitor's polls. refusals is how many passes in a row the owned table
// refuses before the retry, doubling from a second at each, reaches the 30 s
// sweep, and heldQuiet how long a test watches the writer while the socket
// stays open, past two of the polls.
const (
	releasedBudget = 5 * time.Second
	refusals       = 6
	heldQuiet      = 2500 * time.Millisecond
)

// Another program that replaces table inet ranet3 with one its socket owns
// keeps the antispoof filter not ready while the socket stays open, with no
// pass, and the close of that socket, which nf_tables notifies to no one, has
// the filter read the table as the close left it within releasedBudget, where
// its retry has backed off to the sweep. The pass that reads it is the
// monitor's wake, its trigger changed, and neither the retry nor the sweep.
// Without the persist flag the close deletes the table, which the pass after
// writes again, and the filter reads ready. With it the table stays, and the
// filter stays not ready, its fault naming the delete that clears the table.
func TestBorderReadsTheTableTheCloseOfItsOwnersSocketLeftWithinAPoll(t *testing.T) {
	if runtime.GOOS != "linux" || os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	const owner, persist = 0x2, 0x4
	for _, c := range []struct {
		name  string
		flags uint32
		ready bool
		fault string
	}{
		{"a table a live socket owns", owner, true, ""},
		{"a persistent table a live socket owns", owner | persist, false, orphanedFix},
	} {
		t.Run(c.name, func(t *testing.T) {
			netnstest.EnterEmpty(t)
			be, err := newBorderBackend(nil, egress.BorderRuntime{})
			if err != nil {
				t.Fatal(err)
			}
			bus := events.New()
			f := newBorderFilter(overlay(t), entryRuntime(bus), be)
			if err := f.reconcile(); err != nil || !f.ready {
				_ = f.Close()
				t.Fatalf("the first pass returned %v and reads ready %v", err, f.ready)
			}
			if releasedBudget >= f.sweep {
				t.Fatalf("the budget %s is not within the sweep %s", releasedBudget, f.sweep)
			}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- f.Run(ctx) }()
			t.Cleanup(func() {
				cancel()
				<-done
			})
			setter, err := nftables.Dial()
			if err != nil {
				t.Fatal(err)
			}
			release := sync.OnceValue(setter.Close)
			t.Cleanup(func() { _ = release() })
			at := f.Stats().At
			owned := nftables.Request{Kind: nftables.Command(unix.NFT_MSG_NEWTABLE), Flags: unix.NLM_F_CREATE,
				Body: nftables.PutAttrBE32(netlink.PutAttrString(nftables.PutNfgenmsg(nil, unix.NFPROTO_INET), unix.NFTA_TABLE_NAME, nftables.Table), unix.NFTA_TABLE_FLAGS, c.flags)}
			if err := setter.Batch([]nftables.Request{nftables.DeleteTable(unix.NFPROTO_INET, nftables.Table), owned}); err != nil {
				if errors.Is(err, unix.EOPNOTSUPP) && c.flags&persist != 0 {
					t.Skipf("kernel does not support persistent table flags %#x: %v", c.flags, err)
				}
				t.Fatalf("replace the table with one owned under the flags %#x: %v", c.flags, err)
			}
			// the replacement wakes a pass, and each wake after another, each of which the owned table refuses
			for i := range refusals {
				if i > 0 {
					f.wake <- struct{}{}
				}
				at = passedAfter(t, f, at)
				if stats := f.Stats(); stats.Ready || !strings.Contains(stats.Unready, unix.EPERM.Error()) {
					t.Fatalf("pass %d over the owned table reads ready %v with %q, want not ready with %v", i+1, stats.Ready, stats.Unready, unix.EPERM)
				}
			}
			time.Sleep(heldQuiet)
			if stats := f.Stats(); stats.Ready || !stats.At.Equal(at) {
				t.Fatalf("while the socket that owns the table stays open the filter reads ready %v from a pass at %s, want not ready from the last refused one at %s", stats.Ready, stats.At, at)
			}
			pass := func(kind, _ string, _ []slog.Attr) bool { return kind == "antispoof.pass" }
			before := len(bus.Recorded(pass, 0))
			closed := time.Now()
			if err := release(); err != nil {
				t.Fatal(err)
			}
			for stats := f.Stats(); stats.Ready != c.ready || !strings.Contains(stats.Unready, c.fault); stats = f.Stats() {
				if time.Since(closed) > releasedBudget {
					t.Fatalf("%s after the close of the socket that owned the table the filter reads ready %v with %q, want ready %v with %q, where its sweep is %s", releasedBudget, stats.Ready, stats.Unready, c.ready, c.fault, f.sweep)
				}
				time.Sleep(passPoll)
			}
			// each pass after the close writes the table or fails, and records itself once it has stored the stats the loop reads
			after := bus.Recorded(pass, 0)
			for deadline := time.Now().Add(notificationWait); len(after) <= before && time.Now().Before(deadline); after = bus.Recorded(pass, 0) {
				time.Sleep(passPoll)
			}
			if len(after) <= before || after[before].Attrs["trigger"] != "changed" {
				t.Errorf("the passes after the close recorded %v, want the first woken by the monitor, its trigger changed", after[before:])
			}
			t.Logf("the filter read the table the close left %s after it", time.Since(closed))
		})
	}
}

// passedAfter waits for a pass of f to end after at, failing t where none does
// within notificationWait, and answers when it ended
func passedAfter(t *testing.T, f *BorderFilter, at time.Time) time.Time {
	t.Helper()
	for deadline := time.Now().Add(notificationWait); ; time.Sleep(passPoll) {
		if stats := f.Stats(); stats.At.After(at) {
			return stats.At
		}
		if time.Now().After(deadline) {
			t.Fatalf("no pass ended within %s of the one at %s", notificationWait, at)
		}
	}
}

// A dormant table that outlived its owner under the persist flag takes the
// antispoof filter's write, which leaves the table's flags as they are, and
// keeps the persist flag the filter's read names. So the filter leaves the
// table dormant, whose wake nf_tables would refuse for the change to persist,
// and the write returns no error
func TestBorderTakenWriteKeepsAnOrphanedPersistentTableDormant(t *testing.T) {
	if runtime.GOOS != "linux" || os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	const owner, persist = 0x2, 0x4
	netnstest.EnterEmpty(t)
	setter, err := nftables.Dial()
	if err != nil {
		t.Fatal(err)
	}
	flags := uint32(owner | persist | unix.NFT_TABLE_F_DORMANT)
	made := nftables.Request{Kind: nftables.Command(unix.NFT_MSG_NEWTABLE), Flags: unix.NLM_F_CREATE,
		Body: nftables.PutAttrBE32(netlink.PutAttrString(nftables.PutNfgenmsg(nil, unix.NFPROTO_INET), unix.NFTA_TABLE_NAME, nftables.Table), unix.NFTA_TABLE_FLAGS, flags)}
	if err := setter.Batch([]nftables.Request{made}); err != nil {
		_ = setter.Close()
		if errors.Is(err, unix.EOPNOTSUPP) {
			t.Skipf("kernel does not support persistent table flags %#x: %v", flags, err)
		}
		t.Fatalf("make the table with flags %#x: %v", flags, err)
	}
	if err := setter.Close(); err != nil {
		t.Fatal(err)
	}
	be, err := newBorderBackend(nil, egress.BorderRuntime{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = be.Close() })
	desired, sets, _ := newBorderFilter(overlay(t), entryRuntime(nil), be).desired()
	if err := be.(*borderTable).Apply(desired, sets); err != nil {
		t.Errorf("the write in the dormant persistent table returned %v, want it taken and the table left dormant", err)
	}
	reader, err := nftables.Dial()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reader.Close() })
	// the owner flag goes with its socket where the persist flag keeps the table
	want := flags &^ owner
	if tables, err := nftables.Tables(reader, nftables.Table); err != nil || len(tables) != 1 || tables[unix.NFPROTO_INET] != want {
		t.Errorf("after the write the table is held with %v (%v), want it kept with the flags %#x", tables, err, want)
	}
	if read, err := be.Rules(desired, sets); err != nil || read.fault == "" {
		t.Errorf("after the write the filter reads back with %q (%v), want the persist flag named", read.fault, err)
	}
}

// the crash helper of killBorderOwner, which writes the filter in the
// namespace its environment names and waits to be killed
func TestBorderCrashHelper(t *testing.T) {
	path := os.Getenv(borderCrashNamespace)
	if path == "" {
		t.Skip("killBorderOwner runs the crash helper in a process of its own")
	}
	runtime.LockOSThread()
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Setns(fd, unix.CLONE_NEWNET); err != nil {
		t.Fatal(err)
	}
	be, err := newBorderBackend(nil, egress.BorderRuntime{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := startBorderFilter(overlay(t), entryRuntime(nil), be); err != nil {
		t.Fatal(err)
	}
	fmt.Println("written")
	// the parent kills this process, and a parent gone before it closes stdin
	_, _ = io.Copy(io.Discard, os.Stdin)
}

// killBorderOwner runs TestBorderCrashHelper in a process of its own, in the
// namespace of the calling thread, until it wrote the filter, and kills it
// with SIGKILL. A helper that prints no written within borderCrashHandshake
// fails t, and the helper dies with the calling thread, which EnterEmpty
// locked.
func killBorderOwner(t *testing.T) {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	helper := exec.Command(executable, "-test.run=^TestBorderCrashHelper$", "-test.v", "-test.timeout="+borderCrashTimeout.String())
	helper.Env = append(os.Environ(), fmt.Sprintf("%s=/proc/%d/task/%d/ns/net", borderCrashNamespace, os.Getpid(), unix.Gettid()))
	helper.Stderr = os.Stderr
	helper.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: unix.SIGKILL}
	stdin, err := helper.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := helper.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := helper.Start(); err != nil {
		t.Fatalf("start the crash helper: %v", err)
	}
	t.Cleanup(func() { _ = stdin.Close() })
	kill := func() {
		_ = helper.Process.Signal(unix.SIGKILL)
		_ = helper.Wait()
	}
	pipe, ok := stdout.(interface{ SetReadDeadline(time.Time) error })
	if !ok {
		kill()
		t.Fatalf("the crash helper's output %T takes no deadline", stdout)
	}
	if err := pipe.SetReadDeadline(time.Now().Add(borderCrashHandshake)); err != nil {
		kill()
		t.Fatal(err)
	}
	lines := bufio.NewScanner(stdout)
	var written []string
	for !slices.Contains(written, "written") && lines.Scan() {
		written = append(written, lines.Text())
	}
	kill()
	if !slices.Contains(written, "written") {
		t.Fatalf("the crash helper did not write the table within %s (%v):\n%s", borderCrashHandshake, lines.Err(), strings.Join(written, "\n"))
	}
}

// A table whose owner is killed stays, with every rule and element as the owner
// wrote it, and the next start adopts it without a write
func TestBorderRoundTripOutlivesAKilledOwner(t *testing.T) {
	if runtime.GOOS != "linux" || os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	killBorderOwner(t)
	conn, err := nftables.Dial()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if inetTables(t, conn) != 1 {
		t.Fatalf("table inet %s went with its owner", nftables.Table)
	}
	bus := events.New()
	rt := entryRuntime(bus)
	desired, sets, _ := newBorderFilter(overlay(t), rt, &fakeBorder{}).desired()
	if read, err := readBorder(conn, desired, sets); err != nil || read.fault != "" {
		t.Fatalf("after its owner was killed the kernel holds %v with the fault %q (%v), want %v", read.rules, read.fault, err, desired)
	}
	be, err := newBorderBackend(nil, egress.BorderRuntime{})
	if err != nil {
		t.Fatal(err)
	}
	f, err := startBorderFilter(overlay(t), rt, be)
	if err != nil {
		t.Fatalf("start an antispoof filter over the table a killed owner left: %v", err)
	}
	t.Cleanup(func() { _ = f.finish() })
	if passes := bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "antispoof.pass" }, 0); len(passes) != 0 {
		t.Errorf("the start over the table a killed owner left wrote it: %v", passes)
	}
}

// A table a killed owner left, which another writer then set dormant, carries
// no flag after the next start of the antispoof filter, which reads back as
// written. Where another writer also holds mesh_entry, a chain of
// borderRetired, by a jump of its own, the table carries no flag after the
// start either, the start is refused with that chain named, and the filter
// reads back with that chain as its fault.
func TestBorderNextStartWakesTheDormantTableAKilledOwnerLeft(t *testing.T) {
	if runtime.GOOS != "linux" || os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	for _, c := range []struct {
		name string
		held bool
	}{{"the filter's chains alone", false}, {"an earlier chain another writer holds", true}} {
		t.Run(c.name, func(t *testing.T) {
			netnstest.EnterEmpty(t)
			killBorderOwner(t)
			script := fmt.Sprintf("add table inet %s { flags dormant; }", nftables.Table)
			var want string
			if c.held {
				script = fmt.Sprintf("add chain inet %[1]s %[2]s; add chain inet %[1]s other; add rule inet %[1]s other jump %[2]s; ", nftables.Table, retiredEntry[0]) + script
				want = fmt.Sprintf("its chain %s is not one the filter writes, and chain other holds a rule going to it, so it stays until that rule goes", retiredEntry[0])
			}
			nftRun(t)(script)
			conn, err := nftables.Dial()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = conn.Close() })
			if tables, err := nftables.Tables(conn, nftables.Table); err != nil || !nftables.Dormant(tables, unix.NFPROTO_INET) {
				t.Fatalf("another writer left the table with %v (%v), want it dormant", tables, err)
			}
			rt := entryRuntime(events.New())
			desired, sets, _ := newBorderFilter(overlay(t), rt, &fakeBorder{}).desired()
			be, err := newBorderBackend(nil, egress.BorderRuntime{})
			if err != nil {
				t.Fatal(err)
			}
			f, err := startBorderFilter(overlay(t), rt, be)
			if err == nil {
				t.Cleanup(func() { _ = f.finish() })
			}
			switch {
			case !c.held && err != nil:
				t.Fatalf("start an antispoof filter over the dormant table a killed owner left: %v", err)
			case c.held && (err == nil || !strings.Contains(err.Error(), want)):
				t.Errorf("the start over the held chain returned %v, want its refusal naming %q", err, want)
			}
			if tables, err := nftables.Tables(conn, nftables.Table); err != nil || nftables.Dormant(tables, unix.NFPROTO_INET) {
				t.Errorf("after the next start the table is held with %v (%v), want it awake", tables, err)
			}
			if read, err := readBorder(conn, desired, sets); err != nil || read.fault != want {
				t.Errorf("after the next start the filter reads back with %q (%v), want %q", read.fault, err, want)
			}
		})
	}
}
