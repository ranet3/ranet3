// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/nftables"
	"ranet3.com/pkgs/ranet3/schema"
)

// The tests of this file rename an owner's chain out of its names as another
// writer, as nft's rename does, which nf_tables notifies as a NEWCHAIN naming
// the new name alone, against a real kernel in a namespace each made itself.

// renamedAway is the name a test renames chain to, outside every owner's names
func renamedAway(chain string) string { return "renamed_" + chain }

// dialAnother is a socket of the test's own, closed when the test ends
func dialAnother(t *testing.T) *nftables.Conn {
	t.Helper()
	conn, err := nftables.Dial()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// writeAs commits requests through conn as another writer, what naming them
func writeAs(t *testing.T, conn *nftables.Conn, what string, requests ...nftables.Request) {
	t.Helper()
	if err := conn.Batch(requests); err != nil {
		t.Fatalf("%s as another writer: %v", what, err)
	}
}

// renameChain renames chain of this tool's inet table to name through conn,
// by the handle a dump finds it under, as nft's rename sends it
func renameChain(t *testing.T, conn *nftables.Conn, chain, name string) {
	t.Helper()
	replies, err := conn.Dump(nftables.Command(unix.NFT_MSG_GETCHAIN), nftables.PutNfgenmsg(nil, unix.NFPROTO_INET))
	if err != nil {
		t.Fatalf("dump the chains: %v", err)
	}
	var handle []byte
	for _, reply := range replies {
		var table, held string
		var value []byte
		for kind, attribute := range reply.Attributes(nftables.SizeofNfgenmsg) {
			switch kind {
			case unix.NFTA_CHAIN_TABLE:
				table = unix.ByteSliceToString(attribute)
			case unix.NFTA_CHAIN_NAME:
				held = unix.ByteSliceToString(attribute)
			case unix.NFTA_CHAIN_HANDLE:
				value = slices.Clone(attribute)
			}
		}
		if table == nftables.Table && held == chain {
			handle = value
		}
	}
	if handle == nil {
		t.Fatalf("the table holds no chain %s", chain)
	}
	body := netlink.PutAttrString(nftables.PutNfgenmsg(nil, unix.NFPROTO_INET), unix.NFTA_CHAIN_TABLE, nftables.Table)
	body = netlink.PutAttr(body, unix.NFTA_CHAIN_HANDLE, handle)
	body = netlink.PutAttrString(body, unix.NFTA_CHAIN_NAME, name)
	writeAs(t, conn, fmt.Sprintf("rename chain %s to %s", chain, name), nftables.Request{Kind: nftables.Command(unix.NFT_MSG_NEWCHAIN), Body: body})
}

// renameAwayAndFlush renames chain out of every owner's names through conn,
// then flushes it under the new name in a transaction of its own, which
// nf_tables notifies as a DELRULE naming the new name
func renameAwayAndFlush(t *testing.T, conn *nftables.Conn, chain string) {
	t.Helper()
	renameChain(t, conn, chain, renamedAway(chain))
	writeAs(t, conn, "flush chain "+renamedAway(chain), nftables.Chain{Table: nftables.Table, Name: renamedAway(chain)}.Flush(unix.NFPROTO_INET))
}

// deleteRenamed deletes the chain renameAwayAndFlush left under chain's new
// name, which no owner holds once the rename has taken it out of its names
func deleteRenamed(t *testing.T, conn *nftables.Conn, chain string) {
	t.Helper()
	writeAs(t, conn, "delete chain "+renamedAway(chain), nftables.Chain{Table: nftables.Table, Name: renamedAway(chain)}.Delete(unix.NFPROTO_INET))
}

// putsBackRenamedChains runs f past its first pass, where no sweep comes
// within notificationWait, so only a wake explains a pass, renames each of
// chains out of every owner's names and flushes it as another writer, and
// requires f to report not ready and then ready and the kernel to hold the
// chain as f writes it
func putsBackRenamedChains(t *testing.T, f *BorderFilter, bus *events.Bus, chains ...string) {
	t.Helper()
	desired, sets, _ := f.desired()
	f.sweep = lateSweep
	runBorder(t, f)
	conn, another := dialAnother(t), dialAnother(t)
	for _, chain := range chains {
		what := fmt.Sprintf("renamed chain %s to %s and flushed it", chain, renamedAway(chain))
		mark := len(readyMoves(bus))
		renameAwayAndFlush(t, another, chain)
		for deadline := time.Now().Add(notificationWait); ; time.Sleep(passPoll) {
			moved := readyMoves(bus)[mark:]
			if len(moved) >= 2 && moved[0] == "false" && moved[len(moved)-1] == "true" {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("after another writer %s the filter's readiness moved %q, want not ready and then ready", what, moved)
			}
		}
		// read on the test's own socket, since the running filter's passes use the backend's
		if read, err := readBorder(conn, desired, sets); err != nil || read.fault != "" {
			t.Fatalf("after another writer %s the kernel holds %v with the fault %q (%v), want %v", what, read.rules, read.fault, err, desired)
		}
		deleteRenamed(t, another, chain)
	}
}

// Another writer's rename of the antispoof chain or of the entry chain to a
// name outside every owner's, then its flush of the chain under that name,
// wakes the running filter, which reports not ready until the pass that
// follows, with no sweep due, writes the chain back, and then ready
func TestBorderPutsBackAChainRenamedAwayAndFlushed(t *testing.T) {
	if runtime.GOOS != "linux" || os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	be, err := newBorderBackend(nil, egress.BorderRuntime{})
	if err != nil {
		t.Fatalf("open the antispoof filter's backend: %v", err)
	}
	bus := events.New()
	f, err := startBorderFilter(overlay(t), entryRuntime(bus), be)
	if err != nil {
		t.Fatalf("start the antispoof filter: %v", err)
	}
	putsBackRenamedChains(t, f, bus, BorderChain, EntryChain)
}

// A filter started over the chains an earlier one left, whose first pass
// finds them as written and writes nothing, so its monitor reads no
// notification of them, still wakes for another writer's rename of the
// antispoof chain out of its names and the flush after, by the handle the
// read at the monitor's start found, and writes the chain back
func TestBorderPutsBackAChainRenamedAwayAfterAStartThatFoundItWritten(t *testing.T) {
	if runtime.GOOS != "linux" || os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	earlier, err := newBorderBackend(nil, egress.BorderRuntime{})
	if err != nil {
		t.Fatalf("open the earlier filter's backend: %v", err)
	}
	if _, err := startBorderFilter(overlay(t), entryRuntime(nil), earlier); err != nil {
		t.Fatalf("start the earlier filter: %v", err)
	}
	// it leaves its chains and sets, as it does after the mesh failed
	if err := earlier.Leave(); err != nil {
		t.Fatalf("leave the earlier filter's chains: %v", err)
	}
	be, err := newBorderBackend(nil, egress.BorderRuntime{})
	if err != nil {
		t.Fatalf("open the antispoof filter's backend: %v", err)
	}
	bus := events.New()
	f, err := startBorderFilter(overlay(t), entryRuntime(bus), be)
	if err != nil {
		t.Fatalf("start the antispoof filter over the earlier one's chains: %v", err)
	}
	if !f.found {
		t.Fatal("the first pass did not find the chains the earlier filter left")
	}
	if wrote := bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "antispoof.pass" }, 0); len(wrote) != 0 {
		t.Fatalf("the first pass wrote over the chains the earlier filter left: %v", wrote)
	}
	putsBackRenamedChains(t, f, bus, BorderChain)
}

// Another writer's rename of each of the translator's chains to a name outside
// every owner's, then its flush of the chain under that name, wakes the
// running translator, which reports both families not ready until the pass
// that follows, with no sweep due, writes the chains back, and then both ready
func TestNftablesPutsBackAChainRenamedAwayAndFlushed(t *testing.T) {
	if runtime.GOOS != "linux" || os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	var mu sync.Mutex
	var told []string
	entries := func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(told)
	}
	rt := Runtime{
		Interface:  "ranet0",
		Steered:    true,
		Forwarding: func() (*bool, *bool) { return new(true), new(true) },
		Sysctl:     readsNothing,
		Ready: func(v4, v6, _ bool) {
			mu.Lock()
			defer mu.Unlock()
			told = append(told, fmt.Sprintf("ready %v %v", v4, v6))
		},
		Republish: unheard.Republish,
	}
	// no sweep comes within notificationWait, so only a wake explains a pass
	cfg := egress.Egress{Sweep: schema.Duration(lateSweep)}
	be, err := newBackend(cfg, rt)
	if err != nil {
		t.Fatalf("open the nftables backend: %v", err)
	}
	requireEmptyRuleset(t, be)
	// a backend of its own reads the chains back, since the run goroutine holds be's socket
	check, err := newBackend(cfg, rt)
	if err != nil {
		t.Fatalf("open a second nftables backend: %v", err)
	}
	t.Cleanup(func() { _ = check.Close() })
	reader := check.(*natTables)
	tr := newTranslator(cfg, meshGone(rt), be)
	desired := tr.desired()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- tr.Run(ctx) }()
	moved := func(what string, mark int, want ...string) {
		t.Helper()
		for deadline := time.Now().Add(notificationWait); ; time.Sleep(passPoll) {
			got := entries()[mark:]
			if len(got) >= len(want) && slices.Equal(got[:1], want[:1]) && got[len(got)-1] == want[len(want)-1] {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: the translator went %q, want %q", what, got, want)
			}
		}
	}
	moved("the first pass", 0, "ready true true")
	another := dialAnother(t)
	for _, chain := range translatorChains {
		what := fmt.Sprintf("another writer renamed chain %s to %s and flushed it", chain.Name, renamedAway(chain.Name))
		mark := len(entries())
		renameAwayAndFlush(t, another, chain.Name)
		moved(what, mark, "ready false false", "ready true true")
		read, err := reader.read(reader.conn, desired, true)
		if _, faulted, remake := flatten(read); err != nil || faulted || remake {
			t.Fatalf("%s: after the pass the chains read back as %+v (%v), want %v as written", what, read, err, desired)
		}
		deleteRenamed(t, another, chain.Name)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("stop the translator: %v", err)
	}
	requireEmptyRuleset(t, check)
}

// Another writer's rename of the translator's or the filter's chain out of its
// names wakes that owner, by the chain's handle, and its rename back wakes it
// again, by name, and neither wakes the other of the two. The kill switch wakes
// for every chain made, renamed or deleted in the table, one of no owner's too,
// whose rules and flush wake none of the three.
func TestOwnersWakeForTheirOwnChainRenamedAwayAlone(t *testing.T) {
	if runtime.GOOS != "linux" || os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	_, be, filterBackend, _, switchConn := startOwners(t)
	switchMonitor, err := nftables.OpenMonitor(switchConn, switchScope)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = switchMonitor.Close() })
	monitors := map[string]<-chan struct{}{"translator": be.Changed(), "filter": filterBackend.Changed(), "switch": switchMonitor.Changed()}
	for _, changed := range monitors {
		for woke(changed) {
		}
	}
	expect := func(what string, want ...string) {
		t.Helper()
		for name, changed := range monitors {
			if got := woke(changed); got != slices.Contains(want, name) {
				t.Errorf("%s woke the %s %v, want %v", what, name, got, slices.Contains(want, name))
			}
		}
	}
	another := dialAnother(t)
	const unowned = "unowned"
	writeAs(t, another, "make chain "+unowned, nftables.Chain{Table: nftables.Table, Name: unowned, Hook: nftables.NoHook}.Create(unix.NFPROTO_INET))
	expect("another writer's chain of no owner's made", "switch")
	renameChain(t, another, unowned, renamedAway(unowned))
	expect("that chain renamed", "switch")
	writeAs(t, another, "add a rule to chain "+renamedAway(unowned), anotherWritersAccept(unix.NFPROTO_INET, renamedAway(unowned)))
	expect("a rule written in it")
	writeAs(t, another, "flush chain "+renamedAway(unowned), nftables.Chain{Table: nftables.Table, Name: renamedAway(unowned)}.Flush(unix.NFPROTO_INET))
	expect("its flush")
	deleteRenamed(t, another, unowned)
	expect("its deletion", "switch")
	for chain, owner := range map[string]string{BorderChain: "filter", EntryChain: "filter", LimitChain: "translator", forward6.Name: "translator", ChainName: "translator", "fallback": "switch"} {
		renameChain(t, another, chain, renamedAway(chain))
		expect(fmt.Sprintf("another writer's rename of chain %s to %s", chain, renamedAway(chain)), owner, "switch")
		renameChain(t, another, renamedAway(chain), chain)
		expect(fmt.Sprintf("its rename of chain %s back", renamedAway(chain)), owner, "switch")
	}
}
