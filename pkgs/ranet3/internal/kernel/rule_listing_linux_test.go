// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/nftables"
)

// listedFilter is a sourced filter on the tun device, whose name and first pair take the longest lines
func listedFilter(device string) sourcedFilter {
	return sourcedFilter{
		to:   []netip.Prefix{prefix("2001:db8:ffff:ffff:ffff:ffff:ffff:fffe/127"), prefix("2001:db8:1::/64")},
		from: []netip.Prefix{prefix("2001:db8:eeee:eeee:eeee:eeee:eeee:eeee/127"), prefix("2001:db8:2::/64")},
		tun:  device,
	}
}

// writtenRules is the body of each rule requests write
func writtenRules(requests []nftables.Request) (bodies [][]byte) {
	for _, request := range requests {
		if request.Kind == nftables.Command(unix.NFT_MSG_NEWRULE) {
			bodies = append(bodies, request.Body)
		}
	}
	return bodies
}

// listedRequests is the write of the sourced filter and of the kill switch, each apart
func listedRequests(t *testing.T) map[string][]nftables.Request {
	t.Helper()
	sourced, err := listedFilter("ranetfifteenchr").batch(nftables.Contents{}, false)
	if err != nil {
		t.Fatal(err)
	}
	fallback, err := fallbackBatch(fallbackSample, nftables.Contents{}, false)
	if err != nil {
		t.Fatal(err)
	}
	return map[string][]nftables.Request{"the sourced filter": sourced, "the kill switch": fallback}
}

// Each rule of the sourced filter and of the kill switch fits the smallest
// buffer the kernel dumps by, so a dump lists it however short memory is
func TestRulesFitTheSmallestDump(t *testing.T) {
	for name, requests := range listedRequests(t) {
		t.Run(name, func(t *testing.T) { netnstest.RulesFitAPage(t, writtenRules(requests)) })
	}
}

// The kernel dumps each of those rules in no more bytes than counted for it
func TestNetlinkRulesDumpAsCounted(t *testing.T) {
	rootRulePlatform(t, "ranetlist0")
	another := anotherWriter(t)
	var bodies [][]byte
	for _, requests := range listedRequests(t) {
		another(requests...)
		bodies = append(bodies, writtenRules(requests)...)
	}
	netnstest.RulesDumpAsCounted(t, bodies)
}

// listing has plat write and read the sourced filter through conn while do runs
func listing(t *testing.T, plat *netlinkPlatform, conn *nftables.Conn, do func()) {
	t.Helper()
	if _, err := plat.watchSourced(); err != nil {
		t.Fatal(err)
	}
	own := plat.sourcedWatch.conn
	plat.sourcedWatch.conn = conn
	defer func() { plat.sourcedWatch.conn = own }()
	do()
}

// Where the kernel dumps by the page, a pass stands the sourced filter and
// reads it back as written, the next pass leaves it as it is, and the
// withdrawal takes it whole, its table too
func TestNetlinkSourcedFilterListsByThePage(t *testing.T) {
	const device = "ranetlist0"
	plat, s := rootRulePlatform(t, device), listedFilter(device)
	reader := switchReader(t)
	listing(t, plat, onePage(switchReader(t)), func() {
		if err := plat.standSourcedFilter(s.tun, s.to, s.from); err != nil {
			t.Errorf("the pass that writes the filter: %v", err)
		}
		written := generationOf(t, reader)
		if err := plat.standSourcedFilter(s.tun, s.to, s.from); err != nil {
			t.Errorf("the pass that finds the filter: %v", err)
		}
		if moved := generationOf(t, reader) - written; moved != 0 {
			t.Errorf("the pass that finds the filter wrote %d transactions, want none", moved)
		}
	})
	if _, err := plat.sourcedFilterHeld.Withdraw(onePage(switchReader(t)), sourcedScope); err != nil {
		t.Errorf("withdraw the filter: %v", err)
	}
	if tables, err := nftables.Tables(reader, nftables.Table); err != nil || len(tables) != 0 {
		t.Errorf("the withdrawal left the tables %v (%v), want none", tables, err)
	}
}

// Where the kernel dumps by the page, a pass over a table another writer set
// dormant, which holds no kill switch whose write would wake it, stands the
// sourced filter, reads it back as written and wakes the table
func TestNetlinkSourcedFilterListedByThePageWakesADormantTable(t *testing.T) {
	const device = "ranetlist0"
	plat, s := rootRulePlatform(t, device), listedFilter(device)
	flaggedTable(t, unix.NFT_TABLE_F_DORMANT, false, nil)
	reader := switchReader(t)
	if tables, err := nftables.Tables(reader, nftables.Table); err != nil || !nftables.Dormant(tables, unix.NFPROTO_INET) {
		t.Fatalf("another writer left the table with %v (%v), want it dormant", tables, err)
	}
	listing(t, plat, onePage(switchReader(t)), func() {
		if err := plat.standSourcedFilter(s.tun, s.to, s.from); err != nil {
			t.Errorf("the pass over the dormant table: %v", err)
		}
	})
	if tables, err := nftables.Tables(reader, nftables.Table); err != nil || nftables.Dormant(tables, unix.NFPROTO_INET) {
		t.Errorf("the pass left the table with %v (%v), want it awake", tables, err)
	}
	if held := plat.readSourcedFilter(); held.State != "held" {
		t.Errorf("behind the pass over the dormant table the filter reads %+v, want it held", held)
	}
}

// generationOf is the generation of conn's namespace, which each transaction
// moves by one
func generationOf(t *testing.T, conn *nftables.Conn) uint32 {
	t.Helper()
	generation, err := conn.Generation()
	if err != nil {
		t.Fatal(err)
	}
	return generation
}

// olderDirect is direct, sourcedDirect's, as a version before it fitted a page
// wrote it, which loads and masks each byte of the two addresses apart
func olderDirect(direct sourcedLine) sourcedLine {
	line := sourcedLine{Line: nftables.Line{Spec: direct.Spec, Expressions: [][]byte{nftables.RouteNextHop6(nftables.Word(4))}}, sets: direct.sets}
	for i, set := range direct.sets {
		word, in := uint32(15-i)/4, (15-i)%4
		mask := make([]byte, 4)
		mask[in] = 0xff
		line.Expressions = append(line.Expressions,
			nftables.NetworkLoadInto(nftables.Word(0), ipv6DestinationOffset+4*word, 4),
			nftables.BitwiseInto(nftables.Word(0), nftables.Word(0), mask),
			nftables.BitwiseInto(nftables.Word(4+word), nftables.Word(1), mask),
			nftables.LookupFrom(set.Set, nftables.Word(0), false))
	}
	line.Expressions = append(line.Expressions, nftables.Expression("counter", nil), nftables.Verdict(nftables.Accept))
	return line
}

// An older version's filter, whole but for the form of its direct line, reads
// as different at the first pass, which writes this version's over it in one
// transaction, so no packet meets the check without a drop at its end, whether
// the kernel dumps by the page or by more
func TestNetlinkSourcedFilterOfAnOlderVersionIsWrittenAnew(t *testing.T) {
	const device = "ranetlist0"
	plat, s := rootRulePlatform(t, device), listedFilter(device)
	another, reader := anotherWriter(t), switchReader(t)
	for _, paged := range []bool{true, false} {
		conn := switchReader(t)
		if paged {
			onePage(conn)
		}
		lines := s.lines(nftables.Table)
		check := lines[1]
		check[2] = olderDirect(check[2])
		requests, err := sourcedRequests(sourcedContents.Rewrite(unix.NFPROTO_INET, nftables.Contents{}), sourcedContents.Chains, lines)
		if err != nil {
			t.Fatal(err)
		}
		another(requests...)
		older := generationOf(t, reader)
		listing(t, plat, conn, func() {
			if err := plat.standSourcedFilter(s.tun, s.to, s.from); err != nil {
				t.Errorf("the first pass over an older version's filter, dumped by the page %v: %v", paged, err)
			}
		})
		if moved := generationOf(t, reader) - older; moved != 1 {
			t.Errorf("the first pass over an older version's filter, dumped by the page %v, wrote %d transactions, want one", paged, moved)
		}
		if held := plat.readSourcedFilter(); held.State != "held" {
			t.Errorf("behind the first pass over an older version's filter, dumped by the page %v, the filter reads %+v, want it held", paged, held)
		}
	}
}
