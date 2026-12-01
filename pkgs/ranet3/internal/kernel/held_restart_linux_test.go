// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netstack"
)

// heldRestartAddresses are the signed host addresses the restart row holds, outside the lab's overlay, each under a route of
// main's longer than /0 by the uplink and under a route of the mesh's shorter than that
var heldRestartAddresses = []netip.Addr{netip.MustParseAddr("45.0.5.9"), netip.MustParseAddr("2a01:e5::9")}

// heldRestartCell is a lookup of a held address the restart row asks after each write: with no source, and from the uplink's
// address, which 5405 sends to main in modes 2 and 3, its family, and the route of main's that answers it with no hold
type heldRestartCell struct {
	key    string
	cell   stagedCell
	family Family
	cover  string
}

var heldRestartCells = []heldRestartCell{
	{key: "h0/4", cell: stagedCell{dst: "45.0.5.9"}, family: FamilyIPv4, cover: "45.0.5.0/24"},
	{key: "hU/4", cell: stagedCell{src: "198.51.100.2", dst: "45.0.5.9"}, family: FamilyIPv4, cover: "45.0.5.0/24"},
	{key: "h0/6", cell: stagedCell{dst: "2a01:e5::9"}, family: FamilyIPv6, cover: "2a01:e5::/48"},
	{key: "hU/6", cell: stagedCell{src: "2001:db8:a::2", dst: "2a01:e5::9"}, family: FamilyIPv6, cover: "2a01:e5::/48"},
}

// heldAnswer is where the kernel sends c: Fh refused by an unreachable route, Fn by an unreachable rule, Fi refused as invalid, or
// the device and the matched prefix it leaves by
func heldAnswer(c stagedCell) string {
	conn, err := dialNetlink()
	if err != nil {
		return "err " + err.Error()
	}
	defer conn.Close()
	var src netip.Addr
	if c.src != "" {
		src = netip.MustParseAddr(c.src)
	}
	route, indexes, err := matchedRoute(conn, src, netip.MustParseAddr(c.dst), 0, 0, 0)
	switch {
	case errors.Is(err, unix.EHOSTUNREACH):
		return "Fh"
	case errors.Is(err, unix.ENETUNREACH):
		return "Fn"
	case errors.Is(err, unix.EINVAL):
		return "Fi"
	case err != nil:
		return "err " + err.Error()
	case len(indexes) == 0:
		return "no hop"
	}
	link, err := conn.link(indexes[0], "")
	if err != nil {
		return "err " + err.Error()
	}
	return "dev " + link.name + " " + route.Prefix.String()
}

// heldAnswers is every cell's answer now, each logged as `lookup <block> <state>: <cell> <answer>` for a script to read
func heldAnswers(t *testing.T, block, state string) map[string]string {
	t.Helper()
	got := map[string]string{}
	for _, c := range heldRestartCells {
		got[c.key] = heldAnswer(c.cell)
		t.Logf("lookup %s %s: %s %s", block, state, c.key, got[c.key])
	}
	return got
}

// A node restarted with a membership hold refuses each held address from its start's release on, against a route of main's
// longer than /0 covering the address and from the uplink's address, which 5405 sends to main in modes 2 and 3. The lab's node
// runs with the hold, stops, which leaves the down set, and a reconciler built as a process starting anew builds one is handed the
// hold before its first pass, as the client's start hands it, with the mesh's table holding the address's unreachable route as the
// speaker's hold rebuilds it. After each rule and route write of that pass a lookup is refused, or leaves as it did on the stopped
// node while its family's exact-key pair does not stand yet, or, once the pair stands, goes into the mesh's table where the hold's
// route is not in yet. The pair of each family stands before the release's commit point, the first delete of a rule of the down
// set. Once the pass is done every lookup ends at the hold's unreachable route.
func heldRestart(t *testing.T, block stagedBlock) {
	l := newStagedLab(t, block)
	if err := l.r.reconcile(); err != nil {
		t.Fatalf("the running pass: %v", err)
	}
	for _, c := range heldRestartCells {
		if got := heldAnswer(c.cell); got != "dev up0 "+c.cover {
			t.Fatalf("with no hold %s answers %s, not main's %s by the uplink, so the row shows nothing", c.key, got, c.cover)
		}
	}
	for _, address := range heldRestartAddresses {
		l.routes.Set(netip.Prefix{}, netip.PrefixFrom(address, address.BitLen()), netstack.Unreachable)
	}
	if err := l.r.SetHeld(heldRestartAddresses); err != nil {
		t.Fatal(err)
	}
	if err := l.r.reconcile(); err != nil {
		t.Fatalf("the pass with the hold: %v", err)
	}
	for key, got := range heldAnswers(t, block.name, "running") {
		if got != "Fh" {
			t.Errorf("the running node with the hold answers %s for %s, want Fh", got, key)
		}
	}
	l.stop(t)
	down := heldAnswers(t, block.name, "stopped")

	l.r = l.reconciler()
	if err := l.r.SetHeld(heldRestartAddresses); err != nil {
		t.Fatal(err)
	}
	pair := heldRules(l.tbl.ID, heldRestartAddresses)
	writes, commitAt := 0, 0
	pairAt := map[Family]int{}
	check := func(write string) {
		writes++
		standing := rulesNow(t)
		stands := map[Family]bool{}
		for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
			stands[family] = !slices.ContainsFunc(pair, func(rule Rule) bool { return rule.Family == family && !holding(standing, rule) })
			if stands[family] && pairAt[family] == 0 {
				pairAt[family] = writes
			}
		}
		if commitAt == 0 && strings.Contains(write, "delete priority 3276") && !strings.HasSuffix(write, "(failed)") {
			commitAt = writes
		}
		for _, c := range heldRestartCells {
			got := heldAnswer(c.cell)
			t.Logf("lookup %s restart write %d %s: %s %s pair=%v", block.name, writes, write, c.key, got, stands[c.family])
			switch {
			case got == "Fh" || got == "Fn":
			case strings.HasPrefix(got, "dev up0 "):
				if stands[c.family] || got != down[c.key] {
					t.Errorf("after %s %s leaves by main: %s, the pair standing %v, the stopped node answering %s", write, c.key, got, stands[c.family], down[c.key])
				}
			case strings.HasPrefix(got, "dev "+stagedMesh+" "):
				if !stands[c.family] {
					t.Errorf("after %s, before the pair stands, %s goes into the mesh: %s", write, c.key, got)
				}
			default:
				t.Errorf("after %s %s answers %s, want the hold, the mesh's table or the stopped node's %s", write, c.key, got, down[c.key])
			}
		}
	}
	l.plat.set(func(p *stagedPlatform) { p.after, p.routeAfter = check, check })
	err := l.r.reconcile()
	l.plat.set(func(p *stagedPlatform) { p.after, p.routeAfter = nil, nil })
	if err != nil {
		t.Fatalf("the restarted pass: %v", err)
	}
	t.Logf("restart %s: %d writes, the ipv4 pair standing from write %d and the ipv6 pair from write %d, the commit point at write %d", block.name, writes, pairAt[FamilyIPv4], pairAt[FamilyIPv6], commitAt)
	if commitAt == 0 {
		t.Error("the restarted pass deleted no rule of the down set, so it never passed the release's commit point")
	}
	for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
		switch {
		case pairAt[family] == 0:
			t.Errorf("the restarted pass never stood the %s pair", family)
		case commitAt != 0 && pairAt[family] > commitAt:
			t.Errorf("the %s pair stood at write %d, after the release's commit point at write %d", family, pairAt[family], commitAt)
		}
	}
	for key, got := range heldAnswers(t, block.name, "restarted") {
		if got != "Fh" {
			t.Errorf("the restarted node answers %s for %s, want Fh", got, key)
		}
	}
}

func TestNetlinkHeldRestartModeOff(t *testing.T)           { heldRestart(t, stagedOff) }
func TestNetlinkHeldRestartUplinkLiveDefault(t *testing.T) { heldRestart(t, stagedUpLive) }
func TestNetlinkHeldRestartNoneLiveDefault(t *testing.T)   { heldRestart(t, stagedNoLive) }
func TestNetlinkHeldRestartModeThree(t *testing.T)         { heldRestart(t, stagedVia) }
