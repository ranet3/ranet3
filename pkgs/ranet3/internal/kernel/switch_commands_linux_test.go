// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/nftables"
)

// The texts for a switch another instance left say how to find its rules, whose protocol only that instance's file gives. An older
// version's, which no start takes, has a way for a start that asks for the switch, too, and it keeps the host closed. A start without a
// reconciler opens the host, so its text has that way alone.
func TestWaysPastAnotherInstancesSwitchCanStopBehindAnyCommand(t *testing.T) {
	beside := func(older bool, text string) func(*testing.T) (*Reconciler, *managedKernel, string) {
		return func(t *testing.T) (*Reconciler, *managedKernel, string) {
			r, k := managedHarness(t, &ExitMode{Fallback: FallbackUplink}, false)
			k.lost = older
			return r, k, text
		}
	}
	for _, left := range []handedSwitch{
		{name: "an ended instance's", keeps: "start RANet3 again", stands: beside(false, errEnded.Error())},
		{name: "an older version's", keeps: "delete its chains alone and start RANet3 again", older: true, stands: beside(true, errUnmarked.Error())},
		{name: "one a start without a reconciler cannot delete", stands: beside(false, leftForm(nil, DefaultProtocol, unix.EBUSY).fix)},
	} {
		stopsBehindEach(t, left, writersRules, unlistedRules(DefaultProtocol))
	}
}

// The warning of a switch this process leaves alone gives the ways past it once, though the refusal it is made of holds them too, for an
// answer that has no other place for them
func TestWarningOfAnotherInstancesSwitchGivesItsWaysOnce(t *testing.T) {
	for _, conflict := range []*switchConflict{errEnded, errUnmarked} {
		left := foreignRefusal{text: conflict.Error(), fix: conflict.fix}
		line := saidOf(t, warnsOfLeft, func() { warnFallbackLeft(leftForm(nil, DefaultProtocol, left), left) })
		if n := strings.Count(line, conflict.fix); n != 1 || !strings.Contains(line, conflict.why) || !strings.Contains(left.Error(), conflict.fix) {
			t.Errorf("the warning gives the ways %d times, want once, and the cause:\n%s", n, line)
		}
	}
}

// Chains read as ones no start takes only where they lack this version's mark and nothing else stands in a start's way. Beside a lock
// table that no socket owns a start says what does, and takes neither the chains nor the rules.
func TestNetlinkSwitchChainsReadAsAnOlderVersionsOnlyBesideNoLock(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	reader, o := switchReader(t), openSwitch(t)
	reads := func(when string, stand, older bool) {
		t.Helper()
		if gotStand, gotOlder := o.chains(); gotStand != stand || gotOlder != older {
			t.Errorf("%s the chains read as standing %t and older %t, want %t and %t", when, gotStand, gotOlder, stand, older)
		}
	}
	reads("with none there", false, false)
	writeLastLines(t, reader, unmarkedDrop)
	reads("with an older version's there", true, true)
	if err := reader.Batch([]nftables.Request{nftables.NewTable(unix.NFPROTO_INET, switchTable)}); err != nil {
		t.Fatal(err)
	}
	reads("beside a lock table without an owner", true, false)
	if err := reader.Batch([]nftables.Request{nftables.DeleteTable(unix.NFPROTO_INET, switchTable)}); err != nil {
		t.Fatal(err)
	}
	writeLastLines(t, reader, fallbackDrop)
	reads("with this version's there", true, false)
	if err := o.conn.Close(); err != nil {
		t.Fatal(err)
	}
	reads("where they do not read", true, false)
}
