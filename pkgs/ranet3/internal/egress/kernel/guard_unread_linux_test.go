// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"os"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/nftables"
)

// guardedExit is a translator of both families over the real backend in an
// empty namespace, which no pass has run on
func guardedExit(t *testing.T) (*Translator, *natTables) {
	t.Helper()
	if os.Getuid() != 0 {
		t.Skip("the netlink network needs root in an empty namespace")
	}
	netnstest.EnterEmpty(t)
	return besideExit(t)
}

// besideExit is guardedExit in the namespace the test is in already
func besideExit(t *testing.T) (*Translator, *natTables) {
	t.Helper()
	rt := Runtime{Interface: "ranet0", Steered: true, Forwarding: func() (*bool, *bool) { return new(true), new(true) }, Sysctl: readsNothing, Hooks: unheard}
	be, err := newBackend(egress.Egress{}, rt)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = be.Close() })
	return newTranslator(egress.Egress{}, rt, be), be.(*natTables)
}

// passReady runs one pass and wants both families ready with no error
func passReady(t *testing.T, tr *Translator, what string) {
	t.Helper()
	err := tr.reconcile()
	if s := tr.Status(); err != nil || !s.Ready4 || !s.Ready6 || s.Err != "" {
		t.Fatalf("%s: the pass returned %v and the exit reads ready %v %v, %q, %q, want both families ready", what, err, s.Ready4, s.Ready6, s.Unready, s.Err)
	}
}

// passUnready runs one pass and wants neither family ready, for why, with an
// error naming cause
func passUnready(t *testing.T, tr *Translator, what, why, cause string) {
	t.Helper()
	err := tr.reconcile()
	if s := tr.Status(); err == nil || s.Ready4 || s.Ready6 || !strings.Contains(s.Unready, why) || !strings.Contains(s.Err, cause) {
		t.Fatalf("%s: the pass returned %v and the exit reads ready %v %v, %q, %q, want no family ready for %q with an error naming %q", what, err, s.Ready4, s.Ready6, s.Unready, s.Err, why, cause)
	}
}

// ownTables is the exit's own table and the guard's as far as the host holds
// them, read through a socket of its own
func ownTables(t *testing.T) []string {
	t.Helper()
	conn, err := nftables.Dial()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var held []string
	for _, name := range []string{nftables.Table, guardTable} {
		tables, err := nftables.Tables(conn, name)
		if err != nil {
			t.Fatal(err)
		}
		if len(tables) > 0 {
			held = append(held, name)
		}
	}
	return held
}

// An exit whose guard cannot be read is not ready, from its first pass on and
// after passes that read it, for as long as the read fails, and says why. Its
// debug view reads the chains, which are held all the while, without the guard.
func TestExitIsNotReadyWhileItsGuardIsUnread(t *testing.T) {
	const why = "its chains could not be read back"
	tr, n := guardedExit(t)
	refused := func([]Rule) (string, error) { return "", unix.EPERM }
	cause := "read source guard: " + unix.EPERM.Error()
	n.guard.read = refused
	for range 3 {
		passUnready(t, tr, "the guard unread from the start", why, cause)
	}
	if held := ownTables(t); len(held) != 0 {
		t.Errorf("an exit that never read its guard wrote %v, want nothing", held)
	}
	n.guard.read = n.guard.Read
	passReady(t, tr, "the guard read")
	n.guard.read = refused
	for range 3 {
		passUnready(t, tr, "the guard unread after a pass read it", why, cause)
	}
	debug := tr.Debug()
	if debug.ReadErr != "" || len(debug.Rules) == 0 || slices.ContainsFunc(debug.Rules, func(rule egress.RuleReading) bool { return !rule.Held || rule.Unread }) {
		t.Errorf("beside a guard it does not read the debug view reads %q and %+v, want every rule held", debug.ReadErr, debug.Rules)
	}
	if len(debug.Families) != 2 || slices.ContainsFunc(debug.Families, func(family egress.FamilyReading) bool { return family.Unwritten != why }) {
		t.Errorf("beside a guard it does not read the debug view judges the families %+v, want both not written since %q", debug.Families, why)
	}
	n.guard.read = n.guard.Read
	passReady(t, tr, "the guard read again")
}

// The guard reads back through the socket that owns its table alone, and the
// debug view through one of its own that asks nothing of the guard, so neither
// needs what a kernel may refuse the sockets that do not own the table
func TestGuardReadsThroughTheSocketThatOwnsItAlone(t *testing.T) {
	tr, n := guardedExit(t)
	passReady(t, tr, "the first pass")
	desired := n.written(tr.desired())
	conn := n.conn
	n.conn = nil
	fault, err := n.guard.Read(desired)
	n.conn = conn
	if err != nil || fault != "" {
		t.Errorf("without the exit's socket the guard reads back %q (%v), want as written", fault, err)
	}
	guard := n.guard
	n.guard = nil
	read, err := n.Read(desired)
	n.guard = guard
	if held, faulted, _ := flatten(read); err != nil || faulted || len(held) != len(desired) {
		t.Errorf("without the guard a debug read finds %+v (%v), want the %d rules as written", read, err, len(desired))
	}
}

// A guard whose lines went reads back with a fault for both families, and a
// fault of the exit's own chains goes ahead of it. The next pass writes both
// again.
func TestPassWritesAGuardThatReadsBackOtherwiseAgain(t *testing.T) {
	tr, n := guardedExit(t)
	passReady(t, tr, "the first pass")
	if err := n.guard.conn.Batch([]nftables.Request{guardChains[1].Flush(unix.NFPROTO_INET)}); err != nil {
		t.Fatal(err)
	}
	read, err := n.Rules(tr.desired())
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range []uint8{egress.FamilyIPv4, egress.FamilyIPv6} {
		if fault := read[family].fault; !strings.Contains(fault, guardChains[1].Name) {
			t.Errorf("with the guard's lines gone %s reads back with the fault %q, want one naming the guard's chain", egress.FamilyName(family), fault)
		}
	}
	if err := n.conn.Batch([]nftables.Request{forward.Flush(unix.NFPROTO_INET)}); err != nil {
		t.Fatal(err)
	}
	if read, err = n.Rules(tr.desired()); err != nil {
		t.Fatal(err)
	}
	for _, family := range []uint8{egress.FamilyIPv4, egress.FamilyIPv6} {
		if fault := read[family].fault; !strings.Contains(fault, "chain "+forward.Name+" ") {
			t.Errorf("with the lines of both gone %s reads back with the fault %q, want the one of the exit's own chain", egress.FamilyName(family), fault)
		}
	}
	passReady(t, tr, "the pass over a guard without lines")
	if fault, err := n.guard.Read(n.written(tr.desired())); err != nil || fault != "" {
		t.Errorf("after the pass the guard reads back %q (%v), want as written", fault, err)
	}
}
