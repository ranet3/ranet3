// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/netlink"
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

// refuseOwnerFlag has n's probe of the owner flag answered as a kernel without
// the flag answers it, and returns how often it was asked
func refuseOwnerFlag(n *natTables) *int {
	send, asked := n.guard.batch, 0
	n.guard.batch = func(requests []nftables.Request) error {
		if bytes.Equal(requests[0].Body, ownerProbe()[0].Body) {
			asked++
			return &nftables.Refused{Request: 0, Err: unix.EOPNOTSUPP}
		}
		return send(requests)
	}
	return &asked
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

// ownTables is the exit's own tables, the guard's and its probe's that the host
// holds, read through a socket of its own
func ownTables(t *testing.T) []string {
	t.Helper()
	conn, err := nftables.Dial()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var held []string
	for _, name := range []string{nftables.Table, guardTable, guardProbe} {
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

// The probe of the owner flag is one table made twice with the flag, each
// under NLM_F_EXCL, under a name no table of the exit's has, so the kernel
// refuses it whatever it makes of the flag
func TestOwnerProbeIsRefusedWhateverTheKernelMakesOfTheFlag(t *testing.T) {
	requests := ownerProbe()
	if len(requests) != 2 {
		t.Fatalf("the probe holds %d requests, want one table made twice", len(requests))
	}
	want := tableWithFlags(guardProbe, guardOwnerFlag)
	for i, request := range requests {
		if request.Kind != want.Kind || request.Flags != unix.NLM_F_CREATE|unix.NLM_F_EXCL || !bytes.Equal(request.Body, want.Body) {
			t.Errorf("request %d of the probe is %+v, want its table made with the flag under NLM_F_EXCL", i, request)
		}
	}
	if guardProbe == guardTable || guardProbe == nftables.Table {
		t.Errorf("the probe's table %s is one of the exit's", guardProbe)
	}
}

// The host's answer to the probe is learned with nothing committed, so no writer
// that watches the ruleset hears of it
func TestLearningTheOwnerFlagCommitsNothing(t *testing.T) {
	_, n := guardedExit(t)
	before := generation(t, n)
	if err := n.guard.learnOwner(); err != nil {
		t.Fatal(err)
	}
	if after := generation(t, n); after != before {
		t.Errorf("the probe moved the generation from %d to %d, want nothing committed", before, after)
	}
	if held := ownTables(t); len(held) != 0 {
		t.Errorf("after the probe the host holds %v, want nothing", held)
	}
}

// ownerTaken reads the flag taken from the refusal of the second table with
// EEXIST alone, and absent from that of the first with EOPNOTSUPP or EINVAL
// alone. Every other answer, of the kernel or of the socket, is an error.
func TestOwnerTakenReadsTheProbesAnswer(t *testing.T) {
	for _, c := range []struct {
		answer error
		takes  bool
		err    bool
	}{
		{&nftables.Refused{Request: 1, Err: unix.EEXIST}, true, false},
		{&nftables.Refused{Request: 0, Err: unix.EOPNOTSUPP}, false, false},
		{&nftables.Refused{Request: 0, Err: unix.EINVAL}, false, false},
		{&nftables.Refused{Request: 0, Err: unix.EEXIST}, false, true},
		{&nftables.Refused{Request: 0, Err: unix.EPERM}, false, true},
		{&nftables.Refused{Request: 0, Err: unix.ENOMEM}, false, true},
		{&nftables.Refused{Request: 1, Err: unix.EOPNOTSUPP}, false, true},
		{&nftables.Refused{Request: 1, Err: unix.EINVAL}, false, true},
		{&nftables.Refused{Request: -1, Err: unix.EOPNOTSUPP}, false, true},
		{&nftables.CommitUnknown{Err: unix.ENOBUFS}, false, true},
		{fmt.Errorf("wrapped: %w", unix.EOPNOTSUPP), false, true},
		{nil, false, true},
	} {
		takes, err := ownerTaken(c.answer)
		if takes != c.takes || (err != nil) != c.err {
			t.Errorf("the answer %v reads the flag taken %v with the error %v, want taken %v and an error %v", c.answer, takes, err, c.takes, c.err)
		}
	}
}

// A probe that fails or is cut short tells nothing of the owner flag: another
// socket's or another writer's table under its name, a probe never sent, or one
// sent whose answers are lost. The exit then writes neither its guard nor its
// chains and is not ready, pass after pass, no table of the probe's is left, and
// the pass after the cause is gone asks again and is ready.
func TestExitIsNotReadyUntilTheOwnerFlagIsLearned(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the netlink network needs root in an empty namespace")
	}
	const why = "was written"
	cause := errOwnerUnlearned.Error()
	for _, c := range []struct {
		name string
		// held is the tables the host holds while the cause stands
		held []string
		// fail sets the cause up and returns what takes it away
		fail func(t *testing.T, n *natTables) (mend func())
	}{
		{"another socket owns its table", []string{guardProbe}, func(t *testing.T, _ *natTables) func() {
			other, err := nftables.Dial()
			if err != nil {
				t.Fatal(err)
			}
			if err := other.Batch([]nftables.Request{tableWithFlags(guardProbe, guardOwnerFlag)}); err != nil {
				_ = other.Close()
				t.Skipf("the kernel refused a table its maker owns: %v", err)
			}
			return func() {
				if err := errors.Join(other.Batch([]nftables.Request{nftables.DeleteTable(unix.NFPROTO_INET, guardProbe)}), other.Close()); err != nil {
					t.Fatal(err)
				}
			}
		}},
		{"another writer holds its table", []string{guardProbe}, func(t *testing.T, n *natTables) func() {
			if err := n.conn.Batch([]nftables.Request{tableWithFlags(guardProbe, 0)}); err != nil {
				t.Fatal(err)
			}
			return func() {
				if err := n.conn.Batch([]nftables.Request{nftables.DeleteTable(unix.NFPROTO_INET, guardProbe)}); err != nil {
					t.Fatal(err)
				}
			}
		}},
		{"never sent", nil, func(_ *testing.T, n *natTables) func() {
			send := n.guard.batch
			n.guard.batch = func([]nftables.Request) error { return unix.EMSGSIZE }
			return func() { n.guard.batch = send }
		}},
		{"its answers lost", nil, func(_ *testing.T, n *natTables) func() {
			send := n.guard.batch
			n.guard.batch = func(requests []nftables.Request) error {
				_ = send(requests)
				return &nftables.CommitUnknown{Err: unix.ENOBUFS}
			}
			return func() { n.guard.batch = send }
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			tr, n := guardedExit(t)
			mend := c.fail(t, n)
			for range 3 {
				passUnready(t, tr, c.name, why, cause)
				if n.guard.learned || n.guard.started || !n.guard.owner {
					t.Fatalf("the guard reads the flag learned %v, itself started %v and owned %v, want an answer to neither", n.guard.learned, n.guard.started, n.guard.owner)
				}
				if held := ownTables(t); !slices.Equal(held, c.held) {
					t.Fatalf("the host holds %v, want %v", held, c.held)
				}
			}
			mend()
			passReady(t, tr, "the cause gone")
			if held := ownTables(t); !n.guard.learned || !slices.Equal(held, []string{nftables.Table, guardTable}) {
				t.Errorf("the pass after the cause was gone learned the flag %v and left %v, want it learned and the exit's two tables", n.guard.learned, held)
			}
		})
	}
}

// Until the exit has learned whether the kernel takes the owner flag it does not
// know what flags its guard's table has, so beside one a process left as it died
// it says that the guard is not its own yet and names no flags. Once it has, a
// table without the flag it writes is named by its flags.
func TestExitNamesTheGuardsFlagsOnceTheOwnerFlagIsLearned(t *testing.T) {
	died, left := guardedExit(t)
	refuseOwnerFlag(left)
	passReady(t, died, "the exit that leaves its guard")
	left.guard.handle = 0 // which its close would delete the table by
	if err := left.Close(); err != nil {
		t.Fatal(err)
	}
	tr, n := besideExit(t)
	if err := n.conn.Batch([]nftables.Request{tableWithFlags(guardProbe, 0)}); err != nil {
		t.Fatal(err)
	}
	passUnready(t, tr, "the owner flag not learned", "the source guard is not this exit's yet", errOwnerUnlearned.Error())
	if err := n.conn.Batch([]nftables.Request{nftables.DeleteTable(unix.NFPROTO_INET, guardProbe)}); err != nil {
		t.Fatal(err)
	}
	if err := n.guard.learnOwner(); err != nil {
		t.Fatal(err)
	}
	if !n.guard.owner {
		t.Skip("the kernel has no owner flag, so the guard left has the flags the exit writes")
	}
	passUnready(t, tr, "the owner flag learned", "the source guard table carries flags 0x0, want 0x2", "unexpected flags")
}

// On a kernel without the owner flag, here one whose answer to the probe says
// so, the exit makes a guard of its own in place of the one without the flag
// that a process left as it died, is ready, and removes its own as it closes
func TestExitWithoutTheOwnerFlagReplacesTheGuardACrashLeft(t *testing.T) {
	tr, n := guardedExit(t)
	left, err := guardBatch(n.families, tr.desired(), false, nil)
	if err != nil {
		t.Fatal(err)
	}
	var crashed uint64
	left[0].Echo = func(table netlink.Message) { crashed = nftables.TableHandle(table) }
	if err := n.conn.Batch(left); err != nil {
		t.Fatal(err)
	}
	asked := refuseOwnerFlag(n)
	passReady(t, tr, "the first pass")
	passReady(t, tr, "the pass after it")
	if *asked != 1 || n.guard.owner || !n.guard.started {
		t.Errorf("the exit asked for the flag %d times and holds its guard owned %v and started %v, want it asked once and the guard started without it", *asked, n.guard.owner, n.guard.started)
	}
	tables, err := nftables.Tables(n.conn, guardTable)
	if flags, held := tables[unix.NFPROTO_INET]; err != nil || !held || flags != 0 {
		t.Errorf("the guard's table reads %v (%v), want it held without flags", tables, err)
	}
	if crashed == 0 || n.guard.handle == 0 || n.guard.handle == crashed {
		t.Errorf("the exit holds its guard by the handle %d beside the %d of the one left, want one of its own", n.guard.handle, crashed)
	}
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	if held := ownTables(t); !slices.Equal(held, []string{nftables.Table}) {
		t.Errorf("after the exit closed the host holds %v, want the guard's table gone", held)
	}
}
