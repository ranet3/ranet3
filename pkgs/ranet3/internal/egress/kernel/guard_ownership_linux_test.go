// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"net/netip"
	"os"
	"slices"
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/nftables"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestGuardDoesNotAdoptAnotherOwnersTable(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the netlink network needs root in an empty namespace")
	}
	netnstest.EnterEmpty(t)
	cfg := egress.Egress{
		Advertise: []schema.Prefix{schema.MustPrefix("0.0.0.0/0")},
		Translate: []egress.Class{{From: schema.MustPrefix("0.0.0.0/0"), To: egress.Translation{Addr: netip.MustParseAddr("198.51.100.7")}}},
	}
	rt := Runtime{Interface: "ranet0", Steered: true, Forwarding: func() (*bool, *bool) { return new(true), new(true) }, Sysctl: readsNothing, Hooks: unheard}
	rules := newTranslator(cfg, rt, &fakeBackend{}).desired()
	old, err := newSourceGuard(cfg.Translated(rt.Steered))
	if err != nil {
		t.Fatal(err)
	}
	closed := false
	t.Cleanup(func() {
		if !closed {
			_ = old.Close()
		}
	})
	if err := old.Apply(rules); err != nil {
		t.Fatal(err)
	}
	if !old.owner {
		t.Skip("the kernel has no owner flag, so the guard's table has no owner")
	}
	be, err := newBackend(cfg, rt)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = be.Close() })
	n := be.(*natTables)
	applyErr := be.Apply(rules, false)
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	closed = true
	guard, err := nftables.Tables(n.conn, guardTable)
	if err != nil {
		t.Fatal(err)
	}
	translator, err := nftables.Tables(n.conn, nftables.Table)
	if err != nil {
		t.Fatal(err)
	}
	_, guarded := guard[unix.NFPROTO_INET]
	_, ready := translator[unix.NFPROTO_INET]
	if applyErr == nil || guarded || ready || n.guard.started {
		t.Fatalf("the write beside another socket's guard ended with %v and left a guard %t, the translator's table %t and its own guard started %t, want an error and none", applyErr, guarded, ready, n.guard.started)
	}
}

// generation is the nf_tables generation of the namespace n is in, which each
// committed transaction moves
func generation(t *testing.T, n *natTables) uint32 {
	t.Helper()
	now, err := n.conn.Generation()
	if err != nil {
		t.Fatal(err)
	}
	return now
}

// A second exit under the first one's configuration is not ready while the
// first runs, though the host holds every rule it asks for, and writes nothing.
// Its error is no refusal of its rules, since it sent none. The first stays
// ready through its passes, which write nothing either. Once the first has
// closed, the second's next pass is ready on a guard of its own, and the pass
// after it writes nothing.
func TestSecondExitIsNotReadyWhileTheFirstRuns(t *testing.T) {
	first, n := guardedExit(t)
	passReady(t, first, "the first exit")
	if !n.guard.owner {
		t.Skip("the kernel has no owner flag, so the guard's table has no owner")
	}
	second, beside := besideExit(t)
	before := generation(t, n)
	for range 3 {
		passUnready(t, second, "the second exit beside the first", "", "source guard")
		if beside.guard.started {
			t.Fatal("the second exit holds the first one's guard as its own")
		}
		passReady(t, first, "the first exit beside the second")
	}
	if err := beside.Apply(beside.written(second.desired()), false); err == nil || beside.refused(err) {
		t.Errorf("the second exit's write beside the first one's guard ended with %v, want an error that is no refusal of its rules", err)
	}
	if after := generation(t, n); after != before {
		t.Errorf("the passes beside each other moved the generation from %d to %d, want nothing written", before, after)
	}
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	passReady(t, second, "the second exit after the first closed")
	if !beside.guard.started {
		t.Error("the second exit is ready without a guard of its own")
	}
	before = generation(t, beside)
	passReady(t, second, "the second exit's next pass")
	if after := generation(t, beside); after != before {
		t.Errorf("a pass over what the exit holds as written moved the generation from %d to %d", before, after)
	}
}

// Where the first exit makes its guard while the second one's write is under
// way, and the answers to that write are lost, the guard reads back as the
// second wrote it and is the first one's still. The second then holds no guard,
// with an error that is no refusal of its rules. Its next pass is not ready and
// names the owner, and it is ready once the first has closed.
func TestSecondExitWhoseAnswersAreLostDoesNotTakeTheFirstOnesGuard(t *testing.T) {
	first, n := guardedExit(t)
	second, beside := besideExit(t)
	if err := beside.guard.learnOwner(); err != nil {
		t.Fatal(err)
	}
	if !beside.guard.owner {
		t.Skip("the kernel has no owner flag, so the guard's table has no owner")
	}
	send := beside.guard.batch
	beside.guard.batch = func(requests []nftables.Request) error {
		passReady(t, first, "the first exit during the second one's write")
		if err := send(requests); err == nil {
			t.Error("the host took the second exit's write to the first one's guard")
		}
		return &nftables.CommitUnknown{Err: unix.ENOBUFS}
	}
	if err := beside.Apply(beside.written(second.desired()), false); err == nil || beside.refused(err) || beside.guard.started {
		t.Errorf("the second exit's write with its answers lost ended with %v and holds the first one's guard %t, want an error that is no refusal of its rules and no guard", err, beside.guard.started)
	}
	beside.guard.batch = send
	passUnready(t, second, "the second exit after its answers were lost", "", "source guard table belongs to another socket")
	passReady(t, first, "the first exit after the second one's write")
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	passReady(t, second, "the second exit after the first closed")
}

// On a kernel without the owner flag an exit removes the guard's table it made
// as it closes. A second exit's pass makes the table its own: the first leaves
// that one as it closes, and the second removes it.
func TestExitWithoutTheOwnerFlagRemovesTheGuardItMade(t *testing.T) {
	alone, only := guardedExit(t)
	refuseOwnerFlag(only)
	passReady(t, alone, "an exit alone")
	if err := only.Close(); err != nil {
		t.Fatal(err)
	}
	if held := ownTables(t); !slices.Equal(held, []string{nftables.Table}) {
		t.Errorf("after an exit alone closed the host holds %v, want the guard's table gone", held)
	}
	first, n := besideExit(t)
	refuseOwnerFlag(n)
	passReady(t, first, "the first exit")
	second, beside := besideExit(t)
	refuseOwnerFlag(beside)
	passReady(t, second, "the second exit beside the first")
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	if fault, err := beside.guard.Read(beside.written(second.desired())); err != nil || fault != "" {
		t.Errorf("after the first exit closed the second one's guard reads back %q (%v), want as written", fault, err)
	}
	passReady(t, second, "the second exit after the first closed")
	if err := beside.Close(); err != nil {
		t.Fatal(err)
	}
	if held := ownTables(t); !slices.Equal(held, []string{nftables.Table}) {
		t.Errorf("after both closed the host holds %v, want the guard's table gone", held)
	}
}

// On a kernel without the owner flag a second exit that closes while the first
// runs removes the guard, which its pass had made its own. The first one's next
// pass makes it again, and the first removes that one as it closes.
func TestExitWithoutTheOwnerFlagMakesTheGuardAgainOnceTheSecondClosed(t *testing.T) {
	first, n := guardedExit(t)
	refuseOwnerFlag(n)
	passReady(t, first, "the first exit")
	second, beside := besideExit(t)
	refuseOwnerFlag(beside)
	passReady(t, second, "the second exit beside the first")
	if err := beside.Close(); err != nil {
		t.Fatal(err)
	}
	if held := ownTables(t); !slices.Equal(held, []string{nftables.Table}) {
		t.Errorf("after the second exit closed the host holds %v, want the guard's table gone", held)
	}
	passReady(t, first, "the first exit after the second closed")
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	if held := ownTables(t); !slices.Equal(held, []string{nftables.Table}) {
		t.Errorf("after both closed the host holds %v, want the guard's table gone", held)
	}
}

// On a kernel without the owner flag an exit that saw no guard of its own made
// leaves the one the host holds as it closes: where the host refused its write,
// and where the write's answers were lost
func TestExitWithoutTheOwnerFlagLeavesAGuardItDidNotMake(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the netlink network needs root in an empty namespace")
	}
	for _, c := range []struct {
		name   string
		answer error
		// sent is whether the write reaches the host
		sent bool
	}{
		{"its write refused", &nftables.Refused{Request: 0, Err: unix.EPERM}, false},
		{"its write's answers lost", &nftables.CommitUnknown{Err: unix.ENOBUFS}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			first, n := guardedExit(t)
			refuseOwnerFlag(n)
			passReady(t, first, "the first exit")
			second, beside := besideExit(t)
			send := beside.guard.batch
			beside.guard.batch = func(requests []nftables.Request) error {
				if c.sent {
					unanswered := slices.Clone(requests)
					for i := range unanswered {
						unanswered[i].Echo = nil
					}
					if err := send(unanswered); err != nil {
						return err
					}
				}
				return c.answer
			}
			refuseOwnerFlag(beside)
			err := second.reconcile()
			if s := second.Status(); (err == nil) != c.sent || s.Ready4 != c.sent || s.Ready6 != c.sent {
				t.Errorf("the second exit's pass ended with %v and ready %v %v, want ready %v", err, s.Ready4, s.Ready6, c.sent)
			}
			if err := beside.Close(); err != nil {
				t.Error(err)
			}
			if fault, err := n.guard.Read(n.written(first.desired())); err != nil || fault != "" {
				t.Errorf("after the second exit closed the guard reads back %q (%v), want as written", fault, err)
			}
		})
	}
}
