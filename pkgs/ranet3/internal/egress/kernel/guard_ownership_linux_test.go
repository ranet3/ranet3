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

// Beside a table without an owner under the guard's name an exit is not ready,
// names the flags, and leaves that table as it is
func TestGuardDoesNotReplaceUnownedTable(t *testing.T) {
	// an exit's own chains stay past its close, and a fault of theirs goes ahead of the guard's
	before, closed := guardedExit(t)
	passReady(t, before, "the exit before")
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	tr, n := besideExit(t)
	other := nftables.Chain{Table: guardTable, Name: "other", Hook: nftables.NoHook}
	if err := n.conn.Batch([]nftables.Request{nftables.NewTable(unix.NFPROTO_INET, guardTable), other.Create(unix.NFPROTO_INET)}); err != nil {
		t.Fatal(err)
	}
	passUnready(t, tr, "beside a table without an owner", "the source guard table carries flags 0x0, want 0x2", "unexpected flags")
	tables, err := nftables.Tables(n.conn, guardTable)
	if err != nil {
		t.Fatal(err)
	}
	chains, err := nftables.TableChains(n.conn, unix.NFPROTO_INET, guardTable)
	if err != nil {
		t.Fatal(err)
	}
	if flags, held := tables[unix.NFPROTO_INET]; !held || flags != 0 || !slices.Equal(chains, []string{other.Name}) || n.guard.started {
		t.Errorf("after the pass the table reads %v with the chains %v and the guard started %t, want the table as it was and no guard", tables, chains, n.guard.started)
	}
}

// Where the kernel refuses the owner flag the exit is not ready and its error
// names the flag, also where the refusal is lost with the write's other answers
func TestExitNamesARefusedOwnerFlag(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the netlink network needs root in an empty namespace")
	}
	for name, answer := range map[string]func(*natTables) error{
		"answered": func(*natTables) error { return &nftables.Refused{Request: 0, Err: unix.EOPNOTSUPP} },
		"lost": func(n *natTables) error {
			// the kernel takes no owner flag for a table made without it
			if err := n.conn.Batch([]nftables.Request{nftables.NewTable(unix.NFPROTO_INET, guardTable)}); err != nil {
				return err
			}
			return &nftables.CommitUnknown{Err: unix.ENOBUFS}
		},
	} {
		t.Run(name, func(t *testing.T) {
			tr, n := guardedExit(t)
			n.guard.batch = func([]nftables.Request) error { return answer(n) }
			passUnready(t, tr, "the owner flag refused", "", "set the owner flag of the source guard table: "+unix.EOPNOTSUPP.Error())
			if n.guard.started {
				t.Error("the exit holds a guard whose owner flag the kernel refused")
			}
		})
	}
}

// Where the kernel did not take the guard's write and its answers are lost, the
// exit is not ready and the guard's table stands without a chain. The next pass
// or a stop writes the guard. The table goes at the close, also where neither
// came before it.
func TestGuardWriteThatWasNotTakenLeavesATableWithoutAChain(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the netlink network needs root in an empty namespace")
	}
	for name, next := range map[string]func(*testing.T, *Translator, *natTables){
		"a pass": func(t *testing.T, tr *Translator, n *natTables) {
			passReady(t, tr, "the next pass")
			if !n.guard.started {
				t.Error("the exit is ready without a guard of its own")
			}
		},
		"a stop": func(t *testing.T, tr *Translator, n *natTables) {
			if _, err := tr.stop(); err != nil || !n.guard.started {
				t.Errorf("the stop ended with %v and the guard started %t, want the guard written", err, n.guard.started)
			}
		},
		"a close": func(*testing.T, *Translator, *natTables) {},
	} {
		t.Run(name, func(t *testing.T) {
			tr, n := guardedExit(t)
			send := n.guard.batch
			n.guard.batch = func([]nftables.Request) error { return &nftables.CommitUnknown{Err: unix.ENOBUFS} }
			passUnready(t, tr, "the write not taken", "", "write source guard")
			chains, err := nftables.TableChains(n.conn, unix.NFPROTO_INET, guardTable)
			if held := ownTables(t); err != nil || len(chains) != 0 || !slices.Equal(held, []string{guardTable}) {
				t.Errorf("after the pass the host holds %v with the guard's chains %v (%v), want the guard's table alone and no chain", held, chains, err)
			}
			n.guard.batch = send
			next(t, tr, n)
			if err := n.Close(); err != nil {
				t.Fatal(err)
			}
			if held := ownTables(t); slices.Contains(held, guardTable) {
				t.Errorf("after the close the host holds %v, want the guard's table gone", held)
			}
		})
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
