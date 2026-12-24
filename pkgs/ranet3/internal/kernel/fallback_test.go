// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

func fallbackTestTable() Table {
	return Table{Addresses: prefixes(prefix("192.0.2.1/32"), prefix("3fff::1/128"))}
}

func fallbackHarness(t *testing.T, mode *ExitMode) (*Reconciler, *fakeKernel) {
	t.Helper()
	return fallbackTableHarness(t, fallbackTestTable().WithMode(mode), &hostNetwork{state: exitPassHost("docker0")})
}

func fallbackTableHarness(t *testing.T, tbl Table, network *hostNetwork) (*Reconciler, *fakeKernel) {
	t.Helper()
	reconciler, routes, fake := harness(t, tbl, Runtime{Interface: "ranet3", Overlay: exitPassOverlay, Network: network.read, Sessions: func() int { return 1 }})
	routes.Set(netip.Prefix{}, prefix("203.0.113.0/24"), netstack.Local)
	return reconciler, fake
}

// exitPassLAN lists the networks exitPassHost connects eth0 to, public ones from the documentation ranges, so they count as the LAN
var exitPassLAN = []schema.Prefix{schema.MustPrefix("198.51.100.0/24"), schema.MustPrefix("2001:db8:a::/64")}

// uplinkSources is whether the fake holds a rule at 5405 or 5435
func uplinkSources(fake *fakeKernel) bool {
	for rule := range fake.rules {
		if rule.Priority == priorityUplinkSource || rule.Priority == priorityLinkSource {
			return true
		}
	}
	return false
}

// Under fallback = "none" a pass writes the switch from the pass's derivation,
// a pass over the same inputs writes nothing, and a reload to "uplink" deletes
// it once, with 5405 kept throughout
func TestFallbackTableFollowsTheMode(t *testing.T) {
	none := &ExitMode{Forward: []string{"docker0"}, Fallback: FallbackNone, Inbound: []string{"22/tcp", "60000-61000/udp"}, LAN: exitPassLAN}
	reconciler, fake := fallbackHarness(t, none)
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	want := fallbackSets{
		tun: "ranet3", forwarded: []string{"docker0"},
		lan4: []netip.Prefix{prefix("198.51.100.0/24")}, lan6: []netip.Prefix{prefix("2001:db8:a::/64")},
		self4: []netip.Prefix{prefix("203.0.113.0/24")},
		from4: []netip.Prefix{prefix("203.0.113.0/24")},
		tcp:   []Service{{Protocol: "tcp", First: 22, Last: 22}}, udp: []Service{{Protocol: "udp", First: 60000, Last: 61000}},
	}
	if fake.fallback == nil || !reflect.DeepEqual(*fake.fallback, want) {
		t.Fatalf("the pass wrote %+v, want %+v", fake.fallback, want)
	}
	if !uplinkSources(fake) {
		t.Error("with the table reading back the pass left 5405 and 5435 out")
	}
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	if fake.fallbackWrites != 1 {
		t.Errorf("a second pass over the same inputs wrote the table again, %d writes in all", fake.fallbackWrites)
	}

	if err := reconciler.setTable(fallbackTestTable().WithMode(&ExitMode{Forward: []string{"docker0"}, Fallback: FallbackUplink}), exitPassOverlay, nil); err != nil {
		t.Fatal(err)
	}
	if !reconciler.adopt() {
		t.Fatal("the reconciler did not adopt uplink")
	}
	for range 2 {
		if _, err := reconciler.reconcileTurn(); err != nil {
			t.Fatal(err)
		}
	}
	if fake.fallback != nil || fake.fallbackDeletes != 1 {
		t.Errorf("after a reload to \"uplink\" the fake holds %+v after %d deletes, want none after one", fake.fallback, fake.fallbackDeletes)
	}
	if !uplinkSources(fake) {
		t.Error("after a reload to \"uplink\" 5405 and 5435 are missing")
	}
}

func TestFallbackSwitchIsOnlyAskedForUnderRefusingModes(t *testing.T) {
	implicit := &ExitMode{}
	none := &ExitMode{Fallback: FallbackNone}
	uplink := &ExitMode{Fallback: FallbackUplink}
	source := netip.MustParseAddr("3fff::1")
	path := []netip.Addr{netip.MustParseAddr("3fff:0:0:e::46")}
	list := []netip.Addr{netip.MustParseAddr("3fff:7::1"), netip.MustParseAddr("3fff:8::46")}
	for _, c := range []struct {
		name    string
		mode    *ExitMode
		source  netip.Addr
		sids    []netip.Addr
		decline bool
		asked   bool
	}{
		{name: "off"},
		{name: "none", decline: true},
		{name: "auto unwritten", mode: implicit, asked: true},
		{name: "auto none", mode: none, asked: true},
		{name: "auto uplink", mode: uplink},
		{name: "held unwritten", mode: implicit, decline: true, asked: true},
		{name: "held none", mode: none, decline: true, asked: true},
		{name: "held uplink", mode: uplink, decline: true},
		{name: "path unwritten", mode: implicit, source: source, sids: path, asked: true},
		{name: "path none", mode: none, source: source, sids: path, asked: true},
		{name: "path uplink", mode: uplink, source: source, sids: path},
		{name: "list unwritten", mode: implicit, source: source, sids: list, asked: true},
		{name: "list none", mode: none, source: source, sids: list, asked: true},
		{name: "list uplink", mode: uplink, source: source, sids: list},
	} {
		t.Run(c.name, func(t *testing.T) {
			tbl := fallbackTestTable().WithExit(c.mode, c.source, c.sids, c.decline, 1)
			check := func(phase string, r *Reconciler, fake *fakeKernel) {
				t.Helper()
				if _, err := r.reconcileTurn(); err != nil {
					t.Fatal(err)
				}
				if held := fake.fallback != nil; held != c.asked {
					t.Errorf("%s left a switch %v, want %v", phase, held, c.asked)
				}
				if r.table.decline != c.decline || r.table.change != 1 {
					t.Errorf("%s has decline %v and change %d, want %v and 1", phase, r.table.decline, r.table.change, c.decline)
				}
				stats := r.Stats()
				if (stats.Exit != nil) != (c.mode != nil) {
					t.Errorf("%s reported exit %+v for mode %+v", phase, stats.Exit, c.mode)
				}
				if stats.Exit != nil {
					status := stats.Exit.Fallback
					if (status != nil) != c.asked || status != nil && status.State != FallbackHolding {
						t.Errorf("%s reported fallback %+v, want a holding switch %v", phase, status, c.asked)
					}
				}
				p := stats.Path
				if (p != nil) != (len(c.sids) != 0) || p != nil && (p.Source != c.source || !slices.Equal(p.SIDs, c.sids)) {
					t.Errorf("%s reported path %+v, want %v from %v", phase, p, c.sids, c.source)
				}
			}
			r, fake := fallbackTableHarness(t, tbl, &hostNetwork{state: exitPassHost("docker0")})
			check("the first pass", r, fake)

			previous := none
			if c.asked {
				previous = uplink
			}
			r, fake = fallbackHarness(t, previous)
			if _, err := r.reconcileTurn(); err != nil {
				t.Fatal(err)
			}
			if held := fake.fallback != nil; held == c.asked {
				t.Fatalf("before reload the switch is present %v, want %v", held, !c.asked)
			}
			if err := r.setTable(tbl, exitPassOverlay, nil); err != nil {
				t.Fatal(err)
			}
			if !r.adopt() {
				t.Fatal("the reconciler did not adopt the exit change")
			}
			check("the reload pass", r, fake)
		})
	}
}

// When the switch does not read back or cannot be written, the pass refuses
// to change routes, leaves 5405 and 5435 out, and keeps 5440 and 5450
// until a later pass reads the switch back
func TestFallbackTableThatDoesNotReadBackLeavesTheUplinkSourcesOut(t *testing.T) {
	for name, spoil := range map[string]func(*fakeKernel){
		"another writer's change": func(fake *fakeKernel) { fake.spoiled = "its set lan4 holds { }" },
		"no nf_tables":            func(fake *fakeKernel) { fake.failFallback = errors.New("protocol not supported") },
	} {
		t.Run(name, func(t *testing.T) {
			reconciler, fake := fallbackHarness(t, &ExitMode{Fallback: FallbackNone})
			spoil(fake)
			_, err := reconciler.reconcileTurn()
			if err == nil || !strings.Contains(err.Error(), "kernel: leave routes unchanged until exit refusal is installed") {
				t.Errorf("the pass returned %v, want refusal before changing routes", err)
			}
			if fake.failFallback != nil && !errors.Is(err, fake.failFallback) {
				t.Errorf("the pass returned %v, want the switch error %v", err, fake.failFallback)
			}
			if uplinkSources(fake) {
				t.Error("with the table not reading back the pass kept 5405 or 5435")
			}
			if len(fallbackRules(fake)) == 0 || len(catchAll(fake)) == 0 {
				t.Errorf("with the table not reading back the pass holds 5440 %v and 5445 or 5450 %v", catchAll(fake), fallbackRules(fake))
			}
			fake.spoiled, fake.failFallback = "", nil
			if _, err := reconciler.reconcileTurn(); err != nil {
				t.Fatal(err)
			}
			if !uplinkSources(fake) {
				t.Error("once the table reads back the pass left 5405 and 5435 out")
			}
		})
	}
}

// A start whose mode does not ask for the switch deletes one an earlier
// instance left, once, and the withdrawal deletes the switch it wrote
func TestFallbackTableLeftByAnEarlierInstanceGoesAtAStartNotAskingForIt(t *testing.T) {
	reconciler, fake := fallbackHarness(t, &ExitMode{Fallback: FallbackUplink})
	fake.fallback = &fallbackSets{tun: "ranet3"}
	for range 2 {
		if _, err := reconciler.reconcileTurn(); err != nil {
			t.Fatal(err)
		}
	}
	if fake.fallback != nil || fake.fallbackDeletes != 1 {
		t.Errorf("a start in mode 2 under \"uplink\" left %+v after %d deletes, want none after one", fake.fallback, fake.fallbackDeletes)
	}

	reconciler, fake = fallbackHarness(t, &ExitMode{Fallback: FallbackNone})
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	if err := reconciler.withdraw(nil); err != nil {
		t.Fatal(err)
	}
	if fake.fallback != nil {
		t.Errorf("the withdrawal left %+v", fake.fallback)
	}
}

// A left switch whose delete fails is deleted by the withdrawal after it, where
// a kernel without nf_tables is not asked again
func TestFallbackTableWhoseDeleteFailedGoesAtTheWithdrawal(t *testing.T) {
	for name, c := range map[string]struct {
		err  error
		left bool
	}{
		"a delete refused once":      {err: syscall.EBUSY},
		"a kernel with no nf_tables": {err: errNoNFTables, left: true},
	} {
		t.Run(name, func(t *testing.T) {
			reconciler, fake := fallbackHarness(t, &ExitMode{Fallback: FallbackUplink})
			fake.fallback = &fallbackSets{tun: "ranet3"}
			fake.failFallback = c.err
			if _, err := reconciler.reconcileTurn(); err != nil {
				t.Fatal(err)
			}
			fake.failFallback = nil
			if err := reconciler.withdraw(nil); err != nil {
				t.Fatal(err)
			}
			if left := fake.fallback != nil; left != c.left {
				t.Errorf("after a delete that failed with %v the withdrawal left %+v, want a table left %v", c.err, fake.fallback, c.left)
			}
		})
	}
}

// A kernel without nf_tables can hold no switch, so a stop has none left to delete, also as the first thing a reconciler does or behind
// passes that asked for one. Any other refusal fails the stop.
func TestStopWithoutNFTablesIsComplete(t *testing.T) {
	missing := fmt.Errorf("%w: %w", errNoNFTables, syscall.EINVAL)
	for _, passes := range []int{0, 1} {
		for _, cause := range []error{errStopped, context.Canceled} {
			for _, refusal := range []error{missing, syscall.EBUSY} {
				reconciler, fake := fallbackHarness(t, &ExitMode{Fallback: FallbackNone})
				fake.failFallback, fake.failWrite = refusal, refusal
				for range passes {
					if _, err := reconciler.reconcileTurn(); !errors.Is(err, refusal) {
						t.Fatalf("the pass ended with %v, want %v", err, refusal)
					}
				}
				err, complete := reconciler.withdraw(cause), errors.Is(refusal, errNoNFTables)
				if complete && err != nil || !complete && !errors.Is(err, refusal) || reconciler.fallbackClear != complete {
					t.Errorf("behind %d passes the stop for %q ended with %v and clear %t where the delete fails with %v", passes, cause, err, reconciler.fallbackClear, refusal)
				}
			}
		}
	}
}

// A node with no reconciler tries again what its start could not delete, on a failed pass's waits up to the default interval, and hands on
// each answer. The log has a new error once and the end once.
func TestFallbackLeftIsTriedAgainUntilItIsGone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		said, began := logged(t), time.Now()
		answers := []error{syscall.EBUSY, syscall.EBUSY, syscall.ENOBUFS, syscall.ENOBUFS, syscall.ENOBUFS, syscall.ENOBUFS, nil}
		var tried []time.Duration
		var told []error
		retryFallback(t.Context(), syscall.EBUSY, func(err error) { told = append(told, err) }, func() (fallbackForm, error) {
			tried = append(tried, time.Since(began))
			return fakeTableForm, answers[len(tried)-1]
		})
		if want := []time.Duration{time.Second, 3 * time.Second, 7 * time.Second, 15 * time.Second, 31 * time.Second, 61 * time.Second, 91 * time.Second}; !slices.Equal(tried, want) {
			t.Errorf("the deletion was tried again after %v, want %v", tried, want)
		}
		if !slices.Equal(told, answers) {
			t.Errorf("the node was told %v, want %v", told, answers)
		}
		text := said.String()
		for line, want := range map[string]int{
			"kernel could not delete a kill switch":                                  1,
			"err=\"" + syscall.ENOBUFS.Error() + "\"":                                1,
			"kernel no longer holds a kill switch an earlier instance may have left": 1,
		} {
			if got := strings.Count(text, line); got != want {
				t.Errorf("the log has %q %d times, want %d:\n%s", line, got, want, text)
			}
		}
	})
}

func TestFallbackLeftIsNotTriedPastTheStop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		began, tries := time.Now(), 0
		retryFallback(ctx, syscall.EBUSY, func(error) {}, func() (fallbackForm, error) { tries++; return fakeTableForm, syscall.EBUSY })
		if took := time.Since(began); tries != 2 || took != 5*time.Second {
			t.Errorf("a stop after 5s ended the retry after %v and %d tries, want at once and 2", took, tries)
		}
	})
}

// orphanedFix ends the fault the read of table inet ranet3 notes where it
// outlived its owner under the persist flag
const orphanedFix = "only nft delete table inet ranet3 clears another"

// A write the kernel refuses over a fault the read found names both in the
// pass's error, which errors.Is still reads as the refusal, and in the
// switch's fault, where a read that fails names its own error alone
func TestFallbackFailedRewriteKeepsTheReadsFault(t *testing.T) {
	const fault = "its table carries flags 0x4, where none are written and 0x1 is dormant, and " + orphanedFix
	for name, c := range map[string]struct {
		spoil func(*fakeKernel)
		errno error
		want  string
	}{
		"a refused rewrite": {func(fake *fakeKernel) {
			fake.fallback, fake.spoiled, fake.failWrite = &fallbackSets{}, fault, syscall.EOPNOTSUPP
		}, syscall.EOPNOTSUPP, fault + ", and the write failed: " + syscall.EOPNOTSUPP.Error()},
		"a refused first write": {func(fake *fakeKernel) { fake.failWrite = syscall.EPERM }, syscall.EPERM, "its chains are missing, and the write failed: " + syscall.EPERM.Error()},
		"a failed read":         {func(fake *fakeKernel) { fake.failFallback = syscall.ENOBUFS }, syscall.ENOBUFS, syscall.ENOBUFS.Error()},
	} {
		t.Run(name, func(t *testing.T) {
			reconciler, fake := fallbackHarness(t, &ExitMode{Fallback: FallbackNone, LAN: exitPassLAN})
			c.spoil(fake)
			_, err := reconciler.reconcileTurn()
			if !errors.Is(err, c.errno) || !strings.Contains(err.Error(), "write the kill switch, "+fakeTableForm.where+": "+c.want) {
				t.Errorf("the pass returned %v, want %q wrapping %v", err, c.want, c.errno)
			}
			if status := reconciler.Stats().Exit.Fallback; status.State != FallbackNotHolding || status.Fault != c.want {
				t.Errorf("the switch reads %s with %q, want not holding with %q", status.State, status.Fault, c.want)
			}
		})
	}
}

// deleteRefusedOnce plants a switch of form that a pass not asking for it
// fails to delete with err, and checks that the next pass, and apart from it
// the withdrawal, leave the switch where left says
func deleteRefusedOnce(t *testing.T, form fallbackForm, err error, left bool) {
	t.Helper()
	for _, then := range []string{"a pass", "the withdrawal"} {
		reconciler, fake := fallbackHarness(t, &ExitMode{Fallback: FallbackUplink})
		fake.switchForm = form
		fake.fallback = &fallbackSets{tun: "ranet3"}
		fake.failFallback = err
		if _, err := reconciler.reconcileTurn(); err != nil {
			t.Fatal(err)
		}
		fake.failFallback = nil
		next := func() error { _, err := reconciler.reconcileTurn(); return err }
		if then == "the withdrawal" {
			next = func() error { return reconciler.withdraw(nil) }
		}
		if err := next(); err != nil {
			t.Fatal(err)
		}
		if got := fake.fallback != nil; got != left {
			t.Errorf("after a delete of %s refused with %v %s left %+v after %d deletes, want a switch left %v", form.where, err, then, fake.fallback, fake.fallbackDeletes, left)
		}
	}
}

// runThroughFirstPass waits out the first pass, so the stop it returns meets
// what a pass left
func runThroughFirstPass(t *testing.T, reconciler *Reconciler) func(cause error) {
	t.Helper()
	ctx, cancel := context.WithCancelCause(context.Background())
	done := make(chan error, 1)
	go func() { done <- reconciler.Run(ctx) }()
	var once sync.Once
	stop := func(cause error) {
		once.Do(func() {
			cancel(cause)
			if err := <-done; err != nil {
				t.Errorf("the reconciler stopped with %v", err)
			}
		})
	}
	t.Cleanup(func() { stop(nil) })
	select {
	case <-reconciler.FirstPass():
	case <-time.After(waitBudget):
		t.Fatalf("the first pass did not end within %s", waitBudget)
	}
	return stop
}

// leftLine, noneLine and unlistedLine are the warnings of a failed mesh's stop
// that leaves the switch, as its listing words them: the switch there, none
// there, or the listing failed. ruledLine takes noneLine's place where not every
// rule went. behindLine and unlistedBehindLine are those of any other stop,
// behind a sourced failure. fakeWhere is the fake's switch as they name it.
const (
	leftLine           = "kernel is leaving its kill switch after the mesh failed"
	noneLine           = "kernel found no kill switch to leave after the mesh failed, so the host's traffic leaves by its routes"
	ruledLine          = "kernel found no kill switch to leave after the mesh failed, and could not withdraw every rule, so one that stands can still refuse the host's traffic"
	unlistedLine       = "kernel is leaving any kill switch there after the mesh failed, which it could not list"
	behindLine         = "kernel is leaving its kill switch after the sourced withdrawal failed"
	unlistedBehindLine = "kernel is leaving any kill switch there after the sourced withdrawal failed, which it could not list"
	fakeWhere          = `" where="nftables table inet ranet3 chains fallback, output and routed"`
)

// refusedLeftLine, refusedNoneLine, refusedRuledLine and refusedUnlistedLine are
// the first four for a refused start's stop. The first of them may make
// closedClaim only behind a switch the last pass read back as written, and
// refusedDetail and refusedFix are its detail there and its ways out.
const (
	refusedLeftLine     = "kernel is leaving its kill switch after the start was refused"
	refusedNoneLine     = "kernel found no kill switch to leave after the start was refused, so the host's traffic leaves by its routes"
	refusedRuledLine    = "kernel found no kill switch to leave after the start was refused, and could not withdraw every rule, so one that stands can still refuse the host's traffic"
	refusedUnlistedLine = "kernel is leaving any kill switch there after the start was refused, which it could not list"
	closedClaim         = "the host's own traffic leaves by no link outside the mesh"
	refusedDetail       = "the last pass read the switch's chains back as written, so while nothing changes them " + closedClaim + " but for what they pass"
	refusedFix          = "remove the cause and start again, or start on a file without cap.table.sourced, which takes the switch over, " +
		"or deletes it if that start asks for none. To open the host by hand instead, with RANet3 stopped: "
)

// stopLines are the warnings of a failure's stop that leaves the switch: the
// switch there, none there, or the listing failed
type stopLines struct{ left, none, unlisted string }

// logged is slog's text from here to the end of t, read once what writes it has returned
func logged(t *testing.T) *strings.Builder {
	said := &strings.Builder{}
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(said, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return said
}

// A Run the mesh's failure stops withdraws every route, address and rule of
// its own but the down set and leaves the switch, warning once with the
// switch's state, and the next Run reads the switch back as written and keeps
// it while it puts the rules back. A Run stopped plainly deletes it with no
// warning.
func TestFallbackTableOutlivesTheStopOfAFailedMesh(t *testing.T) {
	network := &hostNetwork{state: exitPassHost("docker0")}
	tbl := Table{Addresses: prefixes(prefix("192.0.2.1/32"), prefix("3fff::1/128"))}.WithMode(&ExitMode{Fallback: FallbackNone, LAN: exitPassLAN}).Normalized()
	rt := Runtime{Interface: "ranet3", Overlay: exitPassOverlay, Network: network.read}
	fake := newFakeKernel(t)
	said := logged(t)
	start := func() func(error) {
		return runThroughFirstPass(t, newReconciler(tbl, rt, tbl.Assigned(nil), netstack.NewRouteTable(), fake))
	}
	type leftover struct {
		table, down                      bool
		routes, addresses, rules, writes int
	}
	held := func() leftover {
		fake.mu.Lock()
		defer fake.mu.Unlock()
		down := sameRules(slices.Collect(maps.Keys(fake.rules)), downRules(exitPassOverlay))
		return leftover{fake.fallback != nil, down, len(fake.routes), len(fake.addrs), len(fake.rules), fake.fallbackWrites}
	}

	stop := start()
	written := held().rules
	stop(ErrMeshFailed)
	if left := held(); !left.table || left.routes+left.addresses > 0 || !left.down {
		t.Fatalf("the failed mesh's stop left %+v, want the table and the rules of the down set alone", left)
	}
	if n := strings.Count(said.String(), leftLine); n != 1 || !strings.Contains(said.String(), leftLine+fakeWhere+" state=holding") {
		t.Errorf("the failed mesh's stop warned %d times, want once with the state holding:\n%s", n, said)
	}
	stop = start()
	if left := held(); !left.table || left.rules != written || left.writes != 1 {
		t.Errorf("the next start holds %+v, want the table kept from the one write before and %d rules", left, written)
	}
	stop(nil)
	if left := held(); left.table || left.routes+left.addresses > 0 || !left.down {
		t.Errorf("a plain stop left %+v, want the rules of the down set alone", left)
	}
	if n := strings.Count(said.String(), leftLine); n != 1 {
		t.Errorf("after a plain stop the warning was written %d times, want the failed stop's alone", n)
	}
}

// A failed mesh's stop deletes no chain of the switch wherever the capability
// in force asks for the switch, whatever the last pass read or wrote or its own
// listing finds: it leaves an earlier instance's before any pass, and one a
// pass whose readback or rewrite failed left as found. It warns once with the
// last pass's state, worded by the listing: the chains left, none there, or the
// listing failed. Under a reload to "uplink" taken before the stop it deletes
// the switch with no warning.
func TestFailedMeshsStopLeavesATableWhereTheSwitchIsAskedFor(t *testing.T) {
	leavesATableWhereAskedFor(t, ErrMeshFailed, stopLines{leftLine, noneLine, unlistedLine})
}

// A refused start's stop does the same under its own words
func TestRefusedStartsStopLeavesATableWhereTheSwitchIsAskedFor(t *testing.T) {
	leavesATableWhereAskedFor(t, ErrStartRefused, stopLines{refusedLeftLine, refusedNoneLine, refusedUnlistedLine})
}

// leavesATableWhereAskedFor stops a reconciler for cause in each case the two
// tests above name, and fails t unless the stop leaves the switch where it is
// asked for and warns with the one line of lines that fits. No case has a pass
// that read the switch back, so no line may claim what the switch holds.
func leavesATableWhereAskedFor(t *testing.T, cause error, lines stopLines) {
	t.Helper()
	failed := errors.New("no buffer space available")
	for name, c := range map[string]struct {
		pass func(*Reconciler, *fakeKernel)
		// state is the warning's state attribute, the last pass's
		state string
	}{
		"before the first pass": {func(*Reconciler, *fakeKernel) {}, `""`},
		"after a failed readback": {func(r *Reconciler, fake *fakeKernel) {
			fake.failFallback = failed
			_, _ = r.reconcileTurn()
			fake.failFallback = nil
		}, `"not holding"`},
		"after a failed rewrite": {func(r *Reconciler, fake *fakeKernel) {
			fake.failWrite = failed
			_, _ = r.reconcileTurn()
			fake.failWrite = nil
		}, `"not holding"`},
	} {
		for planted, there := range map[bool]string{true: "an earlier instance's table", false: "no table"} {
			for asked, mode := range map[bool]string{true: `fallback = "none"`, false: `a reload to "uplink"`} {
				for listed, listing := range map[bool]string{true: "a listing", false: "a failed listing"} {
					t.Run(name+", "+there+", "+mode+", "+listing, func(t *testing.T) {
						reconciler, fake := fallbackHarness(t, &ExitMode{Fallback: FallbackNone, LAN: exitPassLAN})
						if planted {
							fake.fallback = &fallbackSets{tun: "ranet3"}
						}
						said := logged(t)
						c.pass(reconciler, fake)
						if !asked {
							if err := reconciler.setTable(fallbackTestTable().WithMode(&ExitMode{Fallback: FallbackUplink}), exitPassOverlay, nil); err != nil {
								t.Fatal(err)
							}
							if !reconciler.adopt() {
								t.Fatal("the reconciler did not adopt uplink before the mesh failed")
							}
						}
						if !listed {
							fake.failListing = failed
						}
						if err := reconciler.withdraw(cause); err != nil {
							t.Fatal(err)
						}
						// line is the one warning the stop words, none where it deletes
						line := ""
						switch {
						case !asked:
						case !listed:
							line = lines.unlisted
						case planted:
							line = lines.left
						default:
							line = lines.none
						}
						if left, deletes := fake.fallback != nil, fake.fallbackDeletes; left != (planted && asked) || deletes != map[bool]int{false: 1}[asked] {
							t.Errorf("the stop left a table %v after %d deletes, want a table left %v and a delete %v", left, deletes, planted && asked, !asked)
						}
						for _, each := range []string{leftLine, noneLine, ruledLine, unlistedLine, refusedLeftLine, refusedNoneLine, refusedRuledLine, refusedUnlistedLine} {
							if n := strings.Count(said.String(), each); n != map[bool]int{true: 1}[each == line] {
								t.Errorf("the stop warned %q %d times, want the warning %q alone:\n%s", each, n, line, said)
							}
						}
						if line != "" && !strings.Contains(said.String(), line+fakeWhere+" state="+c.state) {
							t.Errorf("the stop's warning did not carry the state %s:\n%s", c.state, said)
						}
						// no node stays past a refused start to ask, so its warning of a switch that stands or may gives the ways out
						if want := errors.Is(cause, ErrStartRefused) && (line == lines.left || line == lines.unlisted); strings.Contains(said.String(), refusedFix) != want {
							t.Errorf("the stop's warning gives the ways out %v, want %v:\n%s", !want, want, said)
						}
						if strings.Contains(said.String(), closedClaim) {
							t.Errorf("the stop said %q of a switch no pass read back:\n%s", closedClaim, said)
						}
						if asked && strings.Contains(said.String(), "is no longer asked for") {
							t.Errorf("the stop said the switch is no longer asked for under fallback = \"none\":\n%s", said)
						}
					})
				}
			}
		}
	}
}

// A refused start's stop leaves the switch its pass read back holding, takes
// the rules 5440 to 5450 with the rest, and warns once with what the switch
// holds and the ways out
func TestRefusedStartsStopSaysWhatTheSwitchItLeavesHolds(t *testing.T) {
	reconciler, fake := fallbackHarness(t, &ExitMode{Fallback: FallbackNone, LAN: exitPassLAN})
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	said := logged(t)
	if err := reconciler.withdraw(ErrStartRefused); err != nil {
		t.Fatal(err)
	}
	if fake.fallback == nil || fake.fallbackDeletes != 0 {
		t.Errorf("the stop left %+v after %d deletes, want the switch and none", fake.fallback, fake.fallbackDeletes)
	}
	if len(catchAll(fake)) != 0 || len(fallbackRules(fake)) != 0 {
		t.Errorf("the stop left 5440 %v and 5445 or 5450 %v, want none", catchAll(fake), fallbackRules(fake))
	}
	want := `level=WARN msg="` + refusedLeftLine + fakeWhere + ` state=holding detail="` + refusedDetail + `" fix="` + refusedFix + fakeTableForm.fix + `"`
	if n := strings.Count(said.String(), want); n != 1 {
		t.Errorf("the stop warned %d times, want once with %s:\n%s", n, want, said)
	}
}

// stuckKernel is the fake refusing every delete of a rule at 5450
type stuckKernel struct {
	*fakeKernel
	err error
}

func (k stuckKernel) DelRule(rule Rule) error {
	if rule.Priority == priorityRefused {
		return k.err
	}
	return k.fakeKernel.DelRule(rule)
}

// A failure's stop that finds no switch, but could not delete 5450 or list the
// rules, leaves 5450. It says that a rule can still refuse the host's traffic
// and never that this traffic leaves by its routes.
func TestStopForAFailureClaimsNoWayOutBehindARuleItLeaves(t *testing.T) {
	failed := errors.New("no buffer space available")
	for _, c := range []struct {
		cause       error
		ruled, none string
	}{{ErrMeshFailed, ruledLine, noneLine}, {ErrStartRefused, refusedRuledLine, refusedNoneLine}} {
		for name, refuse := range map[string]func(*Reconciler, *fakeKernel){
			"a delete refused": func(r *Reconciler, fake *fakeKernel) { r.use(stuckKernel{fake, failed}) },
			"a listing failed": func(_ *Reconciler, fake *fakeKernel) { fake.failRules = failed },
		} {
			t.Run(c.cause.Error()+", "+name, func(t *testing.T) {
				reconciler, fake := fallbackHarness(t, &ExitMode{Fallback: FallbackNone, LAN: exitPassLAN})
				if _, err := reconciler.reconcileTurn(); err != nil {
					t.Fatal(err)
				}
				fake.fallback = nil
				refuse(reconciler, fake)
				said := logged(t)
				if err := reconciler.withdraw(c.cause); !errors.Is(err, failed) {
					t.Errorf("the stop returned %v, want %v", err, failed)
				}
				if !slices.ContainsFunc(slices.Collect(maps.Keys(fake.rules)), func(rule Rule) bool { return rule.Priority == priorityRefused }) {
					t.Fatalf("the stop left the rules %v, want 5450 among them", fake.rules)
				}
				if n := strings.Count(said.String(), c.ruled+fakeWhere+" state=holding"); n != 1 || strings.Contains(said.String(), c.none) {
					t.Errorf("the stop warned %d times, want once with %q and never %q:\n%s", n, c.ruled, c.none, said)
				}
			})
		}
	}
}

// A stop for either failure of a node that is down deletes the switch with no
// warning, since the down is a stop somebody asked for
func TestStopForAFailureDeletesTheSwitchOfANodeThatIsDown(t *testing.T) {
	for _, cause := range []error{ErrMeshFailed, ErrStartRefused} {
		t.Run(cause.Error(), func(t *testing.T) {
			reconciler, fake := fallbackHarness(t, &ExitMode{Fallback: FallbackNone, LAN: exitPassLAN})
			if _, err := reconciler.reconcileTurn(); err != nil {
				t.Fatal(err)
			}
			said := logged(t)
			reconciler.enabled.Store(false)
			if err := reconciler.withdraw(cause); err != nil {
				t.Fatal(err)
			}
			if fake.fallback != nil || fake.fallbackDeletes != 1 || strings.Contains(said.String(), "kernel is leaving") {
				t.Errorf("the stop left %+v after %d deletes, want none after one and no warning:\n%s", fake.fallback, fake.fallbackDeletes, said)
			}
		})
	}
}

// stallingKernel is the fake whose listing of the routes and whose close each
// run a stall first, where a test holds a pass or the stop
type stallingKernel struct {
	*fakeKernel
	list, end func()
}

func (k stallingKernel) Routes() ([]Route, error) {
	k.list()
	return k.fakeKernel.Routes()
}

func (k stallingKernel) Close() error {
	k.end()
	return k.fakeKernel.Close()
}

// A disable, which a down asks for as well, never answers for a switch a
// failed mesh's stop leaves. The stop deletes the switch where the disable came
// ahead of its look there, during a pass still running among them. Behind that
// look the disable waits for the stop's end and answers with what it left, and
// so does each disable after it.
func TestDisableBesideAFailedMeshsStopNeverAnswersForASwitchLeft(t *testing.T) {
	const stands = "kernel: this node is stopping after a failure: its kill switch still stands, nftables table inet ranet3 chains fallback, output and routed"
	failed := errors.New("no buffer space available")
	refused := "delete the kill switch, nftables table inet ranet3 chains fallback, output and routed: " + failed.Error()
	for name, c := range map[string]struct {
		// stopping has the disable meet the stop rather than a pass, and closing its close rather than its look at the switch
		stopping, closing bool
		fallback          Fallback
		fault             func(*fakeKernel)
		// answer is in the first line of the disable's, empty for none, and left says the stop leaves the switch
		answer string
		left   bool
	}{
		"during a pass":                  {fallback: FallbackNone},
		"ahead of the stop's look":       {stopping: true, fallback: FallbackNone},
		"behind it":                      {stopping: true, closing: true, fallback: FallbackNone, answer: stands, left: true},
		"behind it, no switch asked for": {stopping: true, closing: true, fallback: FallbackUplink},
		"ahead of it, the delete refused": {stopping: true, fallback: FallbackNone, fault: func(fake *fakeKernel) { fake.failFallback = failed },
			answer: refused, left: true},
		"ahead of it, the listing of the routes failed too": {stopping: true, fallback: FallbackNone, fault: func(fake *fakeKernel) { fake.failFallback, fake.failList = failed, failed },
			answer: refused, left: true},
	} {
		t.Run(name, func(t *testing.T) {
			reconciler, fake := fallbackHarness(t, &ExitMode{Fallback: c.fallback, LAN: exitPassLAN})
			ctx, cancel := context.WithCancelCause(context.Background())
			defer cancel(nil)
			var armed atomic.Bool
			var once sync.Once
			reached, release := make(chan struct{}), make(chan struct{})
			// stops reports whether the loop has ended. A pass under way as the failure comes lists the routes under an ended
			// context as well, so the context does not tell that listing from the stop's.
			stops := func() bool {
				select {
				case <-reconciler.finished:
					return true
				default:
					return false
				}
			}
			stall := func(closing bool) func() {
				return func() {
					if armed.Load() && closing == c.closing && stops() == c.stopping {
						once.Do(func() { close(reached); <-release })
					}
				}
			}
			reconciler.use(stallingKernel{fake, stall(false), stall(true)})
			ended := make(chan error, 1)
			go func() { ended <- reconciler.Run(ctx) }()
			arrived(t, "the first pass", reconciler.FirstPass())
			armed.Store(true)
			if c.stopping {
				cancel(ErrMeshFailed)
			} else {
				reconciler.NetworkChanged(NetworkChange{})
			}
			arrived(t, "the stall", reached)
			if c.fault != nil {
				fake.mu.Lock()
				c.fault(fake)
				fake.mu.Unlock()
			}
			answered := make(chan error, 1)
			go func() { answered <- reconciler.SetEnabled(context.Background(), false) }()
			waitFor(t, func() bool { return !reconciler.Enabled() })
			if c.stopping {
				gone, leave := context.WithCancel(context.Background())
				leave()
				if err := reconciler.SetEnabled(gone, false); !errors.Is(err, context.Canceled) {
					t.Errorf("a disable whose caller left ahead of the stop's end answered %v, want %v", err, context.Canceled)
				}
			} else {
				if err := <-answered; err != nil {
					t.Errorf("the disable during a pass answered %v", err)
				}
				answered <- nil
				cancel(ErrMeshFailed)
			}
			close(release)
			if err := <-ended; (err != nil) != (c.fault != nil) {
				t.Errorf("the reconciler stopped with %v", err)
			}
			for _, err := range []error{<-answered, reconciler.SetEnabled(context.Background(), false)} {
				var first string
				if err != nil {
					first, _, _ = strings.Cut(err.Error(), "\n")
				}
				if (err != nil) != (c.answer != "") || !strings.Contains(first, c.answer) {
					t.Errorf("a disable answered %v, want %q in its first line", err, c.answer)
				}
			}
			if left := fake.fallback != nil; left != c.left {
				t.Errorf("the stop left the switch %t, want %t", left, c.left)
			}
		})
	}
}

// A disable whose wait has ended still answers with the end of a failed mesh's
// stop where that end is there. The select over the 2 picks either at random,
// so each case asks endedTries times.
func TestDisableTakesTheStopsEndThatIsThereAsItsWaitEnds(t *testing.T) {
	const endedTries = 64
	gone, leave := context.WithCancel(context.Background())
	leave()
	for fallback, answer := range map[Fallback]string{
		FallbackUplink: "",
		FallbackNone:   "kernel: this node is stopping after a failure: its kill switch still stands",
	} {
		t.Run(string(fallback), func(t *testing.T) {
			reconciler, _ := fallbackHarness(t, &ExitMode{Fallback: fallback, LAN: exitPassLAN})
			runThroughFirstPass(t, reconciler)(ErrMeshFailed)
			for try := range endedTries {
				err := reconciler.SetEnabled(gone, false)
				if answer == "" && err != nil || answer != "" && (err == nil || !strings.HasPrefix(err.Error(), answer)) {
					t.Fatalf("try %d: a disable behind the stop's end answered %v, want %q", try, err, answer)
				}
			}
		})
	}
}

// arrived waits for reached to close, failing t after waitBudget
func arrived(t *testing.T, what string, reached <-chan struct{}) {
	t.Helper()
	select {
	case <-reached:
	case <-time.After(waitBudget):
		t.Fatalf("%s did not come within %s", what, waitBudget)
	}
}

func TestFailedMeshsStopInModeThreeLeavesTheTable(t *testing.T) {
	tbl := fallbackTestTable().WithExit(&ExitMode{}, netip.MustParseAddr("3fff::1"), []netip.Addr{netip.MustParseAddr("3fff:0:0:e::46")}, false, 1)
	reconciler, fake := fallbackTableHarness(t, tbl, &hostNetwork{state: exitPassHost("docker0")})
	fake.fallback = &fallbackSets{tun: "ranet3"}
	said := logged(t)
	if err := reconciler.withdraw(ErrMeshFailed); err != nil {
		t.Fatal(err)
	}
	if fake.fallback == nil || fake.fallbackDeletes != 0 || strings.Count(said.String(), leftLine) != 1 {
		t.Errorf("in mode 3 the stop left a table %v after %d deletes, want it left with one warning:\n%s", fake.fallback != nil, fake.fallbackDeletes, said)
	}
}

// The LAN is each link's connected networks, forward's links among them, less
// the overlay and one schema.CapturesTheMachine counts, which is reported,
// with the carve-outs added. A lease wider than an overlay prefix keeps its
// gateway outside it, and a public part of one is named public. A network
// capturing the machine is named captured though it holds an overlay prefix.
func TestFallbackSetsLeaveOutTheOverlayAndWhatCapturesTheMachine(t *testing.T) {
	for _, c := range []struct {
		name      string
		overlay   []schema.Prefix
		view      exitView
		carveOuts []netip.Prefix
		want      fallbackSets
	}{
		{
			name:    "a network inside the overlay and one capturing the machine",
			overlay: exitPassOverlay,
			view: exitView{on: true, fallback: true, forwarded: []string{"docker0"}, lan: []netip.Prefix{prefix("198.51.100.0/24"), prefix("203.0.113.0/25"), prefix("2001:db8:a::/64")}, network: NetworkState{
				IPv4: NetworkFamily{Links: []Link{
					{Name: "docker0", Prefixes: []netip.Prefix{prefix("203.0.113.1/25")}},
					{Name: "eth0", Prefixes: []netip.Prefix{prefix("198.51.100.10/24"), prefix("198.51.100.10/6"), prefix("192.0.2.7/24")}},
				}},
				IPv6: NetworkFamily{Links: []Link{{Name: "eth0", Prefixes: []netip.Prefix{prefix("2001:db8:a::10/64"), prefix("2001:db8::10/12"), prefix("3fff::7/64")}}}},
			}},
			carveOuts: []netip.Prefix{prefix("192.0.2.1/32")},
			want: fallbackSets{
				tun: "ranet3", forwarded: []string{"docker0"},
				lan4:     []netip.Prefix{prefix("192.0.2.1/32"), prefix("198.51.100.0/24"), prefix("203.0.113.0/25")},
				lan6:     []netip.Prefix{prefix("2001:db8:a::/64")},
				captured: []netip.Prefix{prefix("196.0.0.0/6"), prefix("2000::/12")},
			},
		},
		{
			name:    "a lease wider than an overlay prefix with its gateway outside it",
			overlay: []schema.Prefix{schema.MustPrefix("192.168.100.0/24"), schema.MustPrefix("198.51.100.128/25"), schema.MustPrefix("203.0.113.128/25"), schema.MustPrefix("2001:db8:a:8000::/49")},
			view: exitView{on: true, fallback: true, forwarded: []string{"docker0"}, network: NetworkState{
				IPv4: NetworkFamily{Links: []Link{
					{Name: "docker0", Prefixes: []netip.Prefix{prefix("198.51.100.1/24")}},
					{Name: "eth0", Prefixes: []netip.Prefix{prefix("192.168.0.10/16"), prefix("203.0.113.10/24")}},
				}},
				IPv6: NetworkFamily{Links: []Link{{Name: "eth0", Prefixes: []netip.Prefix{prefix("2001:db8:a::10/48")}}}},
			}},
			carveOuts: []netip.Prefix{prefix("192.168.100.0/25")},
			want: fallbackSets{
				tun: "ranet3", forwarded: []string{"docker0"},
				lan4: []netip.Prefix{
					prefix("192.168.0.0/18"), prefix("192.168.64.0/19"), prefix("192.168.96.0/22"), prefix("192.168.100.0/25"), prefix("192.168.101.0/24"),
					prefix("192.168.102.0/23"), prefix("192.168.104.0/21"), prefix("192.168.112.0/20"), prefix("192.168.128.0/17"), prefix("198.51.100.0/25"),
				},
				public: []netip.Prefix{prefix("203.0.113.0/25"), prefix("2001:db8:a::/49")},
			},
		},
		{
			name:    "a network capturing the machine around an overlay prefix",
			overlay: []schema.Prefix{schema.MustPrefix("192.0.2.0/24"), schema.MustPrefix("3fff::/20")},
			view: exitView{on: true, fallback: true, network: NetworkState{
				IPv4: NetworkFamily{Links: []Link{{Name: "eth0", Prefixes: []netip.Prefix{prefix("192.0.2.7/6")}}}},
				IPv6: NetworkFamily{Links: []Link{{Name: "eth0", Prefixes: []netip.Prefix{prefix("3fff::7/12")}}}},
			}},
			want: fallbackSets{
				tun:      "ranet3",
				captured: []netip.Prefix{prefix("192.0.0.0/6"), prefix("3ff0::/12")},
			},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := c.view.fallbackSetsOf("ranet3", c.overlay, nil, c.carveOuts, nil)
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("the sets read\n%+v\nwant\n%+v", got, c.want)
			}
		})
	}
}

func TestFallbackSourcesMatchOwnSourceRulesInsideOverlay(t *testing.T) {
	own := parsedPrefixes([]string{"192.0.2.0/25", "192.0.2.0/26", "203.0.113.0/25", "3fff:1::/64", "2001:db8:5::/48"})
	view := exitView{own: own}
	sets := view.fallbackSetsOf("ranet3", exitPassOverlay, nil, nil, own)
	if !slices.Equal(sets.from4, parsedPrefixes([]string{"192.0.2.0/25", "203.0.113.0/25"})) ||
		!slices.Equal(sets.from6, parsedPrefixes([]string{"2001:db8:5::/48", "3fff:1::/64"})) {
		t.Fatalf("source sets are %v and %v", sets.from4, sets.from6)
	}
	if slices.Contains(sets.self4, prefix("192.0.2.0/25")) || slices.Contains(sets.self6, prefix("3fff:1::/64")) {
		t.Fatalf("destination sets unexpectedly include overlay own prefixes: %v and %v", sets.self4, sets.self6)
	}
	var from4, from6 []netip.Prefix
	for _, rule := range derivedRules(DefaultTable, exitPassOverlay, own, exitView{}) {
		if rule.Priority != priorityOwn {
			continue
		}
		if rule.Family == FamilyIPv4 {
			from4 = append(from4, rule.From.Prefix)
		} else {
			from6 = append(from6, rule.From.Prefix)
		}
	}
	if !slices.Equal(sets.from4, from4) || !slices.Equal(sets.from6, from6) {
		t.Errorf("source sets %v and %v differ from 5430 %v and %v", sets.from4, sets.from6, from4, from6)
	}
}

// Of a connected network only the parts inside the private and link-local
// ranges and the prefixes lan lists count as the LAN. A network inside a range
// counts whole, one holding a range counts for that range alone and is named
// public, and one outside every range is public and adds nothing. A listed
// prefix takes the part of a network it holds, and adds nothing no link is
// connected to. Each range's first and last networks count, and the networks
// just past either end are public.
func TestFallbackLANIsThePrivateAndLinkLocalPartsOfEachConnectedNetwork(t *testing.T) {
	for _, c := range []struct {
		name               string
		connected, listed  []string
		lan4, lan6, public []string
	}{
		{name: "a public network", connected: []string{"198.51.100.10/24", "2001:db8:a::10/64"}, public: []string{"198.51.100.0/24", "2001:db8:a::/64"}},
		{name: "a public network listed", connected: []string{"198.51.100.10/24", "2001:db8:a::10/64"}, listed: []string{"198.51.100.0/24", "2001:db8:a::/64"},
			lan4: []string{"198.51.100.0/24"}, lan6: []string{"2001:db8:a::/64"}},
		{name: "a listed part of a public network", connected: []string{"198.51.100.10/24", "2001:db8:a::10/64"}, listed: []string{"198.51.100.128/25", "2001:db8:a:0:8000::/65"},
			lan4: []string{"198.51.100.128/25"}, lan6: []string{"2001:db8:a:0:8000::/65"}, public: []string{"198.51.100.0/24", "2001:db8:a::/64"}},
		{name: "a listed network holding a connected one", connected: []string{"198.51.100.10/25"}, listed: []string{"198.51.100.0/24"}, lan4: []string{"198.51.100.0/25"}},
		{name: "a listed prefix no link is connected to", connected: []string{"198.51.100.10/24"}, listed: []string{"203.0.113.0/24", "2001:db8:b::/48"}, public: []string{"198.51.100.0/24"}},
		{name: "a network holding a private range", connected: []string{"172.1.2.3/8", "169.1.2.3/8"},
			lan4: []string{"169.254.0.0/16", "172.16.0.0/12"}, public: []string{"169.0.0.0/8", "172.0.0.0/8"}},
		{name: "a network holding a private range and listed the rest", connected: []string{"172.1.2.3/8"}, listed: []string{"172.0.0.0/8"}, lan4: []string{"172.0.0.0/8"}},
		{name: "a network inside a range", connected: []string{"10.1.2.3/8", "fd00::1/16"}, lan4: []string{"10.0.0.0/8"}, lan6: []string{"fd00::/16"}},
		{
			name: "each range's first and last networks",
			connected: []string{
				"10.0.0.1/24", "10.255.255.1/24", "172.16.0.1/24", "172.31.255.1/24", "192.168.0.1/24", "192.168.255.1/24", "169.254.0.1/24", "169.254.255.1/24",
				"fe80::1/64", "febf:ffff:ffff:ffff::1/64", "fc00::1/64", "fdff:ffff:ffff:ffff::1/64",
			},
			lan4: []string{"10.0.0.0/24", "10.255.255.0/24", "169.254.0.0/24", "169.254.255.0/24", "172.16.0.0/24", "172.31.255.0/24", "192.168.0.0/24", "192.168.255.0/24"},
			lan6: []string{"fc00::/64", "fdff:ffff:ffff:ffff::/64", "fe80::/64", "febf:ffff:ffff:ffff::/64"},
		},
		{
			name: "the networks just past each range",
			connected: []string{
				"9.255.255.1/24", "11.0.0.1/24", "172.15.255.1/24", "172.32.0.1/24", "192.167.255.1/24", "192.169.0.1/24", "169.253.255.1/24", "169.255.0.1/24",
				"fe7f:ffff:ffff:ffff::1/64", "fec0::1/64", "fbff:ffff:ffff:ffff::1/64", "fe00::1/64",
			},
			public: []string{
				"9.255.255.0/24", "11.0.0.0/24", "169.253.255.0/24", "169.255.0.0/24", "172.15.255.0/24", "172.32.0.0/24", "192.167.255.0/24", "192.169.0.0/24",
				"fbff:ffff:ffff:ffff::/64", "fe00::/64", "fe7f:ffff:ffff:ffff::/64", "fec0::/64",
			},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			var network NetworkState
			for _, text := range c.connected {
				connected := prefix(text)
				family := &network.IPv4
				if connected.Addr().Is6() {
					family = &network.IPv6
				}
				family.Links = append(family.Links, Link{Name: "eth0", Prefixes: []netip.Prefix{connected}})
			}
			view := exitView{on: true, fallback: true, network: network, lan: parsedPrefixes(c.listed)}
			got := view.fallbackSetsOf("ranet3", exitPassOverlay, nil, nil, nil)
			if !slices.Equal(got.lan4, parsedPrefixes(c.lan4)) || !slices.Equal(got.lan6, parsedPrefixes(c.lan6)) || !slices.Equal(got.public, parsedPrefixes(c.public)) {
				t.Errorf("connected to %v and listing %v the LAN reads %v and %v with %v public, want %v and %v with %v public",
					c.connected, c.listed, got.lan4, got.lan6, got.public, c.lan4, c.lan6, c.public)
			}
		})
	}
}

// With lan unwritten the status names exitPassHost's public networks, which the
// switch's LAN leaves out, and once lan lists them it names none
func TestFallbackStatusNamesEachPublicNetwork(t *testing.T) {
	for _, c := range []struct {
		lan    []schema.Prefix
		public []netip.Prefix
	}{
		{nil, []netip.Prefix{prefix("198.51.100.0/24"), prefix("2001:db8:a::/64")}},
		{exitPassLAN, nil},
	} {
		reconciler, _ := fallbackHarness(t, &ExitMode{Fallback: FallbackNone, LAN: c.lan})
		if _, err := reconciler.reconcileTurn(); err != nil {
			t.Fatal(err)
		}
		exit := reconciler.Stats().Exit
		if exit == nil || exit.Fallback == nil || !slices.Equal(exit.Fallback.Public, c.public) {
			t.Errorf("with lan %v the status names %+v, want %v public", c.lan, exit, c.public)
		}
	}
}

// heldWrite is a fake whose switch write reports that it has begun and then
// waits to be released, so a test holds the first pass inside the write
type heldWrite struct {
	*fakeKernel
	began   chan struct{}
	release chan struct{}
	once    sync.Once
}

func (h *heldWrite) writeFallback(s fallbackSets, remake bool) error {
	h.once.Do(func() { close(h.began) })
	<-h.release
	return h.fakeKernel.writeFallback(s, remake)
}

func TestFallbackFirstPassEndsWithTheTableWritten(t *testing.T) {
	t.Run("unwritten", func(t *testing.T) { checkFallbackFirstPass(t, "") })
	t.Run("none", func(t *testing.T) { checkFallbackFirstPass(t, FallbackNone) })
}

func checkFallbackFirstPass(t *testing.T, fallback Fallback) {
	t.Helper()
	network := &hostNetwork{state: exitPassHost("docker0")}
	tbl := fallbackTestTable().WithMode(&ExitMode{Fallback: fallback, LAN: exitPassLAN}).Normalized()
	rt := Runtime{Interface: "ranet3", Overlay: exitPassOverlay, Network: network.read, Sessions: func() int { return 1 }}
	routes := netstack.NewRouteTable()
	routes.Set(netip.Prefix{}, prefix("203.0.113.0/24"), netstack.Local)
	held := &heldWrite{fakeKernel: newFakeKernel(t), began: make(chan struct{}), release: make(chan struct{})}
	reconciler := newReconciler(tbl, rt, tbl.Assigned(nil), routes, held)
	select {
	case <-reconciler.FirstPass():
		t.Fatal("the first pass ended before Run started")
	default:
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- reconciler.Run(ctx) }()
	var released sync.Once
	release := func() { released.Do(func() { close(held.release) }) }
	t.Cleanup(func() {
		release()
		cancel()
		<-done
	})
	select {
	case <-held.began:
	case <-time.After(waitBudget):
		t.Fatalf("the first pass did not begin writing the table within %s", waitBudget)
	}
	select {
	case <-reconciler.FirstPass():
		t.Fatal("the first pass ended while the table's write was still held")
	default:
	}
	release()
	select {
	case <-reconciler.FirstPass():
	case <-time.After(waitBudget):
		t.Fatalf("the first pass did not end within %s", waitBudget)
	}
	held.mu.Lock()
	defer held.mu.Unlock()
	if held.fallbackWrites != 1 || held.fallback == nil {
		t.Errorf("the first pass ended with %d writes of the table, want it written once", held.fallbackWrites)
	}
}

// A read of systemd-resolved's servers that fails is logged once, however many
// reads fail after it, and a read that succeeds has the next failure logged
// again
func TestFallbackResolversLogAFailedReadOnceUntilOneSucceeds(t *testing.T) {
	const line = "kernel could not read the DNS servers systemd-resolved queries through each link"
	network := &hostNetwork{state: exitPassHost("docker0")}
	var failure error
	tbl := Table{Addresses: prefixes(prefix("192.0.2.1/32"), prefix("3fff::1/128"))}.WithMode(&ExitMode{Fallback: FallbackNone, LAN: exitPassLAN})
	reconciler, _, _ := harness(t, tbl, Runtime{Interface: "ranet3", Overlay: exitPassOverlay, Network: network.read,
		Resolvers: func() ([]LinkResolver, error) { return nil, failure }})
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	var said strings.Builder
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&said, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	for _, step := range []struct {
		failure error
		said    int
	}{
		{errors.New("varlink: connection refused"), 1},
		{errors.New("varlink: connection refused"), 1},
		{nil, 1},
		{errors.New("varlink: deadline exceeded"), 2},
	} {
		failure = step.failure
		reconciler.FallbackResolvers()
		if got := strings.Count(said.String(), line); got != step.said {
			t.Fatalf("after a read failing with %v the line was written %d times, want %d:\n%s", step.failure, got, step.said, said.String())
		}
	}
}

// parsedPrefixes is each text a prefix, nil for none
func parsedPrefixes(texts []string) []netip.Prefix {
	var out []netip.Prefix
	for _, text := range texts {
		out = append(out, prefix(text))
	}
	return out
}

// The status names the switch holding while no exit is live, passing while the
// mesh's defaults are installed, and not holding with the fault while the
// switch does not read back, each with what the drop counted. A pass leaves
// systemd-resolved unasked, and a read of the status asks it for the DNS
// servers it queries through a link beyond the LAN and this node's own
// prefixes. Each change of state is one event, and a reload to "uplink" ends
// the switch with one more and takes it out of the status.
func TestFallbackStatusNamesEachStateOnce(t *testing.T) {
	bus := events.New()
	network := &hostNetwork{state: exitPassHost("docker0")}
	resolvers := []LinkResolver{
		{Link: "eth0", Address: netip.MustParseAddr("198.51.100.53")},
		{Link: "eth0", Address: netip.MustParseAddr("203.0.113.53")},
		{Link: "eth0", Address: netip.MustParseAddr("fe80::53")},
		{Link: "ranet3", Address: netip.MustParseAddr("192.0.2.53")},
		{Link: "eth1", Address: netip.MustParseAddr("2001:db8:f::53")},
		{Link: "eth1", Address: netip.MustParseAddr("203.0.113.153")},
	}
	asked := 0
	tbl := Table{Addresses: prefixes(prefix("192.0.2.1/32"), prefix("3fff::1/128"))}.WithMode(&ExitMode{Fallback: FallbackNone, LAN: exitPassLAN})
	reconciler, routes, fake := harness(t, tbl, Runtime{Interface: "ranet3", Overlay: exitPassOverlay, Network: network.read, Events: bus,
		Resolvers: func() ([]LinkResolver, error) { asked++; return resolvers, nil }, Sessions: func() int { return 1 }})
	routes.Set(netip.Prefix{}, prefix("203.0.113.128/25"), netstack.Local)
	fake.fallbackDropped = 5
	status := func(want FallbackState) *FallbackStatus {
		t.Helper()
		if _, err := reconciler.reconcileTurn(); err != nil && want != FallbackNotHolding {
			t.Fatal(err)
		}
		exit := reconciler.Stats().Exit
		if exit == nil || exit.Fallback == nil || exit.Fallback.State != want {
			t.Fatalf("the status names the switch as %+v, want %s", exit, want)
		}
		return exit.Fallback
	}
	holding := status(FallbackHolding)
	if holding.Dropped != 5 || holding.DroppedBytes != 300 || holding.Fault != "" {
		t.Errorf("holding reads %+v, want 5 packets of 300 bytes", holding)
	}
	status(FallbackHolding)
	if asked != 0 {
		t.Errorf("two passes asked systemd-resolved %d times, want none", asked)
	}
	beyond := []LinkResolver{resolvers[1], resolvers[4]}
	if got := reconciler.FallbackResolvers(); !reflect.DeepEqual(got, beyond) || asked != 1 {
		t.Errorf("a read names the resolvers %v asking %d times, want %v asking once", got, asked, beyond)
	}
	routes.Set(netip.Prefix{}, prefix("0.0.0.0/0"), nil)
	routes.Set(netip.Prefix{}, prefix("::/0"), nil)
	status(FallbackPassing)
	fake.spoiled = "its set lan4 holds { }"
	if fault := status(FallbackNotHolding).Fault; fault != fake.spoiled {
		t.Errorf("not holding names %q, want %q", fault, fake.spoiled)
	}
	fake.spoiled = ""
	status(FallbackPassing)

	if err := reconciler.setTable(fallbackTestTable().WithMode(&ExitMode{Fallback: FallbackUplink}), exitPassOverlay, nil); err != nil {
		t.Fatal(err)
	}
	if !reconciler.adopt() {
		t.Fatal("the reconciler did not adopt uplink")
	}
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	if exit := reconciler.Stats().Exit; exit == nil || exit.Fallback != nil {
		t.Errorf("under uplink the status names the switch as %+v", exit)
	}
	var states []string
	for _, event := range bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "kernel.fallback" }, 0) {
		states = append(states, event.Attrs["was"]+" to "+event.Attrs["state"])
	}
	want := []string{"off to holding", "holding to passing", "passing to not holding", "not holding to passing", "passing to off"}
	if !slices.Equal(states, want) {
		t.Errorf("the switch's events read %v, want %v", states, want)
	}
}

// droppedHarness is a reconciler under fallback none on exitPassHost with docker0, whose fake reads 5 packets of 60 bytes dropped by the switch's last lines
// and restart a second reconciler on the same fake and routes, as a process started on the switch a killed one left builds
func droppedHarness(t *testing.T) (reconciler *Reconciler, fake *fakeKernel, restart func() *Reconciler) {
	t.Helper()
	network := &hostNetwork{state: exitPassHost("docker0")}
	tbl := Table{Addresses: prefixes(prefix("192.0.2.1/32"), prefix("3fff::1/128"))}.WithMode(&ExitMode{Fallback: FallbackNone, LAN: exitPassLAN})
	rt := Runtime{Interface: "ranet3", Overlay: exitPassOverlay, Network: network.read, Sessions: func() int { return 1 }}
	reconciler, routes, fake := harness(t, tbl, rt)
	routes.Set(netip.Prefix{}, prefix("203.0.113.128/25"), netstack.Local)
	fake.fallbackDropped = 5
	restart = func() *Reconciler {
		normalized := tbl.Normalized()
		return newReconciler(normalized, rt, normalized.Assigned(rt.Announced), routes, fake)
	}
	return reconciler, fake, restart
}

// dropsReported is the drops and state the last pass of reconciler reported for the switch
func dropsReported(reconciler *Reconciler) string {
	fallback := reconciler.Stats().Exit.Fallback
	if !fallback.DropsRead {
		return fmt.Sprintf("unread, %s", fallback.State)
	}
	return fmt.Sprintf("%d packets of %d bytes, %s", fallback.Dropped, fallback.DroppedBytes, fallback.State)
}

// setFallback switches reconciler's mode to mode and runs a pass, which fails exactly where failing
func setFallback(t *testing.T, reconciler *Reconciler, mode *ExitMode, failing bool) {
	t.Helper()
	if err := reconciler.setTable(reconciler.table.WithMode(mode), exitPassOverlay, nil); err != nil {
		t.Fatal(err)
	}
	reconciler.adopt()
	if _, err := reconciler.reconcileTurn(); (err != nil) != failing {
		t.Fatalf("a pass under %+v returned %v, want an error %t", mode, err, failing)
	}
}

// a pass whose read of the switch fails, and so rewrites nothing, reports the drops the last read found, which the next read that succeeds goes on from
// and none once a withdrawal deleted the switch they were read from
func TestFallbackDropsOutlastAReadThatFails(t *testing.T) {
	reconciler, fake, _ := droppedHarness(t)
	var got []string
	for _, failed := range []error{nil, errors.New("netlink: dump interrupted"), nil} {
		fake.failFallback = failed
		if _, err := reconciler.reconcileTurn(); (err != nil) != (failed != nil) {
			t.Fatalf("a pass whose read failed with %v returned %v", failed, err)
		}
		got = append(got, dropsReported(reconciler))
	}
	want := []string{"5 packets of 300 bytes, holding", "5 packets of 300 bytes, not holding", "5 packets of 300 bytes, holding"}
	if !slices.Equal(got, want) {
		t.Errorf("the passes reported %q, want %q", got, want)
	}

	// a withdrawal deletes the switch, so a read that fails after the switch comes back has no drops to keep
	setFallback(t, reconciler, &ExitMode{Fallback: FallbackUplink}, false)
	fake.failFallback = errors.New("netlink: dump interrupted")
	setFallback(t, reconciler, &ExitMode{Fallback: FallbackNone, LAN: exitPassLAN}, true)
	if got, want := dropsReported(reconciler), "0 packets of 0 bytes, not holding"; got != want {
		t.Errorf("after the switch was withdrawn and put back a failed read reported %q, want %q", got, want)
	}
}

// a withdrawal that cannot delete the switch leaves its drops in it, so a read that fails once the switch comes back keeps them
func TestFallbackDropsOutlastAWithdrawalThatCannotDelete(t *testing.T) {
	reconciler, fake, _ := droppedHarness(t)
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	fake.failFallback = errors.New("netlink: dump interrupted")
	setFallback(t, reconciler, &ExitMode{Fallback: FallbackUplink}, false)
	if fake.fallback == nil {
		t.Fatal("a delete that failed took the table")
	}
	setFallback(t, reconciler, &ExitMode{Fallback: FallbackNone, LAN: exitPassLAN}, true)
	got := []string{dropsReported(reconciler)}
	fake.failFallback = nil
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	got = append(got, dropsReported(reconciler))
	if want := []string{"5 packets of 300 bytes, not holding", "5 packets of 300 bytes, holding"}; !slices.Equal(got, want) {
		t.Errorf("after a withdrawal that left the table the passes reported %q, want %q", got, want)
	}
}

// a stop that cannot delete the switch leaves its drops in it, so a read that fails once the reconciler runs again keeps them
func TestFallbackDropsOutlastAStopThatCannotDelete(t *testing.T) {
	reconciler, fake, _ := droppedHarness(t)
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	fake.failFallback = errors.New("netlink: dump interrupted")
	if err := reconciler.withdraw(nil); err == nil {
		t.Fatal("a stop whose delete failed returned no error")
	}
	if fake.fallback == nil {
		t.Fatal("a delete that failed took the table")
	}
	if _, err := reconciler.reconcileTurn(); err == nil {
		t.Fatal("a pass whose read failed returned no error")
	}
	got := []string{dropsReported(reconciler)}
	fake.failFallback = nil
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	got = append(got, dropsReported(reconciler))
	if want := []string{"5 packets of 300 bytes, not holding", "5 packets of 300 bytes, holding"}; !slices.Equal(got, want) {
		t.Errorf("after a stop that left the table the passes reported %q, want %q", got, want)
	}
}

// a stop deletes the switch, so a read that fails once the reconciler runs again has no drops to keep
func TestFallbackDropsAreNoneOnceAStopDeletedTheTable(t *testing.T) {
	reconciler, fake, _ := droppedHarness(t)
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	if err := reconciler.withdraw(nil); err != nil {
		t.Fatal(err)
	}
	if fake.fallback != nil {
		t.Fatal("the stop left the table")
	}
	fake.failFallback = errors.New("netlink: dump interrupted")
	if _, err := reconciler.reconcileTurn(); err == nil {
		t.Fatal("a pass whose read failed returned no error")
	}
	if got, want := dropsReported(reconciler), "0 packets of 0 bytes, not holding"; got != want {
		t.Errorf("after the stop deleted the table a failed read reported %q, want %q", got, want)
	}
}

// a process started on the switch a killed one left, whose first read of it fails, reports no drops until a read of its own succeeds
// so the series never reads 0 between the 5 the switch held before the restart and the 5 it holds after, and nothing rewrites the switch
func TestFallbackDropsAreUnreadUntilAReadOfThisProcess(t *testing.T) {
	first, fake, restart := droppedHarness(t)
	if _, err := first.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	writes := fake.fallbackWrites
	second := restart()
	var got []string
	for _, failed := range []error{errors.New("netlink: dump interrupted"), nil} {
		fake.failFallback = failed
		if _, err := second.reconcileTurn(); (err != nil) != (failed != nil) {
			t.Fatalf("a pass whose read failed with %v returned %v", failed, err)
		}
		got = append(got, dropsReported(second))
	}
	if want := []string{"unread, not holding", "5 packets of 300 bytes, holding"}; !slices.Equal(got, want) || fake.fallbackWrites != writes {
		t.Errorf("across the restart the passes reported %q and wrote the table %d times, want %q and no write", got, fake.fallbackWrites-writes, want)
	}
}
