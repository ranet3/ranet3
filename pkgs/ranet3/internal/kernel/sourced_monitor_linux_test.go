// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/logtest"
	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/internal/nftables"
	"ranet3.com/pkgs/ranet3/schema"
)

const (
	// sourcedRestoreBudget is how soon a pass answers another writer's change
	// to the sourced filter, the settle window and one pass, with a tenfold
	// margin over the slowest such answer measured, 481 ms
	sourcedRestoreBudget = 5 * time.Second
	sourcedPoll          = 20 * time.Millisecond
	// sourcedLoopDevice is the tun sourcedLoop runs the loop on
	sourcedLoopDevice = "ranetfilter0"
)

// sourcedEnforced is whether the kernel enforces the sourced filter, as a
// socket of the test's own reads it: table inet ranet3 with no flag holding
// each of the filter's chains with a line, the check's last line among them,
// and what it read where not
func sourcedEnforced() (bool, string) {
	conn, err := nftables.Dial()
	if err != nil {
		return false, err.Error()
	}
	defer conn.Close()
	tables, err := nftables.Tables(conn, nftables.Table)
	if err != nil {
		return false, err.Error()
	}
	flags, held := tables[unix.NFPROTO_INET]
	if !held {
		return false, "no table inet " + nftables.Table
	}
	if flags != 0 {
		return false, fmt.Sprintf("table inet %s with flags %#x", nftables.Table, flags)
	}
	chains, err := nftables.TableChains(conn, unix.NFPROTO_INET, nftables.Table)
	if err != nil {
		return false, err.Error()
	}
	rules, err := nftables.TableRules(conn, unix.NFPROTO_INET, nftables.Table)
	if err != nil {
		return false, err.Error()
	}
	lines := map[string]int{}
	drop := false
	for _, rule := range rules {
		lines[rule.Chain]++
		drop = drop || rule.Chain == sourcedCheck.Name && rule.Spec == sourcedDrop
	}
	for _, chain := range sourcedContents.Chains {
		if !slices.Contains(chains, chain.Name) || lines[chain.Name] == 0 {
			drop = false
		}
	}
	return drop, fmt.Sprintf("chains %v with lines %v", chains, lines)
}

// sourcedSample is the reconciler's sourced status and last pass, and then
// the kernel's filter. After the one change a test makes only a pass writes
// the filter, which means a sample whose kernel read finds it unenforced found
// it unenforced at the status read too.
type sourcedSample struct {
	// taken is when the sample's last read, the kernel's, ended, and at is
	// taken since the start its caller names
	taken     time.Time
	at        time.Duration
	status    SourcedStatus
	passAt    time.Time
	enforcing bool
	kernel    string
}

// sourcedSampleGap runs after read gap, 1 to 3, of the four sourcedStatusSample
// makes, where a test runs the steps of a pass
var sourcedSampleGap = func(gap int) {}

// sourcedReads holds, for one reconciler, the last filter read the sourced
// loop's hook saw, a hold a test sets to stop a pass inside its read, and what
// a test has the loop run: once behind its next filter read or in place of its
// next stand of the filter, and behind each stand while stood is set
type sourcedReads struct {
	last                 atomic.Pointer[sourcedRead]
	hold                 atomic.Pointer[sourcedReadHold]
	behind, stand, stood atomic.Pointer[func() error]
}

type sourcedReadHold struct {
	reading, release chan struct{}
	once             sync.Once
	before           *Stats
}

func (reads *sourcedReads) holdNext() *sourcedReadHold {
	hold := &sourcedReadHold{reading: make(chan struct{}), release: make(chan struct{})}
	reads.hold.Store(hold)
	return hold
}

func (h *sourcedReadHold) changed(stats *Stats) bool {
	return stats != h.before
}

// sourcedRead is the Stats pointer current at a filter read, nil where no pass
// had stored its time
type sourcedRead struct{ stats *Stats }

// sourcedPassReads holds the sourcedReads of each reconciler of the sourced
// loop
var sourcedPassReads sync.Map

// sourcedStatusSample reads the pass, the status, the last filter read and the
// pass again, and answers the status and the pass only where both reads of the
// pass find the same one and, for a reconciler of the sourced loop, the filter
// read did not see that pass stored. In the tests that sample, which never
// reload, stop the reconciler under a key or enable it, every pass that
// publishes a status reads the filter first, through that hook, and stores its
// time after both. A status published after the pass answered stored its time
// comes from the pass after it, which stores nothing before the second read of
// the pass and whose filter read, ahead of the read of the status, saw the
// pass answered. So the status answered is the one in force when the pass
// answered with it stored its time.
func sourcedStatusSample(r *Reconciler) (SourcedStatus, *Stats, bool) {
	stats := r.stats.Load()
	sourcedSampleGap(1)
	status, _ := r.SourcedStatus()
	sourcedSampleGap(2)
	read := sourcedReadSince(r, stats)
	sourcedSampleGap(3)
	if r.stats.Load() != stats || read {
		return SourcedStatus{}, nil, false
	}
	return status, stats, true
}

// trySourcedSample is the status and the pass sourcedStatusSample answers, and
// then the kernel's filter, where it answers them
func trySourcedSample(r *Reconciler, since time.Time) (sourcedSample, bool) {
	status, stats, ok := sourcedStatusSample(r)
	if !ok {
		return sourcedSample{}, false
	}
	s := sourcedSample{status: status}
	if stats != nil {
		s.passAt = stats.At
	}
	s.enforcing, s.kernel = sourcedEnforced()
	s.taken = time.Now()
	s.at = s.taken.Sub(since)
	return s, true
}

// recordSourcedRead is the sourced loop's hook on a filter read of r, which
// the interleaving test runs as a pass's read
func recordSourcedRead(reads *sourcedReads, r *Reconciler) {
	read := &sourcedRead{r.stats.Load()}
	reads.last.Store(read)
	if hold := reads.hold.Load(); hold != nil {
		hold.once.Do(func() {
			hold.before = read.stats
			close(hold.reading)
			<-hold.release
		})
	}
}

// sourcedReadSince is whether the last filter read of a pass of r saw stats
// stored, false before any pass read the filter and for a reconciler of no
// sourced loop
func sourcedReadSince(r *Reconciler, stats *Stats) bool {
	reads, ok := sourcedPassReads.Load(r)
	if !ok {
		return false
	}
	last := reads.(*sourcedReads).last.Load()
	return last != nil && last.stats == stats
}

// healthy is a status that reads the filter held and the key not failing
func (s sourcedSample) healthy() bool {
	return s.status.Filter.State == "held" && s.status.State != "failing"
}

func (s sourcedSample) String() string {
	return fmt.Sprintf("at %s the status read %s (%q) with the filter %s after the pass that ended %s, and the kernel enforced it %t, %s",
		s.at.Round(time.Millisecond), s.status.State, s.status.Error, s.status.Filter.State, s.passAt.Format("15:04:05.000"), s.enforcing, s.kernel)
}

// sourcedLoop runs the loop of a sourced key on a fresh tun until the test
// ends, in mode 0 or, with killSwitch, mode 2 under fallback = "none", and
// answers it and its mesh once its first pass has ended. before runs ahead of
// the loop where it is not nil.
func sourcedLoop(t *testing.T, killSwitch bool, before func()) (*Reconciler, *netstack.RouteTable) {
	t.Helper()
	if os.Getuid() != 0 {
		t.Skip("the real netlink path needs root in an isolated namespace")
	}
	netnstest.EnterEmpty(t)
	return sourcedLoopHere(t, killSwitch, before)
}

// sourcedLoopHere is sourcedLoop in the network namespace the whole process
// runs in, as the crash helper's does
func sourcedLoopHere(t *testing.T, killSwitch bool, before func()) (*Reconciler, *netstack.RouteTable) {
	t.Helper()
	const device = sourcedLoopDevice
	createTUN(t, device)
	source := prefix("2001:db8:40::/48")
	host := netip.PrefixFrom(source.Addr().Next(), 128)
	destination := schema.MustPrefix("2001:db8:64::/96")
	table, runtime := platformFor(device)
	table.Addresses = []schema.Prefix{schema.PrefixFrom(host)}
	table.ownAnnounced = []netip.Prefix{source}
	table.Sourced = &Sourced{To: []schema.Prefix{destination}, ID: 201}
	table.Reconcile = schema.Duration(DefaultReconcileInterval)
	if killSwitch {
		table = table.WithMode(&ExitMode{Fallback: FallbackNone}).WithPathSource(host.Addr())
	}
	table = table.Normalized()
	if sourcedRestoreBudget >= DefaultReconcileInterval || releasedBudget >= DefaultReconcileInterval {
		t.Fatalf("the budgets %s and %s are not within the periodic pass %s", sourcedRestoreBudget, releasedBudget, DefaultReconcileInterval)
	}
	runtime.Overlay = []schema.Prefix{schema.PrefixFrom(source)}
	runtime.Announced = []netip.Prefix{source}
	runtime.Sessions = func() int { return 1 }
	opened, err := newPlatform(table, runtime)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = opened.Close() })
	p := opened.(*netlinkPlatform)
	setLinkFlags(t, p.conn.(*nlConn), p.index, unix.IFF_UP)
	if (p.fallback != nil) != killSwitch {
		t.Fatalf("with the kill switch %t the switch's monitor is open %t", killSwitch, p.fallback != nil)
	}
	mesh := netstack.NewRouteTable()
	mesh.Set(source, destination.Prefix, &netstack.Peer{ID: "gateway"})
	r := newReconciler(table, runtime, table.Assigned(runtime.Announced), mesh, p)
	reads := &sourcedReads{}
	sourcedPassReads.Store(r, reads)
	t.Cleanup(func() { sourcedPassReads.Delete(r) })
	p.sourcedFilterRead = func() SourcedFilter {
		recordSourcedRead(reads, r)
		read := p.readSourcedFilter()
		if behind := reads.behind.Swap(nil); behind != nil {
			if err := (*behind)(); err != nil {
				t.Errorf("behind the filter read: %v", err)
			}
		}
		return read
	}
	p.sourcedFilterApply = func(tun string, to, from []netip.Prefix) error {
		if stand := reads.stand.Swap(nil); stand != nil {
			return (*stand)()
		}
		err := p.standSourcedFilter(tun, to, from)
		if stood := reads.stood.Load(); err == nil && stood != nil {
			return (*stood)()
		}
		return err
	}
	if before != nil {
		before()
	}
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() { ended <- r.Run(ctx) }()
	t.Cleanup(func() {
		// a dropped hold has the loop's withdrawal clear the filter and its standing rules
		r.DropHold()
		cancel()
		select {
		case err := <-ended:
			if err != nil {
				t.Errorf("the loop's withdrawal: %v", err)
			}
		case <-time.After(waitBudget):
			t.Error("the loop did not stop")
		}
	})
	select {
	case <-r.FirstPass():
	case <-time.After(waitBudget):
		t.Fatal("the first pass did not end")
	}
	return r, mesh
}

// awaitSourced tries a sample of r each sourcedPoll until within past event,
// and answers the first taken by then that ok takes, failing t where none is
func awaitSourced(t *testing.T, r *Reconciler, event time.Time, within time.Duration, what string, ok func(sourcedSample) bool) sourcedSample {
	t.Helper()
	deadline := event.Add(within)
	var last sourcedSample
	taken := false
	for {
		if s, sampled := trySourcedSample(r, event); sampled && !s.taken.After(deadline) {
			if ok(s) {
				return s
			}
			last, taken = s, true
		}
		if time.Now().After(deadline) {
			if !taken {
				t.Fatalf("%s within %s: no sample was taken by then, each try refused as a pass was running or had stored its time since the try's first read", what, within)
			}
			t.Fatalf("%s within %s: %s", what, within, last)
		}
		time.Sleep(sourcedPoll)
	}
}

// quietSourced waits until no pass of r has ended for secondPassWindow
func quietSourced(t *testing.T, r *Reconciler) {
	t.Helper()
	last, since := r.Stats().At, time.Now()
	for deadline := since.Add(waitBudget); time.Since(since) < secondPassWindow; time.Sleep(sourcedPoll) {
		if time.Now().After(deadline) {
			t.Fatalf("passes still end %s after the start, the last at %s", waitBudget, last.Format("15:04:05.000"))
		}
		if at := r.Stats().At; !at.Equal(last) {
			last, since = at, time.Now()
		}
	}
}

// Another writer that deletes table inet ranet3, empties the sourced filter's
// check or sets the table dormant leaves the host's protected traffic
// unfiltered while the status still reads the filter held, until a pass
// writes it again. The filter's own monitor wakes that pass, in mode 0 as
// under the kill switch: within sourcedRestoreBudget of the change the kernel
// enforces the filter and the status reads it held from a pass after the
// change. In mode 0, where no other monitor watches the table, no pass
// follows the one that writes the filter again within secondPassWindow, as
// one would where the filter's own writes woke the loop.
func TestNetlinkSourcedFilterIsWrittenAgainWithinASettleOfAnotherWritersChange(t *testing.T) {
	another := func(t *testing.T, request nftables.Request) {
		conn, err := nftables.Dial()
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := conn.Batch([]nftables.Request{request}); err != nil {
			t.Fatalf("another writer's change: %v", err)
		}
	}
	for _, mode := range []int{0, 2} {
		for _, change := range []struct {
			name  string
			apply func(t *testing.T)
		}{
			{"deleted", func(t *testing.T) { another(t, nftables.DeleteTable(unix.NFPROTO_INET, nftables.Table)) }},
			{"flushed", func(t *testing.T) { another(t, sourcedCheck.Flush(unix.NFPROTO_INET)) }},
			{"dormant", func(t *testing.T) { flaggedTable(t, unix.NFT_TABLE_F_DORMANT, false, nil) }},
		} {
			t.Run(fmt.Sprintf("mode%d/%s", mode, change.name), func(t *testing.T) {
				netnstest.RunIsolated(t, func(t *testing.T) {
					r, _ := sourcedLoop(t, mode == 2, nil)
					if err := r.FirstPassError(); err != nil {
						t.Fatal(err)
					}
					awaitSourced(t, r, time.Now(), waitBudget, "no healthy status over an enforced filter", func(s sourcedSample) bool { return s.healthy() && s.enforcing })
					quietSourced(t, r)
					change.apply(t)
					changed := time.Now()
					if enforcing, held := sourcedEnforced(); enforcing {
						t.Fatalf("the change left the filter enforced, %s", held)
					}
					s := awaitSourced(t, r, changed, sourcedRestoreBudget, "no pass after the change wrote the filter again", func(s sourcedSample) bool {
						return s.enforcing && s.healthy() && s.passAt.After(changed)
					})
					t.Logf("written again and read held %s after the change", s.at.Round(time.Millisecond))
					if mode != 0 {
						return
					}
					time.Sleep(secondPassWindow)
					if at := r.Stats().At; !at.Equal(s.passAt) {
						t.Errorf("a pass ended at %s after the one at %s that wrote the filter again, with no other change made", at.Format("15:04:05.000"), s.passAt.Format("15:04:05.000"))
					}
				})
			})
		}
	}
}

// ownedSourcedLoop runs the loop of a sourced key in mode 0, where the kill
// switch's monitor is not open, over table inet ranet3 another socket made
// with flags, the owner flag among them, and answers once refusals passes in a
// row have been refused, the first and each a route change woke. It requires
// the retry the reconciler logs after the last refused pass to be at least
// heldQuiet and releasedBudget together, no pass to end in heldQuiet, the
// kernel not to enforce the filter and the status not to read it held through
// heldQuiet, and at its end the status to read the owned table's refusal with
// the filter absent beside diagnosis. release closes that socket.
func ownedSourcedLoop(t *testing.T, flags uint32, diagnosis string) (r *Reconciler, release func() error) {
	t.Helper()
	delays := &retryDelays{}
	r, mesh := sourcedLoop(t, false, func() {
		release = flaggedTable(t, flags, true, nil)
		logtest.SetDefault(t, slog.New(delays))
	})
	var at time.Time
	for i := range refusals {
		if i > 0 {
			mesh.Set(netip.Prefix{}, prefix(fmt.Sprintf("2001:db8:%x::/48", i)), nil)
		}
		at = refusedAfter(t, r, at)
	}
	var s sourcedSample
	taken := false
	for held := time.Now(); time.Since(held) < heldQuiet; time.Sleep(sourcedPoll) {
		sample, ok := trySourcedSample(r, held)
		if !ok || sample.at > heldQuiet {
			continue
		}
		if s, taken = sample, true; s.healthy() || s.enforcing {
			t.Fatalf("the filter reads held or enforced while another socket owns its table: %s", s)
		}
	}
	if !taken {
		t.Fatalf("no sample of the status was taken in %s while another socket owned its table", heldQuiet)
	}
	// a retry in the window would have run a refused pass by now
	if last := r.Stats().At; !last.Equal(at) {
		t.Fatalf("a pass ended at %s while the socket that owns the table stayed open, after the last refused one at %s", last, at)
	}
	if seen := delays.seen(); len(seen) == 0 || seen[len(seen)-1] < heldQuiet+releasedBudget {
		t.Fatalf("the refused passes logged the retries %v, want the last at least %s", seen, heldQuiet+releasedBudget)
	}
	if s.status.State != "failing" || !strings.Contains(s.status.Error, unix.EPERM.Error()) || s.status.Filter.State != "absent" || !strings.Contains(s.status.Filter.Error, diagnosis) {
		t.Fatalf("while another socket owns the table %s with the filter read %q, want the refusal %v and the filter absent beside %q", s, s.status.Filter.Error, unix.EPERM, diagnosis)
	}
	return r, release
}

// The close of the socket that owns table inet ranet3, which nf_tables
// notifies to no one, deletes the table, and a pass that ends after the close
// writes the sourced filter within releasedBudget of it, where the retry has
// backed off to the periodic pass: the kernel enforces the filter and the
// status reads it held. The status never reads the filter held over an
// unenforced one in between.
func TestNetlinkSourcedFilterIsWrittenAgainWithinAPollOfTheCloseThatReleasesAnOwnedTable(t *testing.T) {
	netnstest.RunIsolated(t, func(t *testing.T) {
		r, release := ownedSourcedLoop(t, 0x2, liveOwner)
		released := time.Now()
		if err := release(); err != nil {
			t.Fatal(err)
		}
		s := awaitSourced(t, r, released, releasedBudget, "the filter not written again after the close", func(s sourcedSample) bool {
			if s.healthy() && !s.enforcing {
				t.Fatalf("the status reads the filter held over an unenforced one: %s", s)
			}
			return s.healthy() && s.passAt.After(released)
		})
		t.Logf("written again and read held %s after the close", s.at.Round(time.Millisecond))
	})
}

// skipWithoutPersistentTables skips t under root where the kernel refuses
// table inet ranet3 with the owner and persist flags, as flaggedTable does,
// asking from a thread in a namespace of its own ahead of RunIsolated, which
// fails a test whose body skips
func skipWithoutPersistentTables(t *testing.T) {
	t.Helper()
	if os.Getuid() != 0 {
		return
	}
	const flags = 0x2 | persistentTableFlag
	err := netnstest.StartThread(t).Do(func() error {
		conn, err := nftables.Dial()
		if err != nil {
			return err
		}
		defer conn.Close()
		return makeFlaggedTable(conn, flags, nil)
	})
	if err != nil {
		refusedFlaggedTable(t, flags, err)
	}
}

// The close of the socket that owns table inet ranet3 under the persist flag
// leaves the table, which takes no write of the sourced filter's while the
// flag stands. A pass within releasedBudget of the close, which nf_tables
// notifies to no one, reads that refusal into the status in place of the
// owner's, with the delete that clears the flag named in the pass's error and
// in the filter's read, and the status never reads the filter held.
func TestNetlinkSourcedFilterReadsTheRefusalOfAnOrphanedPersistentTableWithinAPollOfTheClose(t *testing.T) {
	skipWithoutPersistentTables(t)
	netnstest.RunIsolated(t, func(t *testing.T) {
		r, release := ownedSourcedLoop(t, 0x2|persistentTableFlag, livePersistentOwner)
		// the orphaned table goes before the loop's withdrawal, as nft delete table does
		t.Cleanup(func() {
			conn, err := nftables.Dial()
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			if err := conn.Batch([]nftables.Request{nftables.DeleteTable(unix.NFPROTO_INET, nftables.Table)}); err != nil {
				t.Errorf("delete the orphaned table: %v", err)
			}
		})
		released := time.Now()
		if err := release(); err != nil {
			t.Fatal(err)
		}
		s := awaitSourced(t, r, released, releasedBudget, "no pass after the close", func(s sourcedSample) bool {
			if s.healthy() {
				t.Fatalf("the status reads the filter held over the orphaned table: %s", s)
			}
			return s.passAt.After(released)
		})
		if s.status.State != "failing" || !strings.Contains(s.status.Error, unix.EOPNOTSUPP.Error()) || !strings.Contains(s.status.Error, orphanedFix) || !strings.Contains(s.status.Filter.Error, orphanedFix) {
			t.Fatalf("the pass after the close left %s with the filter read %q, want the orphaned table's refusal %v and %q in both", s, s.status.Filter.Error, unix.EOPNOTSUPP, orphanedFix)
		}
	})
}

// The sourced filter's monitor opens at the filter's first stand and stays the
// one open across the stands after it. The filter's clear, and the platform's
// close after a stand again, each stop the monitor and what forwards its wakes.
func TestNetlinkSourcedFilterMonitorOpensAtTheFirstStandAndStopsAtClearAndClose(t *testing.T) {
	const device = "ranetwatch0"
	plat := rootRulePlatform(t, device)
	to, from := []netip.Prefix{prefix("2001:db8:1::/64")}, []netip.Prefix{prefix("2001:db8:2::/64")}
	stand := func() *sourcedWatch {
		t.Helper()
		if err := plat.standSourcedFilter(device, to, from); err != nil {
			t.Fatal(err)
		}
		if plat.sourcedWatch == nil {
			t.Fatal("no monitor is open after a stand")
		}
		return plat.sourcedWatch
	}
	stopped := func(w *sourcedWatch, by string) {
		t.Helper()
		for _, done := range []<-chan struct{}{w.done, w.monitor.Done()} {
			select {
			case <-done:
			case <-time.After(waitBudget):
				t.Fatalf("the filter's monitor runs on after %s", by)
			}
		}
	}
	if plat.sourcedWatch != nil {
		t.Fatal("a monitor is open before the first stand")
	}
	first := stand()
	if stand() != first {
		t.Fatal("a second stand opened another monitor")
	}
	if err := plat.clearSourcedFilter(); err != nil {
		t.Fatal(err)
	}
	if plat.sourcedWatch != nil {
		t.Fatal("a monitor is open after the clear")
	}
	stopped(first, "the clear")
	again := stand()
	if err := plat.Close(); err != nil {
		t.Fatal(err)
	}
	if plat.sourcedWatch != nil {
		t.Fatal("a monitor is open after the close")
	}
	stopped(again, "the close")
}

// The watch's socket closed ahead of the sourced filter's clear, the clear's
// own close of it fails with EBADF, which the clear returns, and the clear
// leaves no watch open and the filter unenforced and read absent.
func TestNetlinkSourcedFilterClearWithdrawsTheFilterWhereItsWatchFailsToClose(t *testing.T) {
	const device = "ranetwatch1"
	plat := rootRulePlatform(t, device)
	if err := plat.standSourcedFilter(device, []netip.Prefix{prefix("2001:db8:1::/64")}, []netip.Prefix{prefix("2001:db8:2::/64")}); err != nil {
		t.Fatal(err)
	}
	if enforcing, held := sourcedEnforced(); !enforcing {
		t.Fatalf("the stand left the filter unenforced, %s", held)
	}
	if err := plat.sourcedWatch.conn.Close(); err != nil {
		t.Fatal(err)
	}
	if err := plat.clearSourcedFilter(); !errors.Is(err, unix.EBADF) {
		t.Errorf("the clear returned %v, want the failed close of the watch's socket, %v", err, unix.EBADF)
	}
	if plat.sourcedWatch != nil {
		t.Error("a watch is open after the clear")
	}
	if enforcing, held := sourcedEnforced(); enforcing {
		t.Errorf("the clear left the filter enforced, %s", held)
	}
	if filter := plat.readSourcedFilter(); filter.State != "absent" {
		t.Errorf("after the clear the filter reads %s (%q), want absent", filter.State, filter.Error)
	}
}

// Each change and each loss the sourced filter's monitor reports wakes the
// route monitor's signal, the channel Notify hands the reconcile loop, where
// the route monitor itself wakes on nothing
func TestSourcedWatchWakesRouteMonitorSignalOnEachChangeAndLoss(t *testing.T) {
	for _, report := range []string{"a change", "a loss"} {
		t.Run(report, func(t *testing.T) {
			plat := &netlinkPlatform{monitor: startMonitor("scripted", newScriptedSource(nil), func(netlink.Message) bool { return false })}
			t.Cleanup(func() { _ = plat.monitor.Close() })
			changed, missed := make(chan struct{}, 1), make(chan struct{}, 1)
			w := &sourcedWatch{stop: make(chan struct{}), done: make(chan struct{})}
			go w.forward(changed, missed, plat.monitor.wake)
			t.Cleanup(func() {
				close(w.stop)
				<-w.done
			})
			if report == "a change" {
				changed <- struct{}{}
			} else {
				missed <- struct{}{}
			}
			awaitWake(t, plat.Notify(), report+" the filter's monitor reported")
		})
	}
}

// A pass that ends between a sample's read of the status and its second read
// of the pass time, publishing its status before its time, leaves no sample
// taken, and the sample after it holds that pass's status beside that pass's
// time, never the earlier pass's status beside it.
func TestSourcedSampleTakesTheStatusAndTimeOfOnePass(t *testing.T) {
	r := &Reconciler{}
	earlier, later := time.Unix(1, 0), time.Unix(2, 0)
	r.stats.Store(&Stats{At: earlier})
	r.sourcedStatus.Store(&SourcedStatus{State: "failing", Error: "the earlier pass's refusal"})
	ended := false
	sourcedSampleGap = func(gap int) {
		if gap == 2 && !ended {
			ended = true
			r.sourcedStatus.Store(&SourcedStatus{State: "active"})
			r.stats.Store(&Stats{At: later})
		}
	}
	t.Cleanup(func() { sourcedSampleGap = func(int) {} })
	if s, ok := trySourcedSample(r, time.Now()); ok {
		t.Errorf("a sample was taken across the end of a pass: the status %s (%q) beside the pass that ended %s", s.status.State, s.status.Error, s.passAt)
	}
	if s, ok := trySourcedSample(r, time.Now()); !ok || s.status.State != "active" || !s.passAt.Equal(later) {
		t.Errorf("the sample after the pass, taken %t, holds the status %s (%q) beside the pass that ended %s, want the later pass's status beside its time %s", ok, s.status.State, s.status.Error, s.passAt, later)
	}
}

func TestSourcedReadHoldDistinguishesStoresBeforeAndDuringTheRead(t *testing.T) {
	r, reads := &Reconciler{}, &sourcedReads{}
	r.stats.Store(&Stats{At: time.Unix(1, 0)})
	recordSourcedRead(reads, r)
	hold := reads.holdNext()
	defer close(hold.release)

	// a pass already past its hook can finish before the next hook takes the hold
	previous := &Stats{At: time.Unix(2, 0)}
	r.stats.Store(previous)
	go recordSourcedRead(reads, r)
	select {
	case <-hold.reading:
	case <-time.After(waitBudget):
		t.Fatal("the filter read did not take the hold")
	}
	if hold.changed(r.stats.Load()) {
		t.Error("the previous pass's store counted as a store during the hold")
	}
	r.stats.Store(&Stats{At: previous.At})
	if !hold.changed(r.stats.Load()) {
		t.Error("a store during the hold went undetected")
	}
}

// Even if the hook takes the hold before the flush, the held read reaches the kernel after release.
func TestNetlinkSourcedSampleWaitsOutAPassThatReadTheFilter(t *testing.T) {
	netnstest.RunIsolated(t, func(t *testing.T) {
		r, _ := sourcedLoop(t, false, nil)
		awaitSourced(t, r, time.Now(), waitBudget, "no healthy status over an enforced filter", func(s sourcedSample) bool { return s.healthy() && s.enforcing })
		quietSourced(t, r)
		recorded, ok := sourcedPassReads.Load(r)
		if !ok {
			t.Fatal("the sourced loop recorded no filter reads of its reconciler")
		}
		reads := recorded.(*sourcedReads)
		hold := reads.holdNext()
		released := sync.OnceFunc(func() {
			reads.hold.Store(nil)
			close(hold.release)
		})
		t.Cleanup(released)
		another, err := nftables.Dial()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = another.Close() })
		if err := another.Batch([]nftables.Request{sourcedCheck.Flush(unix.NFPROTO_INET)}); err != nil {
			t.Fatalf("another writer's flush of the filter's check: %v", err)
		}
		select {
		case <-hold.reading:
		case <-time.After(sourcedRestoreBudget):
			t.Fatalf("no pass read the filter within %s of the flush", sourcedRestoreBudget)
		}
		for held := time.Now(); time.Since(held) < secondPassWindow; time.Sleep(sourcedPoll) {
			if s, ok := trySourcedSample(r, held); ok {
				t.Fatalf("a sample was taken while a pass that read the filter had not stored its time: %s", s)
			}
		}
		if hold.changed(r.stats.Load()) {
			t.Fatal("a pass stored its time during the hold")
		}
		releasedAt := time.Now()
		released()
		var stored *Stats
		for deadline := releasedAt.Add(waitBudget); ; time.Sleep(sourcedPoll) {
			stored = r.stats.Load()
			if time.Now().After(deadline) {
				t.Fatalf("the released pass stored no time within %s of the release", waitBudget)
			}
			if hold.changed(stored) {
				break
			}
		}
		s := awaitSourced(t, r, releasedAt, waitBudget, "no sample after the released pass stored its time", func(s sourcedSample) bool { return !s.passAt.Before(stored.At) })
		// a pass the monitor woke behind the released one can have ended before the sample
		if !s.healthy() || !s.enforcing {
			t.Errorf("after the released pass stored its time at %s the sample reads %s, want the filter held and enforced", stored.At.Format("15:04:05.000"), s)
		}
	})
}

// sourcedStep is one step of a pass the sampler meets: the hook's read of the
// filter, a publication of the status, or the store of the pass time
type sourcedStep int

const (
	sourcedHook sourcedStep = iota
	sourcedPublish
	sourcedStore
)

// sourcedPassShapes is the shapes the interleaving test runs. A pass of the
// sampling tests reads the filter, once or more, each read before its one
// publication, if any, and each recording the same pass, so one hook stands
// for them all: it publishes by its observation or its failure, or publishes
// nothing new. A pass that reads nothing and one that publishes twice, a read
// before each, are conservative model cases, which only add interleavings.
var sourcedPassShapes = []struct {
	name  string
	steps []sourcedStep
}{
	{"publishes", []sourcedStep{sourcedHook, sourcedPublish, sourcedStore}},
	{"publishes nothing new", []sourcedStep{sourcedHook, sourcedStore}},
	{"reads nothing", []sourcedStep{sourcedStore}},
	{"publishes twice", []sourcedStep{sourcedHook, sourcedPublish, sourcedHook, sourcedPublish, sourcedStore}},
}

// sourcedPassStep is a step of pass number pass, publication a count of the
// pass's publications at a publication
type sourcedPassStep struct {
	pass, publication int
	step              sourcedStep
}

func (s sourcedPassStep) String() string {
	return fmt.Sprintf("pass %d %s", s.pass, [...]string{"reads the filter", fmt.Sprintf("publishes %d", s.publication), "stores its time"}[s.step])
}

// sourcedPlacements calls each with every placement of n steps in order
// around the sampler's four reads, gap 0 before the first and gap 4 after the
// last, gaps never decreasing
func sourcedPlacements(n int, each func(gaps []int)) {
	gaps := make([]int, n)
	var place func(i, from int)
	place = func(i, from int) {
		if i == n {
			each(gaps)
			return
		}
		for gap := from; gap <= 4; gap++ {
			gaps[i] = gap
			place(i+1, gap)
		}
	}
	place(0, 0)
}

// Every placement of the steps of up to three passes, each of a shape of
// sourcedPassShapes, around the four reads of sourcedStatusSample, on a
// reconciler no pass has run on and on one whose pass has stored its time,
// leaves each status sourcedStatusSample answers the one in force when the
// pass it answers stored its time. The steps run on the atomics the sourced
// loop's hook and the reconciler use.
func TestSourcedStatusSampleHoldsTheStatusOfItsPassInEveryInterleaving(t *testing.T) {
	t.Cleanup(func() { sourcedSampleGap = func(int) {} })
	cases, taken, wrong := 0, 0, 0
	var first string
	var shapes func(passes []int)
	shapes = func(passes []int) {
		var steps []sourcedPassStep
		for pass, shape := range passes {
			publication := 0
			for _, step := range sourcedPassShapes[shape].steps {
				if step == sourcedPublish {
					publication++
				}
				steps = append(steps, sourcedPassStep{pass: pass + 1, publication: publication, step: step})
			}
		}
		for _, started := range []bool{false, true} {
			sourcedPlacements(len(steps), func(gaps []int) {
				cases++
				r := &Reconciler{}
				reads := &sourcedReads{}
				sourcedPassReads.Store(r, reads)
				defer sourcedPassReads.Delete(r)
				// inForce is the status in force when each pass stored its time
				inForce := map[*Stats]string{}
				status := ""
				if started {
					reads.last.Store(&sourcedRead{nil})
					status = "pass 0 publishes 1"
					r.sourcedStatus.Store(&SourcedStatus{Error: status})
					r.stats.Store(&Stats{At: time.Unix(0, 0)})
				}
				inForce[r.stats.Load()] = status
				run := func(gap int) {
					for i, s := range steps {
						if gaps[i] != gap {
							continue
						}
						switch s.step {
						case sourcedHook:
							recordSourcedRead(reads, r)
						case sourcedPublish:
							status = s.String()
							r.sourcedStatus.Store(&SourcedStatus{Error: status})
						case sourcedStore:
							stats := &Stats{At: time.Unix(int64(s.pass), 0)}
							inForce[stats] = status
							r.stats.Store(stats)
						}
					}
				}
				run(0)
				sourcedSampleGap = run
				answered, stats, ok := sourcedStatusSample(r)
				sourcedSampleGap = func(int) {}
				run(4)
				if !ok {
					return
				}
				taken++
				if want := inForce[stats]; answered.Error != want {
					wrong++
					if first == "" {
						var names, at []string
						for _, shape := range passes {
							names = append(names, sourcedPassShapes[shape].name)
						}
						for i, s := range steps {
							at = append(at, fmt.Sprintf("%s in gap %d", s, gaps[i]))
						}
						beside := "no stored time"
						if stats != nil {
							beside = fmt.Sprintf("the time pass %d stored", stats.At.Unix())
						}
						first = fmt.Sprintf("with pass 0 stored %t and passes that %s, %s: the sample holds %q beside %s, when %q was in force",
							started, strings.Join(names, ", "), strings.Join(at, ", "), answered.Error, beside, want)
					}
				}
			})
		}
		if len(passes) < 3 {
			for shape := range sourcedPassShapes {
				shapes(append(slices.Clone(passes), shape))
			}
		}
	}
	shapes(nil)
	t.Logf("%d interleavings, %d samples taken", cases, taken)
	if taken == 0 {
		t.Errorf("none of %d interleavings answered a sample", cases)
	}
	if wrong != 0 {
		t.Errorf("%d of %d samples taken hold a status other than the one in force when their pass stored its time, the first %s", wrong, taken, first)
	}
}
