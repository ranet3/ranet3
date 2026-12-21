// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

type sourcedTransactionPlatform struct {
	ordinary          *fakeKernel
	source            *netlinkPlatform
	restorePrefix     netip.Prefix
	failRestoreRead   bool
	unexpectedAddress netip.Prefix
	// failStatusOnce has the next read of the status fail
	failStatusOnce bool
	// passes counts the passes begun under a key
	passes atomic.Int64
	// listingAddrs and listing run on the loop's goroutine before it reads addresses and routes, respectively
	listingAddrs atomic.Pointer[func()]
	listing      atomic.Pointer[func()]
	// failRemoval fails the removal of the key, and failOccupancy the check a table with the key meets before the loop takes it
	failRemoval   atomic.Pointer[error]
	failOccupancy atomic.Pointer[error]
	// failRemoved fails the removal of the key once it is done, as one that fails with the key's standing rules and filter gone does
	failRemoved atomic.Pointer[error]
	// strands is an address whose add reaches the tun and then fails, as an add whose notifications could not be read does
	strands atomic.Pointer[netip.Prefix]
	// filtered is the destinations the fake's sourced filter stands for, nil once it is cleared, and cleared counts the clears
	filtered atomic.Pointer[[]netip.Prefix]
	cleared  atomic.Int64
	// failStand, where set, runs on the loop's goroutine ahead of each stand of the key's protection, which fails with what it returns
	// failRetire does the same ahead of each retirement of the standing rules the key in force does not name
	failStand  atomic.Pointer[func() error]
	failRetire atomic.Pointer[func() error]
	// cancel ends the loop the harness runs without waiting for it, and returned holds Run's error once the harness's stop has read it
	cancel   context.CancelFunc
	returned atomic.Pointer[error]
}

func (p *sourcedTransactionPlatform) Routes() ([]Route, error) {
	if listing := p.listing.Load(); listing != nil {
		(*listing)()
	}
	return p.ordinary.Routes()
}
func (p *sourcedTransactionPlatform) AddRoute(route Route) error { return p.ordinary.AddRoute(route) }
func (p *sourcedTransactionPlatform) DelRoute(route Route) error { return p.ordinary.DelRoute(route) }
func (p *sourcedTransactionPlatform) Addrs() ([]netip.Prefix, error) {
	if listing := p.listingAddrs.Load(); listing != nil {
		(*listing)()
	}
	return p.ordinary.Addrs()
}
func (p *sourcedTransactionPlatform) AddAddr(addr netip.Prefix) error {
	if stranded := p.strands.Load(); stranded != nil && *stranded == addr {
		p.ordinary.byHand(addr, true)
		return unix.EIO
	}
	return p.ordinary.AddAddr(addr)
}
func (p *sourcedTransactionPlatform) DelAddr(addr netip.Prefix) error {
	return p.ordinary.DelAddr(addr)
}
func (p *sourcedTransactionPlatform) Rules() ([]Rule, error) { return p.ordinary.Rules() }
func (p *sourcedTransactionPlatform) AddRule(rule Rule) error {
	if err := p.ordinary.AddRule(rule); err != nil {
		return err
	}
	conn := p.source.conn.(*sourcedMirrorConn)
	conn.mu.Lock()
	defer conn.mu.Unlock()
	conn.rules = append(conn.rules, netlink.Message{Kind: unix.RTM_NEWRULE, Data: p.source.ruleMessage(rule)})
	return nil
}
func (p *sourcedTransactionPlatform) DelRule(rule Rule) error {
	if err := p.ordinary.DelRule(rule); err != nil {
		return err
	}
	conn := p.source.conn.(*sourcedMirrorConn)
	conn.mu.Lock()
	defer conn.mu.Unlock()
	for i, message := range conn.rules {
		held, ok := decodeDumpedRule(message)
		if ok && sourcedExactShape(held, rule, p.source.table.Proto) {
			conn.rules = slices.Delete(conn.rules, i, i+1)
			break
		}
	}
	return nil
}
func (p *sourcedTransactionPlatform) where(table Table) string { return p.ordinary.where(table) }
func (p *sourcedTransactionPlatform) Notify() <-chan struct{}  { return nil }
func (p *sourcedTransactionPlatform) Close() error             { return nil }
func (p *sourcedTransactionPlatform) retable(table Table) {
	p.source.retable(table)
	if table.Sourced != nil {
		return
	}
	if p.failRestoreRead {
		p.ordinary.mu.Lock()
		p.ordinary.failAddrs = unix.EIO
		p.ordinary.mu.Unlock()
	}
	if p.unexpectedAddress.IsValid() {
		p.ordinary.byHand(p.unexpectedAddress, true)
	}
}
func (p *sourcedTransactionPlatform) SourcedRules() ([]DumpedRule, error) {
	return p.source.SourcedRules()
}
func (p *sourcedTransactionPlatform) SourcedRoutes(id schema.TableID) ([]Route, int, error) {
	return p.source.SourcedRoutes(id)
}
func (p *sourcedTransactionPlatform) preflightSourcedOccupancy(table Table, tun string) error {
	if failing := p.failOccupancy.Load(); failing != nil {
		return *failing
	}
	return p.source.preflightSourcedOccupancy(table, tun)
}
func (p *sourcedTransactionPlatform) preflightSourcedRemoval() error {
	return p.source.preflightSourcedRemoval()
}
func (p *sourcedTransactionPlatform) removeSourcedKey(r *Reconciler) error {
	if failing := p.failRemoval.Load(); failing != nil {
		return *failing
	}
	if err := p.source.removeSourcedKey(r); err != nil {
		return err
	}
	if failing := p.failRemoved.Load(); failing != nil {
		return *failing
	}
	return nil
}
func (p *sourcedTransactionPlatform) standSourced(r *Reconciler, network passNetwork) error {
	p.passes.Add(1)
	if failing := p.failStand.Load(); failing != nil {
		if err := (*failing)(); err != nil {
			return err
		}
	}
	return p.source.standSourced(r, network)
}
func (p *sourcedTransactionPlatform) retireSourced(r *Reconciler, routes []Route, staged bool) error {
	return p.source.retireSourced(r, routes, staged)
}
func (p *sourcedTransactionPlatform) mirrorSourced(r *Reconciler, routes []Route) error {
	return p.source.mirrorSourced(r, routes)
}
func (p *sourcedTransactionPlatform) armSourced(r *Reconciler, routes []Route) error {
	return p.source.armSourced(r, routes)
}
func (p *sourcedTransactionPlatform) releaseSourcedGuards(r *Reconciler) error {
	return p.source.releaseSourcedGuards(r)
}
func (p *sourcedTransactionPlatform) retireSourcedStanding(r *Reconciler) (bool, error) {
	if failing := p.failRetire.Load(); failing != nil {
		if err := (*failing)(); err != nil {
			return false, err
		}
	}
	return p.source.retireSourcedStanding(r)
}
func (p *sourcedTransactionPlatform) disarmSourcedPeers(r *Reconciler) error {
	return p.source.disarmSourcedPeers(r)
}
func (p *sourcedTransactionPlatform) withdrawSourcedAdmission(r *Reconciler) (bool, error) {
	return p.source.withdrawSourcedAdmission(r)
}
func (p *sourcedTransactionPlatform) clearSourcedStanding() error {
	return p.source.clearSourcedStanding()
}
func (p *sourcedTransactionPlatform) sourcedObserved(r *Reconciler, routes []Route) (SourcedStatus, error) {
	if p.failStatusOnce {
		p.failStatusOnce = false
		return SourcedStatus{}, unix.EIO
	}
	status, err := p.source.sourcedObserved(r, routes)
	if err == nil && r.activeReload != nil && r.table.Sourced != nil &&
		r.table.Sourced.To[0].Prefix == p.restorePrefix {
		if p.failRestoreRead {
			p.ordinary.mu.Lock()
			p.ordinary.failAddrs = unix.EIO
			p.ordinary.mu.Unlock()
		}
		if p.unexpectedAddress.IsValid() {
			p.ordinary.byHand(p.unexpectedAddress, true)
		}
	}
	return status, err
}

// harnessBudget is how long the sourced harness waits for its loop: for the first pass, and for Run to return once stopped
const harnessBudget = 3 * time.Second

func sourcedTransactionHarness(t *testing.T, buses ...*events.Bus) (*Reconciler, *fakeKernel, *sourcedMirrorConn, func()) {
	t.Helper()
	return sourcedTransactionHarnessAnnouncing(t, nil, buses...)
}

// sourcedTransactionHarnessAnnouncing is sourcedTransactionHarness whose node announces announced, each then a supported
// source network, and whose tun is up where it announces any, so the committed policy arms each pair
func sourcedTransactionHarnessAnnouncing(t *testing.T, announced []netip.Prefix, buses ...*events.Bus) (*Reconciler, *fakeKernel, *sourcedMirrorConn, func()) {
	t.Helper()
	source, raw := writePlatform(t)
	conn := &sourcedMirrorConn{fakeNetlink: raw, up: len(announced) != 0}
	source.conn = conn
	ordinary := newFakeKernel(t)
	plat := &sourcedTransactionPlatform{ordinary: ordinary, source: source}
	source.sourcedFilterApply = func(_ string, to, _ []netip.Prefix) error {
		plat.filtered.Store(&to)
		return nil
	}
	source.sourcedFilterClear = func() error {
		plat.filtered.Store(nil)
		plat.cleared.Add(1)
		return nil
	}
	source.sourcedFilterRead = func() SourcedFilter { return SourcedFilter{State: "held"} }
	old := netip.MustParsePrefix("2001:db8:aa::1/128")
	table := (Table{ID: 200, Proto: DefaultProtocol, Sourced: &Sourced{To: []schema.Prefix{schema.MustPrefix("fd5e:db8:10:2::/96")}, ID: 201},
		Addresses: []schema.Prefix{schema.PrefixFrom(old)}, Reconcile: schema.Duration(time.Minute)}).Normalized()
	table.ownAnnounced = announced
	source.retable(table)
	conn.view = source.sourcedRouteView(201)
	mesh := netstack.NewRouteTable()
	mesh.Set(netip.Prefix{}, table.Sourced.To[0].Prefix, &netstack.Peer{ID: "synthetic"})
	mesh.Set(netip.Prefix{}, netip.MustParsePrefix("fd5e:db8:10:3::/96"), &netstack.Peer{ID: "synthetic-next"})
	runtime := Runtime{Interface: "tun7", Overlay: []schema.Prefix{schema.MustPrefix("fd5e:db8:10::/48")}}
	if len(buses) != 0 {
		runtime.Events = buses[0]
	}
	r := newReconciler(table, runtime, table.Assigned(nil), mesh, plat)
	ctx, cancel := context.WithCancel(context.Background())
	plat.cancel = cancel
	ended := make(chan error, 1)
	go func() { ended <- r.Run(ctx) }()
	// halted stops the loop behind a first pass that gave the test nothing to run on, and waits for it as the stop below does
	halted := func(behind string) {
		cancel()
		select {
		case <-ended:
		case <-time.After(harnessBudget):
			t.Errorf("synthetic reconciler did not stop behind %s", behind)
		}
	}
	select {
	case <-r.FirstPass():
		if err := r.FirstPassError(); err != nil {
			halted("its first pass, which failed")
			t.Fatalf("initial synthetic policy: %v", err)
		}
	case <-time.After(harnessBudget):
		halted("its first pass, which did not complete")
		t.Fatal("initial synthetic policy did not complete")
	}
	return r, ordinary, conn, func() {
		cancel()
		select {
		case err := <-ended:
			plat.returned.Store(&err)
		case <-time.After(harnessBudget):
			t.Error("synthetic reconciler did not stop")
		}
	}
}

func sourcedEventAttrs(bus *events.Bus) []map[string]string {
	list := bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "kernel.sourced" }, 0)
	attrs := make([]map[string]string, 0, len(list))
	for _, event := range list {
		attrs = append(attrs, event.Attrs)
	}
	return attrs
}

func TestSourcedEventsFollowCommittedReloadAndWithdrawal(t *testing.T) {
	bus := events.New()
	r, _, _, stop := sourcedTransactionHarness(t, bus)
	defer stop()
	wantActive := map[string]string{"state": "active", "named": "1", "supported": "1",
		"pairs": "1", "rules": "3", "limited": "false", "filter": "held"}
	if got := sourcedEventAttrs(bus); len(got) != 1 || !maps.Equal(got[0], wantActive) {
		t.Fatalf("first committed answer emitted %v, want %v", got, wantActive)
	}
	previous := r.Table()
	next := previous
	next.Sourced = &Sourced{To: []schema.Prefix{schema.MustPrefix("fd5e:db8:10:3::/96")}, ID: 201}
	overlay := []schema.Prefix{schema.MustPrefix("fd5e:db8:10::/48")}
	if err := r.setTable(next, overlay, nil); err != nil {
		t.Fatal(err)
	}
	if current, ok := r.SourcedStatus(); !ok || len(current.Answers) == 0 || current.Answers[0].To != next.Sourced.To[0].Prefix {
		t.Fatalf("committed reload did not expose its new answer: %+v", current)
	}
	if got := sourcedEventAttrs(bus); len(got) != 2 || !maps.Equal(got[1], wantActive) {
		t.Fatalf("changed committed answer emitted %v, want %v", got, wantActive)
	}
	if err := r.setTable(next, overlay, nil); err != nil {
		t.Fatal(err)
	}
	if got := sourcedEventAttrs(bus); len(got) != 2 {
		t.Fatalf("equal committed answer produced %v", got)
	}
	rejected := next
	rejected.Sourced = &Sourced{To: next.Sourced.To, ID: 202}
	if err := r.setTable(rejected, overlay, nil); err == nil || err.Error() != "kernel: cap.table.sourced id changed, restart to apply" {
		t.Fatalf("changed sourced id was not refused: %v", err)
	}
	if got := sourcedEventAttrs(bus); len(got) != 2 || r.Table().Sourced.ID != 201 {
		t.Fatalf("rejected reload emitted an event or changed the policy: %v", got)
	}
	next.Sourced = nil
	if err := r.setTable(next, overlay, nil); err != nil {
		t.Fatal(err)
	}
	wantOff := map[string]string{"state": "off", "named": "0", "supported": "0",
		"pairs": "0", "rules": "0", "limited": "false"}
	if got := sourcedEventAttrs(bus); len(got) != 3 || !maps.Equal(got[2], wantOff) {
		t.Fatalf("key withdrawal emitted %v, want %v", got, wantOff)
	}
}

func TestSourcedReloadRestoresOwnedKernelStateAfterFailedAddressWrite(t *testing.T) {
	bus := events.New()
	r, ordinary, _, stop := sourcedTransactionHarness(t, bus)
	defer stop()
	beforeEvents := sourcedEventAttrs(bus)
	if len(beforeEvents) != 1 {
		t.Fatalf("first committed policy emitted %v", beforeEvents)
	}
	before, err := r.readSourcedReloadState(201)
	if err != nil {
		t.Fatal(err)
	}
	if len(before.routes) == 0 || len(before.rules) == 0 || len(before.addresses) == 0 || len(before.admission) == 0 {
		t.Fatalf("initial owned kernel state did not exercise every reader: %+v", before)
	}
	previous := r.Table()
	next := previous
	other := netip.MustParsePrefix("2001:db8:bb::1/128")
	next.Addresses = []schema.Prefix{schema.PrefixFrom(other)}
	ordinary.failAssign[other] = unix.EIO
	if err := r.setTable(next, []schema.Prefix{schema.MustPrefix("fd5e:db8:11::/48")}, nil); !errors.Is(err, unix.EIO) {
		t.Fatalf("failed address write returned %v", err)
	}
	after, err := r.readSourcedReloadState(201)
	if err != nil || before.table != after.table ||
		!sameSourcedMembers(before.addresses, after.addresses) ||
		!sameSourcedMembers(before.routes, after.routes) ||
		!sameSourcedMembers(before.rules, after.rules) ||
		!sameSourcedMembers(before.mirror, after.mirror) ||
		!sameSourcedMembers(before.admission, after.admission) ||
		!maps.Equal(before.owned, after.owned) || !reflect.DeepEqual(r.Table(), previous) {
		t.Fatalf("rejected reload changed kernel state or table: read %v", err)
	}
	if got := sourcedEventAttrs(bus); !reflect.DeepEqual(got, beforeEvents) {
		t.Fatalf("rejected address write published tentative policy: before %v, after %v", beforeEvents, got)
	}
}

func TestSourcedNotificationSurvivesRemovalAndFailedFirstKey(t *testing.T) {
	r, ordinary, _, stop := sourcedTransactionHarness(t)
	defer stop()
	changed := r.SourcedChanges()
	if changed == nil {
		t.Fatal("first key allocated no notification channel")
	}
	select {
	case <-changed:
	default:
		t.Fatal("initial sourced observation did not signal")
	}
	keyed := r.Table()
	keyless := keyed
	keyless.Sourced = nil
	overlay := []schema.Prefix{schema.MustPrefix("fd5e:db8:10::/48")}
	if err := r.setTable(keyless, overlay, nil); err != nil {
		t.Fatalf("remove key: %v", err)
	}
	if _, present := r.SourcedStatus(); present || r.SourcedChanges() != changed {
		t.Fatal("key removal did not publish absent status on the same channel")
	}
	select {
	case <-changed:
	default:
		t.Fatal("key withdrawal produced no notification")
	}
	before, err := r.readSourcedReloadState(201)
	if err != nil {
		t.Fatal(err)
	}
	other := netip.MustParsePrefix("2001:db8:cc::1/128")
	keyed.Addresses = []schema.Prefix{schema.PrefixFrom(other)}
	ordinary.failAssign[other] = unix.EIO
	if err := r.setTable(keyed, overlay, nil); !errors.Is(err, unix.EIO) {
		t.Fatalf("failed first key answered %v", err)
	}
	after, err := r.readSourcedReloadState(201)
	if err != nil || !sameSourcedMembers(before.addresses, after.addresses) ||
		!sameSourcedMembers(before.routes, after.routes) ||
		!sameSourcedMembers(before.rules, after.rules) ||
		!sameSourcedMembers(before.mirror, after.mirror) ||
		!sameSourcedMembers(before.admission, after.admission) ||
		!maps.Equal(before.owned, after.owned) || !reflect.DeepEqual(r.Table(), keyless) {
		t.Fatalf("rejected first key left kernel policy or table changed: %v", err)
	}
	if _, present := r.SourcedStatus(); present || r.SourcedChanges() != changed {
		t.Fatal("failed first key published a tentative answer or replaced the channel")
	}
	select {
	case <-changed:
		t.Fatal("rejected first key signaled an uncommitted status")
	default:
	}
}

func TestSourcedReloadConfirmsKernelAfterLostAcknowledgmentOrMainRead(t *testing.T) {
	cases := []struct {
		name    string
		inject  func(*sourcedMirrorConn)
		wantErr error
	}{
		{"lost mirror acknowledgment", func(c *sourcedMirrorConn) { c.failAckOnce = true }, unix.ENOBUFS},
		{"lost main read", func(c *sourcedMirrorConn) { c.failMainOnce = true }, unix.EIO},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bus := events.New()
			r, _, conn, stop := sourcedTransactionHarness(t, bus)
			defer stop()
			beforeEvents := sourcedEventAttrs(bus)
			if len(beforeEvents) != 1 {
				t.Fatalf("first committed policy emitted %v", beforeEvents)
			}
			before, err := r.readSourcedReloadState(201)
			if err != nil {
				t.Fatal(err)
			}
			status, present := r.SourcedStatus()
			if !present {
				t.Fatal("old kernel policy has no answer")
			}
			changed := r.SourcedChanges()
			<-changed
			previous := r.Table()
			next := previous
			next.Sourced = &Sourced{To: []schema.Prefix{schema.MustPrefix("fd5e:db8:10:3::/96")}, ID: 201}
			tc.inject(conn)
			if err := r.setTable(next, []schema.Prefix{schema.MustPrefix("fd5e:db8:10::/48")}, nil); !errors.Is(err, tc.wantErr) {
				t.Fatalf("uncertain kernel write or read returned %v", err)
			}
			after, err := r.readSourcedReloadState(201)
			current, present := r.SourcedStatus()
			if err != nil || !sameSourcedMembers(before.addresses, after.addresses) ||
				!sameSourcedMembers(before.routes, after.routes) ||
				!sameSourcedMembers(before.rules, after.rules) ||
				!sameSourcedMembers(before.mirror, after.mirror) ||
				!sameSourcedMembers(before.admission, after.admission) ||
				!maps.Equal(before.owned, after.owned) || !reflect.DeepEqual(r.Table(), previous) ||
				!present || !reflect.DeepEqual(status, current) {
				t.Fatalf("uncertain reload published or retained unconfirmed policy: read %v", err)
			}
			if got := sourcedEventAttrs(bus); !reflect.DeepEqual(got, beforeEvents) {
				t.Fatalf("failed post-adoption readback published tentative policy: before %v, after %v", beforeEvents, got)
			}
			select {
			case <-changed:
				t.Fatal("failed reload published tentative answers")
			default:
			}
		})
	}
}

// A refused keyed reload whose restoration verifies answers with the state that restoration read, where a failed pass or an
// earlier reload's unverified restoration had left it failing
func TestSourcedVerifiedRestorationEndsFailingState(t *testing.T) {
	overlay, refused := []schema.Prefix{schema.MustPrefix("fd5e:db8:10::/48")}, netip.MustParsePrefix("2001:db8:cc::1/128")
	for _, test := range []struct {
		name, left string
		passes     int64
		leave      func(*testing.T, *Reconciler, *sourcedMirrorConn)
	}{
		{"a failed pass", unix.EIO.Error(), 1, func(t *testing.T, r *Reconciler, conn *sourcedMirrorConn) {
			conn.mu.Lock()
			conn.failMainOnce = true
			conn.mu.Unlock()
			r.network <- struct{}{}
			waitFor(t, func() bool {
				status, _ := r.SourcedStatus()
				return status.State == "failing"
			})
		}},
		{"an unverified restoration", "could not be restored", 2, func(t *testing.T, r *Reconciler, conn *sourcedMirrorConn) {
			refusedUnread(t, r, conn, overlay, func(p *sourcedTransactionPlatform) { p.failRestoreRead = true })
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			// a retry ends the state by itself, so a try counts only where the reload's two passes alone follow the failure
			try := func() bool {
				r, ordinary, conn, stop := sourcedTransactionHarness(t)
				defer stop()
				ordinary.failAssign[refused] = unix.EIO
				platform, next := r.plat.(*sourcedTransactionPlatform), r.Table()
				next.Addresses = append(slices.Clone(next.Addresses), schema.PrefixFrom(refused))
				before := platform.passes.Load()
				test.leave(t, r, conn)
				failing, _ := r.SourcedStatus()
				err := r.setTable(next, overlay, nil)
				status, _ := r.SourcedStatus()
				if platform.passes.Load() != before+test.passes+2 {
					return false
				}
				if failing.State != "failing" || !strings.Contains(failing.Error, test.left) {
					t.Errorf("ahead of the reload the state reads %q: %s", failing.State, failing.Error)
				}
				if !errors.Is(err, unix.EIO) || strings.Contains(err.Error(), "could not be restored") {
					t.Errorf("the reload returned %v, want the refused address alone", err)
				}
				if status.State != "active" || status.Error != "" {
					t.Errorf("at the reload's answer the state reads %q: %s", status.State, status.Error)
				}
				return true
			}
			for range 3 {
				if try() {
					return
				}
			}
			t.Fatal("each try met a pass beside the reload's own")
		})
	}
}

func TestSourcedReloadReportsDegradedWhenMainReadCannotRecover(t *testing.T) {
	bus := events.New()
	r, _, conn, stop := sourcedTransactionHarness(t, bus)
	defer stop()
	beforeEvents := sourcedEventAttrs(bus)
	if len(beforeEvents) != 1 {
		t.Fatalf("first committed policy emitted %v", beforeEvents)
	}
	previous := r.Table()
	next := previous
	next.Sourced = &Sourced{To: []schema.Prefix{schema.MustPrefix("fd5e:db8:10:3::/96")}, ID: 201}
	conn.failMain = true
	logs := captureKernelLogs(t)
	err := r.setTable(next, []schema.Prefix{schema.MustPrefix("fd5e:db8:10::/48")}, nil)
	status, present := r.SourcedStatus()
	if !errors.Is(err, unix.EIO) || err == nil ||
		!strings.Contains(err.Error(), "could not be restored") ||
		!present || status.State != "failing" || !reflect.DeepEqual(r.Table(), previous) {
		t.Fatalf("persistent readback failure claimed a settled policy: error %v, status %+v", err, status)
	}
	// the caller read this answer, and could have left at any moment before it did, so the log carries it as well
	record := logRecord(t, logs, putBackFailed)
	if logged, _ := record["err"].(string); record["level"] != "WARN" || !strings.Contains(logged, "could not be restored") {
		t.Errorf("the log carries %v of the restoration that failed, want a line at WARN with its answer", record)
	}
	if got := sourcedEventAttrs(bus); len(got) != len(beforeEvents)+1 || got[1]["state"] != "failing" {
		t.Fatalf("failed restoration must emit only the degraded state: before %v, after %v", beforeEvents, got)
	}
}

func TestSourcedReloadRejectsUnverifiedRestorationReadback(t *testing.T) {
	cases := []struct {
		name   string
		inject func(*sourcedTransactionPlatform)
		detail string
	}{
		{"unreadable addresses", func(p *sourcedTransactionPlatform) { p.failRestoreRead = true }, "read tun addresses"},
		{"unexpected address", func(p *sourcedTransactionPlatform) {
			p.unexpectedAddress = netip.MustParsePrefix("2001:db8:dd::1/128")
		}, "owned routes, rules, mirror or tun addresses differ"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bus := events.New()
			r, _, conn, stop := sourcedTransactionHarness(t, bus)
			defer stop()
			beforeEvents := sourcedEventAttrs(bus)
			if len(beforeEvents) != 1 {
				t.Fatalf("first committed policy emitted %v", beforeEvents)
			}
			previous := r.Table()
			next := previous
			next.Sourced = &Sourced{To: []schema.Prefix{schema.MustPrefix("fd5e:db8:10:3::/96")}, ID: 201}
			platform := r.plat.(*sourcedTransactionPlatform)
			platform.restorePrefix = previous.Sourced.To[0].Prefix
			tc.inject(platform)
			conn.failMainOnce = true
			err := r.setTable(next, []schema.Prefix{schema.MustPrefix("fd5e:db8:10::/48")}, nil)
			status, present := r.SourcedStatus()
			if !errors.Is(err, unix.EIO) || err == nil ||
				!strings.Contains(err.Error(), "could not be restored") ||
				!strings.Contains(err.Error(), tc.detail) ||
				!present || status.State != "failing" || !reflect.DeepEqual(r.Table(), previous) {
				t.Fatalf("unverified kernel readback claimed unchanged policy: error %v, status %+v", err, status)
			}
			if got := sourcedEventAttrs(bus); len(got) != len(beforeEvents)+1 || got[1]["state"] != "failing" {
				t.Fatalf("unverified restoration must emit only the degraded state: before %v, after %v", beforeEvents, got)
			}
		})
	}
}

// admittedSourcedPairs is each peer rule, 5403, the fake holds with no guard of its pair, 5402
func admittedSourcedPairs(conn *sourcedMirrorConn) []DumpedRule {
	conn.mu.Lock()
	var rules []DumpedRule
	for _, message := range conn.rules {
		if held, ok := decodeDumpedRule(message); ok {
			rules = append(rules, held)
		}
	}
	conn.mu.Unlock()
	return unguardedPeers(rules)
}

// unguardedPeers is each peer rule, 5403, of rules with no guard of its pair, 5402, among them
func unguardedPeers(rules []DumpedRule) []DumpedRule {
	var admitted []DumpedRule
	for _, held := range rules {
		if held.Priority == prioritySourcedPeer && !slices.ContainsFunc(rules, func(guard DumpedRule) bool {
			return guard.Priority == prioritySourcedGuard && guard.To == held.To && guard.From == held.From
		}) {
			admitted = append(admitted, held)
		}
	}
	return admitted
}

// A keyed restoration whose readback does not verify reports failing with no pair admitted, and the pass that verifies it once
// the fault clears admits the pairs again
func TestSourcedUnverifiedRestorationAdmitsNoPair(t *testing.T) {
	cases := []struct {
		name          string
		inject, clear func(*sourcedTransactionPlatform)
	}{
		{"unreadable addresses", func(p *sourcedTransactionPlatform) { p.failRestoreRead = true },
			func(p *sourcedTransactionPlatform) {
				p.ordinary.mu.Lock()
				p.ordinary.failAddrs = nil
				p.ordinary.mu.Unlock()
			}},
		{"unexpected address", func(p *sourcedTransactionPlatform) {
			p.unexpectedAddress = netip.MustParsePrefix("2001:db8:dd::1/128")
		}, func(p *sourcedTransactionPlatform) {
			p.ordinary.byHand(p.unexpectedAddress, false)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, _, conn, stop := sourcedTransactionHarnessAnnouncing(t, []netip.Prefix{netip.MustParsePrefix("2001:db8:40::/48")})
			defer stop()
			committed := len(admittedSourcedPairs(conn))
			if committed == 0 {
				t.Fatal("the committed policy admitted no pair, so the check proves nothing")
			}
			previous := r.Table()
			next := previous
			next.Sourced = &Sourced{To: []schema.Prefix{schema.MustPrefix("fd5e:db8:10:3::/96")}, ID: 201}
			platform := r.plat.(*sourcedTransactionPlatform)
			platform.restorePrefix = previous.Sourced.To[0].Prefix
			tc.inject(platform)
			conn.failMainOnce = true
			err := r.setTable(next, []schema.Prefix{schema.MustPrefix("fd5e:db8:10::/48")}, nil)
			status, present := r.SourcedStatus()
			if err == nil || !strings.Contains(err.Error(), "could not be restored") || !present || status.State != "failing" {
				t.Fatalf("the restoration did not fail as unverified: %v, %+v", err, status)
			}
			if admitted := admittedSourcedPairs(conn); len(admitted) != 0 {
				t.Errorf("an unverified restoration reports failing with %d pairs admitted: %+v", len(admitted), admitted)
			}
			tc.clear(platform)
			passClean(t, r)
			current, _ := r.SourcedStatus()
			if admitted := len(admittedSourcedPairs(conn)); current.State == "failing" || admitted != committed {
				t.Errorf("the pass after the fault cleared reads %+v with %d pairs admitted, want %d", current, admitted, committed)
			}
		})
	}
}

// refusedUnread has a keyed reload fail and its restoration meet inject's fault, which no later reload meets, then has the
// addresses list again
func refusedUnread(t *testing.T, r *Reconciler, conn *sourcedMirrorConn, overlay []schema.Prefix, inject func(*sourcedTransactionPlatform)) {
	t.Helper()
	previous := r.Table()
	next := previous
	next.Sourced = &Sourced{To: []schema.Prefix{schema.MustPrefix("fd5e:db8:10:3::/96")}, ID: 201}
	platform := r.plat.(*sourcedTransactionPlatform)
	platform.restorePrefix = previous.Sourced.To[0].Prefix
	inject(platform)
	conn.failMainOnce = true
	if err := r.setTable(next, overlay, nil); err == nil || !strings.Contains(err.Error(), "could not be restored") {
		t.Fatalf("the restoration did not end unverified: %v", err)
	}
	platform.restorePrefix = netip.Prefix{}
	platform.ordinary.mu.Lock()
	platform.ordinary.failAddrs = nil
	platform.ordinary.mu.Unlock()
}

// passOnce returns once the next pass of r has ended. That pass may have begun before the call, so a row that changes
// something first judges two, the second of which begins after the first has ended.
func passOnce(t *testing.T, r *Reconciler) {
	t.Helper()
	before := r.Stats().At
	select {
	case r.network <- struct{}{}:
	default:
	}
	waitSyntheticSourcedPass(t, r, before)
}

// passClean returns once a pass of r has ended without an error after the call and within waitBudget, for a row that has
// lifted a fault. A pass that met the fault carries its error and does not end the wait. Where the pass under way at the call
// recovers, the one queued behind it can end inside the same poll, and the row then reads what the two left.
func passClean(t *testing.T, r *Reconciler) {
	t.Helper()
	before := r.Stats().At
	select {
	case r.network <- struct{}{}:
	default:
	}
	for deadline := time.Now().Add(waitBudget); ; time.Sleep(waitPoll) {
		stats := r.Stats()
		if stats.Err == "" && stats.At.After(before) && stats.At.Before(deadline) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no pass ended without an error within %s, the last reads %q", waitBudget, stats.Err)
		}
	}
}

// A keyed restoration that could not be read back ends at the next pass that succeeds, whatever the mesh, the kernel, another
// program or the operator changed before it, and the node then takes a reload
func TestSourcedUnverifiedRestorationEndsAtAPassingPass(t *testing.T) {
	overlay := []schema.Prefix{schema.MustPrefix("fd5e:db8:10::/48")}
	for _, test := range []struct {
		name  string
		moves func(*testing.T, *Reconciler)
	}{
		{"nothing", func(*testing.T, *Reconciler) {}},
		{"a learned route", func(_ *testing.T, r *Reconciler) {
			r.src.(*netstack.RouteTable).Set(netip.Prefix{}, netip.MustParsePrefix("2001:db8:5::/48"), &netstack.Peer{ID: "synthetic"})
		}},
		{"another program's rule", func(_ *testing.T, r *Reconciler) {
			conn := r.plat.(*sourcedTransactionPlatform).source.conn.(*sourcedMirrorConn)
			other := &netlinkPlatform{table: Table{ID: 52, Proto: 99}}
			conn.mu.Lock()
			conn.rules = append(conn.rules, netlink.Message{Kind: unix.RTM_NEWRULE, Data: other.ruleMessage(Rule{Family: FamilyIPv6, Priority: 5500, Table: 52})})
			conn.mu.Unlock()
		}},
		{"the link-local address the kernel gives the tun", func(_ *testing.T, r *Reconciler) {
			r.plat.(*sourcedTransactionPlatform).ordinary.byHand(netip.MustParsePrefix("fe80::1/64"), true)
		}},
		{"a reload that assigns an address", func(t *testing.T, r *Reconciler) {
			next := r.Table()
			next.Addresses = append(slices.Clone(next.Addresses), schema.MustPrefix("2001:db8:cc::1/128"))
			if err := r.setTable(next, overlay, nil); err != nil {
				t.Errorf("the reload is refused: %v", err)
			}
		}},
		{"a disable and an enable", func(t *testing.T, r *Reconciler) {
			if err := r.setEnabled(false); err != nil {
				t.Errorf("the disable is refused: %v", err)
			}
			waitFor(t, func() bool { return r.Stats().Stopped })
			if err := r.setEnabled(true); err != nil {
				t.Errorf("the enable is refused: %v", err)
			}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			r, ordinary, conn, stop := sourcedTransactionHarness(t)
			defer stop()
			accepted := r.Table()
			// another writer's, on the tun since before the reload
			ordinary.byHand(netip.MustParsePrefix("2001:db8:ee::1/128"), true)
			refusedUnread(t, r, conn, overlay, func(p *sourcedTransactionPlatform) { p.failRestoreRead = true })
			test.moves(t, r)
			passClean(t, r)
			if status, _ := r.SourcedStatus(); status.State == "failing" {
				t.Errorf("the pass after the fault went leaves the state %q: %s", status.State, status.Error)
			}
			ordinary.byHand(netip.MustParsePrefix("2001:db8:ef::1/128"), true)
			for range 2 {
				passOnce(t, r)
				if err := r.Stats().Err; err != "" {
					t.Errorf("with an address another writer adds once the state has ended a pass reads %q", err)
				}
			}
			if err := r.setTable(accepted, overlay, nil); err != nil {
				t.Errorf("a reload of the table in force is refused: %v", err)
			}
		})
	}
}

// pairsAdded is how many peer rules, 5403, the fake was asked to add past its first from messages, and how many messages it holds
func pairsAdded(conn *sourcedMirrorConn, from int) (pairs, messages int) {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	for _, sent := range conn.sent[from:] {
		if rule, ok := decodeDumpedRule(netlink.Message{Kind: sent.kind, Data: sent.body}); ok && sent.kind == unix.RTM_NEWRULE && rule.Priority == prioritySourcedPeer {
			pairs++
		}
	}
	return pairs, len(conn.sent)
}

// An address on the tun that was not there before the refused reload keeps the restoration unverified and the pass names it,
// beside a route the mesh moved and with no pair admitted at any moment of it, until the address is off the tun
func TestSourcedUnverifiedRestorationNamesTheAddressLeft(t *testing.T) {
	overlay := []schema.Prefix{schema.MustPrefix("fd5e:db8:10::/48")}
	r, ordinary, conn, stop := sourcedTransactionHarnessAnnouncing(t, []netip.Prefix{netip.MustParsePrefix("2001:db8:40::/48")})
	defer stop()
	committed := len(admittedSourcedPairs(conn))
	left := netip.MustParsePrefix("2001:db8:dd::1/128")
	refusedUnread(t, r, conn, overlay, func(p *sourcedTransactionPlatform) { p.unexpectedAddress = left })
	_, before := pairsAdded(conn, 0)
	r.src.(*netstack.RouteTable).Set(netip.Prefix{}, netip.MustParsePrefix("2001:db8:5::/48"), &netstack.Peer{ID: "synthetic"})
	for range 2 {
		passOnce(t, r)
		if status, _ := r.SourcedStatus(); status.State != "failing" || !strings.Contains(r.Stats().Err, left.String()) {
			t.Errorf("with %s left on the tun the state reads %q and the pass %q", left, status.State, r.Stats().Err)
		}
	}
	if pairs, _ := pairsAdded(conn, before); pairs != 0 {
		t.Errorf("the passes that name %s added %d pairs ahead of their check", left, pairs)
	}
	ordinary.byHand(left, false)
	passClean(t, r)
	if status, _ := r.SourcedStatus(); status.State == "failing" {
		t.Errorf("with %s off the tun the state reads %q: %s", left, status.State, status.Error)
	}
	if admitted := len(admittedSourcedPairs(conn)); committed == 0 || admitted != committed {
		t.Errorf("with %s off the tun %d pairs are admitted, want %d", left, admitted, committed)
	}
}

// A reload that lists the address left on the tun ends the unverified state where its pass reads the status too. One whose
// pass fails at that read leaves the old table in force with the state as it was, and the next pass names the address again.
func TestSourcedUnverifiedRestorationEndsWithTheStatusRead(t *testing.T) {
	overlay := []schema.Prefix{schema.MustPrefix("fd5e:db8:10::/48")}
	r, _, conn, stop := sourcedTransactionHarnessAnnouncing(t, []netip.Prefix{netip.MustParsePrefix("2001:db8:40::/48")})
	defer stop()
	committed := len(admittedSourcedPairs(conn))
	left := netip.MustParsePrefix("2001:db8:dd::1/128")
	refusedUnread(t, r, conn, overlay, func(p *sourcedTransactionPlatform) { p.unexpectedAddress = left })
	next := r.Table()
	next.Addresses = append(slices.Clone(next.Addresses), schema.PrefixFrom(left))
	r.plat.(*sourcedTransactionPlatform).failStatusOnce = true
	if err := r.setTable(next, overlay, nil); !errors.Is(err, unix.EIO) {
		t.Fatalf("the reload whose status read fails returned %v", err)
	}
	passOnce(t, r)
	if status, _ := r.SourcedStatus(); status.State != "failing" || !strings.Contains(r.Stats().Err, left.String()) || len(admittedSourcedPairs(conn)) != 0 {
		t.Errorf("after the refused reload the state reads %q, the pass %q and %d pairs are admitted", status.State, r.Stats().Err, len(admittedSourcedPairs(conn)))
	}
	if err := r.setTable(next, overlay, nil); err != nil {
		t.Fatalf("the reload that lists %s is refused: %v", left, err)
	}
	// the address is a source of this node's own now
	if status, _ := r.SourcedStatus(); status.State == "failing" || committed == 0 || len(admittedSourcedPairs(conn)) != committed+1 {
		t.Errorf("after the accepted reload the state reads %q with %d pairs admitted, want %d", status.State, len(admittedSourcedPairs(conn)), committed+1)
	}
}

// sourcedRulesTo is how many rules to destination the fake holds
func sourcedRulesTo(conn *sourcedMirrorConn, destination netip.Prefix) (n int) {
	conn.mu.Lock()
	defer conn.mu.Unlock()
	for _, message := range conn.rules {
		if rule, ok := decodeDumpedRule(message); ok && rule.To == destination {
			n++
		}
	}
	return n
}

// While an address left on the tun keeps the restoration unverified, a reload naming one more destination writes that
// destination's refusals and is refused for the address, and the pass that restores the old table takes them out though it
// stops at the address too
func TestSourcedUnverifiedPassRetiresTheRefusedTablesRules(t *testing.T) {
	overlay := []schema.Prefix{schema.MustPrefix("fd5e:db8:10::/48")}
	r, _, conn, stop := sourcedTransactionHarness(t)
	defer stop()
	left, added := netip.MustParsePrefix("2001:db8:dd::1/128"), netip.MustParsePrefix("fd5e:db8:10:4::/96")
	refusedUnread(t, r, conn, overlay, func(p *sourcedTransactionPlatform) { p.unexpectedAddress = left })
	next := r.Table()
	next.Sourced = &Sourced{To: append(slices.Clone(next.Sourced.To), schema.PrefixFrom(added)), ID: 201}
	_, before := pairsAdded(conn, 0)
	if err := r.setTable(next, overlay, nil); err == nil || !strings.Contains(err.Error(), left.String()) {
		t.Fatalf("the reload past %s returned %v", left, err)
	}
	conn.mu.Lock()
	written := 0
	for _, sent := range conn.sent[before:] {
		if rule, ok := decodeDumpedRule(netlink.Message{Kind: sent.kind, Data: sent.body}); ok && sent.kind == unix.RTM_NEWRULE && rule.To == added {
			written++
		}
	}
	conn.mu.Unlock()
	if written == 0 {
		t.Fatalf("the reload wrote no rule to %s, so the row shows nothing", added)
	}
	if held := sourcedRulesTo(conn, added); held != 0 {
		t.Errorf("after the reload past %s the kernel holds %d rules to %s, which the table in force does not name", left, held, added)
	}
	passOnce(t, r)
	if status, _ := r.SourcedStatus(); status.State != "failing" || sourcedRulesTo(conn, added) != 0 {
		t.Errorf("the pass after reads %q with %d rules to %s", status.State, sourcedRulesTo(conn, added), added)
	}
}

// Where the pass that restores the old table fails as well, the refusals of the refused table stand until the next pass that
// succeeds, which takes them out
func TestSourcedRestorationThatFailedLosesTheRefusedTablesRules(t *testing.T) {
	overlay := []schema.Prefix{schema.MustPrefix("fd5e:db8:10::/48")}
	r, _, conn, stop := sourcedTransactionHarness(t)
	defer stop()
	accepted, refused := r.Table(), netip.MustParsePrefix("fd5e:db8:10:3::/96")
	toRefused := func() int { return sourcedRulesTo(conn, refused) }
	fails := func(failing bool) {
		conn.mu.Lock()
		defer conn.mu.Unlock()
		conn.failMain = failing
	}
	next := accepted
	next.Sourced = &Sourced{To: []schema.Prefix{schema.PrefixFrom(refused)}, ID: 201}
	fails(true)
	if err := r.setTable(next, overlay, nil); err == nil || !strings.Contains(err.Error(), "could not be restored") {
		t.Fatalf("the restoration did not fail: %v", err)
	}
	if toRefused() == 0 {
		t.Fatal("the refused table left no rule, so the row shows nothing")
	}
	fails(false)
	passClean(t, r)
	if status, _ := r.SourcedStatus(); status.State == "failing" || toRefused() != 0 {
		t.Errorf("the pass after leaves the state %q with %d rules to %s", status.State, toRefused(), refused)
	}
}

func waitSyntheticSourcedPass(t *testing.T, r *Reconciler, before time.Time) {
	t.Helper()
	deadline := time.NewTimer(3 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for !r.Stats().At.After(before) {
		select {
		case <-tick.C:
		case <-deadline.C:
			t.Fatal("synthetic reconciler pass did not finish")
		}
	}
}

func TestSourcedDegradedFirstKeyObservationPersistsUntilVerified(t *testing.T) {
	cases := []struct {
		name   string
		inject func(*sourcedTransactionPlatform)
		clear  func(*sourcedTransactionPlatform)
	}{
		{"unreadable", func(p *sourcedTransactionPlatform) { p.failRestoreRead = true },
			func(p *sourcedTransactionPlatform) {
				p.ordinary.mu.Lock()
				p.ordinary.failAddrs = nil
				p.ordinary.mu.Unlock()
			}},
		{"unequal", func(p *sourcedTransactionPlatform) {
			p.unexpectedAddress = netip.MustParsePrefix("2001:db8:dd::1/128")
		}, func(p *sourcedTransactionPlatform) {
			p.ordinary.byHand(p.unexpectedAddress, false)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, ordinary, _, stop := sourcedTransactionHarness(t)
			defer stop()
			changed := r.SourcedChanges()
			select {
			case <-changed:
			default:
				t.Fatal("initial key did not signal")
			}
			keyed := r.Table()
			keyless := keyed
			keyless.Sourced = nil
			overlay := []schema.Prefix{schema.MustPrefix("fd5e:db8:10::/48")}
			if err := r.setTable(keyless, overlay, nil); err != nil {
				t.Fatal(err)
			}
			select {
			case <-changed:
			default:
				t.Fatal("successful key withdrawal did not signal")
			}
			if _, present := r.SourcedStatus(); present {
				t.Fatal("successful key withdrawal retained status")
			}
			platform := r.plat.(*sourcedTransactionPlatform)
			tc.inject(platform)
			other := netip.MustParsePrefix("2001:db8:cc::1/128")
			keyed.Addresses = []schema.Prefix{schema.PrefixFrom(other)}
			ordinary.failAssign[other] = unix.EIO
			err := r.setTable(keyed, overlay, nil)
			status, present := r.SourcedStatus()
			if !errors.Is(err, unix.EIO) || !strings.Contains(err.Error(), "could not be restored") ||
				!present || status.State != "failing" || status.Error != err.Error() ||
				status.Named != 0 || status.Supported != 0 || status.Pairs != 0 ||
				status.Rules != 0 || len(status.Answers) != 0 ||
				!reflect.DeepEqual(r.Table(), keyless) || r.SourcedChanges() != changed {
				t.Fatalf("failed first key did not report keyless degradation: %v, %+v", err, status)
			}
			select {
			case <-changed:
			default:
				t.Fatal("degraded restoration did not signal")
			}
			before := r.Stats().At
			select {
			case r.network <- struct{}{}:
			default:
			}
			waitSyntheticSourcedPass(t, r, before)
			current, present := r.SourcedStatus()
			if !present || !reflect.DeepEqual(current, status) || r.Stats().Err == "" {
				t.Fatalf("ordinary pass erased unverified degradation: %+v", current)
			}
			select {
			case <-changed:
				t.Fatal("unverified ordinary pass signaled recovery")
			default:
			}
			tc.clear(platform)
			select {
			case r.network <- struct{}{}:
			default:
			}
			select {
			case <-changed:
			case <-time.After(3 * time.Second):
				t.Fatal("verified recovery did not signal")
			}
			if _, present := r.SourcedStatus(); present || r.SourcedChanges() != changed ||
				!reflect.DeepEqual(r.Table(), keyless) {
				t.Fatal("verified keyless recovery did not restore absent status")
			}
		})
	}
}

func TestSourcedDegradedKeyedObservationPersistsUntilVerified(t *testing.T) {
	r, ordinary, conn, stop := sourcedTransactionHarness(t)
	defer stop()
	changed := r.SourcedChanges()
	select {
	case <-changed:
	default:
		t.Fatal("initial key did not signal")
	}
	previous := r.Table()
	next := previous
	next.Sourced = &Sourced{To: []schema.Prefix{schema.MustPrefix("fd5e:db8:10:3::/96")}, ID: 201}
	platform := r.plat.(*sourcedTransactionPlatform)
	platform.restorePrefix = previous.Sourced.To[0].Prefix
	platform.failRestoreRead = true
	conn.failMainOnce = true
	err := r.setTable(next, []schema.Prefix{schema.MustPrefix("fd5e:db8:10::/48")}, nil)
	status, present := r.SourcedStatus()
	if !errors.Is(err, unix.EIO) || !strings.Contains(err.Error(), "could not be restored") ||
		!present || status.State != "failing" || !reflect.DeepEqual(r.Table(), previous) {
		t.Fatalf("unverified keyed restoration claimed accepted policy: %v, %+v", err, status)
	}
	select {
	case <-changed:
	default:
		t.Fatal("degraded keyed restoration did not signal")
	}
	before := r.Stats().At
	select {
	case r.network <- struct{}{}:
	default:
	}
	waitSyntheticSourcedPass(t, r, before)
	current, present := r.SourcedStatus()
	if !present || !reflect.DeepEqual(current, status) {
		t.Fatalf("ordinary keyed error erased unverified degradation: %+v", current)
	}
	select {
	case <-changed:
		t.Fatal("unverified keyed pass signaled recovery")
	default:
	}
	ordinary.mu.Lock()
	ordinary.failAddrs = nil
	ordinary.mu.Unlock()
	select {
	case r.network <- struct{}{}:
	default:
	}
	select {
	case <-changed:
	case <-time.After(3 * time.Second):
		t.Fatal("verified keyed recovery did not signal")
	}
	current, present = r.SourcedStatus()
	if !present || current.State == "failing" || current.Error != "" ||
		!reflect.DeepEqual(r.Table(), previous) {
		t.Fatalf("verified keyed recovery retained degradation: %+v", current)
	}
}
