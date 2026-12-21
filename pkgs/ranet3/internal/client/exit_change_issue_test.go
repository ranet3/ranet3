// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"math"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
)

func exitChangeIssueStart(t *testing.T, cfg *config.Config, want uint64) *Client {
	t.Helper()
	selected, record, err := prepareStartup(cfg, "")
	if err != nil {
		t.Fatal(err)
	}
	id := initialExitChange(cfg)
	if id != want {
		t.Fatalf("initial change = %d, want %d", id, want)
	}
	if (selected.table == nil) != (want == 0) {
		t.Fatalf("unexpected table presence for initial change %d", want)
	}
	if selected.table != nil && selected.table.ExitChange() != want {
		t.Fatalf("startup stamp = %d, want %d", selected.table.ExitChange(), want)
	}
	return &Client{requested: selected, record: record, exitChange: id}
}

// A zero expectation means issuance must fail without consuming a number.
func exitChangeIssueNext(t *testing.T, c *Client, want uint64) uint64 {
	t.Helper()
	counter, signal, record := c.exitChange, c.replaced, c.record
	before := c.requested
	table := before.table
	if table != nil {
		snapshot := *table
		before.table = &snapshot
	}
	before.resolution.SIDs = slices.Clone(before.resolution.SIDs)

	got, err := c.issueExit()
	if want == 0 {
		if got != 0 || err == nil || err.Error() == "" {
			t.Fatalf("issueExit returned (%d, %v), want zero and an error", got, err)
		}
	} else {
		if got != want || err != nil {
			t.Fatalf("issueExit returned (%d, %v), want (%d, nil)", got, err, want)
		}
		counter = want
	}
	if c.exitChange != counter {
		t.Fatalf("last issued change = %d, want %d", c.exitChange, counter)
	}
	if c.requested.table != table || !reflect.DeepEqual(c.requested, before) {
		t.Fatal("issuance changed the accepted selection")
	}
	if c.record != record {
		t.Fatal("issuance changed the exit record")
	}
	if c.replaced != signal {
		t.Fatal("issuance replaced the notification channel")
	}
	select {
	case <-signal:
		t.Fatal("issuance notified the previous request")
	default:
	}
	return got
}

func TestExitChangeIssueRestoration(t *testing.T) {
	automatic := "auto"
	cfg := prepareExitMatrixConfig(&exitchoice.File{Default: &automatic})
	c := exitChangeIssueStart(t, cfg, 1)
	original := c.requested
	inForce := original.table.Normalized()
	report := kernel.ExitReport{
		Change: inForce.ExitChange(), Judged: true, RoutesJudged: true, RulesJudged: true,
		AskedKnown: true, Asked: true, Switch: kernel.ExitSwitchHolding,
	}
	applied := report.Change
	c.SetReconciler(Reconciler{Reports: func() (kernel.ExitReport, uint64, <-chan struct{}, <-chan struct{}) {
		return report, applied, nil, nil
	}})
	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()
	c.record.saved = &exitchoice.Choice{Kind: "auto"}

	propose := func(want uint64, last byte) exitSelection {
		t.Helper()
		id := exitChangeIssueNext(t, c, want)
		choice := &exitchoice.Choice{Kind: "list", SIDs: []netip.Addr{prepareExitMatrixAddr(last)}}
		next, err := prepareExit(cfg, choice, nil, id)
		if err != nil {
			t.Fatal(err)
		}
		return next
	}
	handoff := func(next exitSelection, want uint64) {
		t.Helper()
		first, delayed := next.table.FirstForReload(inForce, false)
		if delayed || first.ExitChange() != want {
			t.Fatalf("first stamp = %d, delayed = %t, want %d immediately", first.ExitChange(), delayed, want)
		}
		inForce = first.Normalized()
		if inForce.ExitChange() != want {
			t.Fatalf("normalized stamp = %d, want %d", inForce.ExitChange(), want)
		}
	}
	observe := func(want uint64, success bool) <-chan struct{} {
		t.Helper()
		r := c.readExit()
		if r.change != want || r.replaced == nil {
			t.Fatalf("read change %d, want %d with a replacement signal", r.change, want)
		}
		if r.report != report {
			t.Fatalf("request %d lost the report for change %d", want, report.Change)
		}
		if r.applied != success || r.verified != success {
			t.Fatalf("request %d, report %d, last applied %d, got applied %t and verified %t, want both %t",
				want, report.Change, applied, r.applied, r.verified, success)
		}
		return r.replaced
	}

	old := observe(1, true)
	abandoned := propose(2, 4)
	handoff(abandoned, 2)
	report.Change = inForce.ExitChange()
	applied = report.Change
	observe(1, false)

	// the last good report still belongs to the abandoned request
	handoff(original, 1)
	fresh := propose(3, 2)
	if observe(1, false) != old {
		t.Fatal("restoration or issuance replaced the original request")
	}
	handoff(fresh, 3)
	observe(1, false)
	c.acceptExit(fresh)
	select {
	case <-old:
	default:
		t.Fatal("acceptance did not notify the original request")
	}
	observe(3, false)
	report.Change = inForce.ExitChange()
	report.RouteError = "route failed"
	observe(3, false)
	report.RouteError = ""
	applied = report.Change
	observe(3, true)
	exitChangeIssueNext(t, c, 4)
	observe(3, true)
}

func TestExitChangeIssueNoTable(t *testing.T) {
	cfg := prepareExitMatrixConfig(nil)
	cfg.Cap.Table = nil
	c := exitChangeIssueStart(t, cfg, 0)
	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()
	exitChangeIssueNext(t, c, 0)
}

func TestExitChangeIssueUnstamped(t *testing.T) {
	c := exitChangeIssueStart(t, prepareExitMatrixConfig(nil), 1)
	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()
	mode := &kernel.ExitMode{Fallback: kernel.FallbackNone}
	previous := c.requested.table.WithExit(mode, netip.Addr{}, nil, false, 1)
	id := exitChangeIssueNext(t, c, 2)
	next := previous.WithExit(nil, netip.Addr{}, nil, false, id)
	first, delayed := next.FirstForReload(previous, true)
	if !delayed || first.ExitChange() != 0 || first.Normalized().ExitChange() != 0 {
		t.Fatal("removing the exit did not produce an unstamped intermediate table")
	}
	if previous.ExitChange() != 1 || next.ExitChange() != 2 || next.Normalized().ExitChange() != 2 {
		t.Fatal("reload lost the original or final stamp")
	}
	c.requested.table = &first
	exitChangeIssueNext(t, c, 0)
}

func TestExitChangeIssueExhaustion(t *testing.T) {
	c := exitChangeIssueStart(t, prepareExitMatrixConfig(nil), 1)
	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()
	c.exitChange = math.MaxUint64 - 2
	if r := c.readExit(); r.change != 1 || r.replaced == nil {
		t.Fatal("missing startup request before exhaustion")
	}
	exitChangeIssueNext(t, c, math.MaxUint64-1)
	last := exitChangeIssueNext(t, c, math.MaxUint64)
	table := c.requested.table.WithExit(nil, netip.Addr{}, nil, false, last)
	if table.ExitChange() != last || table.Normalized().ExitChange() != last {
		t.Fatal("table lost the last possible change")
	}
	exitChangeIssueNext(t, c, 0)
	exitChangeIssueNext(t, c, 0)
}
