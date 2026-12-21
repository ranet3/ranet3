// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"net/netip"
	"testing"
)

func TestFirstReloadIdentity(t *testing.T) {
	const oldChange, newChange uint64 = 1, 2
	held := &ExitMode{Fallback: FallbackNone}
	requested := Table{}.WithExit(held, netip.Addr{}, nil, true, oldChange)
	final := Table{}.WithExit(nil, netip.Addr{}, nil, true, newChange)
	first, delayed := final.FirstForReload(requested, false)
	if !delayed || !first.writesFallback() {
		t.Fatal("expected the first table to keep the switch")
	}

	r := new(Reconciler)
	r.exitReports.Store(&exitSnapshot{changed: make(chan struct{})})
	publish := func(report ExitReport, wantLast uint64) ExitReport {
		t.Helper()
		r.publishExit(report)
		got, last, _, _ := r.ExitReports()
		if got != report || last != wantLast {
			t.Fatalf("got report %+v and last applied %d, want %+v and %d", got, last, report, wantLast)
		}
		return got
	}

	previous := ExitReport{
		Change:       requested.change,
		Judged:       true,
		RoutesJudged: true,
		RulesJudged:  true,
		AskedKnown:   true,
		Asked:        true,
		Switch:       ExitSwitchHolding,
	}
	got := publish(previous, oldChange)
	if !got.Applied(oldChange) || !got.Verified(oldChange, true) {
		t.Fatalf("previous request did not verify with the switch held: %+v", got)
	}

	temporary := previous
	temporary.Change = first.change
	got = publish(temporary, oldChange)
	if got.Change != 0 || got.Applied(0) || got.Verified(0, true) {
		t.Fatalf("temporary success claimed an identity: %+v", got)
	}
	if got.Applied(oldChange) || got.Verified(oldChange, true) ||
		got.Applied(newChange) || got.Verified(newChange, false) {
		t.Fatalf("temporary success counted for a stamped request: %+v", got)
	}

	// A refused retry leaves the restored table in force.
	publish(previous, oldChange)
	refused := previous
	refused.Blocked = first.change
	refused.AdoptionError = "temporary table refused"
	got = publish(refused, oldChange)
	if got.Blocked != 0 || got.AdoptionError == "" ||
		!got.Applied(oldChange) || got.Verified(oldChange, true) {
		t.Fatalf("refusal must keep the previous request applied but unverified: %+v", got)
	}
	if got.Applied(0) || got.Verified(0, true) ||
		got.Applied(newChange) || got.Verified(newChange, false) {
		t.Fatalf("refusal counted for the temporary or final table: %+v", got)
	}

	publish(temporary, oldChange)
	released := previous
	released.Change = final.change
	released.Asked = false
	released.Switch = ExitSwitchDeleted
	got = publish(released, newChange)
	if !got.Applied(newChange) || !got.Verified(newChange, false) ||
		got.Applied(oldChange) || got.Verified(oldChange, true) {
		t.Fatalf("expected only the final request to verify after switch deletion: %+v", got)
	}
}
