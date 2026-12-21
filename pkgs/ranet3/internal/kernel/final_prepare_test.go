// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"testing"
)

func finalPrepareReservation(t *testing.T, r *Reconciler, parked *accepted, retry bool) {
	t.Helper()
	r.ending.Lock()
	active, owner, deferred := r.tableReserved, r.parked, r.retryClear
	r.ending.Unlock()
	if active != (parked == nil) || owner != parked || deferred != retry {
		t.Fatalf("reservation active %t, parked on expected offer %t, retry %t", active, owner == parked, deferred)
	}
	parkReleaseHeld(t, r)
}

func TestFinalPrepareDiscard(t *testing.T) {
	first := fallbackTestTable()
	first.change = 1
	r, _, release, answer := parkReleasePending(t, first)
	queued, published := r.next.Load(), r.inForce.Load()
	want := first.Normalized()
	unchanged := func() {
		t.Helper()
		if r.next.Load() != queued || r.owed.Load() != queued || queued.done != answer ||
			queued.outcome.Load() != tableHanded || !reflect.DeepEqual(queued.table, want) {
			t.Fatal("preparation changed the queued offer or its reply")
		}
		if r.inForce.Load() != published || !reflect.DeepEqual(r.table, *published) {
			t.Fatal("preparation changed the table in force")
		}
		finalPrepareReservation(t, r, queued, false)
		parkReleaseQuiet(t, r, answer)
	}

	invalid := Table{Proto: 1}
	// Validate allocates a fresh error on each call for a reserved protocol.
	wantErr := invalid.Validate()
	submit, err := r.PrepareFinalTable(invalid, nil, nil)
	if submit != nil || err == nil || !reflect.DeepEqual(err, wantErr) || errors.Unwrap(err) != nil {
		t.Fatalf("PrepareFinalTable returned handoff %t and %T %v, want no handoff and %T %v",
			submit != nil, err, err, wantErr, wantErr)
	}
	unchanged()

	if unused, err := r.PrepareFinalTable(finalPrepareOffer(), exitPassOverlay, nil); err != nil || unused == nil {
		t.Fatalf("PrepareFinalTable returned a handoff %t and error %v", unused != nil, err)
	}
	unchanged()

	if !r.LeaveTable(answer) || r.adopt() {
		t.Fatal("the original reply no longer identified the queued offer")
	}
	select {
	case got, ok := <-answer:
		if !ok || got != ErrTableLeft {
			t.Fatalf("withdrawal returned %v, open %t, want ErrTableLeft", got, ok)
		}
	default:
		t.Fatal("missing withdrawal reply")
	}
	parkReturnRelease(t, r, release, 0, queued)
}

func finalPrepareOffer() Table {
	table := Table{
		Addresses: prefixes(prefix("198.51.100.8/32"), netip.MustParsePrefix("192.0.2.7/24")),
		Localize:  true,
	}
	return table.WithExit(&ExitMode{Fallback: FallbackUplink}, netip.MustParseAddr("3fff::1"),
		[]netip.Addr{netip.MustParseAddr("3fff::9"), netip.MustParseAddr("3fff::3")}, true, 2)
}

func TestFinalPrepareAdoption(t *testing.T) {
	r, fake := parkReturnHarness(t)
	release := parkReturnReserve(t, r)
	parkReturnClear(t, r, fake, ExitSwitchNotAttempted)
	published := r.inForce.Load()
	offer := finalPrepareOffer()
	want := finalPrepareOffer().Normalized()
	overlay := prefixes(prefix("192.0.2.0/24"), prefix("3fff::/64"))
	announced := []netip.Prefix{prefix("0.0.0.0/0"), prefix("3fff::1/128")}
	wantOverlay, wantAnnounced := slices.Clone(overlay), slices.Clone(announced)
	addresses, err := resolveAddresses(want, wantAnnounced)
	if err != nil {
		t.Fatal(err)
	}

	submit, err := r.PrepareFinalTable(offer, overlay, announced)
	if err != nil || submit == nil {
		t.Fatalf("PrepareFinalTable returned a handoff %t and error %v", submit != nil, err)
	}
	if r.next.Load() != nil || r.owed.Load() != nil || r.inForce.Load() != published ||
		!reflect.DeepEqual(r.table, *published) {
		t.Fatal("preparation queued or published a table")
	}
	finalPrepareReservation(t, r, nil, true)
	parkReturnWakes(t, r, 0)

	first := fallbackTestTable()
	first.change = 1
	answer := parkReleaseOffer(t, r, first)
	previous := r.next.Load()
	finalPrepareReservation(t, r, previous, false)
	r.adopt()
	parkReturnBuffered(t, r, previous)
	parkReturnReceive(t, previous)
	parkReturnClear(t, r, fake, ExitSwitchNotAttempted)

	reply, err := submit()
	if err != nil || reply != nil {
		t.Fatalf("final handoff returned a reply %t and error %v", reply != nil, err)
	}
	next := r.next.Load()
	if next == nil || next == previous || next.done != nil || next.outcome.Load() != tableHanded || r.owed.Load() != nil {
		t.Fatal("handoff did not queue a fresh answerless offer")
	}
	if r.inForce.Load() != &previous.table || !reflect.DeepEqual(r.table, first.Normalized()) {
		t.Fatal("handoff replaced the table in force before adoption")
	}
	finalPrepareReservation(t, r, nil, true)
	parkReturnWakes(t, r, 1)
	parkReleaseQuiet(t, r, answer)

	got := next.table
	if !reflect.DeepEqual(offer, finalPrepareOffer()) || !reflect.DeepEqual(got, want) {
		t.Fatal("handoff changed the input or lost the normalized table")
	}
	if got.change != offer.change || got.decline != offer.decline || !reflect.DeepEqual(got.path, offer.path) {
		t.Fatal("normalization changed the exit request")
	}
	if &got.Addresses[0] == &offer.Addresses[0] || got.mode == offer.mode || &got.path.sids[0] == &offer.path.sids[0] {
		t.Fatal("the normalized table shares its addresses, mode or path with the input")
	}
	if !slices.Equal(next.addresses, addresses) || len(next.addresses) != 3 ||
		!slices.Contains(next.addresses, netip.MustParsePrefix("192.0.2.7/24")) ||
		!slices.Contains(next.addresses, wantAnnounced[1]) {
		t.Fatalf("resolved addresses %v, want %v", next.addresses, addresses)
	}
	if !reflect.DeepEqual(next.overlay, wantOverlay) || &next.overlay[0] != &overlay[0] ||
		!slices.Equal(next.announced, wantAnnounced) || &next.announced[0] != &announced[0] {
		t.Fatal("handoff changed or copied the overlay or announcements")
	}

	r.adopt()
	if r.next.Load() != nil || r.owed.Load() != nil || r.inForce.Load() != &next.table ||
		!reflect.DeepEqual(r.Table(), want) || !reflect.DeepEqual(r.table, want) {
		t.Fatal("adoption did not publish the queued table")
	}
	if !slices.Equal(r.addresses, addresses) || !reflect.DeepEqual(r.rt.Overlay, wantOverlay) ||
		!slices.Equal(r.rt.Announced, wantAnnounced) {
		t.Fatal("adoption lost the resolved addresses, overlay or announcements")
	}
	finalPrepareReservation(t, r, nil, true)
	parkReleaseQuiet(t, r, answer)
	parkReturnRelease(t, r, release, 1, previous)
}
