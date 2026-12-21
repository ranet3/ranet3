// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"
)

func TestOfferValues(t *testing.T) {
	confirmed := Table{}.Normalized()
	idle := func() *Reconciler {
		r := &Reconciler{
			table:     confirmed,
			reload:    make(chan struct{}, 1),
			firstPass: make(chan struct{}),
		}
		current := confirmed
		r.inForce.Store(&current)
		close(r.firstPass)
		return r
	}
	checkCurrent := func(t *testing.T, r *Reconciler, current *Table) {
		t.Helper()
		if r.inForce.Load() != current || !reflect.DeepEqual(*current, confirmed) {
			t.Fatal("confirmed table changed before adoption")
		}
		if !reflect.DeepEqual(r.table, confirmed) || r.reloaded || r.addresses != nil ||
			r.rt.Overlay != nil || r.rt.Announced != nil || r.sourcedChanged.Load() != nil {
			t.Fatal("active configuration changed before adoption")
		}
	}

	t.Run("queued", func(t *testing.T) {
		r := idle()
		current := r.inForce.Load()
		to := slices.Grow(Sourced{}.To, 2)[:2]
		to[0].Prefix = netip.MustParsePrefix("2001:db8:1::/64")
		target := netip.MustParsePrefix("2001:db8:2::/64")
		to[1].Prefix = target
		previous := Table{Sourced: &Sourced{To: to[:1:1]}, change: 1}
		answer, err := r.SetTable(previous, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		queued := r.next.Load()
		if queued == nil || answer == nil || queued.done != answer || r.owed.Load() != queued {
			t.Fatal("SetTable did not queue a sourced change with its reply")
		}
		select {
		case <-r.reload:
		default:
			t.Fatal("SetTable did not wake the reconciler")
		}

		offer := Table{Sourced: &Sourced{To: to[1:]}, change: 2}
		prepared, err := r.prepareTable(offer, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if prepared == nil || prepared == queued {
			t.Fatal("preparation did not return a fresh change")
		}
		if prepared.done != nil || prepared.outcome.Load() != tableHanded {
			t.Fatal("preparation assigned a reply or decided the outcome")
		}
		key := prepared.table.Sourced
		if key == nil || key.ID != DefaultTable+1 || offer.Sourced.ID != 0 ||
			len(key.To) != 1 || key.To[0].Prefix != target || prepared.table.change != 2 {
			t.Fatal("preparation lost the sourced selection or changed its input")
		}
		if r.next.Load() != queued || !reflect.DeepEqual(queued.table, previous.Normalized()) {
			t.Fatal("preparation changed the queued request")
		}
		if r.owed.Load() != queued || queued.done != answer || queued.outcome.Load() != tableHanded {
			t.Fatal("preparation changed the pending reply")
		}
		select {
		case err, open := <-answer:
			t.Fatalf("preparation answered the queued request (open = %t, error = %v)", open, err)
		default:
		}
		select {
		case <-r.reload:
			t.Fatal("preparation woke the reconciler")
		default:
		}
		checkCurrent(t, r, current)
	})

	t.Run("keyless", func(t *testing.T) {
		r := idle()
		current := r.inForce.Load()
		low := netip.MustParsePrefix("2001:db8:2::a/64")
		high := netip.MustParsePrefix("2001:db8:3::b/64")
		local := netip.MustParsePrefix("2001:db8:1::c/64")
		source := netip.MustParseAddr("2001:db8:4::1")
		sids := []netip.Addr{
			netip.MustParseAddr("2001:db8:4::3"),
			netip.MustParseAddr("2001:db8:4::2"),
		}
		const change = 1<<40 + 7
		offer := Table{Localize: true}.WithExit(nil, source, sids, true, change)
		offer.Addresses = slices.Grow(offer.Addresses, 2)[:2]
		offer.Addresses[0].Prefix, offer.Addresses[1].Prefix = high, low
		overlay := slices.Grow(Table{}.Addresses, 2)[:2]
		overlay[0].Prefix = netip.MustParsePrefix("2001:db8:6::/64")
		overlay[1].Prefix = netip.MustParsePrefix("2001:db8:5::/64")
		announced := []netip.Prefix{netip.MustParsePrefix("::/0"), local, high}
		wantOverlay, wantAnnounced := slices.Clone(overlay), slices.Clone(announced)
		wantAddresses := []netip.Prefix{low, high, local}

		checkValues := func(got *accepted) {
			t.Helper()
			if got.done != nil || got.outcome.Load() != tableHanded {
				t.Fatal("keyless change has a reply or has left its initial state")
			}
			tab := got.table
			if tab.ID != DefaultTable || tab.Proto != DefaultProtocol ||
				tab.Reconcile.Duration() != DefaultReconcileInterval || tab.Grace.Duration() != DefaultGrace {
				t.Fatalf("wrong table defaults in %+v", tab)
			}
			if tab.Sourced != nil || tab.Mode() != nil || !tab.decline || tab.change != change ||
				tab.path.source != source || !slices.Equal(tab.path.sids, sids) {
				t.Fatalf("wrong exit selection or change in %+v", tab)
			}
			if &tab.path.sids[0] == &offer.path.sids[0] {
				t.Fatal("prepared path shares the input SIDs")
			}
			if !tab.Localize || len(tab.Addresses) != 2 ||
				tab.Addresses[0].Prefix != low || tab.Addresses[1].Prefix != high {
				t.Fatalf("wrong normalized addresses in %+v", tab)
			}
			if &tab.Addresses[0] == &offer.Addresses[0] ||
				offer.Addresses[0].Prefix != high || offer.Addresses[1].Prefix != low {
				t.Fatal("normalization shared or reordered the input addresses")
			}
			if !slices.Equal(got.addresses, wantAddresses) {
				t.Fatalf("resolved addresses = %v, want %v", got.addresses, wantAddresses)
			}
			if !reflect.DeepEqual(got.overlay, wantOverlay) || &got.overlay[0] != &overlay[0] {
				t.Fatalf("overlay changed or was copied, got %v", got.overlay)
			}
			if !slices.Equal(got.announced, wantAnnounced) || &got.announced[0] != &announced[0] {
				t.Fatalf("announcements changed or were copied, got %v", got.announced)
			}
		}

		prepared, err := r.prepareTable(offer, overlay, announced)
		if err != nil {
			t.Fatal(err)
		}
		if prepared == nil {
			t.Fatal("preparation returned no change")
		}
		checkValues(prepared)
		if r.next.Load() != nil || r.owed.Load() != nil || len(r.reload) != 0 {
			t.Fatal("preparation queued a change, published a reply target or woke the reconciler")
		}
		checkCurrent(t, r, current)

		addresses := &prepared.table.Addresses[0]
		path := &prepared.table.path.sids[0]
		resolved := &prepared.addresses[0]
		answer, err := r.acceptTable(prepared)
		if err != nil {
			t.Fatal(err)
		}
		next := r.next.Load()
		if next != prepared {
			t.Fatal("acceptance did not queue the prepared pointer")
		}
		checkValues(next)
		if &next.table.Addresses[0] != addresses || &next.table.path.sids[0] != path ||
			&next.addresses[0] != resolved {
			t.Fatal("acceptance rebuilt the prepared addresses or path")
		}
		if answer != nil || r.owed.Load() != nil || len(r.reload) != 1 {
			t.Fatal("keyless acceptance owes a reply or missed its wake")
		}
		checkCurrent(t, r, current)
	})
}
