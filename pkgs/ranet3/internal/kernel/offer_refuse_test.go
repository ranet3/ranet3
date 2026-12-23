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

func TestOfferRefuse(t *testing.T) {
	table := func(change uint64) Table {
		s := new(Sourced)
		s.To = slices.Grow(s.To, 1)[:1]
		s.To[0].Prefix = netip.MustParsePrefix("2001:db8:1::/64")
		return Table{ID: 100, Proto: 99, Localize: true, Sourced: s, change: change}
	}

	mode := &ExitMode{Fallback: FallbackUplink}
	missing := table(0).WithMode(mode)
	derived := missing
	derived.ID = 252
	sourced := table(0).WithMode(mode)
	sourced.Sourced.ID = 102
	proto := sourced
	proto.Proto = 100
	id := proto
	id.ID = 103
	invalid := id
	invalid.Addresses = slices.Grow(invalid.Addresses, 1)[:1]

	var announced []netip.Prefix
	addr := netip.MustParseAddr("2001:db8:2::1")
	for range sourcedPairLimit + 1 {
		announced = append(announced, netip.PrefixFrom(addr, 128))
		addr = addr.Next()
	}
	// Assigned skips invalid announcements and removing a zone preserves the family and prefix length.
	atLimit := append([]netip.Prefix{{}}, announced[:sourcedPairLimit]...)
	link := Link{Prefixes: []netip.Prefix{netip.MustParsePrefix("2001:db8:3::/64")}}
	const pairs = "kernel: cap.table.sourced needs 1 destinations and 17 destination-source pairs, up to 71 IPv6 rules including pair guards (limits: 16 destinations, 16 pairs, 97 rules)"
	const expansion = "kernel: cap.table.sourced mirror expansion needs 294912 route slots (limit 278528): " + pairs
	const sessions = "kernel: cap.exit needs a session source, or the mode would take this host's traffic before the mesh has carried anything"

	t.Run("taken", func(t *testing.T) {
		base := table(1)
		base.Sourced = nil
		confirmed := base.Normalized()
		r := &Reconciler{table: confirmed, reload: make(chan struct{}, 1), firstPass: make(chan struct{})}
		r.inForce.Store(&confirmed)
		close(r.firstPass)

		answer, err := r.SetTable(table(2), nil, nil)
		if err != nil || answer == nil {
			t.Fatalf("first sourced offer returned (%v, %v)", answer, err)
		}
		select {
		case <-r.reload:
		default:
			t.Fatal("first sourced offer did not wake the loop")
		}
		pending := r.next.Swap(nil)
		if pending == nil || pending.done != answer || r.owed.Load() != pending ||
			!pending.outcome.CompareAndSwap(tableHanded, tableTaken) {
			t.Fatal("could not take the first sourced offer")
		}
		r.judging = true
		r.table = pending.table

		// Only the unconfirmed table conflicts with the new sourced ID.
		reply, err := r.SetTable(sourced, nil, nil)
		if reply != nil || err == nil || err.Error() != sessions {
			t.Errorf("SetTable returned (%v, %v), want (nil, %q)", reply, err, sessions)
		}
		if r.next.Load() != nil {
			t.Error("refusal queued a table")
		}
		if r.inForce.Load() != &confirmed || !reflect.DeepEqual(confirmed, base.Normalized()) {
			t.Error("refusal changed the confirmed table")
		}
		if r.owed.Load() != pending || pending.done != answer || pending.outcome.Load() != tableTaken {
			t.Error("refusal changed the taken offer or its reply")
		}
		select {
		case err, ok := <-answer:
			t.Errorf("taken offer received (%v, %t)", err, ok)
		default:
		}
		select {
		case <-r.reload:
			t.Error("refusal closed the reload channel or sent a wake")
		default:
		}
		if !r.LeaveTable(answer) || pending.outcome.Load() != tableLeft {
			t.Error("could not withdraw the taken offer after refusal")
		}
	})

	for _, tc := range []struct {
		name      string
		offer     Table
		announced []netip.Prefix
		reads     int
		want      string
	}{
		{"derivedID", derived, announced, 0, "kernel: cap.table.sourced id cannot be derived from cap.table.id 252, write id"},
		{"address", invalid, announced, 0, "kernel: cap.table addresses entry 1 is not a prefix"},
		{"id", id, announced, 0, "kernel: cap.table id changed, restart to apply"},
		{"proto", proto, announced, 0, "kernel: cap.table proto changed, restart to apply"},
		{"sourcedID", sourced, announced, 0, "kernel: cap.table.sourced id changed, restart to apply"},
		{"sessions", missing, announced, 0, sessions},
		{"expansion", table(3), announced, 0, expansion},
		{"pairs", table(3), atLimit, 1, pairs},
	} {
		check := func(t *testing.T, entry string, wakes int) {
			reads := 0
			network := func() NetworkState {
				reads++
				return NetworkState{IPv6: NetworkFamily{Links: []Link{link}}}
			}
			reload := make(chan struct{}, 1)
			for range wakes {
				reload <- struct{}{}
			}
			r := &Reconciler{
				reload:    reload,
				firstPass: make(chan struct{}),
				rt:        Runtime{Network: network},
			}
			close(r.firstPass)
			confirmed := table(1).Normalized()
			r.inForce.Store(&confirmed)
			done := make(chan error, 1)
			pending := &accepted{table: table(2).Normalized(), done: done}
			r.next.Store(pending)
			r.owed.Store(pending)

			var err error
			if entry == "prepareTable" {
				var prepared *accepted
				prepared, err = r.prepareTable(tc.offer, nil, tc.announced)
				if prepared != nil {
					t.Error("prepareTable returned a preparation on refusal")
				}
			} else {
				var reply <-chan error
				reply, err = r.SetTable(tc.offer, nil, tc.announced)
				if reply != nil {
					t.Error("SetTable returned a reply channel on refusal")
				}
			}
			if err == nil || err.Error() != tc.want {
				t.Errorf("got %v, want %q", err, tc.want)
			}
			if tc.want == expansion {
				if cause := errors.Unwrap(err); cause == nil || cause.Error() != pairs {
					t.Errorf("expansion cause = %v, want %q", cause, pairs)
				}
			}
			if reads != tc.reads {
				t.Errorf("network reads = %d, want %d", reads, tc.reads)
			}
			if r.next.Load() != pending || !reflect.DeepEqual(pending.table, table(2).Normalized()) {
				t.Error("refusal changed the queued table")
			}
			if r.owed.Load() != pending || pending.done != done || pending.outcome.Load() != tableHanded {
				t.Error("refusal changed the pending reply")
			}
			select {
			case err, ok := <-done:
				t.Errorf("pending reply received (%v, %t)", err, ok)
			default:
			}
			if r.reload != reload {
				t.Error("refusal replaced the reload channel")
			}
			select {
			case _, ok := <-reload:
				if !ok || wakes == 0 {
					t.Error("refusal closed the reload channel or sent a wake")
				}
			default:
				if wakes != 0 {
					t.Error("refusal consumed a pending wake")
				}
			}
			if r.inForce.Load() != &confirmed || !reflect.DeepEqual(confirmed, table(1).Normalized()) {
				t.Error("refusal changed the confirmed table")
			}
		}
		for _, entry := range []string{"prepareTable", "SetTable"} {
			t.Run(tc.name+"/"+entry, func(t *testing.T) { check(t, entry, 0) })
			t.Run(tc.name+"/"+entry+"/wake", func(t *testing.T) { check(t, entry, 1) })
		}
	}
}
