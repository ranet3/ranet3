// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"reflect"
	"testing"

	"ranet3.com/pkgs/ranet3/schema"
)

func TestOfferDecide(t *testing.T) {
	keyed := Table{
		ID:      200,
		Sourced: &Sourced{To: []schema.Prefix{schema.MustPrefix("2001:db8:c1::/64")}},
	}.Normalized()
	plain := keyed
	plain.Sourced = nil
	const starting = "kernel: sourced reconciler has not finished starting"

	pending := func(t *testing.T, answer <-chan error) {
		t.Helper()
		select {
		case err, ok := <-answer:
			t.Fatalf("reply channel returned (%v, %t), want it open and empty", err, ok)
		default:
		}
	}

	type keys struct {
		table   *Table
		judging bool
	}
	none := keys{table: &plain}
	confirmed := keys{table: &keyed}
	first := keys{table: &plain, judging: true}
	another := keys{table: &keyed, judging: true}

	type scenario struct {
		name          string
		offer         Table
		before, after keys
		wantReply     bool
	}
	noKey := scenario{"no key", plain, none, none, false}
	offered := scenario{"offered key", keyed, none, none, true}
	inForce := scenario{"confirmed key", plain, confirmed, confirmed, true}
	both := scenario{"offered and confirmed keys", keyed, confirmed, confirmed, true}
	stopping := []scenario{noKey, offered, inForce}

	for _, state := range []struct {
		name    string
		closed  bool
		stopped bool
		prior   *Table
		cases   []scenario
	}{
		{"first pass open", false, false, nil, []scenario{noKey, offered, inForce, both}},
		{"first pass open with queued table", false, false, &plain, []scenario{offered}},
		{"first pass closed", true, false, nil, []scenario{
			noKey, offered, inForce, both,
			{"newly confirmed key", plain, none, confirmed, true},
			{"key removed", plain, confirmed, none, false},
			{"first key under judgment", plain, none, first, true},
			{"offered key with first key under judgment", keyed, none, first, true},
			{"confirmed key with another under judgment", plain, confirmed, another, true},
			{"offered and confirmed keys with another under judgment", keyed, confirmed, another, true},
			{"first key refused", plain, first, none, false},
		}},
		{"stopped before first pass", false, true, nil, stopping},
		{"stopped after first pass", true, true, nil, stopping},
		{"stopped with queued reply", true, true, &keyed, stopping},
	} {
		for _, key := range state.cases {
			t.Run(key.name+"/"+state.name, func(t *testing.T) {
				r := &Reconciler{
					reload:    make(chan struct{}, 1),
					firstPass: make(chan struct{}),
				}
				if key.before.judging {
					close(r.firstPass)
				}
				var taken *accepted
				var active chan error
				setKeys := func(k keys) {
					r.inForce.Store(k.table)
					r.judging = k.judging
					// A refused key stops being judged before its reply target is retired.
					if k.judging {
						active = make(chan error, 1)
						taken = &accepted{table: keyed, done: active}
						taken.outcome.Store(tableTaken)
						r.owed.Store(taken)
					}
				}
				setKeys(key.before)
				handed, err := r.prepareTable(key.offer, nil, nil)
				if err != nil {
					t.Fatalf("prepareTable returned %v, want success", err)
				}
				if handed == nil {
					t.Fatal("prepareTable returned no offer")
				}

				if state.closed && !key.before.judging {
					close(r.firstPass)
				}
				setKeys(key.after)
				var queued *accepted
				var previous chan error
				if state.prior != nil {
					queued = &accepted{table: *state.prior}
					if state.prior.Sourced != nil {
						previous = make(chan error, 1)
						queued.done = previous
						r.owed.Store(queued)
					}
					r.next.Store(queued)
					r.reload <- struct{}{}
				}
				owed := r.owed.Load()
				wakes := len(r.reload)
				r.ended = state.stopped

				answer, err := r.acceptTable(handed)
				if r.inForce.Load() != key.after.table || r.judging != key.after.judging || r.ended != state.stopped {
					t.Fatal("acceptTable changed the confirmed table, judgment or stop state")
				}
				if got := handed.outcome.Load(); got != tableHanded {
					t.Fatalf("offer outcome is %d, want tableHanded", got)
				}
				if taken != nil {
					if taken.done != active || taken.outcome.Load() != tableTaken || answer == active {
						t.Fatal("acceptTable changed the taken offer or reused its reply")
					}
					pending(t, active)
				}
				if state.stopped || key.wantReply && !state.closed {
					if state.stopped {
						if err != ErrStopping {
							t.Fatalf("acceptTable returned %v, want ErrStopping", err)
						}
					} else if err == nil || err.Error() != starting {
						t.Fatalf("acceptTable returned %v, want %q", err, starting)
					}
					if !reflect.DeepEqual(handed.table, key.offer) || queued != nil && !reflect.DeepEqual(queued.table, *state.prior) {
						t.Fatal("refusal changed the prepared or queued table")
					}
					if answer != nil || handed.done != nil {
						t.Fatal("refusal returned or attached a reply channel")
					}
					if r.next.Load() != queued || r.owed.Load() != owed || len(r.reload) != wakes {
						t.Fatal("refusal changed the queue, withdrawal target or reload wake")
					}
					if queued != nil && (queued.done != previous || queued.outcome.Load() != tableHanded) {
						t.Fatal("refusal changed the queued reply channel or outcome")
					}
					if previous != nil {
						pending(t, previous)
					}
					return
				}

				if err != nil {
					t.Fatalf("acceptTable returned %v, want success", err)
				}
				if r.next.Load() != handed || len(r.reload) != 1 {
					t.Fatal("acceptTable did not queue the prepared pointer and wake the loop")
				}
				if !key.wantReply {
					if answer != nil || handed.done != nil || r.owed.Load() != nil {
						t.Fatal("keyless acceptance returned or recorded a reply")
					}
					return
				}
				if answer == nil || answer != handed.done || r.owed.Load() != handed {
					t.Fatal("accepted offer, withdrawal target and returned reply do not match")
				}
				if cap(answer) != 1 {
					t.Fatalf("reply capacity is %d, want 1", cap(answer))
				}
				pending(t, answer)
			})
		}
	}
}
