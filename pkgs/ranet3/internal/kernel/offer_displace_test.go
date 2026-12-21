// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"testing"
	"testing/synctest"

	"ranet3.com/pkgs/ranet3/schema"
)

func TestOfferDisplace(t *testing.T) {
	key := &Sourced{To: []schema.Prefix{schema.MustPrefix("2001:db8:1::/64")}}
	for _, test := range []struct {
		name        string
		public      bool
		pending     bool
		replacement *Sourced
	}{
		{"acceptTable with fresh wake", false, false, key},
		{"SetTable with pending wake", true, true, key},
		{"acceptTable without answer", false, true, nil},
		{"SetTable without answer", true, false, nil},
	} {
		run := func(t *testing.T) {
			confirmed := Table{}.Normalized()
			reload := make(chan struct{}, 1)
			r := &Reconciler{table: confirmed, reload: reload, firstPass: make(chan struct{})}
			r.inForce.Store(&confirmed)
			close(r.firstPass)

			silent := func(which string, answer <-chan error) {
				t.Helper()
				select {
				case err := <-answer:
					t.Fatalf("%s offer got an unexpected reply %v", which, err)
				default:
				}
			}
			offer := func(table Table) (*accepted, <-chan error) {
				t.Helper()
				var prepared *accepted
				var answer <-chan error
				var err error
				if test.public {
					answer, err = r.SetTable(table, nil, nil)
				} else {
					prepared, err = r.prepareTable(table, nil, nil)
					if err != nil {
						t.Fatal(err)
					}
					answer, err = r.acceptTable(prepared)
				}
				if err != nil {
					t.Fatal(err)
				}
				next := r.next.Load()
				if next == nil || next.table.change != table.change || next.outcome.Load() != tableHanded {
					t.Fatalf("change %d was not queued as handed", table.change)
				}
				if !test.public && next != prepared {
					t.Fatalf("queued %p, want preparation %p", next, prepared)
				}
				if next.done != answer {
					t.Fatalf("returned channel %p, want queued channel %p", answer, next.done)
				}
				if table.Sourced == nil {
					if answer != nil || r.owed.Load() != nil {
						t.Fatal("keyless offer retained an answer or withdrawal target")
					}
				} else {
					if cap(answer) != 1 || r.owed.Load() != next {
						t.Fatalf("answer capacity %d and target %p, want 1 and %p", cap(answer), r.owed.Load(), next)
					}
					silent("new", answer)
				}
				if r.reload != reload || len(reload) != 1 {
					t.Fatalf("change %d did not leave one wake on the reload channel", table.change)
				}
				return next, answer
			}

			var taken *accepted
			var first <-chan error
			if test.replacement != nil {
				taken, first = offer(Table{Sourced: key, change: 1})
				<-reload
				r.next.Store(nil)
				taken.outcome.Store(tableTaken)
				r.judging = true
				r.table = taken.table
				r.activeReload, r.judgedReload = taken.done, taken
			} else {
				offer(Table{change: 1})
			}
			old, stale := offer(Table{Sourced: key, change: 2})
			if taken != nil {
				if old == taken || stale == first {
					t.Fatal("queued offer reused the taken offer or its answer")
				}
				silent("taken", first)
			}
			if !test.pending {
				<-reload
			}
			next, answer := offer(Table{Sourced: test.replacement, change: 3})
			if next == old || answer == stale {
				t.Fatal("replacement reused the displaced offer or its answer")
			}
			select {
			case err := <-stale:
				if err == nil || err.Error() != "kernel: a newer cap.table superseded this reload" {
					t.Fatalf("displaced offer got %v, want supersession", err)
				}
			default:
				t.Fatal("displaced offer got no reply")
			}

			if r.LeaveTable(stale) || old.outcome.Load() != tableHanded {
				t.Fatal("withdrawal reached the displaced offer")
			}
			if taken != nil {
				if first == answer || r.LeaveTable(first) || taken.outcome.Load() != tableTaken {
					t.Fatal("new acceptance did not retire the taken offer's withdrawal target")
				}
				silent("taken", first)
			}
			if answer == nil {
				if r.LeaveTable(nil) || next.outcome.Load() != tableHanded {
					t.Fatal("withdrew an answerless offer")
				}
			} else {
				if !r.LeaveTable(answer) || next.outcome.Load() != tableLeft || r.LeaveTable(answer) {
					t.Fatal("could not withdraw the replacement exactly once")
				}
				if r.owed.Load() != next {
					t.Fatal("withdrawal retired the target before its reply")
				}
				silent("withdrawn", answer)
			}
			if r.next.Load() != next {
				t.Fatal("withdrawal changed the queued offer")
			}
			silent("displaced", stale)
		}
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, run)
		})
	}
}
