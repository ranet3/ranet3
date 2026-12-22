// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package netstack

import (
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/bubble"
)

// wanted is each destination that waits in d's queue
func wanted(d *demands) []netip.Addr {
	var got []netip.Addr
	for {
		select {
		case destination := <-d.queue:
			got = append(got, destination)
		default:
			return got
		}
	}
}

// anywhere wants every destination
func anywhere(netip.Addr) bool { return true }

// numbered is the n-th destination of these tests
func numbered(n int) netip.Addr {
	return netip.AddrFrom16([16]byte{0x3f, 0xff, 13: byte(n >> 16), 14: byte(n >> 8), 15: byte(n)})
}

// a destination is reported in each second its packets come and once in it, by whichever goroutine notes it first
func TestDemandComesOnceASecond(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		d, destination := newDemands(anywhere), numbered(1)
		for second := range 100 {
			var readers sync.WaitGroup
			for range 256 {
				readers.Go(func() { d.note(destination) })
			}
			readers.Wait()
			if got := wanted(d); !slices.Equal(got, []netip.Addr{destination}) {
				t.Fatalf("in second %d the queue got %s, want %s once", second, got, destination)
			}
			time.Sleep(time.Second)
		}
		time.Sleep(time.Minute)
		if got := wanted(d); len(got) != 0 {
			t.Errorf("without packets the queue got %s", got)
		}
		// noted by one that read the clock a second later
		slot, later := d.slot(destination, time.Since(d.began)), uint32(time.Since(d.began)/time.Second)+2
		slot.Store(later)
		d.note(destination)
		if got := wanted(d); len(got) != 0 || slot.Load() != later {
			t.Errorf("behind a later second the queue got %s and the slot holds %d, want it at %d", got, slot.Load(), later)
		}
	})(t)
}

// a full queue makes nobody wait, and a destination it had no room for enters it with the next packet of the same second
func TestDemandThatFoundTheQueueFullAsksAgain(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		d, n := newDemands(anywhere), 0
		for ; len(d.queue) < demandQueue; n++ {
			d.note(numbered(n))
		}
		for d.slot(numbered(n), 0).Load() != 0 {
			n++
		}
		late := numbered(n)
		d.note(late)
		if got := wanted(d); len(got) != demandQueue || slices.Contains(got, late) {
			t.Fatalf("the queue held %d destinations, %s among them: %t", len(got), late, slices.Contains(got, late))
		}
		d.note(late)
		d.note(late)
		if got := wanted(d); !slices.Equal(got, []netip.Addr{late}) {
			t.Errorf("once there was room the queue got %s, want %s once", got, late)
		}
	})(t)
}

// a destination whose slot another takes in every second of a minute comes in the next
func TestDemandBehindABusyDestinationComesInTheNextMinute(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		d, busy := newDemands(anywhere), numbered(0)
		shares := func(n int, elapsed time.Duration) bool {
			return d.slot(numbered(n), elapsed) == d.slot(busy, elapsed)
		}
		n := 1
		for ; !shares(n, 0) || shares(n, time.Minute); n++ {
			// one in 1,024 shares the slot
			if n == 1<<17 {
				t.Fatal("no destination shares the slot of another for one minute alone")
			}
		}
		quiet, came := numbered(n), time.Duration(0)
		for ; came == 0 && time.Since(d.began) < 2*time.Minute; time.Sleep(time.Second) {
			d.note(busy)
			d.note(quiet)
			got := wanted(d)
			if !slices.Contains(got, busy) {
				t.Fatalf("after %s the queue got %s without the busy destination", time.Since(d.began), got)
			}
			if slices.Contains(got, quiet) {
				came = time.Since(d.began)
			}
		}
		if came != time.Minute {
			t.Errorf("the quiet destination came after %s, want it with the next minute", came)
		}
	})(t)
}

// a full queue has each note take its slot and give it back, the most one does
func TestDemandAllocatesNothing(t *testing.T) {
	d, n := newDemands(anywhere), 0
	note := func() { d.note(numbered(n)); n++ }
	for len(d.queue) < demandQueue {
		note()
	}
	if allocs := leastAllocs(note); allocs != 0 {
		t.Errorf("a note allocates %v times", allocs)
	}
}

// a destination nobody wants takes its slot and no place in the queue
func TestDemandLeavesOutWhatNobodyWants(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		var asked []netip.Addr
		one, other := numbered(1), numbered(2)
		d := newDemands(func(destination netip.Addr) bool {
			asked = append(asked, destination)
			return destination == one
		})
		for d.slot(one, 0) == d.slot(other, 0) {
			other = other.Next()
		}
		for range 2 {
			d.note(one)
			d.note(other)
			d.note(other)
			if got := wanted(d); !slices.Equal(got, []netip.Addr{one}) {
				t.Errorf("the queue got %s, want %s", got, one)
			}
			time.Sleep(time.Second)
		}
		if want := []netip.Addr{one, other, one, other}; !slices.Equal(asked, want) {
			t.Errorf("the table asked about %s, want each once a second", asked)
		}
	})(t)
}
