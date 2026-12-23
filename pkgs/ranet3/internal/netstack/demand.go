// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package netstack

import (
	"hash/maphash"
	"net/netip"
	"sync/atomic"
	"time"
)

// demands tells which destinations this host's own traffic goes to over a session, for a direct session with their nodes
// a destination enters the queue at most once for each second that callers of note read off the clock and for as long as its packets come, and may be left out where another shares its slot, or where the queue is full or was a moment ago
// one second can bring a destination twice, where a caller was held up past the second it read
// any number of goroutines may note one at once, and none of them waits
type demands struct {
	began time.Time
	seed  maphash.Seed
	// slots hold the second a destination last took each in, wanted or not, counted from 1, so that a slot at zero is free in the first second
	slots [demandSlots]atomic.Uint32
	// wanted runs once for each slot taken, on the goroutine that notes, so it must not wait
	wanted func(destination netip.Addr) bool
	// queue is never closed
	queue chan netip.Addr
}

func newDemands(wanted func(destination netip.Addr) bool) *demands {
	return &demands{began: time.Now(), seed: maphash.MakeSeed(), wanted: wanted, queue: make(chan netip.Addr, demandQueue)}
}

// Demands is each destination wanted takes that this host sends to over a session, by a route that is no default and past every steer entry and exit path, as demands says
// it is called once, and a mesh it was not called on notes none
func (m *Mesh) Demands(wanted func(destination netip.Addr) bool) <-chan netip.Addr {
	d := newDemands(wanted)
	m.demands.Store(d)
	return d.queue
}

// note puts destination into the queue where it is wanted, unless its slot was taken for this second or a later one
// with the queue full it gives the slot back, so the next packet asks again within the second
func (d *demands) note(destination netip.Addr) {
	elapsed := time.Since(d.began)
	second := uint32(elapsed/time.Second) + 1
	slot := d.slot(destination, elapsed)
	held := slot.Load()
	// held is past second where another goroutine read the clock later and was here first
	if held >= second || !slot.CompareAndSwap(held, second) || !d.wanted(destination) {
		return
	}
	select {
	case d.queue <- destination:
	default:
		slot.CompareAndSwap(second, held)
	}
}

// slot is the slot of destination in the minute elapsed is in, so two destinations that share one do so for no more than a minute, but by chance
func (d *demands) slot(destination netip.Addr, elapsed time.Duration) *atomic.Uint32 {
	key := struct {
		address [16]byte
		minute  time.Duration
	}{destination.As16(), elapsed / time.Minute}
	return &d.slots[maphash.Comparable(d.seed, key)%demandSlots]
}
