// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package client

import (
	"testing"
	"time"
)

func TestPMTUViewAgesTheStateUnderItsLock(t *testing.T) {
	r := probingRig(t, loopbackHub(t), "127.0.0.1:4500", time.Hour, func(*pathRig, int, uint16) error { return nil })
	d := r.driver
	d.open()
	clock := func() time.Time {
		now := time.Now()
		update := func() {
			at := time.Now()
			d.search.last = probeOutcome{size: 1300, acked: true, at: at}
			d.changed = budgetChange{from: 1400, to: 1300, at: at}
		}
		if d.mu.TryLock() {
			update()
			d.mu.Unlock()
			return now
		}
		update()
		return time.Now()
	}
	view := d.view(clock)
	if view.Last == nil || view.Changed == nil || view.Last.Size != 1300 || view.Changed.To != 1300 ||
		time.Duration(view.Last.Ago) < 0 || time.Duration(view.Changed.Ago) < 0 {
		t.Errorf("the view reads last %+v and change %+v, want the new state aged after its update", view.Last, view.Changed)
	}
}
