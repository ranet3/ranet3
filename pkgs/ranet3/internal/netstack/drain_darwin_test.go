// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build darwin && !ios

package netstack

import (
	"math"
	"testing"
)

// creating a utun needs root, which a run does here only with RANET3_DARWIN_NETTEST=1
func TestDrainOfAUTUN(t *testing.T) {
	requireUTUN(t)
	m := openUTUNMesh(t, false)
	if frames, err := m.gauge.room(); err != nil || frames <= 1 || frames == math.MaxInt {
		t.Errorf("a queue of the utun has room for %d frames (%v), want what its receive buffer holds", frames, err)
	}
	for range 20 {
		done, fault := m.Drain()
		awaitDone(t, "a drain of an idle queue", done)
		if err := fault(); err != nil {
			t.Fatalf("the drain ended with %v", err)
		}
	}
	m.Close()
	if frames, err := m.gauge.room(); frames != math.MaxInt || err == nil {
		t.Errorf("a queue of a closed utun has room for %d frames (%v), want no bound and an error", frames, err)
	}
}
