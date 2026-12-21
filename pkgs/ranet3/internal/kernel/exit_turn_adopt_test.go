// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package kernel

import (
	"errors"
	"net/netip"
	"testing"
)

func TestAdoptUnstoodChange(t *testing.T) {
	r, _, k := rejectingHarness(t, nil)
	t.Cleanup(func() {
		if err := k.Close(); err != nil {
			t.Error(err)
		}
	})

	proposal := func(change uint64) *accepted {
		mode := &ExitMode{Fallback: FallbackNone}
		table := r.Table().WithExit(mode, netip.Addr{}, nil, false, change)
		return &accepted{table: table, overlay: coverOverlay}
	}
	refuse := func(change uint64, cause error) {
		t.Helper()
		next := proposal(change)
		r.next.Store(next)
		k.failList = cause
		if r.adopt() || r.next.Load() != next {
			t.Fatalf("refused change %d did not stay queued", change)
		}
		if r.unstoodChange != change || !errors.Is(r.unstood, cause) {
			t.Fatalf("stand failure for change %d was %v, want change %d with %v", r.unstoodChange, r.unstood, change, cause)
		}
	}

	refuse(1<<32+9, errors.New("first listing failed"))
	refuse(4, errors.New("second listing failed"))
	k.failList = nil
	if !r.adopt() || r.Table().change != 4 || r.next.Load() != nil {
		t.Fatal("retry did not adopt change 4")
	}
	if r.unstood != nil || r.unstoodChange != 0 {
		t.Fatalf("successful retry kept change %d with %v", r.unstoodChange, r.unstood)
	}

	refuse(7, errors.New("listing failed before empty queue"))
	saved := r.unstood
	r.next.Store(nil)
	if r.adopt() || r.unstoodChange != 7 || r.unstood != saved {
		t.Fatalf("empty queue left change %d with %v, want change 7 with %v", r.unstoodChange, r.unstood, saved)
	}

	next := proposal(8)
	next.done = make(chan error, 1)
	r.owed.Store(next)
	r.next.Store(next)
	k.failList = errors.New("listing failed for waiting caller")
	if r.adopt() {
		t.Fatal("adopted change 8 despite failed stand")
	}
	select {
	case err := <-next.done:
		if !errors.Is(err, k.failList) {
			t.Fatalf("refusal returned %v, want %v", err, k.failList)
		}
	default:
		t.Fatal("missing refusal for change 8")
	}
	if r.next.Load() != nil || r.unstood != nil || r.unstoodChange != 0 {
		t.Fatalf("answered refusal left a retry for change %d with %v", r.unstoodChange, r.unstood)
	}

	refuse(6, errors.New("stamped listing failed"))
	refuse(0, errors.New("unstamped listing failed"))
}
