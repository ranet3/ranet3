// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package kernel

import (
	"errors"
	"reflect"
	"slices"
	"testing"
)

type clearCallerSwitch struct {
	switcher
	calls []string
}

func (s *clearCallerSwitch) deleteFallback() error {
	s.calls = append(s.calls, "delete")
	return s.switcher.deleteFallback()
}

func (s *clearCallerSwitch) readFallback(sets fallbackSets) (fallbackRead, error) {
	s.calls = append(s.calls, "read")
	return s.switcher.readFallback(sets)
}

func (s *clearCallerSwitch) writeFallback(sets fallbackSets, remake bool) error {
	s.calls = append(s.calls, "write")
	return s.switcher.writeFallback(sets, remake)
}

func (s *clearCallerSwitch) holdsFallback() (bool, error) {
	s.calls = append(s.calls, "list")
	return s.switcher.holdsFallback()
}

func TestExitClearCaller(t *testing.T) {
	chains := fallbackSets{tun: "ranet3"}
	refused := errors.New("delete refused")
	for _, c := range []struct {
		name      string
		form      fallbackForm
		sets      fallbackSets
		deleteErr error
	}{
		{"chains refused", fakeTableForm, chains, refused},
		{"rejects refused", fakeRejectsForm, fallbackSets{}, refused},
		{"reinstall chains", fakeTableForm, chains, nil},
		{"reinstall rejects", fakeRejectsForm, fallbackSets{}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			fake := newFakeKernel(t)
			fake.switchForm = c.form
			fake.fallback = &c.sets
			fake.failFallback = c.deleteErr
			sw := &clearCallerSwitch{switcher: fake}
			r := &Reconciler{sw: sw}

			checkCalls := func(want ...string) {
				t.Helper()
				if !slices.Equal(sw.calls, want) {
					t.Fatalf("switch calls %v, want %v", sw.calls, want)
				}
				sw.calls = nil
			}
			remove := func() {
				t.Helper()
				got, fault := r.guardedClear()
				checkCalls("delete")
				clear := c.deleteErr == nil
				want, reason := ExitSwitchDeleted, ""
				if !clear {
					want, reason = ExitSwitchDeletionFailed, c.deleteErr.Error()
				}
				if got != want || fault != reason {
					t.Fatalf("clear returned (%q, %q), want (%q, %q)", got, fault, want, reason)
				}
				if r.fallbackClear != clear || (fake.fallback == nil) != clear {
					t.Fatalf("after delete, cached clear %v and switch absent %v, want both %v", r.fallbackClear, fake.fallback == nil, clear)
				}
			}

			remove()
			if c.deleteErr != nil {
				return
			}
			status, err := r.standFallback(c.sets)
			checkCalls("read", "write", "read")
			if err != nil || status == nil || status.State != FallbackHolding || status.Fault != "" {
				t.Fatalf("requested switch returned (%+v, %v), want holding without a fault and nil error", status, err)
			}
			if r.fallbackClear || !reflect.DeepEqual(fake.fallback, &c.sets) {
				t.Fatalf("after reinstall, cached clear %v and switch %+v, want false and %+v", r.fallbackClear, fake.fallback, c.sets)
			}
			remove()
		})
	}
}
