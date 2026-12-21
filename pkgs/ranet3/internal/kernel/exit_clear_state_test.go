// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package kernel

import (
	"fmt"
	"log/slog"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/events"
)

type clearStateSwitch struct {
	t     *testing.T
	shape fallbackForm
}

func (s clearStateSwitch) form() fallbackForm { return s.shape }

func (s clearStateSwitch) holdsFallback() (bool, error) {
	s.t.Fatal("listed a switch known to be clear")
	return false, nil
}

func (s clearStateSwitch) readFallback(fallbackSets) (fallbackRead, error) {
	s.t.Fatal("read a switch known to be clear")
	return fallbackRead{}, nil
}

func (s clearStateSwitch) writeFallback(fallbackSets, bool) error {
	s.t.Fatal("wrote a switch known to be clear")
	return nil
}

func (s clearStateSwitch) deleteFallback() error {
	s.t.Fatal("deleted a switch known to be clear")
	return nil
}

func (s clearStateSwitch) liveRecord() *switchRecord {
	s.t.Fatal("consulted the monitor for a switch known to be clear")
	return nil
}

type clearStateCase struct {
	name  string
	form  *fallbackForm
	clear bool
	want  ExitSwitch
}

func TestExitClearState(t *testing.T) {
	for _, c := range []clearStateCase{
		{name: "no backend", want: ExitSwitchNotAttempted},
		{name: "no backend with stale clearance", clear: true, want: ExitSwitchNotAttempted},
		{name: "cached chains", form: &fakeTableForm, clear: true, want: ExitSwitchDeleted},
		{name: "cached rejects", form: &fakeRejectsForm, clear: true, want: ExitSwitchDeleted},
	} {
		for _, asked := range []bool{false, true} {
			for _, read := range []bool{false, true} {
				name := fmt.Sprintf("%s/asked=%t/read=%t", c.name, asked, read)
				t.Run(name, func(t *testing.T) {
					clearStateCheck(t, c, asked, read)
				})
			}
		}
	}
}

func clearStateCheck(t *testing.T, c clearStateCase, asked, read bool) {
	const fault = "old switch did not read back"
	const dropped, bytes = 7, 420
	bus := events.New()
	transitions := func(turnedOff bool) bool {
		seen := bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "kernel.fallback" }, 0)
		if len(seen) == 0 || seen[0].Attrs["state"] != "not holding" || seen[0].Attrs["was"] != "off" {
			return false
		}
		if !turnedOff {
			return len(seen) == 1
		}
		return len(seen) == 2 && seen[1].Attrs["state"] == "off" && seen[1].Attrs["was"] == "not holding"
	}
	sw := clearStateSwitch{t, fakeTableForm}
	if c.form != nil {
		sw.shape = *c.form
	}
	r := &Reconciler{rt: Runtime{Events: bus}, sw: sw}
	r.reportFallbackState(&FallbackStatus{State: FallbackNotHolding, Fault: fault})
	if r.fallbackState != FallbackNotHolding || r.fallbackFault != fault || !transitions(false) {
		t.Fatal("the old switch did not report its fault and transition from off to not holding")
	}

	if c.form == nil {
		r.sw = nil
	}
	r.switchAsked, r.fallbackClear = asked, c.clear
	r.fallbackDropped, r.fallbackBytes, r.fallbackDropsRead = dropped, bytes, read
	for call := 1; call <= 2; call++ {
		outcome, diagnostic := r.clearFallback()
		if outcome != c.want || diagnostic != "" {
			t.Errorf("call %d returned (%q, %q), want (%q, %q)", call, outcome, diagnostic, c.want, "")
		}
		if r.fallbackState != "" || r.fallbackFault != "" {
			t.Errorf("call %d left state %q and fault %q, want both empty", call, r.fallbackState, r.fallbackFault)
		}
		if !transitions(true) {
			t.Errorf("after call %d want exactly one transition from not holding to off after the old fault", call)
		}
		if r.switchAsked != asked || r.fallbackClear != c.clear {
			t.Errorf("call %d left asked %t and clear %t, want %t and %t", call, r.switchAsked, r.fallbackClear, asked, c.clear)
		}
		if r.fallbackDropped != dropped || r.fallbackBytes != bytes || r.fallbackDropsRead != read {
			t.Errorf("call %d left drops %d bytes %d read %t, want %d %d %t", call, r.fallbackDropped, r.fallbackBytes, r.fallbackDropsRead, dropped, bytes, read)
		}
	}
}
