// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"unsafe"
)

type clearOwnedSwitch struct {
	*fakeKernel
	afterDelete error
	calls       []string
}

func (s *clearOwnedSwitch) form() fallbackForm {
	s.calls = append(s.calls, "form")
	return fakeTableForm
}

func (s *clearOwnedSwitch) deleteFallback() error {
	s.calls = append(s.calls, "delete")
	if err := s.fakeKernel.deleteFallback(); err != nil {
		return err
	}
	return s.afterDelete
}

func (s *clearOwnedSwitch) readFallback(sets fallbackSets) (fallbackRead, error) {
	s.calls = append(s.calls, "read")
	return s.fakeKernel.readFallback(sets)
}

func (s *clearOwnedSwitch) holdsFallback() (bool, error) {
	s.calls = append(s.calls, "list")
	return s.fakeKernel.holdsFallback()
}

func TestExitClearOwned(t *testing.T) {
	const message = "delete failed after removing the chains\n"
	text := (message + strings.Repeat("x", 4096))[:len(message)]
	for _, c := range []struct {
		name string
		text string
		want string
	}{
		{name: "named", text: text, want: message},
		{name: "empty", want: "operation failed without an error message"},
	} {
		t.Run(c.name, func(t *testing.T) {
			sw := &clearOwnedSwitch{fakeKernel: newFakeKernel(t), afterDelete: errors.New(c.text)}
			sw.fallback = &fallbackSets{tun: "ranet3"}
			r := &Reconciler{
				sw: sw, switchAsked: true,
				fallbackDropped: 7, fallbackBytes: 420, fallbackDropsRead: true,
			}
			check := func(deletes int, clear bool, dropped, bytes uint64) {
				t.Helper()
				if !slices.Equal(sw.calls, []string{"form", "delete"}) || sw.fallbackWrites != 0 {
					t.Fatalf("turn %d made calls %v and %d writes, want form then delete only", deletes, sw.calls, sw.fallbackWrites)
				}
				if sw.fallback != nil || sw.fallbackDeletes != deletes {
					t.Fatalf("turn %d left switch %+v after %d deletes", deletes, sw.fallback, sw.fallbackDeletes)
				}
				if r.fallbackClear != clear || r.fallbackDropped != dropped || r.fallbackBytes != bytes || !r.fallbackDropsRead {
					t.Errorf("turn %d left clear %v, drops %d, bytes %d, read %v, want %v, %d, %d, true",
						deletes, r.fallbackClear, r.fallbackDropped, r.fallbackBytes, r.fallbackDropsRead, clear, dropped, bytes)
				}
				if !r.switchAsked {
					t.Errorf("turn %d cleared switchAsked", deletes)
				}
			}

			got, detail := r.clearFallback()
			check(1, false, 7, 420)
			if got != ExitSwitchDeletionFailed || detail != c.want {
				t.Errorf("failed delete returned %q, %q, want %q, %q", got, detail, ExitSwitchDeletionFailed, c.want)
			} else if c.text != "" && unsafe.StringData(detail) == unsafe.StringData(c.text) {
				t.Error("failed delete retained the original backing string")
			}

			sw.afterDelete = nil
			sw.calls = nil
			got, detail = r.clearFallback()
			check(2, true, 0, 0)
			if got != ExitSwitchDeleted || detail != "" {
				t.Errorf("retry returned %q, %q, want %q and empty text", got, detail, ExitSwitchDeleted)
			}
		})
	}
}

// refusedSwitch is clearOwnedSwitch beside a rule of another run that refuses the host's traffic
type refusedSwitch struct{ *clearOwnedSwitch }

func (refusedSwitch) leftRefusals() (fallbackForm, error) {
	return fakeTableForm, foreignRefusal{text: "the host's traffic is refused by a rule"}
}

// What another run left is told of by the look that found it alone. A deletion that fails and a pass that asks for the switch forget it, so
// that no later report has it beside an error of its own.
func TestRefusalGoesWithTheLookThatFoundIt(t *testing.T) {
	for name, forgets := range map[string]func(*testing.T, *Reconciler, *clearOwnedSwitch){
		"a deletion that fails": func(t *testing.T, r *Reconciler, sw *clearOwnedSwitch) {
			// a pass that asks for the switch leaves it so where it fails ahead of the write (enterSwitch)
			r.fallbackClear, sw.afterDelete = false, errors.New("the table is busy")
			if got, detail := r.clearFallback(); got != ExitSwitchDeletionFailed || detail != "the table is busy" {
				t.Fatalf("the failed deletion returned %q, %q", got, detail)
			}
		},
		"a pass that asks for the switch": func(t *testing.T, r *Reconciler, _ *clearOwnedSwitch) {
			if _, err := r.standFallback(fallbackSets{tun: "ranet3"}); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			sw := &clearOwnedSwitch{fakeKernel: newFakeKernel(t)}
			r := &Reconciler{sw: refusedSwitch{sw}}
			// the second pass only looks, since what stands by then can be the switch of an instance that has just ended
			for pass := range 2 {
				if got, detail := r.clearFallback(); got != ExitSwitchDeletionFailed || detail != "the host's traffic is refused by a rule" || sw.fallbackDeletes != 1 {
					t.Fatalf("pass %d beside a rule of another run returned %q, %q behind %d deletes, want one", pass+1, got, detail, sw.fallbackDeletes)
				}
			}
			forgets(t, r, sw)
			if got, want := r.stoppedReport(nil), (ExitReport{Stopped: true}); got != want {
				t.Errorf("behind it a stop reports %+v, want %+v", got, want)
			}
		})
	}
}
