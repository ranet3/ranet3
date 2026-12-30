// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/kernel"
)

func TestExitDirectReady(t *testing.T) {
	ready := func(reply error) chan error {
		answer := make(chan error, 1)
		answer <- reply
		return answer
	}
	refused := errors.New("final table refused")
	unjudged := errors.New("config: this node stopped before the reconciler had judged the reload's cap.table")
	detail := errors.New("additional table error")
	wrapped := func(cause error) error { return fmt.Errorf("final cap.table: %w", cause) }
	for _, tc := range []struct {
		name    string
		answer  chan error
		atOffer error
		want    error
		restore bool
	}{
		{name: "no answer"},
		{name: "ready success", answer: ready(nil)},
		{name: "ready refusal", answer: ready(refused), want: refused, restore: true},
		{name: "offer refusal", atOffer: refused, want: refused, restore: true},
		{name: "stop at offer", atOffer: kernel.ErrStopping, want: kernel.ErrStopping, restore: true},
		{name: "stop reply", answer: ready(kernel.ErrStopping), want: unjudged},
		{name: "table left reply", answer: ready(kernel.ErrTableLeft), want: unjudged},
		{
			name:   "joined stop reply",
			answer: ready(errors.Join(detail, kernel.ErrStopping)),
			want:   errors.Join(unjudged, detail, kernel.ErrStopping),
		},
		{
			name:   "joined table left reply",
			answer: ready(errors.Join(kernel.ErrTableLeft, detail)),
			want:   errors.Join(unjudged, kernel.ErrTableLeft, detail),
		},
		{name: "wrapped stop reply", answer: ready(wrapped(kernel.ErrStopping)), want: errors.Join(unjudged, wrapped(kernel.ErrStopping))},
		{name: "wrapped table left reply", answer: ready(wrapped(kernel.ErrTableLeft)), want: errors.Join(unjudged, wrapped(kernel.ErrTableLeft))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := directFinal(t, tc.answer, tc.atOffer, false)
			attrs, err := finishDirectReady(t, h)
			if len(tc.answer) != 0 {
				t.Error("the final reply was left unread")
			}

			want := map[string]string{"path": h.run.path}
			cfg, handed := h.old, 0
			switch {
			case tc.want == nil:
				if err != nil {
					t.Errorf("the final table was accepted but the reload returned %v", err)
				}
				cfg = h.next
				if applied := changedCapabilities(h.old, h.next); len(applied) != 0 {
					want["applied"] = strings.Join(applied, ",")
				}
			case tc.restore:
				if !errors.Is(err, tc.want) || err.Error() != tc.want.Error() {
					t.Errorf("reload returned %v, want the refusal %v", err, tc.want)
				}
				handed = 1
				want["err"], want["stage"] = tc.want.Error(), "retable"
			default:
				if err == nil || err.Error() != tc.want.Error() {
					t.Errorf("reload returned %v, want %v", err, tc.want)
				}
				for _, cause := range []error{kernel.ErrStopping, kernel.ErrTableLeft, detail} {
					if errors.Is(err, cause) != errors.Is(tc.want, cause) {
						t.Errorf("reload error %v differs from %v on cause %v", err, tc.want, cause)
					}
				}
				if h.c.serving.Load() != h.run.oldView {
					t.Error("an unjudged reply changed the serving state")
				}
				if h.run.back != nil {
					t.Error("an unjudged reply left the old table's answer outstanding")
				}
				want["err"] = tc.want.Error()
			}
			if h.c.config() != cfg {
				t.Error("the wrong configuration is in service")
			}
			if got := h.stand.handed(); got != handed {
				t.Errorf("handed back %d tables, want %d", got, handed)
			}
			if !maps.Equal(attrs, want) {
				t.Errorf("daemon.reload attributes are %v, want %v", attrs, want)
			}
		})
	}
}

func finishDirectReady(t *testing.T, h *directFinalCase) (map[string]string, error) {
	t.Helper()
	offer := h.run.table.final
	var cleared, servingOld, reserved bool
	var cause error
	h.run.table.final = func() (<-chan error, error) {
		cleared = h.run.table.final == nil
		servingOld = h.c.serving.Load() == h.run.oldView
		reserved = h.run.release != nil && h.releases.Load() == 0
		cause = context.Cause(h.run.wait)
		return offer()
	}

	var err error
	within(t, "the synchronous final handoff", func() { err = h.finish() })
	if errors.Is(err, errReloadPending) {
		t.Fatalf("the final handoff went pending: %v", err)
	}
	attrs, pending := nextReload(t, h.c, h.following)
	if pending {
		t.Fatal("the synchronous handoff left a pending reload")
	}
	if calls := h.calls.Load(); calls != 1 {
		t.Fatalf("made %d final offers, want one", calls)
	}
	if !cleared || h.run.table.final != nil {
		t.Error("the final offer must be cleared before the call and stay cleared")
	}
	if !servingOld || !reserved {
		t.Errorf("at the final offer the old view was in service %t and the reservation was held %t", servingOld, reserved)
	}
	if cause != errPassWait {
		t.Errorf("wait cause at the final offer was %v, want %v", cause, errPassWait)
	}
	if releases := h.releases.Load(); releases != 1 || h.run.release != nil {
		t.Errorf("released %d times with release retained %t, want one release and none retained", releases, h.run.release != nil)
	}
	if status := h.c.Status().Reload; status != nil {
		t.Errorf("synchronous reload left status %+v", status)
	}
	reloads := h.c.events.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "daemon.reload" }, 0)
	if len(reloads) != 1 {
		t.Errorf("recorded %d daemon.reload events, want one", len(reloads))
	}
	return attrs, err
}
