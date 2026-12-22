// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/kernel"
)

func TestExitDirectTerminal(t *testing.T) {
	const unjudged = "config: this node stopped before the reconciler had judged the reload's cap.table"
	extra := errors.New("additional cause in the final reply")
	for _, terminal := range []struct {
		name string
		err  error
	}{
		{"left", kernel.ErrTableLeft},
		{"stopping", kernel.ErrStopping},
	} {
		wrapped := fmt.Errorf("final cap.table: %w", terminal.err)
		joined := errors.Join(extra, terminal.err)
		for _, tc := range []struct {
			name  string
			reply error
			want  string
			keep  bool
		}{
			{"plain", terminal.err, unjudged, false},
			{"wrapped", wrapped, unjudged + "\n" + wrapped.Error(), true},
			{"joined", joined, unjudged + "\n" + joined.Error(), true},
		} {
			t.Run(terminal.name+"/"+tc.name, func(t *testing.T) {
				answer := make(chan error, 1)
				answer <- tc.reply
				h := directFinal(t, answer, nil, false)
				before := h.c.serving.Load()

				var err error
				within(t, "the reload to take the ready final reply", func() { err = h.finish() })
				if err == nil || err.Error() != tc.want {
					t.Fatalf("reload returned %v, want %q", err, tc.want)
				}
				hasReply, hasCause := errors.Is(err, tc.reply), errors.Is(err, terminal.err)
				if hasReply != tc.keep || hasCause != tc.keep {
					t.Errorf("reload retained reply %t and cause %t, want both %t", hasReply, hasCause, tc.keep)
				}
				if tc.reply == joined && !errors.Is(err, extra) {
					t.Errorf("reload lost the additional cause in %v", err)
				}

				attrs, pending := nextReload(t, h.c, h.following)
				if pending {
					t.Fatal("the ready final reply left a pending reload")
				}
				if status := h.c.Status().Reload; status != nil {
					t.Errorf("the ready final reply left a status row %+v", status)
				}
				want := map[string]string{"path": h.run.path, "err": tc.want}
				if !maps.Equal(attrs, want) {
					t.Errorf("daemon.reload attributes %v, want %v", attrs, want)
				}
				reloads := h.c.events.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "daemon.reload" }, 0)
				if len(reloads) != 1 {
					t.Errorf("recorded %d reload events, want one", len(reloads))
				}

				if calls := h.calls.Load(); calls != 1 || h.run.table.final != nil || len(answer) != 0 {
					t.Errorf("final offers %d, offer still set %t, unread replies %d", calls, h.run.table.final != nil, len(answer))
				}
				if offers := h.stand.handed(); offers != 0 || h.run.back != nil {
					t.Errorf("return offers %d, restoration answer outstanding %t", offers, h.run.back != nil)
				}
				if h.c.serving.Load() != before || h.c.config() != h.old {
					t.Error("the unjudged reload changed the serving trust or configuration")
				}
				if releases := h.releases.Load(); releases != 1 || h.run.release != nil {
					t.Errorf("reservation releases %d, release still set %t", releases, h.run.release != nil)
				}
			})
		}
	}
}
