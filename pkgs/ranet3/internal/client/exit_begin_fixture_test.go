// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/netstack"
)

func beginPair(t *testing.T, old, next *config.Config, record exitRecord) (*Client, *reloadRun, exitSelection, func(stage string)) {
	t.Helper()
	var source exitRecord
	if old.Cap.Exit != nil {
		source = record
	}
	var change, issued uint64
	if old.Cap.Table != nil {
		change, issued = 7, 11
	}
	requested, err := prepareExit(old, source.saved, source.readErr, change)
	if err != nil {
		t.Fatalf("prepare old exit: %v", err)
	}
	selected, err := prepareExit(next, source.saved, source.readErr, 0)
	if err != nil {
		t.Fatalf("prepare next exit: %v", err)
	}

	replaced := make(chan struct{})
	c := &Client{
		Mesh:       netstack.NewRoutesOnly(),
		requested:  requested,
		replaced:   replaced,
		exitChange: issued,
		record:     record,
		sessions:   newSessionSet(),
		ctx:        context.Background(),
		events:     events.New(),
	}
	oldView := &servingState{cfg: old}
	run := &reloadRun{
		path:    "next",
		asked:   time.Unix(1, 0).UTC(),
		oldView: oldView,
		cfg:     next,
		wait:    context.Background(),
		result: TrustResult{
			Applies: true,
			Events:  []TrustEvent{{Kind: "trust.accepted"}, {Kind: "trust.checked"}},
		},
	}
	c.Mesh.SetSteering(requested.steering)
	c.serving.Store(run.oldView)

	want := requested
	want.resolution.SIDs = slices.Clone(requested.resolution.SIDs)
	if requested.table != nil {
		want.table = new(*requested.table)
	}
	check := func(stage string) {
		t.Helper()
		view := c.serving.Load()
		if run.cfg != next || run.oldView != oldView || oldView.cfg != old || view == nil || view.cfg != old {
			t.Error("reload changed the proposed or served file")
			return
		}
		got := c.requested
		if got.table != requested.table || got.steering != requested.steering || got.entries != requested.entries ||
			got.local != requested.local || !reflect.DeepEqual(got, want) {
			t.Error("reload changed the accepted exit selection")
		}
		// A tun that has to read of the request again ends the signal, and so does a refused table, with which nothing is settled any more.
		signaled := false
		select {
		case <-replaced:
			signaled = true
		default:
		}
		owes := c.steeringPending
		if reads := owes || stage == "retable" && run.table.first != nil; signaled != reads || c.replaced != replaced && !reads ||
			c.Mesh.Steering().RefusesDefault() != (owes || requested.steering.RefusesDefault()) {
			t.Errorf("reload closed the replacement signal %t, with the tun waiting for the request %t, a table handed over %t and a default refused %t",
				signaled, owes, run.table.first != nil, c.Mesh.Steering().RefusesDefault())
		}
		if run.stage != stage {
			t.Errorf("reload stage = %q, want %q", run.stage, stage)
		}
		seen := c.events.Recorded(func(kind, _ string, _ []slog.Attr) bool {
			return strings.HasPrefix(kind, "trust.")
		}, 0)
		if stage == "" {
			if view != oldView || view.result.Refused != nil || run.result.Refused != nil || !run.result.Applies {
				t.Error("reload changed trust before finish")
			}
			if len(seen) != 0 {
				t.Errorf("unexpected trust events %v", seen)
			}
			return
		}
		reason := "apply failed: " + stage
		if r := run.result; stage == "retable" && (r.Applies || r.Refused == nil || r.Refused.Reason != reason) {
			t.Errorf("reload did not record refusal %q", reason)
		}
		if r := view.result; r.Applies || r.Refused == nil || r.Refused.Reason != reason {
			t.Errorf("served trust applies = %t, refusal = %+v, want refusal %q", r.Applies, r.Refused, reason)
		}
		if len(seen) != 1 || seen[0].Kind != "trust.checked" {
			t.Errorf("trust events = %v, want only trust.checked", seen)
		}
	}
	return c, run, selected, check
}
