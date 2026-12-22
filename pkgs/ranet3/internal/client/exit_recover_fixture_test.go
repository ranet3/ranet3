// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

type refusalCase struct {
	c     *Client
	run   *reloadRun
	dev   *restoreTun
	prior *srv6.SteerTable
}

func refusalFixture(t *testing.T, set func(kernel.Table, []schema.Prefix, []netip.Prefix) (<-chan error, error)) *refusalCase {
	t.Helper()
	old := reloadTableFinalConfig("none", false)
	accepted, err := prepareExit(old, &exitchoice.Choice{Kind: "path", Name: "west"}, nil, 7)
	if err != nil {
		t.Fatal(err)
	}
	if accepted.resolution.State != "path" || accepted.resolution.Name != "west" || accepted.table == nil || accepted.table.ExitChange() != 7 {
		t.Fatal("expected the west exit table with change 7")
	}

	c, dev := restoreClient(t, accepted.steering, 1430)
	c.events = events.New()
	t.Cleanup(c.events.Close)
	oldView := &servingState{cfg: old}
	c.serving.Store(oldView)
	c.SetReconciler(Reconciler{Table: set})

	c.reloadMu.Lock()
	c.requested = accepted
	c.exitChange = 9
	c.replaced = make(chan struct{})
	c.tunBudget = 1410
	c.reloadMu.Unlock()

	run := &reloadRun{
		path:    "node.json",
		asked:   time.Now().UTC(),
		oldView: oldView,
		cfg:     reloadTableFinalConfig("", false),
		result: TrustResult{
			Applies: true,
			Events:  []TrustEvent{{Kind: "trust.accepted"}},
		},
		tun: tunPlan{
			from:     1410,
			to:       1360,
			final:    1360,
			tables:   true,
			steering: restorePath(t, 3),
		},
		retabled: true,
		judged:   true,
		wait:     context.Background(),
	}
	return &refusalCase{c: c, run: run, dev: dev, prior: accepted.steering}
}
