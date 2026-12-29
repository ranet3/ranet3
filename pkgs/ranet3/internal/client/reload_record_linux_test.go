// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package client

import (
	"errors"
	"net/netip"
	"os"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

// The status keeps the record of an earlier reload past one that is refused before the reconciler has its table. A reload whose table the
// reconciler has, and one that is applied without a table, ends it.
func TestReloadEndsAnEarlierRecordOnlyAsItGoesIn(t *testing.T) {
	refused := errors.New("refused at once")
	mtu := func(next *config.Config) { next.Link.MTU = uint16(next.Link.SessionMTU() - 40) }
	for _, tc := range []struct {
		name   string
		change func(*config.Config)
		setup  func(*testing.T, *publishCase)
		fails  bool
		kept   bool
	}{
		{"a file that does not parse", nil, nil, true, true},
		{"a change that needs a restart", func(next *config.Config) { next.Link.Port++ }, nil, true, true},
		{"a table refused at once", publishTable, func(_ *testing.T, p *publishCase) {
			adapter := p.c.reconcilerNow()
			adapter.Table = func(kernel.Table, []schema.Prefix, []netip.Prefix) (<-chan error, error) { return nil, refused }
			p.c.SetReconciler(adapter)
		}, true, true},
		{"a tun that refuses the mtu", mtu, func(_ *testing.T, p *publishCase) {
			p.dev.set = func(int) error { return refused }
		}, true, true},
		{"a table refused in its pass", publishTable, func(_ *testing.T, p *publishCase) {
			answer := make(chan error, 1)
			answer <- refused
			p.leaf.answers = append(make([]chan error, len(p.leaf.tables)), answer)
		}, true, false},
		{"a table that goes in", publishTable, nil, false, false},
		{"a smaller mtu that goes in", mtu, nil, false, false},
		{"the same file", func(*config.Config) {}, nil, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := publishOf(t, nil)
			p.settle(p.stamp(), aheadOff)
			p.publish()
			row := &control.ReloadStatus{Path: "earlier", Since: time.Unix(5, 0), At: time.Unix(6, 0), State: control.ReloadRefused, Error: "earlier"}
			p.c.lateReload.Store(row)
			if tc.setup != nil {
				tc.setup(t, p)
			}
			next := *p.c.config()
			if tc.change == nil {
				if err := os.WriteFile(p.path, []byte("link: ["), 0o600); err != nil {
					t.Fatal(err)
				}
			} else {
				tc.change(&next)
				writeConfig(t, p.path, &next)
			}
			if err := p.c.ReloadFrom(p.path); (err != nil) != tc.fails {
				t.Fatalf("the reload ended with %v, want a refusal %t", err, tc.fails)
			}
			if kept := p.c.lateReload.Load(); (kept == row) != tc.kept || kept != row && kept != nil {
				t.Errorf("the status keeps %+v, want the earlier record %t", kept, tc.kept)
			}
		})
	}
}
