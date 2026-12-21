// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

func previewErrorsConfig(hops ...byte) *config.Config {
	path := make([]schema.Addr, len(hops))
	for i, hop := range hops {
		path[i].Addr = prepareExitMatrixAddr(hop)
	}
	return prepareExitMatrixConfig(&exitchoice.File{
		Paths:   map[string][]schema.Addr{"east": path},
		Default: new("east"),
	})
}

func previewErrorsClient(t *testing.T, cfg *config.Config, accepted, issued uint64, adapter bool) *Client {
	t.Helper()
	saved := exitchoice.Choice{Kind: "path", Name: "east"}
	record := exitRecord{dir: "unused", saved: new(saved), at: time.Unix(1, 0).UTC()}
	if cfg.Cap.Exit == nil {
		record.readErr = errors.New("unreadable choice")
		record.outcome = "not removed"
	}
	requested, err := prepareExit(cfg, record.saved, record.readErr, accepted)
	if err != nil {
		t.Fatal(err)
	}
	replaced := make(chan struct{})
	c := &Client{requested: requested, record: record, exitChange: issued, replaced: replaced}
	c.Mesh = netstack.NewRoutesOnly()
	c.Mesh.SetSteering(requested.steering)
	r := Reconciler{
		Reports: func() (kernel.ExitReport, uint64, <-chan struct{}, <-chan struct{}) {
			t.Error("unexpected report read")
			var report kernel.ExitReport
			return report, 0, nil, nil
		},
		Reserve: func() (func(), <-chan struct{}, error) {
			t.Error("unexpected reservation")
			return func() {}, nil, nil
		},
		PrepareFinal: func(kernel.Table, []schema.Prefix, []netip.Prefix) (func() (<-chan error, error), error) {
			t.Error("unexpected final table preparation")
			return nil, nil
		},
	}
	if adapter {
		r.Table = func(kernel.Table, []schema.Prefix, []netip.Prefix) (<-chan error, error) {
			t.Error("unexpected table offer")
			return nil, nil
		}
	}
	c.SetReconciler(r)
	c.reloadMu.Lock()
	requested.resolution.SIDs = slices.Clone(requested.resolution.SIDs)
	t.Cleanup(func() {
		defer c.reloadMu.Unlock()
		if c.record != record || !reflect.DeepEqual(*record.saved, saved) {
			t.Error("saved exit record changed")
		}
		if c.exitChange != issued {
			t.Errorf("exit counter = %d, want %d", c.exitChange, issued)
		}
		if c.requested.table != requested.table || c.requested.steering != requested.steering ||
			!reflect.DeepEqual(c.requested, requested) {
			t.Error("requested exit changed")
		}
		if requested.table != nil && requested.table.ExitChange() != accepted {
			t.Error("accepted exit change was overwritten")
		}
		if c.Mesh.Steering() != requested.steering {
			t.Error("installed steering changed")
		}
		if c.replaced != replaced {
			t.Error("replacement signal changed")
		}
		select {
		case <-replaced:
			t.Error("replacement signal closed")
		default:
		}
	})
	return c
}

func previewErrorsRefused(t *testing.T, selected exitSelection, tun tunPlan, err error, want string) {
	t.Helper()
	if err == nil || err.Error() != want {
		t.Errorf("preview error = %v, want %q", err, want)
	}
	if !reflect.DeepEqual(selected, exitSelection{}) || tun != (tunPlan{}) {
		t.Errorf("refused preview returned selection %+v and tun %+v", selected, tun)
	}
}

func previewErrorsLater(t *testing.T, c *Client, old, next *config.Config, selected exitSelection, want string) {
	t.Helper()
	got, err := c.planReloadTable(old, next, selected, false)
	if err == nil || err.Error() != want {
		t.Errorf("table error = %v, want %q", err, want)
	}
	if !reflect.DeepEqual(got, reloadTable{}) {
		t.Errorf("refused table change returned %+v", got)
	}
	if selected.table != nil && selected.table.ExitChange() != 0 {
		t.Error("candidate table was stamped")
	}
}

func TestPreviewErrorsTablePresence(t *testing.T) {
	const want = "client: inconsistent cap.table presence on reload"
	file := func(table bool) *config.Config {
		cfg := prepareExitMatrixConfig(nil)
		if !table {
			cfg.Cap.Table = nil
		}
		return cfg
	}
	for _, tc := range []struct {
		name                           string
		old, requested, next, selected bool
		accepted                       uint64
	}{
		{"missing request", true, false, false, false, 0},
		{"unexpected request before startup identity", false, true, true, true, 0},
		{"added table", false, false, true, true, 0},
		{"removed table", true, true, false, false, 4},
		{"missing selection", false, false, true, false, 0},
		{"unexpected selection", true, true, false, true, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old, next := file(tc.old), file(tc.next)
			c := previewErrorsClient(t, file(tc.requested), tc.accepted, 7, true)
			if tc.selected == tc.next {
				selected, tun, err := c.previewReload(old, next, old.Link.SessionMTU(), false, false, false)
				previewErrorsRefused(t, selected, tun, err, want)
			}
			selected, err := prepareExit(file(tc.selected), nil, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			previewErrorsLater(t, c, old, next, selected, want)
		})
	}
}

func TestPreviewErrorsMissingStartup(t *testing.T) {
	const want = "client: missing startup exit change"
	for _, tc := range []struct {
		name    string
		next    *config.Config
		adapter bool
	}{
		{"equal files", previewErrorsConfig(2), true},
		{"equal files without callback", previewErrorsConfig(2), false},
		{"before adapter and device", previewErrorsConfig(2, 3), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := previewErrorsConfig(2)
			c := previewErrorsClient(t, old, 0, 7, tc.adapter)
			from := old.Link.SessionMTU() - srv6.Overhead(1)
			selected, tun, err := c.previewReload(old, tc.next, from, tc.adapter, false, false)
			previewErrorsRefused(t, selected, tun, err, want)
			candidate, err := prepareExit(tc.next, c.record.saved, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			previewErrorsLater(t, c, old, tc.next, candidate, want)
		})
	}
}

func TestPreviewErrorsPreparation(t *testing.T) {
	t.Run("fallback before table presence", func(t *testing.T) {
		old := prepareExitMatrixConfig(nil)
		old.Cap.Table = nil
		c := previewErrorsClient(t, old, 0, 0, false)
		next := prepareExitMatrixConfig(&exitchoice.File{Fallback: new("")})
		selected, tun, err := c.previewReload(old, next, old.Link.SessionMTU(), false, false, false)
		previewErrorsRefused(t, selected, tun, err, "cap.exit: fallback is empty")
		if !reflect.DeepEqual(next.Cap.Exit, &exitchoice.File{Fallback: new("")}) {
			t.Error("invalid fallback changed")
		}
	})
	for _, tc := range []struct {
		name     string
		accepted uint64
	}{
		{"unused path", 4},
		{"unused path before startup identity", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old, next := previewErrorsConfig(2), previewErrorsConfig(2)
			c := previewErrorsClient(t, old, tc.accepted, 7, true)
			next.Cap.Exit.Paths["unused"] = make([]schema.Addr, srv6.MaxSegments+1)
			from := old.Link.SessionMTU() - srv6.Overhead(1)
			selected, tun, err := c.previewReload(old, next, from, true, false, false)
			want := fmt.Sprintf("cap.exit.paths[%q]: srv6: %d segments is more than the %d this node will build",
				"unused", srv6.MaxSegments+1, srv6.MaxSegments)
			previewErrorsRefused(t, selected, tun, err, want)
			if !reflect.DeepEqual(next.Cap.Exit.Paths["unused"], make([]schema.Addr, srv6.MaxSegments+1)) {
				t.Error("invalid path changed")
			}
		})
	}
}

func TestPreviewErrorsAfterAdmission(t *testing.T) {
	const missing = "config: cap.exit changed and no reconciler is running to take it, restart to apply"
	for _, tc := range []struct {
		name    string
		adapter bool
		issued  uint64
		want    string
	}{
		{"missing table callback", false, 7, missing},
		{"missing callback before exhaustion", false, math.MaxUint64, missing},
		{"exhausted counter", true, math.MaxUint64, "client: exit change numbers exhausted"},
		{"uninitialized counter", true, 0, "client: missing startup exit change"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old, next := previewErrorsConfig(2), previewErrorsConfig(3)
			c := previewErrorsClient(t, old, 4, tc.issued, tc.adapter)
			from := old.Link.SessionMTU() - srv6.Overhead(1)
			selected, tun, err := c.previewReload(old, next, from, tc.adapter, false, false)
			if err != nil {
				t.Fatal(err)
			}
			want := exitchoice.Resolution{State: "path", Name: "east", SIDs: []netip.Addr{prepareExitMatrixAddr(3)}}
			if !reflect.DeepEqual(selected.resolution, want) || selected.table == nil || selected.table.ExitChange() != 0 {
				t.Fatalf("unexpected preview selection %+v", selected)
			}
			if tun.from != from || tun.to != from || tun.final != from {
				t.Errorf("unexpected preview sizes %+v", tun)
			}
			previewErrorsLater(t, c, old, next, selected, tc.want)
			if !reflect.DeepEqual(old.Cap.Exit, previewErrorsConfig(2).Cap.Exit) ||
				!reflect.DeepEqual(next.Cap.Exit, previewErrorsConfig(3).Cap.Exit) {
				t.Error("exit file changed")
			}
		})
	}
}

func TestPreviewErrorsDevice(t *testing.T) {
	for _, tc := range []struct {
		name      string
		old, next []byte
	}{
		{"shrink before publication", []byte{2}, []byte{2, 3}},
		{"grow after publication", []byte{2, 3}, []byte{2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old, next := previewErrorsConfig(tc.old...), previewErrorsConfig(tc.next...)
			c := previewErrorsClient(t, old, 4, 7, true)
			from := old.Link.SessionMTU() - srv6.Overhead(len(tc.old))
			final := next.Link.SessionMTU() - srv6.Overhead(len(tc.next))
			deviceErr := c.Mesh.CheckMTU()
			selected, tun, err := c.previewReload(old, next, from, true, false, false)
			if deviceErr != nil {
				want := fmt.Sprintf("config: tun mtu %d to %d: %v", from, final, deviceErr)
				previewErrorsRefused(t, selected, tun, err, want)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tun.from != from || tun.to != min(from, final) || tun.final != final {
				t.Errorf("unexpected preview sizes %+v", tun)
			}
		})
	}
}
