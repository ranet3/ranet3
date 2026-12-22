// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"net/netip"
	"reflect"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/babel"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

func handbackPair(t *testing.T, state string, sourced bool) (c *Client, run *reloadRun, check func()) {
	t.Helper()
	const accepted, issued = 7, 11
	prefix := func(s string) schema.Prefix {
		return schema.Prefix{Prefix: netip.MustParsePrefix(s)}
	}
	build := func() (*config.Config, *config.Config, exitRecord, exitSelection) {
		t.Helper()
		file := &exitchoice.File{Paths: map[string][]schema.Addr{
			"east": {{Addr: prepareExitMatrixAddr(2)}},
			"west": {{Addr: prepareExitMatrixAddr(5)}, {Addr: prepareExitMatrixAddr(3)}},
		}}
		record := exitRecord{dir: "choices"}
		switch state {
		case "path", "held":
			file.Default = new("east")
			file.Fallback = new("none")
			record.saved = &exitchoice.Choice{Kind: "path", Name: "west"}
			if state == "held" {
				record.saved.Name = "gone"
			}
		case "none":
		case "off":
			file = nil
		case "auto":
			file.Default = new("auto")
		default:
			t.Fatalf("unknown handback state %q", state)
		}

		old := prepareExitMatrixConfig(file)
		old.Overlay = []schema.Prefix{prefix("2001:db8:2::/64"), prefix("2001:db8::/64")}
		old.Cap.Route = &babel.Routes{Announce: []schema.Announce{
			{Prefix: prefix("2001:db8:2::8/128")},
			{Prefix: prefix("2001:db8::4/128")},
		}}
		if sourced {
			old.Cap.Table.Sourced = &kernel.Sourced{To: []schema.Prefix{prefix("2001:db8:3::/64")}}
		}

		next := prepareExitMatrixConfig(nil)
		next.Overlay = []schema.Prefix{prefix("2001:db8:1::/64")}
		next.Cap.Route = &babel.Routes{Announce: []schema.Announce{
			{Prefix: prefix("2001:db8:1::6/128")},
		}}
		next.Cap.Table.Proto = 100
		next.Cap.Table.Addresses = []schema.Prefix{prefix("2001:db8:1::6/128")}

		selected, err := prepareExit(old, record.saved, record.readErr, accepted)
		if err != nil {
			t.Fatal(err)
		}
		if selected.resolution.State != state ||
			state == "path" && selected.resolution.Name != "west" ||
			state == "held" && selected.resolution.Reason != "path no longer defined" {
			t.Fatalf("handback for %q resolved to %+v", state, selected.resolution)
		}
		if selected.table == nil || selected.table.ExitChange() != accepted || (selected.table.Sourced != nil) != sourced {
			t.Fatalf("unexpected handback table for %q with sourced=%t", state, sourced)
		}
		return old, next, record, selected
	}

	old, next, record, selected := build()
	replaced := make(chan struct{})
	c = &Client{requested: selected, record: record, exitChange: issued, replaced: replaced}
	run = &reloadRun{oldView: &servingState{cfg: old}, cfg: next, wait: context.Background()}

	wantOld, wantNext, wantRecord, wantSelected := build()
	check = func() {
		t.Helper()
		if run.oldView == nil || run.oldView.cfg != old || !reflect.DeepEqual(old, wantOld) {
			t.Error("retableBack changed the served configuration")
		}
		if run.cfg != next || !reflect.DeepEqual(next, wantNext) {
			t.Error("retableBack changed the proposed configuration")
		}
		if !reflect.DeepEqual(c.requested, wantSelected) {
			t.Error("retableBack changed the requested exit")
		}
		if !reflect.DeepEqual(c.record, wantRecord) {
			t.Error("retableBack changed the exit record")
		}
		if c.exitChange != issued {
			t.Errorf("issued exit change = %d, want %d", c.exitChange, issued)
		}
		if c.replaced != replaced {
			t.Error("retableBack changed the replacement channel")
		}
		select {
		case <-replaced:
			t.Error("retableBack signaled replacement")
		default:
		}
	}
	return c, run, check
}
