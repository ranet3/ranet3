// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"log/slog"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestExitRecoverCombinedFinal(t *testing.T) {
	final := errors.New("final table refused")
	reverse := errors.New("device return failed")
	offer := errors.New("previous table refused")
	var f *refusalCase
	offers := 0
	f = refusalFixture(t, func(table kernel.Table, _ []schema.Prefix, _ []netip.Prefix) (<-chan error, error) {
		offers++
		checkCombinedOffer(t, f, table)
		return nil, offer
	})
	c, run, dev := f.c, f.run, f.dev
	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()

	if err, back := c.moveDevice(run); err != nil || back != nil {
		t.Fatalf("device move failed with %v and recovery returned %v", err, back)
	}
	if dev.size != 1360 || c.Mesh.Steering() != run.tun.steering {
		t.Fatal("device did not take the proposed size and steering")
	}
	reads := dev.reads
	dev.set = func(int) error { return reverse }
	err := c.refuseFinal(run, final)
	// one read tells the size the device kept, from which it is asked again
	if offers != 1 || dev.reads != reads+1 || run.tunMTU != 0 {
		t.Fatalf("final refusal made %d offers and %d reads and reported MTU %d", offers, dev.reads-reads, run.tunMTU)
	}
	checkCombinedRefusal(t, f, "retable", err, final, reverse, offer)
}

func TestExitRecoverCombinedSetter(t *testing.T) {
	const afterOffer = 1390
	setter := errors.New("device write refused")
	reverse := errors.New("device recovery failed")
	offer := errors.New("previous table refused")
	var f *refusalCase
	offers := 0
	f = refusalFixture(t, func(table kernel.Table, _ []schema.Prefix, _ []netip.Prefix) (<-chan error, error) {
		offers++
		checkCombinedOffer(t, f, table)
		f.dev.size = afterOffer
		return nil, offer
	})
	c, run, dev := f.c, f.run, f.dev
	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()

	dev.set = func(mtu int) error {
		if mtu == 1360 {
			dev.size = mtu
			return setter
		}
		return reverse
	}
	cause, recovery := c.moveDevice(run)
	if !errors.Is(cause, setter) || !errors.Is(recovery, reverse) {
		t.Fatalf("device move returned %v and recovery returned %v", cause, recovery)
	}
	reads := dev.reads
	err := c.restorePolicy(run, "tun mtu", cause, recovery)
	if offers != 1 || dev.reads != reads+1 || run.tunMTU != afterOffer {
		t.Fatalf("setter refusal made %d offers and %d reads and reported MTU %d", offers, dev.reads-reads, run.tunMTU)
	}
	checkCombinedRefusal(t, f, "tun mtu", err, cause, recovery, offer)
}

func checkCombinedOffer(t *testing.T, f *refusalCase, table kernel.Table) {
	t.Helper()
	if table.ExitChange() != 7 || !reflect.DeepEqual(&table, f.c.requested.table) {
		t.Fatal("return offer lost the accepted table or its stamp")
	}
	if !slices.Equal(f.dev.writes, []int{1360, 1430}) || f.dev.size != 1360 {
		t.Fatalf("return offer saw writes %v and MTU %d, want [1360 1430] and 1360", f.dev.writes, f.dev.size)
	}
	if f.c.Mesh.Steering() != f.prior {
		t.Fatal("return offer preceded restoration of the prior steering")
	}
}

func checkCombinedRefusal(t *testing.T, f *refusalCase, stage string, err, cause, recovery, offer error) {
	t.Helper()
	for _, want := range []error{cause, recovery, offer} {
		if !errors.Is(err, want) {
			t.Errorf("refusal %v lost %v", err, want)
		}
	}
	if err == nil || !strings.HasPrefix(err.Error(), "config: reload failed and the old policy could not be restored: ") {
		t.Fatalf("unexpected restoration error %v", err)
	}

	c, run := f.c, f.run
	if !slices.Equal(f.dev.writes, []int{1360, 1430}) {
		t.Fatalf("device writes %v, want [1360 1430]", f.dev.writes)
	}
	if !c.tableApart || c.pending != nil || run.back != nil || c.stopBegun.Load() {
		t.Fatal("failed return offer should leave the table apart without a pending answer or stop")
	}
	row := c.lateReload.Load()
	if row == nil || row.State != control.ReloadRefused || row.Path != run.path || !row.Since.Equal(run.asked) || row.Error != err.Error() {
		t.Fatalf("unexpected refusal status %+v", row)
	}
	view := c.serving.Load()
	if view.cfg != run.oldView.cfg || c.requested.steering != f.prior || c.Mesh.Steering() != f.prior || c.exitChange != 9 {
		t.Fatal("refusal changed the served configuration, accepted exit or counter")
	}
	reason := "apply failed: " + stage
	result := view.result
	if run.stage != stage || result.Applies || result.Failure != reason {
		t.Fatalf("got stage %q, applies %t and failure %q, want %q", run.stage, result.Applies, result.Failure, reason)
	}
	if result.Refused == nil || result.Refused.Reason != reason {
		t.Fatalf("trust refusal %+v, want reason %q", result.Refused, reason)
	}
	if !run.result.Applies || run.result.Refused != nil || run.result.Failure != "" {
		t.Fatal("refusal changed the original trust result")
	}
	accepted := c.events.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "trust.accepted" }, 0)
	if len(accepted) != 0 {
		t.Fatal("refusal emitted trust.accepted")
	}
}
