// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"fmt"
	"log/slog"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/logtest"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestWarnStartDirectEgress(t *testing.T) {
	forwarding := hostForwarding
	t.Cleanup(func() { hostForwarding = forwarding })
	hostForwarding = func() (*bool, *bool) { return nil, nil }

	// a node with no exit chosen is idle and has nothing to mend, so its line warns of nothing
	const idle = `no exit is chosen, host traffic leaves by its uplink, what it sends from an overlay address can leave by the exit the mesh selects, and fallback holds nothing until an exit is chosen (run ranet3 exit use or set default to choose one)`
	opts := &slog.HandlerOptions{ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
		if a.Key == slog.TimeKey {
			return slog.Attr{}
		}
		return a
	}}
	check := func(t *testing.T, cfg *config.Config, requested exitSelection, record exitRecord, want []string) {
		t.Helper()
		var written syncBuffer
		logtest.SetDefault(t, slog.New(slog.NewTextHandler(&written, opts)))
		warnStart(cfg, requested, record, events.New())
		lines := written.lines("level=")
		if len(lines) != len(want) {
			t.Fatalf("startup wrote %d log records, want %d", len(lines), len(want))
		}
		counts := make(map[string]int)
		for _, line := range lines {
			counts[line]++
		}
		for _, line := range want {
			if n := counts[line]; n != 1 {
				t.Errorf("startup logged %q %d times, want once", line, n)
			}
		}
	}

	none, uplink, automatic, east := "none", "uplink", "auto", "east"
	paths := map[string][]schema.Addr{"east": {{Addr: prepareExitMatrixAddr(2)}}}
	noTable := prepareExitMatrixConfig(nil)
	noTable.Cap.Table = nil
	direct := []string{fmt.Sprintf("level=INFO msg=%q", idle)}
	// no command changes the exit there, so the line names none
	const sourcedIdle = `no exit is chosen, host traffic leaves by its uplink, what it sends from an overlay address can leave by the exit the mesh selects, and fallback holds nothing until an exit is chosen (set default to choose one)`
	underSourced := func(exit *exitchoice.File) *config.Config {
		cfg := prepareExitMatrixConfig(exit)
		table := *cfg.Cap.Table
		table.Sourced = &kernel.Sourced{}
		cfg.Cap.Table = &table
		return cfg
	}
	// a written uplink holds nothing behind a choice either
	const uplinkIdle = `no exit is chosen, host traffic leaves by its uplink, and what it sends from an overlay address can leave by the exit the mesh selects (run ranet3 exit use or set default to choose one)`
	for _, test := range []struct {
		name string
		cfg  *config.Config
		want []string
	}{
		{"no table", noTable, nil},
		{"plain table", prepareExitMatrixConfig(nil), nil},
		{"omitted fallback", prepareExitMatrixConfig(&exitchoice.File{}), direct},
		{"paths alone", prepareExitMatrixConfig(&exitchoice.File{Paths: paths}), direct},
		{"a sourced key", underSourced(&exitchoice.File{Paths: paths}), []string{fmt.Sprintf("level=INFO msg=%q", sourcedIdle)}},
		{"explicit uplink", prepareExitMatrixConfig(&exitchoice.File{Fallback: &uplink}), []string{fmt.Sprintf("level=INFO msg=%q", uplinkIdle)}},
		{"active auto", prepareExitMatrixConfig(&exitchoice.File{Default: &automatic}), nil},
		{"active name", prepareExitMatrixConfig(&exitchoice.File{Paths: paths, Default: &east, Fallback: &none}), nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			requested, record, err := prepareStartup(test.cfg, "")
			if err != nil {
				t.Fatal(err)
			}
			check(t, test.cfg, requested, record, test.want)
		})
	}

	clear := exitRecord{saved: &exitchoice.Choice{Kind: "clear"}}
	unreadable := exitRecord{readErr: errors.New("the disk failed")}
	missing := exitRecord{saved: &exitchoice.Choice{Kind: "path", Name: "retired"}}
	const readError = `level=ERROR msg="cannot read exit choice" err="the disk failed"`
	const heldUnreadable = `level=WARN msg="exit choice held" reason="unreadable choice"`
	const heldMissing = `level=WARN msg="exit choice held" reason="path no longer defined"`
	// the file asks for an exit the node does not take
	const outranked = `level=INFO msg="the choice saved by ranet3 exit clear outranks cap.exit default, host traffic leaves by its uplink, what it sends from an overlay address can leave by the exit the mesh selects, and fallback holds nothing until an exit is chosen (run ranet3 exit use default to follow the file)" default=auto`
	// no command follows the file under a sourced key
	const sourcedOutranked = `level=INFO msg="the choice saved by ranet3 exit clear outranks cap.exit default, host traffic leaves by its uplink, what it sends from an overlay address can leave by the exit the mesh selects, and fallback holds nothing until an exit is chosen (to follow the file take cap.exit out of the file and run ranet3 reload, which ends that choice and lets this host's traffic leave by its own uplink, then write the block with the default to take and run it again)" default=auto`
	for _, test := range []struct {
		name   string
		cfg    *config.Config
		record exitRecord
		state  string
		want   []string
	}{
		{"saved clear without a default", prepareExitMatrixConfig(&exitchoice.File{}), clear, "none", nil},
		{"saved clear with a default", prepareExitMatrixConfig(&exitchoice.File{Default: &automatic}), clear, "none", []string{outranked}},
		{"saved clear with a default under a sourced key", underSourced(&exitchoice.File{Default: &automatic}), clear, "none", []string{sourcedOutranked}},
		{"held without a default", prepareExitMatrixConfig(&exitchoice.File{}), unreadable, "held", []string{readError, heldUnreadable}},
		{"unreadable with a default", prepareExitMatrixConfig(&exitchoice.File{Default: &automatic}), unreadable, "held", []string{readError, heldUnreadable}},
		{"unreadable off", prepareExitMatrixConfig(nil), unreadable, "off", []string{readError}},
		{"unreadable without a table", noTable, unreadable, "off", []string{readError}},
		{"missing name", prepareExitMatrixConfig(&exitchoice.File{}), missing, "held", []string{heldMissing}},
	} {
		t.Run(test.name, func(t *testing.T) {
			requested, err := prepareExit(test.cfg, test.record.saved, test.record.readErr, initialExitChange(test.cfg))
			if err != nil {
				t.Fatal("could not prepare exit choice")
			}
			if requested.resolution.State != test.state {
				t.Fatalf("expected exit state %q", test.state)
			}
			check(t, test.cfg, requested, test.record, test.want)
		})
	}
}

func TestWarnSkippedClearsPeers(t *testing.T) {
	const reason = "peer skipped at startup"
	var written syncBuffer
	logtest.SetDefault(t, slog.New(slog.NewTextHandler(&written, nil)))
	result := TrustResult{skippedPeers: []error{errors.New(reason)}}
	warnSkipped(&result)
	if result.skippedPeers != nil {
		t.Fatal("startup retained skipped peers")
	}
	warnSkipped(&result)
	if n := written.count(reason); n != 1 {
		t.Fatalf("startup reported the skipped peer %d times, want once", n)
	}
}
