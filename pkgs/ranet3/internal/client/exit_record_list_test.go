// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/logtest"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

func TestStartRecordList(t *testing.T) {
	forwarding := hostForwarding
	t.Cleanup(func() { hostForwarding = forwarding })
	hostForwarding = func() (*bool, *bool) { return nil, nil }

	first, last := prepareExitMatrixAddr(4), prepareExitMatrixAddr(2)
	list := exitchoice.Choice{Kind: "list", SIDs: []netip.Addr{first, last}}
	mode := &kernel.ExitMode{Fallback: kernel.FallbackUplink}
	ordered := prepareExitMatrixWant{
		resolution: exitchoice.Resolution{State: "list", SIDs: list.SIDs},
		mode:       mode, source: prepareExitMatrixAddr(9), overhead: srv6.Overhead(2),
	}
	moved := ordered
	moved.source = prepareExitMatrixAddr(6)
	held := prepareExitMatrixWant{
		resolution: exitchoice.Resolution{State: "held", Reason: "path no longer valid"},
		mode:       mode, decline: true, refuse: true,
	}
	lost := held
	lost.resolution.Reason = "path no longer defined"

	for _, test := range []struct {
		name   string
		saved  exitchoice.Choice
		change func(*config.Config)
		want   prepareExitMatrixWant
	}{
		{"ordered list", list, nil, ordered},
		{"new outer source", list, func(cfg *config.Config) {
			cfg.Cap.Table.Addresses[0].Prefix = netip.PrefixFrom(moved.source, 128)
		}, moved},
		{"new local segment", list, func(cfg *config.Config) {
			cfg.Cap.Segment = &srv6.Segments{Local: []srv6.Segment{{SID: schema.Addr{Addr: first}, Behavior: srv6.BehaviorEnd}}}
		}, held},
		{"smaller link MTU", list, func(cfg *config.Config) {
			cfg.Link.MTU = uint16(srv6.MinimumIPv6MTU + srv6.Overhead(1))
		}, held},
		{"lost name", exitchoice.Choice{Kind: "path", Name: "west"}, func(cfg *config.Config) {
			delete(cfg.Cap.Exit.Paths, "west")
		}, lost},
	} {
		t.Run(test.name, func(t *testing.T) {
			east, fallback := "east", "uplink"
			cfg := prepareExitMatrixConfig(&exitchoice.File{
				Default:  &east,
				Fallback: &fallback,
				Paths: map[string][]schema.Addr{
					"east": {{Addr: prepareExitMatrixAddr(3)}},
					"west": {{Addr: prepareExitMatrixAddr(5)}},
				},
			})
			if err := cfg.CheckExitRequest(cfg.Cap.Exit, test.saved, false); err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			at := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
			if ok, err := exitchoice.Save(dir, test.saved, at); err != nil || !ok {
				t.Fatalf("Save returned %t, %v", ok, err)
			}
			path := filepath.Join(dir, "exit")
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if test.change != nil {
				test.change(cfg)
			}

			want := test.want
			table := cfg.WrittenTable().WithExit(want.mode, want.source, want.resolution.SIDs, want.decline, 1)
			requested, record, err := prepareStartup(cfg, dir)
			if err != nil {
				t.Fatal(err)
			}
			if record.dir != dir || record.readErr != nil || record.outcome != "" ||
				!record.at.Equal(at) || !reflect.DeepEqual(record.saved, &test.saved) {
				t.Fatalf("startup record = %+v, saved = %+v", record, record.saved)
			}
			if !reflect.DeepEqual(requested.resolution, want.resolution) {
				t.Fatalf("resolution = %+v, want %+v", requested.resolution, want.resolution)
			}
			if requested.table == nil || !reflect.DeepEqual(requested.table.Mode(), want.mode) {
				t.Fatalf("requested table = %+v, want mode %+v", requested.table, want.mode)
			}
			startRecordListMTU(t, cfg, requested, want.overhead)
			startRecordListLog(t, cfg, requested, record, want.resolution.Reason)
			// The request must keep packet order even after the other copies change.
			startRecordListPaths(t, requested, record, want)
			if !reflect.DeepEqual(requested.table, &table) {
				t.Fatalf("requested table = %+v, want %+v", requested.table, &table)
			}

			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(after, before) {
				t.Fatalf("exit record bytes changed or could not be read, err = %v", err)
			}
			saved, stamp, err := exitchoice.Load(dir)
			if err != nil || !stamp.Equal(at) || !reflect.DeepEqual(saved, &test.saved) {
				t.Fatalf("Load returned %+v, %v, %v", saved, stamp, err)
			}
		})
	}
}

func startRecordListPaths(t *testing.T, requested exitSelection, record exitRecord, want prepareExitMatrixWant) {
	t.Helper()
	if got := requested.steering.RefusesDefault(); got != want.refuse {
		t.Errorf("default refusal = %t, want %t", got, want.refuse)
	}
	policy := requested.steering.Default()
	if want.refuse {
		if policy != nil {
			t.Fatalf("held choice installed a default %v", policy)
		}
		return
	}
	sids := want.resolution.SIDs
	if policy == nil || policy.Source != want.source || !slices.Equal(policy.Path, sids) {
		t.Fatalf("steering default = %+v, want %v via %v", policy, want.source, sids)
	}
	record.saved.SIDs[0] = netip.Addr{}
	if !slices.Equal(requested.resolution.SIDs, sids) || !slices.Equal(policy.Path, sids) {
		t.Fatal("changing the saved list changed the selection")
	}
	requested.resolution.SIDs[1] = netip.Addr{}
	if record.saved.SIDs[1] != sids[1] || !slices.Equal(policy.Path, sids) {
		t.Fatal("changing the resolution changed the saved list or steering")
	}
	slices.Reverse(policy.Path)
}

func startRecordListMTU(t *testing.T, cfg *config.Config, requested exitSelection, overhead int) {
	t.Helper()
	written, err := prepareExit(cfg, nil, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	link := cfg.Link.SessionMTU()
	fromFile, err := steeredMTU(link, written.steering)
	if err != nil || fromFile != link-srv6.Overhead(1) {
		t.Fatalf("written MTU = %d, %v, want %d", fromFile, err, link-srv6.Overhead(1))
	}
	selected, err := steeredMTU(link, requested.steering)
	if err != nil || selected != link-overhead || selected == fromFile {
		t.Fatalf("selected MTU = %d, %v, want %d, written MTU = %d", selected, err, link-overhead, fromFile)
	}
}

func startRecordListLog(t *testing.T, cfg *config.Config, requested exitSelection, record exitRecord, reason string) {
	t.Helper()
	var written syncBuffer
	opts := &slog.HandlerOptions{ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
		if a.Key == slog.TimeKey {
			return slog.Attr{}
		}
		return a
	}}
	logtest.SetDefault(t, slog.New(slog.NewTextHandler(&written, opts)))
	warnStart(cfg, requested, record, events.New())
	var want []string
	if reason != "" {
		want = []string{fmt.Sprintf(`level=WARN msg="exit choice held" reason=%q`, reason)}
	}
	if got := written.lines("level="); !slices.Equal(got, want) {
		t.Errorf("startup log = %q, want %q", got, want)
	}
}
