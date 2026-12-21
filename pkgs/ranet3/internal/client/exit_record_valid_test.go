// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

func TestStartRecordValid(t *testing.T) {
	a, b, c := prepareExitMatrixAddr(2), prepareExitMatrixAddr(3), prepareExitMatrixAddr(4)
	east, fallback := "east", "uplink"
	file := &exitchoice.File{
		Paths: map[string][]schema.Addr{
			"east": {{Addr: a}},
			"west": {{Addr: c}, {Addr: b}},
		},
		Default:  &east,
		Fallback: &fallback,
	}
	sourced := &kernel.Sourced{
		To: []schema.Prefix{{Prefix: netip.PrefixFrom(prepareExitMatrixAddr(8), 128)}},
	}
	clearChoice := &exitchoice.Choice{Kind: "clear"}
	named := &exitchoice.Choice{Kind: "path", Name: "west"}
	auto := &exitchoice.Choice{Kind: "auto"}

	source := prepareExitMatrixAddr(9)
	mode := &kernel.ExitMode{Fallback: kernel.FallbackUplink}
	none := prepareExitMatrixWant{resolution: exitchoice.Resolution{State: "none"}, decline: true, refuse: true}
	automatic := prepareExitMatrixWant{resolution: exitchoice.Resolution{State: "auto"}, mode: mode}
	written := prepareExitMatrixWant{
		resolution: exitchoice.Resolution{State: "path", Name: "east", SIDs: []netip.Addr{a}},
		mode:       mode, source: source, overhead: srv6.Overhead(1),
	}
	chosen := prepareExitMatrixWant{
		resolution: exitchoice.Resolution{State: "path", Name: "west", SIDs: []netip.Addr{c, b}},
		mode:       mode, source: source, overhead: srv6.Overhead(2),
	}

	for _, test := range []struct {
		name    string
		file    *exitchoice.File
		saved   *exitchoice.Choice
		sourced *kernel.Sourced
		want    prepareExitMatrixWant
	}{
		{"missing with default", file, nil, nil, written},
		{"missing without default", &exitchoice.File{}, nil, nil, none},
		{"clear with default", file, clearChoice, nil, none},
		{"clear without default", &exitchoice.File{}, clearChoice, nil, none},
		{"saved name", file, named, nil, chosen},
		{"saved name with sourced table", file, named, sourced, chosen},
		{"saved auto", file, auto, nil, automatic},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := prepareExitMatrixConfig(test.file)
			cfg.Cap.Table.Sourced = test.sourced
			want := test.want
			table := cfg.WrittenTable().WithExit(want.mode, want.source, want.resolution.SIDs, want.decline, 1)
			largest := cfg.Link.SessionMTU()

			got := startRecordValidPrepare(t, cfg, test.saved)
			if !reflect.DeepEqual(got.resolution, want.resolution) {
				t.Errorf("resolution = %+v, want %+v", got.resolution, want.resolution)
			}
			if got.table == nil {
				t.Fatal("missing startup table")
			}
			if mode := got.table.Mode(); !reflect.DeepEqual(mode, want.mode) {
				t.Errorf("exit mode = %+v, want %+v", mode, want.mode)
			}
			if !reflect.DeepEqual(*got.table, table) {
				t.Errorf("startup table = %+v, want %+v", *got.table, table)
			}
			if refuse := got.steering.RefusesDefault(); refuse != want.refuse {
				t.Errorf("default refusal = %t, want %t", refuse, want.refuse)
			}
			path := got.steering.Default()
			if len(want.resolution.SIDs) == 0 {
				if path != nil {
					t.Errorf("unexpected default path %+v", path)
				}
			} else if path == nil || path.Source != want.source || !slices.Equal(path.Path, want.resolution.SIDs) {
				t.Errorf("default path = %+v, want %v via %v", path, want.source, want.resolution.SIDs)
			}
			if mtu, err := steeredMTU(largest, got.steering); err != nil || mtu != largest-want.overhead {
				t.Errorf("steered MTU = %d, %v, want %d", mtu, err, largest-want.overhead)
			}
		})
	}
}

func startRecordValidPrepare(t *testing.T, cfg *config.Config, saved *exitchoice.Choice) exitSelection {
	t.Helper()
	dir := t.TempDir()
	var at time.Time
	var before os.FileInfo
	var raw []byte
	if saved != nil {
		at = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
		if ok, err := exitchoice.Save(dir, *saved, at); !ok || err != nil {
			t.Fatalf("Save = %t, %v", ok, err)
		}
		before, raw = startRecordValidFile(t, dir)
	}

	selected, record, err := prepareStartup(cfg, dir)
	if err != nil {
		t.Fatal(err)
	}
	if record.dir != dir || record.readErr != nil || record.outcome != "" {
		t.Errorf("unexpected startup record %+v", record)
	}
	if !reflect.DeepEqual(record.saved, saved) || !record.at.Equal(at) {
		t.Errorf("startup choice = %+v at %v, want %+v at %v", record.saved, record.at, saved, at)
	}
	disk, stamp, err := exitchoice.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(disk, saved) || !stamp.Equal(at) {
		t.Errorf("disk choice = %+v at %v, want %+v at %v", disk, stamp, saved, at)
	}
	if saved != nil {
		after, data := startRecordValidFile(t, dir)
		if !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) || !bytes.Equal(raw, data) {
			t.Error("startup changed the exit record")
		}
	}
	return selected
}

func startRecordValidFile(t *testing.T, dir string) (os.FileInfo, []byte) {
	t.Helper()
	path := filepath.Join(dir, "exit")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return info, raw
}
