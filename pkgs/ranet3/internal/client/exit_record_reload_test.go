// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"bytes"
	"errors"
	"log/slog"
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
	"ranet3.com/pkgs/ranet3/internal/logtest"
	"ranet3.com/pkgs/ranet3/schema"
)

const (
	reloadRecordKept    = "not removed"
	reloadRecordUnknown = "removed, durability unknown"
	reloadRecordMarker  = "private-record-bytes"
)

func reloadRecordActive() *config.Config {
	east := "east"
	return prepareExitMatrixConfig(&exitchoice.File{
		Paths: map[string][]schema.Addr{
			"east": {{Addr: prepareExitMatrixAddr(2)}},
			"west": {{Addr: prepareExitMatrixAddr(3)}},
		},
		Default: &east,
	})
}

func TestReloadRecordEdges(t *testing.T) {
	reloadRecordQuiet(t)
	off := func() *config.Config { return prepareExitMatrixConfig(nil) }
	empty := func() *config.Config { return prepareExitMatrixConfig(&exitchoice.File{}) }
	active := reloadRecordActive
	rerouted := func() *config.Config {
		cfg := active()
		cfg.Cap.Exit.Paths["west"][0].Addr = prepareExitMatrixAddr(4)
		return cfg
	}
	direct := func() *config.Config {
		cfg := rerouted()
		automatic, uplink := "auto", "uplink"
		cfg.Cap.Exit.Default = &automatic
		cfg.Cap.Exit.Fallback = &uplink
		return cfg
	}

	a, b, c := prepareExitMatrixAddr(2), prepareExitMatrixAddr(3), prepareExitMatrixAddr(4)
	named := &exitchoice.Choice{Kind: "path", Name: "west"}
	clear := &exitchoice.Choice{Kind: "clear"}
	list := &exitchoice.Choice{Kind: "list", SIDs: []netip.Addr{c, a}}
	east := exitchoice.Resolution{State: "path", Name: "east", SIDs: []netip.Addr{a}}
	west := exitchoice.Resolution{State: "path", Name: "west", SIDs: []netip.Addr{b}}
	changed := exitchoice.Resolution{State: "path", Name: "west", SIDs: []netip.Addr{c}}
	listed := exitchoice.Resolution{State: "list", SIDs: list.SIDs}
	held := exitchoice.Resolution{State: "held", Reason: "path no longer defined"}
	auto := exitchoice.Resolution{State: "auto"}
	none := exitchoice.Resolution{State: "none"}
	disabled := exitchoice.Resolution{State: "off"}
	const warning = "saved, durability unknown"

	for _, test := range []struct {
		name      string
		old, next func() *config.Config
		saved     *exitchoice.Choice
		prior     string
		want      exitchoice.Resolution
		outcome   string
	}{
		{"saved path changes", active, rerouted, named, warning, changed, ""},
		{"inactive path changes", active, rerouted, nil, "", east, ""},
		{"paths, default and policy change", active, direct, nil, "", auto, ""},
		{"clear overrides new default", active, direct, clear, "", none, ""},
		{"list survives policy change", active, direct, list, "", listed, ""},
		{"default disappears", active, empty, nil, "", none, ""},
		{"empty block holds name", active, empty, named, "", held, ""},
		{"held name returns", empty, active, named, "", west, ""},
		{"still empty", empty, empty, nil, "", none, ""},
		{"still off", off, off, nil, "", disabled, ""},
		{"still off with unrelated warning", off, off, named, warning, disabled, ""},
		{"add block", off, active, nil, "", east, ""},
		{"add empty block", off, empty, nil, "", none, ""},
		{"add block with unrelated warning", off, active, named, warning, west, ""},
		{"remove empty block", empty, off, nil, "", disabled, "ended"},
		{"remove without record", active, off, nil, "", disabled, "ended"},
		{"remove saved name", active, off, named, "", disabled, "ended"},
		{"remove saved list", active, off, list, warning, disabled, "ended"},
		{"remove with warning only", active, off, nil, warning, disabled, "ended"},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := reloadRecordSave(t, test.saved)
			r.outcome = test.prior
			reloadRecordEdge(t, r, test.old, test.next, test.want, test.outcome)
		})
	}

	t.Run("add default without reading disk", func(t *testing.T) {
		r := exitRecord{dir: reloadRecordSave(t, clear).dir}
		reloadRecordEdge(t, r, off, active, east, "")
	})
	t.Run("remove disk record without tuple", func(t *testing.T) {
		r := exitRecord{dir: reloadRecordSave(t, named).dir}
		reloadRecordEdge(t, r, active, off, disabled, "ended")
	})
	t.Run("no directory", func(t *testing.T) {
		reloadRecordEdge(t, exitRecord{}, active, off, disabled, "")
		reloadRecordEdge(t, exitRecord{outcome: warning}, empty, off, disabled, "")
		reloadRecordEdge(t, exitRecord{outcome: reloadRecordKept}, off, active, east, "")
		reloadRecordEdge(t, exitRecord{outcome: reloadRecordUnknown}, off, off, disabled, "")
	})
}

func reloadRecordEdge(t *testing.T, r exitRecord, old, next func() *config.Config, want exitchoice.Resolution, outcome string) {
	t.Helper()
	from, to := old(), next()
	check := func() {
		t.Helper()
		if !reflect.DeepEqual(from, old()) || !reflect.DeepEqual(to, next()) {
			t.Fatal("reload changed a configuration")
		}
	}
	reloadRecordBefore(t, &r, from, to, "")
	check()
	reloadRecordSelect(t, r, to, 2, want)
	end, finish := reloadRecordEnd(t, &r, outcome)
	got, err := r.afterFile(from, to, func(dir string) (bool, error) {
		check()
		return end(dir)
	})
	if got != outcome {
		t.Fatalf("afterFile = %q, want %q", got, outcome)
	}
	finish("afterFile", err)
	check()
}

func TestReloadRecordRemove(t *testing.T) {
	reloadRecordQuiet(t)
	a, b := prepareExitMatrixAddr(2), prepareExitMatrixAddr(3)
	c, d := prepareExitMatrixAddr(4), prepareExitMatrixAddr(5)
	automatic := "auto"
	on := prepareExitMatrixConfig(&exitchoice.File{
		Paths:   map[string][]schema.Addr{"west": {{Addr: d}, {Addr: b}}},
		Default: &automatic,
	})
	off := prepareExitMatrixConfig(nil)
	for _, test := range []struct {
		choice exitchoice.Choice
		want   exitchoice.Resolution
	}{
		{
			exitchoice.Choice{Kind: "path", Name: "west"},
			exitchoice.Resolution{State: "path", Name: "west", SIDs: []netip.Addr{d, b}},
		},
		{exitchoice.Choice{Kind: "clear"}, exitchoice.Resolution{State: "none"}},
		{
			exitchoice.Choice{Kind: "list", SIDs: []netip.Addr{c, a}},
			exitchoice.Resolution{State: "list", SIDs: []netip.Addr{c, a}},
		},
	} {
		for _, outcome := range []string{"ended", reloadRecordKept, reloadRecordUnknown} {
			t.Run(test.choice.Kind+"/"+outcome, func(t *testing.T) {
				r := reloadRecordSave(t, &test.choice)
				reloadRecordSelect(t, r, on, 1, test.want)
				reloadRecordBefore(t, &r, on, off, "")
				reloadRecordSelect(t, r, off, 2, exitchoice.Resolution{State: "off"})
				reloadRecordAfter(t, &r, on, off, outcome)
			})
		}
	}
}

func TestReloadRecordRetry(t *testing.T) {
	const kept, unknown = reloadRecordKept, reloadRecordUnknown
	list := &exitchoice.Choice{Kind: "list", SIDs: []netip.Addr{prepareExitMatrixAddr(4), prepareExitMatrixAddr(2)}}
	retry := func(t *testing.T, r exitRecord, failures ...string) {
		t.Helper()
		reloadRecordQuiet(t)
		old := prepareExitMatrixConfig(nil)
		for i, outcome := range append(failures, "ended", "") {
			next := prepareExitMatrixConfig(nil)
			reloadRecordBefore(t, &r, old, next, "")
			reloadRecordSelect(t, r, next, uint64(i+2), exitchoice.Resolution{State: "off"})
			reloadRecordAfter(t, &r, old, next, outcome)
			old = next
		}
	}
	t.Run("saved", func(t *testing.T) {
		r := reloadRecordSave(t, list)
		r.outcome = kept
		retry(t, r, kept, unknown, unknown, kept, unknown)
	})
	t.Run("unreadable", func(t *testing.T) {
		r := reloadRecordBroken(t)
		r.outcome = kept
		retry(t, r, kept)
	})
	t.Run("already absent", func(t *testing.T) {
		retry(t, exitRecord{dir: t.TempDir(), outcome: unknown}, unknown, kept, kept)
	})
	t.Run("failed startup end", func(t *testing.T) {
		r := reloadRecordStartOff(t, reloadRecordSave(t, list))
		retry(t, r, kept)
	})
}

func TestReloadRecordReopen(t *testing.T) {
	const kept, unknown = reloadRecordKept, reloadRecordUnknown
	active := reloadRecordActive()
	empty := prepareExitMatrixConfig(&exitchoice.File{})
	off := prepareExitMatrixConfig(nil)
	a, b := prepareExitMatrixAddr(2), prepareExitMatrixAddr(3)
	east := exitchoice.Resolution{State: "path", Name: "east", SIDs: []netip.Addr{a}}
	west := exitchoice.Resolution{State: "path", Name: "west", SIDs: []netip.Addr{b}}
	none := exitchoice.Resolution{State: "none"}
	disabled := exitchoice.Resolution{State: "off"}
	named := &exitchoice.Choice{Kind: "path", Name: "west"}
	clear := &exitchoice.Choice{Kind: "clear"}
	list := &exitchoice.Choice{Kind: "list", SIDs: []netip.Addr{prepareExitMatrixAddr(4), a}}
	listed := exitchoice.Resolution{State: "list", SIDs: list.SIDs}
	unreadable := exitchoice.Resolution{State: "held", Reason: "unreadable choice"}
	for _, test := range []struct {
		name         string
		choice       *exitchoice.Choice
		loaded       exitchoice.Resolution
		start, next  *config.Config
		first, retry string
	}{
		{"retained name", named, west, active, active, kept, kept},
		{"clear removed on return", clear, none, active, active, kept, unknown},
		{"list removed before empty block", list, listed, active, empty, unknown, unknown},
		{"absent throughout", nil, east, active, active, unknown, kept},
		{"unreadable at off startup", nil, unreadable, off, empty, kept, kept},
	} {
		t.Run(test.name, func(t *testing.T) {
			var disk, r exitRecord
			if test.start == off {
				disk = reloadRecordBroken(t)
				r = reloadRecordStartOff(t, disk)
			} else {
				disk = reloadRecordSave(t, test.choice)
				_, r = reloadRecordStart(t, active, disk, test.loaded)
			}
			reloadRecordQuiet(t)
			if test.start == active {
				reloadRecordBefore(t, &r, active, off, "")
				reloadRecordSelect(t, r, off, 2, disabled)
				reloadRecordAfter(t, &r, active, off, test.first)
			}

			loaded := test.loaded
			restart := func(outcome string) {
				t.Helper()
				if outcome == unknown || outcome == "ended" {
					disk, loaded = exitRecord{dir: disk.dir}, east
				}
				reloadRecordStart(t, active, disk, loaded)
			}
			restart(test.first)
			reloadRecordBefore(t, &r, off, prepareExitMatrixConfig(nil), "")
			restart("")
			reloadRecordBefore(t, &r, off, test.next, test.retry)
			restart(test.retry)
			reloadRecordSelect(t, r, off, 2, disabled)

			reloadRecordBefore(t, &r, off, test.next, "ended")
			restart("ended")
			if test.next == empty {
				reloadRecordSelect(t, r, empty, 2, none)
				// A later refusal can leave the off file applied after a successful end.
				reloadRecordBefore(t, &r, off, active, "")
			}
			reloadRecordSelect(t, r, active, 2, east)
			reloadRecordAfter(t, &r, off, active, "")
			restart("")
		})
	}
}

func TestReloadRecordNonregular(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "exit")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	r := startRecordEndLoad(t, dir, nil, time.Time{}, true)
	on, off := reloadRecordUnreadable(t, &r, reloadRecordKept)
	reloadRecordBefore(t, &r, off, on, reloadRecordKept)
	reloadRecordSelect(t, r, off, 1, exitchoice.Resolution{State: "off"})

	if info, err := os.Lstat(path); err != nil || !info.IsDir() {
		t.Fatal("lost the record directory")
	}
	if err := os.Rename(path, filepath.Join(dir, "aside")); err != nil {
		t.Fatal(err)
	}
	reloadRecordBefore(t, &r, off, on, "ended")
	reloadRecordSelect(t, r, on, 1, exitchoice.Resolution{State: "none"})
}

func TestReloadRecordMalformed(t *testing.T) {
	for _, outcome := range []string{"ended", reloadRecordKept} {
		t.Run(outcome, func(t *testing.T) {
			r := reloadRecordBroken(t)
			on, off := reloadRecordUnreadable(t, &r, outcome)
			if outcome == "ended" {
				reloadRecordBefore(t, &r, off, on, "")
				reloadRecordSelect(t, r, on, 1, exitchoice.Resolution{State: "none"})
			}
		})
	}
}

func reloadRecordUnreadable(t *testing.T, r *exitRecord, outcome string) (*config.Config, *config.Config) {
	t.Helper()
	reloadRecordQuiet(t)
	on := prepareExitMatrixConfig(&exitchoice.File{})
	off := prepareExitMatrixConfig(nil)
	reloadRecordSelect(t, *r, on, 1, exitchoice.Resolution{State: "held", Reason: "unreadable choice"})
	reloadRecordBefore(t, r, on, off, "")
	disabled := exitchoice.Resolution{State: "off"}
	reloadRecordSelect(t, *r, off, 1, disabled)
	reloadRecordAfter(t, r, on, off, outcome)
	reloadRecordSelect(t, *r, off, 1, disabled)
	return on, off
}

func reloadRecordSave(t *testing.T, choice *exitchoice.Choice) exitRecord {
	t.Helper()
	dir := t.TempDir()
	if choice == nil {
		return startRecordEndLoad(t, dir, nil, time.Time{}, false)
	}
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if ok, err := exitchoice.Save(dir, *choice, at); !ok || err != nil {
		t.Fatalf("Save = %t, %v", ok, err)
	}
	if err := os.Chtimes(filepath.Join(dir, "exit"), at, at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	return startRecordEndLoad(t, dir, choice, at, false)
}

func reloadRecordBroken(t *testing.T) exitRecord {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "exit")
	raw := []byte(reloadRecordMarker + "\n")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	r := startRecordEndLoad(t, dir, nil, time.Time{}, true)
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, raw) {
		t.Fatal("malformed record changed on load")
	}
	return r
}

func reloadRecordStart(t *testing.T, cfg *config.Config, want exitRecord, resolution exitchoice.Resolution) (exitSelection, exitRecord) {
	t.Helper()
	selected, r, err := prepareStartup(cfg, want.dir)
	if err != nil || !reflect.DeepEqual(r, want) || !reflect.DeepEqual(selected.resolution, resolution) {
		t.Fatalf("startup = %+v, %+v, %v, want %+v, %+v", r, selected.resolution, err, want, resolution)
	}
	return selected, r
}

func reloadRecordStartOff(t *testing.T, want exitRecord) exitRecord {
	t.Helper()
	selected, r := reloadRecordStart(t, prepareExitMatrixConfig(nil), want, exitchoice.Resolution{State: "off"})
	end, check := reloadRecordEnd(t, &r, reloadRecordKept)
	r.finishStart(selected, end)
	check("finishStart", nil)
	return r
}

func reloadRecordSelect(t *testing.T, r exitRecord, cfg *config.Config, change uint64, want exitchoice.Resolution) {
	t.Helper()
	check := reloadRecordSnapshot(t, &r)
	selected, err := prepareExit(cfg, r.saved, r.readErr, change)
	if err != nil || !reflect.DeepEqual(selected.resolution, want) {
		t.Fatalf("selection = %+v, %v, want %+v", selected.resolution, err, want)
	}
	check("")
	var mode *kernel.ExitMode
	switch want.State {
	case "held":
		mode = &kernel.ExitMode{Fallback: kernel.FallbackNone}
	case "none", "off":
	default:
		return
	}
	refuse := want.State != "off"
	table := cfg.Cap.Table.WithExit(mode, netip.Addr{}, nil, refuse, change)
	if !reflect.DeepEqual(selected.table, &table) || selected.steering.RefusesDefault() != refuse || selected.steering.Default() != nil {
		t.Fatalf("unexpected table or steering for %s", want.State)
	}
}

func reloadRecordQuiet(t *testing.T) {
	t.Helper()
	var written syncBuffer
	logtest.SetDefault(t, slog.New(slog.NewTextHandler(&written, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() {
		if len(written.lines("level=")) != 0 {
			t.Error("reload logged an exit record operation")
		}
	})
}

func reloadRecordBefore(t *testing.T, r *exitRecord, old, next *config.Config, outcome string) {
	t.Helper()
	end, check := reloadRecordEnd(t, r, outcome)
	check("beforeBlock", r.beforeBlock(old, next, end))
}

func reloadRecordAfter(t *testing.T, r *exitRecord, old, next *config.Config, outcome string) {
	t.Helper()
	end, check := reloadRecordEnd(t, r, outcome)
	got, err := r.afterFile(old, next, end)
	if got != outcome {
		t.Fatalf("afterFile = %q, want %q", got, outcome)
	}
	check("afterFile", err)
}

func reloadRecordEnd(t *testing.T, r *exitRecord, outcome string) (func(string) (bool, error), func(string, error)) {
	t.Helper()
	check := reloadRecordSnapshot(t, r)
	dir, readErr := r.dir, r.readErr
	detail := errors.New("the store refused")
	var cause error
	called := false
	end := func(got string) (bool, error) {
		t.Helper()
		if called || outcome == "" || got != dir {
			t.Fatalf("unexpected end call or directory for outcome %q", outcome)
		}
		called = true
		check("")
		var removed bool
		removed, cause = reloadRecordStore(t, dir, outcome, detail)
		return removed, cause
	}
	return end, func(phase string, err error) {
		t.Helper()
		if called != (outcome != "") {
			t.Fatalf("%s missed end for %q", phase, outcome)
		}
		check(outcome)
		if cause != nil && r.cause != cause.Error() {
			t.Fatalf("after %s the record gives the cause %q, want %q", phase, r.cause, cause)
		}
		if phase == "finishStart" || cause == nil {
			if err != nil {
				t.Fatalf("%s returned an unexpected error", phase)
			}
			return
		}
		want := "exit choice " + outcome + ": " + cause.Error()
		if phase == "beforeBlock" {
			want = "reload refused (" + want + ")"
		}
		if err == nil || err.Error() != want {
			t.Fatalf("%s returned %v, want %q", phase, err, want)
		}
		if !errors.Is(err, cause) || errors.Is(err, readErr) {
			t.Fatalf("%s returned %v, want the store's %v and not the read's %v", phase, err, cause, readErr)
		}
	}
}

func reloadRecordStore(t *testing.T, dir, outcome string, detail error) (bool, error) {
	t.Helper()
	path := filepath.Join(dir, "exit")
	if info, err := os.Lstat(path); err == nil && info.IsDir() {
		removed, err := exitchoice.End(dir)
		if outcome != reloadRecordKept || removed || err == nil {
			t.Fatal("End did not refuse the record directory")
		}
		return removed, err
	}
	if outcome == reloadRecordKept {
		return false, &os.PathError{Op: "remove", Path: path, Err: detail}
	}
	if ok, err := exitchoice.End(dir); !ok || err != nil {
		t.Fatalf("End = %t, %v", ok, err)
	}
	if outcome == reloadRecordUnknown {
		return true, &os.PathError{Op: "sync", Path: dir, Err: detail}
	}
	return true, nil
}

func reloadRecordSnapshot(t *testing.T, r *exitRecord) func(string) {
	t.Helper()
	before := *r
	var saved exitchoice.Choice
	if before.saved != nil {
		saved = *before.saved
		saved.SIDs = slices.Clone(saved.SIDs)
	}
	info, raw := reloadRecordDisk(t, before.dir)
	return func(outcome string) {
		t.Helper()
		want := before
		removed := outcome == "ended" || outcome == reloadRecordUnknown
		if removed {
			want = exitRecord{dir: before.dir}
		}
		if outcome == reloadRecordKept || outcome == reloadRecordUnknown {
			want.outcome, want.cause = outcome, r.cause
		}
		if *r != want {
			t.Fatalf("record after %q = %+v, want %+v", outcome, *r, want)
		}
		if before.saved != nil && !reflect.DeepEqual(*before.saved, saved) {
			t.Fatal("reload changed the saved choice")
		}
		got, data := reloadRecordDisk(t, before.dir)
		if removed || info == nil {
			if got != nil {
				t.Fatal("expected no exit record")
			}
			return
		}
		if got == nil || !os.SameFile(info, got) || !got.ModTime().Equal(info.ModTime()) ||
			got.IsDir() != info.IsDir() || !bytes.Equal(data, raw) {
			t.Fatal("exit entry or its contents changed")
		}
	}
}

func reloadRecordDisk(t *testing.T, dir string) (os.FileInfo, []byte) {
	t.Helper()
	if dir == "" {
		return nil, nil
	}
	path := filepath.Join(dir, "exit")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		t.Fatal(err)
	}
	if info.IsDir() {
		return info, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return info, raw
}
