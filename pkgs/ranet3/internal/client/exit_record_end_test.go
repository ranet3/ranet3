// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/logtest"
	"ranet3.com/pkgs/ranet3/srv6"
)

func TestStartRecordEnd(t *testing.T) {
	choice := exitchoice.Choice{Kind: "list", SIDs: []netip.Addr{prepareExitMatrixAddr(4), prepareExitMatrixAddr(2)}}
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	failRemove := func(string) (bool, error) {
		return false, errors.New("private removal detail")
	}
	failSync := func(dir string) (bool, error) {
		if err := os.Remove(filepath.Join(dir, "exit")); err != nil {
			return false, err
		}
		return true, errors.New("private sync detail")
	}
	for _, test := range []struct {
		name    string
		end     func(string) (bool, error)
		removed bool
		outcome string
	}{
		{"success", exitchoice.End, true, ""},
		{"remove fails", failRemove, false, "not removed"},
		{"sync fails", failSync, true, "removed, durability unknown"},
	} {
		for _, kind := range []string{"saved", "corrupt"} {
			t.Run(kind+"/"+test.name, func(t *testing.T) {
				dir := t.TempDir()
				path := filepath.Join(dir, "exit")
				if ok, err := exitchoice.Save(dir, choice, at); !ok || err != nil {
					t.Fatalf("Save = %t, %v", ok, err)
				}
				var want exitRecord
				var resolution exitchoice.Resolution
				if kind == "saved" {
					want = startRecordEndLoad(t, dir, &choice, at, false)
					resolution = exitchoice.Resolution{State: "list", SIDs: choice.SIDs}
				} else {
					if err := os.WriteFile(path, []byte("broken record\n"), 0600); err != nil {
						t.Fatal(err)
					}
					want = startRecordEndLoad(t, dir, nil, time.Time{}, true)
					resolution = exitchoice.Resolution{State: "held", Reason: "unreadable choice"}
				}
				raw, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				checkBytes := func() {
					t.Helper()
					if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, raw) {
						t.Fatalf("exit record changed: %v", err)
					}
				}
				startRecordEndOff(t, want, func(dir string) (bool, error) {
					checkBytes()
					return test.end(dir)
				}, test.removed, test.outcome)
				if test.removed {
					if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("record after removal: %v", err)
					}
					want = exitRecord{dir: dir}
					resolution = exitchoice.Resolution{State: "auto"}
				} else {
					checkBytes()
				}
				startRecordEndRestart(t, want, resolution)
			})
		}
	}
}

func TestStartRecordEndNonregular(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "exit")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	want := startRecordEndLoad(t, dir, nil, time.Time{}, true)
	startRecordEndOff(t, want, exitchoice.End, false, "not removed")
	if info, err := os.Lstat(path); err != nil || !info.IsDir() {
		t.Fatalf("record directory lost: %v", err)
	}
	startRecordEndRestart(t, want, exitchoice.Resolution{State: "held", Reason: "unreadable choice"})
}

func TestStartRecordEndAbsent(t *testing.T) {
	t.Run("missing", func(t *testing.T) {
		dir := t.TempDir()
		want := exitRecord{dir: dir}
		startRecordEndOff(t, want, nil, false, "")
		if _, err := os.Lstat(filepath.Join(dir, "exit")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("missing record after startup: %v", err)
		}
		startRecordEndRestart(t, want, exitchoice.Resolution{State: "auto"})
	})
	t.Run("no directory", func(t *testing.T) {
		startRecordEndOff(t, exitRecord{}, nil, false, "")
	})
}

func startRecordEndLoad(t *testing.T, dir string, want *exitchoice.Choice, stamp time.Time, unreadable bool) exitRecord {
	t.Helper()
	saved, at, err := exitchoice.Load(dir)
	if !reflect.DeepEqual(saved, want) || !at.Equal(stamp) || (err != nil) != unreadable {
		t.Fatalf("Load = %v, %v, %v, want %v, %v, unreadable %t", saved, at, err, want, stamp, unreadable)
	}
	return exitRecord{dir: dir, saved: saved, at: at, readErr: err}
}

func startRecordEndOff(t *testing.T, want exitRecord, end func(string) (bool, error), removed bool, outcome string) {
	t.Helper()
	cfg := prepareExitMatrixConfig(nil)
	selected, record, err := prepareStartup(cfg, want.dir)
	if err != nil {
		t.Fatal(err)
	}
	table := cfg.Cap.Table.WithExit(nil, netip.Addr{}, nil, false, 1)
	if !reflect.DeepEqual(selected.resolution, exitchoice.Resolution{State: "off"}) ||
		!reflect.DeepEqual(selected.table, &table) || selected.steering.RefusesDefault() || selected.steering.Default() != nil {
		t.Fatalf("unexpected off selection: %+v", selected)
	}
	if mtu, err := steeredMTU(cfg.Link.SessionMTU(), selected.steering); err != nil || mtu != cfg.Link.SessionMTU() {
		t.Fatalf("off MTU = %d, %v, want %d", mtu, err, cfg.Link.SessionMTU())
	}
	if !reflect.DeepEqual(record, want) {
		t.Fatalf("record before finishStart = %+v, want %+v", record, want)
	}

	var written syncBuffer
	logtest.SetDefault(t, slog.New(slog.NewTextHandler(&written, &slog.HandlerOptions{
		Level: slog.LevelDebug,
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey {
				return slog.Attr{}
			}
			return a
		},
	})))
	calls := 0
	var cause error
	record.finishStart(selected, func(dir string) (gone bool, _ error) {
		calls++
		if end == nil || calls != 1 || dir != want.dir {
			t.Fatalf("unexpected end call %d for %q", calls, dir)
		}
		gone, cause = end(dir)
		return gone, cause
	})
	if end != nil && calls != 1 {
		t.Fatalf("end called %d times, want 1", calls)
	}
	if removed {
		want = exitRecord{dir: want.dir}
	}
	if want.outcome = outcome; cause != nil {
		want.cause = cause.Error()
	}
	if !reflect.DeepEqual(record, want) {
		t.Errorf("record after finishStart = %+v, want %+v", record, want)
	}
	var lines []string
	switch {
	case outcome != "":
		lines = []string{fmt.Sprintf(`level=ERROR msg="cannot end exit choice" err=%q`, "exit choice "+outcome+": "+cause.Error())}
	case removed:
		lines = []string{`level=INFO msg="a start without cap.exit ended the saved exit choice"`}
	}
	if got := written.lines("level="); !slices.Equal(got, lines) {
		t.Errorf("finishStart logs = %q, want %q", got, lines)
	}
}

func startRecordEndRestart(t *testing.T, want exitRecord, resolution exitchoice.Resolution) {
	t.Helper()
	want = startRecordEndLoad(t, want.dir, want.saved, want.at, want.readErr != nil)
	automatic := "auto"
	cfg := prepareExitMatrixConfig(&exitchoice.File{Default: &automatic})
	selected, record, err := prepareStartup(cfg, want.dir)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(record, want) || !reflect.DeepEqual(selected.resolution, resolution) {
		t.Fatalf("restart = %+v, %+v, want %+v, %+v", record, selected.resolution, want, resolution)
	}
	held := resolution.State == "held"
	var source netip.Addr
	if resolution.State == "list" {
		source = prepareExitMatrixAddr(9)
	}
	mode := &kernel.ExitMode{Fallback: kernel.FallbackNone}
	table := cfg.Cap.Table.WithExit(mode, source, resolution.SIDs, held, 1)
	if !reflect.DeepEqual(selected.table, &table) || selected.steering.RefusesDefault() != held {
		t.Errorf("unexpected restart policy for %s", resolution.State)
	}
	mtu := cfg.Link.SessionMTU()
	path := selected.steering.Default()
	if len(resolution.SIDs) != 0 {
		if path == nil || path.Source != source || !slices.Equal(path.Path, resolution.SIDs) {
			t.Errorf("restart lost the saved path")
		}
		mtu -= srv6.Overhead(len(resolution.SIDs))
	} else if path != nil {
		t.Errorf("unexpected restart path for %s", resolution.State)
	}
	if got, err := steeredMTU(cfg.Link.SessionMTU(), selected.steering); err != nil || got != mtu {
		t.Errorf("restart MTU = %d, %v, want %d", got, err, mtu)
	}
}
