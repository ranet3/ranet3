// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

func TestStartRecordHeld(t *testing.T) {
	sid := prepareExitMatrixAddr(2)
	automatic, uplink := "auto", "uplink"
	file := exitchoice.File{
		Paths:    map[string][]schema.Addr{"east": {{Addr: sid}}},
		Default:  &automatic,
		Fallback: &uplink,
	}
	mode := &kernel.ExitMode{Fallback: kernel.FallbackUplink}
	unreadable := exitchoice.Resolution{State: "held", Reason: "unreadable choice"}

	t.Run("corrupt", func(t *testing.T) {
		want := startRecordHeldCorrupt(t)
		startRecordHeldCheck(t, file, want, prepareExitMatrixWant{
			resolution: unreadable, mode: mode, decline: true, refuse: true,
		})
	})
	t.Run("nonregular under empty block", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, "exit"), 0o700); err != nil {
			t.Fatal(err)
		}
		want := startRecordHeldUnreadable(t, dir)
		if want.readErr.Error() != "exit record is not a regular file" {
			t.Fatal("Load did not reject the nonregular entry")
		}
		startRecordHeldCheck(t, exitchoice.File{}, want, prepareExitMatrixWant{
			resolution: unreadable,
			mode:       &kernel.ExitMode{Fallback: kernel.FallbackNone},
			decline:    true,
			refuse:     true,
		})
	})
	t.Run("saved name", func(t *testing.T) {
		want := startRecordHeldSaved(t)
		startRecordHeldCheck(t, file, want, prepareExitMatrixWant{
			resolution: exitchoice.Resolution{State: "path", Name: "east", SIDs: []netip.Addr{sid}},
			mode:       mode, source: prepareExitMatrixAddr(9), overhead: srv6.Overhead(1),
		})
	})
	t.Run("missing", func(t *testing.T) {
		dir := t.TempDir()
		startRecordHeldKeep(t, dir)
		startRecordHeldCheck(t, exitchoice.File{}, exitRecord{dir: dir}, prepareExitMatrixWant{
			resolution: exitchoice.Resolution{State: "none"}, decline: true, refuse: true,
		})
	})
	t.Run("no directory", func(t *testing.T) {
		t.Chdir(startRecordHeldSaved(t).dir)
		startRecordHeldCheck(t, file, exitRecord{}, prepareExitMatrixWant{
			resolution: exitchoice.Resolution{State: "auto"}, mode: mode,
		})
	})

	for _, test := range []struct {
		name  string
		setup func(*testing.T) exitRecord
	}{
		{"invalid policy with saved name", startRecordHeldSaved},
		{"invalid policy with corrupt record", startRecordHeldCorrupt},
	} {
		t.Run(test.name, func(t *testing.T) {
			want := test.setup(t)
			invalid := file
			empty := ""
			invalid.Fallback = &empty
			selected, record, err := prepareStartup(prepareExitMatrixConfig(&invalid), want.dir)
			if err == nil || err.Error() != "cap.exit: fallback is empty" {
				t.Fatal("startup did not return the policy error")
			}
			if !reflect.DeepEqual(selected, exitSelection{}) || record != (exitRecord{}) {
				t.Fatal("failed preparation returned a selection or record")
			}
		})
	}
}

func startRecordHeldCheck(t *testing.T, file exitchoice.File, wantRecord exitRecord, want prepareExitMatrixWant) {
	t.Helper()
	cfg := prepareExitMatrixConfig(&file)
	selected, record, err := prepareStartup(cfg, wantRecord.dir)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(record, wantRecord) {
		t.Fatal("startup did not retain the loaded record")
	}
	if !reflect.DeepEqual(selected.resolution, want.resolution) {
		t.Errorf("resolution = %+v, want %+v", selected.resolution, want.resolution)
	}
	table := cfg.WrittenTable().WithExit(want.mode, want.source, want.resolution.SIDs, want.decline, 1)
	if !reflect.DeepEqual(selected.table, &table) {
		t.Error("startup table differs from the requested policy, path, decline or initial change")
	}
	if selected.steering.RefusesDefault() != want.refuse {
		t.Errorf("default refusal = %t, want %t", selected.steering.RefusesDefault(), want.refuse)
	}
	path := selected.steering.Default()
	if want.source.IsValid() {
		if path == nil || path.Source != want.source || !reflect.DeepEqual(path.Path, want.resolution.SIDs) {
			t.Error("steering did not select the saved path")
		}
	} else if path != nil {
		t.Error("unexpected default path")
	}
	largest := cfg.Link.SessionMTU()
	if mtu, err := steeredMTU(largest, selected.steering); err != nil || mtu != largest-want.overhead {
		t.Errorf("steered MTU = %d, %v, want %d", mtu, err, largest-want.overhead)
	}

	saved := record.saved
	record.finishStart(selected, func(string) (bool, error) {
		t.Fatal("finishStart called end with a present exit block")
		return false, nil
	})
	if record.saved != saved || !reflect.DeepEqual(record, wantRecord) {
		t.Error("finishStart changed the retained record")
	}
}

func startRecordHeldSaved(t *testing.T) exitRecord {
	t.Helper()
	dir := t.TempDir()
	choice := exitchoice.Choice{Kind: "path", Name: "east"}
	at := time.Unix(1700000000, 0).UTC()
	if ok, err := exitchoice.Save(dir, choice, at); err != nil || !ok {
		t.Fatalf("Save = %t, %v", ok, err)
	}
	saved, stamp, err := exitchoice.Load(dir)
	if err != nil || !reflect.DeepEqual(saved, &choice) || !stamp.Equal(at) {
		t.Fatal("Load did not recover the saved name and timestamp")
	}
	startRecordHeldKeep(t, filepath.Join(dir, "exit"))
	return exitRecord{dir: dir, saved: saved, at: stamp}
}

func startRecordHeldCorrupt(t *testing.T) exitRecord {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "exit"), []byte{0xff, 0, 0x7b}, 0o600); err != nil {
		t.Fatal(err)
	}
	return startRecordHeldUnreadable(t, dir)
}

func startRecordHeldUnreadable(t *testing.T, dir string) exitRecord {
	t.Helper()
	saved, at, err := exitchoice.Load(dir)
	if saved != nil || !at.IsZero() || err == nil {
		t.Fatal("expected an unreadable record")
	}
	startRecordHeldKeep(t, filepath.Join(dir, "exit"))
	return exitRecord{dir: dir, readErr: err}
}

func startRecordHeldKeep(t *testing.T, path string) {
	t.Helper()
	// A rewrite can leave identical bytes.
	past := time.Unix(1000000000, 0)
	if err := os.Chtimes(path, past, past); err != nil {
		t.Fatal(err)
	}
	before, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	var raw []byte
	if before.Mode().IsRegular() {
		raw, err = os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		after, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if !os.SameFile(before, after) || before.Mode() != after.Mode() || !before.ModTime().Equal(after.ModTime()) {
			t.Error("startup replaced or modified the entry")
		}
		if before.IsDir() {
			entries, err := os.ReadDir(path)
			if err != nil || len(entries) != 0 {
				t.Error("startup did not leave the directory empty")
			}
			return
		}
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, raw) {
			t.Error("startup did not preserve the exact record bytes")
		}
	})
}
