// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package exitchoice

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRepairSavedChoice(t *testing.T) {
	malformed := []byte(`{"version":1,"kind":"path","name":"ExamplePath","at":"2025-01-02T03:04:05Z"`)
	checkMalformed := func(t *testing.T, dir string) {
		t.Helper()
		got, at, err := Load(dir)
		if err == nil || got != nil || !at.IsZero() {
			t.Fatal("Load must return nil, zero time and an error for a malformed record")
		}
		raw, err := os.ReadFile(filepath.Join(dir, recordFile))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(raw, malformed) {
			t.Fatal("malformed record changed before repair")
		}
	}
	newMalformedDir := func(t *testing.T) string {
		t.Helper()
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, recordFile), malformed, 0o600); err != nil {
			t.Fatal(err)
		}
		checkMalformed(t, dir)
		return dir
	}

	t.Run("Save", func(t *testing.T) {
		dir := newMalformedDir(t)
		at := time.Date(2025, time.January, 2, 1, 4, 5, 123456789, time.FixedZone("", 90*60))
		if ok, err := Save(dir, Choice{Kind: "path"}, at); err == nil || ok {
			t.Fatalf("Save(invalid path) = (%t, %v), want (false, error)", ok, err)
		}
		checkMalformed(t, dir)

		want := Choice{Kind: "path", Name: "Path-1"}
		for i := range 2 {
			if ok, err := Save(dir, want, at); err != nil || !ok {
				t.Fatalf("Save() call %d = (%t, %v), want (true, nil)", i+1, ok, err)
			}
			checkPersistLoad(t, dir, &want, at.UTC())
		}
	})

	t.Run("End", func(t *testing.T) {
		dir := newMalformedDir(t)
		checkMalformed(t, dir)

		path := filepath.Join(dir, recordFile)
		for i := range 2 {
			if ok, err := End(dir); err != nil || !ok {
				t.Fatalf("End() call %d = (%t, %v), want (true, nil)", i+1, ok, err)
			}
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("stat after End returned %v, want a missing file", err)
			}
			checkPersistLoad(t, dir, nil, time.Time{})
		}
	})
}
