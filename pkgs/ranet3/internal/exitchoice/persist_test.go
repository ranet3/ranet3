// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package exitchoice

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestPersistRoundTrip(t *testing.T) {
	at := time.Date(2025, time.January, 2, 1, 4, 5, 123456789, time.FixedZone("", 90*60))
	for _, want := range []Choice{
		{Kind: "path", Name: "Path-1"},
		{Kind: "list", SIDs: []netip.Addr{
			netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 2}),
			netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 1}),
		}},
		{Kind: "auto"},
		{Kind: "clear"},
	} {
		t.Run(want.Kind, func(t *testing.T) {
			dir := t.TempDir()
			input := want
			input.SIDs = slices.Clone(want.SIDs)
			if ok, err := Save(dir, input, at); err != nil || !ok {
				t.Fatalf("Save() = (%t, %v), want (true, nil)", ok, err)
			}
			if !slices.Equal(input.SIDs, want.SIDs) {
				t.Fatal("Save changed the caller's SIDs")
			}
			slices.Reverse(input.SIDs)

			path := filepath.Join(dir, recordFile)
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			disk, savedAt, err := decodeRecord(raw)
			if err != nil || !reflect.DeepEqual(disk, want) || savedAt != at.UTC() {
				t.Fatalf("saved record = (%+v, %v, %v), want (%+v, %v, nil)", disk, savedAt, err, want, at.UTC())
			}

			got := checkPersistLoad(t, dir, &want, at.UTC())
			if want.Kind == "list" {
				other := checkPersistLoad(t, dir, &want, at.UTC())
				got.SIDs[0] = netip.Addr{}
				if other.SIDs[0] != want.SIDs[0] || input.SIDs[0] != want.SIDs[1] {
					t.Fatal("Load shared SIDs with another result or the caller")
				}
				checkPersistLoad(t, dir, &want, at.UTC())
			}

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
}

func checkPersistLoad(t *testing.T, dir string, want *Choice, at time.Time) *Choice {
	t.Helper()
	got, when, err := Load(dir)
	if err != nil || !reflect.DeepEqual(got, want) || when != at {
		t.Fatalf("Load() = (%+v, %v, %v), want (%+v, %v, nil)", got, when, err, want, at)
	}
	return got
}

func TestPersistInvalidSave(t *testing.T) {
	dir := t.TempDir()
	prior := Choice{Kind: "clear"}
	at := time.Unix(1, 2).UTC()
	if ok, err := Save(dir, prior, at); err != nil || !ok {
		t.Fatalf("Save() = (%t, %v), want (true, nil)", ok, err)
	}
	path := filepath.Join(dir, recordFile)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		choice Choice
		at     time.Time
	}{
		{Choice{Kind: "path"}, at},
		{Choice{Kind: "auto"}, time.Time{}},
	} {
		if ok, err := Save(dir, tc.choice, tc.at); err == nil || ok {
			t.Fatalf("Save(%s) = (%t, %v), want (false, error)", tc.choice.Kind, ok, err)
		}
		after, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(before, after) {
			t.Fatalf("invalid %s save changed the record", tc.choice.Kind)
		}
		checkPersistLoad(t, dir, &prior, at)
	}
}

func TestPersistMissingDirectory(t *testing.T) {
	dir := t.TempDir()
	checkPersistLoad(t, dir, nil, time.Time{})
	missing := filepath.Join(dir, "missing")
	got, at, err := Load(missing)
	if got != nil || !at.IsZero() || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Load() = (%+v, %v, %v), want (nil, zero, os.ErrNotExist)", got, at, err)
	}
	if ok, err := Save(missing, Choice{Kind: "auto"}, time.Unix(1, 0).UTC()); ok || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Save() = (%t, %v), want (false, os.ErrNotExist)", ok, err)
	}
	if ok, err := End(missing); ok || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("End() = (%t, %v), want (false, os.ErrNotExist)", ok, err)
	}
}

func TestPersistMalformed(t *testing.T) {
	const prefix = `{"version":1,"kind":"path","name":"ExamplePath","at":"2025-01-02T03:04:05Z"`
	const valid = prefix + "}"
	oversized := valid + strings.Repeat(" ", 4097-len(valid))
	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"truncated", prefix},
		{"unknown field", prefix + `,"extraKey":"extraValue"}`},
		{"oversized", oversized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, recordFile)
			raw := []byte(tc.raw)
			if err := os.WriteFile(path, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			got, at, err := Load(dir)
			if err == nil || got != nil || !at.IsZero() {
				t.Fatal("Load must return nil, zero time and an error for a malformed record")
			}
			for _, value := range []string{"extraKey", "extraValue", "ExamplePath", "2025-01-02T03:04:05Z"} {
				if strings.Contains(err.Error(), value) {
					t.Fatal("Load error disclosed record data")
				}
			}
			checkStoredBytes(t, path, raw)

			if tc.raw == oversized {
				want := Choice{Kind: "auto"}
				savedAt := time.Unix(1, 2).UTC()
				if ok, err := Save(dir, want, savedAt); err != nil || !ok {
					t.Fatalf("Save() = (%t, %v), want (true, nil)", ok, err)
				}
				checkPersistLoad(t, dir, &want, savedAt)
			}
		})
	}
}
