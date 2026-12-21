// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package exitchoice

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestRecordSyncAfterPublication(t *testing.T) {
	for _, tc := range []struct {
		name, before, after string
	}{
		{"create", "", "new"},
		{"replace", "old", "new"},
		{"remove", "old", ""},
		{"absent", "", ""},
	} {
		t.Run(tc.name+"/success", func(t *testing.T) {
			dir := recordSyncDir(t, tc.before)
			checkRecordSync(t, dir, tc.after, nil)
		})
		t.Run(tc.name+"/retry", func(t *testing.T) {
			dir := recordSyncDir(t, tc.before)
			first := errors.New("directory sync failed")
			second := &os.PathError{Op: "sync", Path: dir, Err: os.ErrNotExist}
			err := checkRecordSync(t, dir, tc.after, first)
			retryErr := checkRecordSync(t, dir, tc.after, second)
			checkRecordSync(t, dir, tc.after, nil)
			if !errors.Is(err, first) || errors.Is(err, second) {
				t.Fatalf("retry changed the first sync error to %v", err)
			}
			if !errors.Is(retryErr, second) || !errors.Is(retryErr, os.ErrNotExist) || errors.Is(retryErr, first) {
				t.Fatalf("retry changed the second sync error to %v", retryErr)
			}
		})
	}
}

func recordSyncDir(t *testing.T, before string) string {
	t.Helper()
	dir := t.TempDir()
	if before != "" {
		if err := os.WriteFile(filepath.Join(dir, "exit"), []byte(before), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func checkRecordSync(t *testing.T, dir, after string, syncErr error) error {
	t.Helper()
	path := filepath.Join(dir, "exit")
	calls := 0
	syncDir := func(got string) error {
		calls++
		if got != path {
			t.Errorf("sync path = %q, want %q", got, path)
		}
		checkSyncRecordState(t, path, after)
		return syncErr
	}

	var published bool
	var err error
	if after == "" {
		published, err = endRecord(dir, syncDir)
	} else {
		published, err = saveRecord(dir, []byte(after), syncDir)
	}
	if calls != 1 {
		t.Fatalf("sync calls = %d, want 1", calls)
	}
	if !published || !errors.Is(err, syncErr) {
		t.Fatalf("published = %t, error = %v, want true and %v", published, err, syncErr)
	}
	checkSyncRecordState(t, path, after)
	return err
}

func checkSyncRecordState(t *testing.T, path, want string) {
	t.Helper()
	if want == "" {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("lstat exit returned %v, want absence", err)
		}
		return
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("exit contains %q, want %q", got, want)
	}
}
