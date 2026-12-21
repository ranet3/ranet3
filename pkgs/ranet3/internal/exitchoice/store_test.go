// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package exitchoice

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/statefile"
)

func TestStoreRecord(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "exit")
	syncs := 0
	syncDir := func(got string) error {
		syncs++
		if got != path {
			t.Fatalf("sync path = %q, want %q", got, path)
		}
		return statefile.SyncDirectory(got)
	}
	checkPublished := func(published bool, err error) {
		t.Helper()
		if !published || err != nil || syncs != 1 {
			t.Fatalf("published = %t, error = %v, syncs = %d, want true, nil, 1", published, err, syncs)
		}
		syncs = 0
	}
	checkMissing := func() {
		t.Helper()
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("unexpected entries in state directory %v", entries)
		}
		if raw, present, err := readRecord(dir); raw != nil || present || err != nil {
			t.Fatalf("readRecord = (%q, %t, %v), want (nil, false, nil)", raw, present, err)
		}
	}

	checkMissing()
	first := bytes.Repeat([]byte("x"), 1023)
	checkPublished(saveRecord(dir, first, syncDir))
	checkStoredBytes(t, path, first)
	before, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}

	next := []byte("new")
	checkPublished(saveRecord(dir, next, syncDir))
	after, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !after.Mode().IsRegular() || os.SameFile(before, after) {
		t.Fatal("saveRecord did not replace the record with a new regular file")
	}
	checkStoredBytes(t, path, next)
	if raw, present, err := readRecord(dir); err != nil || !present || !bytes.Equal(raw, next) {
		t.Fatalf("readRecord = (%q, %t, %v), want (%q, true, nil)", raw, present, err, next)
	}

	checkPublished(endRecord(dir, syncDir))
	checkMissing()
	checkPublished(endRecord(dir, syncDir))
	checkMissing()
}

func TestReadRecordSize(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, recordFile)
	for _, size := range []int{0, 4096, 4097} {
		want := bytes.Repeat([]byte("x"), size)
		if err := os.WriteFile(path, want, 0o600); err != nil {
			t.Fatal(err)
		}
		raw, present, err := readRecord(dir)
		if size == 4097 {
			if err == nil {
				t.Fatal("readRecord accepted 4097 bytes")
			}
			checkStoredBytes(t, path, want)
		} else if err != nil || !present || !bytes.Equal(raw, want) {
			t.Fatalf("readRecord for %d bytes returned %d bytes, present = %t, error = %v", size, len(raw), present, err)
		}
	}
}

func TestSaveRecordInvalidSize(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, recordFile)
	old := []byte("old")
	if err := os.WriteFile(path, old, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, raw := range [][]byte{nil, {}, make([]byte, 1024)} {
		published, err := saveRecord(dir, raw, unexpectedStoreSync(t))
		if published || err == nil {
			t.Fatalf("saveRecord for %d bytes (nil = %t) = (%t, %v), want false and an error", len(raw), raw == nil, published, err)
		}
		checkStoredBytes(t, path, old)
	}
}

func TestStoreInvalidDirectory(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	path := filepath.Join(dir, recordFile)
	old := []byte("old")
	if err := os.WriteFile(path, old, 0o600); err != nil {
		t.Fatal(err)
	}
	checkStoreRejected(t, "", nil)
	checkStoredBytes(t, path, old)
	checkStoreRejected(t, path, nil)
	checkStoredBytes(t, path, old)

	missing := filepath.Join(dir, "missing")
	checkStoreRejected(t, missing, os.ErrNotExist)
	if _, err := os.Lstat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stat of missing directory = %v, want missing directory", err)
	}
}

// The other state files follow a directory given through a symlink or a parent
// component, so the record lies beside them.
func TestStoreFollowsTheDirectory(t *testing.T) {
	dir, links := t.TempDir(), t.TempDir()
	link := filepath.Join(links, "state")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	parent := links + string(filepath.Separator) + "absent" + string(filepath.Separator) + ".." + string(filepath.Separator) + "state"
	path := filepath.Join(dir, recordFile)
	for _, given := range []string{link, link + string(filepath.Separator), parent} {
		if raw, present, err := readRecord(given); raw != nil || present || err != nil {
			t.Fatalf("%s with no record reads (%q, %t, %v), want none", given, raw, present, err)
		}
		want := []byte("record through " + given)
		if published, err := saveRecord(given, want, statefile.SyncDirectory); !published || err != nil {
			t.Fatalf("saving through %s gave (%t, %v)", given, published, err)
		}
		checkStoredBytes(t, path, want)
		if raw, present, err := readRecord(given); err != nil || !present || !bytes.Equal(raw, want) {
			t.Fatalf("%s reads (%q, %t, %v), want %q", given, raw, present, err, want)
		}
		if published, err := endRecord(given, statefile.SyncDirectory); !published || err != nil {
			t.Fatalf("ending through %s gave (%t, %v)", given, published, err)
		}
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
			t.Fatalf("after the end through %s the directory holds %v, %v", given, entries, err)
		}
	}
	if got, err := os.Readlink(link); err != nil || got != dir {
		t.Fatalf("the link reads %q, %v, want %q", got, err, dir)
	}
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	checkStoreRejected(t, link, os.ErrNotExist)
}

func TestStoreNonregularEntry(t *testing.T) {
	directory := filepath.Join(t.TempDir(), recordFile)
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	checkPreserved(t, directory)

	link := filepath.Join(t.TempDir(), recordFile)
	target := filepath.Join(t.TempDir(), "target")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	checkPreserved(t, link)
	if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stat of symlink target = %v, want missing target", err)
	}
	old := []byte("old")
	if err := os.WriteFile(target, old, 0o600); err != nil {
		t.Fatal(err)
	}
	checkPreserved(t, link)
	if got, err := os.Readlink(link); err != nil || got != target {
		t.Fatalf("exit link changed, got %q and %v", got, err)
	}
	checkStoredBytes(t, target, old)
}

func checkPreserved(t *testing.T, path string) {
	t.Helper()
	before, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	checkStoreRejected(t, filepath.Dir(path), nil)
	after, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) || before.Mode() != after.Mode() {
		t.Fatalf("rejected operation changed %q", path)
	}
}

func checkStoreRejected(t *testing.T, dir string, cause error) {
	t.Helper()
	checkError := func(op string, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s(%q) succeeded", op, dir)
		}
		if cause != nil && !errors.Is(err, cause) {
			t.Fatalf("%s(%q) error = %v, want %v", op, dir, err, cause)
		}
	}
	_, _, err := readRecord(dir)
	checkError("readRecord", err)
	syncDir := unexpectedStoreSync(t)
	published, err := saveRecord(dir, []byte("new"), syncDir)
	if published {
		t.Fatalf("saveRecord(%q) reported publication", dir)
	}
	checkError("saveRecord", err)
	published, err = endRecord(dir, syncDir)
	if published {
		t.Fatalf("endRecord(%q) reported publication", dir)
	}
	checkError("endRecord", err)
}

func unexpectedStoreSync(t *testing.T) func(string) error {
	return func(path string) error {
		t.Helper()
		t.Fatalf("unexpected directory sync for %q", path)
		return nil
	}
}

func checkStoredBytes(t *testing.T, path string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("unexpected contents of %q, got %d bytes, want %d", path, len(got), len(want))
	}
}
