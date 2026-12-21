// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build unix

package exitchoice

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestStoreFIFO(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), recordFile)
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	checkPreserved(t, fifo)
}

func TestStorePermissionErrors(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires an unprivileged user and a filesystem enforcing Unix mode bits")
	}

	t.Run("open", func(t *testing.T) {
		dir := storeErrorDir(t)
		restrictStoreMode(t, filepath.Join(dir, recordFile), 0)
		raw, present, err := readRecord(dir)
		if raw != nil || present || !errors.Is(err, os.ErrPermission) {
			t.Fatalf("readRecord = (%q, %t, %v), want nil, false and a permission error", raw, present, err)
		}
	})
	t.Run("staging", func(t *testing.T) {
		dir := storeErrorDir(t)
		restrictStoreMode(t, dir, 0o500)
		published, err := saveRecord(dir, []byte("new"), unexpectedStoreSync(t))
		if published || !errors.Is(err, os.ErrPermission) {
			t.Fatalf("saveRecord = (%t, %v), want false and a permission error", published, err)
		}
	})
	t.Run("unlink", func(t *testing.T) {
		dir := storeErrorDir(t)
		restrictStoreMode(t, dir, 0o500)
		published, err := endRecord(dir, unexpectedStoreSync(t))
		if published || !errors.Is(err, os.ErrPermission) {
			t.Fatalf("endRecord = (%t, %v), want false and a permission error", published, err)
		}
	})
}

func storeErrorDir(t *testing.T) string {
	t.Helper()
	dir := recordSyncDir(t, "old")
	// Later cleanups restore permissions before this check runs.
	t.Cleanup(func() {
		checkSyncRecordState(t, filepath.Join(dir, recordFile), "old")
	})
	return dir
}

func restrictStoreMode(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(path, info.Mode().Perm()); err != nil {
			t.Error(err)
		}
	})
}
