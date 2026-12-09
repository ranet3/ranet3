// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build unix

package statefile

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// sharedWaitObserved is how long a shared claim stays waiting behind a Take, which only a claim that does not wait ends early
	sharedWaitObserved = 100 * time.Millisecond
	// sharedWaitBound is how long a shared claim may take once the Take let go, far past a flock wakeup on a loaded host
	sharedWaitBound = 10 * time.Second
)

// a record one process holds is refused to a second until the first lets go
func TestSecondClaimIsRefusedWhileTheFirstHolds(t *testing.T) {
	path := filepath.Join(t.TempDir(), "record.json")
	first, err := Take(path)
	if err != nil {
		t.Fatalf("the first claim: %v", err)
	}
	if second, err := Take(path); err == nil {
		_ = second.Close()
		t.Fatal("a second claim took a record the first holds")
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := Take(path)
	if err != nil {
		t.Fatalf("a claim after the first let go: %v", err)
	}
	_ = again.Close()
}

// a record with no path is refused, whether claimed or written, so nothing is
// held with nothing recorded, and a write leaves the working directory alone
func TestRecordWithNoPathIsRefused(t *testing.T) {
	t.Chdir(t.TempDir())
	if lock, err := Take(""); !errors.Is(err, errNoPath) {
		if err == nil {
			_ = lock.Close()
		}
		t.Errorf("a claim of no path answered %v, want %v", err, errNoPath)
	}
	if err := Write("", []byte("{}")); !errors.Is(err, errNoPath) {
		t.Errorf("a write to no path answered %v, want %v", err, errNoPath)
	}
	if entries, err := os.ReadDir("."); err != nil || len(entries) != 0 {
		t.Errorf("the working directory holds %v (%v)", entries, err)
	}
}

// shared claims stand together, a Take is refused beside them, and a shared claim waits while a Take holds the record
func TestTakeSharedStandsBesideSharedAndWaitsOnTake(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trust.store")
	first, err := TakeShared(path)
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path + ".lock"); err != nil || info.Mode().Perm() != mode {
		t.Errorf("the lock file reads %v (%v), want mode %o", info, err, mode)
	}
	second, err := TakeShared(path)
	if err != nil {
		t.Fatalf("a second shared claim: %v", err)
	}
	if exclusive, err := Take(path); !errors.Is(err, unix.EWOULDBLOCK) {
		if err == nil {
			_ = exclusive.Close()
		}
		t.Errorf("a Take beside shared claims answered %v, want EWOULDBLOCK", err)
	}
	if err := errors.Join(first.Close(), second.Close()); err != nil {
		t.Fatal(err)
	}
	exclusive, err := Take(path)
	if err != nil {
		t.Fatalf("a Take after the shared claims let go: %v", err)
	}
	taken := make(chan error, 1)
	go func() {
		shared, err := TakeShared(path)
		if err == nil {
			err = shared.Close()
		}
		taken <- err
	}()
	select {
	case err := <-taken:
		t.Fatalf("a shared claim returned while a Take held the record: %v", err)
	case <-time.After(sharedWaitObserved):
	}
	if err := exclusive.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-taken:
		if err != nil {
			t.Fatalf("the shared claim after the Take let go: %v", err)
		}
	case <-time.After(sharedWaitBound):
		t.Fatal("the shared claim still waits after the Take let go")
	}
}

// a lock file another open holds is refused at once, its error wrapping
// EWOULDBLOCK, which control's socket lock and Take each name in their own
// words, and taken again once the first lets go, at mode
func TestFlockRefusesALockAnotherHolds(t *testing.T) {
	path := filepath.Join(t.TempDir(), "control.sock.lock")
	first, err := Flock(path)
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != mode {
		t.Errorf("the lock file reads %v (%v), want mode %o", info, err, mode)
	}
	if second, err := Flock(path); !errors.Is(err, unix.EWOULDBLOCK) {
		if err == nil {
			_ = second.Close()
		}
		t.Errorf("a second lock answered %v, want EWOULDBLOCK", err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := Flock(path)
	if err != nil {
		t.Fatalf("a lock after the first let go: %v", err)
	}
	_ = again.Close()
}

// each write, synced or not, lands on a new inode at mode, so a process killed
// mid-write leaves the earlier file whole. A pre-existing staging path is
// preserved, and no new temporary file remains beside it after the write
func TestWriteReplacesTheRecordWhole(t *testing.T) {
	for name, write := range map[string]func(string, []byte) error{"Write": Write, "WriteSynced": WriteSynced} {
		path := filepath.Join(t.TempDir(), "record.json")
		inode := func() uint64 {
			t.Helper()
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if perm := info.Mode().Perm(); perm != mode {
				t.Errorf("%s: the record is mode %o, want %o", name, perm, mode)
			}
			return info.Sys().(*syscall.Stat_t).Ino
		}
		if err := os.WriteFile(path+tempSuffix, []byte("a crash's half write, longer than the record"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := write(path, []byte("{}")); err != nil {
			t.Fatal(err)
		}
		first := inode()
		if err := write(path, []byte(`{"token":"1"}`)); err != nil {
			t.Fatal(err)
		}
		if second := inode(); second == first {
			t.Errorf("%s: both writes landed on inode %d, so the second rewrote the first in place", name, second)
		}
		if raw, err := os.ReadFile(path); err != nil || string(raw) != `{"token":"1"}` {
			t.Errorf("%s: the record holds %q (%v)", name, raw, err)
		}
		if raw, err := os.ReadFile(path + tempSuffix); err != nil || string(raw) != "a crash's half write, longer than the record" {
			t.Errorf("%s: the pre-existing staging path holds %q (%v)", name, raw, err)
		}
		entries, err := os.ReadDir(filepath.Dir(path))
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 2 {
			t.Errorf("%s: the directory holds %d entries after two writes, want the record and pre-existing staging path", name, len(entries))
		}
	}
}
