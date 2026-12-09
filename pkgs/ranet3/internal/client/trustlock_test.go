// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/statefile"
)

const (
	storeHeld = "a running daemon or another reset holds the store"
	// storeLockNotTaken is the warning of a start that goes on without the store lock
	storeLockNotTaken = "trust store lock not taken, so trust reset cannot tell this daemon runs"
	// startWaitObserved is how long a start stays waiting behind a reset's lock, which only a start that does not wait ends early
	startWaitObserved = 100 * time.Millisecond
	// startWaitBound is how long a start may take to refuse once the reset let go, far past a flock wakeup on a loaded host
	startWaitBound = 30 * time.Second
)

// holdStore takes the shared lock a running daemon holds on dir's store, until t ends
func holdStore(t *testing.T, dir string) {
	t.Helper()
	lock, err := os.OpenFile(filepath.Join(dir, trustStoreName+".lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lock.Close() })
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_SH|unix.LOCK_NB); err != nil {
		t.Fatalf("taking the store's shared lock: %v", err)
	}
}

func TestResetRefusesWhileADaemonHoldsTheStore(t *testing.T) {
	f, digest := resetFixture(t)
	store := filepath.Join(f.dir, trustStoreName)
	before, err := os.ReadFile(store)
	if err != nil {
		t.Fatal(err)
	}
	holdStore(t, f.dir)
	logged := trustLog(t)
	message, err := ResetTrust(f.configPath, f.dir, digest)
	if err == nil || !strings.Contains(err.Error(), storeHeld) || message != "" {
		t.Fatalf("reset beside a running daemon: %q, %v", message, err)
	}
	if after, err := os.ReadFile(store); err != nil || !bytes.Equal(after, before) {
		t.Fatalf("refused reset changed the store: %v", err)
	}
	if written := logged.records(t, "trust store written"); len(written) != 0 {
		t.Fatalf("refused reset logged a write: %v", written)
	}
}

// A start waits on the store while a reset holds it, reads it only after, and lets go of its claim when it refuses
func TestStartWaitsOutAResetHoldingTheStore(t *testing.T) {
	f := localTrustFixtureOf(t)
	if err := os.Remove(f.cfg.Auth.Keys[0]); err != nil {
		t.Fatal(err)
	}
	store := filepath.Join(f.dir, trustStoreName)
	reset, err := statefile.Take(store)
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan error, 1)
	go func() {
		node, err := New(f.cfg, f.dir, events.New())
		if node != nil {
			node.Close()
		}
		started <- err
	}()
	select {
	case err := <-started:
		reset.Close()
		t.Fatalf("a start returned while a reset held the store: %v", err)
	case <-time.After(startWaitObserved):
	}
	if _, err := os.Stat(store); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a start waiting on the reset wrote the store: %v", err)
	}
	if err := reset.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-started:
		if err == nil || !strings.Contains(err.Error(), "open device private key") {
			t.Fatalf("start after the reset let go: %v", err)
		}
	case <-time.After(startWaitBound):
		t.Fatal("the start still waits after the reset let go")
	}
	again, err := statefile.Take(store)
	if err != nil {
		t.Fatalf("a refused start kept its claim on the store: %v", err)
	}
	again.Close()
}

// lockPathTaken puts a directory where dir's store lock goes, which refuses the lock's open to root as well
func lockPathTaken(t *testing.T, dir string) {
	t.Helper()
	if err := os.Mkdir(filepath.Join(dir, trustStoreName+".lock"), 0700); err != nil {
		t.Fatal(err)
	}
}

// A start that cannot take the store lock warns once and goes on as before, to the store and past it
func TestStartWithoutTheStoreLockWarnsAndGoesOn(t *testing.T) {
	f := localTrustFixtureOf(t)
	if err := os.Remove(f.cfg.Auth.Keys[0]); err != nil {
		t.Fatal(err)
	}
	lockPathTaken(t, f.dir)
	logged := trustLog(t)
	node, err := New(f.cfg, f.dir, events.New())
	if node != nil {
		node.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "open device private key") {
		t.Fatalf("start without the store lock: %v", err)
	}
	if warned := logged.records(t, storeLockNotTaken); len(warned) != 1 || warned[0]["level"] != "WARN" {
		t.Fatalf("start without the store lock logged %v, want one warning", warned)
	}
}

// A reset that cannot take the store lock refuses and leaves the store
func TestResetRefusesAStoreItCannotLock(t *testing.T) {
	f, digest := resetFixture(t)
	store := filepath.Join(f.dir, trustStoreName)
	before, err := os.ReadFile(store)
	if err != nil {
		t.Fatal(err)
	}
	lockPathTaken(t, f.dir)
	message, err := ResetTrust(f.configPath, f.dir, digest)
	if err == nil || !strings.Contains(err.Error(), "the store cannot be locked") || message != "" {
		t.Fatalf("reset without the store lock: %q, %v", message, err)
	}
	if after, err := os.ReadFile(store); err != nil || !bytes.Equal(after, before) {
		t.Fatalf("refused reset changed the store: %v", err)
	}
}

// A reset holds the store from before it reads it to after it replaces it, and lets go when it ends
func TestResetHoldsTheStoreAcrossItsReplace(t *testing.T) {
	f, digest := resetFixture(t)
	var probed error
	replace := func(path string, body []byte) error {
		lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0600)
		if err != nil {
			return err
		}
		defer lock.Close()
		probed = unix.Flock(int(lock.Fd()), unix.LOCK_SH|unix.LOCK_NB)
		return statefile.ReplaceSynced(path, body)
	}
	if message, err := resetTrust(f.configPath, f.dir, digest, replace); err != nil || !strings.HasPrefix(message, "reset done: ") {
		t.Fatalf("reset: %q, %v", message, err)
	}
	if !errors.Is(probed, unix.EWOULDBLOCK) {
		t.Fatalf("a daemon took the store's lock during the reset's replace: %v", probed)
	}
	holdStore(t, f.dir)
}
