// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package nftables

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

// holding makes each of hs hold the table in ns, as its first write does,
// and forgets ns at the test's end. A namespace of device 0 is none a kernel
// names.
func holding(t *testing.T, ns namespace, hs ...*Hold) {
	t.Helper()
	holders.Lock()
	defer holders.Unlock()
	if _, taken := holders.held[ns]; taken {
		t.Fatalf("the namespace %+v is held already", ns)
	}
	s := &share{}
	for _, h := range hs {
		h.ns = ns
		s.count++
	}
	holders.held[ns] = s
	t.Cleanup(func() {
		holders.Lock()
		delete(holders.held, ns)
		holders.Unlock()
	})
}

// sentKind is the index of the first of requests of the nf_tables message
// kind, -1 for none
func sentKind(requests []Request, kind int) int {
	return slices.IndexFunc(requests, func(r Request) bool { return r.Kind == Command(kind) })
}

// A hold the switch's owner released ends its namespace count. The filter's
// withdrawal deletes only its own chain and set even if its listing misses
// the switch's chain, and the namespace has no holds afterward.
func TestWithdrawalAfterAReleaseClosesNamespaceHold(t *testing.T) {
	var filter, killSwitch Hold
	ns := namespace{ino: 2}
	holding(t, ns, &filter, &killSwitch)
	killSwitch.Release()
	holders.Lock()
	requests := filter.withdrawal(listing{chains: []string{"antispoof"}, sets: []string{"carved4"}}, ownerScope(1))
	filter.release()
	_, left := holders.held[ns]
	holders.Unlock()
	if i := sentKind(requests, unix.NFT_MSG_DELTABLE); i >= 0 {
		t.Errorf("the filter's withdrawal deletes the shared table at %d of %d requests", i, len(requests))
	}
	if sentKind(requests, unix.NFT_MSG_DELCHAIN) < 0 || sentKind(requests, unix.NFT_MSG_DELSET) < 0 {
		t.Errorf("the filter's withdrawal sends %d requests, want its chain and set deleted", len(requests))
	}
	if left {
		t.Error("after the switch's release and the filter's withdrawal the namespace is still held")
	}
}

// netNamespaceShown takes a stat of /proc/self/ns/net that succeeds as showing
// a network namespace of the process's own, and shows none where the link is
// not there, where /proc is missing, where the stat is denied or where it
// fails for anything else
func TestNetNamespaceIsShownOnlyByAStatThatSucceeds(t *testing.T) {
	dir := t.TempDir()
	net := filepath.Join(dir, "net")
	if err := os.WriteFile(net, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	stat := func(path string) error {
		_, err := os.Stat(path)
		return err
	}
	for _, c := range []struct {
		name  string
		err   error
		shown bool
	}{
		{"a link that stats", stat(net), true},
		{"no link", stat(filepath.Join(dir, "absent")), false},
		{"no /proc", stat(filepath.Join(dir, "proc", "self", "ns", "net")), false},
		{"a denied stat", &fs.PathError{Op: "stat", Path: "/proc/self/ns/net", Err: unix.EACCES}, false},
		{"a path through a file", stat(filepath.Join(net, "net")), false},
	} {
		if got := netNamespaceShown(c.err); got != c.shown {
			t.Errorf("with %s, a stat answering %v, a network namespace is shown %v, want %v", c.name, c.err, got, c.shown)
		}
	}
}

