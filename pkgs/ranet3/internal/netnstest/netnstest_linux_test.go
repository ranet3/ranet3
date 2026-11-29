// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package netnstest

import (
	"os"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestMain(m *testing.M) { Main(m) }

// namespaceOf is the network namespace of the calling thread
func namespaceOf(t *testing.T) string {
	t.Helper()
	link, err := os.Readlink(threadNamespace)
	if err != nil {
		t.Fatal(err)
	}
	return link
}

// escapedNamespace is the network namespace a goroutine the caller starts runs in
func escapedNamespace(t *testing.T) string {
	t.Helper()
	type read struct {
		link string
		err  error
	}
	escaped := make(chan read, 1)
	go func() {
		link, err := os.Readlink(threadNamespace)
		escaped <- read{link, err}
	}()
	got := <-escaped
	if got.err != nil {
		t.Fatal(got.err)
	}
	return got.link
}

// a goroutine a root test starts after EnterEmpty runs on another thread, in the namespace of the process, which Main
// made apart from the namespace the run started in
func TestGoroutineAfterEnterEmptyRunsOutsideTheNamespaceTheRunStartedIn(t *testing.T) {
	EnterEmpty(t)
	if escaped := escapedNamespace(t); escaped == runOrigin {
		t.Fatalf("a goroutine the test started runs in %s, the network namespace the run started in", escaped)
	}
}

// the body RunIsolated runs, a goroutine it starts and EnterEmpty in it all run in one network namespace, which is
// neither the namespace the run started in nor that of the process that started the body's
func TestRunIsolatedRunsTheGoroutinesOfItsBodyInItsNamespace(t *testing.T) {
	RunIsolated(t, func(t *testing.T) {
		EnterEmpty(t)
		own := namespaceOf(t)
		parent, _, _ := strings.Cut(os.Getenv(isolatedTest), " ")
		if own == runOrigin || own == parent {
			t.Fatalf("the body runs in %s, and the run started in %s and the process that started the body in %s", own, runOrigin, parent)
		}
		if escaped := escapedNamespace(t); escaped != own {
			t.Fatalf("a goroutine the body started runs in %s, and the body in %s", escaped, own)
		}
	})
}

// the refusal of a namespace that holds a route is the only such check of the root tests that enter through EnterEmpty
// a loopback that is up holds the local routes of 127.0.0.1 and ::1, so a namespace with a route is one the refusal must see
func TestRouteRefusalSeesTheRoutesOfALoopbackThatIsUp(t *testing.T) {
	EnterEmpty(t)
	err := holdsNoRoute()
	if err == nil || !strings.Contains(err.Error(), "already holds routes") {
		t.Fatalf("a namespace whose loopback is up was answered %v, want the refusal for a held route", err)
	}
}

// an unreachable route needs no link, so a namespace with every link down and no address can still hold one
// the process's own namespace is taken only when it holds none
func TestClaimProcessRefusesANamespaceThatHoldsARoute(t *testing.T) {
	EnterEmptyLoopbackDown(t)
	netlink, err := OpenNetlink()
	if err != nil {
		t.Fatal(err)
	}
	defer netlink.Close()
	header := []byte{unix.AF_INET, 24, 0, 0, unix.RT_TABLE_MAIN, unix.RTPROT_BOOT, unix.RT_SCOPE_UNIVERSE, unix.RTN_UNREACHABLE, 0, 0, 0, 0}
	body := slices.Concat(header, Attr(unix.RTA_DST, []byte{192, 0, 2, 0}))
	if err := netlink.Request(unix.RTM_NEWROUTE, unix.NLM_F_CREATE|unix.NLM_F_EXCL, body); err != nil {
		t.Fatalf("add an unreachable route: %v", err)
	}
	_, err = ClaimProcess()
	if err == nil || !strings.Contains(err.Error(), "already holds routes") {
		t.Fatalf("a namespace holding a route was answered %v, want the refusal for a held route", err)
	}
}
