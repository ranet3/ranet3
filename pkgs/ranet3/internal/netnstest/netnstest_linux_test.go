// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package netnstest

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// threadAnswer is how long a test waits for Do, which has nothing to wait for but the function
	threadAnswer = 10 * time.Second
	// lateCalls is enough calls that one answered at random shows
	lateCalls = 1000
)

func TestMain(m *testing.M) {
	if os.Getenv("RANET3_FENCE_UID") != "" && os.Getenv(startedLoopback) == "" {
		if err := syscall.Setresuid(1000, 0, 0); err != nil {
			fmt.Fprintln(os.Stderr, "netnstest: set mismatched ids:", err)
			os.Exit(77)
		}
	}
	Main(m)
}

func TestNeedsFenceForEffectivePrivilege(t *testing.T) {
	for _, test := range []struct {
		name string
		euid int
		caps uint32
		want bool
	}{
		{"effective root with a nonroot real uid", 0, 0, true},
		{"effective network administration", 1000, 1 << unix.CAP_NET_ADMIN, true},
		{"no effective network administration", 1000, 0, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := needsFence(test.euid, test.caps); got != test.want {
				t.Fatalf("effective uid %d and capabilities %#x: fence %v, want %v", test.euid, test.caps, got, test.want)
			}
		})
	}
}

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

// refusal is a testing.TB whose Fatal and Fatalf keep what they were told and end the goroutine, as a test's do
type refusal struct {
	testing.TB
	told string
}

func (r *refusal) Helper()        {}
func (r *refusal) Cleanup(func()) {}
func (r *refusal) Fatal(args ...any) {
	r.told = fmt.Sprint(args...)
	runtime.Goexit()
}
func (r *refusal) Fatalf(format string, args ...any) {
	r.told = fmt.Sprintf(format, args...)
	runtime.Goexit()
}

// failure is the test itself, but for a failure, which it keeps from the test, and Fatal ends the goroutine as a test's does
type failure struct {
	testing.TB
	failed atomic.Bool
}

func (f *failure) Errorf(string, ...any) { f.failed.Store(true) }
func (f *failure) Fatal(...any) {
	f.failed.Store(true)
	runtime.Goexit()
}

// answer returns the answer of Do for f, and fails the test where Do does not return
func (n *Thread) answer(t *testing.T, f func() error) error {
	t.Helper()
	answered := make(chan error, 1)
	go func() { answered <- n.Do(f) }()
	select {
	case err := <-answered:
		return err
	case <-time.After(threadAnswer):
		t.Fatal("Do did not return")
		return nil
	}
}

// a function that ends the goroutine of its thread leaves nobody to answer Do, neither that call nor one after it
func TestDoReturnsWhereAFunctionEndsItsThread(t *testing.T) {
	for how, end := range map[string]func(testing.TB){
		"Fatal":  func(tb testing.TB) { tb.Fatal("a failure on the thread") },
		"Goexit": func(testing.TB) { runtime.Goexit() },
	} {
		for made, thread := range map[string]func(testing.TB) *Thread{
			"StartThread": StartThread,
			"JoinThread":  func(tb testing.TB) *Thread { return JoinThread(tb, StartThread(tb).Path) },
		} {
			t.Run(how+" on a thread of "+made, func(t *testing.T) {
				EnterEmpty(t)
				tb := &failure{TB: t}
				n := thread(tb)
				failed := errors.New("the function's own error")
				if first, second := n.answer(t, func() error { return failed }), n.answer(t, func() error { return nil }); first != failed || second != nil || tb.failed.Load() {
					t.Fatalf("functions that return were answered %v and %v, and the test failed: %v", first, second, tb.failed.Load())
				}
				if err := n.answer(t, func() error { end(tb); return nil }); err == nil || !tb.failed.Load() {
					t.Errorf("the function that ended its thread was answered %v, and the test failed: %v, want an error and a failure", err, tb.failed.Load())
				}
				ran := false
				if err := n.answer(t, func() error { ran = true; return nil }); err == nil || ran {
					t.Errorf("a function for a thread that ended ran: %v, and was answered %v, want an error", ran, err)
				}
			})
		}
	}
}

// a goroutine that outlives its test and calls Do has to show, each time and not at random
func TestDoPanicsOnceTheTestOfItsThreadIsOver(t *testing.T) {
	EnterEmpty(t)
	var n *Thread
	t.Run("thread", func(t *testing.T) { n = StartThread(t) })
	for call := range lateCalls {
		if err, panicked := n.late(); !panicked {
			t.Fatalf("call %d after the test of the thread was answered %v, want a panic", call, err)
		}
	}
}

// late calls Do and reports whether it panicked
func (n *Thread) late() (err error, panicked bool) {
	defer func() { panicked = recover() != nil }()
	return n.Do(func() error { return nil }), false
}

// under root a process Main did not start outside the namespace its run started in refuses every way into a network
// namespace, before it moves a thread or reads the namespace
func TestEnterEmptyAndItsSiblingsRefuseUnderRootOutsideMain(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the refusal holds under root alone")
	}
	was := fenced
	fenced = false
	t.Cleanup(func() { fenced = was })
	for name, enter := range map[string]func(testing.TB){
		"EnterEmpty":             EnterEmpty,
		"EnterEmptyLoopbackDown": EnterEmptyLoopbackDown,
		"StartThread":            func(tb testing.TB) { StartThread(tb) },
		"JoinThread":             func(tb testing.TB) { JoinThread(tb, threadNamespace) },
		"EnterEmptyNetwork": func(tb testing.TB) {
			runtime.LockOSThread()
			if err := EnterEmptyNetwork(); err != nil {
				tb.Fatal(err)
			}
		},
		"ClaimProcess": func(tb testing.TB) {
			if _, err := ClaimProcess(); err != nil {
				tb.Fatal(err)
			}
		},
	} {
		r := &refusal{}
		done := make(chan struct{})
		go func() {
			defer close(done)
			enter(r)
		}()
		<-done
		if !strings.Contains(r.told, "refusing a network namespace under root in a process netnstest.Main did not start") {
			t.Errorf("%s outside Main was told %q, want the refusal", name, r.told)
		}
	}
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
