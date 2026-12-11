// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package netnstest

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// fenceHelper names the part TestFenceHelper plays in a process a test of this file starts
	fenceHelper = "RANET3_FENCE_HELPER"
	// leftPriority is the priority of the rule a helper leaves behind
	leftPriority = 4321
)

// TestFenceHelper runs as a child-process helper when fenceHelper names a role. Without one it passes, except in a
// process RunIsolated started, where a pass would read as its body's
func TestFenceHelper(t *testing.T) {
	role := os.Getenv(fenceHelper)
	switch role {
	case "":
		if _, marked := os.LookupEnv(isolatedTest); marked {
			t.Fatal("the process RunIsolated started for the helper names no role")
		}
		return
	case "says where its run started":
		fmt.Printf("fence helper: the run started in %s\n", runOrigin)
		fmt.Printf("fence helper: real uid %d, effective uid %d\n", os.Getuid(), os.Geteuid())
	case "waits":
		time.Sleep(time.Minute)
	case "starts a helper in the initial network namespace":
		startInInitialNamespace(t)
	case "is killed":
		if err := syscall.Kill(os.Getpid(), syscall.SIGKILL); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		t.Fatal("the process outlived its kill")
	case "leaves a rule":
		leaveRule(t, leftPriority)
	case "leaves the down set":
		leaveRule(t, downMain)
		leaveRule(t, downRefused)
	case "claims and leaves the down set":
		if skip, err := ClaimProcess(); skip != "" || err != nil {
			t.Fatalf("claim the namespace of the process: %q %v", skip, err)
		}
		leaveRule(t, downMain)
		leaveRule(t, downRefused)
		fmt.Println("fence helper: left the down set in the namespace it claimed")
	case "says whether it is fenced":
		fmt.Printf("fence helper: fenced %v\n", fenced)
	case "fails", "fails after a pass line", "skips", "leaves a rule isolated", "leaves the down set isolated":
		RunIsolated(t, func(t *testing.T) {
			switch role {
			case "fails":
				t.Error("the body fails")
			case "fails after a pass line":
				fmt.Printf("--- PASS: %s (0.00s)\n", t.Name())
				t.Error("the body fails")
			case "skips":
				t.Skip("the body skips")
			case "leaves a rule isolated":
				leaveRule(t, leftPriority)
			case "leaves the down set isolated":
				leaveRule(t, downMain)
				leaveRule(t, downRefused)
				fmt.Println("fence helper: left the down set in the namespace RunIsolated made")
			default:
				t.Fatalf("no part %q", role)
			}
		})
	default:
		t.Fatalf("no part %q", role)
	}
}

func TestFenceHelperRejectsUnknownRole(t *testing.T) {
	const role = "unknown role"
	out, code := runHelper(t, role, false, nil)
	if code != 1 || !regexp.MustCompile(`(?m)^--- FAIL: TestFenceHelper \(`).MatchString(out) ||
		!strings.Contains(out, `no part "`+role+`"`) {
		t.Errorf("the helper with an unknown role exited %d, want 1 with its test failed on the unknown role:\n%s", code, out)
	}
}

// leaveRule writes a rule of the reconciler's protocol at priority in the network namespace of the calling thread and
// leaves it
func leaveRule(t *testing.T, priority uint32) {
	t.Helper()
	netlink, err := OpenNetlink()
	if err != nil {
		t.Fatal(err)
	}
	defer netlink.Close()
	// struct fib_rule_hdr, to the main table
	header := []byte{unix.AF_INET, 0, 0, 0, unix.RT_TABLE_MAIN, 0, 0, unix.FR_ACT_TO_TBL, 0, 0, 0, 0}
	body := slices.Concat(header, Attr(unix.FRA_PRIORITY, U32(priority)), Attr(unix.FRA_PROTOCOL, []byte{reconcilerProtocol}))
	if err := netlink.Request(unix.RTM_NEWRULE, unix.NLM_F_CREATE|unix.NLM_F_EXCL, body); err != nil {
		t.Fatalf("write a rule of protocol %d: %v", reconcilerProtocol, err)
	}
}

// runHelper runs TestFenceHelper as role in a process of this binary, made with attr, and answers its output and its
// exit status. A fresh process carries none of this run's markers and starts a run of its own, and any other is a
// process of this run.
func runHelper(t *testing.T, role string, fresh bool, attr *syscall.SysProcAttr) (string, int) {
	t.Helper()
	helper := exec.CommandContext(t.Context(), "/proc/self/exe", "-test.run=^TestFenceHelper$", "-test.count=1", "-test.v")
	helper.SysProcAttr = attr
	for _, variable := range os.Environ() {
		if !fresh || !strings.HasPrefix(variable, "RANET3_NETNS_") {
			helper.Env = append(helper.Env, variable)
		}
	}
	helper.Env = append(helper.Env, fenceHelper+"="+role)
	out, err := helper.CombinedOutput()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return string(out), 0
	case errors.As(err, &exit):
		return string(out), exit.ExitCode()
	case attr != nil:
		t.Skipf("no process was made for the helper that %s (%v)", role, err)
	}
	t.Fatalf("run the helper that %s: %v", role, err)
	return "", 0
}

// under root a process that cannot trace the origin marker back to the process that started its run fences nothing,
// and the refusal stands: a marker naming the namespace the process runs in, one naming a namespace its process does
// not run in, one naming this process or no process, one naming init, which runs another executable, and one naming
// no process at all. A process outside the initial user namespace that may not read init takes init's marker for
// traced, as it takes any ancestor it may not read, and runs in place in a namespace its own user namespace owns. The
// marker Main set fences the process.
func TestMainFencesNoProcessThatCannotTraceTheOriginMarker(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the fence holds under root alone")
	}
	here := namespaceOf(t)
	marker := os.Getenv(originNamespace)
	if _, _, traced := tracedOrigin(here); !traced {
		t.Fatalf("the marker %q Main set does not fence %s", marker, here)
	}
	origin, starter, _ := strings.Cut(marker, " ")
	initial, err := initialNamespace()
	if err != nil {
		t.Fatal(err)
	}
	_, readInit := os.Stat("/proc/1/exe")
	initUnread := errors.Is(readInit, os.ErrPermission) && outsideInitialUser()
	was := fenced
	t.Cleanup(func() { fenced = was })
	for name, forged := range map[string]string{
		"the namespace the process runs in":       here + " " + starter,
		"a namespace its process does not run in": "net:[1] " + starter,
		"this process":                        origin + " " + strconv.Itoa(os.Getpid()),
		"no process":                          origin + " 0",
		"init, which runs another executable": initial + " 1",
		"no process at all":                   origin,
	} {
		t.Setenv(originNamespace, forged)
		_, _, fenced = tracedOrigin(here)
		refusal := unfenced()
		if forged == initial+" 1" && initUnread {
			if refusal != nil {
				t.Errorf("under the marker %q, %s, which this process may not read, the refusal reads %v, want none", forged, name, refusal)
			}
			continue
		}
		if refusal == nil || !strings.Contains(refusal.Error(), "refusing a network namespace under root") {
			t.Errorf("under the marker %q, %s, the refusal reads %v", forged, name, refusal)
		}
	}
}

// a marker for the test that the parent of this process did not set runs no body here, and RunIsolated refuses it:
// one naming the process that started the run, which runs where the run started, one naming a namespace its process
// does not run in, one naming this process, and one naming no process
func TestRunIsolatedRefusesAMarkerItsParentDidNotSet(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("RunIsolated runs a body under root alone")
	}
	here := namespaceOf(t)
	origin, _, _ := strings.Cut(os.Getenv(originNamespace), " ")
	// the first thread of a process has the process's pid for its id
	parent := strconv.Itoa(os.Getppid()) + " " + strconv.Itoa(os.Getppid())
	for name, forged := range map[string]string{
		"the process that started the run":        origin + " " + parent + " " + t.Name(),
		"a namespace its process does not run in": "net:[1] " + parent + " " + t.Name(),
		"this process": here + " " + strconv.Itoa(os.Getpid()) + " " + strconv.Itoa(unix.Gettid()) + " " + t.Name(),
		"no process":   t.Name(),
	} {
		t.Setenv(isolatedTest, forged)
		if link, err := isolatedBy(t.Name(), here); err == nil || !strings.HasPrefix(err.Error(), "refusing the marker") {
			t.Errorf("the marker %q, %s, was answered %q and %v, want a refusal", forged, name, link, err)
		}
	}
}

// RunIsolated fails its test unless the process it starts passed it: where the body failed, where the body failed after
// printing a line that reads as the test's pass, and where the body skipped, which leaves that process's exit well
func TestRunIsolatedFailsUnlessItsProcessPassedTheTest(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("RunIsolated runs a body under root alone")
	}
	failed := regexp.MustCompile(`(?m)^--- FAIL: TestFenceHelper \(`)
	for role, want := range map[string]string{
		"fails":                   "the run in a network namespace of its own ended with exit status 1",
		"fails after a pass line": "the run in a network namespace of its own ended with exit status 1",
		"skips":                   "the run in a network namespace of its own passed no TestFenceHelper",
	} {
		out, code := runHelper(t, role, false, nil)
		if code != 1 || !failed.MatchString(out) || !strings.Contains(out, want) {
			t.Errorf("the helper whose body %s exited %d, want 1 with its test failed on %q:\n%s", role, code, want, out)
		}
	}
}

// the process Main starts and the process RunIsolated starts each fail the run where its tests passed and left in its
// network namespace a mark checks/netlink reads, here a rule of the reconciler's protocol, since the namespace goes
// with the process and no check outside it reads the namespace
func TestMainAndRunIsolatedFailWhereTheTestsLeaveARule(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("Main and RunIsolated make a network namespace under root alone")
	}
	passed := regexp.MustCompile(`(?m)^\s*--- PASS: TestFenceHelper \(`)
	want := fmt.Sprintf("netnstest: the tests left a rule of protocol %d at ipv4 priority %d", reconcilerProtocol, leftPriority)
	for role, fresh := range map[string]bool{"leaves a rule": true, "leaves a rule isolated": false} {
		out, code := runHelper(t, role, fresh, nil)
		if code != 1 || !passed.MatchString(out) || !strings.Contains(out, want) {
			t.Errorf("the helper that %s exited %d, want 1 with its test passed and %q:\n%s", role, code, want, out)
		}
	}
}

func TestMainFencesMismatchedIDs(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("changing real uid needs effective root")
	}
	helper := helperCommand(t, "TestFenceHelper", "says where its run started", "RANET3_FENCE_UID=1")
	out, err := helper.CombinedOutput()
	if exit, ok := err.(*exec.ExitError); ok && exit.ExitCode() == 77 {
		t.Skip("this user namespace maps no nonroot uid")
	}
	if err != nil {
		t.Fatal(err, string(out))
	}
	start := "fence helper: the run started in " + namespaceOf(t) + "\n"
	if !strings.Contains(string(out), start) || !strings.Contains(string(out), "fence helper: real uid 1000, effective uid 0") || !strings.Contains(string(out), "netnstest: the tests run in ") {
		t.Fatalf("mismatched ids did not fence the fresh process:\n%s", out)
	}
}

// a signal that ends the process Main starts ends the run with 128 and the signal's number, as a shell gives, and Main
// names the signal
func TestMainExitsWith128AndTheNumberOfTheSignalThatEndedTheTests(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("Main starts a process under root alone")
	}
	out, code := runHelper(t, "is killed", true, nil)
	if want := 128 + int(syscall.SIGKILL); code != want || !strings.Contains(out, "ended on killed (signal 9)") {
		t.Errorf("the helper a SIGKILL ended exited %d, want %d with the signal named:\n%s", code, want, out)
	}
}

// a process of the run that a test starts in a user namespace of its own, as root there, may read nothing of the
// process that started the run, and runs its tests in place, fenced, rather than in a network namespace Main makes
func TestMainRunsAProcessOfItsRunInAUserNamespaceInPlace(t *testing.T) {
	out, code := runHelper(t, "says whether it is fenced", false, &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
	})
	if code != 0 || !strings.Contains(out, "fence helper: fenced true") || strings.Contains(out, "netnstest: the tests run in") {
		t.Errorf("the helper in a user namespace of its own exited %d, want 0 with its tests run in place and fenced:\n%s", code, out)
	}
}

// the down set a reconciler leaves when it stops holds the overlay's prefixes by design, so a namespace a test took for
// its own, RunIsolated's or one ClaimProcess took, may hold it at the end, and the namespace a binary's tests share
// may not
func TestOnlyANamespaceATestTookMayHoldTheDownSet(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("Main and RunIsolated make a network namespace under root alone")
	}
	// a fresh run in a namespace of its own whose loopback is down, which Main's process mirrors and ClaimProcess takes
	for role, run := range map[string]struct {
		attr *syscall.SysProcAttr
		done string
	}{
		"leaves the down set isolated":   {nil, "fence helper: left the down set in the namespace RunIsolated made"},
		"claims and leaves the down set": {&syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}, "fence helper: left the down set in the namespace it claimed"},
	} {
		if out, code := runHelper(t, role, run.attr != nil, run.attr); code != 0 || !strings.Contains(out, run.done) {
			t.Errorf("the helper that %s exited %d, want 0 with %q:\n%s", role, code, run.done, out)
		}
	}
	want := fmt.Sprintf("netnstest: the tests left a rule of protocol %d at ipv4 priority %d", reconcilerProtocol, downMain)
	if out, code := runHelper(t, "leaves the down set", true, nil); code != 1 || !strings.Contains(out, want) {
		t.Errorf("the helper that leaves the down set where the tests share the namespace exited %d, want 1 with %q:\n%s", code, want, out)
	}
}
