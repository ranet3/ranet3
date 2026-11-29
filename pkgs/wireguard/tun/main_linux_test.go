// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: MIT

package tun

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

const (
	// fenceMarker names, in a process TestMain started, the network namespace and the pid of the process that started it
	fenceMarker = "WIREGUARD_TUN_TEST_FENCE"
	// capNetAdmin is the bit of CAP_NET_ADMIN, which making a tun needs, in a capability set
	capNetAdmin = 12
)

// fenced is set in a process TestMain started in a network namespace of its own
var fenced bool

// TestMain runs the tests, which make real tuns, some of them persistent, in a network namespace of their own wherever
// this process may make a tun: it runs none itself, starts the binary again with its arguments in a process that clone
// made in a new network namespace, which goes with that process and every tun left in it, and exits with that process's
// status, or with 128 and the number of the signal that ended it. It fails where no such process is made. That process
// runs the tests only where its parent set its marker and runs this executable in the namespace the marker names, and a
// process that may make no tun runs them in place, where the tests that need one skip.
func TestMain(m *testing.M) {
	os.Exit(fence(m))
}

func fence(m *testing.M) int {
	here, err := os.Readlink("/proc/thread-self/ns/net")
	if err != nil {
		fmt.Fprintf(os.Stderr, "tun: read the network namespace of this process: %v\n", err)
		return 1
	}
	origin, starter, marked := strings.Cut(os.Getenv(fenceMarker), " ")
	if marked && starter == strconv.Itoa(os.Getppid()) {
		if err := startedBy(os.Getppid(), origin, here); err != nil {
			fmt.Fprintf(os.Stderr, "tun: refusing to run the tests in %s: %v\n", here, err)
			return 1
		}
		fenced = true
		fmt.Fprintf(os.Stderr, "tun: the tests run in %s, a new network namespace, and the run started in %s\n", here, origin)
		return m.Run()
	}
	if !mayMakeTUN() {
		return m.Run()
	}
	child := exec.Command("/proc/self/exe", os.Args[1:]...)
	child.Args[0] = os.Args[0]
	child.Stdin, child.Stdout, child.Stderr = os.Stdin, os.Stdout, os.Stderr
	for _, variable := range os.Environ() {
		if !strings.HasPrefix(variable, fenceMarker+"=") {
			child.Env = append(child.Env, variable)
		}
	}
	child.Env = append(child.Env, fmt.Sprintf("%s=%s %d", fenceMarker, here, os.Getpid()))
	child.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET, Pdeathsig: syscall.SIGKILL}
	if err := child.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "tun: refusing to run the tests in %s, where this process may make a tun, since no process was made in a new network namespace: %v\n", here, err)
		return 1
	}
	err = child.Wait()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0
	case !errors.As(err, &exit):
	case exit.Exited():
		return exit.ExitCode()
	default:
		if status, ok := exit.Sys().(syscall.WaitStatus); ok && status.Signaled() {
			// a shell's status for a command a signal ended
			code := 128 + int(status.Signal())
			fmt.Fprintf(os.Stderr, "tun: the process running the tests in a new network namespace ended on %v (signal %d), and this one exits with %d, 128 and its number\n", status.Signal(), int(status.Signal()), code)
			return code
		}
	}
	fmt.Fprintf(os.Stderr, "tun: the process running the tests in a new network namespace ended with %v\n", err)
	return 1
}

// startedBy fails unless process parent, this one's, runs this executable in origin, the namespace its marker names, and
// this process runs in here, another
func startedBy(parent int, origin, here string) error {
	if origin == here {
		return fmt.Errorf("the marker names %s, where this process runs", origin)
	}
	self, err := os.Stat("/proc/self/exe")
	if err != nil {
		return err
	}
	other, err := os.Stat(fmt.Sprintf("/proc/%d/exe", parent))
	if err != nil {
		return err
	}
	if !os.SameFile(self, other) {
		return fmt.Errorf("process %d, which set the marker, runs another executable", parent)
	}
	// the process that started the run runs no test, so no thread of it entered another namespace, and /proc names the
	// namespace of its first thread for it
	link, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/net", parent))
	if err != nil {
		return err
	}
	if link != origin {
		return fmt.Errorf("process %d, which set the marker, runs in %s, not in %s", parent, link, origin)
	}
	return nil
}

// mayMakeTUN says whether this process may make a tun in its network namespace: it runs as root or holds CAP_NET_ADMIN,
// or its capabilities cannot be read
func mayMakeTUN() bool {
	if os.Geteuid() == 0 {
		return true
	}
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return true
	}
	for _, line := range strings.Split(string(status), "\n") {
		if effective, ok := strings.CutPrefix(line, "CapEff:"); ok {
			capabilities, err := strconv.ParseUint(strings.TrimSpace(effective), 16, 64)
			return err != nil || capabilities&(1<<capNetAdmin) != 0
		}
	}
	return true
}

// a process that may make a tun runs the tests in the network namespace TestMain made for them, apart from the one the
// run started in
func TestTestsThatMayMakeATunRunInANamespaceOfTheirOwn(t *testing.T) {
	if !mayMakeTUN() {
		t.Skip("this process may make no tun, so the tests run where the run started")
	}
	here, err := os.Readlink("/proc/thread-self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	origin, _, _ := strings.Cut(os.Getenv(fenceMarker), " ")
	if !fenced || origin == "" || origin == here {
		t.Fatalf("the tests run in %s, fenced %v, and the run started in %q", here, fenced, origin)
	}
}
