// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	kernelexit "ranet3.com/pkgs/ranet3/internal/egress/kernel"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/nftables"
)

// daemonProcess starts f's daemon as a process of its own, main run on the command line its flags make, and answers it and its log once its control socket answers
func daemonProcess(t *testing.T, f *daemonFiles) (*exec.Cmd, *lockedLog) {
	t.Helper()
	args, err := json.Marshal([]string{"daemon", "--config", f.opts.configPath, "--state-dir", f.opts.stateDir, "--control", f.opts.controlPath})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*daemonSettle)
	t.Cleanup(cancel)
	daemon := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCLIGrammarChild$")
	daemon.Env = append(os.Environ(), "RANET3_TEST_CLI_ARGS="+string(args))
	logged := &lockedLog{}
	daemon.Stdout, daemon.Stderr = logged, logged
	if err := daemon.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if daemon.ProcessState == nil {
			_ = daemon.Process.Kill()
			_ = daemon.Wait()
		}
		t.Logf("the daemon logged:\n%s", logged)
	})
	waitTill(t, "the daemon's control socket", func() bool { return strings.Contains(logged.String(), "control socket listening") })
	return daemon, logged
}

// sharedSocket is a descriptor of this process for the IPv4 socket the sessions of the daemon pid share, the one of its sockets on the daemon's port with no peer
func sharedSocket(t *testing.T, pid int) int {
	t.Helper()
	process, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(process)
	entries, err := os.ReadDir(fmt.Sprintf("/proc/%d/fd", pid))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		number, err := strconv.Atoi(entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		fd, err := unix.PidfdGetfd(process, number, 0)
		if err == unix.EBADF {
			// the daemon closed it since the listing
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		address, err := unix.Getsockname(fd)
		_, peerErr := unix.Getpeername(fd)
		if local, ok := address.(*unix.SockaddrInet4); err == nil && ok && local.Port == daemonPort && peerErr == unix.ENOTCONN {
			return fd
		}
		_ = unix.Close(fd)
	}
	t.Fatalf("the daemon holds no IPv4 socket on port %d", daemonPort)
	return -1
}

// failRead leaves an error on the daemon's shared socket for its next read: IP_RECVERR hands a socket with no peer the ICMP error that a datagram to a closed port of the loopback draws
func failRead(t *testing.T, pid int) {
	t.Helper()
	closed, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port := closed.LocalAddr().(*net.UDPAddr).Port
	_ = closed.Close()
	fd := sharedSocket(t, pid)
	defer unix.Close(fd)
	if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_RECVERR, 1); err != nil {
		t.Fatal(err)
	}
	if err := unix.Sendto(fd, []byte{0xff}, 0, &unix.SockaddrInet4{Port: port, Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		t.Fatal(err)
	}
}

// A daemon whose shared socket can no longer be read ends as one whose tun is gone does: its process exits 1, one line at error names the
// socket's port and the read's error, and the antispoof filter's chains and the kill switch's stay for the next start, whose SIGTERM
// withdraws them. A SIGTERM closes the same socket, and the process then exits 0 with no such line.
func TestDaemonProcessExitsOneOnceItsSharedSocketFails(t *testing.T) {
	claimNamespace(t)
	f := writeDaemon(t, leafCaps)
	was := before(t)

	daemon, logged := daemonProcess(t, f)
	if err := daemon.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := daemon.Wait(); err != nil {
		t.Errorf("the daemon ended with %v after SIGTERM, want exit status 0", err)
	}
	if strings.Contains(logged.String(), "transport socket failed") {
		t.Error("the daemon that SIGTERM stopped logged its socket lost")
	}

	daemon, logged = daemonProcess(t, f)
	failRead(t, daemon.Process.Pid)
	if err := daemon.Wait(); daemon.ProcessState.ExitCode() != 1 {
		t.Errorf("the daemon whose shared socket failed ended with %v, want exit status 1", err)
	}
	var reported []string
	for line := range strings.Lines(logged.String()) {
		if strings.Contains(line, "level=ERROR") {
			reported = append(reported, line)
		}
	}
	want := fmt.Sprintf("level=ERROR msg=\"transport socket failed\" port=%d err=\"transport: read: recvmmsg: %v\"", daemonPort, unix.ECONNREFUSED)
	if len(reported) != 1 || !strings.Contains(reported[0], want) {
		t.Errorf("the daemon logged at error %q, want one line with %s", reported, want)
	}
	nft, err := nftables.Dial()
	if err != nil {
		t.Fatal(err)
	}
	chains, err := nftables.TableChains(nft, unix.NFPROTO_INET, nftables.Table)
	_ = nft.Close()
	for _, chain := range []string{kernelexit.EntryChain, "fallback", "output"} {
		if err != nil || !slices.Contains(chains, chain) {
			t.Errorf("the failed daemon left the chains %q in the table %s (%v), want %s among them", chains, nftables.Table, err, chain)
		}
	}

	var bus atomic.Pointer[events.Bus]
	code := runAsync(f, watched(&bus))
	waitTill(t, "the next start", func() bool { return recorded(&bus, "daemon.started") != 0 })
	signalSelf(t, syscall.SIGTERM)
	if got := exited(t, code); got != 0 {
		t.Errorf("the next start exited %d after SIGTERM", got)
	}
	leftNothing(t, f, was)
}
