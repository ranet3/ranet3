// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"maps"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// failRetry is how long failTransport gives the read to take the error before it leaves another
const failRetry = 100 * time.Millisecond

// failSharedSocket leaves an error on the IPv4 socket with no peer on port that this process holds, for its next read or send, and reports whether it did
// IP_RECVERR hands such a socket the ICMP error that a datagram to a closed port of the loopback draws
func failSharedSocket(t *testing.T, port uint16) bool {
	t.Helper()
	closed, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	refusing := closed.LocalAddr().(*net.UDPAddr).Port
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		fd, err := strconv.Atoi(entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		// a descriptor closed since the listing, or one that is no socket, answers an error here
		address, err := unix.Getsockname(fd)
		_, peerErr := unix.Getpeername(fd)
		if local, ok := address.(*unix.SockaddrInet4); err != nil || !ok || local.Port != int(port) || peerErr != unix.ENOTCONN {
			continue
		}
		// the node may have closed the socket since the listing, and an error left before and not yet read comes back in place of this send
		if unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_RECVERR, 1) != nil {
			return false
		}
		return unix.Sendto(fd, []byte{0xff}, 0, &unix.SockaddrInet4{Port: refusing, Addr: [4]byte{127, 0, 0, 1}}) == nil
	}
	return false
}

// failTransport fails node's shared socket and waits until node's client reports it
// linux hands a socket's pending error to whichever of its reads and sends comes first, so a send of node's can take it, and it leaves another until a read has
func failTransport(t *testing.T, node *loopbackNode) {
	t.Helper()
	for deadline := time.Now().Add(convergeBudget); ; {
		left := failSharedSocket(t, node.port)
		select {
		case <-node.client.TransportFailed():
			return
		case <-time.After(failRetry):
		}
		if time.Now().After(deadline) {
			t.Fatalf("the read of %s's shared socket did not fail, and an error was left on the socket last: %t", node.name, left)
		}
	}
}

// a listening node whose shared socket fails says so in the hub's one line
// its responder, the session it answered and the dialer whose session ended with the socket say nothing more of it
// bravo dials nobody, so the one session is alpha's dial and bravo's answer, and failing alpha or bravo fails the dialing end or the answering end
func TestFailedSharedSocketIsSaidOnce(t *testing.T) {
	for _, end := range []string{"dialing", "answering"} {
		t.Run(end, func(t *testing.T) {
			alpha, bravo := newLoopbackMesh(t)
			answering := *bravo.cfg
			answering.Dial.To = nil
			setServingConfig(bravo.client, &answering)
			run(t, alpha, bravo)
			waitFor(t, convergeBudget, "alpha's session to bravo", func() bool {
				return len(alpha.client.sessions.paths()) == 1 && len(bravo.client.sessions.paths()) == 1
			})
			node, peer := alpha, bravo
			if end == "answering" {
				node, peer = bravo, alpha
			}
			node.client.dialersMu.Lock()
			responder := node.client.responder
			dialers := slices.Collect(maps.Values(node.client.dialers))
			node.client.dialersMu.Unlock()
			if responder == nil {
				t.Fatalf("%s runs no responder", node.name)
			}

			written := capturedLog(t)
			failTransport(t, node)
			// the responder ends once the sessions it answered did, and a dialer once it is past the session it served
			ended := []chan struct{}{responder.done}
			for _, dialer := range dialers {
				ended = append(ended, dialer.done)
			}
			for _, done := range ended {
				select {
				case <-done:
				case <-time.After(convergeBudget):
					t.Fatalf("%s's responder or a dialer of its runs on after its shared socket failed:\n%s", node.name, strings.Join(written.lines(""), "\n"))
				}
			}

			if got := written.lines("transport socket failed"); len(got) != 1 {
				t.Errorf("%s said its socket failed in %d lines, want 1:\n%s", node.name, len(got), strings.Join(got, "\n"))
			}
			if got := written.lines("responder: "); len(got) != 0 {
				t.Errorf("%s's responder said why it ended: %s", node.name, strings.Join(got, " | "))
			}
			// both ends write to the one log, and the lines of node's own sessions and dials name its peer
			if got := written.lines("peer " + peer.cfg.Node.String()); len(got) != 0 {
				t.Errorf("%s said of its peer after its socket failed: %s", node.name, strings.Join(got, " | "))
			}
		})
	}
}

// a dialer of a node whose shared socket failed dials no more, as one that stood behind the other end's session would once its wait ended
func TestDialerDialsNoSocketThatFailed(t *testing.T) {
	alpha, bravo := newLoopbackMesh(t)
	failTransport(t, alpha)
	written := capturedLog(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		alpha.client.runPeer(alpha.client.ctx, dialTo(t, alpha.cfg, alpha.client.index(), alpha.cfg.Dial.To[0]), &dialer{})
	}()
	select {
	case <-done:
	case <-time.After(convergeBudget):
		t.Fatal("the dialer of a node whose shared socket failed runs on")
	}
	if got := written.lines("peer " + bravo.cfg.Node.String()); len(got) != 0 {
		t.Errorf("the dialer said: %s", strings.Join(got, " | "))
	}
}
