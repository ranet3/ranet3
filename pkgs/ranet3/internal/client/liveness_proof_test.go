// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"ranet3.com/pkgs/ranet3/esp"
	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/internal/logtest"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/internal/packet"
)

// ESP proves the peer alive to its session only while the Child SA's replay window refuses a copy of a packet, the window the session's tunnel holds
// RFC 7296 section 2.4: "Receipt of a fresh cryptographically protected message on an IKE SA or any of its Child SAs ensures liveness of the IKE SA and all of its Child SAs."
// with cap.crypto.replay at 0 a copy passes as often as it comes, so no ESP is fresh, and the session reads only IKE, whose Message IDs refuse a copy, as proof
// under a window a copy a party on the path replays is refused and proves nothing, so 2 packets and a copy of the first prove the peer twice
func TestESPProvesThePeerOnlyUnderAReplayWindow(t *testing.T) {
	for _, test := range []struct {
		window uint32
		proofs int
		// copied is whether the copy comes through
		copied bool
	}{
		{esp.DefaultReplayWindow, 2, false},
		{0, 0, true},
	} {
		t.Run(fmt.Sprint(test.window), bubble.Run(func(t *testing.T) {
			c := ecnNode(t)
			const path = "example/gateway:0@0"
			peer := netstack.NewPeer(path, func(int) (netstack.BatchSealer, error) { return nil, errors.New("this peer sends nothing") },
				func([][]byte) error { return nil }, nil)
			t.Cleanup(peer.Close)
			proofs := 0
			child := tunnelChild(1)
			session := &ecnSession{tunnel: &tunnel{replayWindow: test.window}, remote: remoteSA(t, child)}
			session.emit = c.inboundEmit(path, func() { proofs++ }, session.tunnel, peer)
			if err := session.tunnel.install(child); err != nil {
				t.Fatal(err)
			}
			datagrams := session.seal(t, [][]byte{ecnPacket(4, packet.ECT0, 1), ecnPacket(6, packet.ECT0, 2)})
			// the session decrypts a datagram where it lies, so the copy is taken before
			replayed := slices.Clone(datagrams[0])
			for i, left := range session.deliver(datagrams, nil) {
				if left == nil {
					t.Fatalf("packet %d did not come through", i)
				}
			}
			if copied := session.deliver([][]byte{replayed}, nil)[0] != nil; copied != test.copied {
				t.Fatalf("under a replay window of %d the copy came through %v, want %v", test.window, copied, test.copied)
			}
			if proofs != test.proofs {
				t.Errorf("2 packets and a copy of the first under a replay window of %d proved the peer %d times, want %d", test.window, proofs, test.proofs)
			}
		}))
	}
}

// a batch proves the peer at its first packet that passes Frame, before the emit takes that packet up, and once more where others passed, not before the emit has taken up the last of them,
// whatever fails around them, and both before the batch goes to the tun, whose writer can block
// a batch in which none passes proves nothing
func TestBatchProvesThePeerAtItsFirstPassingPacketAndAfterItsLast(t *testing.T) {
	// a letter is one packet of the batch, each under an outer CE: P is delivered marked CE, D passes Frame and is dropped after it for being Not-ECT, and F fails its ICV
	for _, batch := range []string{"P", "PPP", "D", "DP", "PD", "FPF", "PFFF", "PPFPFF", "F", "FFF"} {
		t.Run(batch, bubble.Run(func(t *testing.T) {
			c := ecnNode(t)
			written := &routeTun{}
			c.Mesh = netstack.NewOnDevice(written)
			t.Cleanup(c.Mesh.Close)
			c.Mesh.Routes.Set(netip.Prefix{}, netip.MustParsePrefix("198.51.100.1/32"), netstack.Local)
			const path = "example/gateway:0@0"
			peer := netstack.NewPeer(path, func(int) (netstack.BatchSealer, error) { return nil, errors.New("this peer sends nothing") },
				func([][]byte) error { return nil }, nil)
			t.Cleanup(peer.Close)
			child := tunnelChild(1)
			session := &ecnSession{tunnel: &tunnel{replayWindow: esp.DefaultReplayWindow}, remote: remoteSA(t, child)}
			var results []inboundDecrypted
			first, last := strings.IndexAny(batch, "PD"), strings.LastIndexByte(batch, 'P')
			want := min(2, strings.Count(batch, "P")+strings.Count(batch, "D"))
			// taken reports whether the emit has marked the delivered packet i where it lies, which says it has taken it up
			taken := func(i int) bool {
				plain, _, err := results[i].Plaintext()
				if err != nil {
					t.Fatal(err)
				}
				inner, _ := packet.Payload(plain)
				return fieldOf(inner) == packet.CE
			}
			proofs := 0
			session.emit = c.inboundEmit(path, func() {
				proofs++
				if got := written.taken(); len(got) != 0 {
					t.Errorf("the peer was proven after %d packets of the batch went to the tun", len(got))
				}
				if proofs == 1 && first >= 0 && batch[first] == 'P' && taken(first) {
					t.Errorf("the peer was first proven after the emit took up packet %d, the first that passes", first)
				}
				if proofs == want && want == 2 && last >= 0 && !taken(last) {
					t.Errorf("the peer was last proven before the emit took up packet %d, the last it delivers", last)
				}
			}, session.tunnel, peer)
			if err := session.tunnel.install(child); err != nil {
				t.Fatal(err)
			}
			inner := make([][]byte, len(batch))
			outer := make([]inboundECN, len(batch))
			for i, kind := range batch {
				field := packet.ECT0
				if kind == 'D' {
					field = packet.NotECT
				}
				inner[i], outer[i] = ecnPacket(4, field, uint16(i)), packet.CE
			}
			datagrams := session.seal(t, inner)
			for i, kind := range batch {
				if kind == 'F' {
					datagrams[i][len(datagrams[i])-1] ^= 1
				}
			}
			results = session.tunnel.decryptBatch(datagrams, nil)
			session.emit(results, outer, nil)
			if proofs != want {
				t.Errorf("the batch %s proved the peer %d times, want %d", batch, proofs, want)
			}
			delivered := uint64(strings.Count(batch, "P"))
			// one the emit proved the peer after would have been taken above
			if got := len(written.taken()); proofs > 0 && uint64(got) != delivered {
				t.Errorf("the batch %s wrote %d packets to the tun, want %d", batch, got, delivered)
			}
			if counts := espCounts(t, c); counts.InboundPackets != delivered || counts.InboundDropped != uint64(len(batch))-delivered {
				t.Errorf("the batch %s had %d packets delivered and %d dropped", batch, counts.InboundPackets, counts.InboundDropped)
			}
		}))
	}
}

// holdingLog stops at the speaker's warning of a malformed packet, which it logs under its lock, until release closes, and discards every record
type holdingLog struct {
	slog.Handler
	held, release chan struct{}
}

func (h holdingLog) Handle(_ context.Context, record slog.Record) error {
	if record.Message == "babel dropped a malformed packet" {
		close(h.held)
		<-h.release
	}
	return nil
}

// waitingInSpeaker reports whether a session's emit waits for the speaker's lock to hand it a Babel packet
func waitingInSpeaker() bool {
	stacks := make([]byte, stackDumpSize)
	n := runtime.Stack(stacks, true)
	for goroutine := range strings.SplitSeq(string(stacks[:n]), "\n\n") {
		if strings.Contains(goroutine, "sync.(*Mutex).Lock") && strings.Contains(goroutine, "(*Speaker).receive(") && strings.Contains(goroutine, "(*Client).inboundEmit") {
			return true
		}
	}
	return false
}

// the emit hands a Babel packet to the speaker, which waits for its lock, so the peer is proven before that payload work
// a liveness deadline that falls in the wait then finds the proof of a packet that already passed Frame
func TestBatchProvesThePeerBeforeItWaitsForTheSpeaker(t *testing.T) {
	c := ecnNode(t)
	held, release := make(chan struct{}), make(chan struct{})
	logtest.SetDefault(t, slog.New(holdingLog{slog.NewTextHandler(io.Discard, nil), held, release}))
	const path = "example/gateway:0@0"
	peer := netstack.NewPeer(path, func(int) (netstack.BatchSealer, error) { return nil, errors.New("this peer sends nothing") },
		func([][]byte) error { return nil }, nil)
	t.Cleanup(peer.Close)
	child := tunnelChild(1)
	session := &ecnSession{tunnel: &tunnel{replayWindow: esp.DefaultReplayWindow}, remote: remoteSA(t, child)}
	var proofs atomic.Int32
	session.emit = c.inboundEmit(path, func() { proofs.Add(1) }, session.tunnel, peer)
	if err := session.tunnel.install(child); err != nil {
		t.Fatal(err)
	}
	var running sync.WaitGroup
	unhold := sync.OnceFunc(func() {
		close(release)
		running.Wait()
	})
	defer unhold()
	// its checksum is wrong, so the speaker warns of it under its lock
	malformed := babelPacket()
	malformed[len(malformed)-1] ^= 1
	running.Go(func() { c.speaker.Receive(peer, malformed) })
	waitFor(t, convergeBudget, "the speaker to hold its lock", func() bool {
		select {
		case <-held:
			return true
		default:
			return false
		}
	})
	datagrams := session.seal(t, [][]byte{babelPacket(), ecnPacket(4, packet.ECT0, 1)})
	running.Go(func() { session.deliver(datagrams, nil) })
	waitFor(t, convergeBudget, "the emit to wait for the speaker's lock", waitingInSpeaker)
	if got := proofs.Load(); got != 1 {
		t.Errorf("with the emit waiting for the speaker's lock the peer was proven %d times, want 1", got)
	}
	unhold()
	if got := proofs.Load(); got != 2 {
		t.Errorf("a batch of 2 packets proved the peer %d times, want 2", got)
	}
}
