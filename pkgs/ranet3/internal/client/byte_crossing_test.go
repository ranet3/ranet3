// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"math"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/esp"
	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/internal/bubble"
)

const (
	// limitedPackets is how many packets of the smallest size fit a byte lifetime, and limitedLasts how long an SA carries one flow of them
	// the tenth of limitedLasts left past 90 percent is less than the 2.5 seconds a refused rekey holds the next one at least
	limitedPackets, limitedLasts = 100, 20 * time.Second
	limitedPacketBytes           = 36
	// limitedDelay is the one-way delay of the path, and limitedLag how long after an ESP packet the request arrives that left with it
	limitedDelay, limitedLag = 50 * time.Millisecond, time.Millisecond
	// limitedSlowly is the time between two packets of a flow whose last tenth of a byte lifetime outlasts the delays after several refused rekeys
	limitedSlowly = 10 * time.Second
	limitedTimes  = 5
)

// limitedTo is the cap.crypto of an end whose SAs each carry that many packets of the smallest size
func limitedTo(packets uint64) ike.Crypto {
	return ike.Crypto{Rekey: ike.Rekey{Bytes: packets * limitedPacketBytes}}
}

// limitedFlow is a flow of packets of the smallest size
type limitedFlow struct{ from, to *pairEnd }

// carryLimited sends limitedTimes byte lifetimes of limitedPackets packets on each flow, one every gap, and fails at one that is refused or does not open
func carryLimited(t *testing.T, gap time.Duration, flows ...limitedFlow) {
	t.Helper()
	for i := range limitedTimes * limitedPackets {
		sent := make([][][]byte, len(flows))
		for n, flow := range flows {
			seal, err := flow.from.tun.reserve(1)
			if err != nil {
				t.Fatalf("packet %d of flow %d was refused after %d rekeys by its sender and %d by its receiver: %v", i, n, len(flow.from.started()), len(flow.to.started()), err)
			}
			sent[n], err = seal([][]byte{nil}, []byte{esp.NextHeaderIPv4}, nil)
			if err != nil || len(sent[n][0]) != limitedPacketBytes {
				t.Fatalf("packet %d of flow %d sealed to %d packets with %v", i, n, len(sent[n]), err)
			}
		}
		time.Sleep(limitedDelay - limitedLag)
		for n, flow := range flows {
			if got := opens(t, flow.to.tun, sent[n]...); !got[0] {
				t.Fatalf("packet %d of flow %d did not open after %d rekeys by its sender and %d by its receiver", i, n, len(flow.from.started()), len(flow.to.started()))
			}
		}
		time.Sleep(gap - limitedDelay + limitedLag)
	}
	// the last packets may have asked for a rekey, whose request and Delete each take a round trip
	time.Sleep(10 * limitedDelay)
	for n, flow := range flows {
		if flow.from.ended.Load() != 0 || flow.to.ended.Load() != 0 {
			t.Errorf("a session of flow %d ended", n)
		}
	}
}

// RFC 7296 section 2.8.1: "If the two ends have the same lifetime policies, it is possible that both will initiate a rekeying at the same time (which will result in redundant SAs)."
// one flow brings the sender's outbound SA and the receiver's inbound SA to their byte lifetime together, and a rekey that both ask for at once is refused at both ends, which holds the next past the end of the lifetime and so ends the IKE SA
// so over several lifetimes the sender alone asks, each rekey completes and every packet of the flow opens
func TestByteLifetimeAtBothEndsIsRekeyedByTheSender(t *testing.T) {
	for name, forward := range map[string]bool{"dialer sends": true, "answerer sends": false} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			sender, receiver := sessionPair(t, limitedDelay, limitedTo(limitedPackets), limitedTo(limitedPackets))
			if !forward {
				sender, receiver = receiver, sender
			}
			carryLimited(t, limitedLasts/limitedPackets, limitedFlow{sender, receiver})
			if started, completed := len(sender.started()), int(sender.completed.Load()); started < limitedTimes || completed != started {
				t.Errorf("the sender started %d rekeys and completed %d over %d lifetimes, want at least one a lifetime and each completed", started, completed, limitedTimes)
			}
			if got := len(receiver.started()); got != 0 {
				t.Errorf("the receiver started %d rekeys beside the sender's, want none", got)
			}
		}))
	}
}

// an end asks at its own marks whatever byte lifetime its peer has, so the one with the lower mark for the flow asks alone
// both may ask at once where the marks lie together, as with a flow each way or a receiver's mark among those a sender draws, and every packet still opens where the rest of the lifetime outlasts the delays after the refused rekeys
// at this pace that holds with every mark at 90 percent too, so the test shows that refused rekeys are survived and not that the marks prevent them
func TestByteLifetimesOfUnlikeEndsAndFlowsAreRekeyedInTime(t *testing.T) {
	for _, tc := range []struct {
		name             string
		sender, receiver uint64
		bothWays         bool
		// whether each end may ask
		senderAsks, receiverAsks bool
	}{
		{"half the lifetime at the receiver", limitedPackets, limitedPackets / 2, false, false, true},
		{"the receiver's mark among the sender's", limitedPackets, limitedPackets * 10 / 11, false, true, true},
		{"twice the lifetime at the receiver", limitedPackets, limitedPackets * 2, false, true, false},
		{"a flow each way", limitedPackets, limitedPackets, true, true, true},
	} {
		t.Run(tc.name, bubble.Run(func(t *testing.T) {
			sender, receiver := sessionPair(t, limitedDelay, limitedTo(tc.sender), limitedTo(tc.receiver))
			flows := []limitedFlow{{sender, receiver}}
			if tc.bothWays {
				flows = append(flows, limitedFlow{receiver, sender})
			}
			carryLimited(t, limitedSlowly, flows...)
			if asks := len(sender.started()); asks != 0 && !tc.senderAsks {
				t.Errorf("the sender started %d rekeys, want none", asks)
			}
			if asks := len(receiver.started()); asks != 0 && !tc.receiverAsks {
				t.Errorf("the receiver started %d rekeys, want none", asks)
			}
		}))
	}
}

// a sender asks at least a twentieth of the lifetime before its receiver whatever it draws, both ask with at least a tenth of it left, each rounded down, and unless the lifetime is small the draws of two ends seldom meet
func TestByteMarksPutTheSenderFirst(t *testing.T) {
	for _, limit := range []uint64{1, 19, 20, 79, 1279, limitedPackets * limitedPacketBytes, 1 << 30, math.MaxUint64} {
		drawn := make(map[uint64]bool)
		for range 1000 {
			sent, received := byteMarks(limit)
			if received != limit-limit/10 || sent > received-limit/20 || sent < limit-limit/5 {
				t.Fatalf("a lifetime of %d bytes asks at %d sent and %d received", limit, sent, received)
			}
			// the two roundings take the mark less than 2 bytes past 85 percent
			if most := limit/20*17 + limit%20*17/20 + 2; sent > most {
				t.Fatalf("a lifetime of %d bytes asks at %d sent, want at most %d", limit, sent, most)
			}
			drawn[sent] = true
		}
		// the mark takes one of limit/20 + 1 values
		if limit/20 > 100 && len(drawn) < 100 {
			t.Errorf("1000 draws under a lifetime of %d bytes gave %d marks", limit, len(drawn))
		}
	}
}
