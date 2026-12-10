// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/transport"
)

// scheduleEvent is a probe, or the start of the IKE SA's close, at an offset from a liveness check's first send
type scheduleEvent struct {
	at    time.Duration
	close bool
}

// sendsUnder starts a liveness check on s, a probedSession given the daemon's first wait, with a probe, has each event act at its offset from the check's first send,
// and reports when each send of the check went from its first and how long after its first send the session ended, with what
// the peer answers nothing
func sendsUnder(t *testing.T, s *Session, peer *transport.MemoryConn, events []scheduleEvent) ([]time.Duration, time.Duration, error) {
	t.Helper()
	s.retransmitAfter = requestTimeout
	ended := runSession(t, s)
	s.Probe()
	buf := make([]byte, 65536)
	if err := peer.SetReadDeadline(time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := peer.ReadFromUDP(buf); err != nil {
		t.Fatalf("the probe started no liveness check: %v", err)
	}
	first := time.Now()
	var mu sync.Mutex
	sends := []time.Duration{0}
	// the test waits for its own goroutines, which the bubble needs ended before it returns
	var helpers sync.WaitGroup
	defer helpers.Wait()
	helpers.Go(func() {
		for _, event := range events {
			time.Sleep(time.Until(first.Add(event.at)))
			if event.close {
				s.startClosing()
			} else {
				s.Probe()
			}
		}
	})
	helpers.Go(func() {
		for {
			if err := peer.SetReadDeadline(time.Now().Add(2 * time.Minute)); err != nil {
				return
			}
			if _, _, err := peer.ReadFromUDP(buf); err != nil {
				return
			}
			mu.Lock()
			sends = append(sends, time.Since(first))
			mu.Unlock()
		}
	})
	var end time.Duration
	var err error
	select {
	case err = <-ended:
		end = time.Since(first)
	case <-time.After(2 * time.Minute):
		t.Fatal("the liveness check outlasted two minutes")
	}
	mu.Lock()
	defer mu.Unlock()
	return slices.Clone(sends), end, err
}

// wantSchedule checks a silent peer's liveness check went at 0, 2, 6, 14 and 30 seconds and ended the session at 62, unresponsive after its 5 sends
func wantSchedule(t *testing.T, sends []time.Duration, end time.Duration, err error) {
	t.Helper()
	if want := checkSends(requestTimeout, maxRetransmits); !slices.Equal(sends, want) {
		t.Errorf("the check went at %v, want %v", sends, want)
	}
	if end != checkEnd {
		t.Errorf("the session ended %s after the check's first send, want %s", end, checkEnd)
	}
	if want := fmt.Sprintf("unresponsive after %d attempts", maxRetransmits); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("the session ended with %v, want %s", err, want)
	}
}

// a request's sends keep their schedule whatever probes and closes come while it is outstanding, so every interval between two of its sends is at least twice the one before
// RFC 7296 section 2.4: "To be a good network citizen, retransmission times MUST increase exponentially to avoid flooding the network and making an existing congestion situation worse."
// each sequence mixes probes at random offsets, on the schedule's sends and just after them, with at most one close, while the timer fires the sends
func TestRequestSendsKeepTheirScheduleWhateverProbesAndClosesCome(t *testing.T) {
	schedule := checkSends(requestTimeout, maxRetransmits)
	for seed := range uint64(48) {
		t.Run(fmt.Sprint(seed), bubble.Run(func(t *testing.T) {
			rng := rand.New(rand.NewPCG(seed, 0x057))
			var events []scheduleEvent
			closed := false
			for range 4 + rng.IntN(28) {
				at := time.Duration(rng.Int64N(int64(70 * time.Second)))
				if rng.IntN(3) == 0 {
					at = schedule[rng.IntN(len(schedule))] + []time.Duration{0, time.Nanosecond, time.Millisecond}[rng.IntN(3)]
				}
				close := !closed && rng.IntN(6) == 0
				closed = closed || close
				events = append(events, scheduleEvent{at, close})
			}
			slices.SortFunc(events, func(a, b scheduleEvent) int { return int(a.at - b.at) })
			s, peer, _ := probedSession(t)
			sends, end, err := sendsUnder(t, s, peer, events)
			for i := 2; i < len(sends); i++ {
				if gap, before := sends[i]-sends[i-1], sends[i-1]-sends[i-2]; gap < 2*before {
					t.Errorf("under %v the send at %s came %s after the one before, less than twice the %s before that", events, sends[i], gap, before)
				}
			}
			wantSchedule(t, sends, end, err)
			if t.Failed() {
				t.Logf("events %v", events)
			}
		}))
	}
}

// four probes in a liveness check's first wait send nothing, and the check keeps its schedule
func TestFourProbesInTheFirstWaitSendNothing(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		s, peer, _ := probedSession(t)
		var events []scheduleEvent
		for probe := range 4 {
			events = append(events, scheduleEvent{at: time.Duration(probe+1) * 400 * time.Millisecond})
		}
		sends, end, err := sendsUnder(t, s, peer, events)
		wantSchedule(t, sends, end, err)
	})(t)
}

// a probe or the start of a close just after a send of an outstanding request sends nothing, and the request keeps its schedule
func TestProbeOrCloseJustAfterASendSendsNothing(t *testing.T) {
	for _, test := range []struct {
		name  string
		event scheduleEvent
	}{
		{"a probe after the first send", scheduleEvent{at: time.Millisecond}},
		{"a probe after the second send", scheduleEvent{at: requestTimeout + time.Millisecond}},
		{"a close after the first send", scheduleEvent{at: time.Millisecond, close: true}},
		{"a close after the second send", scheduleEvent{at: requestTimeout + time.Millisecond, close: true}},
	} {
		t.Run(test.name, bubble.Run(func(t *testing.T) {
			s, peer, _ := probedSession(t)
			sends, end, err := sendsUnder(t, s, peer, []scheduleEvent{test.event})
			wantSchedule(t, sends, end, err)
		}))
	}
}

// `ranet3 debug probe` asks each session it names for a probe at each run, through internal/client's DebugProbe and startProbe, so a burst of runs is a burst of probes
// a burst while a request is outstanding sends nothing, and each probe the session acts on reports the request outstanding
func TestOperatorProbeBurstReportsTheOutstandingRequest(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		s, peer, events := probedSession(t)
		var burst []scheduleEvent
		for run := range 20 {
			burst = append(burst, scheduleEvent{at: 3*requestTimeout + time.Duration(run+1)*time.Millisecond})
		}
		sends, end, err := sendsUnder(t, s, peer, burst)
		wantSchedule(t, sends, end, err)
		recorded := events.recorded()
		if !slices.Contains(recorded, "ike.probe > action=outstanding message_id=0") {
			t.Errorf("the session recorded %q, want the request outstanding reported", recorded)
		}
		if slices.ContainsFunc(recorded, func(line string) bool { return strings.Contains(line, "action=retransmission") }) {
			t.Errorf("the session recorded %q, with a probe that sent the request again", recorded)
		}
	})(t)
}
