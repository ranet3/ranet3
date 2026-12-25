// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package ike

import (
	"bytes"
	"context"
	"log/slog"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/internal/pbt"
)

func TestSeenEntryReadsBackWhatItHolds(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		address := hegel.Draw(ht, hegel.IPAddresses())
		switch {
		case address.Is4() && hegel.Draw(ht, hegel.Booleans()):
			address = netip.AddrFrom16(address.As16())
		case address.Is6() && hegel.Draw(ht, hegel.Booleans()):
			address = address.WithZone("eth0")
		}
		port := hegel.Draw(ht, pbt.Spanning[uint16](0, 65535))
		entry := encodeSeen(netip.AddrPortFrom(address, port))
		want := netip.AddrPortFrom(address.Unmap().WithZone(""), port)
		if got, err := decodeSeen(entry); len(entry) != seenEntryLen || err != nil || got != want {
			ht.Fatalf("%s encodes to %x, which decodes to %s, %v, want %s", netip.AddrPortFrom(address, port), entry, got, err, want)
		}
		if want.Addr().Is4() {
			entry[0] = seenIPv6
		} else {
			entry[0] = seenIPv4
		}
		if got, err := decodeSeen(entry); err == nil {
			ht.Fatalf("%x decodes to %s despite the wrong address family for %s", entry, got, want)
		}
	})
}

// mapped reports whether the 16 octets of an entry's address are an IPv4 address in RFC 4291 section 2.5.5.2's mapped form
func mapped(address []byte) bool {
	return bytes.Equal(address[:12], []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff})
}

// Accepted entries must encode back to the same bytes.
// Explicit address draws exercise the IPv4-mapped prefix that arbitrary bytes can miss.
func TestSeenEntryRefusesAllElse(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		check := func(entry []byte) {
			valid := len(entry) == seenEntryLen && (entry[0] == seenIPv4 && mapped(entry[1:17]) || entry[0] == seenIPv6 && !mapped(entry[1:17]))
			got, err := decodeSeen(entry)
			if (err == nil) != valid {
				ht.Fatalf("%x decodes to %s, %v, want it read %v", entry, got, err, valid)
			}
			if err == nil && !bytes.Equal(encodeSeen(got), entry) {
				ht.Fatalf("%x decodes to %s, which encodes to %x", entry, got, encodeSeen(got))
			}
		}

		entry := hegel.Draw(ht, hegel.Binary(0, 2*seenEntryLen))
		address := hegel.Draw(ht, hegel.IPAddresses()).As16()
		if hegel.Draw(ht, pbt.Spanning(0, 2)) == 0 {
			kind := hegel.Draw(ht, hegel.SampledFrom([]byte{0, 2, seenIPv4, seenIPv6, 5, 0xff}))
			tail := entry[:min(len(entry), hegel.Draw(ht, pbt.Spanning(0, 3)))]
			entry = append(append([]byte{kind}, address[:]...), tail...)
		}
		check(entry)

		other := address
		if mapped(address[:]) {
			other[0] = 1
		} else {
			clear(other[:10])
			other[10], other[11] = 0xff, 0xff
		}
		hi := hegel.Draw(ht, pbt.Spanning[uint8](0, 255))
		lo := hegel.Draw(ht, pbt.Spanning[uint8](0, 255))
		for _, addr := range [][16]byte{address, other} {
			for _, kind := range []byte{seenIPv4, seenIPv6, 0} {
				fixed := [seenEntryLen]byte{0: kind, 17: hi, 18: lo}
				copy(fixed[1:17], addr[:])
				check(fixed[:])
			}
		}
	})
}

const (
	seenSteps = 8
	// seenChanges and seenAsksInARow are the most changes of the network and asks one after the other in a step
	seenChanges    = 2
	seenAsksInARow = 3
)

var seenWaits = []time.Duration{0, time.Second, seenAskInterval - time.Nanosecond, seenAskInterval, seenAskInterval + time.Nanosecond, 3 * seenAskInterval / 2}

// seenTimes keeps the instant of each ike.seen a Recorder was handed
type seenTimes struct {
	mu sync.Mutex
	at []time.Time
}

func (r *seenTimes) record(_, _ identity.Identity, kind string, _ ...slog.Attr) {
	if kind != "ike.seen" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.at = append(r.at, time.Now())
}

func (r *seenTimes) times() []time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]time.Time(nil), r.at...)
}

// The fixture clock measures the interval between recorded events, with routine liveness checks suppressed.
// a change of the network lets one question go inside the interval, however many changes came and however often somebody asks
// nobody asks here while a change runs, which could draw one question more for it
// so the questions are at most the first, one for each change and one for each interval that passed
func TestQuestionsKeepTheirInterval(t *testing.T) { bubble.Run(testQuestionsKeepTheirInterval)(t) }

func testQuestionsKeepTheirInterval(t *testing.T) {
	h := newResponderHarness(t, nil)
	cases := 0
	pbt.Check(t, func(ht *hegel.T) {
		cases++
		answers := &seenTimes{}
		cfg := h.peerConfig()
		cfg.Events = answers.record
		ctx, cancel := context.WithTimeout(context.Background(), answerBudget)
		initiator, err := InitiateContext(ctx, cfg)
		cancel()
		if err != nil {
			ht.Fatal(err)
		}
		responder := <-h.sessions
		<-h.identities
		run, stop := context.WithCancel(context.Background())
		runs := make(chan error, 2)
		for _, s := range []*Session{initiator, responder} {
			go func() { runs <- s.Run(run) }()
		}
		defer func() {
			initiator.Mux().Close()
			responder.Mux().Close()
			stop()
			<-runs
			<-runs
		}()
		began, changes := time.Now(), 0
		var last time.Time
		moved := false
		for range hegel.Draw(ht, pbt.Spanning(1, seenSteps)) {
			idleFor(seenWaits[hegel.Draw(ht, pbt.Spanning(0, len(seenWaits)-1))], initiator, responder)
			for range hegel.Draw(ht, pbt.Spanning(0, seenChanges)) {
				h.initiator.NetworkChanged()
				changes, moved = changes+1, true
			}
			for range hegel.Draw(ht, pbt.Spanning(1, seenAsksInARow)) {
				allowed := last.IsZero() || moved || time.Since(last) >= seenAskInterval
				before := len(answers.times())
				if asked := initiator.AskSeen(context.Background()); asked.Started() != allowed || (!allowed && asked.NotAsked != SeenInterval) {
					ht.Fatalf("AskSeen started a question %v, not asked %q, %v after the last question, the network changed since %v, want started %v", asked.Started(), asked.NotAsked, time.Since(last), moved, allowed)
				}
				synctest.Wait()
				at := answers.times()
				switch {
				case allowed && (len(at) != before+1 || !at[before].Equal(time.Now())):
					ht.Fatalf("a question that may go drew %d answers by now, want one now", len(at)-before)
				case !allowed && len(at) != before:
					ht.Fatalf("a question %v after the last went and drew %d answers", time.Since(last), len(at)-before)
				}
				if allowed {
					last, moved = time.Now(), false
				}
				if most := 1 + changes + int(time.Since(began)/seenAskInterval); len(at) > most {
					ht.Fatalf("%d questions went in %v with %d changes of the network, want %d at most", len(at), time.Since(began), changes, most)
				}
			}
		}
	})
	t.Logf("the interval drew %d cases", cases)
}
