// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package lan

import (
	"math/rand/v2"
	"net/netip"
	"testing"
	"time"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/pbt"
)

// scheduleReference tracks only the contract's phases and interval ranges.
// It does not reuse Link state, draw helpers or random values.
type scheduleReference struct {
	burst, silence, failures, sparseStep int
	isolation, quiet, session            bool
	backoffFailures                      int
	lastFailure, until                   time.Time
}

func (m *scheduleReference) sparse() bool { return m.isolation || m.quiet }

func (m *scheduleReference) expect(ht *hegel.T, link *Link, from time.Time, low, high time.Duration) {
	gap := link.Next().Sub(from)
	if gap < low || gap > high || link.Sparse() != m.sparse() {
		ht.Fatalf("next %v outside [%v,%v], sparse %t want %t", gap, low, high, link.Sparse(), m.sparse())
	}
}

func (m *scheduleReference) sparseRange() (time.Duration, time.Duration) {
	base := 600 * time.Second
	if m.sparseStep > 0 {
		base = 1200 * time.Second
	}
	if m.sparseStep > 1 {
		base = 1800 * time.Second
	}
	if !m.isolation {
		base = 600 * time.Second
	}
	m.sparseStep++
	return base * 8 / 10, base * 12 / 10
}

func TestLinkScheduleProperty(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		random := rand.New(rand.NewPCG(1, 2))
		var link Link
		model := scheduleReference{burst: burstCount}
		link.Start(lanNow, random)
		last := lanNow
		model.expect(ht, &link, last, 20*time.Millisecond, 120*time.Millisecond)
		for i := range 80 {
			switch {
			case i == 0 || i == 1 || i == 2 || i == 12 || i == 13 || i == 14 ||
				(i > 21 && hegel.Draw(ht, pbt.Spanning(0, 9)) == 0):
				if !model.lastFailure.IsZero() && last.Sub(model.lastFailure) >= 3600*time.Second {
					model.backoffFailures = 0
				}
				model.backoffFailures++
				pause := 62 * time.Second
				for n := 1; n < model.backoffFailures; n++ {
					pause = min(pause*2, 1200*time.Second)
				}
				model.lastFailure, model.until = last, last.Add(pause)
				model.failures++
				entering := !model.session && model.failures >= 3 && !model.isolation
				if entering {
					model.isolation, model.sparseStep = true, 0
				}
				before := link.Next()
				if until := link.FailedDial(last, lanPeer, random); until != model.until {
					ht.Fatalf("holdoff %v, want %v", until.Sub(last), pause)
				}
				if entering {
					if model.burst != 0 {
						if link.Next() != before {
							ht.Fatal("isolation displaced pending burst")
						}
					} else {
						low, high := model.sparseRange()
						model.expect(ht, &link, last, low, high)
					}
				}
			case i == 7 || i == 21 || (i > 21 && hegel.Draw(ht, pbt.Spanning(0, 9)) == 1):
				model = scheduleReference{burst: burstCount}
				link.Start(last, random)
				model.expect(ht, &link, last, 20*time.Millisecond, 120*time.Millisecond)
			case i == 11 || (i > 21 && hegel.Draw(ht, pbt.Spanning(0, 9)) == 2):
				model.session, model.failures, model.silence = true, 0, 0
				model.backoffFailures, model.lastFailure, model.until = 0, time.Time{}, time.Time{}
				if model.sparse() {
					model.isolation, model.quiet, model.sparseStep = false, false, 0
					before := link.Next()
					link.Session(last, lanPeer, random)
					if model.burst != 0 {
						if link.Next() != before {
							ht.Fatal("session displaced pending burst")
						}
					} else {
						model.expect(ht, &link, last, 240*time.Second, 360*time.Second)
					}
				} else {
					link.Session(last, lanPeer, random)
				}
			case i == 20 || (i > 21 && hegel.Draw(ht, pbt.Spanning(0, 9)) == 3):
				model.silence = 0
				wasQuiet := model.quiet
				model.quiet = false
				link.Heard(last, lanPeer, Message{Source: lanSource, Port: 500}, random)
				if wasQuiet && !model.isolation {
					model.sparseStep = 0
					model.expect(ht, &link, last, 240*time.Second, 360*time.Second)
				}
			}
			if got := link.CanDial(last, lanPeer); got !=
				(model.until.IsZero() || !last.Before(model.until) || last.Sub(model.lastFailure) >= 3600*time.Second) {
				ht.Fatalf("holdoff eligibility differs at step %d", i)
			}
			at := link.Next()
			if link.Send(at.Add(-time.Nanosecond), random) {
				ht.Fatalf("early send at step %d", i)
			}
			at = at.Add(time.Duration(hegel.Draw(ht, pbt.Spanning(0, 2000))) * time.Millisecond)
			if !link.Send(at, random) {
				ht.Fatalf("missing query at step %d", i)
			}
			var low, high time.Duration
			if model.burst > 0 {
				model.burst--
				switch model.burst {
				case 2:
					low, high = time.Second, time.Second
				case 1:
					low, high = 2*time.Second, 2*time.Second
				default:
					if model.sparse() {
						low, high = model.sparseRange()
					} else {
						low, high = 240*time.Second, 360*time.Second
					}
				}
			} else {
				if !model.sparse() {
					model.silence++
					if model.silence >= 6 {
						model.quiet = true
					}
				}
				if model.sparse() {
					low, high = model.sparseRange()
				} else {
					low, high = 240*time.Second, 360*time.Second
				}
			}
			model.expect(ht, &link, at, low, high)
			if gap := link.Next().Sub(at); gap > 2160*time.Second {
				ht.Fatalf("query gap %v exceeds cap", gap)
			}
			last = at
		}
	})
}

func TestTwoNodeRecoveryBound(t *testing.T) {
	ownWire, peerWire := lanWires(t)
	wires := [2]*Wire{ownWire, peerWire}
	links := [2]Link{}
	random := [2]*rand.Rand{rand.New(rand.NewPCG(1, 2)), rand.New(rand.NewPCG(3, 4))}
	ids := [2]identity.Identity{lanSelf, lanPeer}
	sources := [2]netip.Addr{lanOwn, lanSource}
	start := lanNow
	for i := range links {
		links[i].Start(start, random[i])
		for range 3 {
			if !links[i].Send(links[i].Next(), random[i]) {
				t.Fatal("startup burst stopped")
			}
		}
	}
	recovered := start.Add(5 * time.Second)
	dialDuration := 62 * time.Second
	dialEnd := recovered.Add(dialDuration)
	for i := range links {
		for range 6 {
			links[i].FailedDial(dialEnd, ids[1-i], random[i])
		}
		if !links[i].Sparse() || links[i].CanDial(dialEnd, ids[1-i]) {
			t.Fatal("isolated peer not held off")
		}
	}
	deadline := recovered.Add(dialDuration + 3360*time.Second)
	for range 20 {
		sender := 0
		if links[1].Next().Before(links[0].Next()) {
			sender = 1
		}
		receiver := 1 - sender
		now := links[sender].Next()
		if now.After(deadline) {
			t.Fatalf("peers missed recovery deadline by %v", now.Sub(deadline))
		}
		if !links[sender].Send(now, random[sender]) {
			t.Fatal("sparse query stopped")
		}
		query, err := wires[sender].Send(Query, 500, sources[sender], netip.Addr{}, now)
		if err != nil {
			t.Fatal(err)
		}
		at := lanArrival()
		at.Source, at.Own = sources[sender], []netip.Addr{sources[receiver]}
		if v := wires[receiver].Receive(now, at, query[:]); v.Reason != Accepted || v.Node != ids[sender] {
			t.Fatalf("query missed receiver: %+v", v)
		} else {
			links[receiver].Heard(now, v.Node, v.Message, random[receiver])
		}
		if !links[receiver].AnswerAllowed(now, sources[sender]) {
			t.Fatal("sparse receiver did not answer")
		}
		answer, err := wires[receiver].Send(Answer, 500, sources[receiver], sources[sender], now)
		if err != nil {
			t.Fatal(err)
		}
		at.Source, at.Own = sources[receiver], []netip.Addr{sources[sender]}
		if v := wires[sender].Receive(now, at, answer[:]); v.Reason != Accepted || v.Node != ids[receiver] {
			t.Fatalf("answer missed sender: %+v", v)
		} else {
			links[sender].Heard(now, v.Node, v.Message, random[sender])
		}
		if links[sender].CanDial(now, ids[receiver]) && links[receiver].CanDial(now, ids[sender]) {
			sendingPeer, sendingOK := links[sender].Peer(now, ids[receiver])
			receivingPeer, receivingOK := links[receiver].Peer(now, ids[sender])
			if sendingOK && receivingOK && sendingPeer.Address == sources[receiver] &&
				receivingPeer.Address == sources[sender] && sendingPeer.Port == 500 && receivingPeer.Port == 500 {
				return
			}
			t.Fatalf("eligible nodes lack dialable live peers: sender %+v %t, receiver %+v %t", sendingPeer, sendingOK, receivingPeer, receivingOK)
		}
	}
	t.Fatal("no eligible two-node dial within recovery bound")
}
