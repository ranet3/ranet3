// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package babel

import (
	"testing"
	"time"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/internal/pbt"
)

// helloModel is the Multicast Hello history of RFC 8966 Appendix A.1 kept as a list, its timer run one Hello at a time
type helloModel struct {
	arrived  []bool
	expected uint16
	due      time.Time
	interval time.Duration
}

func (m *helloModel) add(arrived bool) {
	m.arrived = append(m.arrived, arrived)
	m.arrived = m.arrived[max(0, len(m.arrived)-historyDepth):]
}

func (m *helloModel) timer(now time.Time) {
	for !m.due.IsZero() && !now.Before(m.due) {
		m.add(false)
		m.expected++
		m.due = m.due.Add(m.interval)
	}
}

func (m *helloModel) receive(seqno uint16, interval time.Duration, now time.Time) {
	m.timer(now)
	if len(m.arrived) == 0 && m.due.IsZero() {
		m.expected = seqno
	}
	switch gap := int(int16(seqno - m.expected)); {
	case gap > rebootDrift || gap < -rebootDrift:
		m.arrived = nil
	case gap < 0:
		m.arrived = m.arrived[:max(0, len(m.arrived)+gap)]
	default:
		for range gap {
			m.add(false)
		}
	}
	m.add(true)
	m.expected, m.interval = seqno+1, interval
	m.due = now.Add(interval + interval/2)
}

// the history read at any Hello or pass is the one whose timer ran at every Hello missed before it, however few passes ran
// a neighbor held up by its Unicast Hellos keeps that history through any silence of its Multicast ones
func TestHelloHistoryFollowsItsTimerHoweverFewPassesRun(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		s, err := New(Config{}, Routes{}, Runtime{RouterID: routerID("self")}, &netstack.Mesh{Routes: netstack.NewRouteTable()})
		if err != nil {
			ht.Fatal(err)
		}
		peer := newHeldPeer(ht, "peer", nil)
		defer s.AddPeer(peer.Peer, identity.Identity{}).Close()
		n := s.neighbors["peer"]
		start := time.Now()
		now := start
		boot := neighborHoldNow
		at := boot()
		neighborHoldNow = func() time.Duration { return at + now.Sub(start) }
		defer func() { neighborHoldNow = boot }()
		s.mu.Lock()
		defer s.mu.Unlock()

		var model helloModel
		check := func(step int, did string) {
			var bits uint16
			for _, arrived := range model.arrived {
				bits <<= 1
				if arrived {
					bits |= 1
				}
			}
			got := n.multicastHistory
			if got.bits != bits || got.samples != len(model.arrived) || got.expected != model.expected {
				ht.Fatalf("step %d, after %s: the history is %016b of %d expecting %d, want %016b of %d expecting %d",
					step, did, got.bits, got.samples, got.expected, bits, len(model.arrived), model.expected)
			}
		}
		for step := range hegel.Draw(ht, pbt.Spanning(1, 40)) {
			// the Unicast Hello of each step promises longer than the step lasts
			s.handlePacketLocked(n, n.addr, EncodePacket([]RawTLV{EncodeHello(Hello{Unicast: true, Seqno: uint16(step), Interval: 0xffff})}), now, nowMicros())
			interval := model.interval
			if interval == 0 {
				interval = time.Second
			}
			now = now.Add(time.Duration(hegel.Draw(ht, pbt.Spanning[int64](0, int64(3*historyDepth*interval)))))
			if hegel.Draw(ht, hegel.Booleans()) {
				model.timer(now)
				s.sweepExpiredLocked(now)
				check(step, "a pass")
				continue
			}
			centis := hegel.Draw(ht, pbt.Spanning[uint16](1, 400))
			seqno := model.expected + uint16(hegel.Draw(ht, pbt.Spanning(-rebootDrift-1, 2*rebootDrift)))
			model.receive(seqno, time.Duration(centis)*centisecond, now)
			s.handlePacketLocked(n, n.addr, EncodePacket([]RawTLV{EncodeHello(Hello{Seqno: seqno, Interval: centis})}), now, nowMicros())
			check(step, "a Hello")
		}
	})
}
