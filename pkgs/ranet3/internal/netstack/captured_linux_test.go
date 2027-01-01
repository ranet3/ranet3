// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package netstack

import (
	"net/netip"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

// What the host sent ahead of a change can still wait for the tun's readers. An entry that goes takes all of it while it is leaving,
// whatever comes in its place, and a drain ends behind the last of it. An entry that comes takes what waits for a chosen exit.
func TestCapturedEntryTakesWhatWaitsForTheTun(t *testing.T) {
	const late, sent, tries = 200 * time.Millisecond, 5, 20
	own, far, first := netip.MustParsePrefix("192.0.2.1/24"), netip.MustParsePrefix("198.51.100.0/24"), segAddr("3fff:9::1")
	entry := srv6.Steer{To: schema.PrefixFrom(far), Via: []schema.Addr{schema.AddrFrom(first)}, Capture: true}
	alone, err := srv6.NewSteerTable([]srv6.Steer{entry}, schema.AddrFrom(pathSource))
	if err != nil {
		t.Fatal(err)
	}
	chosen, both := pathSteering(t), pathSteering(t, entry)
	leaves := func(m *Mesh) { m.SetLeaving(srv6.TableOf(alone.Policies())) }
	for _, tc := range []struct {
		name   string
		before *srv6.SteerTable
		was    string // the peer that takes a datagram ahead of the change
		change func(*Mesh)
	}{
		{"goes by a reload", alone, "entry", func(m *Mesh) { leaves(m); m.SetSteering(nil) }},
		{"goes by a stop of steering", alone, "entry", func(m *Mesh) { leaves(m); m.SetSteeringEnabled(false) }},
		{"goes as an exit is chosen", alone, "entry", func(m *Mesh) { leaves(m); m.SetSteering(chosen) }},
		{"comes beside a chosen exit", chosen, "waypoint", func(m *Mesh) { m.SetSteering(both) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			netnstest.EnterEmpty(t)
			m, err := NewNamed(DefaultMTU, "queued0", false, nil)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(m.Close)
			routeIntoTun(t, m, own, far)
			m.Routes.Set(netip.Prefix{}, hostPrefix(pathSource), Local)
			peers := map[string]*recordingPeer{}
			for name, route := range map[string]netip.Prefix{"entry": hostPrefix(first), "waypoint": hostPrefix(pathVia[0]), "the mesh's choice": segPrefix("0.0.0.0/0")} {
				peers[name] = &recordingPeer{}
				m.Routes.Set(netip.Prefix{}, route, peers[name].peer(t, name))
			}
			// sends has the host send n datagrams, runs change ahead of a drain and answers how many of them each peer was handed
			sends := func(n int, change func()) map[string]int {
				t.Helper()
				held := map[string]int{}
				for name, peer := range peers {
					held[name] = len(peer.packets(t))
				}
				for range n {
					if err := sendBound(own.Addr(), far.Addr().Next()); err != nil {
						t.Fatal(err)
					}
				}
				change()
				awaitDone(t, "the drain", drainOf(m))
				// the entry goes with the drain's end, so a datagram that one left behind would take another way
				m.SetLeaving(nil)
				got := map[string]int{}
				waitUntil(t, "the datagrams to leave", func() bool {
					all := 0
					for name, peer := range peers {
						got[name] = len(peer.packets(t)) - held[name]
						all += got[name]
					}
					return all >= n
				})
				return got
			}
			m.SetSteering(tc.before)
			if got := sends(1, func() {}); got[tc.was] != 1 {
				t.Fatalf("ahead of the change the datagram went to %v, want %q, so this proves nothing", got, tc.was)
			}
			runTC(t, "qdisc", "replace", "dev", m.Name, "root", "netem", "delay", late.String())
			for try := 1; ; try++ {
				m.SetLeaving(nil)
				m.SetSteeringEnabled(true)
				m.SetSteering(tc.before)
				start, took := time.Now(), time.Duration(0)
				got := sends(sent, func() { tc.change(m); took = time.Since(start) })
				// on a busy machine the change can come behind the delay, and the counts then say nothing
				if took >= late {
					if try == tries {
						t.Fatalf("the change outlasted the delay of %v in each of %d tries", late, tries)
					}
					continue
				}
				if got["entry"] != sent {
					t.Errorf("%d datagrams that waited went to %v, want each to the entry", sent, got)
				}
				return
			}
		})
	}
}
