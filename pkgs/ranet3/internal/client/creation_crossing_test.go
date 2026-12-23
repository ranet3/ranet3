// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/esp"
	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/schema"
)

const (
	// crossedWatch outlasts the delay after a refused creation and the 30 seconds after which an end deletes a replaced Child SA itself
	crossedWatch = time.Minute
	// crossedBatches is the time between two batches of each end, less than the one-way delay, so a batch falls while the other end's request is on its way
	crossedBatches = limitedDelay / 5
)

// neither end holds a Child SA, one end's schedule makes one, and the other end has a packet to send before that request arrives, so its tunnel asks for one too
// a session keeps one Child SA, so both ends hold the same one in the end, and neither is left with none once it held one
func TestCreationsThatCrossLeaveOneChildSA(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		// the delay after the failed rekey ends once the replaced SA is gone, 30 seconds after that rekey
		retry := schema.Duration(2 * time.Minute)
		end, peer := sessionPair(t, limitedDelay, ike.Crypto{Rekey: ike.Rekey{Retry: ike.Retry{First: &retry, Max: &retry}}}, ike.Crypto{})
		// the dataplane of end refuses the Child SA of its own rekey, whose Delete leaves the peer with the replaced SA alone, which the peer deletes 30 seconds later
		end.refuseNext(func(child esp.ChildSA) {
			out, err := esp.NewOutbound(child)
			if err != nil {
				t.Fatal(err)
			}
			if got := opens(t, peer.tun, sealTestPacket(t, out, 1)); !got[0] {
				t.Fatal("the packet on the new Child SA did not open")
			}
		})
		if err := end.sess.RekeyChild(); !errors.Is(err, errInstallRefused) {
			t.Fatalf("the rekey ended with %v, want its dataplane's refusal", err)
		}
		for len(end.started()) < 2 {
			time.Sleep(crossedBatches)
		}
		if a, b := end.sess.Child().LocalSPI, peer.sess.Child().LocalSPI; a != 0 || b != 0 {
			t.Fatalf("the ends hold Child SAs %08x and %08x before the creations, want none", a, b)
		}
		asked, before := end.started()[1], len(peer.started())
		began := time.Now()
		var held [2]ike.ChildSA
		for time.Since(began) < crossedWatch {
			for n, e := range []*pairEnd{end, peer} {
				child := e.sess.Child()
				if child.LocalSPI == 0 && held[n].LocalSPI != 0 {
					t.Fatalf("end %d holds no Child SA %s after the creations began, after %08x/%08x", n, time.Since(began), held[n].LocalSPI, held[n].RemoteSPI)
				}
				held[n] = child
				if child.LocalSPI == 0 {
					if _, err := e.tun.reserve(1); !errors.Is(err, errNoChildSA) {
						t.Fatalf("reserve with no Child SA = %v, want errNoChildSA", err)
					}
				}
			}
			time.Sleep(crossedBatches)
		}
		if starts := peer.started()[before:]; len(starts) == 0 || starts[0].Sub(asked) >= limitedDelay {
			t.Errorf("the peer started creations at %v, want one before the request of %v arrives", starts, asked)
		}
		if a, b := held[0], held[1]; a.LocalSPI == 0 || a.LocalSPI != b.RemoteSPI || a.RemoteSPI != b.LocalSPI {
			t.Errorf("the ends hold Child SAs %08x/%08x and %08x/%08x, want one that both hold", a.LocalSPI, a.RemoteSPI, b.LocalSPI, b.RemoteSPI)
		}
	})(t)
}
