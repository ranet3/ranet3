// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"runtime"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/esp"
	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/schema"
)

const (
	// deletedChildWatch outlasts the 30 seconds in which a replaced Child SA refuses each creation and the delays between the attempts in them
	deletedChildWatch = 2 * time.Minute
	// deletedChildBatches is the time between two batches of the end left with no Child SA
	deletedChildBatches = 100 * time.Millisecond
)

// RFC 7296 section 1.4.1 lets a peer delete the Child SA and keep the IKE SA, as a RANet3 peer does with the one of its own rekey its dataplane refuses
// an end with traffic to send makes another whatever came before the Delete, a reload that leaves out the cipher of the deleted SA or a failed rekey of the SA before it, and starts no exchange before the delay after a failed one is over
// the first creation fails, since the SA the deleted one replaced still awaits its retirement
func TestChildSAThePeerDeletedIsReplaced(t *testing.T) {
	never, late := schema.Duration(0), schema.Duration(time.Hour)
	// the peer leaves the next Child SA to the other end
	quiet := ike.Crypto{Rekey: ike.Rekey{Retry: ike.Retry{First: &late, Max: &late}}}
	for _, tc := range []struct {
		name           string
		crypto         ike.Crypto
		failed, reload bool
	}{
		{name: "after a reload that leaves out its cipher", reload: true},
		{name: "after such a reload with no rekey interval", reload: true, crypto: ike.Crypto{Rekey: ike.Rekey{Child: &never}}},
		{name: "within the delay after a failed rekey", failed: true},
	} {
		t.Run(tc.name, bubble.Run(func(t *testing.T) {
			end, peer := sessionPair(t, 0, tc.crypto, quiet)
			if tc.failed {
				end.refuseNext(func(esp.ChildSA) {})
				if completed, err := end.sess.RekeyChildIfReady(); completed || !errors.Is(err, errInstallRefused) {
					t.Fatalf("the rekey before the Delete came out as %t, %v, want its dataplane's refusal", completed, err)
				}
			}
			peer.refuseNext(func(child esp.ChildSA) {
				// a packet on the peer's new Child SA moves the outbound traffic of end to it, so its Delete leaves end with no outbound SA
				out, err := esp.NewOutbound(child)
				if err != nil {
					t.Fatal(err)
				}
				if got := opens(t, end.tun, sealTestPacket(t, out, 1)); !got[0] {
					t.Fatal("the packet on the peer's new Child SA did not open")
				}
				if tc.reload {
					end.load(t, ike.Crypto{ESP: ike.ESPSuites{Cipher: []string{"chacha20poly1305"}}})
					end.sess.SuitesChanged()
					// the peer's session holds its lock here, so no clock runs, and the Delete goes out once this returns
					for end.unlisted.Load() == 0 {
						runtime.Gosched()
					}
				}
			})
			if err := peer.sess.RekeyChild(); !errors.Is(err, errInstallRefused) {
				t.Fatalf("the peer's rekey ended with %v, want its dataplane's refusal", err)
			}
			if child := end.sess.Child(); child.LocalSPI != 0 || tc.reload != (end.unlisted.Load() == 1) {
				t.Fatalf("after the peer's Delete the end holds Child SA %08x and asked for %d rekeys for its lists", child.LocalSPI, end.unlisted.Load())
			}
			deleted := time.Now()
			for end.sess.Child().LocalSPI == 0 {
				if time.Since(deleted) > deletedChildWatch {
					t.Fatalf("no Child SA %s after the peer's Delete, with attempts at %v", deletedChildWatch, end.started())
				}
				if _, err := end.tun.reserve(1); !errors.Is(err, errNoChildSA) {
					t.Fatalf("reserve with no Child SA = %v, want errNoChildSA", err)
				}
				time.Sleep(deletedChildBatches)
			}
			seal, err := end.tun.reserve(1)
			if err != nil {
				t.Fatal(err)
			}
			packets, err := seal([][]byte{nil}, []byte{esp.NextHeaderIPv4}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if got := opens(t, peer.tun, packets...); !got[0] {
				t.Error("a packet on the new Child SA did not open at the peer")
			}
			starts := end.started()
			if len(starts) < 2 {
				t.Errorf("the end started %d exchanges, want a failed one before the one that made the Child SA", len(starts))
			}
			for i := 1; i < len(starts); i++ {
				// the delay is drawn from the upper half of the first retry
				if gap := starts[i].Sub(starts[i-1]); gap < ike.DefaultRetryFirst/2 {
					t.Errorf("exchange %d started %s after the failed one before it, want at least %s", i, gap, ike.DefaultRetryFirst/2)
				}
			}
		}))
	}
}
