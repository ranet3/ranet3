// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/internal/bubble"
)

// a rekey of the peer's that comes from the address under a check leaves that address for a check on the IKE SA it made, whether or not a rekey of the session's own waits behind the check
// RFC 7296 section 2.8.2: "If the peer that did notice the simultaneous rekey gets the delete request from the other peer for the old IKE SA, it knows that the other peer did not detect the simultaneous rekey, and the first peer can forget its own rekey attempt."
func TestRekeyOfThePeersThatWinsACrossingLeavesTheAddressToACheck(t *testing.T) {
	for _, crossing := range []bool{false, true} {
		t.Run(fmt.Sprintf("own rekey waits %v", crossing), bubble.Run(func(t *testing.T) {
			r := roam(t, nil)
			old := r.sa
			r.request("away")
			r.sent("0s away INFORMATIONAL 2")
			ended := make(chan error, 1)
			if crossing {
				go func() { ended <- r.s.RekeyIKE() }()
				synctest.Wait()
				r.sent()
			}
			r.pass(time.Second)
			r.rekey("away")
			made := r.sa
			r.sa = old
			r.request("away", deleteIKEPayloads()...)
			r.sa = made
			if current := r.s.currentContext(); current.spiI != made.spiI {
				t.Fatalf("the session runs on %016x, want the IKE SA %016x the peer's rekey made", current.spiI, made.spiI)
			}
			r.checks("1s away INFORMATIONAL 0", "away")
			r.recorded("check away sent", "check away dropped", "check away sent", "moved away check")
			if crossing {
				if err := <-ended; err != nil {
					t.Errorf("the session's own rekey ended with %v, want it to take the IKE SA the peer's made", err)
				}
			}
		}))
	}
}

// RFC 7296 section 2.25: "When a peer receives a TEMPORARY_FAILURE notification, it MUST NOT immediately retry the operation"
// and: "it MUST wait so that the sender may complete whatever operation caused the temporary condition."
// a replaced IKE SA that ends for something else in the same answer leaves the session and the address, so the wait holds back the check on the current one
func TestTemporaryRefusalIsWaitedOutHoweverTheCheckEnds(t *testing.T) {
	busy := notifyOf(N_TEMPORARY_FAILURE, nil)
	for _, test := range []struct {
		name   string
		answer func(cookie []byte) []RawPayload
		// ends is whether the answer ends the replaced IKE SA
		ends bool
	}{
		{"its COOKIE2", func(c []byte) []RawPayload { return []RawPayload{busy, cookieNotify(0, nil, c)} }, false},
		{"another COOKIE2", func([]byte) []RawPayload { return []RawPayload{busy, cookieOf(1, 16)} }, true},
		{"INVALID_SYNTAX", func([]byte) []RawPayload { return []RawPayload{busy, notifyOf(N_INVALID_SYNTAX, nil)} }, true},
	} {
		t.Run(test.name, bubble.Run(func(t *testing.T) {
			r := roam(t, nil)
			old := r.s.currentContext()
			r.request("away")
			check := r.sent("0s away INFORMATIONAL 2")[0]
			r.rekey("away")
			made := r.sa
			r.reply("away", check, test.answer(sentCookie(t, check))...)
			if ended := r.s.contextRetired(old); ended != test.ends {
				t.Fatalf("the answer ended the replaced IKE SA %v, want %v", ended, test.ends)
			}
			// a message on the new IKE SA shows that the peer holds it
			r.sa = made
			r.request("away")
			r.pass(checkRetry - time.Nanosecond)
			r.sent()
			r.pass(time.Nanosecond)
			r.checks(fmt.Sprintf("%v away INFORMATIONAL 0", checkRetry), "away")
		}))
	}
}
