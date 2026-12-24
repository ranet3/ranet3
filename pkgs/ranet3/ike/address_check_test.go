// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/bubble"
)

const (
	// checkRetry is the wait after the first check in a row the peer refused with TEMPORARY_FAILURE, where no jitter is drawn
	checkRetry = DefaultRetryFirst
	// spentCheck is how long after its first send a check nothing answers ends the IKE SA
	spentCheck = 62 * time.Second
)

// sentCookie is the data of the one COOKIE2 a check carries, nil where the check is empty
func sentCookie(t testing.TB, check sighting) []byte {
	t.Helper()
	if len(check.inner) == 0 {
		return nil
	}
	data, found := bytes.CutPrefix(check.inner[0].Body, cookie2Wire)
	if !found || len(check.inner) != 1 || check.inner[0].Type != PayloadN || check.inner[0].Critical {
		t.Fatalf("the check carries %v, want one COOKIE2 with no Protocol ID and no SPI", check.inner)
	}
	return data
}

// RFC 4555 section 3.7: "By default, the return routability check SHOULD be done before updating the IPsec SAs"
// a fresh request from a new address moves nothing until a check that went to that address alone was answered from there, at either end
// section 4.2.5 on the data of COOKIE2: "MUST be chosen by the exchange initiator in a way that is unpredictable to the exchange responder"
// so the check carries one of 16 octets drawn for it, where the peer announced that it copies it
func TestPeerIsFollowedOnceItsNewAddressAnsweredACheck(t *testing.T) {
	for _, dialed := range []bool{true, false} {
		for _, announced := range []bool{true, false} {
			t.Run(fmt.Sprintf("dialed %v, announced %v", dialed, announced), bubble.Run(func(t *testing.T) {
				r := roam(t, func(s *Session) { s.dialed, s.announced = dialed, announced })
				var cookies [2][]byte
				for i, place := range []string{"away", "far"} {
					before := []string{"home", "away"}[i]
					r.request(place)
					check := r.sent(fmt.Sprintf("0s %s INFORMATIONAL %d", place, 2+i))[0]
					cookies[i] = sentCookie(t, check)
					r.stored(before)
					r.recorded("check " + place + " sent")
					r.answer(place, check)
					r.stored(place)
					r.recorded("moved " + place + " check")
				}
				r.s.Probe()
				r.checks("0s far INFORMATIONAL 4", "far")
				if want := map[bool]int{true: 16}[announced]; len(cookies[0]) != want || len(cookies[1]) != want {
					t.Errorf("the checks carried COOKIE2 of %d and %d octets, want %d", len(cookies[0]), len(cookies[1]), want)
				}
				if announced && bytes.Equal(cookies[0], cookies[1]) {
					t.Error("two checks carried one COOKIE2")
				}
			}))
		}
	}
}

// an answer to a request of another kind does not say which address the request reached, so it neither moves the session nor has its source checked
func TestAnswerToAnOrdinaryRequestMovesNothing(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		r := roam(t, nil)
		r.s.Probe()
		r.answer("away", r.sent("0s home INFORMATIONAL 2")[0])
		r.pass(time.Minute)
		r.sent()
		r.stored("home")
		r.recorded()
	})(t)
}

// RFC 7296 section 2.23: "otherwise, an attacker can revert the addresses with old replayed packets."
// a copy of the peer's request that comes from elsewhere ahead of the request itself is fresh, and it draws one check there
// the third send reaches the peer where it is, whose answer ends the check, and the session, its data and its next rekey stay there
func TestCopiedRequestMovesNothing(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		r := roam(t, nil)
		r.request("away")
		r.tell("home", r.last)
		r.pass(6 * time.Second)
		sends := r.sent("0s away INFORMATIONAL 2", "2s away INFORMATIONAL 2", "6s away INFORMATIONAL 2", "6s home INFORMATIONAL 2")
		r.answer("home", sends[3])
		r.stored("home")
		r.recorded("check away sent", "check away unanswered")

		rekeyed := make(chan error, 1)
		go func() { rekeyed <- r.s.RekeyIKE() }()
		request := r.sent("6s home CREATE_CHILD_SA 3")[0]
		answer, p := answerRekey(t, request.inner, 0, nil, nil)
		old := r.sa
		r.hold(old, p, false)
		r.reply("home", request, answer...)
		r.reply("home", r.sent("6s home INFORMATIONAL 4")[0])
		if err := <-rekeyed; err != nil {
			t.Errorf("the rekey after the copy ended with %v", err)
		}
		r.pass(time.Minute)
		r.sent()
		r.recorded()
		r.stored("home")
	})(t)
}

// the last answer that moves the session is the one taken before the third send goes out
// RFC 4555 section 3.7: "If the same INFORMATIONAL request has been sent to several different addresses", "receiving the INFORMATIONAL response does not tell which address is the working one."
func TestCheckCanMoveUntilItsThirdSend(t *testing.T) {
	twice := []string{"0s away INFORMATIONAL 2", "2s away INFORMATIONAL 2"}
	thrice := append(slices.Clone(twice), "6s away INFORMATIONAL 2", "6s home INFORMATIONAL 2")
	for _, test := range []struct {
		name     string
		after    time.Duration
		sent     []string
		answered int
		moves    bool
	}{
		{"first send lost", 2 * time.Second, twice, 1, true},
		{"answer just before the third send", 6*time.Second - time.Nanosecond, twice, 0, true},
		{"both sends lost", 6 * time.Second, thrice, 2, false},
		{"round trip above 6 seconds", 7 * time.Second, thrice, 0, false},
	} {
		t.Run(test.name, bubble.Run(func(t *testing.T) {
			r := roam(t, nil)
			r.request("away")
			r.pass(test.after)
			r.answer("away", r.sent(test.sent...)[test.answered])
			if test.moves {
				r.stored("away")
				r.recorded("check away sent", "moved away check")
				return
			}
			r.stored("home")
			r.recorded("check away sent", "check away unanswered")
			// the next check waits for the peer's next fresh request
			r.pass(time.Second)
			r.sent()
			r.request("away")
			r.checks(fmt.Sprintf("%v away INFORMATIONAL 3", test.after+time.Second), "away")
		}))
	}
}

// RFC 7296 section 2.1: "the initiator MUST retransmit a request until it either receives a corresponding response or deems the IKE SA to have failed."
// a check is a liveness check, so one that nothing answers ends the IKE SA on that check's schedule, two seconds later where the peer was heard after the fifth send
// its octets toward the checked address are those of an empty request copied there, 89, for each send of an empty check and 113 with COOKIE2, and the answer to the copied request
func TestCheckThatNothingAnswersEndsTheSession(t *testing.T) {
	for _, test := range []struct {
		name             string
		announced, heard bool
		octets           int
	}{
		{"empty", false, false, 534},
		{"COOKIE2", true, false, 654},
		{"empty, peer heard after the fifth send", false, true, 623},
		{"COOKIE2, peer heard after the fifth send", true, true, 767},
	} {
		t.Run(test.name, bubble.Run(func(t *testing.T) {
			r := roam(t, func(s *Session) { s.announced = test.announced })
			r.request("away")
			r.pass(40 * time.Second)
			r.sent("0s away INFORMATIONAL 2", "2s away INFORMATIONAL 2", "6s away INFORMATIONAL 2", "6s home INFORMATIONAL 2",
				"14s away INFORMATIONAL 2", "14s home INFORMATIONAL 2", "30s away INFORMATIONAL 2", "30s home INFORMATIONAL 2")
			end, sends := spentCheck, 5
			if test.heard {
				r.s.NoteTraffic()
				r.pass(spentCheck - 40*time.Second)
				r.sent("1m2s away INFORMATIONAL 2", "1m2s home INFORMATIONAL 2")
				end, sends = spentCheck+requestTimeout, 6
			}
			r.pass(end - time.Since(r.began) - time.Nanosecond)
			if len(r.ended) != 0 {
				t.Fatalf("the session ended with %v before %v", <-r.ended, end)
			}
			r.pass(time.Nanosecond)
			if len(r.ended) == 0 {
				t.Fatalf("the session outlived its check at %v", end)
			}
			if err, want := <-r.ended, fmt.Sprintf("ike: peer unresponsive after %d attempts", sends); err == nil || err.Error() != want {
				t.Errorf("the session ended with %v, want %s", err, want)
			}
			r.sent()
			r.stored("home")
			if got := r.octets["away"]; got != test.octets {
				t.Errorf("the copied request drew %d octets of IPv4 packets, want %d", got, test.octets)
			}
		}))
	}
}

func TestOctetsOfACheckTheStoredAddressAnswers(t *testing.T) {
	for _, test := range []struct {
		announced bool
		octets    int
	}{{false, 356}, {true, 428}} {
		t.Run(fmt.Sprintf("announced %v", test.announced), bubble.Run(func(t *testing.T) {
			r := roam(t, func(s *Session) { s.announced = test.announced })
			r.request("away")
			r.pass(6 * time.Second)
			r.answer("home", r.sent("0s away INFORMATIONAL 2", "2s away INFORMATIONAL 2", "6s away INFORMATIONAL 2", "6s home INFORMATIONAL 2")[3])
			r.pass(time.Minute)
			if got := r.octets["away"]; got != test.octets {
				t.Errorf("the copied request drew %d octets of IPv4 packets, want %d", got, test.octets)
			}
		}))
	}
}

// a check whose sends the host refuses keeps its schedule, and says nothing of the stored path
func TestCheckThatCannotGoOutKeepsItsSchedule(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		r := newRoaming(t, nil)
		var pending *pendingRequest
		if !r.s.dispatch(r.seal(r.sa, Header{ExchangeType: INFORMATIONAL}, nil), unsendableMux(t).Endpoint(), &pending) {
			t.Fatal("the peer's request was not taken")
		}
		r.run()
		r.pass(6 * time.Second)
		third := r.sent("6s home INFORMATIONAL 2")[0]
		if failed := recordedKind(r.events, "ike.send.failed"); failed != 0 {
			t.Errorf("the session recorded %d outages of a path it does not send its data on", failed)
		}
		r.pass(time.Second)
		r.answer("home", third)
		wantAnswers(t, r.events, answerLine(&third.header, r.began.Add(6*time.Second)))
		r.stored("home")
	})(t)
}

// the outage of the stored path neither starts nor ends at a send to another address, which counts as the request's first send all the same
func TestCopyThatGoesOutDoesNotEndTheStoredPathsOutage(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		r := newRoaming(t, nil)
		r.s.mux.AdoptEndpoint(unsendableMux(t).Endpoint())
		r.run()
		r.s.Probe()
		r.pass(time.Second)
		r.request("away")
		r.pass(time.Second)
		sends := r.sent("1s away INFORMATIONAL 2", "2s away INFORMATIONAL 2")
		stillOut := func(after string) {
			t.Helper()
			if failed, recovered := recordedKind(r.events, "ike.send.failed"), recordedKind(r.events, "ike.send.recovered"); failed != 1 || recovered != 0 {
				t.Errorf("after %s the session recorded %d outages and %d ends of one, want 1 and 0", after, failed, recovered)
			}
		}
		stillOut("the copies of a request")
		r.answer("away", sends[0])
		wantAnswers(t, r.events, answerLine(&sends[0].header, r.began.Add(time.Second)))
		r.sent("2s away INFORMATIONAL 3")
		stillOut("a check")
	})(t)
}

// a newer address takes the right to move from the check of an older one, and gets a copy of it at once and every later send beside the stored address
// so a peer that moved twice answers where it is, and is checked there next
func TestNewerAddressTakesTheRightOfACheck(t *testing.T) {
	for _, test := range []struct {
		name  string
		moved time.Duration
		sent  []string
	}{
		{"before the second send", time.Second, []string{"0s away INFORMATIONAL 2", "1s far INFORMATIONAL 2", "2s far INFORMATIONAL 2", "2s home INFORMATIONAL 2", "6s far INFORMATIONAL 2", "6s home INFORMATIONAL 2"}},
		{"after the second send", 3 * time.Second, []string{"0s away INFORMATIONAL 2", "2s away INFORMATIONAL 2", "3s far INFORMATIONAL 2", "6s far INFORMATIONAL 2", "6s home INFORMATIONAL 2"}},
	} {
		for _, from := range []string{"away", "far", "home"} {
			t.Run(test.name+", answered from "+from, bubble.Run(func(t *testing.T) {
				r := roam(t, nil)
				r.request("away")
				r.pass(test.moved)
				r.request("far")
				r.pass(6*time.Second - test.moved)
				r.answer(from, r.sent(test.sent...)[0])
				r.stored("home")
				r.recorded("check away sent", "check away dropped", "check far sent")
				r.checks("6s far INFORMATIONAL 3", "far")
				r.recorded("moved far check")
			}))
		}
	}
}

// a fresh request from the stored address says the peer is still there, so nothing waits to be checked any more
func TestRequestFromTheStoredAddressDropsTheCandidate(t *testing.T) {
	t.Run("during its check", bubble.Run(func(t *testing.T) {
		r := roam(t, nil)
		r.request("away")
		r.request("home")
		r.pass(2 * time.Second)
		check := r.sent("0s away INFORMATIONAL 2", "2s home INFORMATIONAL 2")[0]
		r.answer("away", check)
		r.recorded("check away sent", "check away dropped")
		r.pass(time.Minute)
		r.sent()
		r.stored("home")
	}))
	t.Run("behind another request", bubble.Run(func(t *testing.T) {
		r := roam(t, nil)
		r.s.Probe()
		r.request("away")
		r.request("home")
		r.pass(2 * time.Second)
		r.answer("away", r.sent("0s away INFORMATIONAL 2", "0s home INFORMATIONAL 2", "2s home INFORMATIONAL 2")[0])
		r.pass(time.Minute)
		r.sent()
		r.recorded()
	}))
	t.Run("answer from it to another request", bubble.Run(func(t *testing.T) {
		r := roam(t, nil)
		r.s.Probe()
		r.request("away")
		r.answer("home", r.sent("0s away INFORMATIONAL 2", "0s home INFORMATIONAL 2")[1])
		r.pass(time.Minute)
		r.sent()
		r.recorded()
	}))
}

// requests on two IKE SAs have no order between them, so one on a replaced IKE SA names an address only where none waits and drops none
func TestRequestOnAReplacedIKESAOnlyNamesWhereNothingWaits(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		r := roam(t, nil)
		old := r.sa
		r.rekey("home")
		r.sa = old
		for _, place := range []string{"away", "far", "home"} {
			r.request(place)
		}
		r.checks("0s away INFORMATIONAL 0", "away")
		r.recorded("check away sent", "moved away check")
	})(t)
}

// a rekey of the peer's that replaces the check's IKE SA ends the check's right to move, and leaves the address for a check on the IKE SA it made
// the check keeps its sends on the replaced one until its answer or the peer's Delete, which frees the one request outstanding at once
// RFC 7296 section 2.8 has the peer delete the replaced IKE SA, and until then or a message on the new one nothing shows that it took the answer to its rekey
func TestRekeyOfThePeersLeavesTheAddressToACheckOnItsIKESA(t *testing.T) {
	for _, test := range []struct {
		name string
		// shows proves that the peer holds the IKE SA made, and returns what the session then sent
		shows func(r *roaming, old, made *ikeContext) string
	}{
		{"Delete of the replaced IKE SA", func(r *roaming, old, _ *ikeContext) string {
			r.sa = old
			r.request("away", deleteIKEPayloads()...)
			return "2s away INFORMATIONAL 0"
		}},
		{"request on the new IKE SA", func(r *roaming, _, _ *ikeContext) string {
			r.request("away")
			return "2s away INFORMATIONAL 0"
		}},
		{"answer on the new IKE SA", func(r *roaming, _, _ *ikeContext) string {
			r.s.Probe()
			r.answer("away", r.sent("2s away INFORMATIONAL 0", "2s home INFORMATIONAL 0")[0])
			return "2s away INFORMATIONAL 1"
		}},
	} {
		t.Run(test.name, bubble.Run(func(t *testing.T) {
			r := roam(t, nil)
			old := r.sa
			r.request("away")
			r.pass(time.Second)
			// an address that waits for a check still draws the kept answer to the peer's repeat
			r.rekeyAgain("away")
			r.pass(time.Second)
			check := r.sent("0s away INFORMATIONAL 2", "2s away INFORMATIONAL 2", "2s home INFORMATIONAL 2")[0]
			r.recorded("check away sent", "check away dropped")
			r.answer("away", check)
			r.stored("home")
			r.sent()
			want := test.shows(r, old, r.sa)
			r.checks(want, "away")
			r.recorded("check away sent", "moved away check")
		}))
	}
	t.Run("Delete before the answer", bubble.Run(func(t *testing.T) {
		r := roam(t, nil)
		old := r.sa
		r.request("away")
		r.rekey("away")
		r.sa = old
		r.pass(time.Second)
		r.request("away", deleteIKEPayloads()...)
		r.sent("0s away INFORMATIONAL 2", "1s away INFORMATIONAL 0")
	}))
}

// RFC 7296 section 2.25: "When a peer receives a TEMPORARY_FAILURE notification, it MUST NOT immediately retry the operation" and "it MUST wait so that the sender may complete whatever operation caused the temporary condition."
func TestCheckRefusedForNowIsWaitedOut(t *testing.T) {
	refused := notifyOf(N_TEMPORARY_FAILURE, nil)
	for _, test := range []struct {
		name string
		// refuse runs the session to the refusal of its first check, and returns the place its next check goes to
		refuse func(r *roaming) string
	}{
		{"request after it from the same address", func(r *roaming) string {
			r.answer("away", r.sent("0s away INFORMATIONAL 2")[0], refused)
			r.request("away")
			return "away"
		}},
		{"request after it from another address", func(r *roaming) string {
			r.answer("away", r.sent("0s away INFORMATIONAL 2")[0], refused)
			r.request("far")
			return "far"
		}},
		{"request before it from another address", func(r *roaming) string {
			r.request("far")
			r.answer("away", r.sent("0s away INFORMATIONAL 2", "0s far INFORMATIONAL 2")[0], refused)
			return "far"
		}},
		{"request before it after the third send", func(r *roaming) string {
			r.pass(6 * time.Second)
			r.request("away")
			r.answer("away", r.sent("0s away INFORMATIONAL 2", "2s away INFORMATIONAL 2", "6s away INFORMATIONAL 2", "6s home INFORMATIONAL 2")[0], refused)
			return "away"
		}},
	} {
		t.Run(test.name, bubble.Run(func(t *testing.T) {
			r := roam(t, nil)
			r.request("away")
			place := test.refuse(r)
			at := time.Since(r.began)
			r.pass(checkRetry - time.Nanosecond)
			r.sent()
			r.pass(time.Nanosecond)
			r.checks(fmt.Sprintf("%v %s INFORMATIONAL 3", at+checkRetry, place), place)
		}))
	}
	t.Run("no request after it", bubble.Run(func(t *testing.T) {
		r := roam(t, nil)
		r.request("away")
		r.answer("away", r.sent("0s away INFORMATIONAL 2")[0], refused)
		r.recorded("check away sent", "check away dropped")
		r.pass(time.Minute)
		r.sent()
		r.stored("home")
	}))
}

// refusals in a row double the wait to its bound, none of them ends the session however long they go on, and a check that ends any other way starts the count over
func TestWaitAfterRefusedChecksGrowsUntilOneEndsAnotherWay(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		r := roam(t, nil)
		mid := 2
		check := func(place string) sighting {
			t.Helper()
			mid++
			return r.sent(fmt.Sprintf("%v %s INFORMATIONAL %d", time.Since(r.began), place, mid-1))[0]
		}
		r.request("away")
		for wait := checkRetry; time.Since(r.began) < 2*temporaryFailureSpan; wait = min(2*wait, DefaultRetryMax) {
			r.answer("away", check("away"), notifyOf(N_TEMPORARY_FAILURE, nil))
			r.request("away")
			r.pass(wait - time.Nanosecond)
			r.sent()
			r.pass(time.Nanosecond)
		}
		r.answer("away", check("away"))
		r.stored("away")
		r.request("far")
		r.answer("far", check("far"), notifyOf(N_TEMPORARY_FAILURE, nil))
		r.request("far")
		r.pass(checkRetry)
		check("far")
	})(t)
}

// the wait holds back checks alone, and a request that goes meanwhile goes to the waiting address as well
func TestRekeyGoesWhileACheckWaitsOutARefusal(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		r := roam(t, nil)
		r.request("away")
		r.answer("away", r.sent("0s away INFORMATIONAL 2")[0], notifyOf(N_TEMPORARY_FAILURE, nil))
		r.request("away")
		r.pass(time.Second)
		rekeyed := make(chan error, 1)
		go func() { rekeyed <- r.s.RekeyChild() }()
		request := r.sent("1s away CREATE_CHILD_SA 3", "1s home CREATE_CHILD_SA 3")[0]
		r.reply("away", request, acceptChild(t, request.inner)...)
		r.reply("away", r.sent("1s away INFORMATIONAL 4", "1s home INFORMATIONAL 4")[0])
		if err := <-rekeyed; err != nil {
			t.Errorf("the rekey ended with %v", err)
		}
		r.pass(checkRetry - time.Second)
		r.checks("5s away INFORMATIONAL 5", "away")
	})(t)
}

// RFC 7296 section 2.3 has this end wait for the answer to its request before it sends another
// so the request outstanding as the peer names an address goes there at once and with each later send, and its answer moves nothing and is followed by the check
func TestRequestOutstandingGoesToTheWaitingAddress(t *testing.T) {
	for _, test := range []struct {
		name     string
		start    func(s *Session)
		exchange string
		ends     bool
	}{
		{"liveness check", func(s *Session) { s.Probe() }, "INFORMATIONAL", false},
		{"Child SA rekey the peer refuses", func(s *Session) { go func() { _ = s.RekeyChild() }() }, "CREATE_CHILD_SA", false},
		{"Delete of the IKE SA", func(s *Session) { go func() { _ = s.DeleteIKE() }() }, "INFORMATIONAL", true},
	} {
		t.Run(test.name, bubble.Run(func(t *testing.T) {
			r := roam(t, nil)
			test.start(r.s)
			r.pass(time.Second)
			r.request("away")
			r.pass(time.Second)
			request := r.sent("0s home "+test.exchange+" 2", "1s away "+test.exchange+" 2", "2s away "+test.exchange+" 2", "2s home "+test.exchange+" 2")[1]
			r.recorded()
			if test.ends {
				r.reply("away", request)
				r.sent()
				r.stored("home")
				return
			}
			if test.exchange == "CREATE_CHILD_SA" {
				r.reply("away", request, notifyOf(N_NO_PROPOSAL_CHOSEN, nil))
			} else {
				r.reply("away", request)
			}
			r.stored("home")
			r.checks("2s away INFORMATIONAL 3", "away")
			r.recorded("check away sent", "moved away check")
		}))
	}
}

// a check goes between two rekeys and never between the exchanges of one, each of which goes to the waiting address from its first send
func TestRekeyUnderWayGoesBeforeACheck(t *testing.T) {
	t.Run("Child SA", bubble.Run(func(t *testing.T) {
		r := roam(t, nil)
		rekeyed := make(chan error, 1)
		go func() { rekeyed <- r.s.RekeyChild() }()
		r.pass(time.Second)
		r.request("away")
		request := r.sent("0s home CREATE_CHILD_SA 2", "1s away CREATE_CHILD_SA 2")[1]
		r.reply("away", request, acceptChild(t, request.inner)...)
		r.reply("away", r.sent("1s away INFORMATIONAL 3", "1s home INFORMATIONAL 3")[0])
		if err := <-rekeyed; err != nil {
			t.Errorf("the rekey ended with %v", err)
		}
		r.checks("1s away INFORMATIONAL 4", "away")
	}))
	t.Run("IKE SA", bubble.Run(func(t *testing.T) {
		r := roam(t, nil)
		rekeyed := make(chan error, 1)
		go func() { rekeyed <- r.s.RekeyIKE() }()
		r.pass(time.Second)
		r.request("away")
		request := r.sent("0s home CREATE_CHILD_SA 2", "1s away CREATE_CHILD_SA 2")[1]
		answer, p := answerRekey(t, request.inner, 0, nil, nil)
		r.hold(r.sa, p, false)
		r.reply("away", request, answer...)
		r.reply("away", r.sent("1s away INFORMATIONAL 3", "1s home INFORMATIONAL 3")[0])
		if err := <-rekeyed; err != nil {
			t.Errorf("the rekey ended with %v", err)
		}
		r.checks("1s away INFORMATIONAL 0", "away")
	}))
	t.Run("IKE SA with an additional key exchange", bubble.Run(func(t *testing.T) {
		r := roam(t, func(s *Session) {
			s.current.suite, s.suites = chainSuite, func() Suites { return chainLists }
		})
		rekeyed := make(chan error, 1)
		go func() { rekeyed <- r.s.RekeyIKE() }()
		r.pass(time.Second)
		r.request("away")
		request := r.sent("0s home CREATE_CHILD_SA 2", "1s away CREATE_CHILD_SA 2")[1]
		answer, p := answerRekey(t, request.inner, 0, drawnOctets(t, followupLinkLen), nil)
		r.reply("away", request, answer...)
		followup := r.sent("1s away IKE_FOLLOWUP_KE 3", "1s home IKE_FOLLOWUP_KE 3")[0]
		answer = p.answerFollowup(t, followup.inner, ML_KEM_768, nil)
		r.hold(r.sa, p, false)
		r.reply("away", followup, answer...)
		r.reply("away", r.sent("1s away INFORMATIONAL 4", "1s home INFORMATIONAL 4")[0])
		if err := <-rekeyed; err != nil {
			t.Errorf("the rekey ended with %v", err)
		}
		// Run looks again as a rekey it scheduled ends, and at the lists' next change after one a test ran
		r.s.SuitesChanged()
		r.checks("1s away INFORMATIONAL 0", "away")
	}))
}

// RFC 7296 section 2.4: "retransmission times MUST increase exponentially to avoid flooding the network"
// the copies a request sends at once stop at 4, one for each new address, and change neither its later sends nor its end
func TestCopiesOfARequestStopAtFour(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		r := roam(t, nil)
		r.s.Probe()
		var want []string
		for i := range 5 {
			r.pass(100 * time.Millisecond)
			place := fmt.Sprintf("p%d", i)
			r.request(place)
			r.request(place)
			if i < 4 {
				want = append(want, fmt.Sprintf("%dms %s INFORMATIONAL 2", 100*(i+1), place))
			}
		}
		r.sent(append([]string{"0s home INFORMATIONAL 2"}, want...)...)
		r.pass(spentCheck - 500*time.Millisecond - time.Nanosecond)
		r.sent("2s home INFORMATIONAL 2", "2s p4 INFORMATIONAL 2", "6s home INFORMATIONAL 2", "6s p4 INFORMATIONAL 2",
			"14s home INFORMATIONAL 2", "14s p4 INFORMATIONAL 2", "30s home INFORMATIONAL 2", "30s p4 INFORMATIONAL 2")
		if len(r.ended) != 0 {
			t.Fatalf("the session ended with %v before its liveness check was spent", <-r.ended)
		}
		r.pass(time.Nanosecond)
		if len(r.ended) == 0 {
			t.Fatal("the copies kept a spent liveness check open")
		}
	})(t)
}

// a copy may reach a peer that dropped the state the request needs as any other send may
func TestCopyPastTheStateItNeedsMakesTheAnswerLate(t *testing.T) {
	for _, late := range []bool{true, false} {
		t.Run(fmt.Sprintf("late %v", late), bubble.Run(func(t *testing.T) {
			const copied = time.Second
			r := roam(t, nil)
			from := r.began.Add(copied)
			if !late {
				from = from.Add(time.Nanosecond)
			}
			result := make(chan requestResult, 1)
			r.s.requests <- &localRequest{exchange: INFORMATIONAL, result: result, lateFrom: from}
			r.pass(copied)
			r.request("away")
			r.reply("away", r.sent("0s home INFORMATIONAL 2", "1s away INFORMATIONAL 2")[1])
			if got := <-result; got.err != nil || got.late != late {
				t.Errorf("the request ended late %v, %v, want late %v", got.late, got.err, late)
			}
		}))
	}
}

// a check goes ahead of a request that waits its turn, except right after a check that moved nothing
// so a peer whose every answer comes after the third send cannot hold back a rekey
func TestRekeyTakesItsTurnAfterACheckThatMovedNothing(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		r := roam(t, nil)
		r.s.Probe()
		r.request("away")
		rekeyed := make(chan error, 1)
		go func() { rekeyed <- r.s.RekeyChild() }()
		r.reply("away", r.sent("0s away INFORMATIONAL 2", "0s home INFORMATIONAL 2")[0])
		r.pass(6 * time.Second)
		r.request("away")
		check := r.sent("0s away INFORMATIONAL 3", "2s away INFORMATIONAL 3", "6s away INFORMATIONAL 3", "6s home INFORMATIONAL 3")[0]
		r.answer("away", check)
		request := r.sent("6s away CREATE_CHILD_SA 4", "6s home CREATE_CHILD_SA 4")[0]
		r.reply("away", request, acceptChild(t, request.inner)...)
		r.reply("away", r.sent("6s away INFORMATIONAL 5", "6s home INFORMATIONAL 5")[0])
		if err := <-rekeyed; err != nil {
			t.Errorf("the rekey ended with %v", err)
		}
		r.checks("6s away INFORMATIONAL 6", "away")
	})(t)
}

// queue leaves an INFORMATIONAL request for Run, which takes it once none is outstanding
func (r *roaming) queue() {
	r.s.requests <- &localRequest{exchange: INFORMATIONAL, result: make(chan requestResult, 1)}
}

// one request goes ahead of the next check after a check that moved nothing, and the one after it waits for that check
func TestOneRequestGoesAheadOfTheNextCheck(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		r := roam(t, nil)
		r.request("away")
		r.queue()
		r.pass(6 * time.Second)
		r.request("away")
		r.answer("away", r.sent("0s away INFORMATIONAL 2", "2s away INFORMATIONAL 2", "6s away INFORMATIONAL 2", "6s home INFORMATIONAL 2")[0])
		first := r.sent("6s away INFORMATIONAL 3", "6s home INFORMATIONAL 3")[0]
		r.queue()
		r.reply("away", first)
		r.checks("6s away INFORMATIONAL 4", "away")
		r.sent("6s away INFORMATIONAL 5")
	})(t)
}

// a check whose IKE SA went moved nothing either, so a request that waits goes ahead of the check on the IKE SA in its place
func TestRequestGoesAheadOfTheCheckAfterOneWhoseIKESAWent(t *testing.T) {
	for _, test := range []struct {
		name string
		// ends has the replaced IKE SA end with the check on it outstanding, and returns when it did and what of the check went out until then
		ends func(r *roaming, old *ikeContext) (at string, before []string)
	}{
		{"by the peer's Delete", func(r *roaming, old *ikeContext) (string, []string) {
			made := r.sa
			r.sa = old
			r.request("away", deleteIKEPayloads()...)
			r.sa = made
			return "0s", nil
		}},
		{"with its sends unanswered", func(r *roaming, _ *ikeContext) (string, []string) {
			r.pass(spentCheck)
			var before []string
			for _, at := range []string{"2s", "6s", "14s", "30s"} {
				before = append(before, at+" away INFORMATIONAL 2", at+" home INFORMATIONAL 2")
			}
			return "1m2s", before
		}},
	} {
		t.Run(test.name, bubble.Run(func(t *testing.T) {
			r := roam(t, nil)
			old := r.sa
			r.request("away")
			r.sent("0s away INFORMATIONAL 2")
			r.rekey("away")
			// the peer holds the IKE SA it made, so nothing but the turn holds the check back
			r.request("away")
			r.queue()
			at, before := test.ends(r, old)
			r.reply("away", r.sent(append(before, at+" away INFORMATIONAL 0", at+" home INFORMATIONAL 0")...)[len(before)])
			r.checks(at+" away INFORMATIONAL 1", "away")
		}))
	}
}

// a request that waited its turn and is refused leaves the turn to the check
func TestCheckGoesWhereTheRequestAheadOfItIsRefused(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		r := roam(t, nil)
		r.request("away")
		result := make(chan requestResult, 1)
		r.s.requests <- &localRequest{exchange: CREATE_CHILD_SA, context: testContext(), result: result}
		r.pass(6 * time.Second)
		r.request("away")
		r.answer("away", r.sent("0s away INFORMATIONAL 2", "2s away INFORMATIONAL 2", "6s away INFORMATIONAL 2", "6s home INFORMATIONAL 2")[0])
		if got := <-result; got.err == nil {
			t.Fatal("the request on an IKE SA the session does not hold went out")
		}
		r.checks("6s away INFORMATIONAL 3", "away")
	})(t)
}

// how an answer to a check comes out
const (
	// checkMoves moves the session to where the answer came from
	checkMoves = "moves"
	// checkEnds ends the check and leaves the session where it is
	checkEnds = "ends"
	// checkIgnored leaves the check outstanding
	checkIgnored = "ignored"
	// checkCloses ends the IKE SA with a Delete
	checkCloses = "closes"
	// checkIsFatal ends the IKE SA with none
	checkIsFatal = "is fatal"
)

// RFC 4555 section 3.7: "When processing the response, the original sender MUST verify that the value is the same one as sent. If the values do not match, the IKE_SA MUST be closed."
// RFC 7296 section 3.10.1: "An implementation receiving a Notify payload with one of these types that it does not recognize in a response MUST assume that the corresponding request has failed entirely."
// a COOKIE2 that differs closes the IKE SA whatever else the answer holds, an error notify fails the check, a success without the COOKIE2 closes the IKE SA, and only then does the address decide
func TestAnswerToACheckIsJudged(t *testing.T) {
	unknownError := notifyOf(8191, nil)
	for _, test := range []struct {
		name string
		// answer is the payloads of the answer to a check whose COOKIE2 is cookie
		answer func(cookie []byte) []RawPayload
		// away and home are how the answer comes out from the address checked and from the stored one while the check can move the session, and late from either after its third send
		away, home, late string
		unannounced      bool
	}{
		{name: "its COOKIE2", answer: func(c []byte) []RawPayload { return []RawPayload{cookieNotify(0, nil, c)} }, away: checkMoves, home: checkIgnored, late: checkEnds},
		{name: "its COOKIE2 with a Protocol ID", answer: func(c []byte) []RawPayload { return []RawPayload{cookieNotify(ProtoESP, nil, c)} }, away: checkMoves, home: checkIgnored, late: checkEnds},
		{name: "none", answer: func([]byte) []RawPayload { return nil }, away: checkCloses, home: checkCloses, late: checkCloses},
		{name: "another", answer: func([]byte) []RawPayload { return []RawPayload{cookieOf(1, 16)} }, away: checkCloses, home: checkCloses, late: checkCloses},
		{name: "part of its COOKIE2", answer: func(c []byte) []RawPayload { return []RawPayload{cookieNotify(0, nil, c[:8])} }, away: checkCloses, home: checkCloses, late: checkCloses},
		{name: "its COOKIE2 with an SPI", answer: func(c []byte) []RawPayload { return []RawPayload{cookieNotify(ProtoESP, []byte{0, 0, 0, 1}, c)} }, away: checkCloses, home: checkCloses, late: checkCloses},
		{name: "its COOKIE2 and another", answer: func(c []byte) []RawPayload { return []RawPayload{cookieNotify(0, nil, c), cookieOf(1, 16)} }, away: checkCloses, home: checkCloses, late: checkCloses},
		{name: "an error and its COOKIE2", answer: func(c []byte) []RawPayload { return []RawPayload{unknownError, cookieNotify(0, nil, c)} }, away: checkEnds, home: checkEnds, late: checkEnds},
		{name: "an error and no COOKIE2", answer: func([]byte) []RawPayload { return []RawPayload{unknownError} }, away: checkEnds, home: checkEnds, late: checkEnds},
		{name: "an error and another COOKIE2", answer: func([]byte) []RawPayload { return []RawPayload{unknownError, cookieOf(1, 16)} }, away: checkCloses, home: checkCloses, late: checkCloses},
		{name: "an unsupported critical payload", answer: func([]byte) []RawPayload { return []RawPayload{unsupportedCritical} }, away: checkEnds, home: checkEnds, late: checkEnds},
		{name: "an unsupported critical payload and another COOKIE2", answer: func([]byte) []RawPayload { return []RawPayload{unsupportedCritical, cookieOf(1, 16)} }, away: checkCloses, home: checkCloses, late: checkCloses},
		{name: "INVALID_SYNTAX and an unsupported critical payload", answer: func([]byte) []RawPayload { return []RawPayload{notifyOf(N_INVALID_SYNTAX, nil), unsupportedCritical} }, away: checkEnds, home: checkEnds, late: checkEnds},
		{name: "INVALID_SYNTAX and another COOKIE2", answer: func([]byte) []RawPayload { return []RawPayload{notifyOf(N_INVALID_SYNTAX, nil), cookieOf(1, 16)} }, away: checkIsFatal, home: checkIsFatal, late: checkIsFatal},
		{name: "none from a peer that did not announce it", answer: func([]byte) []RawPayload { return nil }, away: checkMoves, home: checkIgnored, late: checkEnds, unannounced: true},
		{name: "one from a peer that did not announce it", answer: func([]byte) []RawPayload { return []RawPayload{cookieOf(1, 16)} }, away: checkMoves, home: checkIgnored, late: checkEnds, unannounced: true},
	} {
		for _, from := range []struct {
			place string
			late  bool
			want  string
		}{{"away", false, test.away}, {"home", false, test.home}, {"away", true, test.late}, {"home", true, test.late}} {
			t.Run(fmt.Sprintf("%s from %s, late %v", test.name, from.place, from.late), bubble.Run(func(t *testing.T) {
				r := roam(t, func(s *Session) { s.announced = !test.unannounced })
				r.request("away")
				sends := []string{"0s away INFORMATIONAL 2"}
				if from.late {
					r.pass(6 * time.Second)
					sends = append(sends, "2s away INFORMATIONAL 2", "6s away INFORMATIONAL 2", "6s home INFORMATIONAL 2")
				}
				check := r.sent(sends...)[0]
				r.reply(from.place, check, test.answer(sentCookie(t, check))...)
				r.judged(from.want)
			}))
		}
	}
}

// judged fails the test unless the answer that came now to the check of away came out as want
func (r *roaming) judged(want string) {
	r.t.Helper()
	now := time.Since(r.began)
	stored := "home"
	if want == checkMoves {
		stored = "away"
	}
	r.stored(stored)
	answered := 1
	if want == checkIgnored {
		answered = 0
	}
	if events := len(r.events.recordedAnswers()); events != answered {
		r.t.Fatalf("the session recorded %d answers, want %d", events, answered)
	}
	closed := recordedOf(r.events, "ike.sa.closed")
	switch want {
	case checkMoves, checkEnds:
		r.sent()
		r.s.Probe()
		r.sent(fmt.Sprintf("%v %s INFORMATIONAL 3", now, stored))
	case checkIgnored:
		r.pass(2 * time.Second)
		r.sent(fmt.Sprintf("%v away INFORMATIONAL 2", now+2*time.Second))
	case checkCloses:
		last := r.sent(fmt.Sprintf("%v home INFORMATIONAL 3", now))[0]
		if !deletesIKE(last.inner) || !slices.Equal(closed, []string{"sa=ike reason=cookie mismatch"}) {
			r.t.Fatalf("the session sent %v and recorded %q, want the Delete of the IKE SA for its COOKIE2", last.inner, closed)
		}
		r.reply("home", last)
		if len(r.ended) == 0 {
			r.t.Fatal("the session outlived the Delete of its IKE SA")
		}
	case checkIsFatal:
		r.sent()
		if len(r.ended) == 0 {
			r.t.Fatal("the session outlived INVALID_SYNTAX")
		}
		if err := <-r.ended; !errors.Is(err, errAnsweredInvalidSyntax) {
			r.t.Fatalf("the session ended with %v, want %v", err, errAnsweredInvalidSyntax)
		}
	}
	if want != checkCloses && want != checkIsFatal && len(r.ended) != 0 {
		r.t.Fatalf("the session ended with %v", <-r.ended)
	}
}

// an ignored answer neither resets dead peer detection nor counts as activity, since a copy of it would match again and again
func TestIgnoredAnswerProvesNoLife(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		r := roam(t, nil)
		r.request("away")
		check := r.sent("0s away INFORMATIONAL 2")[0]
		for range 3 {
			r.pass(500 * time.Millisecond)
			r.answer("home", check)
		}
		if idle, want := r.s.Idle(), 1500*time.Millisecond; idle != want {
			t.Errorf("the session was idle for %v, want %v since the peer's request", idle, want)
		}
		r.answer("away", check)
		r.stored("away")
	})(t)
}

// RFC 4555 section 3.7: "If the values do not match, the IKE_SA MUST be closed."
// the IKE SA is the one that carried the check, so one a rekey replaced goes alone
func TestWrongCookieOnAReplacedIKESAEndsThatOneAlone(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		r := roam(t, nil)
		r.request("away")
		check := r.sent("0s away INFORMATIONAL 2")[0]
		r.rekey("away")
		r.reply("away", check, cookieOf(1, 16))
		if got, want := recordedOf(r.events, "ike.sa.retired"), []string{fmt.Sprintf("sa=ike spi=%016x replaced=peer reason=failed failure=cookie", check.sa.spiI)}; !slices.Equal(got, want) {
			t.Errorf("the session recorded %q, want %q", got, want)
		}
		if closed := recordedKind(r.events, "ike.sa.closed"); closed != 0 {
			t.Errorf("the session closed %d IKE SAs with it, want none", closed)
		}
		r.checks("0s away INFORMATIONAL 0", "away")
	})(t)
}

// after a change of the network the peer may see another address of this end's, so what was named before counts for nothing
// the end that answered checks the next fresh request's address, and the end that dialed follows nobody until it finds again that no NAT is in front of it
// so that request opens a doubt there, and the end that dialed asks at the address it keeps
func TestNetworkChangeEndsACheck(t *testing.T) {
	for _, dialed := range []bool{true, false} {
		again := func(r *roaming, at time.Duration) {
			r.stored("home")
			r.sent()
			r.request("away")
			if dialed {
				r.sent(fmt.Sprintf("%v home INFORMATIONAL 3", at))
				r.recorded("doubted home away")
				r.stored("home")
				return
			}
			r.checks(fmt.Sprintf("%v away INFORMATIONAL 3", at), "away")
		}
		name := fmt.Sprintf("dialed %v, ", dialed)
		t.Run(name+"during a check", bubble.Run(func(t *testing.T) {
			r := roam(t, func(s *Session) { s.dialed = dialed })
			r.request("away")
			r.hub.NetworkChanged()
			r.pass(2 * time.Second)
			r.answer("away", r.sent("0s away INFORMATIONAL 2", "2s home INFORMATIONAL 2")[0])
			r.recorded("check away sent", "check away dropped")
			again(r, 2*time.Second)
		}))
		t.Run(name+"right before the answer", bubble.Run(func(t *testing.T) {
			r := roam(t, func(s *Session) { s.dialed = dialed })
			r.request("away")
			check := r.sent("0s away INFORMATIONAL 2")[0]
			r.hub.NetworkChanged()
			r.answer("away", check)
			r.recorded("check away sent", "check away dropped")
			again(r, 0)
		}))
		t.Run(name+"while a candidate waits", bubble.Run(func(t *testing.T) {
			r := roam(t, func(s *Session) { s.dialed = dialed })
			r.s.Probe()
			r.request("away")
			r.hub.NetworkChanged()
			r.pass(2 * time.Second)
			r.answer("away", r.sent("0s away INFORMATIONAL 2", "0s home INFORMATIONAL 2", "2s home INFORMATIONAL 2")[0])
			r.recorded()
			again(r, 2*time.Second)
		}))
	}
}

// the end that dialed follows its peer only while it finds no NAT in front of it, so an address that waits as an answer finds one goes unchecked
func TestDialerThatFollowsNoLongerDropsTheWaitingAddress(t *testing.T) {
	for _, dialed := range []bool{true, false} {
		t.Run(fmt.Sprintf("dialed %v", dialed), bubble.Run(func(t *testing.T) {
			r := roam(t, func(s *Session) { s.dialed = dialed })
			if ask := r.s.AskSeen(t.Context()); !ask.Started() {
				t.Fatalf("no question went out: %s", ask.NotAsked)
			}
			r.request("away")
			question := r.sent("0s away INFORMATIONAL 2", "0s home INFORMATIONAL 2")[0]
			r.reply("away", question, seenNotify(encodeSeen(netip.MustParseAddrPort("192.0.2.1:500"))))
			if nat := r.s.NAT(); nat != NATBehind {
				t.Fatalf("the answer left the NAT %v, want %v", nat, NATBehind)
			}
			r.stored("home")
			if dialed {
				r.sent()
				return
			}
			r.checks("0s away INFORMATIONAL 3", "away")
		}))
	}
}

// this end answers the peer's check while its own is outstanding, so two that cross both end
func TestCrossingChecksBothEnd(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		r := roam(t, nil)
		r.request("away")
		check := r.sent("0s away INFORMATIONAL 2")[0]
		theirs := cookieOf(1, 16)
		if got := r.request("away", theirs); !samePayloads(got, []RawPayload{theirs}) {
			t.Errorf("the peer's check drew %v, want its COOKIE2", got)
		}
		r.answer("away", check)
		r.stored("away")
		r.pass(time.Minute)
		r.sent()
	})(t)
}

// the address and what became of its check are told in order, one end for each check sent
func TestEventsOfAPeerThatMovesTwice(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		r := roam(t, nil)
		r.request("away")
		r.request("far")
		r.answer("away", r.sent("0s away INFORMATIONAL 2", "0s far INFORMATIONAL 2")[0])
		r.checks("0s far INFORMATIONAL 3", "far")
		var got []string
		for _, line := range r.events.recorded() {
			if strings.HasPrefix(line, "ike.endpoint.") {
				got = append(got, line)
			}
		}
		away, far := r.at("away").LocalAddr().String(), r.at("far").LocalAddr().String()
		if want := []string{
			"ike.endpoint.check > endpoint=" + away + " action=sent",
			"ike.endpoint.check > endpoint=" + away + " action=dropped",
			"ike.endpoint.check > endpoint=" + far + " action=sent",
			"ike.endpoint.moved > endpoint=" + far + " packet=check",
		}; !slices.Equal(got, want) {
			t.Errorf("the session recorded %q, want %q", got, want)
		}
	})(t)
}
