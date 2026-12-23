// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"encoding/binary"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/ike"
)

// lossRelay carries every datagram between alpha and bravo, alpha sending to it in place of bravo's port
// once armed it records each INFORMATIONAL request alpha sends, and drops bravo's answers to the first of them, its check, until it has dropped lost of them
// it holds each answer to the check it does not drop for late, and drops every answer to a later request where deaf
type lossRelay struct {
	alphaSide, bravoSide *net.UDPConn
	bravo                *net.UDPAddr

	mu    sync.Mutex
	alpha *net.UDPAddr
	armed bool
	lost  int
	late  time.Duration
	deaf  bool
	// mute drops every INFORMATIONAL message bravo sends once armed, as from a peer that went quiet, while its handshakes and its ESP pass
	mute bool
	// requests is each request recorded, in the order the relay took them, and at when it took each
	requests []ikeRequest
	at       []time.Time
	// seen gets a value at each request recorded
	seen chan struct{}
}

// newLossRelay starts the relay and points alpha at it, so it must run before either node does
func newLossRelay(t *testing.T, alpha, bravo *loopbackNode, lost int) *lossRelay {
	t.Helper()
	loopback := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	alphaSide, err := net.ListenUDP("udp4", loopback)
	if err != nil {
		t.Fatal(err)
	}
	bravoSide, err := net.ListenUDP("udp4", loopback)
	if err != nil {
		t.Fatal(err)
	}
	r := &lossRelay{alphaSide: alphaSide, bravoSide: bravoSide, bravo: &net.UDPAddr{IP: loopback.IP, Port: int(bravo.port)}, lost: lost, seen: make(chan struct{}, 64)}
	pointAlphaAt(t, alpha, bravo, alphaSide.LocalAddr().(*net.UDPAddr).Port)
	var relaying sync.WaitGroup
	relaying.Go(r.fromAlpha)
	relaying.Go(r.fromBravo)
	t.Cleanup(func() {
		_ = alphaSide.Close()
		_ = bravoSide.Close()
		relaying.Wait()
	})
	return r
}

// ikeRequest names a request by its IKE SA's initiator SPI and its Message ID, since each SA numbers its requests from the same start
type ikeRequest struct {
	spi uint64
	id  uint32
}

// requestOf is the request datagram sends or answers, datagram an IKE message behind the four zero octets of RFC 3948 section 2.2
func requestOf(datagram []byte) ikeRequest {
	return ikeRequest{spi: binary.BigEndian.Uint64(datagram[4:]), id: binary.BigEndian.Uint32(datagram[4+20:])}
}

func (r *lossRelay) fromAlpha() {
	buf := make([]byte, 65536)
	for {
		n, from, err := r.alphaSide.ReadFromUDP(buf)
		if err != nil {
			return
		}
		r.mu.Lock()
		r.alpha = from
		if r.armed && ikeExchange(buf[:n], ike.INFORMATIONAL, false) {
			r.requests = append(r.requests, requestOf(buf[:n]))
			r.at = append(r.at, time.Now())
			r.seen <- struct{}{}
		}
		r.mu.Unlock()
		_, _ = r.bravoSide.WriteToUDP(buf[:n], r.bravo)
	}
}

func (r *lossRelay) fromBravo() {
	buf := make([]byte, 65536)
	for {
		n, _, err := r.bravoSide.ReadFromUDP(buf)
		if err != nil {
			return
		}
		r.mu.Lock()
		check, later := false, false
		if len(r.requests) > 0 && ikeExchange(buf[:n], ike.INFORMATIONAL, true) {
			answered := requestOf(buf[:n])
			check = answered == r.requests[0]
			later = !check && slices.Contains(r.requests[1:], answered)
		}
		informational := ikeExchange(buf[:n], ike.INFORMATIONAL, true) || ikeExchange(buf[:n], ike.INFORMATIONAL, false)
		drop := check && r.lost > 0 || later && r.deaf || r.armed && r.mute && informational
		if check && r.lost > 0 {
			r.lost--
		}
		var late time.Duration
		if check && !drop {
			late = r.late
		}
		alpha := r.alpha
		r.mu.Unlock()
		switch {
		case drop || alpha == nil:
		case late > 0:
			answer := slices.Clone(buf[:n])
			time.AfterFunc(late, func() { _, _ = r.alphaSide.WriteToUDP(answer, alpha) })
		default:
			_, _ = r.alphaSide.WriteToUDP(buf[:n], alpha)
		}
	}
}

// taken is a copy of the requests the relay recorded
func (r *lossRelay) taken() []ikeRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.requests)
}

// tookAt is a copy of when the relay took each request, in the order taken gives them
func (r *lossRelay) tookAt() []time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.at)
}

// count is how many of requests are sends of sent
func count(requests []ikeRequest, sent ikeRequest) int {
	n := 0
	for _, request := range requests {
		if request == sent {
			n++
		}
	}
	return n
}

// the close of a node leaving the mesh, begun after the second send of a liveness check whose answers to its first two sends were lost waits past its grace for the check's third send
// whose answer frees the window, and the Delete goes, inside the close
// RFC 7296 section 2.4: "In this case, an IKE endpoint SHOULD send a Delete payload indicating that it has closed the IKE SA unless the other endpoint is no longer responding."
// the relay reads each request some time after alpha sent it, so the test asserts the order the relay took them in and the state as the close begins
// and TestCloseSendsItsDeleteOnceTheLostRequestIsAnswered and TestCloseWaitsForTheNextSendOfARequestWithSendsLeft assert the times on a virtual clock
func TestCloseSendsItsDeleteAfterTheLostRequestsNextSend(t *testing.T) {
	alpha, bravo := newLoopbackMesh(t)
	// bravo answers and never dials, so both ends hold the one session alpha dials
	quiet := *bravo.cfg
	quiet.Dial.To = nil
	setServingConfig(bravo.client, &quiet)
	relay := newLossRelay(t, alpha, bravo, 2)
	run(t, alpha, bravo)
	waitFor(t, convergeBudget, "both ends established", func() bool {
		return len(alpha.client.sessions.paths()) == 1 && len(bravo.client.sessions.paths()) == 1
	})
	sess := alpha.client.sessions.snapshot()[0].session
	relay.mu.Lock()
	relay.armed = true
	relay.mu.Unlock()
	sess.Probe()
	for range 2 {
		select {
		case <-relay.seen:
		case <-time.After(convergeBudget):
			t.Fatal("the liveness check sent no request")
		}
	}
	// the check's second wait, twice its first, outlasts deleteGrace, so a close begun in it that does not wait for the check's third send ends before that send and the Delete behind it
	_, outstanding := sess.NextScheduledSend(time.Now().Add(convergeBudget))
	if sent := len(relay.taken()); !outstanding || sent != 2 {
		t.Fatalf("as the close begins the session reports a next send %v after the relay took %d sends of the check, want the check outstanding after its second send", outstanding, sent)
	}
	leaveSession(sess, nil)
	took := relay.taken()
	// as the relay took them, the check went three times, the third answered, and the Delete after it, all before the close returned
	if sent := count(took, took[0]); sent != 3 {
		t.Errorf("before the close returned the relay took %d sends of the check, want 3", sent)
	}
	switch first := slices.IndexFunc(took, func(request ikeRequest) bool { return request != took[0] }); {
	case first < 0:
		t.Error("the close returned before any Delete went, want it after the Delete that follows the check's third send")
	case first < 3:
		t.Errorf("the Delete went after %d sends of the check, want it after the third", first)
	}
}

// the close of a node leaving the mesh whose Delete no answer reaches, its second send still to come at the grace's end, waits for that send and deleteAnswerMargin more and no longer, and the Delete goes twice
// here the Delete waits behind a check whose answer the relay holds, so it goes only after the close began and its second send falls due past the grace's end
// a close begun with nothing outstanding sends its Delete as its grace starts, so its second send falls due as the grace ends, and the close waits for it only where Run answers the ask first
// the test asserts the state as the close begins, the order the relay took the requests in, and the close's return against when the relay took the second send, which is no earlier than alpha sent it
// and TestNextScheduledSendReportsTheSecondSendOfTheSessionsOwnDelete and TestCloseWaitsForTheNextSendOfARequestWithSendsLeft assert the times on a virtual clock
func TestCloseWaitsForItsOwnDeletesSecondSend(t *testing.T) {
	// late is how long the relay holds the answer to the check, less than the check's first wait
	const late = 500 * time.Millisecond
	alpha, bravo := newLoopbackMesh(t)
	quiet := *bravo.cfg
	quiet.Dial.To = nil
	setServingConfig(bravo.client, &quiet)
	relay := newLossRelay(t, alpha, bravo, 0)
	run(t, alpha, bravo)
	waitFor(t, convergeBudget, "both ends established", func() bool {
		return len(alpha.client.sessions.paths()) == 1 && len(bravo.client.sessions.paths()) == 1
	})
	sess := alpha.client.sessions.snapshot()[0].session
	relay.mu.Lock()
	relay.armed, relay.late, relay.deaf = true, late, true
	relay.mu.Unlock()
	sess.Probe()
	select {
	case <-relay.seen:
	case <-time.After(convergeBudget):
		t.Fatal("the liveness check sent no request")
	}
	if _, outstanding := sess.NextScheduledSend(time.Now().Add(convergeBudget)); !outstanding {
		t.Fatal("as the close begins the session reports no next send of the check, want the check outstanding while the relay holds its answer")
	}
	leaveSession(sess, nil)
	returned := time.Now()
	took, at := relay.taken(), relay.tookAt()
	var deletes []time.Time
	for i, request := range took {
		if request != took[0] {
			deletes = append(deletes, at[i])
		}
	}
	switch {
	case len(deletes) != 2:
		t.Errorf("before the close returned the relay took %d sends of the Delete, want 2, the close returning only after the second", len(deletes))
	case returned.Sub(deletes[1]) > deleteAnswerMargin+closeLateness:
		t.Errorf("the close returned %s after the relay took the Delete's second send, want at most deleteAnswerMargin, %s, and %s of lateness", returned.Sub(deletes[1]), deleteAnswerMargin, closeLateness)
	}
}

// a session that replaces one whose peer went quiet receives before the old one's liveness check goes out again, 4 seconds after its second send, which the close of a node leaving the mesh waits for
// its search of the path MTU takes an Ack only from its own receive, which starts once the old session is closed
func TestReplacementReceivesBeforeTheOldSessionsNextSend(t *testing.T) {
	const sends = 2
	alpha, bravo := newLoopbackMesh(t)
	// bravo answers and never dials, so the session this test dials is the one that replaces alpha's
	quiet := *bravo.cfg
	quiet.Dial.To = nil
	setServingConfig(bravo.client, &quiet)
	relay := newLossRelay(t, alpha, bravo, 0)
	ctx, _ := run(t, alpha, bravo)
	waitFor(t, convergeBudget, "both ends established", func() bool {
		return len(alpha.client.sessions.paths()) == 1 && len(bravo.client.sessions.paths()) == 1
	})
	set := alpha.client.sessions
	old := set.snapshot()[0].session
	// bravo's Delete of the session it replaces would end alpha's
	relay.mu.Lock()
	relay.armed, relay.mute = true, true
	relay.mu.Unlock()
	// the replacement's handshake runs ahead of the check, so its duration takes nothing from the time before the check's next send
	sess, local, remote, key := dialOnce(t, ctx, alpha, set.contact)
	old.Probe()
	for range sends {
		select {
		case <-relay.seen:
		case <-time.After(convergeBudget):
			t.Fatal("the liveness check sent no request")
		}
	}

	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = alpha.client.serveSession(ctx, sess, sess.Child(), local, remote, key, true)
	}()
	t.Cleanup(func() {
		_ = sess.Mux().Close()
		<-served
	})
	waitFor(t, convergeBudget, "the new session to take the Ack of a probe", func() bool {
		live := set.snapshot()
		if len(live) != 1 || live[0].session != sess {
			return false
		}
		live[0].pmtu.mu.Lock()
		defer live[0].pmtu.mu.Unlock()
		return live[0].pmtu.search.tally.acked > 0
	})
	took := relay.taken()
	if sent := count(took, took[0]); sent != sends {
		t.Errorf("the new session received only after %d sends of the old session's check, want it within the grace, before a send past the %d", sent, sends)
	}
	if !old.Mux().IsClosed() {
		t.Error("the new session received with the old one's mux open")
	}
}

// a close that somebody waits behind sends its Delete at once where no request is outstanding, and the peer ends the session at it
// behind a request past its second send, whose third comes 4 seconds after that, it ends at the grace with no Delete sent
// the peer then keeps its session until its own liveness check fails, the price of a close that holds nothing back
func TestGraceAloneSendsTheDeleteOnlyWithNoRequestOutstanding(t *testing.T) {
	for _, test := range []struct {
		name string
		// sends is how often the liveness check went out unanswered before the close
		sends int
		told  bool
	}{
		{"nothing outstanding", 0, true},
		{"a request past its second send", 2, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			alpha, bravo := newLoopbackMesh(t)
			quiet := *bravo.cfg
			quiet.Dial.To = nil
			setServingConfig(bravo.client, &quiet)
			relay := newLossRelay(t, alpha, bravo, test.sends)
			run(t, alpha, bravo)
			waitFor(t, convergeBudget, "both ends established", func() bool {
				return len(alpha.client.sessions.paths()) == 1 && len(bravo.client.sessions.paths()) == 1
			})
			sess, far := alpha.client.sessions.snapshot()[0].session, bravo.client.sessions.snapshot()[0].session
			relay.mu.Lock()
			relay.armed = true
			relay.mu.Unlock()
			if test.sends > 0 {
				sess.Probe()
			}
			for range test.sends {
				select {
				case <-relay.seen:
				case <-time.After(convergeBudget):
					t.Fatal("the liveness check sent no request")
				}
			}
			closeSession(sess)
			if test.told {
				// a session whose Run has not begun sends its Delete and waits for no answer, so the close may end before the relay read it
				waitFor(t, convergeBudget, "the relay to take the Delete", func() bool { return len(relay.taken()) > test.sends })
				waitFor(t, convergeBudget, "the peer to end the session at the Delete", far.Mux().IsClosed)
				return
			}
			if deletes := len(relay.taken()) - test.sends; deletes != 0 {
				t.Errorf("the relay took %d requests past the %d of the check by the close's end, want no Delete", deletes, test.sends)
			}
			if far.Mux().IsClosed() {
				t.Error("the peer ended a session it was sent no Delete of")
			}
		})
	}
}

// closeLateness is how late past its bound a close may return on a loaded machine, less than deleteAnswerMargin so a close that waits a margin too long fails
const closeLateness = deleteAnswerMargin / 2
