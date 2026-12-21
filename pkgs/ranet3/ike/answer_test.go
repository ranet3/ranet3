// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/internal/bubble"
)

const (
	answerLookupDelay = 4 * time.Second
)

func answerPeer(t *testing.T) (*collisionPeer, *recorder) {
	t.Helper()
	p, events := chainPeer(t, time.Now())
	p.session = newSession(p.session.mux, nil, p.old, RekeyTiming{}, p.session.suites, true, nil)
	p.session.events = events.record
	runSession(t, p.session)
	synctest.Wait()
	return p, events
}

func wantAnswer(t *testing.T, s *Session, want Answer) {
	t.Helper()
	synctest.Wait()
	if got := s.LastAnswer(); got != want {
		t.Errorf("last answer %+v, want %+v", got, want)
	}
	select {
	case <-s.Answers():
		if want == (Answer{}) {
			t.Error("woke without an answer")
		}
	default:
		if want != (Answer{}) {
			t.Error("no wake for the answer")
		}
	}
	if cap(s.Answers()) != 1 || len(s.Answers()) != 0 {
		t.Error("answers must hold at most one wake")
	}
}

func wantAnswerEvent(t *testing.T, events *recorder, request *Header, first time.Time) {
	t.Helper()
	want := fmt.Sprintf("ike.answer > exchange=%s message_id=%d first_out=%s", exchangeName(request.ExchangeType), request.MessageID, first.Format(time.RFC3339Nano))
	if got := events.recordedAnswers(); !slices.Equal(got, []string{want}) {
		t.Errorf("answer events %q, want %q once", got, want)
	}
}

func TestCheckAnswer(t *testing.T) {
	for _, test := range []struct {
		name  string
		inner []RawPayload
	}{
		{"empty", nil},
		{"refused", refusingAnswer.inner},
		{"critical", []RawPayload{{Type: 250, Critical: true}}},
		{"invalid-syntax", invalidSyntaxAnswer},
	} {
		t.Run(test.name, bubble.Run(func(t *testing.T) {
			p, events := answerPeer(t)
			s := p.session
			wantAnswer(t, s, Answer{})
			sent := time.Now()
			s.Probe()
			request, _ := p.next("check", INFORMATIONAL, false)
			time.Sleep(quietPeriod)
			arrived := time.Now()
			p.reply(INFORMATIONAL, request.MessageID, test.inner)
			wantAnswer(t, s, Answer{sent, arrived})
			wantAnswerEvent(t, events, request, sent)
		}))
	}
}

func TestOnlyMatchedAnswersWake(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		p, events := answerPeer(t)
		s := p.session
		time.Sleep(defaultDPDInterval - quietPeriod)
		s.NoteTraffic()
		time.Sleep(quietPeriod)
		synctest.Wait()
		if s.Idle() != quietPeriod {
			t.Fatalf("idle for %s after ESP", s.Idle())
		}
		p.request(INFORMATIONAL, 0, nil)
		p.next("answer to peer", INFORMATIONAL, true)
		synctest.Wait()
		if s.Idle() != 0 {
			t.Fatalf("idle for %s after the peer's request", s.Idle())
		}
		var last Answer
		for i := range 2 {
			last.FirstOut = time.Now()
			s.Probe()
			req, _ := p.next("check", INFORMATIONAL, false)
			if i == 0 {
				p.reply(INFORMATIONAL, req.MessageID+1, nil)
				p.reply(CREATE_CHILD_SA, req.MessageID, nil)
				wantAnswer(t, s, Answer{})
			}
			time.Sleep(quietPeriod)
			last.Arrived = time.Now()
			p.reply(INFORMATIONAL, req.MessageID, nil)
			synctest.Wait()
			time.Sleep(quietPeriod)
			p.reply(INFORMATIONAL, req.MessageID, nil)
			synctest.Wait()
		}
		wantAnswer(t, s, last)
		if n := len(events.recordedAnswers()); n != 2 {
			t.Errorf("got %d answer events for two answers", n)
		}
	})(t)
}

func TestRekeyAndDeleteAnswers(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		p, events := answerPeer(t)
		s := p.session
		done := make(chan error, 1)
		sent := time.Now()
		go func() { done <- s.RekeyIKE() }()
		req, _ := p.next("rekey", CREATE_CHILD_SA, false)
		if !s.quiet.Load() {
			t.Fatal("rekey did not hold liveness checks")
		}
		s.Probe()
		if !p.silent(quietPeriod) {
			t.Fatal("probe sent during a rekey")
		}
		p.reply(CREATE_CHILD_SA, req.MessageID, notifyAnswer(N_TEMPORARY_FAILURE))
		if err := endedWithin(t, done, "rekey"); !temporaryRefusal(err) {
			t.Fatalf("rekey returned %v, want temporary refusal", err)
		}
		wantAnswer(t, s, Answer{sent, time.Now()})
		wantAnswerEvent(t, events, req, sent)
		sent = time.Now()
		go func() { done <- s.DeleteIKE() }()
		req, inner := p.next("Delete", INFORMATIONAL, false)
		if !deletesIKE(inner) {
			t.Fatal("expected the IKE SA's Delete")
		}
		p.reply(INFORMATIONAL, req.MessageID, nil)
		if err := endedWithin(t, done, "Delete"); err != nil {
			t.Fatal(err)
		}
		wantAnswer(t, s, Answer{sent, time.Now()})
		if n := len(events.recordedAnswers()); n != 2 {
			t.Errorf("got %d answer events for a rekey and a Delete", n)
		}
	})(t)
}

func TestRetainedDeleteAnswer(t *testing.T) {
	for name, malformed := range map[string]bool{"empty": false, "malformed": true} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			a := newAnsweredSession(t)
			replacement := testContext()
			replacement.spiI++
			replacement.spiR++
			s := newSession(a.s.mux, nil, replacement, RekeyTiming{}, nil, false, nil)
			s.events = a.moves.record
			s.old = a.ctx
			s.old.nextLocalMID = 3
			result := make(chan requestResult, 1)
			first := time.Now()
			pending, err := s.startRequest(&localRequest{context: s.old, exchange: INFORMATIONAL, inner: deleteIKEPayloads(), result: result})
			if err != nil {
				t.Fatal(err)
			}
			header := a.answerHeader(pending.msgID)
			time.Sleep(quietPeriod)
			raw, source := a.answer(t, pending.msgID), s.mux.Endpoint()
			if malformed {
				raw, source = malformedResponse(t, a.configured, s.mux, s.old)
			}
			if !s.dispatch(raw, source, &pending) || pending != nil {
				t.Fatal("the response did not settle the retained SA's Delete")
			}
			if got := <-result; (got.err != nil) != malformed {
				t.Errorf("Delete returned %v for malformed %v", got.err, malformed)
			}
			if s.mux.IsClosed() || s.currentContext() != replacement {
				t.Fatal("the response ended the replacement session")
			}
			wantAnswer(t, s, Answer{first, time.Now()})
			wantAnswerEvent(t, a.moves, &header, first)
		}))
	}
}

func TestAnswerTimesKeepMonotonicReadings(t *testing.T) {
	a := newAnsweredSession(t)
	a.ask(t)
	if !a.s.dispatch(a.answer(t, a.pending.msgID), a.s.mux.Endpoint(), &a.pending) {
		t.Fatal("the session did not take the answer")
	}
	got := a.s.LastAnswer()
	if got.FirstOut == got.FirstOut.Round(0) {
		t.Error("the first send lost its monotonic reading")
	}
	if got.Arrived == got.Arrived.Round(0) {
		t.Error("the arrival lost its monotonic reading")
	}
}

func TestAnswerStoredBeforeWake(t *testing.T) {
	a := newAnsweredSession(t)
	s := newSession(a.s.mux, nil, a.ctx, RekeyTiming{}, nil, false, nil)
	seen := make(chan Answer, 1)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-s.Answers():
			case <-stop:
				return
			}
			select {
			case seen <- s.LastAnswer():
			case <-stop:
				return
			}
		}
	}()
	deadline := time.After(answerBudget)
	for mid := range uint32(512) {
		first := time.Now()
		pending := &pendingRequest{context: a.ctx, msgID: mid, firstOut: first,
			localRequest: localRequest{exchange: INFORMATIONAL, result: make(chan requestResult, 1)}}
		if !s.dispatch(a.answer(t, mid), s.mux.Endpoint(), &pending) {
			t.Fatalf("the session did not take answer %d", mid)
		}
		select {
		case got := <-seen:
			if got.FirstOut != first {
				t.Fatalf("wake for answer %d gave first send %s, want %s", mid, got.FirstOut, first)
			}
		case <-deadline:
			t.Fatalf("no wake for answer %d", mid)
		}
	}
}

func TestAnswerFirstSend(t *testing.T) {
	const probeAt = requestTimeout + quietPeriod
	for _, test := range []struct {
		name  string
		fail  [3]bool
		first time.Duration
	}{
		{"initial", [3]bool{}, 0},
		{"scheduled", [3]bool{true, false, false}, requestTimeout},
		{"probe", [3]bool{true, true, false}, probeAt},
		{"later-failures", [3]bool{false, true, true}, 0},
	} {
		t.Run(test.name, bubble.Run(func(t *testing.T) {
			p, events := answerPeer(t)
			s := p.session
			good, bad := s.mux.Endpoint(), unsendableMux(t).Endpoint()
			start := time.Now()
			var held *Header
			var mark time.Time
			for i, fail := range test.fail {
				if fail {
					s.mux.AdoptEndpoint(bad)
				} else {
					s.mux.AdoptEndpoint(good)
				}
				switch i {
				case 0:
					s.requests <- &localRequest{exchange: INFORMATIONAL, inner: []RawPayload{bulkyStatus(1800)}, result: make(chan requestResult, 1)}
				case 1:
					time.Sleep(requestTimeout)
				case 2:
					time.Sleep(quietPeriod)
					mark = time.Now()
					s.Probe()
				}
				synctest.Wait()
				if (s.sendFailures != 0) != fail {
					t.Fatalf("send %d left %d failures, want failure %v", i, s.sendFailures, fail)
				}
				if !fail && held == nil {
					message, _, ok := p.read("first send")
					if !ok {
						t.FailNow()
					}
					held = &message.Header
				}
			}
			if !slices.Contains(events.recorded(), fmt.Sprintf("ike.probe > action=cut again message_id=%d", held.MessageID)) {
				t.Fatal("the probe did not resend the request in fragments")
			}
			wantAnswer(t, s, Answer{})
			time.Sleep(quietPeriod)
			p.reply(INFORMATIONAL, held.MessageID, nil)
			first := start.Add(test.first)
			wantAnswer(t, s, Answer{first, time.Now()})
			wantAnswerEvent(t, events, held, first)
			if got := s.LastAnswer().FirstOut; got.Before(mark) != (test.first < probeAt) {
				t.Errorf("first send %s compared with mark %s", got, mark)
			}
		}))
	}
}

func TestAnswerAfterPartialSend(t *testing.T) {
	for _, failed := range []byte{1, 2} {
		t.Run(fmt.Sprint(failed), bubble.Run(func(t *testing.T) {
			a := newAnsweredSession(t)
			a.pending = &pendingRequest{context: a.ctx, localRequest: localRequest{exchange: INFORMATIONAL, result: make(chan requestResult, 1)}}
			refused := errors.New("send refused")
			send := func(b []byte) error {
				time.Sleep(quietPeriod)
				if b[0] == failed {
					return refused
				}
				return nil
			}
			first := time.Now()
			if err := sendEach(a.pending.beginSend(a.s, send), [][]byte{{1}, {2}}); err != refused {
				t.Fatalf("partial send returned %v", err)
			}
			time.Sleep(requestTimeout)
			if err := a.pending.beginSend(a.s, send)([]byte{3}); err != nil {
				t.Fatal(err)
			}
			a.arrive(t, a.configured, a.answer(t, 0))
			if got := a.s.LastAnswer().FirstOut; got != first {
				t.Errorf("first send %s, want partial send at %s", got, first)
			}
		}))
	}
}

// an attempt is stamped as it hands its first datagram to the transport, after the lookups of the path its readying and its send make, either of which can block
func TestAnswerFirstSendIsStampedAfterItsPathLookup(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		p, events := chainPeer(t, time.Now())
		stalled := func() (int, error) {
			time.Sleep(answerLookupDelay)
			return 0, errors.New("no path MTU")
		}
		s := newSession(p.session.mux, nil, p.old, RekeyTiming{}, p.session.suites, true, stalled)
		s.events = events.record
		p.session = s
		runSession(t, s)
		synctest.Wait()
		start := time.Now()
		s.Probe()
		request, _ := p.next("check", INFORMATIONAL, false)
		sent := time.Now()
		wantDelay := 2 * answerLookupDelay
		if took := sent.Sub(start); took != wantDelay {
			t.Fatalf("the check went out after %s, want %s for two path lookups", took, wantDelay)
		}
		time.Sleep(quietPeriod)
		arrived := time.Now()
		p.reply(INFORMATIONAL, request.MessageID, nil)
		wantAnswer(t, s, Answer{sent, arrived})
		wantAnswerEvent(t, events, request, sent)
	})(t)
}

func TestAnswerLateUsesTimeBeforeSecondPathLookup(t *testing.T) {
	for _, test := range []struct {
		name     string
		lateFrom time.Duration
		late     bool
	}{
		{"during second lookup", answerLookupDelay + answerLookupDelay/2, false},
		{"at start of second lookup", answerLookupDelay, true},
	} {
		t.Run(test.name, bubble.Run(func(t *testing.T) {
			p, events := chainPeer(t, time.Now())
			stalled := func() (int, error) {
				time.Sleep(answerLookupDelay)
				return 0, errors.New("no path MTU")
			}
			s := newSession(p.session.mux, nil, p.old, RekeyTiming{}, p.session.suites, true, stalled)
			s.events = events.record
			p.session = s
			runSession(t, s)
			synctest.Wait()
			result := make(chan requestResult, 1)
			start := time.Now()
			s.requests <- &localRequest{exchange: INFORMATIONAL, result: result, lateFrom: start.Add(test.lateFrom)}
			request, _ := p.next("request", INFORMATIONAL, false)
			first := start.Add(2 * answerLookupDelay)
			if sent := time.Now(); sent != first {
				t.Fatalf("peer received the request at %s, want %s", sent, first)
			}
			time.Sleep(quietPeriod)
			arrived := time.Now()
			p.reply(INFORMATIONAL, request.MessageID, nil)
			wantAnswer(t, s, Answer{first, arrived})
			if len(result) == 0 {
				t.Fatal("no request result")
			}
			got := <-result
			if got.err != nil {
				t.Fatal(got.err)
			}
			if got.late != test.late {
				t.Errorf("late = %v, want %v", got.late, test.late)
			}
		}))
	}
}

func TestSpentLivenessCheckReasksForPeerHeardDuringFinalPathLookup(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		const lookupDelay = 4 * time.Second
		const arrivalBoundaryStep = time.Nanosecond
		p, events := chainPeer(t, time.Now())
		stalled := func() (int, error) {
			time.Sleep(lookupDelay)
			return 0, errors.New("no path MTU")
		}
		s := newSession(p.session.mux, nil, p.old, RekeyTiming{}, p.session.suites, true, stalled)
		s.events = events.record
		p.session = s
		pending, err := s.startRequest(&localRequest{exchange: INFORMATIONAL, dpd: true})
		if err != nil {
			t.Fatal(err)
		}
		request, _ := p.next("check", INFORMATIONAL, false)
		pending.attempts = maxRetransmits - 1
		pending.sent = maxRetransmits - 1
		time.Sleep(arrivalBoundaryStep)
		start := time.Now()
		s.sendPending(pending)
		if took := time.Since(start); took != lookupDelay {
			t.Fatalf("the retry took %s, want %s for one path lookup", took, lookupDelay)
		}
		retry, _ := p.next("last ordinary retry", INFORMATIONAL, false)
		if retry.MessageID != request.MessageID {
			t.Fatalf("the retry had Message ID %d, want %d", retry.MessageID, request.MessageID)
		}
		if pending.attempts != maxRetransmits || pending.sent != maxRetransmits {
			t.Fatalf("the check spent %d attempts under its current cut and %d sends, want %d of each", pending.attempts, pending.sent, maxRetransmits)
		}
		if !pendingRetransmitsExhausted(pending, true) || pending.sent >= maxRetransmitsWhileBusy {
			t.Fatal("the check should have only the busy peer allowance left")
		}
		current := s.currentContext()
		if !pending.reasks(current, start.Add(lookupDelay/2)) {
			t.Error("the check skipped a peer heard during the last path lookup")
		}
		if pending.reasks(current, start) {
			t.Error("the check would send again for a peer heard as the last path lookup began")
		}
	})(t)
}

func TestAnswerAfterSpentCheck(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		p, _ := answerPeer(t)
		s := p.session
		first := time.Now()
		s.Probe()
		for _, at := range checkSends(requestTimeout, maxRetransmits) {
			time.Sleep(time.Until(first.Add(at)))
			p.next("check", INFORMATIONAL, false)
		}
		time.Sleep(quietPeriod)
		s.NoteTraffic()
		time.Sleep(time.Until(first.Add(checkEnd)))
		last, _ := p.next("check after ESP", INFORMATIONAL, false)
		wantAnswer(t, s, Answer{})
		p.reply(INFORMATIONAL, last.MessageID, nil)
		wantAnswer(t, s, Answer{first, time.Now()})
	})(t)
}

func TestConcurrentAnswerReaders(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		s, peer, _ := silentPeerSession(t, nil)
		runSession(t, peer)
		var readers sync.WaitGroup
		for range 4 {
			readers.Go(func() {
				for range 32 {
					s.Probe()
					select {
					case <-s.Answers():
					default:
					}
					if a := s.LastAnswer(); a.Arrived.Before(a.FirstOut) || a.FirstOut.IsZero() != a.Arrived.IsZero() {
						t.Errorf("inconsistent answer %+v", a)
					}
					time.Sleep(quietPeriod)
				}
			})
		}
		readers.Wait()
		synctest.Wait()
		if s.LastAnswer().Arrived.IsZero() {
			t.Fatal("no check was answered")
		}
	})(t)
}

type checkPath struct {
	name           string
	down, up, back time.Duration
	esp            bool
}

type checkTrace struct {
	failed, sent, answered []time.Duration
	end                    time.Duration
	attempts               int
}

const (
	watchDelay   = 250 * time.Millisecond
	observeUntil = 300 * time.Second
)

func TestAnswerReaderLeavesCheckSchedule(t *testing.T) {
	for _, path := range []checkPath{
		{"silent", 0, 5 * time.Second, 0, false},
		{"back-at-five", 0, 5 * time.Second, 5 * time.Second, false},
		{"back-at-twenty-two", 0, 5 * time.Second, 22 * time.Second, false},
		{"old-check", 10500 * time.Millisecond, 15 * time.Second, 15 * time.Second, false},
		{"old-check-with-esp", 10500 * time.Millisecond, 15 * time.Second, 15 * time.Second, true},
	} {
		t.Run(path.name, func(t *testing.T) {
			var without, with checkTrace
			t.Run("without", bubble.Run(func(t *testing.T) { without = path.run(t, false) }))
			t.Run("with", bubble.Run(func(t *testing.T) { with = path.run(t, true) }))
			if !reflect.DeepEqual(without, with) {
				t.Errorf("without reader %+v, with reader %+v", without, with)
			}
		})
	}
}

func (path checkPath) run(t *testing.T, read bool) checkTrace {
	t.Helper()
	var trace checkTrace
	lines := recordLines(t)
	h := newResponderHarness(t, nil)
	cfg := h.peerConfig()
	start := time.Now()
	cfg.RemotePort = relay(t, h.remotePort, func(out bool, header *Header, _ []byte) bool {
		if header == nil || header.ExchangeType != INFORMATIONAL {
			return true
		}
		at := time.Since(start)
		if out {
			trace.sent = append(trace.sent, at)
		}
		// With a check already in flight at the outage, only the first returning reply gets through.
		if path.back == 0 || at < path.back || path.down > 0 && len(trace.answered) != 0 {
			return out && at < path.down
		}
		if !out {
			trace.answered = append(trace.answered, at)
		}
		return true
	})
	s, peer := dialPaused(t, h, cfg)
	bad, err := cfg.Hub.NewMux(cfg.RemoteAddr, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer bad.Close()
	good := s.mux.Endpoint()
	peer.dpdEvery = time.Hour
	runSession(t, peer)
	run := runSession(t, s)
	var answers []Answer
	if read {
		stop := make(chan struct{})
		defer close(stop)
		go func() {
			for {
				select {
				case <-s.Answers():
					answers = append(answers, s.LastAnswer())
				case <-stop:
					return
				}
			}
		}()
	}
	synctest.Wait()
	time.Sleep(time.Until(start.Add(path.down)))
	s.mux.AdoptEndpoint(bad.Endpoint())
	time.Sleep(watchDelay)
	s.Probe()
	time.Sleep(time.Until(start.Add(path.up)))
	s.mux.AdoptEndpoint(good)
	time.Sleep(watchDelay)
	s.Probe()
	if path.esp {
		const every = time.Second
		for at := path.up + 2*every; at < observeUntil; at += every {
			time.Sleep(time.Until(start.Add(at)))
			s.NoteTraffic()
		}
	}
	select {
	case err := <-run:
		trace.end = time.Since(start)
		if err == nil {
			t.Fatal("session ended without an error")
		}
		if _, parseErr := fmt.Sscanf(err.Error(), "ike: peer unresponsive after %d attempts", &trace.attempts); parseErr != nil {
			t.Fatalf("unexpected session end: %v", err)
		}
	case <-time.After(time.Until(start.Add(observeUntil))):
	}
	synctest.Wait()
	for _, r := range lines.records {
		if r.Message == "ike cannot send to the peer" || r.Message == "ike send failed again" {
			trace.failed = append(trace.failed, r.Time.Sub(start))
		}
	}
	path.check(t, trace)
	if read {
		if len(trace.answered) == 0 {
			wantAnswer(t, s, Answer{})
		}
		if len(answers) != len(trace.answered) {
			t.Fatalf("read %d answers for %d replies", len(answers), len(trace.answered))
		}
		for i, at := range trace.answered {
			first := at
			if i == 0 {
				first = trace.sent[0]
			}
			if got := answers[i]; got.FirstOut.Sub(start) != first || got.Arrived.Sub(start) != at || got.FirstOut.Before(start.Add(path.up)) != (path.down > 0) {
				t.Errorf("answer %d was %+v, want first send at %s and reply at %s", i, got, first, at)
			}
		}
	}
	return trace
}

func (path checkPath) check(t *testing.T, trace checkTrace) {
	t.Helper()
	var want checkTrace
	first := watchDelay
	if path.down > 0 {
		first = defaultDPDInterval
	}
	for _, delay := range checkSends(requestTimeout, maxRetransmits) {
		at := first + delay
		if at >= path.down && at < path.up {
			want.failed = append(want.failed, at)
			continue
		}
		want.sent = append(want.sent, at)
		if path.back != 0 && at >= path.back {
			want.answered = append(want.answered, at)
			break
		}
	}
	switch {
	case path.esp:
	case path.down == 0 && path.back != 0:
		for at := want.answered[0] + defaultDPDInterval; at < observeUntil; at += defaultDPDInterval {
			want.sent = append(want.sent, at)
			want.answered = append(want.answered, at)
		}
	default:
		if path.down > 0 {
			for _, delay := range checkSends(requestTimeout, maxRetransmits) {
				want.sent = append(want.sent, want.answered[0]+defaultDPDInterval+delay)
			}
		}
		want.attempts = maxRetransmits
		if len(trace.sent) == 0 {
			t.Fatal("no check reached the path")
		}
		want.end = trace.sent[len(trace.sent)-1] + requestTimeout<<(want.attempts-1)
	}
	if !reflect.DeepEqual(trace, want) {
		t.Errorf("got %+v, want %+v", trace, want)
	}
	t.Logf("failed %v, sent %v, answered %v, end %s after %d unanswered attempts", trace.failed, trace.sent, trace.answered, trace.end, trace.attempts)
}
