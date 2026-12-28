// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/bubble"
)

// recordPoll is how often a test looks again for an event it waits on
const recordPoll = 10 * time.Millisecond

// defaultSuite is the suite a completed rekey names under the default lists, by the SA it replaced
var defaultSuite = map[string]string{"child": "aes256gcm", "ike": "aes256gcm/sha384/x25519"}

// recorder keeps what a Recorder was handed, one line per event, with ike.answer apart in answers
// recorded leaves ike.answer out, since a rekey or a close can draw answers before and after its own events
type recorder struct {
	mu      sync.Mutex
	lines   []string
	at      []time.Time
	answers []string
}

func (r *recorder) record(local, remote identity.Identity, kind string, attrs ...slog.Attr) {
	line := []string{kind, local.String() + ">" + remote.String()}
	for _, attr := range attrs {
		if attr.Key != "err" && attr.Key != "from" {
			line = append(line, attr.String())
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if kind == "ike.answer" {
		r.answers = append(r.answers, strings.Join(line, " "))
		return
	}
	r.lines, r.at = append(r.lines, strings.Join(line, " ")), append(r.at, time.Now())
}

func (r *recorder) recordedAnswers() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.answers)
}

func (r *recorder) recorded() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.lines)
}

// times is when each event recorded as line happened
func (r *recorder) times(line string) []time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	var at []time.Time
	for i, got := range r.lines {
		if got == line {
			at = append(at, r.at[i])
		}
	}
	return at
}

// onEvent is a Recorder that runs do where the session records kind, on the goroutine that records it
func onEvent(kind string, do func()) Recorder {
	return func(_, _ identity.Identity, recorded string, _ ...slog.Attr) {
		if recorded == kind {
			do()
		}
	}
}

// both roles record the ID each resolved and the rekeys they start, with the session's two ends, the SA and how it came out
// a completed rekey names the suite of the SA that replaced the old one, by the names of the lists
func TestSessionsRecordTheirRekeys(t *testing.T) { bubble.Run(testSessionsRecordTheirRekeys)(t) }

func testSessionsRecordTheirRekeys(t *testing.T) {
	answered, dialed := &recorder{}, &recorder{}
	h := newResponderHarness(t, nil, answered.record)
	cfg := h.peerConfig()
	cfg.Events = dialed.record
	ctx, cancel := context.WithTimeout(context.Background(), answerBudget)
	defer cancel()
	initiator, err := InitiateContext(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	responder := <-h.sessions
	<-h.identities
	go initiator.Run(ctx)
	go responder.Run(ctx)

	// a rekey asked for while another runs runs no exchange
	// so it records nothing
	initiator.childRekeying.Store(true)
	if err := initiator.RekeyChild(); err == nil {
		t.Error("a rekey asked for while another ran succeeded")
	}
	if err := initiator.RekeyChildProactively(); err != nil {
		t.Errorf("a proactive rekey that found one running failed: %v", err)
	}
	initiator.childRekeying.Store(false)
	if err := initiator.RekeyChild(); err != nil {
		t.Fatalf("the initiator could not rekey its Child SA: %v", err)
	}
	first := responder.currentContext().spiI
	if err := responder.RekeyIKE(); err != nil {
		t.Fatalf("the responder could not rekey the IKE SA: %v", err)
	}
	initiator.Mux().Close()
	if err := initiator.RekeyChild(); err == nil {
		t.Fatal("a rekey over a closed session succeeded")
	}
	// the IKE SA the rekey replaced ends at the responder's Delete of it, which the initiator answers
	if got, want := dialed.recorded(), []string{
		"ike.id.resolved testorg/client:2>testorg/server:1 type=dn sent=dn",
		"ike.rekey.started testorg/client:2>testorg/server:1 sa=child", "ike.rekey.completed testorg/client:2>testorg/server:1 sa=child suite=aes256gcm",
		fmt.Sprintf("ike.sa.retired testorg/client:2>testorg/server:1 sa=ike spi=%016x replaced=peer reason=deleted", first),
		"ike.rekey.started testorg/client:2>testorg/server:1 sa=child", "ike.rekey.failed testorg/client:2>testorg/server:1 sa=child",
	}; !slices.Equal(got, want) {
		t.Errorf("the dialed session recorded %q, want %q", got, want)
	}
	if got, want := answered.recorded(), []string{
		"ike.id.resolved testorg/server:1>testorg/client:2 type=dn sent=dn",
		"ike.rekey.started testorg/server:1>testorg/client:2 sa=ike",
		fmt.Sprintf("ike.sa.retired testorg/server:1>testorg/client:2 sa=ike spi=%016x replaced=own reason=answered", first),
		"ike.rekey.completed testorg/server:1>testorg/client:2 sa=ike suite=aes256gcm/sha384/x25519",
	}; !slices.Equal(got, want) {
		t.Errorf("the answered session recorded %q, want %q", got, want)
	}
}

// a handshake the responder refuses is recorded where it is said, with no session to name
func TestResponderRecordsARefusedHandshake(t *testing.T) {
	bubble.Run(testResponderRecordsARefusedHandshake)(t)
}

func testResponderRecordsARefusedHandshake(t *testing.T) {
	answered := &recorder{}
	h := newResponderHarness(t, trustsNobody, answered.record)
	if session, err := h.dial(t); err == nil {
		session.Mux().Close()
		t.Fatal("a peer the trust refuses was let in")
	}
	for deadline := time.Now().Add(answerBudget); !slices.Contains(answered.recorded(), "ike.handshake.failed >"); {
		if time.Now().After(deadline) {
			t.Fatalf("the refusal was not recorded, only %q", answered.recorded())
		}
		time.Sleep(recordPoll)
	}
}
