// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"errors"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/bubble"
)

// a Child SA request a caller queued behind an outstanding exchange stays unsent once pq required decides to replace the IKE SA
// the IKE SA starts to close at that decision, before the goroutine sending its Delete runs
// so that Delete is the next request on the IKE SA and its last
func TestPQRequiredReplacementSendsNoChildSARequestQueuedBeforeIt(t *testing.T) {
	bubble.Run(testPQRequiredReplacementSendsNoChildSARequestQueuedBeforeIt)(t)
}

func testPQRequiredReplacementSendsNoChildSARequestQueuedBeforeIt(t *testing.T) {
	dialed := &recorder{}
	h := newResponderHarness(t, nil)
	cfg, dialing := listedConfig(h, dialed.record)
	decided := make(chan struct{})
	decide := sync.OnceFunc(func() { close(decided) })
	cfg.Events = func(local, remote identity.Identity, kind string, attrs ...slog.Attr) {
		dialed.record(local, remote, kind, attrs...)
		if kind == "ike.suite.unlisted" {
			decide()
		}
	}
	var watching atomic.Bool
	// the Message ID of the liveness check, -1 before it
	var check atomic.Int64
	check.Store(-1)
	var children, deletes atomic.Int32
	// the relay holds the liveness check until freed, so the check is answered with no retransmission
	checking, freed := make(chan struct{}), make(chan struct{})
	free := sync.OnceFunc(func() { close(freed) })
	defer free()
	cfg.RemotePort = relay(t, h.remotePort, func(fromInitiator bool, header *Header, _ []byte) bool {
		if !watching.Load() || !fromInitiator || header == nil || header.IsResponse() {
			return true
		}
		switch header.ExchangeType {
		case CREATE_CHILD_SA:
			children.Add(1)
		case INFORMATIONAL:
			if check.CompareAndSwap(-1, int64(header.MessageID)) {
				close(checking)
				<-freed
			} else if int64(header.MessageID) != check.Load() {
				deletes.Add(1)
			}
		}
		return true
	})
	initiator, responder := dialPaused(t, h, cfg)
	runSession(t, responder)
	run := runSession(t, initiator)
	if !waitUntil(initiator.serving.Load) {
		t.Fatal("Run never served the session")
	}
	suite := initiator.Suite().IKE()
	// the goroutine that sends the replacement's Delete waits in deleteIKEOnce until release
	// as one the scheduler has not run yet
	// the bubble's clock stands still meanwhile, so the test waits on channels alone
	released, entered := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(released) })
	defer release()
	go initiator.deleteIKEOnce.Do(func() {
		close(entered)
		<-released
		initiator.deleteIKEErr = initiator.deleteIKE()
	})
	<-entered
	watching.Store(true)
	initiator.Probe()
	select {
	case <-checking:
	case <-time.After(answerBudget):
		t.Fatal("no liveness check went out")
	}
	rekeyed := make(chan error, 1)
	go func() { rekeyed <- initiator.RekeyChild() }()
	if !waitUntil(func() bool { return len(initiator.requests) == 1 }) {
		t.Fatal("the Child SA rekey did not wait in the queue behind the liveness check")
	}
	required := requiredLists(t)
	dialing.Store(&required)
	initiator.SuitesChanged()
	select {
	case <-decided:
	case <-time.After(answerBudget):
		t.Fatal("the session made no decision on its SAs under pq required")
	}
	if line := "ike.suite.unlisted " + dialedPair + " sa=ike suite=" + suite + " action=replace"; !slices.Contains(dialed.recorded(), line) {
		t.Fatalf("%q was not recorded, only %q", line, dialed.recorded())
	}
	free()
	if err := answeredWithin(t, rekeyed, "the queued Child SA rekey"); err == nil {
		t.Error("the Child SA rekey queued before the replacement completed on the IKE SA it replaces")
	}
	if got := children.Load(); got != 0 {
		t.Errorf("the session sent %d CREATE_CHILD_SA requests on the IKE SA its replacement deletes, want none", got)
	}
	release()
	if err := endedWithin(t, run, "dialing"); !errors.Is(err, ErrPQUnmet) {
		t.Errorf("the session ended with %v, want its IKE SA deleted under pq required", err)
	}
	if got := deletes.Load(); got != 1 {
		t.Errorf("%d requests followed the liveness check, want the Delete of the IKE SA alone", got)
	}
}
