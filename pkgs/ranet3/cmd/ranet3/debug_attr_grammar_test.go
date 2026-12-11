// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"strings"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
)

type responderEventSource struct{ stubSource }

func (responderEventSource) DebugFollow(query control.EventQuery) ([]control.Event, control.Subscription) {
	event := control.Event{Seq: 1, At: time.Now(), Kind: "ike.session.established", Attrs: map[string]string{"role": "responder"}}
	return stubbed(query, event), scripted{events: make(chan control.Delivery)}
}

func TestWaitRefusesConflictingAttributes(t *testing.T) {
	socket := serve(t, responderEventSource{})
	out, err := execute(t, "debug", "wait", "ike.session.established", "--attr", "role=initiator", "--attr", "role=responder", "--control", socket)
	if err == nil || !strings.Contains(out, "role") {
		t.Errorf("conflicting attributes printed %q and ended with %v, want a refusal naming the duplicate key", out, err)
	}
}
