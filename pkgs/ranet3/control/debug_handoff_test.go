// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package control

import (
	"bytes"
	"net/netip"
	"testing"
	"time"
)

func TestHandoffViewHasARowForEachSessionAndAttempt(t *testing.T) {
	age := Duration(3 * time.Second)
	address, own, other := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2")
	nodes := []HandoffNode{
		{Node: "example/alpha", Destination: other, Session: &HandoffSession{Path: "example/alpha@", Link: "lan", Address: address, Age: age, Hosts: 2, InUse: 2}},
		{Node: "example/bravo", Session: &HandoffSession{Path: "example/bravo@", Link: "lan", Address: address, Age: age, Down: true, Hosts: 1, Hold: Duration(20 * time.Second), Left: Duration(12 * time.Second), Waiting: true}},
		{Node: "example/bravo-2", Session: &HandoffSession{Path: "example/bravo-2@", Link: "lan", Address: address, Age: age, Hosts: 1, Hold: Duration(20 * time.Second), Waiting: true}},
		{Node: "example/charlie", Wait: age, Attempts: []HandoffAttempt{
			{Role: "initiator", Stage: HandoffLink, Age: &age, Own: own, Other: other, Link: "lan", Address: address}, {Role: "responder", Stage: HandoffRefusal, Own: own, Other: other},
		}},
		{Node: "example/charlie-2", Public: HandoffPublic{Attempts: 12}, Session: &HandoffSession{Path: "example/charlie-2@", Link: "lan", Address: netip.MustParseAddr("192.0.2.65"), Outer: netip.MustParseAddrPort("203.0.113.9:40112"), Age: age, Hosts: 1, InUse: 1}},
		{Node: "example/charlie-3", Public: HandoffPublic{Attempts: 1}, Attempts: []HandoffAttempt{
			{Role: "responder", Stage: HandoffLink, Age: &age, Own: own, Other: other, Link: "lan", Address: netip.MustParseAddr("192.0.2.65"), Outer: netip.MustParseAddrPort("203.0.113.9:40112")},
		}},
		{Node: "example/delta", Destination: other, Wait: Duration(90 * time.Second), Delay: Duration(62 * time.Second)},
	}
	var out bytes.Buffer
	RenderHandoff(&out, nodes)
	golden(t, "handoff.txt", out.Bytes())
	goldenJSON(t, "handoff.json", nodes)
}
