// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package transport

import "testing"

// burstHostMemory is the physical memory a host of 2 GiB reports, which a hub with no Go memory limit takes a sixteenth of as its budget
const burstHostMemory = 1962 << 20

// a host of burstHostMemory holding burstSessions sessions takes the burst of one session whose reads GRO filled with 2 datagrams a buffer whole while nothing reads its queue,
// on the socket every peer shares and on one connected to the peer, up to what espHeldBytes holds
// each such buffer is charged whole, so the session's share alone holds a few dozen of them while the hub holds next to nothing of its budget
func TestSparseBurstOfOneSessionIsTakenWhole(t *testing.T) {
	const segments = 2
	for _, shape := range []struct {
		name     string
		messages int
	}{{"shared", espSendBatch / segments}, {"pair", pairReadMessages}} {
		t.Run(shape.name, func(t *testing.T) {
			hub, loops, muxes := groHub(t, ReceiveBudget(0, burstHostMemory), burstSessions, 1)
			read := groRead(boundSPI, shape.messages, segments)
			sent := 0
			for range espHeldBytes / (batchBytes + shape.messages*readBufferSize) {
				send(loops[0], read)
				sent += shape.messages * segments
			}
			if got, dropped := queuedPackets(muxes[0]), hub.Dropped(); dropped != (Dropped{}) || got != sent {
				t.Fatalf("a session of %d took %d of a burst of %d datagrams and the hub dropped %+v, its share %d bytes, the hub holding %d of its budget of %d",
					burstSessions, got, sent, dropped, hub.share(), hub.held.Load(), hub.receiveBudget())
			}
		})
	}
}
