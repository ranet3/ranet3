// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build darwin && !ios

package client

import "testing"

// a start syncs the state file through a descriptor opened for reading alone, which macOS answers with F_FULLFSYNC, and a sync it refused would cost the router id at every start
// two restarts each keep the router id the first start drew and start past the seqno limit they found
func TestDarwinKeepsTheRouterIDAcrossTwoRestarts(t *testing.T) {
	dir := t.TempDir()
	first, _ := stateNode(t, "alpha", dir)
	drawn, _ := first.speaker.Origin()
	found := drawn.Limit
	for restart := range 2 {
		c, bus := stateNode(t, "alpha", dir)
		kept, seqno := c.speaker.Origin()
		if kept.RouterID != drawn.RouterID || seqno != found+1 {
			t.Errorf("restart %d advertises %x at seqno %d, want %x past the limit %d", restart+1, kept.RouterID, seqno, drawn.RouterID, found)
		}
		if got := startRaise(t, bus)["drawn"]; got != "" {
			t.Errorf("restart %d says the router id was drawn because %q", restart+1, got)
		}
		found = kept.Limit
	}
}
