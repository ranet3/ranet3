// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package control

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestDiscoveryViewKeepsLiveEntriesAndRefusals(t *testing.T) {
	entry := DiscoveryEntry{Node: "example/peer", Link: "link-a", Address: netip.MustParseAddr("192.0.2.11"), Port: 13000, Last: time.Unix(0, 0).UTC(), Ago: Duration(65 * time.Second)}
	info := DiscoveryInfo{Enabled: true, Links: []DiscoveryLink{{Name: "link-a", Next: time.Unix(0, 0).UTC(), Sent: 3, Answered: 2, Refused: map[string]uint64{"wrong ttl": 1}, Suppressed: 1, Entries: []DiscoveryEntry{entry}}}}
	var out bytes.Buffer
	RenderDiscovery(&out, info)
	golden(t, "discovery.txt", out.Bytes())
	body, err := json.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{`"address":"192.0.2.11"`, `"next":"1970-01-01T00:00:00Z"`, `"suppressed":1`, `"wrong ttl":1`, `"last":"1970-01-01T00:00:00Z"`, `"ago":"1m5s"`} {
		if !strings.Contains(string(body), part) {
			t.Fatalf("view lost %q: %s", part, body)
		}
	}
	out.Reset()
	RenderPeers(&out, []Peer{{Path: "example/peer:0@0", Peer: "example/peer", Generated: true, Discovery: []DiscoveryEntry{entry}}})
	if !strings.Contains(out.String(), "LAN") || !strings.Contains(out.String(), "link-a 192.0.2.11:13000") {
		t.Fatalf("peer lost LAN column: %s", out.String())
	}
}
