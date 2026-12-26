// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"cmp"
	"slices"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/lan"
)

// discoveryEntry measures time since the last refresh at the instant used to check expiry.
func discoveryEntry(now time.Time, id identity.Identity, link string, entry lan.Peer) control.DiscoveryEntry {
	return control.DiscoveryEntry{Node: id.String(), Link: link, Address: entry.Address, Port: entry.Port, Last: entry.Last, Ago: control.Duration(now.Sub(entry.Last))}
}

func (c *Client) DebugDiscovery() control.DiscoveryInfo {
	d := c.discovery
	d.mu.Lock()
	defer d.mu.Unlock()
	info := control.DiscoveryInfo{Enabled: d.wire != nil, Reason: d.closedReason()}
	now := time.Now()
	for _, link := range d.links {
		row := control.DiscoveryLink{Name: link.name, Sparse: link.link.Sparse(), Next: link.link.Next(), Sent: link.sent, Answered: link.answered, Refused: make(map[string]uint64)}
		for _, count := range link.suppressed {
			row.Suppressed += count
		}
		for reason, count := range link.refused {
			row.Refused[string(reason)] = count
		}
		for id, entry := range link.link.Entries(now) {
			row.Entries = append(row.Entries, discoveryEntry(now, id, link.name, entry))
		}
		slices.SortFunc(row.Entries, func(a, b control.DiscoveryEntry) int { return cmp.Compare(a.Node, b.Node) })
		info.Links = append(info.Links, row)
	}
	slices.SortFunc(info.Links, func(a, b control.DiscoveryLink) int { return cmp.Compare(a.Name, b.Name) })
	return info
}

func (d *discovery) entries(id identity.Identity) []control.DiscoveryEntry {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	var out []control.DiscoveryEntry
	for _, link := range d.links {
		if entry, ok := link.link.Peer(now, id.Node()); ok {
			out = append(out, discoveryEntry(now, id.Node(), link.name, entry))
		}
	}
	slices.SortFunc(out, func(a, b control.DiscoveryEntry) int { return cmp.Compare(a.Link, b.Link) })
	return out
}
