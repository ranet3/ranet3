// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package control

import (
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"time"
)

const PathDebugDiscovery = PathDebug + "discovery"

func init() { debugRead(PathDebugDiscovery, "discovery", DiscoverySource.DebugDiscovery) }

type DiscoverySource interface{ DebugDiscovery() DiscoveryInfo }

type DiscoveryInfo struct {
	Enabled bool            `json:"enabled"`
	Reason  string          `json:"reason,omitempty"`
	Links   []DiscoveryLink `json:"links,omitempty"`
}

type DiscoveryLink struct {
	Name       string            `json:"name"`
	Sparse     bool              `json:"sparse"`
	Next       time.Time         `json:"next"`
	Sent       uint64            `json:"sent"`
	Answered   uint64            `json:"answered"`
	Refused    map[string]uint64 `json:"refused"`
	Suppressed uint64            `json:"suppressed"`
	Entries    []DiscoveryEntry  `json:"entries,omitempty"`
}

type DiscoveryEntry struct {
	Node    string     `json:"node"`
	Link    string     `json:"link"`
	Address netip.Addr `json:"address"`
	Port    uint16     `json:"port"`
	Last    time.Time  `json:"last"`
	Ago     Duration   `json:"ago"`
}

func RenderDiscovery(w io.Writer, info DiscoveryInfo) {
	if !info.Enabled {
		pairs(w, [][]string{{"Discovery", "off: " + info.Reason}})
		return
	}
	rows := [][]string{{"Discovery", "on"}}
	for _, link := range info.Links {
		state := "ordinary"
		if link.Sparse {
			state = "sparse"
		}
		rows = append(rows, []string{"Link " + link.Name, state}, []string{"Next", link.Next.UTC().Format(time.RFC3339)}, []string{"Queries", fmt.Sprint(link.Sent)}, []string{"Answers", fmt.Sprint(link.Answered)})
		reasons := make([]string, 0, len(link.Refused))
		for reason, count := range link.Refused {
			reasons = append(reasons, fmt.Sprintf("%s: %d", reason, count))
		}
		slices.Sort(reasons)
		rows = append(rows, []string{"Refused", strings.Join(reasons, ", ")}, []string{"Suppressed", fmt.Sprint(link.Suppressed)})
		for _, entry := range link.Entries {
			rows = append(rows, []string{"Peer " + entry.Node, fmt.Sprintf("%s:%d, heard %s ago, at %s UTC", entry.Address, entry.Port, sinceText(time.Duration(entry.Ago)), entry.Last.UTC().Format(time.DateTime))})
		}
	}
	pairs(w, rows)
}

func (c *Client) Discovery() (DiscoveryInfo, error) {
	return read[DiscoveryInfo](c, PathDebugDiscovery)
}
