// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package control

import "net/netip"

const PathDebugDNS = PathDebug + "dns"

func init() { debugRead(PathDebugDNS, "dns", DNSSource.DebugDNS) }

// DNSSource reports the host-only resolver of cap.dns, its answer view and
// the routing refusal of Q6
type DNSSource interface {
	DebugDNS() DNSDebug
}

func (c *Client) DNS() (DNSDebug, error) { return read[DNSDebug](c, PathDebugDNS) }

// DNSDebug is the resolver and the holds. Zone is empty without cap.dns, and
// the holds stand whether or not it is set.
type DNSDebug struct {
	Zone string `json:"zone,omitempty"`
	// Snapshot reports the view a verified snapshot gives, without which every name answers SERVFAIL
	Snapshot bool   `json:"snapshot"`
	Serial   uint32 `json:"serial,omitzero"`
	// Listeners is each family's listen address, UDP and TCP bound together or neither
	Listeners []DNSListener `json:"listeners,omitempty"`
	Members   []DNSMember   `json:"members,omitempty"`
	Withheld  []DNSWithheld `json:"withheld,omitempty"`
	// Mismatch is each family whose signed overlay the local one differs from
	Mismatch []string `json:"mismatch,omitempty"`
	// Held is each signed host address the local overlay leaves out, to which no route leads
	Held  []netip.Addr `json:"held,omitempty"`
	Drops DNSDrops     `json:"drops"`
}

// DNSListener is one family's sockets on port 53
type DNSListener struct {
	Address netip.Addr `json:"address"`
	Bound   bool       `json:"bound"`
	// Error is the last bind's failure of a family not bound, retried until it binds
	Error string `json:"error,omitempty"`
}

// DNSMember is a record published under its label
type DNSMember struct {
	Label     string       `json:"label"`
	Identity  string       `json:"identity"`
	Addresses []netip.Addr `json:"addresses"`
}

// DNSWithheld is a record, or every record sharing a label, publishing no name
type DNSWithheld struct {
	Label      string   `json:"label,omitempty"`
	Identities []string `json:"identities"`
	Reason     string   `json:"reason"`
}

// DNSDrops counts the queries the listeners refused: arriving on another
// interface than loopback, with no arrival reported, and past the
// connection limit
type DNSDrops struct {
	OffHost    uint64 `json:"off_host"`
	Unreported uint64 `json:"unreported"`
	Busy       uint64 `json:"busy"`
}
