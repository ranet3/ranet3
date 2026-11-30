// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package dns

import "time"

const (
	// maxDatagram is the read buffer of a query datagram, the largest UDP payload
	maxDatagram = 65535
	// maxConnections bounds the TCP connections one address serves at once
	maxConnections = 64
	// idleTimeout closes a TCP connection that sends no whole query for this
	// long, and bounds each reply's write, on the order of seconds as RFC 7766
	// section 6.2.3 recommends
	idleTimeout = 10 * time.Second
	// acceptRetry is the pause after an accept that failed for another reason than the close
	acceptRetry = 50 * time.Millisecond
	// maxZone is the longest zone a label of 63 octets fits under, a name
	// taking at most 253 octets written out
	maxZone = 253 - 64
	// authorityLabel names the resolver itself under the zone, the target of
	// the zone's NS record and its SOA's MNAME, which no member's label takes
	authorityLabel = "ns"
)

// the reasons a record of this node's organization publishes no name
const (
	reasonNotSingleLabel  = "not_single_label"
	reasonReservedHyphens = "reserved_hyphens"
	reasonDuplicateLabel  = "duplicate_label"
	reasonReservedLabel   = "reserved_label"
)
