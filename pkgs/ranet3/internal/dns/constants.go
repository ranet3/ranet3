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
	// bindRetry is how often a family whose listen address could not be bound tries again
	bindRetry = 30 * time.Second
	// Port is the port the resolver listens on in each family
	Port = 53
	// maxZone is the longest zone a label of 63 octets fits under, a name
	// taking at most 253 octets written out
	maxZone = 253 - 64
	// authorityLabel names the resolver itself under the zone, the target of
	// the zone's NS record and its SOA's MNAME, which no member's label takes
	authorityLabel = "ns"
)

const (
	// positiveTTL and negativeTTL are the lifetimes a record and an answer
	// without data carry, the second also the SOA's MINIMUM
	positiveTTL = 30
	negativeTTL = 30
	// soaRefresh, soaRetry and soaExpire fill the SOA timers a secondary
	// would read, and no secondary of this zone exists
	soaRefresh = 3600
	soaRetry   = 600
	soaExpire  = 86400
	// mailbox is the label of the SOA's RNAME under the zone, RFC 2142 section 7's HOSTMASTER
	mailbox = "hostmaster"
	// maxPlainDatagram is the largest UDP response to a request without EDNS(0), RFC 1035 section 4.2.1
	maxPlainDatagram = 512
	// maxEDNSDatagram is the UDP payload this responder offers and answers
	// within, below the 1280 octets every IPv6 path carries
	maxEDNSDatagram = 1232
	// maxStream is the largest message a TCP length field carries
	maxStream = 65535
	// rcodeBadVersion is BADVERS, RFC 6891 section 9
	rcodeBadVersion = 16
	// typeIXFR is the incremental transfer query type, RFC 1995 section 2
	typeIXFR = 251
)

// the reasons a record of this node's organization publishes no name
const (
	reasonNotSingleLabel  = "not_single_label"
	reasonReservedHyphens = "reserved_hyphens"
	reasonDuplicateLabel  = "duplicate_label"
	reasonReservedLabel   = "reserved_label"
)
