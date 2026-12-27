// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import "time"

// the values the netlink backend chooses, apart from constants.go because no other platform reads them

const (
	// Loopback is the name of the loopback link, whose index every lookup of the host's own traffic carries
	Loopback = "lo"
	// monitorReceiveBuffer is the route monitor's receive buffer, in bytes
	// a route flood that overflows it costs an ENOBUFS, survivable but a full resync
	monitorReceiveBuffer = 1 << 20
	// addrWatchReadSize is one read of an address's subscription to the address notifications, in bytes, larger than any of them
	addrWatchReadSize = 64 << 10
	// monitorReadSize is one read of the route monitor, in bytes
	// it is larger than any notification datagram the kernel sends
	monitorReadSize = 64 << 10
	// resolvedWait bounds one question to systemd-resolved, which answers from
	// its own state without a query of its own
	resolvedWait = time.Second
	// fallbackPriority runs each chain of the kill switch after every
	// priority nft and iptables name, conntrack's and NAT's among them, and at
	// postrouting ahead of conntrack's confirmation at the last one, so a packet
	// it drops confirms no entry
	fallbackPriority = 2147483646
	// fallbackSetIDs is how many anonymous set IDs each chain takes, past
	// the named sets' IDs 1 to 9, more than any chain's lines read
	fallbackSetIDs = 10
	// ipv6DestinationOffset is where an IPv6 header holds its destination address
	ipv6DestinationOffset = 24
	// sourcedDirectSet is the first of the 16 IDs the sourced filter's
	// transaction gives the direct line's sets
	sourcedDirectSet = 1
	// sourcedNextHop is the first of the four register words the direct line
	// holds the next hop in
	sourcedNextHop = 4
	// sourcedEndWait bounds a stopped pass's wait for its monitor to read the
	// end of the last transaction, which is in the monitor's queue by the
	// time a later one can commit
	sourcedEndWait = time.Second
	// sourcedPutBack is the warning of a stopped pass that wrote a deleted
	// filter again, sourcedUnanswered of one that wrote it and cannot tell
	// whether that committed, and sourcedNotPutBack of one that leaves it, for
	// one of the reasons below
	sourcedPutBack    = "kernel put back its sourced filter, which another writer had deleted"
	sourcedUnanswered = "kernel lost the answer to its write of the sourced filter, which another writer had deleted"
	sourcedNotPutBack = "kernel leaves its sourced filter as it found it while the node is down"
	sourcedUnread     = "the filter could not be read"
	sourcedNoTable    = "its table is gone"
	sourcedFlagged    = "its table carries a flag"
	sourcedStands     = "a chain of its name stands"
	sourcedBehind     = "the last change to nftables was not read to its end"
	sourcedNotOurs    = "the filter deleted last is not known to be this run's"
	sourcedOtherTable = "its table is not known to be the one the filter was last read in"
	sourcedUnwritten  = "the write failed"
	// prioritySourcedTun sends unmarked packets arriving on the tun past the
	// sourced block once the 5410 target and tun are both live.
	prioritySourcedTun = 5399
	// prioritySourcedMain looks only for a main route at least as specific as
	// the protected destination, regardless of that route's protocol.
	prioritySourcedMain = 5401
	// prioritySourcedGuard refuses a pair whose foreign rule makes withdrawal
	// of its lookup ambiguous.
	prioritySourcedGuard = 5402
	// prioritySourcedPeer looks admitted pairs up in the mirrored table.
	prioritySourcedPeer = 5403
	// prioritySourcedRefused refuses every protected packet not yet answered.
	prioritySourcedRefused = 5404
)
