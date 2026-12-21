// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package transport

import "time"

const (
	// readBufferSize is the bytes of one receive buffer
	// the largest UDP datagram fits, and so does a GRO read, which the kernel keeps under 64 KiB
	readBufferSize = 65536
	// espSendBatch is the most datagrams one send call writes and one receive call reads
	// a tun read returns at most that many packets, wireguard-go's conn.IdealBatchSize
	espSendBatch = 128
	// espChanSize is the batches one mux's ESP receive queue holds, which absorbs a burst before the session's workers drain it
	// a batch is one datagram on darwin, whose backend reads one at a time
	// a half-open SA carries the queue's slots while its handshake runs, a pointer each
	espChanSize = 1024
	// smallestCopy is the smallest buffer a datagram alone in its receive buffer is copied into, the least power of two that holds the largest datagram a 1500 byte path carries
	smallestCopy = 2048
	// copyClasses is how many sizes a copy comes in, each twice the one before from smallestCopy and the largest half a receive buffer
	// so a copy is charged under twice its datagram above half the smallest, and a datagram past half a receive buffer would gain nothing from one
	copyClasses = 5
	largestCopy = smallestCopy << (copyClasses - 1)
	// loneCopies is how many datagrams read alone, each in a copy of the smallest size with a batch of its own, find room past what whole receive buffers may fill
	// a peer's control packets come that way, and as many as a Hello, a path MTU probe, the companion behind it and an answer may wait for a worker at once
	loneCopies = 4
	// espHeldBytes is the most receive storage one mux's batches hold from dispatch to release, queued or on their way to the tun, each batch and each receive buffer and copy counted whole
	// without it a mux would hold espChanSize batches of whole buffers
	// a mux holds more than its share of its hub's receive budget only while the hub holds at most that budget
	// the queue fills before anything is authenticated, from an SPI anyone who saw one packet can aim at it
	// the bound holds at least 2 milliseconds of a 20 Gbit/s flow from read to tun write where reads fill 43 percent of a buffer, and more where they fill more
	espHeldBytes = 16 << 20
	// receiveHeldBytes is the receive storage a hub's muxes share evenly where its caller names no budget of the host's, counted as espHeldBytes counts one mux's
	receiveHeldBytes = 128 << 20
	// receiveHostShare is the part of the host's memory a hub's receive budget takes, the part of physical memory the userspace exit's budget takes
	receiveHostShare = 16
	// ikeQueueSize is the IKE datagrams one mux queues for its session
	// IKE keeps one request in flight each way, so a few hold a burst of retransmissions and answers
	ikeQueueSize = 16
	// unclaimedQueueSize is the IKE datagrams no mux claimed that wait for the responder
	// a full queue refuses the next one, which costs its sender a retransmission
	unclaimedQueueSize = 64
	// OverlayPort is the UDP port of both ends of IKE in the mesh
	// IANA's registry assigns it to nothing, and it lies below the ports hosts draw for their own sockets
	OverlayPort = 29584
	// overlayMTU is the largest IP packet IKE sends into the mesh, the IPv6 minimum MTU, which every path of it carries
	overlayMTU = 1280
	// overlayHopLimit is the default RFC 1700 gives, of which each node on the way takes one
	overlayHopLimit = 64
	// overlayQueueSize is the IKE datagrams from the mesh that wait for the hub's receive loop, which itself waits for nothing else
	// a burst of the fragments of several handshakes fits, and as none is past overlayMTU they hold at most 160,256 octets
	overlayQueueSize = 128
	// dropReportInterval is the least time between two log lines about datagrams received for a session and dropped for one cause, each cause timed on its own
	// the counter keeps the exact count, and the line only has to point at it
	dropReportInterval = 10 * time.Second
	// invalidSPIInterval is the least time between two looks for the session an unknown ESP SPI came from, between two SPIs the hub hands one mux, and how long the hub keeps an SPI a mux let go of
	// RFC 7296 section 2.21.4 has a node limit "the rate at which it will send messages in response to unprotected messages", and at the liveness interval the hub looks at most as often as a session sends a liveness check
	// and a peer goes on sending on an SPI this node deleted until it has read the Delete, which a report would only answer twice
	invalidSPIInterval = 10 * time.Second
	// socketBufferSize is the bytes asked for as each socket's send and receive buffer
	// the most a default macOS takes, the size wireguard-go asks for, which linux grants past its mem_max sysctls only with CAP_NET_ADMIN
	socketBufferSize = 7 << 20
	// ephemeralPortRetries is how many ports a hub asked for any port tries
	// the port the IPv4 bind gets may be taken for IPv6, and each try draws another
	ephemeralPortRetries = 10
	// pairThreshold is how many bytes an address pair carries within one pairIdle, sent and received together, before it gets a socket of its own
	// which leaves handshakes, hellos and liveness on the shared socket
	pairThreshold = 1 << 20
	// pairCap is the most sockets connected to one peer each that a hub holds at once
	// each costs a descriptor, a goroutine and its receive buffers
	pairCap = 256
	// pairIdle is how often the pairs are swept, which closes a socket that carried nothing since the sweep before
	// and starts every count toward a socket over, so only a pair busy within one sweep opens one
	pairIdle = 30 * time.Second
	// pairBuffer is the bytes asked for as the send and receive buffer of a socket connected to one peer
	// a smaller one slows a peer's upload over Wi-Fi
	pairBuffer = 4 << 20
	// unroutedHold is how long a session whose sends fell back from a pin the kernel refused with EHOSTUNREACH stays off it when a fresh request or answer reaches the pin again
	// a laptop changing its primary service loses the session's ESP from the other address until the session returns
	// and a pin that still has no route costs one fallback and one move each hold
	unroutedHold = time.Minute
	// memoryPortFirst is the first port a memory network draws, the first of linux's default ephemeral range
	memoryPortFirst = 32768
	// memoryLoopbackMTU is the MTU linux gives its loopback, the path MTU a mux on a memory network reads for IPv6
	// IPv4 reads 65535, and the network carries a datagram of any size
	memoryLoopbackMTU = 65536
	// memoryPoison is the byte a memory network's hub fills each receive buffer put back in its pool with
	memoryPoison = 0xa5
)

// HeldBytes is the most receive storage one mux's batches hold from dispatch to release, queued or on their way to the tun, each batch and each receive buffer and copy counted whole
const HeldBytes = espHeldBytes
