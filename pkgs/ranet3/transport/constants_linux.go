// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package transport

import "time"

// the values the linux socket chooses, in a file of their own because no other platform reads them

// unsegmentedFor is how long sends to an endpoint whose route refused segments its single datagrams passed go one datagram to a message
// single datagrams cost more CPU per byte, so sends offer segments again after it
// a route that still refuses them costs one refused message each time, and one that takes them again waits at most this long
const unsegmentedFor = 600 * time.Second

// transientReadBackoff keeps a failing recvmmsg from spinning without delaying a close beyond one millisecond
const transientReadBackoff = time.Millisecond

const (
	// controlMessageSize is the bytes of control messages one datagram carries in or out
	// a packet info message of either family fits with UDP_GRO or UDP_SEGMENT and the outer TOS or traffic class beside it
	controlMessageSize = 128
	// gsoMaxSegments is the most datagrams one UDP_SEGMENT message carries
	// linux took 64 until 6.9 raised UDP_MAX_SEGMENTS to 128, a stable kernel carrying that change takes 128 too, as 6.1.192 does, and a kernel without it refuses more
	gsoMaxSegments = 64
	// leastIPv4Segments is the fewest datagrams in several buffers that one message joins over IPv4, where each joined message ends the receiver's merge
	// linux numbers a message's segments up from one IPv4 ID, and the next message may start at an ID already used, where a receiver's GRO ends its merge, since it merges IDs that run on
	// each such end costs the receiver a read of its own, while single datagrams merge, as their IDs run on or are all 0
	// the value was chosen by measurement and is no exact point where the sender's saving meets that cost
	// a kernel with "ipv4: reserve one IP ID per segment for UDP GSO packets" numbers on across the messages of a connected socket, and one with "ipv4: use zero IPID for atomic datagrams on connected sockets" starts each at 0 again, so the least holds for every IPv4 socket
	leastIPv4Segments = 8
	// pairReadMessages is how many messages one read of a socket connected to one peer takes, each of readBufferSize
	// with UDP_GRO a message holds up to 64 datagrams of one flow, and pairCap sockets hold their vectors at once
	pairReadMessages = 4
)
