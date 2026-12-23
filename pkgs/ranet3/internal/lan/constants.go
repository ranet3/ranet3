// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package lan

import "time"

const (
	DatagramSize  = 128
	DiscoveryPort = 49472
	Skew          = 120 * time.Second
	ordinaryMin   = 240 * time.Second
	ordinaryMax   = 360 * time.Second
	sparseMin     = 480 * time.Second
	sparseMax     = 720 * time.Second
	lostExchange  = sparseMax
	EntryLife     = sparseMax + lostExchange
	burstMin      = 20 * time.Millisecond
	burstMax      = 120 * time.Millisecond
	// ArrivalRate is how many datagrams a second, and at once, a link takes in before its receiver reads the host's state for them
	// twice linkRate, so echoes of the link's own queries and exact repeats, which take no verification, leave room for linkRate's
	ArrivalRate = 2 * linkRate
)

const (
	sourceRate      = 2
	linkRate        = 32
	bucketIdle      = time.Minute
	cacheCleanup    = 30 * time.Second
	softCleanup     = 10 * time.Second
	answerWindow    = 10 * time.Second
	answerLimit     = 3
	silentIntervals = 6
	burstCount      = 3
	burstFirstGap   = time.Second
	burstSecondGap  = 2 * time.Second
)
