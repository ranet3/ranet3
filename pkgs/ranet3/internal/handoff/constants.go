// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package handoff

import (
	"math"
	"time"
)

const (
	firstDelay  = 62 * time.Second
	maxDelay    = 1200 * time.Second
	forgetAfter = time.Hour
	stableAfter = 10 * time.Minute

	// dialedDelay exceeds the time by which the other end can count the same failure later
	// the delay of the end that did not dial is then over first
	dialedDelay = 30 * time.Second
	// dialedWait is how late return traffic may come and still have the other end ask first
	dialedWait = 10 * time.Second
	// refusedWait exceeds the longest attempt, the one the other end may be busy with
	refusedWait = 62 * time.Second

	// demandLife is how long a demand counts, for a change of the network and for an ask that waits
	demandLife = time.Minute
	// changeInterval is the least time between two attempts changes of the network start, which they do regardless of the delay after a failure
	changeInterval = 10 * time.Second
)

const (
	// answeredPlace is the longest an answering end keeps its place, from the proof of the peer to the end of the exchange's close
	answeredPlace = 22 * time.Second
	// leastPlace bounds how often one node can ask, which is how fast it can guess at this end's networks
	leastPlace = 10 * time.Second

	maxPlaces   = 32
	maxRefusals = 32
	maxNodes    = 1024
)

const (
	maxListed = 4
	// failuresBehind gives each end one dial at an address before it goes behind the others
	failuresBehind = 2
	maxRemembered  = 8
)

const (
	// publicAttempts bounds how often one node has this end send to a public address no link leads to, for as long as the daemon runs
	// as long as the count leaves an attempt, a question names this end's outer address, and one that leads to none does not count
	publicAttempts = 12
	publicWindow   = time.Hour
)

const (
	requesterExchanges = 3
	requesterWindow    = 10 * time.Second
	allExchanges       = 32
	allWindow          = time.Second
)

// never is later than every time
const never = time.Duration(math.MaxInt64)
