// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import "time"

// espDropReportInterval bounds how often refused ESP packets are said out
// loud, and how often a session records the ECN combinations no tunnel sends.
// The counters behind them are exact, and an operator reads those. The log
// line and the record only have to point at them.
const espDropReportInterval = 10 * time.Second

// discoveryEventInterval bounds events caused by refused datagrams on a link.
const discoveryEventInterval = 10 * time.Second

// discoveryBindRetryInterval schedules the next attempt after a failed bind.
const discoveryBindRetryInterval = 10 * time.Second

// drainPatience is how long a drain of the tun lasts before the log and the
// status tell of it, and how often they look for another reason after that. It
// ends in far less unless the link's qdisc never runs empty or the sealing
// workers hold up a reader.
const drainPatience = time.Second

// seenWait allows for an ordinary retry if selection and handoff leave enough time.
const seenWait = 3 * time.Second

// the closed reasons of discovery that somebody asked for, which no log line warns of
const (
	discoveryOff     = "off"
	discoveryOffMesh = "this node is off the mesh"
)

const (
	// defaultReconnectDelay is how long a dialer waits between attempts unless a test shortens it
	defaultReconnectDelay = 10 * time.Second
	// a wake of the network watch cuts unroutedDelay's wait short, and unroutedDelayCap bounds how late a dialer finds a route the watch does not follow
	unroutedDelayCap = time.Minute
	// dialFailureInterval is how long a dialer keeps a failure it already reported at debug
	// one name that never resolves would otherwise say so every reconnect delay
	dialFailureInterval = 10 * time.Minute
	// dialFailureFloor is how soon a dialer reports a failure whose reason changed
	// a reason that carries a port the resolver picked is never the same twice
	dialFailureFloor = time.Minute
	// deleteGrace bounds how long a teardown waits for the peer to acknowledge the Delete
	// the point is to tell the peer, not to be sure it heard
	deleteGrace = 2 * time.Second
	// deleteAnswerMargin is how long past the next send of the request a Delete waits behind a node leaving the mesh waits for that request's answer and the Delete's, about twice the largest round trip seen
	deleteAnswerMargin = time.Second
	// deleteWaitCap bounds that wait past deleteGrace, the wait between a request's second send and its third, 4 seconds, and deleteAnswerMargin
	// with deleteGrace it also reaches the end of a replaced IKE SA's Delete, 6 seconds after its first send, for a close that begins after that send
	deleteWaitCap = 4*time.Second + deleteAnswerMargin
	// borderReloadTimeout bounds each request a reload makes of the filter, its pass and host readback, and a reload can make several
	borderReloadTimeout = 5 * time.Second
	// proactiveRekeyJitter bounds the random delay of the first ask for a rekey past esp.ProactiveRekeySequence
	// with inboundRekeyWait before it, it is at most a tenth of the time the sequence margin lasts at the highest packet rate one SA carries, and alone at least three round trips of an exchange across the mesh
	proactiveRekeyJitter = time.Second
	// inboundRekeyWait comes before the random delay of an inbound SA's first ask past esp.ProactiveRekeySequence
	// a peer that counts packets, as RANet3 does, asks within proactiveRekeyJitter of sending past the mark, so before this end whatever both draw, and the replacement its request has this end hold leaves this end's ask stale
	// the wait orders the two asks and not the request's arrival, so a request held here only once this end has asked still crosses that ask
	inboundRekeyWait = proactiveRekeyJitter
)

const (
	// defaultProbeTimeout is how long a probe of a session's path MTU waits for its Ack before it counts as lost, unless a test shortens it
	// FRR answered an Ack Request within 4.8 seconds where it was measured, babeld within 1.5 and BIRD and ranet3 at once
	// RFC 8899 section 5.1.1 asks at least 1 second and recommends more than 15, which a search through a dozen sizes would wait minutes on
	defaultProbeTimeout = 6 * time.Second
	// maxProbes is how many attempts of one size the path loses while it answers the small companion behind each before it counts as losing the size, RFC 8899's MAX_PROBES
	// it is also how many attempts in a row lost with their companions hold the probe for the confirmation interval, or a probe timeout where that is longer
	maxProbes = 3
	// confirmInterval is how often a confirmed search probes its budget while data flows
	// a black hole that opens on the path loses the session's largest packets for this long and three probe timeouts at most, while the path answers the companions behind the probes
	// attempts lost with their companions count nothing against the size, so no time bounds a black hole while that loss lasts
	confirmInterval = 30 * time.Second
	// raiseInterval is how long a confirmed search keeps its budget before it reads the route again and searches up
	// the read waits while a probe of the search is out or held
	// RFC 8899's PMTU_RAISE_TIMER, and as long as linux keeps a path MTU it learned
	raiseInterval = 10 * time.Minute
)

const (
	// downFlag is the file in the state directory whose presence keeps the node off the mesh
	downFlag = "down"
	// babelStateFile is the file in the state directory holding the Babel router id and seqno limit a start takes, with the node they belong to
	babelStateFile = "babel.json"
	// stateDirMode is the state directory's mode where the daemon makes it, which keeps it to the daemon's own user, as each file in it is
	stateDirMode      = 0o700
	trustConflictName = "trust.conflict"
)

// how the last write or removal of the saved exit choice ended where a crash can undo it
const (
	notRemoved        = "not removed"
	durabilityUnknown = "removed, durability unknown"
	savedUnknown      = "saved, durability unknown"
)

// signerNotListed is the status of a held snapshot whose signer neither auth.authority nor the compromised keys name, which
// only the store vouches for, since the store verifies its snapshot under the signer it records
const signerNotListed = "signer not listed"

const (
	// routeWait is how long after its registration a session can stay without a route
	// a lost first update comes again with the periodic one after 15 seconds by default
	routeWait = 20 * time.Second
	// directHello has a silent loss of the link found in 7 seconds, whatever interval the configuration has for other sessions
	directHello = 2 * time.Second
	// a session ends after idleReadings in a row, one each payloadEvery, found no payload, which is up to one payloadEvery past ten minutes without any
	payloadEvery = time.Minute
	idleReadings = 10
	// answerWait bounds an exchange from its first message to the answer at the end that asks, and linkDial that end's handshake between the pair after it
	answerWait = 10 * time.Second
	linkDial   = 10 * time.Second
	// exchangeHandshake bounds the handshake of an exchange at the end that answers
	exchangeHandshake = 10 * time.Second
	// outerObservers is how many peers of each family an attempt asks where this host is, and outerRetry how soon again where a session holds the question back
	outerObservers = 2
	outerRetry     = 100 * time.Millisecond
	// cutWait is how long an end goes on with an attempt at a public address while this host refuses its first datagram, and cutRetry how soon it sends the next
	// the pass that cuts the address out of the mesh's routes, which the attempt wakes, takes less
	cutWait  = 3 * time.Second
	cutRetry = 200 * time.Millisecond
	// leastPublicPort is the first port that takes no privilege to hold
	leastPublicPort = 1024
	// questionWait bounds how long an exchange that draws a refusal waits for its question
	// the lifetime of the IKE SA bounds every other exchange, and a second clock beside it could cut its Delete short
	questionWait = 10 * time.Second
)

const (
	// resultSession is the result of an attempt that led to a session, and resultTurnedAway that of an exchange this node refused
	resultSession    = "session"
	resultTurnedAway = "turned_away"
)

// routeHopLimit is the hop limit of the packet debug route follows, the one linux and darwin send with by default
const routeHopLimit = 64
