// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"crypto/sha256"
	"time"
)

// the rekey timings the Crypto accessors fill in, which a node runs with when cap.crypto is absent
const (
	DefaultChildRekey  = time.Hour
	DefaultIKERekey    = 3 * time.Hour
	DefaultRekeyMargin = 5 * time.Minute
	DefaultRekeyJitter = time.Minute
	DefaultRetryFirst  = 5 * time.Second
	DefaultRetryMax    = 5 * time.Minute
)

// the values cap.crypto.ike.pq.kex takes, preferred where the file leaves it out
const (
	pqPreferred = "preferred"
	pqRequired  = "required"
)

// the least nonzero rekey timings Crypto.Validate takes, so a unit written wrong, "10ns" for "10h", is refused at load by the field it is in
const (
	minRekeyLifetime = 10 * time.Second
	// a rekey that loses one send still lands before the lifetime, and the Child SA it replaces keeps its drain
	minRekeyMargin = 10 * time.Second
	// a ranet3 peer refuses a rekey sooner than minPeerChildRekeyInterval or minPeerIKERekeyInterval after the last, so an earlier retry draws that refusal
	minRekeyRetry = time.Second
)

const (
	// RFC 7296 section 2.10 asks for at least half the key of the negotiated PRF, and PRF_HMAC_SHA2_384 is the largest offered
	nonceLen             = 32
	payloadChainCapacity = 256
	// under an Ed25519 or ML-DSA-44 AUTH, two maximal alias IDs and the other IKE_AUTH payloads fit the charged fragment receiver bound at the IPv4 floor
	maxAliasDataLen = 4 << 10

	requestTimeout = 2 * time.Second
	maxRetransmits = 5
	// maxRetransmitsWhileBusy bounds an exchange the peer keeps alive with other traffic and never answers
	maxRetransmitsWhileBusy = 20
	// the end giving an IKE SA up fails or ends whatever the answer, and a peer that holds the SA answers at once, so the budget covers one lost datagram
	teardownRetransmits = 2
	// RFC 7296 section 2.25: "If a peer continues to receive TEMPORARY_FAILURE on the same IKE SA after several minutes, it SHOULD conclude that the state information is out of sync and close the IKE SA."
	temporaryFailureSpan = 5 * time.Minute
	// a responder that answered IKE_AUTH holds the SA until told, so a canceled initiator gives the answer one request's timeout
	canceledAuthWait = requestTimeout

	defaultDPDInterval = 10 * time.Second
	// activeDPDIntervals leaves one interval for the check to become due and one for its answer, as timed in the limits page's IKE section
	activeDPDIntervals = 2

	// seenAskInterval is the least time between two questions of one session to its peer of where this end's packets come from, while the host's network stays the same
	seenAskInterval = 30 * time.Second
	// peerAddressVendor is the Vendor ID payload's data an end sends in IKE_AUTH to say it asks and answers SEEN_ADDRESS and copies COOKIE2
	peerAddressVendor = "ranet3.com peer address"
	// linkAddressVendor takes its place in the IKE_AUTH of a link exchange, and is as long, since authBudgetIPv4 and authBudgetIPv6 count it
	linkAddressVendor = "ranet3.com link address"
	// maxListedLinks is the most link addresses one question lists
	maxListedLinks = 4
	// linkLifetime leaves 12 seconds for the attempt on the link after a question that comes with its third send
	linkLifetime = 20 * time.Second
	// linkOctets is how often an attempt sends the octet that opens this host's firewall, and the last goes 14 seconds after the first, within linkLifetime
	linkOctets = 4
	// linkCloseWait is one wait for the answer to the Delete of a link exchange
	linkCloseWait = requestTimeout
	// RFC 2104 section 3 asks for a key at least as long as the hash's output, and that of SHA2-384 is the longest of the PRFs offered
	tagSecretLen = 48
	// maxTaggedRequest bounds the octets of one MAC on the receive loop, and no request of any lists reaches it
	maxTaggedRequest = 2 << 10
	// RFC 4555 section 4.2.5: "The data associated with this notification MUST be between 8 and 64 octets in length (inclusive)"
	minCookie2Len = 8
	maxCookie2Len = 64
	// checkCookieLen is the octets of the COOKIE2 a check of the peer's new address carries
	checkCookieLen = 16
	// candidateSends is the sends of a check that go to the new address alone, after which an answer no longer says which address the check reached
	candidateSends = 2
	// candidateCopies bounds the copies one request sends at once to the addresses the peer names while it is outstanding
	// a peer that names one more waits for the request's next scheduled send, the longest wait of which is 32 seconds
	candidateCopies = 4
	// failedCookie is the failure ike.sa.retired gives a replaced IKE SA whose check came back without its COOKIE2
	failedCookie = "cookie"

	// the peer's packets sent before it switched still arrive under the replaced Child SA
	childRetireDelay = 5 * time.Second
	// a replaced Child SA refuses every rekey until the peer's Delete, which RFC 7296 section 2.8 cannot make a peer send
	retirementDeadline = 30 * time.Second
	// while a simultaneous rekey's candidate is held beside the current IKE SA, a peer's IKE SA rekey is refused, as while a replaced Child SA awaits its Delete
	// it exceeds the retransmission budget of an exchange the peer does not answer, so a Delete still in flight finds its SA
	retainedContextDeadline = 2 * time.Minute
	// a peer-initiated Child SA rekey retains the SA it replaces, and a legitimate one is minutes apart
	minPeerChildRekeyInterval = time.Second
	// a peer-initiated IKE SA rekey costs a key exchange on the goroutine that runs the session, and a legitimate one is minutes apart
	minPeerIKERekeyInterval = time.Second
	// requestBudget is the sends of one cut of a request, the time this end resends it under one threshold to a silent peer before it deems the IKE SA failed
	// a request too large to go whole at its family's floor is cut for it at the step and starts its waits over there, as one cut again for a path MTU that fell does, so its sends run past the budget
	// the sends of a step and of one or two falls still come within it, and a chain of falls can carry the last past it
	requestBudget = requestTimeout * (1<<maxRetransmits - 1)
	// busyRequestBudget is the sends of one request whose peer keeps authenticated traffic flowing, from its first send to deeming the IKE SA failed
	busyRequestBudget = requestBudget + (maxRetransmitsWhileBusy-maxRetransmits)*(requestTimeout<<(maxRetransmits-1))
	// RFC 9370 section 2.2.4: "The responder MUST handle this situation gracefully and delete the associated state if it does not receive the next expected IKE_FOLLOWUP_KE request after some reasonable period of time."
	// this end's own IKE_FOLLOWUP_KE is resent as any request is, and a STATE_NOT_FOUND answering a send past the wait from the answer before, where a chain of falls carried it, fails the rekey without counting toward stateNotFoundLimit, and the rekey is retried on its schedule with the IKE SA kept
	followupWait = requestBudget
	// RFC 9370 section 2.2.4: "If the initiator continues to receive STATE_NOT_FOUND notifications after several retries, it MUST treat this situation as a fatal error and delete the IKE SA by sending a DELETE payload."
	// a series and two retries of it
	stateNotFoundLimit = 3
	// a link is drawn at random for each response, so an IKE_FOLLOWUP_KE that did not read it matches it only by guessing it
	followupLinkLen = 8

	// RFC 7383 section 5: "It is NOT RECOMMENDED for this value to exceed 64 KB because any IKE message before fragmentation would likely be shorter than that."
	// the charge includes datagrams, descriptors and map storage, leaving the largest peer message room at the IPv4 floor
	reassemblyLimit = 16 << 10
	// map storage allowances cover the heap measured by TestReassemblyCountsSmallFragmentStorage
	reassemblyMapSize   = 256
	reassemblyEntrySize = 128
	// authBudgetIPv4 and authBudgetIPv6 are the most octets of IDi data, IDr data, AUTH payload and SUPPORTED_AUTH_METHODS notification together an IKE_AUTH request holds whose fragments at the floor of its family a peer reassembles within reassemblyLimit, which TestAuthBudgetsAreExact holds to the octet
	// a fragmented request must also leave room for the Vendor ID of peerAddressVendor
	authBudgetIPv4 = 11356
	authBudgetIPv6 = 13624
	// RFC 7383 section 2.6: "It is RECOMMENDED that the reassembling timeout for the responder be equal to the time interval that the implementation waits before completely giving up when acting as the initiator of an exchange."
	// and: "Implementations can use a shorter timeout to conserve memory."
	// it is the sends of one cut, each new cut starting the queue over at its larger Total Fragments, and a half-open SA takes its fragments with it at handshakeTimeout, which comes first
	reassemblyTimeout = requestBudget
	// movedCredits bounds the credits an exchange keeps for addresses other than the origin that repeat its request and draw within their octets, and with them the repeats in fragments it gathers, each within reassemblyLimit, beside the origin's credit and its repeat where the origin draws within its octets
	// a newcomer past them takes the place of the address whose last datagram arrived least recently
	// what an address draws spends its own credit alone, so a replay from fresh sources holds a moved peer through the table only while more than movedCredits-1 of them arrive between every two of the peer's datagrams, for as long as the exchange runs, where a table that refused newcomers would hold it for the whole exchange once replays filled it before the peer moved
	// the answers of all those addresses together stop at maxRetransmitsWhileBusy, so a replay whose octets cover that many answers holds a moved peer for the rest of the exchange as well
	movedCredits = 4
	// RFC 7383 section 2.5.2: "Performing a few retries within several seconds for each probe seems appropriate, but different environments may require different rules."
	// the backoff's sends under the path's threshold then span its first two intervals, and one lost datagram moves no threshold
	// a send that comes after them, the backoff's or a probe's, steps the request, and starts the backoff over where the step cuts it
	stepDownSends = 2

	// handshakeTimeout bounds the wait for an authenticated commit, not the teardown after a Child SA refusal
	// the half-open place stays reserved until that teardown ends
	handshakeTimeout = 30 * time.Second
	// cookieThreshold is the half-open SAs at which IKE_SA_INIT is answered with a COOKIE, RFC 7296 section 2.6
	cookieThreshold = 32
	// a cookie proves only return routability, so the half-open SAs are bounded with cookies too
	halfOpenLimit = 256
	// halfOpenForAttempts of them are out of reach of a responder with a Budget, so whoever fills its share leaves the attempts of that Budget theirs
	halfOpenForAttempts = 32
	// one address cannot hold every slot, and more mesh nodes than this restarting at once behind one NAT are refused
	halfOpenPerSource = 16
	// a peer with two local endpoints dials one address twice
	halfOpenPerSourceWithoutCookie = 2
	cookieLifetime                 = 2 * time.Minute
	// RFC 2104 section 3 asks for a key at least as long as the HMAC-SHA-256 output
	cookieSecretLen = 32
	cookieAnswerLen = HeaderLen + genericPayloadHeaderLen + 4 + 1 + sha256.Size
	// the error notifies sent in the clear answer a fleet's redial after an outage, up to halfOpenLimit dials, and the rate refills them within internal/client's 10 second reconnect delay
	statelessErrorBurst      = halfOpenLimit
	statelessErrorsPerSecond = 32
	// a flood of requests the limit holds back costs one line a minute
	statelessHeldReport = time.Minute

	// peers that never act on INVALID_KE_PAYLOAD redial every 30 to 90 seconds
	handshakeFailureInterval = 10 * time.Minute
	// anyone who reaches the port can fail a handshake
	handshakeFailureSources = 256
	handshakeFloor          = time.Second
)

const (
	// NATUnknown means no current comparison is available
	NATUnknown NAT = iota
	// NATNone means the peer sees this end's own address and port
	NATNone
	// NATBehind means the peer sees a different address or port for this end
	NATBehind
)

// how a check of the peer's new address ends
const (
	// checkUnanswered is a check whose IKE SA went before an answer came
	checkUnanswered checkOutcome = iota
	// checkAnswered is an answer that proves the peer took the check
	checkAnswered
	// checkRefused is an answer that reports an error, which ends no IKE SA
	checkRefused
	// checkForged is an answer whose COOKIE2 is not the check's
	checkForged
	// checkFatal is an answer that ends the IKE SA with no Delete
	checkFatal
	// checkElsewhere is an answer from another address than the one a check goes to, which ends nothing
	checkElsewhere
)

const (
	// LinkPair is an answer with a pair of link addresses, the first of the asking end
	LinkPair LinkResult = iota
	// LinkNoneShared is a list of which no address shares a link with one of the answering end
	LinkNoneShared
	// LinkConfiguredSession is a configured session the answering end holds with the asking one
	LinkConfiguredSession
	// LinkBusy is an answering end without a place for the attempt
	LinkBusy
	// LinkRefused is any other refusal, which says nothing of its reason
	LinkRefused
)

const (
	// SeenUnannounced means at least one end did not announce SEEN_ADDRESS support in IKE_AUTH.
	SeenUnannounced SeenNotAsked = "unannounced"
	// SeenOutstanding is a request of the session's outstanding, which a question never waits behind
	SeenOutstanding SeenNotAsked = "outstanding"
	// SeenHeld is a session whose liveness checks are held back
	SeenHeld SeenNotAsked = "held"
	// SeenInterval is a session whose last question first went out within seenAskInterval, with the hub's network count still the one read before that send
	SeenInterval SeenNotAsked = "interval"
	// SeenLate covers cancellation and a deadline reached by the time Run checks the handoff.
	SeenLate SeenNotAsked = "late"
	// SeenEnded is a session that ended before Run took the ask, or as it started the question
	SeenEnded SeenNotAsked = "ended"
)
