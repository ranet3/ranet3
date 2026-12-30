// SPDX-FileCopyrightText: 2026 Nick Cao
// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: MIT AND FSL-1.1-ALv2

package babel

import (
	"net/netip"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/netstack"
)

// Each authenticated ESP tunnel is a point-to-point Babel link. Speaker.mu
// protects this state, its registration, and all routes learned through it.
type neighborState struct {
	peer   *netstack.Peer
	direct *directLink
	// identity is who the session's IKE_AUTH proved the peer to be, and extra the amount cap.babel cost.extra charges it
	identity             identity.Identity
	extra                uint16
	addr                 netip.Addr
	alive                bool
	helloTimedOut        bool
	lastHelloTime        time.Time
	lastHelloHold        time.Duration
	helloInterval        time.Duration
	unicastHelloTime     time.Time
	unicastHelloHold     time.Duration
	unicastHelloInterval time.Duration

	// multicastHistory is the Hello history of RFC 8966 Appendix A.1 for the
	// kind of Hello this tree sends, which Appendix A.2.2 reads the reception
	// probability off. nextHelloDue is when the next one is expected, so a
	// Hello that never arrives becomes a zero in the vector rather than
	// nothing at all: without the timer half, a link that goes quiet keeps
	// whatever quality its last Hello gave it until the neighbor expires.
	multicastHistory helloHistory
	nextHelloDue     time.Time

	// RFC 9616 echoes the latest received Hello in each IHU.
	theirHelloTxTS uint32
	theirHelloRxTS uint32
	haveTheirHello bool
	sentHello      bool
	// helloSeqno is this node's Hello counter toward one neighbor. RFC 8966
	// section 4.6.5: "Every time a Hello is sent, the corresponding seqno
	// counter MUST be incremented." Each peer is its own point-to-point link
	// here, so each carries its own counter. A counter shared across
	// neighbors would repeat a seqno to a neighbor that draws an extra Hello
	// between two intervals.
	helloSeqno uint16
	// sendHello is the interval of the Hellos and IHUs this node sends the
	// neighbor where it has one of its own, see PeerHandle.SetHelloInterval
	// and Speaker.AddDirectPeer, and zero where it takes the speaker's.
	sendHello time.Duration
	// holdPeriod is, after the interval grew, the shorter one the neighbor may
	// still hold this node by, and zero otherwise. Its Hellos name the longer
	// one but keep the shorter one's schedule until no later Hello on it would
	// come before holdUntil, which is 3.5 times the interval named before the
	// change, counted from the change. So a neighbor that lost the Hello
	// announcing the longer interval, or whose session refused it, still hears
	// as many Hellos inside the hold it keeps as at a steady interval. See
	// announceLocked.
	holdPeriod time.Duration
	holdUntil  time.Time
	// nextHello is when the neighbor's next scheduled Hello goes where it has
	// a schedule of its own, see schedulePeriod, since the speaker's own
	// nextHello times every other.
	nextHello time.Time
	// lastNamed is the interval the last Hello the neighbor's session took
	// named, zero before the first.
	lastNamed time.Duration
	// owed holds the prefixes this neighbor still needs a triggered update
	// for, RFC 8966 section 3.7.2. It is per neighbor rather than one set for
	// the speaker, because a packet is dropped per neighbor, and a shared set
	// put back would resend the triggered update to every neighbor for as long
	// as one is congested. Bounded by the route table, like advertised.
	owed map[routeKey]struct{}
	// nextTriggered is the earliest the next triggered update to this neighbor goes, see triggeredActions
	nextTriggered time.Time

	reportedCost     uint16
	haveReportedCost bool
	ihuExpiry        time.Time
	ihuHoldExpiry    time.Duration
	measuredRTT      time.Duration
	haveRTT          bool
	// rttExpiry is when a measurement that stopped arriving stops being used.
	// It takes the value of ihuExpiry, but only on an IHU that carried a
	// usable sample, so the two part company as soon as a neighbor keeps
	// sending IHUs without timestamps. deadlineLocked carries both for that
	// reason.
	//
	// A neighbor may read its RFC 9616 timestamps off a wall clock, so a step
	// there makes validTimestampGap reject every sample from then on, and without this the
	// neighbor would keep the last cost it computed for the life of the
	// session, which nothing can correct.
	rttExpiry time.Time

	// lastFullDump is when this neighbor was last answered with the whole
	// table, which rate-limits the answer to a wildcard route request.
	lastFullDump time.Time

	// advertised holds the prefixes this neighbor was last told were reachable
	// through us. A prefix that leaves the set is retracted explicitly rather
	// than left to expire, which matters most for split horizon: the neighbor
	// we now route through must stop routing back.
	advertised map[routeKey]struct{}

	// reassembly is this session's Babel packets that arrive in fragments, see receiveFragment
	reassembly reassembly
}

// destination is the neighbor's link-local address once it has spoken, and the
// Babel multicast group before that. Each ESP tunnel carries exactly one peer,
// so both reach the same node.
func (n *neighborState) destination() netip.Addr {
	if n.addr.IsValid() {
		return n.addr
	}
	return multicastGroup
}

func deadTimeout(interval time.Duration) time.Duration { return interval * holdHalves / 2 }

// ifDirect is n where its session is a direct link, and nil where it is not
func (n *neighborState) ifDirect() *neighborState {
	if n.direct == nil {
		return nil
	}
	return n
}

// schedulePeriod is the interval n's scheduled Hellos go on where it has a schedule of its own, and zero where the speaker's timer sends them
func (n *neighborState) schedulePeriod() time.Duration {
	if n.holdPeriod != 0 {
		return n.holdPeriod
	}
	return n.sendHello
}

var neighborHoldNow = bootTime

func freshNeighborDeadline(now, deadline time.Duration) bool {
	return now < deadline
}

func (n *neighborState) helloExpiry() time.Time {
	var deadline time.Time
	if n.helloInterval > 0 {
		deadline = n.lastHelloTime.Add(deadTimeout(n.helloInterval))
	}
	if n.unicastHelloInterval > 0 {
		unicast := n.unicastHelloTime.Add(deadTimeout(n.unicastHelloInterval))
		if unicast.After(deadline) {
			deadline = unicast
		}
	}
	return deadline // either Hello class can keep the link alive
}

func (n *neighborState) helloHoldExpiry() time.Duration {
	var deadline time.Duration
	if n.helloInterval > 0 {
		deadline = n.lastHelloHold + deadTimeout(n.helloInterval)
	}
	if n.unicastHelloInterval > 0 {
		deadline = max(deadline, n.unicastHelloHold+deadTimeout(n.unicastHelloInterval))
	}
	return deadline
}

// isAlive reports whether n is up and its Hello hold has not run out at now,
// a hold-clock reading
func (n *neighborState) isAlive(now time.Duration) bool {
	return n.alive && freshNeighborDeadline(now, n.helloHoldExpiry())
}

// forgetLink drops what this node learned about a neighbor's Hello stream, the
// flush of RFC 8966 Appendix A.1. It runs when liveness declares the neighbor
// down, because the timer half advanced the expected seqno in lockstep with
// the peer's counter: the first Hello back is in sequence, so the reboot reset
// on the receive path never fires and the link returns costed by its outage.
// It clears the scheduled promise too, so a later unscheduled Hello reads as
// the promiseless packet it is rather than as one still covered.
//
// The round trip and the timestamps of the neighbor's last Hello go with the
// rest of the neighbor table entry that flush takes, where RFC 9616 section 3.1
// keeps them, so no IHU sent during the outage echoes a Hello from before it.
func (n *neighborState) forgetLink() {
	n.multicastHistory = helloHistory{}
	n.nextHelloDue = time.Time{}
	n.lastHelloTime, n.helloInterval = time.Time{}, 0
	n.lastHelloHold = 0
	n.unicastHelloTime, n.unicastHelloInterval = time.Time{}, 0
	n.unicastHelloHold = 0
	n.theirHelloTxTS, n.theirHelloRxTS, n.haveTheirHello = 0, 0, false
	n.forgetRTT()
}

// forgetRTT drops the round trip measured before a neighbor went quiet or
// rebooted. It takes the penalty of an unmeasured one until its first sample
// after, and that sample is averaged with none from before, see rttPenalty.
func (n *neighborState) forgetRTT() {
	n.measuredRTT, n.haveRTT, n.rttExpiry = 0, false, time.Time{}
}

// rttSample is one round trip, positive, and when a measurement it is taken
// into lapses, as the interval of the IHU that gave it promises. The zero value
// is no sample.
type rttSample struct {
	rtt    time.Duration
	expiry time.Time
}

// measureRTT takes sample into the measurement, and nothing where it is none.
func (n *neighborState) measureRTT(sample rttSample) {
	if sample.rtt == 0 {
		return
	}
	if n.haveRTT {
		n.measuredRTT = (836*n.measuredRTT + 164*sample.rtt) / 1000
	} else {
		n.measuredRTT, n.haveRTT = sample.rtt, true
	}
	n.rttExpiry = sample.expiry
}

// missHellos is the timer half of RFC 8966 Appendix A.1 run up to now: each
// multicast Hello due by then is a missed one, and the next is due an interval
// after the last of them with no further margin. It is one step however long
// the silence was, so it needs no pass for each of them, see deadlineLocked.
func (n *neighborState) missHellos(now time.Time) {
	if n.helloInterval <= 0 || n.nextHelloDue.IsZero() || now.Before(n.nextHelloDue) {
		return
	}
	missed := now.Sub(n.nextHelloDue)/n.helloInterval + 1
	n.multicastHistory.missed(int(missed))
	n.nextHelloDue = n.nextHelloDue.Add(missed * n.helloInterval)
}

// linkCost is C(A,B) of RFC 8966 section 3.4.3, the cost this node puts on the
// link for its own metric computation. It is the rxcost the neighbor reports
// plus this node's own round-trip penalty, which RFC 9616 section 4.2 feeds to
// exactly that computation, plus the neighbor's cost.extra amount. The penalty
// is not in what this node advertises: both ends measure the same round trip,
// so adding it at both would count it twice, and BIRD does not add it there
// either.
//
// It is at least 1 for a neighbor reporting an rxcost of zero, since section
// 3.4.3 has the cost "strictly positive", and M(c, m) of section 3.5.2 is then
// strictly monotonic, without which persistent routing loops are possible.
//
// now is the hold-clock reading of the packet or pass the cost is weighed for,
// which its caller reads once, see routeTable.at. Selection weighs every
// neighbor's route of a key, and where Linux serves CLOCK_BOOTTIME without the
// vDSO, as under KVM, each read is a system call.
func (n *neighborState) linkCost(now time.Duration, cost CostParams) uint16 {
	if !n.alive || !freshNeighborDeadline(now, n.helloHoldExpiry()) ||
		!n.haveReportedCost || !freshNeighborDeadline(now, n.ihuHoldExpiry) {
		return MetricInfinity
	}
	return max(1, addExtra(saturatingAdd(
		cost.linkQualityCost(&n.multicastHistory, n.reportedCost),
		n.rttPenalty(cost)), n.extra))
}

// rttPenalty is the round-trip penalty linkCost adds. A link with a
// measurement takes the measured round trip's. A neighbor that timestamps its
// Hellos is answering this node's with IHUs that should carry samples, so
// without a usable one, before the first or after rttExpiry dropped the last,
// its round trip is unknown because the answers are overdue or unusable, and
// the link takes the whole penalty: at none it would rank above every measured
// link. A neighbor that timestamps nothing is not measured at all and takes
// none. When every link to
// a destination is unmeasured they all take the same penalty, so their order
// is unchanged, and a healthy link's first sample comes one round trip after
// its session starts, since each end answers a neighbor's first Hello at once.
func (n *neighborState) rttPenalty(cost CostParams) uint16 {
	switch {
	case n.haveRTT:
		return cost.RTTPenalty(n.measuredRTT, true)
	case n.unmeasured():
		return cost.RTTPenalty(cost.RTT.Max.Duration(), true)
	default:
		return 0
	}
}

// unmeasured reports whether n's link takes the whole penalty for want of a
// usable sample: n timestamps its Hellos, the last one included, and no sample
// of its round trip is in force. A neighbor whose Hellos stop carrying
// timestamps falls back to no penalty, as RFC 9616 section 8 has a node treat
// one that sends none.
func (n *neighborState) unmeasured() bool { return !n.haveRTT && n.haveTheirHello }
