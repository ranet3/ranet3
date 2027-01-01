// SPDX-FileCopyrightText: 2026 Nick Cao
// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: MIT AND FSL-1.1-ALv2

// Package transport shares one UDP port between IKE control messages and
// UDP-encapsulated ESP packets. IKE packets carry a four-byte non-ESP marker,
// ESP packets are bare and begin with their nonzero inbound SPI. That rule is
// RFC 3948 section 2.2, and it carries IKE and its own ESP traffic across a
// NAT on one port.
//
// # What a caller uses
//
// [NewHub] binds the port and owns its sockets, one per family that every peer
// shares and, on linux, android, darwin and ios, one connected to each busy
// peer. Each peer then gets a [Mux] from [Hub.NewMux] or [Hub.NewMuxTo], which
// is that peer's logical channel:
// the caller registers the inbound SPIs it has negotiated with
// [Mux.RegisterIKE] and [Mux.RegisterESP], and from then on [Mux.SendIKE]
// sends control messages, which arrive on [Mux.IKE] or through
// [Mux.RecvIKEFromUntil], while [Mux.SendESPBatch] and
// [Mux.RecvESPBatchConcurrent] carry the data. An IKE datagram whose SPI no
// Mux has registered arrives on [Hub.Listen] as an [Unclaimed], which is how
// a peer that has never dialed this node opens an IKE_SA_INIT.
//
// A peer that moves keeps working because a received datagram carries the
// [Endpoint] it came from. [Mux.AdoptEndpoint] repoints the channel at it once
// IKE has checked that the peer answers there, so this package never decides
// on its own that a peer's address changed.
//
// # Keeping the sockets out of their own tunnel
//
// No setting keeps these sockets off the routes a mesh running over it
// installs. [Runtime]'s Prepare, which a caller always supplies, readies each
// socket that carries a datagram before it binds or connects. Two darwin and
// ios sockets that only look a route up pass none: the one reading a pair's
// source is scoped to the pair's interface, and the one reading the interface
// a send takes runs only with no [Selection], where Prepare leaves a socket as
// it is. A linux daemon's Prepare sets schema.UnderlayMark where the process
// may set it, which the reconciler's derived rules read to keep them off, as
// routing.md's "Where a lookup ends on Linux" gives with its scope. A darwin
// daemon's scopes each socket connected to a peer to the interface its
// [Selection] names for the peer, and each datagram of the shared socket names
// that interface, the host's own routes with ranet3's interface left out.
// [Runtime] carries what the caller has to resolve at startup.
//
// # What it does not do
//
// Nothing here encrypts, authenticates or parses a payload: an IKE message
// leaves and arrives as bytes, and an ESP packet is opaque. Nothing here
// writes a policy rule either, including the ones that match
// [schema.UnderlayMark].
package transport

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"ranet3.com/pkgs/ranet3/internal/packet"
)

const (
	// nonESPMarkerLen is the four zero octets of RFC 3948 section 2.2 that
	// tell an IKE message from an ESP packet on one port.
	nonESPMarkerLen = 4
	// natKeepaliveByte is the payload of a NAT keepalive, one octet of 0xff,
	// RFC 3948 section 2.3: "The receiver SHOULD ignore a received
	// NAT-keepalive packet". This end keeps no mapping with them, for the reason
	// the protocol deviations page gives under NAT traversal and ports, and
	// sends them from Expected.Open alone.
	natKeepaliveByte = 0xff
)

// Hub owns one local UDP port and routes incoming packets to registered Muxes.
type Hub struct {
	bind packetBind
	port uint16
	// pairs is nil where the bind cannot connect a socket to one peer
	pairs *pairTable
	// pool holds the receive buffers every receiver of the hub reads into
	pool blockPool

	// events is Runtime.Events, nil where the caller records nothing
	events func(kind string, attrs ...slog.Attr)

	mu sync.Mutex
	// tables is replaced whole under mu and loaded by the receive loops without it
	tables    atomic.Pointer[spiTables]
	muxes     map[*Mux]struct{}
	done      chan struct{}
	closed    atomic.Bool
	closeOnce sync.Once
	// closeErr is the socket's close failure, stored by closeOnce's one close
	// for every fail and Close after it, a failed read's among them
	closeErr error

	// dropped counts every datagram received for a session and dropped, by the check that dropped it, and reported
	// bounds how often each cause is said out loud. One receive loop serves every
	// session on this hub, and anyone who can reach the port can fill a
	// queue: at line rate a line per datagram is a synchronous write to
	// stderr per packet, on the goroutine that receives for all of them.
	// An operator reads the counters, and the log line only has to point at them.
	dropped [dropCauseCount]atomic.Uint64
	// refused counts datagrams this node read and did not deliver because
	// nothing here wanted them: too short to carry an SPI, zero length, cut by
	// the kernel or with a control message it cut, naming an SPI no Mux holds,
	// arriving for an unclaimed queue that is already full, or carrying a
	// control message or source address the receiver could not read. Anyone
	// who can reach the port can raise it, which is why it is a counter and
	// not a log line, and why it is separate from dropped: a rising dropped
	// means this node is behind on receive, and mixing the two would make the
	// one number an operator watches unreadable.
	refused [refusalCount]atomic.Uint64
	// keepalives counts the one-octet NAT keepalives of RFC 3948 section 2.3.
	// They are ignored rather than delivered, but they are expected traffic
	// from a NATed peer rather than traffic nothing wanted, so they stay off
	// refused: an operator watching that number for a flood should not see it
	// move because a peer is holding its mapping open.
	keepalives atomic.Uint64
	// network counts the NetworkChanged calls, so a handshake that read it as it began tells whether the host's network moved before it ended
	network atomic.Uint64
	// reported is nanoseconds since started for each cause, which is read through time.Since
	// so it comes from the monotonic clock: on the wall clock a step backwards
	// silences the report for the length of the step. It starts one interval
	// in the past, so the first drop is said out loud rather than swallowed by
	// a hub that has only just opened.
	reported [dropCauseCount]atomic.Int64
	started  time.Time
	// scanned is when an unknown ESP SPI last made the hub look for a mux whose destination sent it, on the clock reported reads
	scanned atomic.Int64
	// retired are the ESP SPIs a mux let go of, by UnregisterESP or Close, with when on the clock reported reads, under mu
	retired map[uint32]int64
	// unconfirmed reserves SPIs whose last mux closed before key removal was confirmed, under that mux's serial
	// only the same mux can release its reservation after successful cleanup, with UnregisterESP or ReleaseESP
	// a serial keeps nothing of the mux reachable, so a closed mux and its receive queue go with the session that held them
	unconfirmed map[uint32]uint64
	// serial is the last serial a mux took, under mu
	serial uint64
	// held is the receive storage the batches dispatched to the hub's muxes and not yet released hold, at most the hub's ceiling, and heldPeak the most it held
	held, heldPeak atomic.Int64
	// budget is the receive storage the hub's muxes share evenly, from its Runtime, written once at start
	// each open mux that took an ESP SPI is kept an even part of it, at most espHeldBytes and at least one receive buffer and its batch
	// a mux past its share borrows up to espHeldBytes only while the hub holds at most the budget, so storage no other mux uses goes to the one that needs it
	// without it the storage grows with the sessions, espHeldBytes each, past the host's memory
	budget int64
	// receiving is how many open muxes took an ESP SPI, the muxes a share is kept for, written under mu and read without it
	// a responder's half-open SA takes none, so a sender that never authenticated cannot cut the shares of established sessions
	// a mux counts until its close, since its queue may hold storage after its last SPI went
	receiving atomic.Int64
}

// spiTables maps each registered SPI to its mux, for the receive loops to demultiplex by
// a published one is never written, so a loop reads it without a lock
// a change copies it and publishes the copy under Hub.mu
type spiTables struct {
	ike map[uint64]*Mux
	esp map[uint32]*Mux
	// listen is nil until Listen opens the queue of IKE datagrams no mux claimed
	listen chan Unclaimed
	// expected holds what Expect returned and Close has not taken out
	expected []*Expected
}

// Dropped is the datagrams received for a session that the hub dropped, by the
// check that dropped them. It is the inbound counterpart of Peer.Dropped, and
// the only signal that this node is behind on receive rather than losing
// packets on the wire.
func (h *Hub) Dropped() Dropped {
	count := func(cause dropCause) uint64 { return h.dropped[cause].Load() }
	return Dropped{
		SessionShare: count(dropSessionShare),
		BorrowLimit:  count(dropBorrowLimit),
		HubCeiling:   count(dropHubCeiling),
		QueueFull:    count(dropQueueFull),
		Closed:       count(dropClosed),
		IKEQueue:     count(dropIKEQueue),
	}
}

// Dropped counts the datagrams received for a session that its hub dropped, by the check that dropped them,
// those of one read a session's room refused by the check that refused the first of them
// the first three refuse a whole receive buffer already where it would take the room it must leave for datagrams read alone
type Dropped struct {
	// SessionShare is those past their session's share while the hub held too much of its budget to lend it more
	SessionShare uint64
	// BorrowLimit is those that would take their session past HeldBytes, the most one session holds
	BorrowLimit uint64
	// HubCeiling is those within their session's share past the hub's ceiling, twice its budget
	HubCeiling uint64
	// QueueFull is those of a batch their session's queue had no slot for
	QueueFull uint64
	// Closed is those of a batch for a session that closed before it was queued
	Closed uint64
	// IKEQueue is IKE datagrams their session's IKE queue had no room for
	IKEQueue uint64
}

// dropCause is the check that dropped a datagram received for a session, in the order of Dropped's fields
type dropCause int

const (
	dropSessionShare dropCause = iota
	dropBorrowLimit
	dropHubCeiling
	dropQueueFull
	dropClosed
	dropIKEQueue
	dropCauseCount
)

// dropCauses names each dropCause as the cause label of ranet3_receive_dropped_total does
var dropCauses = [dropCauseCount]string{
	dropSessionShare: "session_share",
	dropBorrowLimit:  "borrow_limit",
	dropHubCeiling:   "hub_ceiling",
	dropQueueFull:    "queue_full",
	dropClosed:       "closed",
	dropIKEQueue:     "ike_queue",
}

// socketKind names the socket a receive loop reads, as a drop's log line does
type socketKind string

const (
	// socketShared is a socket every peer shares
	socketShared socketKind = "shared"
	// socketPair is a socket connected to one peer
	socketPair socketKind = "pair"
)

// drop is datagrams received for one mux that a check dropped, as noteDrop counts and reports them
type drop struct {
	cause  dropCause
	mux    *Mux
	socket socketKind
	// datagram is the last ESP datagram dropped, whose SPI and sequence number a report names, read only once the check that dropped it is past and nil for IKE datagrams
	datagram []byte
	// datagrams is the datagrams dropped, buffers the receive buffers among theirs a batch of them would hold whole, and charge what the check that dropped them was asked to take
	datagrams, buffers, charge int
	// kept is the room the check wanted left beside the charge, 0 but where a whole receive buffer was refused as it was read
	kept int64
	// at is the mux's standing the check read
	at standing
}

// Refused is how many inbound datagrams this node read and had nowhere to put:
// see Hub.refused.
func (h *Hub) Refused() uint64 {
	var total uint64
	for i := range h.refused {
		total += h.refused[i].Load()
	}
	return total
}

// Refusals is Refused by cause, in the order RefusalCauses names them
func (h *Hub) Refusals() (counts [len(RefusalCauses)]uint64) {
	for i := range h.refused {
		counts[i] = h.refused[i].Load()
	}
	return counts
}

// refusal is the cause a datagram this node read is refused for
type refusal int

const (
	// refusedShort is a datagram too short to name an SPI
	refusedShort refusal = iota
	// refusedShortIKE is an IKE datagram too short behind its non-ESP marker to name its initiator's SPI
	refusedShortIKE
	// refusedUnknownIKE is an IKE datagram of an SA no mux holds, on a hub that does not listen or with no endpoint to answer
	refusedUnknownIKE
	// refusedUnknownESP is an ESP datagram of an SPI no mux holds, or of any on an OverlayHub
	refusedUnknownESP
	// refusedUnclaimedFull is an IKE datagram no mux has claimed yet, for a full queue of a listening hub, of an Expected or of an OverlayHub
	refusedUnclaimedFull
	// refusedTruncated is a datagram the kernel cut, or whose control message it cut, or one of zero length
	refusedTruncated
	// refusedControl is a datagram whose control message would not parse
	refusedControl
	// refusedEndpoint is an IKE datagram whose source or the address it arrived at would not read into an endpoint to answer
	refusedEndpoint
	// refusedOversize is an IKE packet of the mesh past the size this end sends into it
	refusedOversize
	// refusedTag is an IKE datagram from an expected source whose tag does not hold
	refusedTag
	// refusedInterface is a message an Expected took whose owner answers none that comes in on its interface
	refusedInterface
	refusalCount
)

// RefusalCauses names each cause a datagram is refused for, as the cause label of ranet3_receive_refused_total does
var RefusalCauses = [refusalCount]string{
	refusedShort:         "short",
	refusedShortIKE:      "short_ike",
	refusedUnknownIKE:    "unknown_ike",
	refusedUnknownESP:    "unknown_esp",
	refusedUnclaimedFull: "unclaimed_full",
	refusedTruncated:     "truncated",
	refusedControl:       "control",
	refusedEndpoint:      "endpoint",
	refusedOversize:      "oversize",
	refusedTag:           "tag",
	refusedInterface:     "interface",
}

// refusals holds a read's refusals by cause until addRefusals counts them and zeroes it, so a receiver may add to it across retries
// held is set by every add, and a read that refused nothing leaves it unset and costs addRefusals one compare
type refusals struct {
	counts [refusalCount]int
	held   bool
}

func (r *refusals) add(cause refusal, n int) {
	r.counts[cause] += n
	r.held = true
}

func (h *Hub) addRefusals(r *refusals) {
	if !r.held {
		return
	}
	for cause, n := range r.counts {
		if n > 0 {
			h.refused[cause].Add(uint64(n))
		}
	}
	*r = refusals{}
}

// Keepalives reports the RFC 3948 section 2.3 NAT keepalives this hub read and
// ignored.
func (h *Hub) Keepalives() uint64 { return h.keepalives.Load() }

// noteDrop counts d's datagrams under its cause and reports the cause at most once an interval
func (h *Hub) noteDrop(d drop) {
	total := h.dropped[d.cause].Add(uint64(d.datagrams))
	now := int64(time.Since(h.started))
	reported := &h.reported[d.cause]
	last := reported.Load()
	if now-last < int64(dropReportInterval) || !reported.CompareAndSwap(last, now) {
		return
	}
	attrs := []any{"cause", dropCauses[d.cause], "peer", d.mux.peer(), "socket", string(d.socket),
		"held", d.at.held, "share", d.at.share, "hub_held", d.at.hubHeld, "budget", h.receiveBudget(), "ceiling", h.ceiling(),
		"datagrams", d.datagrams, "buffers", d.buffers, "charge", d.charge}
	if d.kept != 0 {
		attrs = append(attrs, "kept", d.kept)
	}
	attrs = append(attrs, "dropped_total", total)
	if d.datagram != nil {
		spi, seq := espHeader(d.datagram)
		attrs = append(attrs, "spi", fmt.Sprintf("%08x", spi), "seq", seq)
	}
	slog.Warn("transport dropped datagrams received for a session", attrs...)
}

// espHeader is the SPI and sequence number of the ESP datagram raw, which names an SPI, its sequence number 0 where raw is too short to hold one
func espHeader(raw []byte) (spi, seq uint32) {
	spi = binary.BigEndian.Uint32(raw)
	if len(raw) >= 8 {
		seq = binary.BigEndian.Uint32(raw[4:8])
	}
	return spi, seq
}

// Unclaimed is one IKE datagram whose SPI belongs to no registered Mux, which
// is how an IKE_SA_INIT from a peer that has never dialed us arrives. Raw is
// the message with the non-ESP marker already stripped, and Endpoint is the
// source to answer, which is also the endpoint a new Mux is created for.
type Unclaimed struct {
	Raw      []byte
	Endpoint Endpoint
	// Network is the hub's Network as the hub hands the datagram over
	Network uint64
	// Interface is the index of the interface the datagram came in on, and zero where the bind names none
	Interface int
}

// Endpoint is the authenticated datagram source retained by IKE so replies
// can follow a peer whose NAT mapping changed. It prints as an address, which
// a responder needs both to log an unauthenticated peer and to bind a cookie
// to the address it was issued to.
type Endpoint interface {
	transportEndpoint()
	String() string
	// AddrPort is the peer's address as this socket observed it, which NAT
	// detection has to hash (RFC 7296 section 2.23).
	AddrPort() netip.AddrPort
	// Local is the address of this host the datagram that brought the endpoint arrived at, which NAT detection compares, and the zero Addr for an endpoint no datagram brought
	Local() netip.Addr
	// zone names the interface a link-local address is on, as the bind's receive records name it, and is empty where the endpoint names none
	zone() string
	// sameDestination reports whether other names the same address and port and arrived with the same pin
	// an endpoint whose sends fell back from its pin counts as one without it, except for unroutedHold after a refusal with EHOSTUNREACH
	sameDestination(other Endpoint) bool
	// withoutSource is this endpoint with the source address and interface left to the kernel
	withoutSource() Endpoint
}

type packetBind interface {
	ParseEndpoint(string) (Endpoint, error)
	Send([][]byte, Endpoint) error
	Close() error
	readPathMTU(ep Endpoint) (int, error)
	// calls with on and calls without it pair up
	fragment(ep Endpoint, on bool) error
	dontFragment(ep Endpoint) bool
}

// closeFailedBind preserves the opening error and any failures releasing sockets it opened
func closeFailedBind(bind packetBind, opened *net.UDPConn, cause error) error {
	if opened != nil {
		cause = errors.Join(cause, opened.Close())
	}
	return errors.Join(cause, bind.Close())
}

// receiveFunc fills the vectors and reports how many datagrams it produced.
// It adds those it read and could not use to refused, and returns an error
// before it adds any, so an operator can tell a receive path that is
// discarding from one that is idle.
// It fills a record for every datagram and an endpoint for every IKE datagram, which the memory bind fills for every datagram.
// It reads into blocks of pool, the hub's, and a view stays valid until its
// next call unless a batch retains its block. The datagrams of one block are
// consecutive in what one call hands out.
type receiveFunc func(pool *blockPool, bufs [][]byte, sizes []int, endpoints []Endpoint, records []receiveRecord, refused *refusals) (n int, err error)

// receiveRecord holds what a receiver read about one datagram beside its bytes, as values and the block's pointer, so filling one allocates nothing
type receiveRecord struct {
	// source is the address and port the datagram came from, with the zone the bind's endpoints name a link-local source's interface by
	source netip.AddrPort
	// ecn is the ECN field of the datagram's outer IP header, Not-ECT where the receiver reads none
	ecn packet.ECN
	// block is the receive buffer the datagram lies in
	block *rxBlock
}

// Datagram is one received IKE message and the endpoint it arrived from.
type Datagram struct {
	Raw      []byte
	Endpoint Endpoint
}

// espChain is one mux's ESP datagrams of one read, linked from its last through receiveLoop's prev by their index in the read
type espChain struct {
	mux                *Mux
	last, count, bytes int
	// block is the receive buffer of the chain's last datagram not copied, and charge the batch's own size and the size of each copy and of each distinct such buffer, which counts them exactly since a buffer's datagrams are consecutive in a read
	block  *rxBlock
	charge int
	// marked says a datagram of the chain arrived with an outer ECN field other than Not-ECT
	marked bool
	// at is the mux's standing when the read reached it, others the charge of the read's other chains holding a datagram when room was last worked out, room the charge the chain could take beside them, under its share or borrowed,
	// wholeRoom the same for a charge that ends in a whole receive buffer, and refused counts the datagrams past them, which the chain does not hold
	at                               standing
	others, room, wholeRoom, refused int
	// cause is the check that refused the first datagram past room, refusedOthers the others it was judged beside, asked the charge it was asked to take and kept the room it wanted left beside that, refusedBuffers the receive buffers of the datagrams past room, the last of them refusedBlock,
	// and refusedLast the index in the read of the last datagram past room, wherever it lies among those the chain took, which the chain's report names
	cause          dropCause
	refusedOthers  int
	asked          int
	kept           int64
	refusedBuffers int
	refusedBlock   *rxBlock
	refusedLast    int
}

// refusedAt is the standing the chain's first refusal was judged at, the read's other chains counted, which its report names
func (c *espChain) refusedAt() standing {
	at := c.at
	at.hubHeld += int64(c.refusedOthers)
	return at
}

// errUnprepared refuses a hub whose runtime names no Prepare, never read as one that does nothing,
// since a socket left to the host's routes can follow the mesh's own into its tun
var errUnprepared = errors.New("transport: the runtime names no Prepare to keep the hub's sockets out of the mesh")

// NewHub binds the one UDP socket every session shares, on port, an ephemeral
// one where it is zero, and on all local IPv4 and IPv6 interfaces. rt carries
// what the caller resolved at startup.
func NewHub(port uint16, rt Runtime) (*Hub, error) {
	if rt.Prepare == nil {
		return nil, errUnprepared
	}
	bind, fns, port, err := openPacketBind(port, rt.Prepare, rt.Selection, rt.Events)
	if err != nil {
		return nil, fmt.Errorf("transport: open bind: %w", err)
	}
	return startHub(bind, fns, port, rt), nil
}

func startHub(bind packetBind, fns []receiveFunc, port uint16, rt Runtime) *Hub {
	h := &Hub{bind: bind, port: port, events: rt.Events, budget: rt.ReceiveBudget,
		muxes: make(map[*Mux]struct{}), done: make(chan struct{}), started: time.Now(), retired: make(map[uint32]int64)}
	h.tables.Store(&spiTables{ike: map[uint64]*Mux{}, esp: map[uint32]*Mux{}})
	for i := range h.reported {
		h.reported[i].Store(-int64(dropReportInterval))
	}
	h.scanned.Store(-int64(invalidSPIInterval))
	if p, ok := bind.(poisoner); ok {
		h.pool.poison = p.poison
	}
	for _, fn := range fns {
		go h.receiveLoop(socketShared, fn, h.readFailed)
	}
	if connector, ok := bind.(pairConnector); ok {
		h.pairs = &pairTable{connector: connector, events: rt.Events, pairs: make(map[pairKey]*pair)}
		fragmentOwners.Store(bind, h)
		go h.sweepPairsEvery()
	}
	return h
}

// NewMux creates a logical peer channel on this hub.
func (h *Hub) NewMux(remoteIP net.IP, remotePort int) (*Mux, error) {
	endpoint, err := h.bind.ParseEndpoint(net.JoinHostPort(remoteIP.String(), strconv.Itoa(remotePort)))
	if err != nil {
		return nil, fmt.Errorf("transport: parse remote endpoint: %w", err)
	}
	return h.newMux(endpoint, true)
}

// NewMuxTo creates a logical peer channel for an endpoint a datagram arrived
// from, rather than for a configured address. A responder learns where its
// peer is only from that datagram, and the endpoint carries the reply source
// address and interface the datagram was received on.
func (h *Hub) NewMuxTo(endpoint Endpoint) (*Mux, error) {
	if endpoint == nil {
		return nil, fmt.Errorf("transport: nil remote endpoint")
	}
	return h.newMux(endpoint, false)
}

func (h *Hub) newMux(endpoint Endpoint, dialed bool) (*Mux, error) {
	m := &Mux{hub: h, endpoint: endpoint, dialed: dialed, ikeCh: make(chan Datagram, ikeQueueSize), espCh: make(chan *Received, espChanSize), done: make(chan struct{}),
		invalidSPI: make(chan uint32, 1)}
	h.mu.Lock()
	if h.closed.Load() {
		h.mu.Unlock()
		return nil, fmt.Errorf("transport: hub closed")
	}
	h.serial++
	m.serial = h.serial
	h.muxes[m] = struct{}{}
	h.mu.Unlock()
	return m, nil
}

// Listen turns on delivery of unclaimed IKE datagrams and returns the channel
// they arrive on. Until it is called nothing accumulates: an initiator-only
// node keeps dropping them exactly as before. Calling it again before
// StopListening returns the same channel. No channel it returns is ever
// closed, and Done says when to stop.
//
// The queue is bounded and a full queue drops the datagram rather than
// blocking the receive loop, because an unauthenticated peer must not be able
// to stall the dataplane. IKE retransmits, so a dropped IKE_SA_INIT costs a
// retransmission interval and nothing else.
func (h *Hub) Listen() <-chan Unclaimed {
	h.mu.Lock()
	defer h.mu.Unlock()
	tables := h.tables.Load()
	if tables.listen != nil {
		return tables.listen
	}
	next := *tables
	next.listen = make(chan Unclaimed, unclaimedQueueSize)
	h.tables.Store(&next)
	return next.listen
}

// StopListening turns delivery of unclaimed IKE datagrams off and lets go of the queue
// the next Listen opens a new queue, and a responder started then reads only handshakes that arrived after it
// the old queue stays open, and what a receive loop still on the old tables adds to it reaches no later responder
func (h *Hub) StopListening() {
	h.mu.Lock()
	defer h.mu.Unlock()
	next := *h.tables.Load()
	next.listen = nil
	h.tables.Store(&next)
}

// SendIKETo writes one IKE message to an endpoint without a Mux. A responder
// under load answers an unauthenticated IKE_SA_INIT with a COOKIE or an
// INVALID_KE_PAYLOAD notify and keeps no state for it, which is the whole
// point of those exchanges, so there is nothing for a Mux to own.
func (h *Hub) SendIKETo(b []byte, endpoint Endpoint) error {
	out := make([]byte, nonESPMarkerLen+len(b))
	copy(out[nonESPMarkerLen:], b)
	return h.bind.Send([][]byte{out}, endpoint)
}

// Done is closed when the hub's socket is gone, so an accept loop can stop.
func (h *Hub) Done() <-chan struct{} { return h.done }

// LocalAddr returns the hub's wildcard local address, but only its port is useful.
func (h *Hub) LocalAddr() net.Addr { return &net.UDPAddr{Port: int(h.port)} }

// Close closes the socket and every mux using it, and reports the socket's
// close failure to every call, where a failed read closed it too.
func (h *Hub) Close() error {
	return h.fail(ErrClosed)
}

func (h *Hub) fail(cause error) error {
	h.closeOnce.Do(func() {
		h.closed.Store(true)
		h.closeErr = h.bind.Close()
		fragmentOwners.Delete(h.bind)
		h.dropPairs(pairHubClose)
		close(h.done)
		h.mu.Lock()
		muxes := make([]*Mux, 0, len(h.muxes))
		for m := range h.muxes {
			muxes = append(muxes, m)
		}
		h.tables.Store(&spiTables{ike: map[uint64]*Mux{}, esp: map[uint32]*Mux{}, listen: h.tables.Load().listen})
		h.muxes = make(map[*Mux]struct{})
		h.receiving.Store(0)
		h.mu.Unlock()
		for _, m := range muxes {
			m.closed.Store(true)
			m.closeDone(cause)
			// the mux's own close returns at once on a mux the hub closed, so the hub gives back what its queue held
			m.releaseQueued()
		}
	})
	return h.closeErr
}

// readFailed fails the hub on a read error from the socket every session shares
func (h *Hub) readFailed(err error) {
	h.fail(fmt.Errorf("transport: read: %w", err))
}

// takeUnclaimed copies raw, an IKE message no mux claimed, into the queue it belongs in, or answers false and the cause it is refused for
// it is a function of its own to keep the receive loop small, the path of every ESP datagram, which never comes here
func (h *Hub) takeUnclaimed(tables *spiTables, raw []byte, from Endpoint) (refusal, bool) {
	queue, endpoint, cause := tables.queueOf(raw, from)
	if queue == nil {
		return cause, false
	}
	if len(queue) == cap(queue) {
		return refusedUnclaimedFull, false
	}
	select {
	case queue <- Unclaimed{Raw: append([]byte(nil), raw...), Endpoint: endpoint, Network: h.network.Load(), Interface: arrivedOn(from)}:
		return 0, true
	default:
		return refusedUnclaimedFull, false
	}
}

// receiveLoop demultiplexes what fn reads from socket until it fails, and then hands failed the error
func (h *Hub) receiveLoop(socket socketKind, fn receiveFunc, failed func(error)) {
	// the receive batch is espSendBatch by design, and order below is sized and keyed by espSendBatch on that ground:
	// a read hands out at most batch datagrams, so it makes at most batch chains, each ending below batch, and last*espSendBatch+chain is distinct for each and decodes exactly
	batch := espSendBatch
	bufs, sizes, eps, records := make([][]byte, batch), make([]int, batch), make([]Endpoint, batch), make([]receiveRecord, batch)
	// demultiplexing records where each datagram goes and copies nothing
	// an IKE or unclaimed datagram is copied below once its queue has room for it
	// an ESP datagram copies names a size for is copied once its mux has room for its batch, and any other the batch holds a view of in its block
	type pendingIKE struct {
		mux   *Mux
		index int
	}
	// prev holds the index of the datagram before each ESP datagram in its mux's chain
	prev := make([]int, batch)
	// copies holds the size of the copy each ESP datagram goes into, 0 for one its batch holds a view of
	copies := make([]int, batch)
	// chains holds each mux's chain of one read, and chainOf a mux's index in chains
	chains, chainOf := make([]espChain, 0, batch), make(map[*Mux]int)
	// order holds each chain of a read of more than one as the index of its last datagram and its index in chains, last*espSendBatch+chain,
	// so sorting it sorts the chains by where they ended, those ending alike at 0 (refused whole, or ending at the read's first datagram) in the order they were made, and moves an int a chain rather than the chain
	var order [espSendBatch]int
	// pending is the charge of the read's chains holding a datagram, which the hub holds once they dispatch,
	// and admitted the index in chains of the chain that took the read's last datagram taken, -1 before any
	pending, admitted := 0, -1
	ikeDatagrams := make([]pendingIKE, 0, batch)
	unclaimed := make([]int, 0, batch)
	var refused refusals
	// lastSPI is the SPI of the read's last ESP datagram that named a mux, lastMux that mux and lastChain its chain's index in chains, lastMux nil between reads
	// the read's datagrams of one SPI come one after another as GRO coalesced them, and its tables and chains stay put through the read,
	// so a datagram of the SPI before finds its mux and chain without a look in either map
	var lastSPI uint32
	var lastMux *Mux
	lastChain := 0
	for {
		n, err := fn(&h.pool, bufs, sizes, eps, records, &refused)
		if err != nil {
			failed(err)
			return
		}
		unclaimed, pending, admitted = unclaimed[:0], 0, -1
		// a batch's first unknown ESP SPI alone reads the clock and the last look, since the hub looks at most once an interval
		looked := false
		// one load for the whole batch, under no lock
		// a mux that closes after this load refuses this batch at dispatch
		tables := h.tables.Load()
		for i := range n {
			raw := bufs[i][:sizes[i]]
			// Every arm that reaches no Mux is counted. The SPI is cleartext,
			// so anyone who can reach the port can send these, which is the
			// case an operator needs a number for rather than a log line.
			if len(raw) == 1 && raw[0] == natKeepaliveByte {
				// RFC 3948 section 2.3 has the receiver ignore these. Counted
				// all the same, on its own counter, since a flood of them costs
				// a read and a demultiplex each.
				h.keepalives.Add(1)
				continue
			}
			if len(raw) < nonESPMarkerLen {
				refused.add(refusedShort, 1)
				continue
			}
			if raw[0]|raw[1]|raw[2]|raw[3] == 0 {
				if len(raw) < nonESPMarkerLen+8 {
					refused.add(refusedShortIKE, 1)
					continue
				}
				spi := uint64(raw[4])<<56 | uint64(raw[5])<<48 | uint64(raw[6])<<40 | uint64(raw[7])<<32 | uint64(raw[8])<<24 | uint64(raw[9])<<16 | uint64(raw[10])<<8 | uint64(raw[11])
				if m := tables.ike[spi]; m != nil {
					ikeDatagrams = append(ikeDatagrams, pendingIKE{mux: m, index: i})
				} else if (tables.listen != nil || len(tables.expected) != 0) && eps[i] != nil {
					// An SA no Mux owns yet, which only a listening hub or an expected source keeps.
					unclaimed = append(unclaimed, i)
				} else {
					refused.add(refusedUnknownIKE, 1)
				}
			} else {
				spi := uint32(raw[0])<<24 | uint32(raw[1])<<16 | uint32(raw[2])<<8 | uint32(raw[3])
				m, k := lastMux, lastChain
				if m == nil || spi != lastSPI {
					if m = tables.esp[spi]; m != nil {
						// A chain names datagrams of this read alone, and only the
						// batch made of it below holds their blocks past the read.
						var ok bool
						if k, ok = chainOf[m]; !ok {
							k = len(chains)
							chainOf[m] = k
							chains = append(chains, espChain{mux: m, charge: batchBytes, at: m.standing(), others: -1})
						}
						lastSPI, lastMux, lastChain = spi, m, k
					}
				}
				if m != nil {
					c := &chains[k]
					c.bytes += len(raw)
					// a block's datagrams are consecutive in a read, so one whose neighbors lie in other blocks is the only one of its block the read hands out
					// a copy charges its mux the copy's size, where a read of one datagram a buffer would otherwise pin a whole buffer for each
					block := records[i].block
					copies[i] = 0
					if (i == 0 || records[i-1].block != block) && (i == n-1 || records[i+1].block != block) {
						copies[i] = copySize(len(raw))
					}
					cost := copies[i]
					if cost == 0 && block != c.block {
						cost = len(block.data)
					}
					// the hub holds the read's other chains as well once they dispatch, which those whose last datagram came first do before this one, so the room counts what they hold so far
					// only another chain taking a datagram moves what they hold, so a chain that took the datagram taken last finds its room as it left it,
					// and a read for one mux works its room out once, at its first datagram
					if k != admitted {
						others := pending
						if c.count != 0 {
							others -= c.charge
						}
						if others != c.others {
							c.others = others
							at := c.at
							at.hubHeld += int64(others)
							c.room, c.wholeRoom = h.room(at, false), h.room(at, true)
						}
					}
					// the room goes to the read's datagrams in the order they arrived, a whole receive buffer only where it leaves some for copies
					// the dispatch judges the batch by the plain room alone, so what was let in here still has room there unless another receive loop took of it or the share fell since
					// a full queue and a mux closed meanwhile refuse it whatever its room
					room, whole := c.room, cost != 0 && copies[i] == 0
					if whole {
						room = c.wholeRoom
					}
					if c.charge+cost > room {
						if c.refused == 0 {
							c.refusedOthers = c.others
							c.cause, _ = h.refuses(c.refusedAt(), int64(c.charge+cost), whole)
							c.asked = c.charge + cost
							_, c.kept = h.keeps(whole, c.at.share)
						}
						c.refused++
						c.refusedLast = i
						if copies[i] == 0 && block != c.block && block != c.refusedBlock {
							c.refusedBuffers++
							c.refusedBlock = block
						}
						continue
					}
					if c.count == 0 {
						pending += c.charge
					}
					pending, admitted = pending+cost, k
					prev[i], c.last = c.last, i
					c.count++
					c.charge += cost
					if copies[i] == 0 {
						c.block = block
					}
					c.marked = c.marked || records[i].ecn != packet.NotECT
				} else {
					refused.add(refusedUnknownESP, 1)
					if !looked {
						looked = true
						h.unknownSPI(spi, records[i].source)
					}
				}
			}
		}
		// The queue is tested before the datagram is copied, not after, so a
		// flood from an unauthenticated peer is refused without allocating for
		// it. The send still cannot block: a hub runs one receive loop per
		// bound socket, IPv4 and IPv6 separately on linux, so room seen here
		// may be gone by the time this one gets there.
		for _, pending := range ikeDatagrams {
			if len(pending.mux.ikeCh) == cap(pending.mux.ikeCh) {
				h.noteDrop(drop{cause: dropIKEQueue, mux: pending.mux, socket: socket, datagrams: 1, at: pending.mux.standing()})
				continue
			}
			raw := bufs[pending.index][:sizes[pending.index]]
			datagram := Datagram{
				Raw:      append([]byte(nil), raw[nonESPMarkerLen:]...),
				Endpoint: eps[pending.index],
			}
			select {
			case pending.mux.ikeCh <- datagram:
			default:
				h.noteDrop(drop{cause: dropIKEQueue, mux: pending.mux, socket: socket, datagrams: 1, at: pending.mux.standing()})
			}
		}
		// Counted as refused rather than dropped, on a responder as much as
		// anywhere: this queue holds messages from peers that have not dialed
		// us, so anyone who can reach the port fills it, and dropped is the
		// one signal that says this node is behind on receive.
		for _, i := range unclaimed {
			if cause, taken := h.takeUnclaimed(tables, bufs[i][nonESPMarkerLen:sizes[i]], eps[i]); !taken {
				refused.add(cause, 1)
			}
		}
		h.addRefusals(&refused)
		// a chain dispatches after each chain whose last datagram came before its own, so the hub holds no more of the read than its room counted beside them
		if len(chains) > 1 {
			for k := range chains {
				order[k] = chains[k].last*espSendBatch + k
			}
			slices.Sort(order[:len(chains)])
		}
		for j := range chains {
			k := j
			if len(chains) > 1 {
				k = order[j] % espSendBatch
			}
			c := &chains[k]
			m := c.mux
			if p := m.pair.Load(); p != nil {
				h.carry(p, c.bytes)
			}
			// a dropped datagram's report reads it from the read, which the reader holds until its next read
			if c.refused != 0 {
				h.noteDrop(drop{cause: c.cause, mux: m, socket: socket, datagram: bufs[c.refusedLast][:sizes[c.refusedLast]], datagrams: c.refused, buffers: c.refusedBuffers, charge: c.asked, kept: c.kept, at: c.refusedAt()})
			}
			if c.count == 0 {
				continue
			}
			// tested before the batch takes a block, a copy or a pooled batch, so a refused chain leaves each block to the reader's next read
			cause, ok := m.hasRoomForESP(c.charge)
			if ok {
				cause, ok = m.dispatchESP(h.received(c, socket, bufs, sizes, records, prev, copies))
			}
			if !ok {
				h.noteDrop(drop{cause: cause, mux: m, socket: socket, datagram: bufs[c.last][:sizes[c.last]], datagrams: c.count, buffers: c.buffers(prev, copies, records), charge: c.charge, at: m.standing()})
			}
		}
		// the read's datagrams, records, chains and IKE datagrams are cleared before the loop waits for the next read, so none keeps a block a batch released or a closed mux alive while the socket is quiet
		clear(bufs[:n])
		clear(eps[:n])
		clear(records[:n])
		clear(chains)
		chains = chains[:0]
		clear(chainOf)
		lastMux = nil
		clear(ikeDatagrams)
		ikeDatagrams = ikeDatagrams[:0]
	}
}

// buffers counts the receive buffers c's datagrams are charged whole for, walking the chain, which only a drop's report does
func (c *espChain) buffers(prev, copies []int, records []receiveRecord) int {
	n := 0
	var last *rxBlock
	for j, i := c.count-1, c.last; j >= 0; j, i = j-1, prev[i] {
		if block := records[i].block; copies[i] == 0 && block != last {
			n, last = n+1, block
		}
	}
	return n
}

// received is c's datagrams read from socket as a batch holding each copy copies names and a reference to each block the others lie in
// each packet ends at its datagram, since past it lie datagrams other workers decrypt for other batches
func (h *Hub) received(c *espChain, socket socketKind, bufs [][]byte, sizes []int, records []receiveRecord, prev, copies []int) *Received {
	r := h.pool.batch()
	r.packets, r.blocks, r.charge, r.socket = r.packetSlots[:c.count], r.blockSlots[:0], c.charge, socket
	if c.marked {
		r.ecn = r.ecnSlots[:c.count]
	}
	var last *rxBlock
	for j, i := c.count-1, c.last; j >= 0; j, i = j-1, prev[i] {
		if c.marked {
			r.ecn[j] = records[i].ecn
		}
		if size := copies[i]; size != 0 {
			b := h.pool.take(size)
			r.packets[j] = b.data[:copy(b.data, bufs[i][:sizes[i]]):sizes[i]]
			r.blocks = append(r.blocks, b)
			continue
		}
		r.packets[j] = bufs[i][:sizes[i]:sizes[i]]
		if block := records[i].block; block != last {
			block.retain()
			r.blocks, last = append(r.blocks, block), block
		}
	}
	return r
}

// unknownSPI hands spi to each mux whose destination is source, unless the hub knows spi
// RFC 7296 section 2.21.4: "A node needs to limit the rate at which it will send messages in response to unprotected messages."
// so the hub looks at most once an interval whoever sent, which also hands each mux at most one SPI an interval
func (h *Hub) unknownSPI(spi uint32, source netip.AddrPort) {
	now := int64(time.Since(h.started))
	last := h.scanned.Load()
	if now-last < int64(invalidSPIInterval) || !h.scanned.CompareAndSwap(last, now) {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.knows(spi, now) {
		return
	}
	for m := range h.muxes {
		if !sentFrom(m.Endpoint(), source) {
			continue
		}
		select {
		case m.invalidSPI <- spi:
		default:
		}
	}
}

// sentFrom reports whether source is endpoint's address and port, unmapped, on the interface endpoint names where it names one
// two link-local peers on two links can share one address and port
func sentFrom(endpoint Endpoint, source netip.AddrPort) bool {
	zone := endpoint.zone()
	return destination(endpoint.AddrPort()) == destination(source) && (zone == "" || zone == source.Addr().Zone())
}

// destination is addr unmapped and without its zone, which Endpoint.AddrPort drops
func destination(addr netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(addr.Addr().Unmap().WithZone(""), addr.Port())
}

// knows reports whether a mux holds spi or let go of it within invalidSPIInterval before now, under h.mu
// it reads the tables published last, since a mux may have taken spi after a receive loop loaded its batch's
func (h *Hub) knows(spi uint32, now int64) bool {
	h.forgetRetired(now)
	_, retired := h.retired[spi]
	return retired || h.tables.Load().esp[spi] != nil
}

// forgetRetired drops the SPIs let go of invalidSPIInterval or more before now, so the hub keeps what one interval lets go of, under h.mu
func (h *Hub) forgetRetired(now int64) {
	maps.DeleteFunc(h.retired, func(_ uint32, at int64) bool { return now-at >= int64(invalidSPIInterval) })
}

// Mux is one peer's logical IKE and ESP channel on a Hub.
type Mux struct {
	hub           *Hub
	endpointMu    sync.RWMutex
	endpoint      Endpoint
	dialed        bool
	ikeCh         chan Datagram
	espDispatchMu sync.Mutex
	espTicket     uint64
	espCh         chan *Received
	// espHeld is the receive storage the batches dispatched to m and not yet released hold, queued or on their way to the tun
	espHeld  atomic.Int64
	done     chan struct{}
	doneOnce sync.Once

	onCloseMu sync.Mutex
	onClose   []func()

	doneErr atomic.Value
	closed  atomic.Bool
	ownHub  bool
	// fragmented is the endpoint Fragment let the host fragment sends to, nil while it lets none
	fragmentMu sync.Mutex
	fragmented Endpoint
	// pair is the address pair m last sent on, which counts what m receives too
	pair atomic.Pointer[pair]
	// invalidSPI holds an SPI no mux holds that ESP from m's destination carried, for the session to tell its peer of
	invalidSPI chan uint32
	// serial names m in the hub's reservations, and no other mux of the hub takes it
	serial uint64
	// released says m's owner confirmed the keys of its ESP SPIs removed, under the hub's mu
	released bool
	// counted says m took an ESP SPI and counts in the hub's receiving until its close, under the hub's mu
	counted bool
	// name is the peer's name SetPeer gave, nil until it gave one
	name atomic.Pointer[string]
}

// SetPeer names the peer m carries in the hub's log lines, which name m's endpoint until a session named it
func (m *Mux) SetPeer(name string) { m.name.Store(&name) }

// peer is the name SetPeer gave m, or its endpoint where it gave none
func (m *Mux) peer() string {
	if name := m.name.Load(); name != nil {
		return *name
	}
	return m.Endpoint().String()
}

// hasRoomForESP is consulted before a batch takes its blocks. dispatchESP
// still decides, while this keeps a batch that is about to be dropped anyway
// from holding a block the reader could read into again.
// It reports the check that refuses the charge where one does.
func (m *Mux) hasRoomForESP(charge int) (dropCause, bool) {
	if len(m.espCh) >= cap(m.espCh) {
		return dropQueueFull, false
	}
	cause, refused := m.hub.refuses(m.standing(), int64(charge), false)
	return cause, !refused
}

// standing is a mux's receive storage, its hub's and its share at one moment, which the bound decides a charge by
type standing struct {
	held, hubHeld, share int64
}

func (m *Mux) standing() standing {
	return standing{held: m.espHeld.Load(), hubHeld: m.hub.held.Load(), share: m.hub.share()}
}

// leastShare is the share a mux keeps however many share the budget, one receive buffer and its batch
var leastShare = int64(readBufferSize + batchBytes)

// keeps is the room a charge leaves free for copies, of its mux's share and of every other bound it meets
// only a whole receive buffer keeps any, and no more of a share or of the ceiling than lies past one buffer and its batch, so a mux and a hub that hold nothing take one
func (h *Hub) keeps(whole bool, share int64) (ofShare, ofRest int64) {
	if !whole {
		return 0, 0
	}
	return min(copyRoom, share-leastShare), min(copyRoom, max(0, h.ceiling()-leastShare))
}

// limit is the most the hub may hold once a mux holding held of share took charge more, and the cause the bound refuses the charge for past it
// the hub's ceiling while the mux stays within its share, its budget past the share, and no room at all where the mux would pass espHeldBytes, each less what a whole receive buffer keeps free
func (h *Hub) limit(held, share, charge int64, whole bool) (int64, dropCause) {
	ofShare, ofRest := h.keeps(whole, share)
	switch {
	case held+charge <= share-ofShare:
		return h.ceiling() - ofRest, dropHubCeiling
	case held+charge <= espHeldBytes-ofRest:
		return h.receiveBudget() - ofRest, dropSessionShare
	}
	return 0, dropBorrowLimit
}

// refuses reports whether the bound refuses a mux at at charge more, the last of it a whole receive buffer where whole says so, and the cause it refuses it for
func (h *Hub) refuses(at standing, charge int64, whole bool) (dropCause, bool) {
	limit, cause := h.limit(at.held, at.share, charge, whole)
	return cause, at.hubHeld+charge > limit
}

// room is the receive storage a mux at at may still take, the most a charge may be that refuses lets through, below zero where the mux holds more than a share that fell since and the hub lends it nothing
// a share is at most espHeldBytes and the budget half the ceiling, so the larger of the two terms is the one limit applies to that charge
func (h *Hub) room(at standing, whole bool) int {
	ofShare, ofRest := h.keeps(whole, at.share)
	return int(max(min(at.share-ofShare-at.held, h.ceiling()-ofRest-at.hubHeld), min(espHeldBytes-at.held, h.receiveBudget()-at.hubHeld)-ofRest))
}

// share is the receive storage one mux is kept, espHeldBytes or an even part of the budget among the hub's open muxes that took an ESP SPI where that is less,
// and never less than one receive buffer and its batch, so a datagram GRO coalesced into a whole buffer is taken however many muxes share the budget
// a mux within its share takes up to the hub's ceiling, and past it borrows up to espHeldBytes while the hub holds at most the budget
// what a whole receive buffer keeps free of a share counts as past it for such a buffer, which takes that stretch only where the budget lends it, so the stretch is left for copies wherever the hub is short, but for what two receive loops at the same moment take of it
// so what was borrowed is at most the budget, and while the share of the moment is above its least the shares come to at most the budget too,
// and a mux finds its share, a whole receive buffer all of it but that stretch, unless the others hold a whole budget past shares that fell since
func (h *Hub) share() int64 {
	return max(leastShare, min(espHeldBytes, h.receiveBudget()/max(1, h.receiving.Load())))
}

// receiveBudget is the budget the hub's Runtime named, receiveHeldBytes where it named none
func (h *Hub) receiveBudget() int64 {
	if h.budget > 0 {
		return h.budget
	}
	return receiveHeldBytes
}

// ReceiveStorage is a hub's receive storage, counted as HeldBytes counts one mux's
type ReceiveStorage struct {
	// Held counts the storage the batches dispatched to the hub's muxes and not yet released hold, and HeldPeak the most they held at once
	Held, HeldPeak int64
	// Budget counts the storage the muxes share evenly, and Ceiling the most they hold at once, twice the budget
	// the node counts HeldBytes for each session it may hold in its own Go heap, and never more than Ceiling
	Budget, Ceiling int64
	// Sessions is how many open muxes took an ESP SPI, those the budget is shared among
	Sessions int64
}

// ReceiveStorage reads the hub's receive storage, each count on its own
func (h *Hub) ReceiveStorage() ReceiveStorage {
	return ReceiveStorage{Held: h.held.Load(), HeldPeak: h.heldPeak.Load(), Budget: h.receiveBudget(), Ceiling: h.ceiling(), Sessions: h.receiving.Load()}
}

// ceiling is the most receive storage the hub's muxes hold at once, twice the budget, the shares within one and what muxes past theirs borrowed within the other
func (h *Hub) ceiling() int64 { return 2 * h.receiveBudget() }

// reserve takes charge if the hub then holds at most limit, and reports whether it did and what the hub held once it had
func (h *Hub) reserve(charge, limit int64) (int64, bool) {
	for {
		held := h.held.Load()
		if held+charge > limit {
			return held, false
		}
		if h.held.CompareAndSwap(held, held+charge) {
			return held + charge, true
		}
	}
}

// notePeak raises heldPeak to held, what the hub held once a reservation its batch kept took its charge
func (h *Hub) notePeak(held int64) {
	for peak := h.heldPeak.Load(); held > peak && !h.heldPeak.CompareAndSwap(peak, held); peak = h.heldPeak.Load() {
	}
}

// dispatchESP hands one demultiplexed batch to this peer's receive queue under
// the ticket that fixes its order, and reports whether the queue took it. A
// dropped batch consumes no ticket, because a hub may have separate IPv4 and
// IPv6 receive loops and the gap would stall whichever emitter waits for it.
// A dropped batch is freed at once, and a taken one charged to the mux and the hub before a worker can release it.
// a closed mux takes none, since its Close gives back what its queue held under the same lock
// it reports the check that refused a dropped batch
func (m *Mux) dispatchESP(batch *Received) (dropCause, bool) {
	m.espDispatchMu.Lock()
	defer m.espDispatchMu.Unlock()
	charge := int64(batch.charge)
	cause := dropClosed
	if !m.closed.Load() {
		var limit int64
		limit, cause = m.hub.limit(m.espHeld.Load(), m.hub.share(), charge, false)
		// the peak counts a reservation only once the queue took its batch, since one a full queue backs out held nothing
		if held, ok := m.hub.reserve(charge, limit); ok {
			batch.ticket, batch.mux = m.espTicket, m
			m.espHeld.Add(charge)
			select {
			case m.espCh <- batch:
				m.espTicket++
				m.hub.notePeak(held)
				return 0, true
			default:
				m.espHeld.Add(-charge)
				m.hub.held.Add(-charge)
				cause = dropQueueFull
			}
		}
	}
	batch.free()
	return cause, false
}

// releaseQueued releases each batch still queued for m's workers, which stop reading at its close
// a batch left for the collector would give its charge back to neither the mux nor the hub
func (m *Mux) releaseQueued() {
	m.espDispatchMu.Lock()
	defer m.espDispatchMu.Unlock()
	for {
		select {
		case batch := <-m.espCh:
			batch.Release()
		default:
			return
		}
	}
}

func dialOn(h *Hub, remoteIP net.IP, remotePort int) (*Mux, error) {
	m, err := h.NewMux(remoteIP, remotePort)
	if err != nil {
		_ = h.Close()
		return nil, err
	}
	m.ownHub = true
	return m, nil
}

func (m *Mux) LocalAddr() net.Addr { return m.hub.LocalAddr() }
func (m *Mux) IsClosed() bool      { return m.closed.Load() || m.hub.closed.Load() }

// Done is closed when this peer's transport becomes unavailable.
func (m *Mux) Done() <-chan struct{} { return m.done }

// OnClose calls f once the mux or its hub closes, immediately if already closed
// f must not close the mux or its hub while the close callback is running
func (m *Mux) OnClose(f func()) {
	m.onCloseMu.Lock()
	select {
	case <-m.done:
		m.onCloseMu.Unlock()
		f()
	default:
		m.onClose = append(m.onClose, f)
		m.onCloseMu.Unlock()
	}
}

// RegisterIKE routes packets whose marked IKE header has spi as SPIi to m.
func (m *Mux) RegisterIKE(spi uint64) error {
	if spi == 0 {
		// RFC 7296 section 3.1 on the initiator's SPI: "This value MUST NOT be
		// zero." Claiming it here would route every datagram carrying one to
		// this mux, which is the same reason RegisterESP refuses it.
		return fmt.Errorf("transport: IKE SPI must be nonzero")
	}
	m.hub.mu.Lock()
	defer m.hub.mu.Unlock()
	if m.closed.Load() || m.hub.closed.Load() {
		return ErrClosed
	}
	tables := m.hub.tables.Load()
	owner := tables.ike[spi]
	if owner == m {
		return nil
	}
	if owner != nil {
		return fmt.Errorf("transport: IKE SPI %016x already registered", spi)
	}
	next := *tables
	next.ike = maps.Clone(tables.ike)
	next.ike[spi] = m
	m.hub.tables.Store(&next)
	return nil
}

// UnregisterIKE stops routing IKE packets for spi to m.
func (m *Mux) UnregisterIKE(spi uint64) {
	m.hub.mu.Lock()
	defer m.hub.mu.Unlock()
	tables := m.hub.tables.Load()
	if tables.ike[spi] != m {
		return
	}
	next := *tables
	next.ike = maps.Clone(tables.ike)
	delete(next.ike, spi)
	m.hub.tables.Store(&next)
}

// RegisterESP routes bare ESP packets whose inbound SPI is spi to m.
func (m *Mux) RegisterESP(spi uint32) error {
	if spi == 0 {
		return fmt.Errorf("transport: ESP SPI must be nonzero")
	}
	m.hub.mu.Lock()
	defer m.hub.mu.Unlock()
	if m.closed.Load() || m.hub.closed.Load() {
		return ErrClosed
	}
	tables := m.hub.tables.Load()
	owner := tables.esp[spi]
	if owner == m {
		return nil
	}
	if _, held := m.hub.unconfirmed[spi]; held {
		return fmt.Errorf("transport: ESP SPI %08x awaits key removal", spi)
	}
	if owner != nil {
		return fmt.Errorf("transport: ESP SPI %08x already registered", spi)
	}
	next := *tables
	next.esp = maps.Clone(tables.esp)
	next.esp[spi] = m
	m.hub.tables.Store(&next)
	if !m.counted {
		m.counted = true
		m.hub.receiving.Add(1)
	}
	return nil
}

// UnregisterESP stops routing ESP packets for spi to m.
// the hub keeps spi for invalidSPIInterval and hands none of the ESP that still arrives on it to InvalidSPI, since the peer sends on it until it has read the Delete
func (m *Mux) UnregisterESP(spi uint32) {
	m.hub.mu.Lock()
	defer m.hub.mu.Unlock()
	tables := m.hub.tables.Load()
	if tables.esp[spi] != m {
		if m.hub.unconfirmed[spi] == m.serial {
			delete(m.hub.unconfirmed, spi)
		}
		return
	}
	next := *tables
	next.esp = maps.Clone(tables.esp)
	delete(next.esp, spi)
	m.hub.tables.Store(&next)
	now := int64(time.Since(m.hub.started))
	m.hub.forgetRetired(now)
	m.hub.retired[spi] = now
}

// ReleaseESP confirms the keys of every ESP SPI m holds at its close removed, as UnregisterESP confirms one, so another mux may register them
// a Close still on its way when it runs reserves none of them, and on a mux not yet closed it releases nothing, since keys under its SPIs may still be reachable
func (m *Mux) ReleaseESP() {
	m.hub.mu.Lock()
	defer m.hub.mu.Unlock()
	// Close marks m closed before it takes hub.mu, so a Close on its way is seen here
	if !m.closed.Load() {
		return
	}
	m.released = true
	maps.DeleteFunc(m.hub.unconfirmed, func(_ uint32, serial uint64) bool { return serial == m.serial })
}

// InvalidSPI carries an SPI that ESP from m's destination named and no mux of the hub holds, for the session to tell its peer of
// it holds one at a time and drops what arrives while it is full, and the hub hands it at most one an interval
func (m *Mux) InvalidSPI() <-chan uint32 { return m.invalidSPI }

// KnowsSPI reports whether a mux of m's hub holds spi or let go of it within invalidSPIInterval
// an SPI InvalidSPI carried is known by the time the session reads it where a mux took it between the hub's look and that read
func (m *Mux) KnowsSPI(spi uint32) bool {
	m.hub.mu.Lock()
	defer m.hub.mu.Unlock()
	return m.hub.knows(spi, int64(time.Since(m.hub.started)))
}

// SendIKE writes one IKE message to this mux's endpoint, which a closed mux refuses as it refuses every send
func (m *Mux) SendIKE(b []byte) error {
	select {
	case <-m.done:
		return m.doneError()
	default:
	}
	out := make([]byte, nonESPMarkerLen+len(b))
	copy(out[nonESPMarkerLen:], b)
	return m.send([][]byte{out}, m.Endpoint())
}

// SamePeer reports whether a and b name one address, port and zone of a peer, whatever address and interface of this host each arrived at
func SamePeer(a, b Endpoint) bool {
	return destination(a.AddrPort()) == destination(b.AddrPort()) && a.zone() == b.zone()
}

// EndpointFor is endpoint as this mux sends to it
// a mux NewMux made takes the address and port alone and leaves the source to the kernel
// so a session this node dialed sends from whatever address this host holds now
// one whose endpoint keeps its source keeps it toward every address of the peer, and stays at its endpoint for one of the other family
func (m *Mux) EndpointFor(endpoint Endpoint) Endpoint {
	if m.dialed {
		return endpoint.withoutSource()
	}
	if p, kept := m.keeps(); kept {
		held, err := m.hub.heldTo(p, endpoint)
		if err != nil {
			return m.Endpoint()
		}
		return held
	}
	return endpoint
}

// AdoptEndpoint moves this mux to endpoint, as EndpointFor gives it, unless the two are the same destination, and reports whether it moved
// IKE calls it with an address the peer answered a check at, and with the source of a fresh message that came from the peer's address and reached another of this host's
func (m *Mux) AdoptEndpoint(endpoint Endpoint) bool {
	endpoint = m.EndpointFor(endpoint)
	m.endpointMu.Lock()
	defer m.endpointMu.Unlock()
	// the current endpoint keeps what its sends learned about the path
	if m.endpoint.sameDestination(endpoint) {
		return false
	}
	m.endpoint = endpoint
	return true
}

// Endpoint is the destination this mux currently sends to, which a NAT may
// have moved since the session opened.
func (m *Mux) Endpoint() Endpoint {
	m.endpointMu.RLock()
	defer m.endpointMu.RUnlock()
	return m.endpoint
}

// SendIKETo writes one IKE message to endpoint, which a closed mux refuses as it refuses every send
// a mux that keeps its source answers from the address of this host the endpoint's message reached or not at all, as RFC 7296 section 2.11 has it for every answer
func (m *Mux) SendIKETo(b []byte, endpoint Endpoint) error {
	select {
	case <-m.done:
		return m.doneError()
	default:
	}
	if _, kept := m.keeps(); kept {
		held, err := m.hub.answerFrom(endpoint)
		if err != nil {
			return err
		}
		endpoint = held
	}
	out := make([]byte, nonESPMarkerLen+len(b))
	copy(out[nonESPMarkerLen:], b)
	return m.hub.bind.Send([][]byte{out}, endpoint)
}

// SendESPBatch writes to the socket connected to the peer where the pair has
// one, and to the shared UDP bind what that socket did not send or all of it.
// Both read each packet from where it lies and pack none of them, so callers
// leave the packets unchanged for the duration of the send.
//
// A bare PathMTUError refused only the datagrams past the path, so the sends
// after one still go. The batch then answers the bare report of the narrowest
// path, which holds for every send of it, and any other error stops the batch
// and is answered wrapped, after the report where one came first.
// SendFailure reports how many leading datagrams reached the transport before Err, zero included
// later datagrams were not confirmed sent, unlike a bare PathMTUError
// an error that is EMSGSIZE refused the first datagram behind those, and the batch's first where no SendFailure wraps it
type SendFailure struct {
	Sent int
	Err  error
}

func (e *SendFailure) Error() string { return e.Err.Error() }
func (e *SendFailure) Unwrap() error { return e.Err }

// JoinBuffers says whether ESP sent from now on joins datagrams that lie in buffers of their own, as it does until told not to
// those next to each other in memory share messages either way
// it holds for the endpoint the mux sends to now, so a sender says it ahead of each batch
// a batch sent after the mux moved in between joins, and the next one's call sets the new endpoint
func (m *Mux) JoinBuffers(on bool) {
	if endpoint, ok := m.Endpoint().(interface{ joinBuffers(on bool) }); ok {
		endpoint.joinBuffers(on)
	}
}

func (m *Mux) SendESPBatch(bufs [][]byte) error {
	if len(bufs) == 0 {
		return nil
	}
	select {
	case <-m.done:
		return m.doneError()
	default:
	}

	endpoint := m.Endpoint()
	var report *PathMTUError
	sent, prefix := 0, true
	for len(bufs) != 0 {
		n := min(len(bufs), espSendBatch)
		err := m.send(bufs[:n], endpoint)
		bufs = bufs[n:]
		if err == nil {
			if prefix {
				sent += n
			}
			continue
		}
		if next, ok := err.(*PathMTUError); ok {
			if report == nil || next.MTU < report.MTU {
				report = next
			}
			prefix = false
			continue
		}
		if prefix {
			if partial, ok := errors.AsType[*SendFailure](err); ok {
				sent += partial.Sent
			}
		}
		if report != nil && errors.Is(err, syscall.EMSGSIZE) {
			// the sends from the report on may have carried the datagram behind the sent ones, so this refusal names no size of it
			err = errors.New(err.Error())
		}
		switch {
		case m.IsClosed():
			err = fmt.Errorf("transport: send ESP batch: %w: %w", ErrClosed, err)
		case report != nil:
			err = fmt.Errorf("transport: send ESP batch: %w, then %w", report, err)
		default:
			err = fmt.Errorf("transport: send ESP batch: %w", err)
		}
		// past a report the count is told even where it is zero, since err may hold one of a later send, which a reader would take for the batch's
		if sent != 0 || report != nil {
			return &SendFailure{Sent: sent, Err: err}
		}
		return err
	}
	if report != nil {
		return report
	}
	return nil
}

// send writes bufs to endpoint, on its pair's socket once the pair has one
// what that socket did not send leaves the shared socket under every rule a send there follows
// and a socket that no longer carries the pair is dropped
func (m *Mux) send(bufs [][]byte, endpoint Endpoint) error {
	sent := 0
	if p := m.pairFor(endpoint); p != nil {
		n := 0
		for _, b := range bufs {
			n += len(b)
		}
		m.hub.carry(p, n)
		if socket := p.socket.Load(); socket != nil {
			kept := false
			var err error
			sent, kept, err = (*socket).transmit(bufs, endpoint)
			if err == nil {
				return nil
			}
			if !kept {
				m.hub.dropPair(p, socket, err)
			}
			bufs = bufs[sent:]
		}
	}
	err := m.hub.bind.Send(bufs, endpoint)
	if err != nil && sent != 0 {
		if _, bare := err.(*PathMTUError); bare {
			return err
		}
		if partial, ok := errors.AsType[*SendFailure](err); ok {
			sent += partial.Sent
		}
		return &SendFailure{Sent: sent, Err: err}
	}
	return err
}

// IKE is the channel this peer's IKE messages arrive on, so a control loop can
// select over it together with its own work instead of waking on a timer to
// check both. It is the same queue RecvIKEFromUntil drains, so only one reader
// may use either at a time: the handshake uses RecvIKEFromUntil and hands over
// to the control loop once the SA is established.
func (m *Mux) IKE() <-chan Datagram { return m.ikeCh }

// Err is why this mux is done, for a caller that selected on Done itself.
func (m *Mux) Err() error { return m.doneError() }
func (m *Mux) RecvIKEFromUntil(deadline time.Time) ([]byte, Endpoint, error) {
	select {
	case d := <-m.ikeCh:
		return d.Raw, d.Endpoint, nil
	case <-m.done:
		return nil, nil, m.doneError()
	case <-time.After(time.Until(deadline)):
		return nil, nil, errTimeout
	}
}

// RecvESPBatchConcurrent returns one complete socket-demultiplexed batch,
// which holds its receive-order ticket and the outer ECN field of each of its
// packets. It is safe for multiple data-plane workers to call concurrently,
// since the transport channel distributes batches, while the ticket lets their
// independently decrypted results be emitted in original order. The caller
// releases the batch once nothing reads its packets any more, and until then
// it counts against this mux's receive storage. A mux that is done hands out
// no batch, since its end draws what the queue still holds and a batch handed
// out behind one of those would wait for a ticket that never comes.
func (m *Mux) RecvESPBatchConcurrent() (*Received, error) {
	select {
	case batch := <-m.espCh:
		// a select takes either case where both are ready, and the end of the mux closes done ahead of its first draw
		select {
		case <-m.done:
			batch.Release()
			return nil, m.doneError()
		default:
			return batch, nil
		}
	case <-m.done:
		return nil, m.doneError()
	}
}

var errTimeout = fmt.Errorf("transport: receive timeout")

// ErrClosed answers a receive or a send on a mux that its own Close or its hub's Close closed, an ESP send the mux closed under, and an SPI registration on any closed mux
// a closed mux refuses every send, IKE included, so a send a session makes on purpose once its mux closed, such as the last copy of a Delete its peer never answered, goes through Hub.SendIKETo
var ErrClosed = errors.New("transport: closed")

func (m *Mux) closeDone(err error) {
	m.doneOnce.Do(func() {
		m.doneErr.Store(err)
		m.onCloseMu.Lock()
		close(m.done)
		callbacks := m.onClose
		m.onClose = nil
		m.onCloseMu.Unlock()
		for _, callback := range callbacks {
			callback()
		}
	})
}

func (m *Mux) doneError() error {
	err, _ := m.doneErr.Load().(error)
	return err
}

// Close unregisters this peer. It does not close the shared hub.
// the hub keeps each ESP SPI m held as UnregisterESP keeps one, since the peer sends on it until it learns the session ended
func (m *Mux) Close() error {
	if m.closed.Swap(true) {
		return nil
	}
	m.hub.mu.Lock()
	tables := m.hub.tables.Load()
	next := *tables
	next.ike = maps.Clone(tables.ike)
	maps.DeleteFunc(next.ike, func(_ uint64, owner *Mux) bool { return owner == m })
	next.esp = maps.Clone(tables.esp)
	now := int64(time.Since(m.hub.started))
	m.hub.forgetRetired(now)
	for spi, owner := range tables.esp {
		if owner == m {
			delete(next.esp, spi)
			m.hub.retired[spi] = now
			if m.released {
				continue
			}
			if m.hub.unconfirmed == nil {
				m.hub.unconfirmed = make(map[uint32]uint64)
			}
			m.hub.unconfirmed[spi] = m.serial
		}
	}
	m.hub.tables.Store(&next)
	// a mux the hub's failure already let go of was counted out with every other
	if _, held := m.hub.muxes[m]; held && m.counted {
		m.hub.receiving.Add(-1)
	}
	delete(m.hub.muxes, m)
	m.hub.mu.Unlock()
	m.leavePair()
	m.closeDone(ErrClosed)
	m.releaseQueued()
	// a refused last release must retain a retry owner even after this mux
	// is gone, until the hub's close ends the retry
	if err := m.Fragment(false); err != nil {
		slog.Warn("transport could not stop fragmenting sends for a closed mux", "endpoint", m.Endpoint().String(), "err", err)
		go m.retryFragment()
	}
	if m.ownHub {
		return m.hub.Close()
	}
	return nil
}

func (m *Mux) retryFragment() {
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-m.hub.done:
			return
		case <-ticker.C:
			if err := m.Fragment(false); err == nil {
				return
			}
		}
	}
}
