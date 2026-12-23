// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package control

import "time"

// DefaultSocket is where the daemon listens and the client looks
// darwin has /var/run alone and linux resolves it to /run, so one path serves both
const DefaultSocket = "/var/run/ranet3/control.sock"

const PathDebugNAT = PathDebug + "nat"

// natCompared exceeds the interval between two questions of a session, which can hold back one call's question
const natCompared = time.Minute

const (
	// socketMode lets the daemon's group use the socket as well as its owner
	// so an operator in the group needs no root, and the unit names that group
	socketMode = 0o660
	// dirMode lets that group reach the socket through its directory
	dirMode = 0o750
	// bindPattern names the directory beside the socket that Listen binds it in first
	bindPattern = ".control-*"
	// bindPathExtra is how much longer than its path the socket's first path is at most
	// a slash and the pattern, whose star os.MkdirTemp replaces with at most the 10 digits of a uint32
	bindPathExtra = len("/"+bindPattern) - len("*") + 10
	// MaxRequest is the largest write body the daemon takes, in bytes
	// Client.Raw sends a longer body for the daemon to refuse, and a caller that refuses one first holds its body to this
	// a request is a few short fields, so a client near this has lost track of what it sends
	MaxRequest = 64 << 10
	// maxAnswer is the largest answer the client reads, in bytes, so a daemon cannot make it allocate without bound
	maxAnswer = 64 << 20
	// maxConnections is how many connections the daemon holds open at once
	// a diagnostic makes one request and exits, and each connection costs a goroutine and a descriptor
	maxConnections = 32
	// requestTimeout bounds reading a request, its headers and its body together, which a local client sends at once
	requestTimeout = 5 * time.Second
	// writeTimeout bounds a request from the end of its headers to the end of its answer, a stream excepted
	// its deadline is fixed when the headers are read, so the wait for the body, the verb's run and the answer's write all
	// count against it
	writeTimeout = 30 * time.Second
	// idleTimeout closes a connection that finished a request and went quiet, which nothing else bounds
	idleTimeout = 30 * time.Second
	// ReadTimeout bounds a client read, a stream excepted.
	ReadTimeout = 10 * time.Second
	// VerbTimeout allows for the headers before the daemon's write deadline starts and delivery after it writes.
	VerbTimeout = requestTimeout + writeTimeout + time.Second
	// RekeyWait lets a slow rekey finish in the background instead of holding the answer for every retransmission.
	RekeyWait = 5 * time.Second
	// ExitWait is how long a command that changes the exit may take from when it is asked.
	ExitWait = 5 * time.Second
	// PassWait bounds the wait for the first pass before dialing. A command's
	// pass waits share one budget from the time of the request, including
	// restoration. PassWait must stay below writeTimeout.
	PassWait = 10 * time.Second
	// maxStreams is how many streams a daemon holds open at once, leaving the rest of maxConnections to the reads
	maxStreams = 4
	// streamBudget is how long one stream write may wait on its reader before the stream is dropped
	// long enough for a reader on a loaded host
	streamBudget = 5 * time.Second
	// streamHeartbeat is how often a quiet stream writes, so a reader can tell a quiet daemon from a dead one
	streamHeartbeat = 15 * time.Second
	// streamTick is how often a stream reports what its feed refused since it last did, as a trace's stream.dropped note
	streamTick = time.Second
	// streamBatch is how many events or trace records one drain of a live stream takes at most before it flushes, beside the
	// notes it adds, which bounds the time between flushes
	streamBatch = 64
	// maxLine is the longest stream line a client reads, in bytes, far past any event and short of a runaway
	maxLine = 1 << 20
	// maxEventKinds is how many kinds one events query may name, more than a selection a person spells needs
	// past it a query asks the daemon for work and memory nobody bounds
	maxEventKinds = 16
	// maxEventAttrs is how many attributes one events query may name, more than a wait a person spells needs
	// past it a query costs the daemon a parse and a match nobody bounds when it subscribes
	// the match's work at an emit is bounded by the event's own attributes, since it stops at the first named one the event lacks
	maxEventAttrs = 16
	// maxTracePrefixes is how many prefixes a trace query may name for its sources, and as many for its destinations
	// the filter tests each against every packet the trace sees, so the bound is on the emitters' work
	maxTracePrefixes = 16
)

// how durations and columns are written for a person to read
const (
	// statusNeighborNotes bounds the paths printed under the status summary
	statusNeighborNotes = 5
	// tablePadding is the spaces between two aligned columns, more than the single space inside a header such as Invalid SPI
	tablePadding = 2
	// shortRoundUnderSecond is the compact form's precision under a second, which a round trip across a LAN is told apart by
	shortRoundUnderSecond = 100 * time.Microsecond
	// shortRoundUnderMinute is its precision under a minute, which a session's idle time is read at
	shortRoundUnderMinute = 100 * time.Millisecond
	// shortRoundUnderHour is its precision under an hour, where a tenth of a second beside the minutes tells nothing
	shortRoundUnderHour = time.Second
	// shortRoundFromHour is its precision from an hour on, where the seconds of an uptime or of a session's age tell nothing
	shortRoundFromHour = time.Minute
)

// a trace's bounds, which the daemon's tracer holds to as well
const (
	// TraceRateMin and TraceRateMax bound the records one trace takes a second, and TraceRateDefault is a trace's where it names none
	TraceRateMin     = 1
	TraceRateMax     = 10000
	TraceRateDefault = 1000
	// TracePayloadMax is the most of its packet a record carries, the largest IPv4 packet and the largest IPv6 one but a jumbogram
	TracePayloadMax = 65535
)

const (
	// ReloadPending means the daemon has not yet recorded a result for the requested cap.table.
	ReloadPending = "pending"
	// ReloadRestoring means the daemon refused the reload but has not yet
	// recorded the result of restoring the previous cap.table.
	ReloadRestoring = "restoring"
	// ReloadApplied is a reload the daemon applied once the reconciler had taken its cap.table
	ReloadApplied = "applied"
	// ReloadRefused records the final refusal even if restoration failed.
	ReloadRefused = "refused"
)

// the kinds of an ExitChoice
const (
	// ExitKindOff is a node whose file writes no cap.exit
	ExitKindOff = "off"
	// ExitKindNone is no exit, by exit clear or for want of a default. The node then routes as without cap.exit
	ExitKindNone = "none"
	// ExitKindAuto is the exit the mesh selects
	ExitKindAuto = "auto"
	// ExitKindPath is an entry of cap.exit paths
	ExitKindPath = "path"
	// ExitKindList is the segments exit use --sids gave
	ExitKindList = "list"
	// ExitKindUnknown is a saved choice the node cannot read
	ExitKindUnknown = "unknown"
)

const (
	// ExitByChoice and ExitByDefault say whether the saved choice or cap.exit default names the requested exit
	ExitByChoice  = "choice"
	ExitByDefault = "default"
	// ExitStoppedDown and ExitStoppedDisabled say why no pass of the reconciler takes the requested exit
	ExitStoppedDown     = "down"
	ExitStoppedDisabled = "disabled"
	// ExitApplied is an exit change whose exit and kill switch the reconciler has verified
	ExitApplied = "applied"
	// ExitSaved is one that a node off the mesh or with its reconciler disabled takes once it runs again
	ExitSaved = "saved"
	// ExitWaits is one that the reconciler had not verified when the command's wait ended
	ExitWaits = "pending"
	// ExitReplaced is one whose choice a later command or reload replaced, ended or holds
	ExitReplaced = "replaced"
)

// where the host's internet traffic goes
const (
	ExitTrafficExit    = "exit"
	ExitTrafficRefused = "refused"
	ExitTrafficUplink  = "uplink"
)

// The kill switch that stands, with nothing or with an exit to pass, the one
// that is asked for and does not stand, and the one that is gone, as
// [ExitStatus.Switch] names them
const (
	switchHolding    = "holding"
	switchPassing    = "passing"
	switchNotHolding = "not holding"
	switchDeleted    = "deleted"
)

// The words of [ExitLeads] for a family whose traffic gets to the tun, and for one whose rules the pass could not read
const (
	leadTUN    = "into the tun"
	leadUnread = "rules not read"
)
