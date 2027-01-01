// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

// Package kernel mirrors the mesh forwarding table into the host's routing
// table. It is a one-way reconciler: internal/netstack keeps owning the
// forwarding decision and this package only teaches the kernel which packets
// to hand to the TUN, so every route it installs points at the device, but
// for the holds and throw routes on linux, which name no device of the
// mesh's, an IPv6 one dumping lo, and the peer in a snapshot entry never
// selects a kernel next hop.
//
// # Ownership
//
// On linux, every route this package installs lives in the table cap.table
// names and carries its rt_proto, and each points out of the mesh device but
// for the holds and throw routes, which name no device of the mesh's, an IPv6
// one dumping lo. Those together are the ownership marker. darwin has neither
// tables nor rt_proto, so ownership there is the interface and the shape of
// the route. See platform_darwin.go. The reconciler reads back only routes
// matching that marker, deletes only routes it read back that way, and stamps
// rtm_protocol on every RTM_DELROUTE so the kernel itself refuses to remove a
// route belonging to another protocol. The policy rules it writes are the ones
// it derives, each carrying the same rt_proto as FRA_PROTOCOL, and it reads
// back and deletes only those. It never touches another table, a route written
// by another protocol, a route out of another device, a policy rule of another
// protocol, a neighbor entry, or anything at all in the main table. Routes a
// previous instance of this process left behind carry the same marker and are
// therefore adopted, then withdrawn on the first pass if the mesh no longer
// wants them.
//
// Installation asks for the route exclusively, so a key another writer already
// holds in that table is left alone and reported once rather than taken
// over. A replace compares neither rtm_protocol nor the route type, so it
// would take the route another writer holds at that key, and the reconciler
// makes one for its own route from ::/128 alone (replaceRoute). Give it a
// table no other daemon writes all the same, or the routes it declines to
// fight over are routes the mesh wanted.
//
// Addresses are narrower still. Only an address this reconciler added itself,
// in this process lifetime, is ever removed again, while an address that was
// already on the link belongs to whoever put it there.
//
// # Failure
//
// Every step reports its netlink errors rather than swallowing them, and a
// failed pass is retried with capped exponential backoff. Ordinary steps are
// independent after sourced protection is installed. A sourced failure disarms
// positive admission and still repairs the independent fallback switch. Every
// apply is idempotent and recomputes the difference against a fresh kernel dump.
package kernel

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/sadr"
	"ranet3.com/pkgs/ranet3/schema"
)

const (
	// reservedTable and lastByteTable bracket the rtnetlink table numbers the
	// kernel keeps for itself: 253 default, 254 main, 255 local. Named here
	// rather than taken from unix.RT_TABLE_DEFAULT because this file builds on
	// darwin too.
	reservedTable = 253
	lastByteTable = 255
	// protocolStatic is RTPROT_STATIC, which systemd-networkd stamps on every
	// route and rule it installs. It is the highest protocol number this
	// reconciler must not claim, and it is named here for the same reason the
	// tables above are.
	protocolStatic = 4
	// defaultIPv6Metric is IP6_RT_PRIO_USER, what the kernel stamps on an
	// IPv6 route that arrives without RTA_PRIORITY. The reconciler sends it
	// explicitly instead, so a dump reports back exactly what it installed.
	defaultIPv6Metric = 1024
)

// ErrUnsupported is a platform's refusal of what it does not implement, New and
// WatchNetwork everywhere but linux and darwin, DumpRules and RouteGetBatch
// everywhere but linux, the route lookups RouteGet does not make, and
// ReadFallback where no switch can be, a linux kernel without nf_tables included
var ErrUnsupported = errors.New("kernel: unsupported on this platform")

// ErrMeshFailed is the cause a daemon cancels Run's context with once the
// mesh's tun is gone or the node stopped itself, for which withdraw can leave
// the kill switch
var ErrMeshFailed = errors.New("kernel: the mesh failed")

// ErrStartRefused is the cause a daemon cancels Run's context with once the
// reconciler's first pass refused the start, for which withdraw can leave the
// kill switch
var ErrStartRefused = errors.New("kernel: the start was refused")

// StopLeaves reports whether a stop for cause leaves the next start what it can
// take over, the reconciler's kill switch where that is asked for and the
// antispoof filter's chains, and words the failure for the warnings of both
func StopLeaves(cause error) (failure string, leaves bool) {
	switch {
	case errors.Is(cause, ErrMeshFailed):
		return "the mesh failed", true
	case errors.Is(cause, ErrStartRefused):
		return "the start was refused", true
	}
	return "", false
}

// errRouteSkipped distinguishes a route that was deliberately not installed
// from one that was, and from a transient failure. It covers a route the
// platform cannot represent and a key another writer already holds. The
// reconciler neither counts it as added nor retries with backoff: counting it
// would report the opposite of what the kernel holds, and backing off would
// stand down over something no retry can fix. The install is still attempted
// on the next pass, because the route stays in the diff until it is there.
// Retried with backoff are a route the exit in force needs (exitNeeds), since a
// change of exit waits for it, a member of the cover, and a route skipped for
// what the tun holds while the listings of the pass do not bear that out.
var errRouteSkipped = errors.New("kernel: route was not installed")

type routeOmission uint8

const (
	omitBare routeOmission = iota + 1
	omitNonlocal
	omitEquivalent
	omitConflict
)

func (routeOmission) Error() string { return errRouteSkipped.Error() }
func (routeOmission) Unwrap() error { return errRouteSkipped }

type routeInput struct {
	bare    []Family
	listed  bool
	pending string
}

// Table holds the settings from cap.table, whose presence enables the
// reconciler. The client supplies the effective exit separately with WithExit.
type Table struct {
	// ID is the routing table the reconciler owns. Zero uses DefaultTable.
	ID schema.TableID `yaml:"id,omitempty" json:"id,omitempty" toml:"id,omitempty"`
	// Proto is the rt_proto stamped on every installed route, and the marker
	// separating this reconciler's routes from everyone else's. Zero uses
	// DefaultProtocol.
	Proto uint8 `yaml:"proto,omitempty" json:"proto,omitempty" toml:"proto,omitempty"`
	// Addresses are assigned to the device when absent and removed again at
	// shutdown or when a reload stops assigning them. Only addresses the
	// reconciler added itself are ever removed.
	Addresses []schema.Prefix `yaml:"addresses,omitempty" json:"addresses,omitempty" toml:"addresses,omitempty"`
	// Localize assigns every prefix cap.route announces as well, which
	// is the locally originated address an operator otherwise configures by
	// hand. A default is announced and never assigned, so it is skipped.
	Localize bool `yaml:"localize,omitempty" json:"localize,omitempty" toml:"localize,omitempty"`
	// Reconcile is the periodic sweep correcting drift nothing announced.
	// Zero uses DefaultReconcileInterval, and any other value under
	// schema.MinPassInterval is refused.
	Reconcile schema.Duration `yaml:"reconcile,omitempty" json:"reconcile,omitempty" toml:"reconcile,omitempty"`
	// Grace is how long a route that would carry this machine's own
	// traffic, an announced default above all, stays installed after the last
	// live session went away. Such a route is never installed before one has
	// been live and comes back on the next one. Zero uses DefaultGrace.
	Grace schema.Duration `yaml:"grace,omitempty" json:"grace,omitempty" toml:"grace,omitempty"`
	// Sourced names the IPv6 destinations with a separate table id
	Sourced *Sourced `yaml:"sourced,omitempty" json:"sourced,omitempty" toml:"sourced,omitempty"`

	mode *ExitMode
	path exitPath
	// decline keeps learned defaults out for a held exit.
	decline bool
	// change identifies the client's request even when the exit stays the same.
	// Zero means the table is unstamped.
	change uint64
	// ownAnnounced is the accepted file's unsourced own announcements, less
	// unroutable and egress-advertised prefixes, for sourced admission.
	ownAnnounced []netip.Prefix
}

type exitPath struct {
	source netip.Addr
	sids   []netip.Addr
}

// WithExit returns a copy of t with the client's complete exit selection.
// The client validates the SIDs in packet order and supplies an outer source
// only for a nonempty path. Policy lists must reach Validate as written.
func (t Table) WithExit(mode *ExitMode, source netip.Addr, sids []netip.Addr, decline bool, change uint64) Table {
	if mode != nil {
		m := *mode
		m.Forward = slices.Clone(m.Forward)
		m.Inbound = slices.Clone(m.Inbound)
		m.LAN = slices.Clone(m.LAN)
		mode = &m
	}
	t.mode = mode
	t.path = exitPath{source: source, sids: slices.Clone(sids)}
	t.decline = decline
	t.change = change
	return t
}

// FirstForReload returns an unstamped table with the last requested exit
// when the reload removes cap.exit or stops requesting the kill switch.
func (t Table) FirstForReload(requested Table, removed bool) (first Table, delayed bool) {
	if removed || requested.writesFallback() && !t.writesFallback() {
		return t.WithExit(requested.mode, requested.path.source, requested.path.sids, requested.decline, 0), true
	}
	return t, false
}

// WithMode returns a copy of t with the given mode and the rest of the exit selection cleared.
func (t Table) WithMode(m *ExitMode) Table {
	return t.WithExit(m, netip.Addr{}, nil, false, 0)
}

// Mode returns the read-only exit policy, nil for off and none.
func (t Table) Mode() *ExitMode { return t.mode }

// WithExitChange stamps a copy of t while sharing the immutable selection.
func (t Table) WithExitChange(change uint64) Table {
	t.change = change
	return t
}

// ExitChange identifies the client's request. Zero means unstamped.
// A stamped table can reach the reconciler without being applied.
func (t Table) ExitChange() uint64 { return t.change }

// writesFallback is whether t's mode writes the kill switch
func (t Table) writesFallback() bool { return t.mode != nil && t.mode.Refuses() }

// Runtime holds what the reconciler reads from outside cap.table: the device
// the mesh actually got and the addresses this node's transport has to keep
// reaching, which only a running node knows, and what other capabilities
// write, the prefixes cap.route announces among them, and the overlay.
type Runtime struct {
	// Interface is the TUN device every installed route points at, named as
	// the kernel named it (netstack.Mesh.Name, not the requested name).
	Interface string
	// OwnsDevice says this process created Interface and holds it open, a
	// utun darwin's control made anew (netstack.Mesh.Created), which goes away
	// with every address on it when the process closes it and which no other
	// writer has a reason to configure. darwin claims an IPv6 address it
	// assigned there on a listing right before the ioctl, since no kernel event
	// proves an IPv6 entry new, and on any other device leaves every IPv6
	// address it assigned unclaimed, so it never removes one. linux proves its
	// own entries and reads this never.
	OwnsDevice bool
	// Underlay names the addresses this node's own transport has to keep
	// reaching, the trust document's literal endpoints and each running
	// dialer's last resolved address. A pass beside a Selection asks once,
	// with Sends, and cuts each address out of the routes a datagram to it
	// would not reach past, and EndpointsChanged wakes one where either may
	// answer otherwise. linux opens no selection and keeps the underlay out
	// with a socket mark instead.
	Underlay func() []netip.Addr
	// Announced carries the prefixes cap.route announces, which
	// Table.Localize puts on the device beside the addresses written
	// here, and one schema.CapturesTheMachine counts makes this node an exit.
	// SetTable replaces it on a reload.
	Announced []netip.Prefix
	// Overlay is the overlay, nil where it is not written, which
	// schema.CapturesTheMachine reads to tell a route that counts as a default
	// from a subnet. SetTable replaces it on a reload.
	Overlay []schema.Prefix
	// Classes is cap.egress translate, nil without cap.egress, which a pass
	// reads to warn of an address on the tun it does not own whose network
	// meets ConnectedNoneClass. A reload never changes it, since it refuses every
	// change of cap.egress.
	Classes []egress.Class
	// Advertised is the prefixes cap.egress advertises for the LANs behind
	// this node, masked, which the speaker originates beside cap.route's while
	// cap.egress stands behind them, and which are no prefixes of this node's
	// own. A reload never changes it, since it refuses every change of
	// cap.egress.
	Advertised []netip.Prefix
	// EgressSegment says cap.segment holds an egress segment, which makes this
	// node an exit. A reload never changes it, since it refuses adding the
	// first egress segment and removing the last.
	EgressSegment bool
	// LocalSID reports whether the dataplane currently serves this node's SID.
	// Nil means no local SID is served.
	LocalSID func(netip.Addr) bool
	// Sessions reports how many of this node's mesh sessions have recently
	// proved their peer is there. Until one has, and once none has for
	// Table.Grace, no route that would carry this machine's own
	// traffic is installed: see captureLiveness, which is the whole of why.
	// Nil installs every route the mesh announces as soon as it announces it,
	// which is right for a reconciler in mode off driven by something that
	// has no sessions, and New and SetTable refuse cap.exit with it. It is
	// here rather than in the capability because no operator writes it down.
	Sessions func() int
	// LocalPorts reads the range of ports the host gives its new flows, which
	// tells an exit's own from what its services answer (ownFlowRules). A pass
	// asks it on a node that is an exit, under cap.exit or with a captured entry
	// alone, and with nil such a node sends nothing over its path or by the entry.
	LocalPorts func() (Ports, error)
	// Captured reads the captured steer entries, from which alone a pass derives
	// their rules, or their routes where there are no rules, and CaptureChanged
	// wakes the loop once it answers otherwise. An
	// entry is in it only while the tun steers by it, so no rule leads a packet
	// into a tun that does not know the entry. Nil reads none.
	Captured func() Captured
	// Sends reports where the live sessions send their underlay now, each
	// with the source and interface its datagrams carry. Nil reports none
	Sends func() []Send
	// Host is the machine this reconciler reads and writes, nil for the one
	// this process is running on, as a daemon passes. A test hands
	// in a recorded routing table so the path from a configuration file to a
	// route on the wire can be run without a kernel (see Host). Only the darwin
	// backend reads it.
	Host Host
	// Events records every pass that changed the kernel, skipped a route it had not skipped before, followed a reload or failed
	// nil records nothing
	Events *events.Bus
	// Network reads the host's network outside the mesh as the network watch last read it, which a pass in exit mode derives its rules from
	// NetworkChanged wakes the loop for it, and nil reads the zero state
	Network func() NetworkState
	// Resolvers reads the DNS servers systemd-resolved queries through one
	// link each, which a pass under fallback = "none" names where they lie
	// beyond the LAN, and nil reads none
	Resolvers func() ([]LinkResolver, error)
	// Switch is this process's part in the kill switch, which a start whose
	// exit asks for one takes before it makes anything. Its opener closes it
	// behind the reconciler's end. Nil has New open one of the reconciler's own.
	Switch *SwitchOwner
	// Selection is the underlay's selection, which darwin opens and linux and
	// ios do not. A pass reads its last generation once and cuts each endpoint
	// out of the routes a datagram to it would not reach past (see cutHoles),
	// and each generation whose candidate routes changed wakes a pass. Nil cuts
	// and wakes nothing
	Selection UnderlaySelection
}

// UnderlaySelection is the underlay's selection as the reconciler reads it
type UnderlaySelection interface {
	// Changed is signaled once a generation whose candidate routes changed is published, several coalesced into one
	Changed() <-chan struct{}
	// table is the generation published last
	table() hostTable
	// holdOverlay hands it the overlay in force, whose holds the platform writes apart from the tun are ranet3's own and no candidate
	holdOverlay(overlay []schema.Prefix)
}

// Assigned is every address the reconciler puts on the device: the ones
// written in the capability and, when it asks for them, the prefixes
// cap.route announces. It is exported because a segment this node answers for
// must not also be an address it carries, and that check spans two
// capabilities and so is made where the file is read.
//
// A default is announced, never assigned: an exit originates "::/0" from its
// transit prefix, and assigning it would try to put "::/0" on the device on
// every pass and fail on every one. The test is the address rather than the
// prefix length, because a prefix length says nothing about whether an address
// can be assigned. Validate refuses every other zero-length spelling.
func (t Table) Assigned(announced []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	seen := make(map[netip.Prefix]bool)
	add := func(prefix netip.Prefix) {
		if !prefix.IsValid() || prefix.Addr().IsUnspecified() || seen[prefix] {
			return
		}
		seen[prefix] = true
		out = append(out, prefix)
	}
	for _, prefix := range t.Addresses {
		add(prefix.Prefix)
	}
	if t.Localize {
		for _, prefix := range announced {
			add(prefix)
		}
	}
	return out
}

// Validate refuses a capability this reconciler could not honor, naming the
// field as the operator wrote it. It runs where the file is read, so a node
// that has no reconciler on this platform still refuses a table it could not
// have owned.
func (t Table) Validate() error {
	if t.Proto != 0 && t.Proto <= protocolStatic {
		// rtnetlink reserves 0 through 3 for unspec, redirect, kernel and
		// boot, and 4 is the static protocol systemd-networkd stamps on the
		// rules it installs. Claiming any of them makes this reconciler's
		// routes indistinguishable from somebody else's, and since a rule pass
		// deletes every rule carrying this protocol that it does not derive and
		// could have written, claiming 4 deletes every such static rule on the
		// host.
		return fmt.Errorf("kernel: cap.table proto %d is reserved for the kernel and for networkd, use 5 through 255", t.Proto)
	}
	if id := uint32(t.ID); id >= reservedTable && id <= lastByteTable {
		// rtnetlink reserves 253, 254 and 255 for default, main and local, and
		// nothing above 255 at all: the linux backend sends RT_TABLE_UNSPEC
		// plus a 32-bit RTA_TABLE for those, which is how a table id like
		// 51820 reaches the kernel. Nothing else here would refuse a route in
		// main, and an announced default is installed unscoped on linux, so
		// the reconciler would put the whole machine's default out of the tun
		// and take the ESP underlay with it.
		return fmt.Errorf("kernel: cap.table id %d is reserved, use anything else from 1 to %d", id, ^uint32(0))
	}
	for i, prefix := range t.Addresses {
		// An entry left at zero, or an address under a length it cannot
		// carry, has no spelling, so a capability built with one renders to a
		// file nothing loads.
		if !prefix.IsValid() {
			return fmt.Errorf("kernel: cap.table addresses entry %d is not a prefix", i+1)
		}
		// Assigning the unspecified address is not something an interface can
		// do, and Assigned skips it, so taking the entry and dropping it
		// silently is the one outcome that tells the operator nothing.
		if prefix.Addr().IsUnspecified() {
			return fmt.Errorf("kernel: cap.table addresses %s is not an address an interface can carry", prefix)
		}
		// Its own message rather than the announcement's: an entry here is
		// assigned to an interface, never announced, so "write ::/0 if that is
		// what you mean" is advice the check above rejects.
		if prefix.Bits() == 0 {
			return fmt.Errorf("kernel: cap.table addresses %s has no prefix length, and an interface carries an address under one", prefix)
		}
	}
	if t.Reconcile < 0 {
		return fmt.Errorf("kernel: cap.table reconcile %s is not an interval", t.Reconcile)
	}
	if t.Reconcile > 0 && t.Reconcile.Duration() < schema.MinPassInterval {
		return fmt.Errorf("kernel: cap.table reconcile %s is shorter than %s", t.Reconcile, schema.MinPassInterval)
	}
	if t.Grace < 0 {
		return fmt.Errorf("kernel: cap.table grace %s is not an interval", t.Grace)
	}
	if t.Grace > 0 && t.Grace.Duration() < MinGrace {
		return fmt.Errorf("kernel: cap.table grace %s is shorter than %s, which the reconciler cannot honor: the sessions' liveness is sampled once a pass and a pass reads the routing table",
			t.Grace, MinGrace)
	}
	if t.Sourced != nil {
		mesh := t.ID
		if mesh == 0 {
			mesh = DefaultTable
		}
		if err := t.Sourced.validate(mesh); err != nil {
			return err
		}
	}
	if t.mode != nil {
		return t.mode.Validate()
	}
	return nil
}

// RouteSource is the seam onto internal/netstack: one coalesced wake-up per
// batch of changes on a channel of the reconciler's own, and one consistent
// view per reconcile pass. Reconciling from snapshots rather than from an event
// stream lets a missed wake-up, a restart and outside interference all converge
// on the same state. The reconciler calls Resolve for each SID from the
// same outer source the dataplane uses for the selected path.
type RouteSource interface {
	Changes() <-chan struct{}
	Snapshot() []sadr.Route[*netstack.Peer]
	Resolve(src, dst netip.Addr) (*netstack.Peer, netstack.Verdict, netstack.Match)
}

// InstalledSink is told the reconciler's routes the kernel may hold. The
// reconciler tells a route source that implements it, on the reconciler's
// goroutine, after each pass and after each withdrawal that listed the routes.
// A pass tells each route of the reconciler's record of what it installed and
// each add the kernel answered with an error since the last listing, and a
// withdrawal each route whose delete failed.
type InstalledSink interface {
	Installed(routes []Route)
}

// Route is one kernel route the reconciler manages, and simultaneously the
// diff key: the table, the protocol and the next hop are the same for every
// route it installs, so two routes with equal fields are the same route.
type Route struct {
	// Destination is canonical: masked and zoneless.
	Destination netip.Prefix
	// Source is RTA_SRC, invalid for an ordinary route. IPv6 only, because
	// the IPv4 FIB has no source-specific lookup.
	Source netip.Prefix
	// Metric is RTA_PRIORITY as the kernel holds it, never the zero that
	// means "your default" on the way in.
	Metric uint32
	// Scoped is set by the darwin backend on a route the kernel keys by
	// interface scope as well as by destination, so a withdrawal can name the
	// one it read back rather than re-deriving it. An unscoped route and a
	// scoped one to the same destination are different keys, and deleting by
	// destination alone removes whichever the flag happens to select.
	Scoped bool
	// Unreachable holds a prefix rather than carrying it, as
	// RFC 8966 section 3.5.4 requires of a retracted route until it is
	// flushed. Without it the entry leaves the table and a packet for that
	// prefix follows a shorter one instead, which on a node holding a default
	// is straight back out to the neighbor that just retracted it.
	Unreachable bool
	// Throw is RTN_THROW, which ends the lookup in this table with no answer,
	// so the rule walk goes on to the next rule. It is never set with
	// Unreachable.
	Throw bool
	// Cover marks a member of the zero-free cover a zero route goes in as (see
	// coverDefaults). It is scoped only beneath a route of the host's, as row
	// L6, and a dump reads it back only for a member this process installed.
	Cover bool
	// Prefsrc is RTA_PREFSRC, the source the kernel gives a send with none yet
	// that leaves by the route. Only an unsourcedDefault carries one.
	Prefsrc netip.Addr
}

func (r Route) String() string {
	kind := ""
	if r.Unreachable {
		kind = " unreachable"
	}
	if r.Throw {
		kind = " throw"
	}
	if r.Cover {
		kind = " cover"
	}
	if r.Prefsrc.IsValid() {
		kind += " src " + r.Prefsrc.String()
	}
	if r.Source.IsValid() {
		return fmt.Sprintf("%s from %s metric %d%s", r.Destination, r.Source, r.Metric, kind)
	}
	return fmt.Sprintf("%s metric %d%s", r.Destination, r.Metric, kind)
}

// auditor is implemented by a platform that can report other writers in the
// space this reconciler is about to take over. A platform that cannot answer
// does not implement it.
type auditor interface {
	// foreignWriters returns each protocol already writing into the space,
	// labeled for an operator rather than numbered, since the numbering is
	// the platform's own registry.
	foreignWriters() ([]string, error)
}

// ruler is implemented by a platform that has a policy routing engine. linux
// has FIB rules and 2^32 tables. darwin has one FIB and neither. A mobile
// tunnel provider is handed a list of routes to include and exclude and never
// sees a table at all. A platform without one does not implement this, and its
// reconciler writes no rule and leaves out the throw rows only a rule reads,
// and the overlay holds too unless it writes them apart from the tun
// (holdKeyer).
//
// What the rules express is portable even where the mechanism is not: the
// underlay set apart, on linux by a mark the derived rules read, and the
// overlay and this node's own sources sent into the mesh, as routing.md's
// "Where a lookup ends on Linux" gives. darwin installs a source-specific route
// only where its source prefix holds an address of the tun, and that one, and
// every route schema.CapturesTheMachine counts in a family cap.exit does not
// cover, scoped to the tun instead, so an unbound send meets them only where
// its longest unscoped match leaves by the tun.
// See the platform notes in pkgs/raweb3/pages/docs/platforms.md.
type ruler interface {
	// Rules returns only the rules carrying this reconciler's protocol.
	Rules() ([]Rule, error)
	AddRule(Rule) error
	// DelRule treats a rule that is already gone as success.
	DelRule(Rule) error
}

// looker is implemented by a platform that answers route lookups in the
// namespace it writes: linux by RouteGetBatch, darwin by the unbound longest
// match
type looker interface {
	lookups([]RouteRead) ([]BatchAnswer, error)
}

// platform is the kernel surface the reconciler drives. Everything above it is
// portable and syscall-free, so the diff is testable against a
// fake kernel.
type platform interface {
	// Routes returns only the routes carrying the reconciler's protocol, in
	// its table, out of its interface.
	Routes() ([]Route, error)
	// where names the space this platform gives a reconciler to own.
	where(Table) string

	AddRoute(Route) error
	// DelRoute treats a route that is already gone as success.
	DelRoute(Route) error
	// Addrs returns every address on the interface, whoever put it there.
	Addrs() ([]netip.Prefix, error)
	AddAddr(netip.Prefix) error
	DelAddr(netip.Prefix) error
	// Notify carries one coalesced wake-up per batch of kernel notifications
	// touching what the reconciler holds: on linux a route in its table, an
	// address of its tun, a deleted rule of its protocol, or another writer's
	// deletion of the table inet ranet3, a flag set on it or a change to the
	// kill switch's chains and sets, on darwin a route of its interface or of
	// lo0, where its kill switch and overlay holds are.
	Notify() <-chan struct{}
	// retable takes the capability a reload installed, on the id and proto the platform was opened with
	retable(Table)
	Close() error
}

// Rule is one policy rule the reconciler derives, in one family. It is
// compared with ==, so every field is part of the key: the kernel matches a
// delete against the selectors it is given, and two rules differing in any of
// them are two entries, but for a goto's target, the invert flag and an exact
// mark's mask spelled as all ones, which the kernel does not tell apart.
//
// A rule this reconciler owns looks up a table, jumps to a later priority,
// does nothing or, under cap.exit fallback = "none", fails the lookup as
// unreachable. No other rule of its own refuses an address, only an
// unreachable, blackhole or prohibit route of a table it looks up.
type Rule struct {
	// action is the rule's FR_ACT, a lookup in Table at its zero value
	action ruleAction
	// target is FRA_GOTO, the priority a goto jumps to, and zero for any other action.
	target uint32
	// suppress is FRA_SUPPRESS_PREFIXLEN, which refuses a lookup's answer of
	// that length or shorter, but never an unreachable, blackhole or prohibit
	// one.
	suppress Suppress
	// invert is FIB_RULE_INVERT, oif FRA_OIFNAME and l3mdev FRA_L3MDEV, which
	// no derived rule holds. A rule of this reconciler's protocol another writer
	// gave one reads back unequal to every derived rule, so the pass deletes it,
	// naming the device and the l3mdev the kernel compares on a delete. The
	// kernel compares no invert flag there, so where an inverted copy sits behind
	// the derived rule the delete takes the derived rule, and the next pass
	// deletes the copy and adds the derived rule back.
	invert bool
	oif    string
	l3mdev bool
	// To is FRA_DST and From is FRA_SRC, each optional
	To, From schema.Prefix
	// FWMark and FWMask are FRA_FWMARK and FRA_FWMASK. Both zero means the
	// rule does not select on a mark. A nonzero mask selects even a zero mark,
	// while an absent mask with a nonzero mark is an exact match.
	FWMark, FWMask uint32
	// IIF is FRA_IIFNAME, the device a packet arrived on, empty for any
	IIF string
	// flow is FRA_IP_PROTO, FRA_SPORT_RANGE and FRA_DPORT_RANGE, which only a rule at a priority flowPriority names holds
	flow Flow
	// Table is the table a lookup reads
	Table schema.TableID
	// Priority is FRA_PRIORITY, the rule's position in the list
	Priority uint32
	Family   Family
}

// ruleAction is a rule's FR_ACT, as far as this reconciler writes one.
type ruleAction uint8

const (
	// actionLookup is FR_ACT_TO_TBL, a lookup in the rule's table.
	actionLookup ruleAction = iota
	// actionGoto is FR_ACT_GOTO, a jump to the rule's target.
	actionGoto
	// actionNop is FR_ACT_NOP, a rule a goto lands on.
	actionNop
	// actionUnreachable is FR_ACT_UNREACHABLE, which fails the lookup with
	// ENETUNREACH.
	actionUnreachable
)

// String is the action as `ip rule` spells it
func (a ruleAction) String() string {
	switch a {
	case actionGoto:
		return "goto"
	case actionNop:
		return "nop"
	case actionUnreachable:
		return "unreachable"
	}
	return "lookup"
}

// Suppress is a rule's FRA_SUPPRESS_PREFIXLEN. The zero value suppresses
// nothing, which the kernel holds as -1 and tells apart from a length of 0.
type Suppress struct {
	set  bool
	bits uint32
}

// SuppressUpTo refuses a lookup's answer whose prefix is bits long or shorter,
// but never an unreachable, blackhole or prohibit one.
func SuppressUpTo(bits int) Suppress { return Suppress{set: true, bits: uint32(bits)} }

// Bits is the length, and whether the rule suppresses at all.
func (s Suppress) Bits() (int, bool) { return int(s.bits), s.set }

// Family is an address family, spelled as `ip -4` and `ip -6` name it rather
// than as AF_INET and AF_INET6, which are numbers on one platform and absent
// on the others.
type Family string

const (
	FamilyIPv4 Family = "ipv4"
	FamilyIPv6 Family = "ipv6"
)

// String is the rule as `ip rule` spells it, with its family, which is how
// every log line names one. The table is spelled by name where the kernel
// reserves one, and the family is there because a message about two rules
// that differ only in it identifies neither without it.
func (r Rule) String() string {
	parts := []string{fmt.Sprintf("priority %d", r.Priority)}
	if r.invert {
		parts = append(parts, "not")
	}
	if r.From.IsValid() {
		parts = append(parts, "from "+r.From.String())
	}
	if r.To.IsValid() {
		parts = append(parts, "to "+r.To.String())
	}
	if r.FWMark != 0 || r.FWMask != 0 {
		mark := fmt.Sprintf("fwmark %#x", r.FWMark)
		if r.FWMask != 0 {
			mark += fmt.Sprintf("/%#x", r.FWMask)
		}
		parts = append(parts, mark)
	}
	if r.IIF != "" {
		parts = append(parts, "iif "+r.IIF)
	}
	if r.oif != "" {
		parts = append(parts, "oif "+r.oif)
	}
	if r.l3mdev {
		parts = append(parts, "l3mdev")
	}
	if r.flow != (Flow{}) {
		parts = append(parts, r.flow.String())
	}
	parts = append(parts, "family "+string(r.Family))
	switch r.action {
	case actionGoto:
		parts = append(parts, fmt.Sprintf("%s %d", r.action, r.target))
	case actionNop, actionUnreachable:
		parts = append(parts, r.action.String())
	default:
		parts = append(parts, r.action.String()+" "+r.Table.String())
	}
	if bits, ok := r.suppress.Bits(); ok {
		parts = append(parts, fmt.Sprintf("suppress_prefixlength %d", bits))
	}
	return strings.Join(parts, " ")
}

// dumped is the rule as a dump of the kernel holding it reads, carrying proto:
// a mark with no mask matches every bit, which the kernel stores and dumps as
// a mask of all ones, and a goto or a nop reads no table
func (r Rule) dumped(proto uint8) DumpedRule {
	held := DumpedRule{
		Family: r.Family, Priority: r.Priority, To: r.To.Prefix, From: r.From.Prefix, IIF: r.IIF, OIF: r.oif,
		FWMark: r.FWMark, FWMask: r.FWMask, L3mdev: r.l3mdev, Invert: r.invert,
		Flow: r.flow, Unread: r.flow.selectors(),
		Action: r.action.String(), Goto: r.target, Suppress: r.suppress, Protocol: proto,
	}
	if r.FWMark != 0 && r.FWMask == 0 {
		held.FWMask = ^uint32(0)
	}
	if r.action == actionLookup {
		held.Table = uint32(r.Table)
	}
	return held
}

func familyOf(address netip.Addr) Family {
	if address.Is4() {
		return FamilyIPv4
	}
	return FamilyIPv6
}

type Reconciler struct {
	// table is the capability with its defaults filled in, rt what the caller
	// resolved, and addresses what New or SetTable made of the two: the address
	// set the device is to carry.
	table     Table
	rt        Runtime
	addresses []netip.Prefix
	// derived is the rules the last rule pass derived, as another goroutine
	// reads them, and nil while the reconciler holds none
	derived atomic.Pointer[[]Rule]
	// sourcedSources holds the networks whose standing rules read back in the
	// last pass. A later over-cap link adds only refusal, never peer admission.
	sourcedSources map[netip.Prefix]struct{}
	sourcedLimited bool
	// The published sourced view is immutable. A process that never attempts
	// a sourced key allocates neither a view nor a change channel.
	sourcedStatus  atomic.Pointer[SourcedStatus]
	sourcedChanged atomic.Pointer[chan struct{}]

	src  RouteSource
	plat platform

	// owned holds the addresses this reconciler put on the link, the only
	// ones it will ever take off again. An address a previous instance added
	// and left behind is not in here, so it stays: losing an address that
	// turns out to be somebody else's is worse than leaking one.
	owned map[netip.Prefix]bool
	// warnedAddrs is the addresses reported as held by another writer, a
	// window ending with each listing of the tun's addresses
	warnedAddrs warnOnce[netip.Prefix]
	// warnedConnected is the addresses not owned reported as meeting
	// ConnectedNoneClass, a window ending with each listing of the tun's addresses
	warnedConnected warnOnce[netip.Prefix]
	// bare is each family the tun held no address of at the last listing, nil
	// before the first, which a covering platform skips the routes of, tun the
	// addresses it held there, whoever wrote them, assigned those of them the
	// pass under way added, and unlisted says the listings since have failed
	// where no other step asked for one
	bare     []Family
	tun      []netip.Prefix
	assigned []netip.Prefix
	unlisted bool
	// pickable is each address the last pass could name as the unsourced
	// default's preferred source, the one it names first (pickPreferred),
	// defaultLeftOut says that pass left a default out for its source
	// (leavesOut), and defaultStrayed that one it installs with no source does
	// not take every address of the tun (strays)
	pickable                       []netip.Addr
	defaultLeftOut, defaultStrayed bool
	// warned is the routes reported as unrepresentable, a window ending with
	// each snapshot
	warned warnOnce[Route]
	// capturing says whether this pass left a capture installed, the only
	// state whose grace needs a wake-up of its own.
	capturing bool
	// cover is the families the last pass left covered, so a change is
	// reported once.
	cover []Family
	// cutAround is the endpoints the last pass cut out of the mesh's routes,
	// so a change is reported once
	cutAround []netip.Addr
	// beneath is the routes the last pass scoped beneath a route of the
	// host's, as row L6, so a change is reported once
	beneath []netip.Prefix
	// memberless is the zero routes reported as a cover installing nothing of
	// them, a window ending with each covering pass whose dump parsed
	memberless warnOnce[Route]
	// pathDown is the first unresolved SID in the selected path, invalid
	// while all resolve. pathVerdict is the answer for that SID.
	// pathReported suppresses repeat events until the path state changes.
	pathDown     netip.Addr
	pathVerdict  string
	pathReported *PathStatus

	// rules, keyer, rewriter, sw, fib, custody and sourcer are the platform's
	// optional halves, set by use with plat: nil where it has no policy engine,
	// writes no hold apart from the tun, keeps a route at an address of the
	// tun's as written, writes no kill switch, judges no lookup by the route it
	// ends at, keeps no evidence of which entry at an address its own request
	// made, and keys no route by its source
	rules    ruler
	keyer    holdKeyer
	rewriter ownRewriter
	sw       switcher
	fib      fibLooker
	custody  custodian
	sourcer  sourcer
	// steer is the table of captured entries, opened by the first pass that needs
	// it (steerRoutes), steered each family whose default stands in it as the last
	// listing and the writes since left it, and steerOthers each other writer that
	// listing found there. All three belong to the reconcile goroutine.
	steer       routeTable
	steered     []Family
	steerOthers []string
	// routed is the captured entries of this pass where there are no policy
	// rules, and lacked and stale each route the last pass that listed the routes
	// wanted and does not hold, and wanted out and holds. All three belong to the
	// reconcile goroutine.
	routed        []CapturedEntry
	lacked, stale []Route
	// look is the platform's lookups, nil where it answers none, also set by
	// use. lookups holds what the last pass whose batch answered found,
	// lookFailed whether the last batch failed, and installed what the kernel
	// held for this reconciler once the last route pass had applied. All four
	// belong to the reconcile goroutine
	look       looker
	lookups    []Lookup
	lookFailed bool
	installed  map[Route]bool

	// unanswered is each route add or replace the kernel answered with an error
	// since the last route listing that read the kernel, which may have landed.
	// It belongs to the reconcile goroutine.
	unanswered []Route
	// routesListed says the route step of the pass under way listed the kernel's routes, so installed is this pass's own reading,
	// and wanted is the routes that step was handed
	// both belong to the reconcile goroutine
	routesListed bool
	wanted       []Route
	// released says this reconciler's rules held the whole derived set since its last stop, so a down rule beside them is a delete
	// still owed and never a reason to take them down again
	released bool
	// owedLogged is the writes the last warning of owed writes named. It belongs to the reconcile goroutine.
	owedLogged []string
	// standing is the rules of its protocol the last pass or withdrawal left standing, as its listing and its writes read them, nil
	// where that listing failed, so a rule of them the next listing lacks is one another writer deleted, and warnedDeleted is those
	// reported, a window ending with each such listing. Both belong to the reconcile goroutine.
	standing      []Rule
	warnedDeleted warnOnce[Rule]
	// ending guards ended, which Run sets as it takes the last capability SetTable accepted, so a SetTable after it refuses
	// rather than hand a capability no withdrawal reads
	// it guards judging too, which says the capability the loop took last carries a sourced key and is not yet confirmed or
	// refused, so a capability SetTable accepts meanwhile is judged against that key as against the one in force
	ending  sync.Mutex
	ended   bool
	judging bool
	// failed is made as Run begins its last withdrawal for a failed mesh and closed as it ends, nil in any other Run, and left
	// is then what a disable too late for that withdrawal answers with, nil where it left no switch and failed nothing
	// ending guards failed, and its close publishes left
	failed chan struct{}
	left   error
	// Under ending, a reservation is active (tableReserved) or parked on
	// one change. Only an active reservation excludes a nonnil clearDone
	// and can owe a retry. Under the client reload lock, the writer passes
	// the duty to release to any pending worker, even with a reply outstanding.
	tableReserved bool
	parked        *accepted
	// reservations counts each one that began and each that was parked, so it stays
	// as it is while one is active.
	reservations uint64
	// retryClear has the release wake a pass: for one that met the reservation and
	// kept the switch or the lock for it, and for a final table that took the lock
	// and may be discarded ahead of its handoff.
	retryClear bool
	clearDone  chan struct{}

	// liveness holds back the routes that would carry this machine's own
	// traffic until the mesh has proved it can carry them. Only the reconcile
	// goroutine touches it, and capture is its answer for the pass now
	// running, sampled once so every route of a pass is judged the same way.
	liveness captureLiveness
	capture  bool
	// now is the clock liveness reads, replaced by a test that drives the
	// grace without sleeping through it.
	now func() time.Time
	// clock is the sleep-inclusive clock now reads by default, see sleepClock
	clock *sleepClock

	// enabled and wake are shared with callers. The loop alone owns stopped
	// and uses it only for logging. A stopped pass can still repair the down set.
	enabled runState
	wake    chan *enabling
	stopped bool
	// dropHold survives a failed or withdrawn enable.
	dropHold atomic.Bool
	// next can hold a successor while the loop judges an earlier change.
	next atomic.Pointer[accepted]
	// owed is the only target for a new LeaveTable call.
	owed atomic.Pointer[accepted]
	// unstood records a switch failure only for an answerless change.
	// A retry may find a newer change in next.
	unstood       error
	unstoodChange uint64
	// activeReload leaves the confirmed table visible during judgment.
	// Rollback needs its kernel snapshot until verification succeeds.
	activeReload     chan error
	judgedReload     *accepted
	reloadPrevious   *accepted
	reloadState      *sourcedReloadState
	sourcedTentative *SourcedStatus
	// A failed restoration retains the confirmed snapshot until a later pass
	// succeeds and verifies it (verifySourcedRestoration), even when that table
	// has no sourced key, and through the pass of a capability under judgment,
	// until it is confirmed.
	sourcedUnverified *sourcedReloadState
	// sourcedLeft says that no pass or stop since the last ErrUnrestored has found the
	// kernel without anything of the table refused with it. A pass looks by
	// verifySourcedRestoration, a stop by observeSourced right before it clears this.
	sourcedLeft bool
	// A refused first key keeps its cleanup owner after the accepted table is restored.
	sourcedCleanup *Sourced
	// holdOwed says a withdrawal still owes the key in force its protection, or the retirement of what that key does not
	// name: holdStopped failed last, the pass of a running reconciler that put a capability back failed, the stop found
	// a removal the loop took and ran no pass for, or a guard of a pair the key does not name kept refusals or filter lines
	// past the last retirement. It belongs to the reconcile goroutine.
	holdOwed bool
	reload   chan struct{}
	// network carries NetworkChanged to the loop, and gained carries EndpointsChanged
	network, gained chan struct{}
	// firstPass closes once the loop's first pass or withdrawal has ended
	firstPass chan struct{}
	finished  chan struct{}
	// firstPassErr is published before firstPass closes for synchronous starts.
	firstPassErr atomic.Pointer[error]
	// inForce is the last confirmed table as another goroutine reads it.
	inForce atomic.Pointer[Table]
	// The route pass in stats can still roll back before the turn settles.
	exitReports atomic.Pointer[exitSnapshot]
	// reloaded says the pass under way follows a capability the loop took, and belongs to that goroutine
	reloaded bool

	// stats is the last route pass as an operator reads it. The single
	// reconcile goroutine publishes a whole value and a reader takes one, so
	// this needs no lock and a reader can never see half a pass.
	stats atomic.Pointer[Stats]
	// routePass holds the counts applyRoutes took, between that step and the
	// record reconcilePass makes of the whole pass. Only the reconcile goroutine
	// touches it.
	routePass Stats
	// captureTold is the states of the captured entries kernel.capture told last, and belongs to the same goroutine
	captureTold []CapturedState
	// trigger names what woke the reconcile goroutine for the pass it runs, and belongs to that goroutine
	trigger string
	// refused is the routes the platform refused, a window ending with each
	// route pass that reached its adds, and belongs to the same goroutine
	// a refused route is tried and refused on every pass, so refusedAnew marks the pass that refused one first
	refused     warnOnce[Route]
	refusedAnew bool
	// changed says the pass under way wrote a rule or an address, which the route counts do not show
	// it belongs to the same goroutine, and the withdrawal never sets it
	changed bool
	// exitStatus is cap.exit's mode as the last pass that judged it ran it, nil in mode off, and belongs to the same goroutine
	// a pass replaces it whole, so a Stats holding it reads one pass
	exitStatus *ExitStatus
	// fallbackFault is why the switch did not read back as written at the
	// last pass that asked for it, empty where it did, fallbackOpen says that
	// main's default could then take what 5450 would refuse, fallbackClear says a
	// pass deleted the switch, or found none, since the last that asked for
	// it, refusalsLeft holds what the last look behind such a pass or a stop said
	// of the rules another run left (refusalFinder), refusalForeign says that it
	// found one, and switchAsked says the table of the last pass that came as
	// far as its route writes, or of a sourced pass's repair, asks for it. Each
	// belongs to the pass's goroutine.
	fallbackFault  string
	fallbackOpen   bool
	fallbackClear  bool
	refusalsLeft   string
	refusalForeign bool
	switchAsked    bool
	// switchNamed says a stop over the control socket has named the switch a
	// sourced failure left, which its retries do not repeat, the pass's goroutine's
	switchNamed bool
	// rulesNamed says the same of the switch's rules a stop left (nameSwitchRules)
	rulesNamed bool
	// switchElsewhere says the last claim left the switch to another process or
	// found none, or ahead of a pass's rules could not tell (changeable), or that
	// this one let its own go and claims none, so no line of this one calls it
	// its own and no pass changes its rules, the pass's goroutine's
	switchElsewhere bool
	// switchUnread is why the claim ahead of the pass's listing of the rules
	// failed, nil where it did not, so that listing can lack rules of the switch
	// that stand (enterSwitch), unreadPasses counts the passes in a row that left
	// the switch for it, and unreadTold is the reason the log has warned of
	// (tellUnread), each the pass's goroutine's
	switchUnread error
	unreadPasses int
	unreadTold   string
	// sourcesLeft says a pass in mode off has found 5405 or 5435 beside rules
	// of a switch it leaves alone, and leaves them too to its end
	sourcesLeft bool
	// fallbackDropped and fallbackBytes are the switch's drops as the last read that succeeded found them, zero once a pass deletes or rewrites its chains,
	// and fallbackDropsRead says a read of this process has succeeded, the pass's goroutine's
	fallbackDropped, fallbackBytes uint64
	fallbackDropsRead              bool
	// fallbackState is the switch's state the last pass reported, empty where
	// none asked for it, and fallbackChained says that the switch's chains, or
	// on darwin its rejects, read back as written then, also where a rule of it
	// was missing, both the pass's goroutine's
	fallbackState   FallbackState
	fallbackChained bool
	// resolversFailed is a read of systemd-resolved's servers that failed and
	// was logged, with none succeeding since, shared by the status's readers
	resolversFailed atomic.Bool
}

// Stats is one finished route pass. Installed counts the routes the kernel
// holds for this reconciler once the pass has applied, and Skipped the ones it wanted
// and did not get: one the platform cannot represent, one whose key
// another writer or a route of this reconciler's that has not left yet
// holds, a cover member left out with the rest of
// its family, or a zero route inside the cover's hole, of which a cover
// installs nothing. A prefix the mesh has and the kernel does not
// is explained by Skipped or by Err and by nothing else.
type Stats struct {
	At        time.Time
	Desired   int
	Installed int
	Skipped   int
	Added     int
	Removed   int
	// HoldPieces is the pieces this pass's list put in place of the holds it
	// cut around the live routes inside them (cutHolds), a piece the platform
	// then refused among them, and HoldsWhole the holds it left whole because
	// their pieces would have passed what was left of HoldPieceBudget, the
	// pieces a pass may put in place of its cut holds where the platform scopes
	// them
	HoldPieces      int
	HoldsWhole      int
	HoldPieceBudget int
	// Cover is the families in which this pass left a zero route installed as
	// its zero-free cover.
	Cover []Family
	// Members is each member of the cover the last pass that listed the routes left installed
	Members []netip.Prefix
	// Holes is each route the last pass that listed the routes cut around an endpoint, with the pieces it wanted in its place
	Holes []Hole
	// Beneath is each route the last pass that listed the routes wanted scoped beneath a route of the host's, as row L6
	Beneath []Beneath
	// Lookups holds the lookups the last pass whose batch answered asked of
	// the kernel to find another program's rule ahead of the mesh's
	Lookups []Lookup
	// Exit is cap.exit's mode as the last pass that judged it ran it, nil in mode off
	Exit *ExitStatus
	// Path is the selected path as this pass judged it, nil without steering.
	Path *PathStatus
	// Held is the distinct overlay prefixes whose pair of down rules the last
	// pass or withdrawal found in the kernel by its listing and its writes, 0
	// where HeldUnknown says that listing failed
	Held        int
	HeldUnknown bool
	// Owed is each write the last pass owes: beside the running set the
	// delete of a pair of the down set or of its refusal alone, by prefix
	// (debts), and the install of a rule of the set missing beside it, which
	// each pass writes again while the node runs, and the delete of a rule a
	// failed release put and could not take back, which the next pass deletes
	// first
	Owed []string
	// SwitchWaiting is why a changed table is not in force yet while rejects
	// of its kill switch already refuse the host's unbound traffic, empty
	// where none do
	SwitchWaiting string
	// Captured is each captured entry as this pass left it, nil where it judged
	// none.
	Captured []CapturedState
	Err      string
	// Stopped says a stopped pass, a withdrawal, recorded this, which holds
	// none of what a start asks for: a start reads it as no pass of its own
	// until the pass it wakes replaces it
	Stopped bool
}

// Stats reports the last route pass, and the zero value before the first one
// has run. A caller that wants to tell those apart reads At.
// The caller owns Path and its slices. Other referenced data is read-only.
func (r *Reconciler) Stats() Stats {
	s := r.publishedStats()
	if s.Path != nil {
		path := *s.Path
		path.SIDs = slices.Clone(path.SIDs)
		path.Installed = slices.Clone(path.Installed)
		s.Path = &path
	}
	return s
}

func (r *Reconciler) publishedStats() Stats {
	if s := r.stats.Load(); s != nil {
		return *s
	}
	return Stats{}
}

// CoverInstalled reports a member of the cover at destination among the
// routes the last pass that listed them left installed
func (r *Reconciler) CoverInstalled(destination netip.Prefix) bool {
	return slices.Contains(r.publishedStats().Members, destination)
}

// HoleAt reports the hole the last pass cut a piece at destination from
func (r *Reconciler) HoleAt(destination netip.Prefix) (Hole, bool) {
	for _, hole := range r.publishedStats().Holes {
		if slices.Contains(hole.Pieces, destination) {
			return hole, true
		}
	}
	return Hole{}, false
}

// BeneathAt reports the longest route the last pass scoped beneath a route of
// the host's, as row L6, holding destination
func (r *Reconciler) BeneathAt(destination netip.Addr) (Beneath, bool) {
	var best Beneath
	for _, b := range r.publishedStats().Beneath {
		if b.Route.Contains(destination) && (!best.Route.IsValid() || b.Route.Bits() > best.Route.Bits()) {
			best = b
		}
	}
	return best, best.Route.IsValid()
}

// New checks the capability, fills in its defaults, resolves it against the
// runtime the caller supplies and opens the netlink sockets, so a
// misconfigured or unsupported deployment fails at startup rather than on the
// first route. It installs nothing. Run does that.
func New(t Table, rt Runtime, src RouteSource) (*Reconciler, error) {
	return newOn(t, rt, src, newPlatform)
}

// newOn is New with open opening the platform once the capability passes
func newOn(t Table, rt Runtime, src RouteSource, open func(Table, Runtime) (platform, error)) (*Reconciler, error) {
	if rt.Interface == "" {
		return nil, errors.New("kernel: interface is required")
	}
	if src == nil {
		return nil, errors.New("kernel: route source is required")
	}
	// Checked as written and normalized afterward, so a refusal names the
	// field an operator can find in their own file. The loader has already run
	// this, but a caller that built the capability by hand has not.
	if err := t.Validate(); err != nil {
		return nil, err
	}
	t = t.Normalized()
	if err := refuseWithoutSessions(t, rt.Sessions); err != nil {
		return nil, err
	}
	addresses, err := resolveAddresses(t, rt.Announced)
	if err != nil {
		return nil, err
	}
	if err := t.refuseSourcedCapacity(rt.Network, rt.Announced); err != nil {
		return nil, err
	}
	plat, err := open(t, rt)
	if err != nil {
		return nil, err
	}
	return newReconciler(t, rt, addresses, src, plat), nil
}

// Without a session source, an exit mode could capture this host's traffic
// on the first pass, before the mesh has carried any.
func refuseWithoutSessions(t Table, sessions func() int) error {
	if t.Mode() != nil && sessions == nil {
		return errors.New("kernel: cap.exit needs a session source, or the mode would take this host's traffic before the mesh has carried anything")
	}
	return nil
}

// resolveAddresses is the address set a reconciler of t carries on the device, given the prefixes cap.route announces
func resolveAddresses(t Table, announced []netip.Prefix) ([]netip.Prefix, error) {
	addresses := make([]netip.Prefix, 0, len(t.Addresses))
	for _, prefix := range t.Assigned(announced) {
		if _, ok := canonicalPrefix(prefix); !ok {
			return nil, fmt.Errorf("kernel: address %s is not a valid prefix", prefix)
		}
		// an assigned address keeps its host bits and only a route key is masked
		addresses = append(addresses, netip.PrefixFrom(prefix.Addr().WithZone(""), prefix.Bits()))
	}
	return addresses, nil
}

// Normalized applies defaults after validation. A reload ignores address
// order but preserves the order of the SIDs in the selected path.
func (t Table) Normalized() Table {
	if t.ID == 0 {
		t.ID = DefaultTable
	}
	t.Sourced = t.Sourced.normalized(t.ID)
	if t.Proto == 0 {
		t.Proto = DefaultProtocol
	}
	if t.Reconcile <= 0 {
		t.Reconcile = schema.Duration(DefaultReconcileInterval)
	}
	if t.Grace <= 0 {
		t.Grace = schema.Duration(DefaultGrace)
	}
	if len(t.Addresses) == 0 {
		t.Addresses = nil
	} else {
		t.Addresses = slices.SortedFunc(slices.Values(t.Addresses), schema.ComparePrefix)
	}
	if t.mode != nil {
		mode := t.mode.Normalized()
		t.mode = &mode
	}
	t.path.sids = append([]netip.Addr(nil), t.path.sids...)
	return t
}

// Unreloadable names the setting next changes that a reconciler running t keeps for its life, or is empty
// the platform reads the id and proto it was opened on
func (t Table) Unreloadable(next Table) string {
	t, next = t.Normalized(), next.Normalized()
	switch {
	case t.ID != next.ID:
		return "id"
	case t.Proto != next.Proto:
		return "proto"
	case t.Sourced != nil && next.Sourced != nil && t.Sourced.ID != next.Sourced.ID:
		return "sourced id"
	}
	return ""
}

func newReconciler(t Table, rt Runtime, addresses []netip.Prefix, src RouteSource, plat platform) *Reconciler {
	r := &Reconciler{
		table: t, rt: rt, addresses: addresses,
		src:       src,
		owned:     make(map[netip.Prefix]bool),
		liveness:  captureLiveness{grace: t.Grace.Duration()},
		clock:     newSleepClock(),
		wake:      make(chan *enabling, 1),
		reload:    make(chan struct{}, 1),
		network:   make(chan struct{}, 1),
		gained:    make(chan struct{}, 1),
		firstPass: make(chan struct{}),
		finished:  make(chan struct{}),
	}
	r.now = r.clock.now
	if t.Sourced != nil {
		changed := make(chan struct{}, 1)
		r.sourcedChanged.Store(&changed)
	}
	r.inForce.Store(&t)
	r.exitReports.Store(&exitSnapshot{changed: make(chan struct{})})
	r.use(plat)
	if rt.Selection != nil {
		rt.Selection.holdOverlay(rt.Overlay)
	}
	return r
}

// use puts the reconciler on plat with the optional halves it has
func (r *Reconciler) use(plat platform) {
	r.plat = plat
	r.rules, _ = plat.(ruler)
	r.look, _ = plat.(looker)
	r.fib, _ = plat.(fibLooker)
	r.keyer, _ = plat.(holdKeyer)
	r.rewriter, _ = plat.(ownRewriter)
	r.sw, _ = plat.(switcher)
	r.custody, _ = plat.(custodian)
	r.sourcer, _ = plat.(sourcer)
	r.steer, r.steered, r.steerOthers = nil, nil, nil
}

// Where names the space this reconciler owns, for an operator reading a log
// line: a routing table where the platform has them, and the interface itself
// where it does not.
func (r *Reconciler) Where() string { return r.plat.where(r.Table()) }

// Table is the capability this reconciler is running, defaults applied. New
// takes its argument by value and fills the gaps in its own copy, so the
// caller's is not the one in force and a diagnostic reporting that one names a
// table of zero on every deployment that left it out.
func (r *Reconciler) Table() Table { return *r.inForce.Load() }

// DerivedRules is the rules the last rule pass derived, each as a dump of the
// kernel holding it reads, and none before the first pass, after a withdrawal
// or on a platform with no policy rules
func (r *Reconciler) DerivedRules() []DumpedRule {
	derived := r.derived.Load()
	if derived == nil {
		return nil
	}
	out := make([]DumpedRule, 0, len(*derived))
	for _, rule := range *derived {
		out = append(out, rule.dumped(r.Table().Proto))
	}
	return out
}

// SetEnabled waits for a sourced enable, which preserves the previous
// stop's hold policy unless the loop claims success, and for the last
// withdrawal of a failed mesh, where a disable answers with an error if that
// withdrawal failed, left a kill switch or could not tell (leftBehind).
// The client serializes SetEnabled and DropHold under one lock.
func (r *Reconciler) SetEnabled(ctx context.Context, on bool) error {
	if !on || r.Table().Sourced == nil {
		if on {
			r.dropHold.Store(false)
		}
		r.enabled.Store(on)
		r.wakeLoop()
		if on {
			return nil
		}
		return r.leftBehind(ctx)
	}
	select {
	case <-r.firstPass:
	default:
		return fmt.Errorf("kernel: sourced reconciler has not finished starting")
	}
	if err := context.Cause(ctx); err != nil {
		return fmt.Errorf("kernel: the reconciler did not take the enable: %w", err)
	}
	request := &enabling{done: make(chan error, 1)}
	select {
	case r.wake <- request:
	case <-ctx.Done():
		return fmt.Errorf("kernel: the reconciler did not take the enable: %w", context.Cause(ctx))
	case <-r.finished:
		return ErrStopping
	}
	select {
	case err := <-request.done:
		return err
	case <-ctx.Done():
		if request.outcome.CompareAndSwap(enablePending, enableWithdrawn) || request.outcome.CompareAndSwap(enableTaken, enableWithdrawn) {
			return fmt.Errorf("kernel: the enable was withdrawn: %w", context.Cause(ctx))
		}
		return <-request.done
	case <-r.finished:
		// Run answers every taken enable before closing finished.
		// A queued or late request can go untaken.
		select {
		case err := <-request.done:
			return err
		default:
			return ErrStopping
		}
	}
}

// leftBehind is nil unless a failed mesh ended Run, whose last withdrawal it
// then waits for. An end that is there as the wait ends stands. The caller has
// stored its disable, which that withdrawal either read and followed or read
// too late, and left says which.
func (r *Reconciler) leftBehind(ctx context.Context) error {
	r.ending.Lock()
	failed := r.failed
	r.ending.Unlock()
	if failed == nil {
		return nil
	}
	select {
	case <-failed:
	case <-ctx.Done():
		select {
		case <-failed:
		default:
			return fmt.Errorf("kernel: this node is stopping after a failure and its kill switch may still stand: %w", context.Cause(ctx))
		}
	}
	if r.left == nil {
		return nil
	}
	return fmt.Errorf("kernel: this node is stopping after a failure: %w", r.left)
}

// wakeLoop can rely on a queued wake because the loop reads current state.
func (r *Reconciler) wakeLoop() {
	select {
	case r.wake <- nil:
	default:
	}
}

// enabling permits withdrawal of a sourced enable from submission until
// the loop claims the result, even after the pass returns.
type enabling struct {
	done    chan error
	outcome atomic.Int32
}

func (r *Reconciler) finishEnable(replied *enabling, firstErr error) {
	if replied.outcome.CompareAndSwap(enableTaken, enableAnswered) && firstErr == nil {
		r.dropHold.Store(false)
	} else {
		r.enabled.Store(false)
		if firstErr == nil {
			// A successful pass can leave writes to withdraw with no retry due.
			r.wakeLoop()
		}
	}
	replied.done <- firstErr
}

// DropHold has the stop that follows it, the operator's, withdraw the down set
// with the rest, and every stop after it until SetEnabled(true) succeeds. A
// reconciler already stopped withdraws the down set at its next pass, which
// the SetEnabled(false) that follows wakes.
func (r *Reconciler) DropHold() { r.dropHold.Store(true) }

// FirstPass is closed once Run's first pass has ended, or its first
// withdrawal for a reconciler started disabled, whether or not it failed
func (r *Reconciler) FirstPass() <-chan struct{} { return r.firstPass }

// FirstPassError returns, once FirstPass has closed, the first pass's failure
// under a sourced key, and under fallback = "none" also why that pass left the
// kill switch unverified (startUnverified), nil where neither holds
func (r *Reconciler) FirstPassError() error {
	if err := r.firstPassErr.Load(); err != nil {
		return *err
	}
	return nil
}

// Enabled can stay true until finishEnable runs even if the caller
// withdraws a sourced enable during its pass.
func (r *Reconciler) Enabled() bool { return r.enabled.Load() }

// accepted keeps done unchanged so LeaveTable can identify the change
// throughout adoption.
type accepted struct {
	table     Table
	overlay   []schema.Prefix
	announced []netip.Prefix
	addresses []netip.Prefix
	done      chan error
	final     bool
	// reservation is Reconciler.reservations as PrepareFinalTable took the switch
	reservation uint64
	// first is the change this one, owed an answer, superseded in the queue
	// while that one was owed none. The loop takes it ahead of this one, since
	// the node already serves it. ending guards it.
	first *accepted
	// outcome makes withdrawal and confirmation mutually exclusive.
	outcome atomic.Int32
}

// ErrTableLeft reports that withdrawal prevented confirmation.
var ErrTableLeft = errors.New("kernel: the node left this cap.table before the reconciler had confirmed it")

// LeaveTable tries to withdraw the last accepted change by its reply channel.
// A new acceptance or retirement just before the reply bars fresh attempts.
// A leave in progress can still win until confirmation. On false, wait for
// any outstanding answer, which may be a refusal.
func (r *Reconciler) LeaveTable(answer <-chan error) bool {
	owed := r.owed.Load()
	if owed == nil || answer == nil || owed.done != answer {
		return false
	}
	return owed.outcome.CompareAndSwap(tableHanded, tableLeft) || owed.outcome.CompareAndSwap(tableTaken, tableLeft)
}

func tableRestartError(setting string) error {
	if setting == "sourced id" {
		return fmt.Errorf("kernel: cap.table.sourced id changed, restart to apply")
	}
	return fmt.Errorf("kernel: cap.table %s changed, restart to apply", setting)
}

// ReserveTable keeps a running pass from deleting the kill switch while
// the reservation is active. Each offer still needs acceptance. Accepting
// a change that needs a reply parks the reservation. Only the answer
// still owed for that change can reactivate the reservation, on success
// or when a refusal of the final table permits restoration.
//
// The client holds its reload lock to reserve and serialize all offers.
// A nonnil release follows the reload and any restoration. Before
// unlocking, pass it to the worker taking over or call it exactly once,
// even on failure or with a reply outstanding. If wait is nonnil, unlock
// before waiting and retry admission from the start.
func (r *Reconciler) ReserveTable() (release func(), wait <-chan struct{}, err error) {
	r.ending.Lock()
	defer r.ending.Unlock()
	if r.ended {
		return nil, nil, ErrStopping
	}
	if r.clearDone != nil {
		return nil, r.clearDone, nil
	}
	if r.tableReserved || r.parked != nil {
		return nil, nil, fmt.Errorf("kernel: cap.table writer already holds a reservation")
	}
	r.tableReserved = true
	r.reservations++
	released := false
	release = func() {
		r.ending.Lock()
		defer r.ending.Unlock()
		if released {
			return
		}
		released = true
		r.tableReserved = false
		r.parked = nil
		if r.retryClear && !r.ended {
			r.wakeReload()
		}
		r.retryClear = false
	}
	return release, nil, nil
}

// SetTable owes one reply for an accepted change if, at handoff, the
// offered table, the table in force or the table under judgment has a
// sourced key. If neither the old nor the new table has a key at adoption,
// a successful reply confirms adoption alone. It refuses a table that asks for
// the kill switch where this process cannot come to manage it.
func (r *Reconciler) SetTable(t Table, overlay []schema.Prefix, announced []netip.Prefix) (<-chan error, error) {
	handed, err := r.prepareTable(t, overlay, announced)
	if err != nil {
		return nil, err
	}
	return r.acceptTable(handed)
}

// PrepareFinalTable checks the final table without handing it off, and has
// this process manage the kill switch where the table asks for it, so what its
// writer saves ahead of the handoff is not refused for another process's.
// The writer and any continuation must keep the inputs immutable and
// hold the same reservation throughout. Serialize preparation and handoff
// under the client reload lock. Discard the offer or call the returned
// function once, when the reservation is active.
func (r *Reconciler) PrepareFinalTable(t Table, overlay []schema.Prefix, announced []netip.Prefix) (func() (<-chan error, error), error) {
	handed, err := r.prepareTable(t, overlay, announced)
	if err != nil {
		return nil, err
	}
	handed.final = true
	r.ending.Lock()
	defer r.ending.Unlock()
	handed.reservation = r.reservations
	if err := r.takeSwitchFor(handed.table); err != nil {
		return nil, err
	}
	if manager, ok := r.sw.(switchManager); ok && manager.switchReserved() {
		r.retryClear = true
	}
	return func() (<-chan error, error) {
		return r.acceptTable(handed)
	}, nil
}

func (r *Reconciler) prepareTable(t Table, overlay []schema.Prefix, announced []netip.Prefix) (*accepted, error) {
	if err := t.Validate(); err != nil {
		return nil, err
	}
	t = t.Normalized()
	if setting := r.Table().Unreloadable(t); setting != "" {
		return nil, tableRestartError(setting)
	}
	if err := refuseWithoutSessions(t, r.rt.Sessions); err != nil {
		return nil, err
	}
	addresses, err := resolveAddresses(t, announced)
	if err != nil {
		return nil, err
	}
	if err := t.refuseSourcedCapacity(r.rt.Network, announced); err != nil {
		return nil, err
	}
	return &accepted{table: t, overlay: overlay, announced: announced, addresses: addresses}, nil
}

// takeSwitchFor has this process manage the kill switch where t asks for it.
// The caller holds ending, under which letSwitchGo lets it go for no pass while
// a reservation or a change in the queue still needs it.
func (r *Reconciler) takeSwitchFor(t Table) error {
	if manager, ok := r.sw.(switchManager); ok && t.writesFallback() {
		return manager.takeSwitch(r.Table().writesFallback())
	}
	return nil
}

// The caller owns handed exclusively until publication. Discard it or
// pass it to acceptTable once on the same reconciler with unchanged inputs.
func (r *Reconciler) acceptTable(handed *accepted) (<-chan error, error) {
	r.ending.Lock()
	defer r.ending.Unlock()
	if r.ended {
		return nil, ErrStopping
	}
	needsReply := handed.table.Sourced != nil || r.Table().Sourced != nil || r.judging
	if needsReply {
		select {
		case <-r.firstPass:
		default:
			return nil, fmt.Errorf("kernel: sourced reconciler has not finished starting")
		}
	}
	if r.clearDone != nil {
		return nil, fmt.Errorf("kernel: cannot accept cap.table during kill switch deletion")
	}
	if handed.final && !r.tableReserved {
		return nil, fmt.Errorf("kernel: final cap.table requires an active writer reservation")
	}
	// What the writer saved ahead of a final table is not refused for a switch
	// this process still holds. A pass can have let one go only while the
	// reservation was parked, and what came to stand beside one is the next pass's
	// to find.
	if !handed.final || handed.reservation != r.reservations {
		if err := r.takeSwitchFor(handed.table); err != nil {
			return nil, err
		}
	}
	var done chan error
	if needsReply {
		done = make(chan error, 1)
		handed.done = done
		if r.tableReserved {
			r.tableReserved = false
			r.reservations++
			r.parked = handed
			r.retryClear = false
		}
		r.owed.Store(handed)
	} else {
		r.owed.Store(nil)
	}
	previous := r.next.Swap(handed)
	if previous != nil {
		applied := previous
		if previous.done != nil {
			applied = previous.first
			previous.done <- fmt.Errorf("kernel: a newer cap.table superseded this reload")
		}
		// A change owed no answer replaces an applied one for good.
		if done != nil {
			handed.first = applied
		}
	}
	r.wakeReload()
	return done, nil
}

// SwitchConflict is why the passes leave alone the kill switch the capability in
// force asks for, nil where they do not, where it asks for none and where that
// does not read
func (r *Reconciler) SwitchConflict() error {
	if r.rt.Switch == nil || !r.Table().writesFallback() {
		return nil
	}
	return r.rt.Switch.Conflict()
}

func (r *Reconciler) wakeReload() {
	select {
	case r.reload <- struct{}{}:
	default:
	}
}

// ErrStopping is SetTable's refusal once Run has begun its last withdrawal, which reads the capability it took before then
var ErrStopping = errors.New("kernel: the reconciler is stopping, so it takes no changed cap.table")

// NetworkChanged wakes the loop for a pass over the host's network as Runtime.Network reads it now
// the watch has already let the change settle, so the pass runs at once
// links alone affect sourced admission and cap.exit, and the mode-off carve
func (r *Reconciler) NetworkChanged(change NetworkChange) {
	table := r.Table()
	if table.Mode() == nil && table.Sourced == nil && !slices.ContainsFunc(change.Families(), func(c FamilyChange) bool {
		return c.PathMoved() || c.LinksMoved()
	}) {
		return
	}
	select {
	case r.network <- struct{}{}:
	default:
	}
}

// SegmentsChanged wakes the reconciler after a local SID table change
// that may affect the selected path.
func (r *Reconciler) SegmentsChanged() {
	if !r.Table().steers() {
		return
	}
	r.wakeReload()
}

// EndpointsChanged wakes the loop for a pass where Runtime.Underlay or Sends may answer otherwise than for the last pass
// a pass reads the endpoints only beside a selection, so with none it wakes nothing
func (r *Reconciler) EndpointsChanged() {
	if r.rt.Selection == nil {
		return
	}
	select {
	case r.gained <- struct{}{}:
	default:
	}
}

// adopt takes the queued change, or the applied one that change superseded,
// whose pass then runs before the change left queued is taken.
func (r *Reconciler) adopt() bool {
	// SetTable must see a sourced key under judgment as soon as it leaves the queue.
	r.ending.Lock()
	next := r.next.Swap(nil)
	if next != nil && next.first != nil {
		queued := next
		next, queued.first = queued.first, nil
		r.next.Store(queued)
		r.wakeReload()
	}
	r.judging = next != nil && next.table.Sourced != nil
	r.ending.Unlock()
	if next == nil {
		return false
	}
	r.unstood, r.unstoodChange = nil, 0
	if next.done != nil {
		if !next.outcome.CompareAndSwap(tableHanded, tableTaken) {
			r.notTaken(next, ErrTableLeft)
			return false
		}
		// A first key may have been confirmed since SetTable checked the ID.
		if setting := r.table.Unreloadable(next.table); setting != "" {
			r.notTaken(next, tableRestartError(setting))
			return false
		}
	}
	// A removal can succeed or a first key can fail while this change waits.
	adoptionOnly := next.done != nil && r.table.Sourced == nil && next.table.Sourced == nil
	if adoptionOnly {
		if next.outcome.Load() == tableLeft {
			r.notTaken(next, ErrTableLeft)
			return false
		}
	} else if next.done != nil {
		var id schema.TableID
		if r.table.Sourced != nil {
			id = r.table.Sourced.ID
		} else {
			id = next.table.Sourced.ID
		}
		state, err := r.readSourcedReloadState(id)
		if err != nil {
			r.notTaken(next, err)
			return false
		}
		r.reloadState = &state
		r.reloadPrevious = &accepted{table: r.table, overlay: r.rt.Overlay, announced: r.rt.Announced, addresses: r.addresses}
	}
	var preflightErr error
	switch {
	case next.table.Sourced != nil:
		preflight, ok := r.plat.(interface {
			preflightSourcedOccupancy(Table, string) error
		})
		if !ok {
			preflightErr = fmt.Errorf("sourced occupancy preflight is unavailable on this platform")
		} else {
			preflightErr = preflight.preflightSourcedOccupancy(next.table, r.rt.Interface)
		}
	case r.table.Sourced != nil && next.table.Sourced == nil:
		remove, ok := r.plat.(interface {
			preflightSourcedRemoval() error
			removeSourcedKey(*Reconciler) error
		})
		if !ok {
			preflightErr = fmt.Errorf("sourced key removal is unavailable on this platform")
		} else if preflightErr = remove.preflightSourcedRemoval(); preflightErr == nil {
			preflightErr = remove.removeSourcedKey(r)
			if preflightErr != nil {
				_, preflightErr = r.restoreSourcedReload(preflightErr)
			}
		}
	}
	if preflightErr != nil {
		if !r.notTaken(next, preflightErr) {
			slog.Warn("kernel refused a changed cap.table before adoption", "err", preflightErr)
		}
		return false
	}
	// A new kill switch must stand before its table takes effect. Only darwin
	// writes one here and only linux removes a key above, so no refusal here
	// follows a removal that it would have to undo. No change owed an answer
	// is queued behind this one either, since only linux takes a key.
	if err := r.standSwitch(next.table); err != nil {
		if !r.notTaken(next, err) {
			r.unstood, r.unstoodChange = err, next.table.change
			r.next.CompareAndSwap(nil, next)
			until := "kernel keeps the cap.table in force until the kill switch of the changed one stands"
			if r.switchWaiting() != "" {
				until += ", and the rejects already written for it refuse the host's unbound traffic"
			}
			slog.Warn(until, "err", err)
		}
		return false
	}
	if adoptionOnly && !next.outcome.CompareAndSwap(tableTaken, tableConfirmed) {
		r.notTaken(next, ErrTableLeft)
		return false
	}
	if next.table.Sourced != nil && r.sourcedChanged.Load() == nil {
		changed := make(chan struct{}, 1)
		r.sourcedChanged.Store(&changed)
	}
	r.table, r.addresses, r.rt.Overlay, r.rt.Announced = next.table, next.addresses, next.overlay, next.announced
	if r.rt.Selection != nil {
		r.rt.Selection.holdOverlay(r.rt.Overlay)
	}
	r.liveness.grace = next.table.Grace.Duration()
	r.plat.retable(next.table)
	r.reloaded = true
	if next.done == nil || adoptionOnly {
		r.inForce.Store(&next.table)
		if adoptionOnly {
			r.answerTable(next, nil)
		}
	} else {
		r.activeReload, r.judgedReload = next.done, next
	}
	slog.Info("kernel reconciler took a changed cap.table", "where", r.Where())
	return true
}

// standSwitch writes the switch next asks for where the pass in force asks for
// none, a reject at each key a listing finds no route at, and reads it back,
// failing where a key holds neither a reject of the switch's shape nor a route
// of ours, another program's route or a loopback route of another shape among
// them. A stopped reconciler, or one whose loop has ended, writes none.
func (r *Reconciler) standSwitch(next Table) error {
	stager, ok := r.sw.(fallbackStager)
	mode := next.Mode()
	if !ok || mode == nil || !mode.Refuses() || r.switchAsked || r.ended || !r.enabled.Load() {
		return nil
	}
	if _, err := r.plat.Routes(); err != nil {
		return fmt.Errorf("list routes ahead of the kill switch: %w", err)
	}
	if err := r.stageRejects(stager); err != nil {
		return fmt.Errorf("write the kill switch: %w", err)
	}
	routes, err := r.plat.Routes()
	if err != nil {
		return fmt.Errorf("read the kill switch back: %w", err)
	}
	if open := unguarded(stager.unrejected(), routes); len(open) > 0 {
		return fmt.Errorf("the kill switch read back holds neither a reject nor a route of ours at %v", open)
	}
	return nil
}

// stageRejects writes the switch through stager. A stage that fails can leave
// rejects as well, so the next clear or withdrawal has them to delete.
func (r *Reconciler) stageRejects(stager fallbackStager) error {
	r.fallbackClear = false
	return stager.stageFallback()
}

// switchWaiting is Stats.SwitchWaiting by the last listing and the writes since
func (r *Reconciler) switchWaiting() string {
	stager, ok := r.sw.(fallbackStager)
	if !ok || r.unstood == nil || len(stager.unrejected()) == len(r.switchForm().keys) {
		return ""
	}
	return r.unstood.Error()
}

// unguarded is each of keys at which no unscoped route of routes, the
// reconciler's own, holds, so a send there ends in the tun
func unguarded(keys []netip.Prefix, routes []Route) []netip.Prefix {
	return slices.DeleteFunc(slices.Clone(keys), func(key netip.Prefix) bool {
		return slices.ContainsFunc(routes, func(route Route) bool { return !route.Scoped && route.Destination == key })
	})
}

// judged must follow publication of a new key so SetTable cannot miss it.
func (r *Reconciler) judged() {
	r.ending.Lock()
	r.judging = false
	r.ending.Unlock()
}

// answerTable must retire its own target before replying and leave any
// newer withdrawal target in place.
func (r *Reconciler) answerTable(change *accepted, err error) {
	// A failed pass can still require restoration after withdrawal wins.
	rearm := err == nil || change.final && !errors.Is(err, ErrStopping) && !errors.Is(err, ErrTableLeft)
	r.ending.Lock()
	if r.owed.CompareAndSwap(change, nil) && rearm && r.parked == change && !r.ended {
		r.parked = nil
		r.tableReserved = true
	}
	r.ending.Unlock()
	change.done <- err
}

// notTaken must end judgment before the caller can retry SetTable on refusal.
func (r *Reconciler) notTaken(next *accepted, err error) bool {
	r.reloadState, r.reloadPrevious = nil, nil
	r.judged()
	if next.done == nil {
		return false
	}
	r.answerTable(next, err)
	return true
}

func (r *Reconciler) restoreReload() {
	previous := r.reloadPrevious
	if previous == nil {
		return
	}
	r.table, r.addresses, r.rt.Overlay, r.rt.Announced = previous.table, previous.addresses, previous.overlay, previous.announced
	if r.rt.Selection != nil {
		r.rt.Selection.holdOverlay(r.rt.Overlay)
	}
	r.liveness.grace = previous.table.Grace.Duration()
	r.plat.retable(previous.table)
	r.inForce.Store(&previous.table)
	r.reloadPrevious = nil
}

func passNeedsRetry(report ExitReport) bool {
	if report.RouteError != "" || report.RuleError != "" || report.SwitchError != "" && !report.Stopped || report.OtherError != "" || report.Left != "" {
		return true
	}
	return !report.Stopped && (passIncomplete(report) ||
		report.AskedKnown && report.Asked && report.Switch != ExitSwitchHolding && report.Switch != ExitSwitchPassing)
}

func passIncomplete(report ExitReport) bool {
	return !report.Judged || !report.RoutesJudged || !report.RulesJudged || report.RoutePending != ""
}

// Run reconciles until ctx is canceled, then withdraws everything this
// reconciler installed, as withdraw gives for ctx's cause, leaving the down set
// unless DropHold stopped it, and closes its netlink sockets. It is called once.
//
// Withdrawal is best effort by construction: the caller usually cancels the
// mesh at the same moment, and the kernel drops routes and addresses on its
// own when the TUN disappears, so a device that is already gone is not an
// error. Run returns the withdrawal error, never a reconcile error: a failed
// pass is logged and retried instead.
func (r *Reconciler) Run(ctx context.Context) error {
	changed := r.src.Changes()
	notify := r.plat.Notify()
	var underlay <-chan struct{}
	if r.rt.Selection != nil {
		underlay = r.rt.Selection.Changed()
	}
	ticker := time.NewTicker(r.table.Reconcile.Duration())
	defer ticker.Stop()
	retry := NewRetryTimer()
	defer retry.Stop()
	retryPass := func(report ExitReport) {
		if passNeedsRetry(report) {
			retry.Failed(r.table.Reconcile.Duration())
		} else {
			retry.Passed()
		}
	}
	// Nothing else wakes at the moment the capture grace expires: the mesh has
	// stopped changing, which is why the grace is running at all. Without this
	// the machine's own traffic stays in a dead tun until the periodic sweep.
	grace := time.NewTimer(r.table.Reconcile.Duration())
	grace.Stop()
	defer grace.Stop()
	// a pass of the table in force never puts off the next try of a change that waits for its kill switch
	waiting := NewRetryTimer()
	defer waiting.Stop()
	adopt := func() {
		if r.adopt() {
			ticker.Reset(r.table.Reconcile.Duration())
		}
		if r.unstood != nil {
			waiting.Failed(r.table.Reconcile.Duration())
		} else {
			waiting.Passed()
		}
	}

	// The space this reconciler owns comes from the platform: darwin has one
	// FIB and no rt_proto, so naming a table and a protocol there prints two
	// settings it refuses to honor.
	slog.Info("kernel reconciler started", "interface", r.rt.Interface, "where", r.Where())

	r.audit()

	r.trigger = "start"
	var replied *enabling
	for ctx.Err() == nil {
		var report ExitReport
		var firstErr error
		run := r.enabled.word.Load()
		reconciled := false
		retryAfterReload := false
		switch {
		case !runs(run):
			// Even while stopped, the down set can change on reload or need repair
			// after another writer deletes a rule of it.
			started := time.Now()
			r.routePass, r.captureTold = Stats{Stopped: true}, nil
			if manager, ok := r.sw.(switchManager); ok && r.table.writesFallback() && manager.switchReserved() {
				// no pass takes over the switch SetTable took for a reload. The withdrawal deletes it, as a start that is down does. Rules left
				// with an older version's chains stay, since while those chains are gone nothing else may refuse the host's traffic.
				_ = r.enterSwitch(true)
			}
			var err error
			if r.activeReload != nil || r.holdOwed {
				// A reload while stopped gets no running pass to protect its key.
				err = r.holdStopped(errStopped)
			} else {
				err = r.withdraw(errStopped)
			}
			if err == nil {
				r.mendSourced()
				err = r.observeSourced(nil)
			}
			firstErr = err
			r.recordPass(err, time.Since(started))
			grace.Stop()
			if err != nil {
				slog.Warn("kernel could not withdraw everything it was asked to stop holding, retrying", "err", err, "retry_in", retry.Failed(r.table.Reconcile.Duration()))
			} else {
				retry.Passed()
				if !r.stopped {
					slog.Info("kernel reconciler stopped, its routes withdrawn", "where", r.Where())
				}
				r.stopped, r.sourcedLeft = true, false
			}
			report = r.stoppedReport(err)
		default:
			reconciled = true
			report, firstErr = r.reconcileTurn()
			if firstErr != nil {
				slog.Warn("kernel reconcile failed, retrying", "err", firstErr, "retry_in", retry.Failed(r.table.Reconcile.Duration()))
			} else {
				// Incomplete work survives withdrawal, but only the settled switch counts.
				retryAfterReload = r.activeReload != nil && !passIncomplete(report)
				if !retryAfterReload {
					retryPass(report)
				}
				if r.stopped {
					r.stopped = false
					slog.Info("kernel reconciler started again", "where", r.Where())
				}
			}

			grace.Stop()
			if at, ok := r.captureDeadline(); ok {
				grace.Reset(min(max(at.Sub(r.now()), 0), MinGrace))
			}
		}
		select {
		case <-r.firstPass:
		default:
			if r.table.Sourced != nil {
				err := firstErr
				if reconciled {
					err = errors.Join(r.startUnverified(), err)
				}
				if err != nil {
					r.firstPassErr.Store(&err)
				}
			}
			close(r.firstPass)
		}
		if replied != nil {
			r.finishEnable(replied, firstErr)
			replied = nil
		}
		if r.activeReload != nil {
			// Withdrawal can still win after a successful pass.
			if firstErr == nil && !r.judgedReload.outcome.CompareAndSwap(tableTaken, tableConfirmed) {
				firstErr = ErrTableLeft
				// Only the withdrawn table's key names every pair this pass
				// may have armed.
				if disarm, ok := r.plat.(interface{ disarmSourcedPeers(*Reconciler) error }); ok && r.table.Sourced != nil {
					if disarmErr := disarm.disarmSourcedPeers(r); disarmErr != nil {
						firstErr = errors.Join(firstErr, stillArmed{disarmErr})
					}
				}
			}
			if firstErr != nil {
				var armed stillArmed
				left := errors.As(firstErr, &armed)
				report, firstErr = r.restoreSourcedReload(firstErr)
				if left {
					report.OtherError, report.Doubt = appendFailure(report.OtherError, armed), true
				}
				ticker.Reset(r.table.Reconcile.Duration())
			} else {
				r.reloadPrevious = nil
				r.reloadState = nil
				// This pass also verified any outstanding restoration.
				r.sourcedUnverified = nil
				confirmed := r.table
				r.inForce.Store(&confirmed)
				if r.table.Sourced == nil {
					r.withdrawSourcedStatus()
				} else if r.sourcedTentative != nil {
					r.publishSourced(*r.sourcedTentative)
				}
			}
			r.sourcedTentative = nil
			r.judged()
			r.answerTable(r.judgedReload, firstErr)
			r.activeReload, r.judgedReload = nil, nil
			// The reply can reactivate a reservation or let the caller offer another table.
			r.settleSwitch(&report)
			if firstErr != nil && !retryAfterReload && retry.backoff != 0 {
				retry.Reset(min(retry.backoff, r.table.Reconcile.Duration()))
			} else if firstErr != nil || retryAfterReload {
				retryPass(report)
			}
		}
		r.letSwitchGo()

		if report.Switch == "" {
			report.Switch = ExitSwitchNotAttempted
		}
		report.Change, report.run = r.table.change, run
		if r.unstoodChange != 0 {
			report.Blocked = r.unstoodChange
			report.AdoptionError = exitFailure(r.unstood)
		}
		r.publishExit(report)
		select {
		case <-ctx.Done():
		case <-ticker.C:
			r.trigger = "sweep"
		case <-retry.C:
			r.trigger = "retry"
		case <-waiting.C:
			r.trigger = "retry"
			adopt()
		case <-grace.C:
			r.trigger = "grace"
		case replied = <-r.wake:
			r.trigger = "disable"
			switch {
			case replied == nil:
			case replied.outcome.CompareAndSwap(enablePending, enableTaken):
				r.enabled.Store(true)
			default:
				// A later wake may have coalesced with the withdrawn request.
				replied = nil
			}
			if r.enabled.Load() {
				r.trigger = "enable"
			}
		case <-r.reload:
			r.trigger = "reload"
			// a newer table that has to wait too starts the backoff over
			waiting.Passed()
			adopt()
		case <-r.network:
			r.trigger = "network"
		case <-underlay:
			r.trigger = "underlay"
		case <-r.gained:
			r.trigger = "underlay"
		case <-changed:
			r.trigger = "mesh"
			r.settle(ctx, changed, notify)
		case <-notify:
			r.trigger = "kernel"
			r.settle(ctx, changed, notify)
		}
	}

	// The loop can stop between taking an enable and starting its pass.
	if replied != nil {
		r.finishEnable(replied, ErrStopping)
	}

	// Shutdown must recheck kernel state even after a successful stop.
	// An adopted reload awaiting judgment must give way to the confirmed
	// table. Only an answerless queued change can replace its overlay for
	// the final down set.
	// The stop fails if standing protection lost on adoption or still owed
	// cannot be restored before withdrawal. Until an enable succeeds,
	// DropHold requires stops to withdraw the down set without restoring
	// or retiring standing protection.
	cause := context.Cause(ctx)
	r.ending.Lock()
	r.ended = true
	if errors.Is(cause, ErrMeshFailed) {
		r.failed = make(chan struct{})
	}
	r.ending.Unlock()
	close(r.finished)
	if r.activeReload != nil {
		r.holdOwed = r.holdOwed || r.table.Sourced == nil
		r.restoreReload()
		r.answerTable(r.judgedReload, ErrStopping)
		r.activeReload, r.judgedReload = nil, nil
	}
	pending := r.next.Load()
	owed := pending != nil && pending.done != nil
	if owed {
		r.next.Store(pending.first)
	}
	r.adopt()
	if owed {
		r.answerTable(pending, ErrStopping)
	}
	var withdrawErr error
	if r.holdOwed {
		withdrawErr = r.holdStopped(cause)
	} else {
		withdrawErr = r.withdraw(cause)
	}
	err := errors.Join(withdrawErr, r.mendDownSet(cause), r.plat.Close())
	if r.failed != nil {
		switch {
		case r.left == nil:
			r.left = err
		case err != nil:
			// on one line with the switch, since the command shows the first line of an error alone
			r.left = fmt.Errorf("%w, and the withdrawal failed: %w", r.left, err)
		}
		close(r.failed)
	}
	return err
}

// Close closes the netlink sockets and the monitors of a reconciler whose Run
// was never called, and withdraws nothing, so the kill switch and the routes
// and rules an earlier instance left stay for the next start
func (r *Reconciler) Close() error { return r.plat.Close() }

// settle waits out a fixed window, discarding further wake-ups, so a burst of
// babel changes and the notifications of the reconciler's own writes collapse
// into one pass.
func (r *Reconciler) settle(ctx context.Context, changed, notify <-chan struct{}) {
	timer := time.NewTimer(settleDelay)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-changed:
		case <-notify:
		case <-timer.C:
			return
		}
	}
}

// stillArmed is the failure to take out the pairs that a trial may have armed.
type stillArmed struct{ error }

func (e stillArmed) Unwrap() error { return e.error }

func appendFailure(text string, failure error) string {
	if failure == nil {
		return text
	}
	if text == "" {
		return exitFailure(failure)
	}
	return text + "\n" + exitFailure(failure)
}

func requestedSwitch(status *FallbackStatus, err error) (ExitSwitch, string) {
	failure := exitFailure(err)
	if status == nil {
		return ExitSwitchNotAttempted, failure
	}
	switch status.State {
	case FallbackHolding:
		return ExitSwitchHolding, failure
	case FallbackPassing:
		return ExitSwitchPassing, failure
	case FallbackNotHolding:
		if err == nil {
			failure = strings.Clone(status.Fault)
		}
		return ExitSwitchNotHolding, failure
	}
	return ExitSwitchNotAttempted, failure
}

// A tentative pass can still lose to withdrawal after observation and cleanup.
func (r *Reconciler) reconcileTurn() (ExitReport, error) {
	report, err := r.reconcilePass()
	if r.activeReload == nil {
		r.settleSwitch(&report)
	}
	return report, err
}

func (r *Reconciler) settleSwitch(report *ExitReport) {
	// Reject routes already have a result from before the route split.
	if !report.AskedKnown || report.Asked || r.sw == nil || report.Switch != "" {
		return
	}
	// A pass that came to no rule, failed to write one or could not claim the switch ahead of its listing keeps the chains beside a rule
	// of the switch that stands, since without them no later start knows that rule for this version's and it stays.
	if !report.RulesJudged || report.RuleError != "" || r.switchUnread != nil {
		if fix, left := r.mayLeaveSwitchRules(); left {
			if r.switchUnread != nil {
				report.SwitchError = r.tellUnread(fix)
			}
			return
		}
	}
	report.Switch, report.SwitchError = r.guardedClear()

	// With no mode an early error can leave the last judged exit in Stats.
	// Even a failed deletion can remove the switch. Update only a fresh copy.
	if r.exitStatus != nil && r.exitStatus.Fallback != nil &&
		(report.Switch == ExitSwitchDeleted || report.Switch == ExitSwitchDeletionFailed) {
		exit := *r.exitStatus
		exit.Fallback = nil
		r.exitStatus = &exit
		stats := *r.stats.Load()
		stats.Exit = &exit
		r.stats.Store(&stats)
	}
}

// reconcilePass brings the kernel to one snapshot. Only the normal pass can
// establish the switch request, even where a pass that ended early mends the
// switch, its chains with its rules.
// The recorded error must match the one Run logs, including cleanup failures.
func (r *Reconciler) reconcilePass() (report ExitReport, err error) {
	started := time.Now()
	r.switchNamed, r.rulesNamed = false, false
	r.forgetSourced()
	switchErr := r.enterSwitch(r.table.writesFallback())
	r.routePass = Stats{Members: r.routePass.Members, Holes: r.routePass.Holes, Beneath: r.routePass.Beneath, Held: r.routePass.Held, HeldUnknown: r.routePass.HeldUnknown, Owed: r.routePass.Owed}
	r.routesListed = false
	fallbackAttempted := false
	// what the steps below derive from, for the mend of a pass that ends between them
	var (
		rules    *ruleView
		snapshot []sadr.Route[*netstack.Peer]
		network  passNetwork
	)
	defer func() {
		if err != nil && r.table.Sourced != nil {
			if disarm, ok := r.plat.(interface{ disarmSourcedPeers(*Reconciler) error }); ok {
				if disarmErr := disarm.disarmSourcedPeers(r); disarmErr != nil {
					report.OtherError = appendFailure(report.OtherError, disarmErr)
					err = errors.Join(err, stillArmed{disarmErr})
				}
			}
		}
		// the sourced part may have ended the pass ahead of the switch, which its table may ask for or have to take away, and a pass under
		// fallback = "none" that could not list the tun's addresses judged no mode. A table on trial is refused behind such a pass, so one
		// that asks for no switch leaves the switch to the table it goes back to
		sourced := r.table.Sourced != nil || r.sourcedCleanup != nil
		if err != nil && !fallbackAttempted && (r.refuses() || r.reloadPrevious == nil) && (sourced || r.refuses() && r.rules != nil) {
			err = errors.Join(err, r.mendSwitch(&report, rules, snapshot, network))
		}
		// A table that can never ask for the switch makes the request known even
		// where the pass failed before judgment.
		if !r.table.writesFallback() {
			report.AskedKnown = true
		}
		r.recordPass(err, time.Since(started))
	}()
	if err := r.cleanupSourcedKey(); err != nil {
		return ExitReport{OtherError: exitFailure(err)}, err
	}
	if r.table.Sourced != nil && r.trigger == "enable" {
		preflight, ok := r.plat.(interface {
			preflightSourcedOccupancy(Table, string) error
		})
		if !ok {
			err := fmt.Errorf("kernel: sourced occupancy preflight is unavailable on %s", r.Where())
			return ExitReport{OtherError: exitFailure(err)}, err
		}
		if err := preflight.preflightSourcedOccupancy(r.table, r.rt.Interface); err != nil {
			return ExitReport{OtherError: exitFailure(err)}, err
		}
		if err := r.table.refuseSourcedCapacity(r.rt.Network, r.rt.Announced); err != nil {
			return ExitReport{OtherError: exitFailure(err)}, err
		}
	}
	// Sampled once for the whole pass, before any of the steps: a route
	// installed under one answer and withdrawn under another would leave the
	// kernel holding a key the diff never names again.
	r.sampleCapture()
	snapshot = r.src.Snapshot()
	// the routes and the rules carve what one reading of the network gives
	network = r.readNetwork()
	if r.table.Sourced != nil {
		stand, ok := r.plat.(interface {
			standSourced(*Reconciler, passNetwork) error
		})
		if !ok {
			err := fmt.Errorf("kernel: sourced protection is unavailable on %s", r.Where())
			return ExitReport{OtherError: exitFailure(err)}, err
		}
		if err := stand.standSourced(r, network); err != nil {
			return ExitReport{OtherError: exitFailure(err)}, err
		}
	}
	// ahead of the address and route writes, and whether the address listing fails or not
	rules = r.enterRules(network)
	// under fallback = "none" a pass that cannot list the rules puts the refusing ones in all the same, ahead of those writes
	r.refuseBlind(rules)
	held, listed, addressErr := r.applyAddresses()
	report.OtherError = appendFailure(exitFailure(switchErr), addressErr)
	report.Doubt = addressErr != nil && (!listed || r.table.Mode() != nil)
	missingTun := false
	if !listed {
		_, covering := r.plat.(coverer)
		// Only a route in the snapshot can trigger another read, even on a covering platform.
		readsTun := (addressErr == nil || !covering) && r.snapshotReadsTun(snapshot)
		if addressErr == nil && readsTun {
			held, listed = r.listTun()
		}
		missingTun = !listed && (covering || readsTun)
	}
	// a pass that cannot list the tun keeps the last listing's, as the cover's families stand
	if listed {
		r.bare, r.tun = bareFamilies(held), held
	}
	// modes 2 and 3 cannot tell which families the tun holds an overlay address of without the listing, so the last pass's mode stands
	// the address step's error has the pass retried
	judged := r.table.Mode() == nil || listed
	report.Judged = judged
	exit, status := exitView{}, r.exitStatus
	if judged {
		exit, status = r.exitPass(held, snapshot, network)
	}
	var captured Captured
	if r.rt.Captured != nil {
		captured = r.rt.Captured()
	}
	if r.rules == nil {
		r.routed = captured.Entries
	}
	var captureErr error
	if judged && r.rules != nil && len(captured.Entries) > 0 {
		if exit.steer, captureErr = r.table.SteerTable(); captureErr == nil {
			exit.captured, exit.uncaptured, exit.anExit = captured.Entries, r.unaddressed(r.tun), r.exit()
		}
	}
	var portsErr error
	if r.rules != nil && (exit.ownFlows() || exit.anExit && len(exit.captured) > 0) {
		exit.ports, portsErr = r.localPorts()
		report.Ports = exit.ports
	}
	var own []netip.Prefix
	if judged && r.rules != nil {
		own = r.ownPrefixes(snapshot)
	}
	desired := r.desired(snapshot, network)
	sourcedDesired := desired
	if r.table.Sourced != nil {
		sourcedDesired = r.projected(snapshot, network, true)
		retire, ok := r.plat.(interface {
			retireSourced(*Reconciler, []Route, bool) error
		})
		if !ok {
			err := fmt.Errorf("kernel: sourced admission withdrawal is unavailable on %s", r.Where())
			report.OtherError = appendFailure(report.OtherError, err)
			return report, err
		}
		if err := retire.retireSourced(r, sourcedDesired, rules != nil && (rules.staging || slices.ContainsFunc(rules.rules, isDownRule))); err != nil {
			report.OtherError = appendFailure(report.OtherError, err)
			return report, err
		}
	}
	if exit.fallback {
		exit.own = thrown(desired)
	}
	sets, asked := r.fallbackFor(exit, own)
	var fallback *FallbackStatus
	var fallbackErr error
	if judged {
		report.AskedKnown, report.Asked = true, asked
	}
	// A pass that judges no mode writes routes too, and without the table's own
	// request they would leave a key of the switch open or a reject behind.
	r.switchAsked = r.table.writesFallback()
	if judged && !asked {
		// A later failure must not reopen repair on a different snapshot.
		fallbackAttempted = true
		// splitKeys needs to know whether rejects can still occupy route keys.
		if r.activeReload == nil && r.switchForm().keys != nil {
			report.Switch, report.SwitchError = r.guardedClear()
		}
	}
	// on linux the refusal must stand before a pass can remove a capturing default. A staged pass needs no such order: no rule it
	// leaves standing looks the mesh's table up outside the overlay (startOrder), so no route write of it moves a lookup of the
	// host's to the uplink
	protect := judged && asked && r.rules != nil && !rules.staging && r.switchForm().keys == nil
	if protect && r.installed != nil {
		protect = false
		for route := range r.installed {
			if r.captures(route) && !slices.Contains(desired, route) {
				protect = true
				break
			}
		}
		if !protect {
			for _, rule := range r.ownRules(derivedRules(r.table.ID, r.rt.Overlay, own, exit)) {
				if rule.Priority == priorityRefused && !rules.has(rule) {
					protect = true
					break
				}
			}
		}
	}
	canWriteRoutes := judged || !r.refuses() || r.rules == nil || r.switchForm().keys != nil
	if protect {
		fallbackAttempted = true
		fallback, fallbackErr = r.standFallback(sets)
		canWriteRoutes = fallbackErr == nil && fallback != nil && fallback.chained
		if canWriteRoutes {
			ruleSet := r.changeable(rules, derivedRules(r.table.ID, r.rt.Overlay, own, exit))
			// a switch that stopped being this process's behind its write is no refusal the routes can rest on
			canWriteRoutes = !r.switchElsewhere
			for _, rule := range ruleSet {
				if rule.Priority == priorityRefused && !rules.stands(rule) {
					canWriteRoutes = false
					break
				}
			}
		}
	}
	// On an exit no default of the mesh's table stands beside a 5430 or 5440 that selects what the exit forwards. Under a path such a
	// rule goes out ahead of the defaults, and where it cannot, or the ports are not known, the defaults do. A pass that judges no mode
	// only looks. One that cannot list the rules leaves the routes an earlier pass judged, since lookups that may stand would go on to
	// main without the defaults while the tun refuses, and takes the defaults of an earlier process out.
	ownFlows, unlisted := r.rules != nil && r.ownFlows(), false
	if ownFlows {
		wide := func(rule Rule) bool {
			return (rule.Priority == priorityOwn || rule.Priority == priorityCatchAll) && rule.flow == (Flow{})
		}
		ready := !rules.broken && !slices.ContainsFunc(rules.rules, wide)
		if judged {
			ready = rules.narrow(derivedRules(r.table.ID, r.rt.Overlay, own, exit)) && portsErr == nil
		}
		unlisted = rules.broken && r.derived.Load() != nil
		if !ready && !unlisted {
			desired = slices.DeleteFunc(slices.Clone(desired), r.captures)
		}
	}
	var routesErr error
	switch {
	case unlisted:
		routesErr = errors.New("kernel: leave routes unchanged until the rules are listed")
	case !canWriteRoutes:
		routesErr = errors.New("kernel: leave routes unchanged until exit refusal is installed")
	default:
		input := routeInput{bare: r.bare, listed: listed}
		report.RoutesJudged, routesErr = r.applyRoutes(desired, r.coverFamilies(status), &input, rules)
		report.RoutePending = input.pending
		if missingTun {
			report.RoutesJudged = false
			if report.RoutePending == "" {
				report.RoutePending = "tun addresses were not listed"
			}
		}
	}
	report.RouteError = exitFailure(routesErr)
	// a pass whose listing failed wrote nothing and tells the record the last pass
	// or withdrawal that listed the routes left.
	if sink, ok := r.src.(InstalledSink); ok {
		sink.Installed(append(slices.Collect(maps.Keys(r.installed)), r.unanswered...))
	}
	// after the route writes, so kernel.exit and kernel.forward follow the pass's kernel.path and kernel.cover
	if judged {
		r.reportExit(status)
	}
	if judged && asked {
		if !protect {
			fallbackAttempted = true
			fallback, fallbackErr = r.standFallback(sets)
		}
		r.wordFallback(fallback)
	}
	if judged && r.exitStatus != nil {
		r.exitStatus.Fallback = fallback
	}
	exit.unheld = fallback == nil || !fallback.chained
	// and an exit without a path has that 5430 only once a listing shows the defaults out
	if r.rules != nil && r.table.Mode() == nil && r.exit() && (r.installed == nil || slices.ContainsFunc(slices.Collect(maps.Keys(r.installed)), r.captures)) {
		exit.ownWaits = true
	}
	var rulesErr, steerErr error
	if rules != nil {
		steerErr = r.bringSteer(rules, &exit)
	}
	report.RulesJudged, rulesErr = r.applyRules(rules, own, exit, judged)
	if rules != nil {
		steerErr = errors.Join(steerErr, errors.Join(rules.entryErrs...))
		if !rules.broken {
			steerErr = errors.Join(steerErr, r.dropSteer(rules.rules, exit))
		}
	}
	switch {
	case r.rules == nil:
		if !r.routedLeft() {
			report.Captured = captured.Change
		}
		r.tellCaptured(r.routedStates(captured.Entries))
	case judged && rules != nil:
		if set := r.derived.Load(); set != nil && !capturedLeft(rules, *set) {
			report.Captured = captured.Change
		}
		r.tellCaptured(r.capturedStates(captured.Entries, rules, own, exit, captureErr, portsErr))
	}
	report.RuleError = exitFailure(rulesErr)
	if exit.ownFlows() {
		// without the ports the pass derived no lookup of the path
		report.RuleError = appendFailure(exitFailure(portsErr), rulesErr)
	} else {
		report.OtherError = appendFailure(report.OtherError, portsErr)
	}
	if judged && asked {
		r.wordRules(fallback, rules, own, exit)
		r.reportFallbackState(fallback)
		report.Switch, report.SwitchError = requestedSwitch(fallback, fallbackErr)
	}
	report.OtherError = appendFailure(report.OtherError, steerErr)
	err = errors.Join(switchErr, addressErr, portsErr, routesErr, steerErr, rulesErr, fallbackErr)
	unmirrored := err
	if err == nil && r.table.Sourced != nil {
		mirror, ok := r.plat.(interface {
			mirrorSourced(*Reconciler, []Route) error
			armSourced(*Reconciler, []Route) error
			releaseSourcedGuards(*Reconciler) error
			retireSourcedStanding(*Reconciler) (bool, error)
		})
		if !ok {
			err = fmt.Errorf("kernel: sourced mirror is unavailable on %s", r.Where())
			unmirrored = err
			report.OtherError = exitFailure(err)
		} else {
			err = mirror.mirrorSourced(r, sourcedDesired)
			unmirrored = err
			// An earlier disarm may have failed. Until the check for stranded
			// addresses passes, the reconciler must neither arm new pairs nor
			// release guards. It can still retire obsolete refusals.
			var unverified error
			if err == nil {
				unverified = r.verifySourcedRestoration()
			}
			if err == nil && unverified == nil {
				err = mirror.armSourced(r, sourcedDesired)
			}
			if err == nil && unverified == nil {
				err = mirror.releaseSourcedGuards(r)
			}
			if err == nil {
				var kept bool
				if kept, err = mirror.retireSourcedStanding(r); err == nil {
					// A guard can delay retirement until a stopped pass withdraws it.
					r.holdOwed = kept
				}
			}
			report.OtherError = appendFailure(exitFailure(unverified), err)
			err = errors.Join(unverified, err)
		}
	}
	// routes and rules are judged by themselves. A mirror that was not written
	// can hold a refused table's routes, and the tun an address of it the
	// reconciler has no claim on. What a fault of a later step can leave sends
	// the tun nothing that only a default would carry, so a tun that refuses
	// would not stop it
	if r.sourcedLeft {
		left := r.verifySourcedRestoration()
		if left == nil && r.table.Sourced != nil {
			left = unmirrored
		}
		report.Left = exitFailure(left)
		r.sourcedLeft = left != nil
	}
	// a pass missing a rule or a hold would find its own fault, which err reports
	if err == nil {
		err = r.lookUp(network)
		if err == nil {
			err = r.observeSourced(sourcedDesired)
		}
		report.OtherError = exitFailure(err)
	}
	return report, err
}

// observeSourced publishes a read-back answer, or lets the failed pass publish
// an explicit unknown. Platforms without sourced policy never take this path.
func (r *Reconciler) observeSourced(desired []Route) error {
	if err := r.verifySourcedRestoration(); err != nil {
		return err
	}
	// a capability under judgment ends the unverified state only once confirmed, since one its node leaves is put back against it
	unconfirmed := r.reloadPrevious != nil
	if r.table.Sourced == nil {
		if r.sourcedUnverified != nil && !unconfirmed {
			r.sourcedUnverified = nil
			r.withdrawSourcedStatus()
		}
		return nil
	}
	observer, ok := r.plat.(interface {
		sourcedObserved(*Reconciler, []Route) (SourcedStatus, error)
	})
	if !ok {
		return fmt.Errorf("kernel: sourced observation is unavailable on %s", r.Where())
	}
	status, err := observer.sourcedObserved(r, desired)
	if err == nil {
		// a reload whose pass fails at that read is followed by one of the old table, which has the address to judge again
		if !unconfirmed {
			r.sourcedUnverified = nil
		}
		if r.activeReload != nil {
			r.sourcedTentative = &status
		} else {
			r.publishSourced(status)
		}
	}
	return err
}

// sampleCapture asks how much of the mesh is carrying traffic and records what
// this pass may therefore install. A reconciler with no session source lets
// every capture in, because nothing it could ask would answer.
func (r *Reconciler) sampleCapture() {
	if r.rt.Sessions == nil {
		r.capture = true
		return
	}
	allowed, changed := r.liveness.sample(r.now(), r.rt.Sessions())
	r.capture = allowed
	// capture becoming allowed is reported by applyRoutes, since an exit installs no learned route that counts
	if changed && !allowed && r.carriesUnsourced(maps.Keys(r.installed)) {
		slog.Warn("kernel is withdrawing the routes that would carry this machine's own traffic",
			"grace", r.table.Grace,
			"detail", "no session has been live for that long, so this node falls back to its own uplink")
	}
}

// captureDeadline is when a pass has to run for the grace to expire on time,
// and nothing while no capturing route is installed or wanted. While one is
// and a session is live, the deadline moves at every pass, so the reconciler
// runs a pass at least once a grace.
func (r *Reconciler) captureDeadline() (time.Time, bool) {
	if !r.capturing {
		return time.Time{}, false
	}
	return r.liveness.deadline()
}

// recordPass publishes the pass applyRoutes counted, with the whole pass's
// error rather than the route half's. A pass that failed before applyRoutes
// could count anything still records the attempt, so a stale PassAt cannot
// read as a reconciler that is keeping up.
func (r *Reconciler) recordPass(err error, took time.Duration) {
	if r.activeReload == nil {
		r.sourcedFailure(err)
	}
	stats := r.routePass
	stats.At, stats.Lookups, stats.Exit, stats.SwitchWaiting = time.Now(), r.lookups, r.exitStatus, r.switchWaiting()
	if err != nil {
		stats.Err = err.Error()
	}
	r.stats.Store(&stats)
	anew, changed, reloaded := r.refusedAnew, r.changed, r.reloaded
	r.refusedAnew, r.changed, r.reloaded = false, false, false
	// only a pass that changed the kernel, refused a route anew, failed or followed a reload is recorded
	if stats.Added == 0 && stats.Removed == 0 && !changed && !anew && !reloaded && err == nil {
		return
	}
	attrs := []slog.Attr{slog.String("trigger", r.trigger), slog.Duration("took", took),
		slog.Int("added", stats.Added), slog.Int("removed", stats.Removed),
		slog.Int("skipped", stats.Skipped), slog.Int("installed", stats.Installed)}
	if r.platformScopes() != nil {
		attrs = append(attrs, slog.Int("hold_pieces", stats.HoldPieces), slog.Int("holds_whole", stats.HoldsWhole))
	}
	if err != nil {
		attrs = append(attrs, slog.String("err", stats.Err))
	}
	r.rt.Events.Emit("kernel.pass", "", attrs...)
}

// audit reports, once at startup, what in the space this reconciler is about
// to take over would defeat it without anything failing.
func (r *Reconciler) audit() {
	audit, ok := r.plat.(auditor)
	if !ok {
		return
	}
	// An install refuses a key another writer already holds, so sharing a table
	// with another daemon means the routes it refuses are routes the mesh
	// wanted.
	if writers, err := audit.foreignWriters(); err != nil {
		slog.Warn("kernel could not check the table for other writers", "err", err)
	} else if len(writers) > 0 {
		slog.Warn("kernel is sharing its table with another routing protocol",
			"table", uint32(r.table.ID), "protocols", strings.Join(writers, ", "),
			"detail", "an install refuses a key another writer already holds, so where both write a prefix the one that wrote it first keeps it",
			"fix", "give this reconciler a table of its own")
	}
}

// applyRules brings the policy rules to the derived set. It removes before it
// installs for the same reason applyRoutes does, and it reads the kernel back
// rather than trusting a record, so rules an earlier instance left behind are
// adopted, and withdrawn where no longer derived, rather than duplicated. It
// adds in the set's order, which puts each nop ahead of its goto. exit is the
// mode as the pass judged it, where judged, with the switch as the pass left
// it. It works from v, the view of the rules enterRules listed, which each
// write updates and a failed write has reread, listed once more where the
// entry's listing failed. Where the view holds a down rule a stop left,
// applyRulesDown stages and releases. A pass that cannot judge the mode
// writes no rule here and reports what the view shows.
func (r *Reconciler) applyRules(v *ruleView, own []netip.Prefix, exit exitView, judged bool) (bool, error) {
	if v == nil {
		_, supportsRules := r.plat.(ruler)
		return r.plat != nil && !supportsRules && r.rules == nil, nil
	}
	// broken with no write failed: the entry's listing failed and nothing was written since
	if v.broken && !v.failed {
		if v.list(); !v.broken {
			r.noteDeleted(v.rules)
		}
	}
	defer r.keepStanding(v)
	if !judged || v.broken {
		var last []Rule
		if set := r.derived.Load(); set != nil {
			last = r.ownRules(*set)
		}
		r.reportRules(v, last)
		return false, v.take()
	}
	derived := derivedRules(r.table.ID, r.rt.Overlay, own, exit)
	r.derived.Store(&derived)
	ruleSet := r.changeable(v, derived)
	evaluated := true
	if slices.ContainsFunc(v.rules, isDownRule) {
		evaluated = r.applyRulesDown(v, ruleSet)
	} else {
		r.converge(v, ruleSet)
	}
	evaluated = evaluated && !v.broken
	if evaluated && len(v.errs) == 0 {
		// Only down rules survive a clean prune outside ruleSet. releaseRules checks its reread for extras.
		evaluated = !slices.ContainsFunc(v.rules, isDownRule)
	}
	return evaluated, r.leaveRules(v, ruleSet)
}

// applyRoutes removes before it installs, so a changed non-key attribute does
// not collide with the old route under the exclusive-install policy. While the
// pass asks for the switch, the rejects at the keys the listing finds free go
// in first and a route of ours at a key of the switch's leaves last.
// The first result reports whether the pass evaluated every required change, even if a write failed.
func (r *Reconciler) applyRoutes(desired []Route, families []Family, input *routeInput, rules *ruleView) (bool, error) {
	r.wanted = desired
	var addressless []Family
	if input != nil {
		addressless = input.bare
		input.pending = ""
	}
	// read once, so the scope of every route of the pass and its holes answer
	// from one generation
	var hosts hostTable
	if r.rt.Selection != nil {
		hosts = r.rt.Selection.table()
	}
	cover, _ := r.plat.(coverer)
	if cover != nil {
		cover.cover(r.rt.Overlay, families, addressless, hosts)
	}
	actual, err := r.plat.Routes()
	if err != nil {
		return false, fmt.Errorf("list routes: %w", err)
	}
	r.routesListed = true
	evaluated := true
	pending := func(reason string) {
		evaluated = false
		if input != nil && input.pending == "" {
			input.pending = reason
		}
	}
	if cover != nil && input != nil && !input.listed {
		pending("tun addresses were not listed")
	}
	if hosts.unknown {
		pending("host route selection is unknown")
	}
	// the listing read whether each add answered with an error landed
	r.unanswered = nil
	// an unsourced default carried them whatever address it named
	captured := slices.ContainsFunc(actual, isUnsourcedDefault) || r.carriesUnsourced(slices.Values(actual))
	covering, scopes := len(families) > 0, r.platformScopes()
	scoped := func(route Route) bool { return route.Scoped || scopes != nil && scopes(route) }
	// A route row L6 scopes lies outside the overlay beneath a route of the
	// host's, and so does a member at its key, which L6 scopes to the same key
	// on darwin, so the route withholds that member as an unscoped one does.
	// Only a route scoped apart from L6 withholds none.
	apart := func(route Route) bool {
		_, l6 := hosts.beneath(route, r.rt.Overlay)
		return scoped(route) && !l6
	}
	// A member is withheld only for a route the kernel holds once the pass has
	// added, so a route refused last pass withholds nothing while it is tried
	// again, and one that fails in this pass hands its members back. The key
	// of a refused route that a member of ours holds is this process's own,
	// whoever refused the route first, so that member is withheld and leaves
	// before the route is tried.
	memberAt := func(destination netip.Prefix) bool {
		return slices.ContainsFunc(actual, func(member Route) bool { return member.Cover && member.Destination == destination })
	}
	unheld := map[Route]bool{}
	for route := range r.refused.last {
		if !memberAt(route.Destination) {
			unheld[route] = true
		}
	}
	endpoints := r.endpoints()
	// The halves go in after withheld has judged the whole members (see
	// cutAround)
	keys, rejected := r.splitKeys(desired)
	bare := desired
	displaced := map[Route]bool{}
	recordPiece := func(piece Route) {
		if piece.Cover || r.exitNeeds(piece, bare, rejected) {
			displaced[piece] = true
		}
	}
	// The splits and the cut are the last steps that make a route at one
	// address, a half of a /31 or /127 overlay key or a piece at one address
	// the tun holds among them, so each list they make leaves a route at such
	// an address here (atOwnAddress), the members handed back after a refused
	// route among them, and each hole the piece with it. A piece of a hold cut
	// after them is no longer than a live route inside the hold, and no live
	// route is a host route.
	cut := func(routes []Route) ([]Route, []Hole) {
		pieces, holes := cutAround(routes, keys, rejected, r.keyer, scoped, hosts, func(routes []Route) ([]Route, []Hole) {
			return cutHoles(routes, scoped, endpoints, hosts, r.rt.Overlay, recordPiece)
		}, recordPiece)
		for i := range holes {
			holes[i].Pieces = slices.DeleteFunc(holes[i].Pieces, func(piece netip.Prefix) bool { return r.atOwnAddress(Route{Destination: piece}) })
		}
		return slices.DeleteFunc(pieces, r.atOwnAddress), holes
	}
	unmet := func(route Route) bool { return apart(route) || unheld[route] }
	// After the capture grace check, which judges the zero route whole: a
	// member holds no zero address, and CapturesTheMachine counts one by its
	// length outside the overlay alone, which would pass the rest while that
	// check holds captures back.
	var dropped []Route
	if covering {
		desired = coverDefaults(bare, families, unmet)
		dropped = r.reportMemberless(bare, families)
	}
	desired, holes := cut(desired)
	// after the cuts, so that a piece gives way to a scoped part they leave at
	// its destination, around the routes of bare (cutHolds)
	desired, cuts := cutHolds(desired, bare, scoped, r.tun, addressless, holdPieceBudget)
	var beneath []Beneath
	for _, route := range desired {
		if host, ok := hosts.beneath(route, r.rt.Overlay); ok {
			beneath = append(beneath, Beneath{Route: route.Destination, Host: host})
		}
	}
	slices.SortFunc(beneath, func(a, b Beneath) int { return comparePrefixes(a.Route, b.Route) })
	beneath = slices.Compact(beneath)
	wanted := map[Route]bool{}
	for _, route := range desired {
		if route.Cover {
			wanted[route] = true
		}
	}
	// a zero route the cover installs as nothing is desired and skipped, so
	// Desired stays Installed plus Skipped
	desiredCount := len(desired) + len(dropped)
	add, del := diffRoutes(desired, actual, scopes)
	// A route refused last pass is tried first, and a route before the members
	// it contains, its own key's included, so while a member or a route
	// withholding one stays refused the rest of its family is left out rather
	// than installed and withdrawn again every pass.
	slices.SortStableFunc(add, func(a, b Route) int {
		return cmp.Or(
			cmp.Compare(boolOrder(!r.refused.last[a]), boolOrder(!r.refused.last[b])),
			comparePrefixes(a.Destination, b.Destination),
			cmp.Compare(boolOrder(a.Cover), boolOrder(b.Cover)),
		)
	})
	broken := map[Family]bool{}
	var errs []error
	added, removed, skipped := 0, 0, len(dropped)
	held := make(map[Route]bool, len(actual))
	for _, route := range actual {
		held[route] = true
	}
	// An install refuses a key another writer already holds rather than
	// taking it over, so a route of ours that changed only in an attribute
	// the kernel does not key on, its type at an unchanged metric,
	// has to leave before its replacement arrives. Both lists are this
	// reconciler's own routes, so the gap is within one pass and touches
	// nothing else.
	// while the pass stages, a write that moves an overlay prefix's hold goes only once that prefix's 5110 is out
	blocked := r.unstageOverlay(rules, del, add)
	// holdBack reports whether route's write waits for the next pass, and records why
	holdBack := func(route Route, deleting bool) bool {
		prefix, ok := r.holdTouched(route, deleting)
		if ok && blocked[prefix] {
			errs = append(errs, fmt.Errorf("route %s waits for the next pass, since the lookup of %s at 5110 could not be taken out ahead of it", route, prefix))
		}
		return ok && blocked[prefix]
	}
	// While the pass asks for the switch, no write leaves a destination under
	// one of its keys to the host's routes: the rejects at the keys the
	// listing found free go in ahead of every route write, and a route of ours
	// at a key leaves after the adds, its halves holding its destinations until
	// the reject takes the key (standFallback). withheld judges it gone, as it
	// leaves in this pass.
	var open []netip.Prefix
	if stager, ok := r.sw.(fallbackStager); ok && r.switchAsked {
		if err := r.stageRejects(stager); err != nil {
			errs = append(errs, fmt.Errorf("write the kill switch ahead of the routes: %w", err))
		}
		open = unguarded(stager.unrejected(), actual)
	}
	// A route of ours over a key that holds neither the switch's reject nor a
	// route of ours, its reject's write having failed or another route
	// holding the key, stays, holding its destinations in the tun rather than
	// leaving them to the host's routes until a pass writes that reject.
	exposes := func(route Route) bool {
		return !route.Scoped && slices.ContainsFunc(open, route.Destination.Overlaps)
	}
	// rewritten at its key, so no lookup finds the key empty between a delete
	// and an add
	if at, old := slices.IndexFunc(add, isUnsourcedDefault), slices.IndexFunc(del, isUnsourcedDefault); at >= 0 && old >= 0 {
		route := add[at]
		if err := r.sourcer.replaceRoute(route); err != nil {
			errs = append(errs, fmt.Errorf("replace route %s: %w", route, err))
			r.unanswered = append(r.unanswered, route)
			// gone since the listing, so counted as a delete that finds none is
			if errors.Is(err, fs.ErrNotExist) {
				delete(held, del[old])
				removed++
			}
		} else {
			delete(held, del[old])
			held[route] = true
			added++
			removed++
		}
		add, del = slices.Delete(add, at, at+1), slices.Delete(del, old, old+1)
	}
	var late []Route
	for _, route := range del {
		if holdBack(route, true) {
			evaluated = false
			continue
		}
		if exposes(route) {
			pending("route deletion would expose an unguarded switch key")
			continue
		}
		if r.switchAsked && !route.Scoped && slices.Contains(rejected, route.Destination) {
			late = append(late, route)
			delete(held, route)
			continue
		}
		if err := r.plat.DelRoute(route); err != nil {
			errs = append(errs, fmt.Errorf("delete route %s: %w", route, err))
		} else {
			removed++
			delete(held, route)
		}
	}
	heldRoutes := func() []Route { return slices.Collect(maps.Keys(held)) }
	sample, _ := r.plat.(interface{ sampledAddrs() ([]netip.Prefix, bool) })
	var bareCredit []Family
	nonlocal := map[netip.Prefix]bool{}
	hasFamily := func(addresses []netip.Prefix, family Family) bool {
		return slices.ContainsFunc(addresses, func(address netip.Prefix) bool {
			return familyOf(address.Addr()) == family
		})
	}
	omissionReason := func(route Route, err error) string {
		cause, _ := err.(routeOmission)
		if route.Cover && cause != 0 {
			return "a required cover member was skipped"
		}
		switch cause {
		case omitBare, omitNonlocal, omitEquivalent:
			if input == nil || !input.listed {
				return "tun addresses were not listed"
			}
		default:
			if !route.Cover && !r.exitNeeds(route, bare, rejected) {
				return ""
			}
			return "another route holds the key " + route.Destination.String()
		}
		switch cause {
		case omitBare:
			family := familyOf(route.Destination.Addr())
			if sample == nil || !slices.Contains(addressless, family) {
				return "bare family evidence is unavailable"
			}
			if !slices.Contains(bareCredit, family) {
				if hasFamily(r.tun, family) {
					return "the tun holds an address in a family marked bare"
				}
				if hasFamily(r.addresses, family) {
					return "a requested tun address is missing from a bare family"
				}
				bareCredit = append(bareCredit, family)
			}
		case omitNonlocal:
			if !route.Source.IsValid() {
				return "the skipped route has no source prefix"
			}
			inside := func(address netip.Prefix) bool { return route.Source.Contains(address.Addr()) }
			if slices.ContainsFunc(r.tun, inside) {
				return "a listed tun address falls inside the skipped source prefix"
			}
			if slices.ContainsFunc(r.addresses, inside) {
				return "a requested tun address is missing from the skipped source prefix"
			}
			if scoped(route) {
				nonlocal[route.Destination] = true
			}
		}
		return ""
	}
	for i := 0; i < len(add); i++ {
		route := add[i]
		if route.Cover && withheld(route.Destination, heldRoutes(), apart) {
			desiredCount--
			continue
		}
		if route.Cover && broken[familyOf(route.Destination.Addr())] {
			pending("route cover is incomplete")
			skipped++
			continue
		}
		if holdBack(route, false) {
			evaluated = false
			continue
		}
		err := r.plat.AddRoute(route)
		if err == nil {
			added++
			held[route] = true
		} else if errors.Is(err, errRouteSkipped) {
			if evaluated {
				if reason := omissionReason(route, err); reason != "" {
					pending(reason)
				}
			}
			skipped++
			if r.refused.mark(route) {
				r.refusedAnew = true
			}
		} else {
			errs = append(errs, fmt.Errorf("add route %s: %w", route, err))
			r.unanswered = append(r.unanswered, route)
		}
		if err != nil && route.Cover {
			broken[familyOf(route.Destination.Addr())] = true
		}
		if err != nil && !route.Cover && covering {
			// tried next, before the rest of the family, so a refusal at a
			// member's own key refuses the member too
			unheld[route] = true
			var handed []Route
			members, _ := cut(coverDefaults(bare, families, unmet))
			for _, member := range members {
				if member.Cover && !wanted[member] && !held[member] {
					wanted[member] = true
					handed = append(handed, member)
				}
			}
			desiredCount += len(handed)
			add = slices.Insert(add, i+1, handed...)
		}
	}
	r.refused.end()
	// A cover goes in whole or not at all: part of one would split its
	// family's traffic between the mesh and whatever holds the rest.
	ordinary := heldRoutes()
	for _, route := range slices.SortedFunc(maps.Keys(held), compareRoutes) {
		if !route.Cover {
			continue
		}
		broke := broken[familyOf(route.Destination.Addr())]
		replaced := wanted[route] && withheld(route.Destination, ordinary, apart)
		if !broke && !replaced {
			continue
		}
		if exposes(route) {
			pending("route deletion would expose an unguarded switch key")
			continue
		}
		if err := r.plat.DelRoute(route); err != nil {
			errs = append(errs, fmt.Errorf("delete route %s: %w", route, err))
			continue
		}
		removed++
		if replaced {
			desiredCount--
		} else {
			pending("route cover is incomplete")
			skipped++
		}
		delete(held, route)
	}
	// A route of ours at a key leaves only once each route of its kind the
	// pass wants under it is held or withheld, so one that failed, waits for
	// the next pass or left with a family whose halves broke keeps it, holding
	// its destinations in the tun rather than leaving them to the host's
	// routes until a pass puts that route in.
	wants, standing := slices.Concat(desired, add), heldRoutes()
	covered := func(old Route) bool {
		return !slices.ContainsFunc(wants, func(route Route) bool {
			under := route.Cover == old.Cover && !scoped(route) && route.Destination.Bits() > old.Destination.Bits() && old.Destination.Overlaps(route.Destination)
			return under && !held[route] && !(route.Cover && withheld(route.Destination, standing, apart))
		})
	}
	for _, route := range late {
		if !covered(route) {
			pending("route retained until its replacements cover the switch key")
			held[route] = true
			continue
		}
		if err := r.plat.DelRoute(route); err != nil {
			errs = append(errs, fmt.Errorf("delete route %s: %w", route, err))
			held[route] = true
		} else {
			removed++
		}
	}
	if !captured && r.carriesUnsourced(maps.Keys(held)) {
		slog.Info("kernel is installing the routes that carry this machine's own traffic over the mesh")
	}
	// A route the platform refuses stays in the diff on purpose, because the
	// install is retried on every pass until it lands, so a node holding one
	// permanently unrepresentable route would otherwise log "added=0 removed=0"
	// once per pass for its whole life.
	if added > 0 || removed > 0 {
		slog.Info("kernel routes reconciled", "added", added, "removed", removed)
	}
	// Installed is counted rather than re-listed: the kernel held len(actual)
	// when the pass started and every add and delete above was confirmed, so
	// the sum is exact and costs no second dump.
	r.installed = held
	r.lacked = slices.DeleteFunc(slices.Clone(add), func(route Route) bool { return held[route] })
	r.stale = slices.DeleteFunc(slices.Clone(del), func(route Route) bool { return !held[route] })
	r.capturing = false
	var members []netip.Prefix
	for route := range held {
		if r.captures(route) {
			r.capturing = true
		}
		if route.Cover {
			members = append(members, route.Destination)
		}
	}
	slices.SortFunc(members, comparePrefixes)
	r.routePass = Stats{
		Held:        r.routePass.Held,
		HeldUnknown: r.routePass.HeldUnknown,
		Owed:        r.routePass.Owed,
		Members:     members,
		Holes:       holes,
		Beneath:     beneath,
		Desired:     desiredCount,
		Installed:   len(actual) - removed + added,
		Skipped:     skipped,
		Added:       added,
		Removed:     removed,
		HoldPieces:  cuts.pieces,
		HoldsWhole:  cuts.whole,
		Cover:       coveredFamilies(slices.Collect(maps.Keys(held))),
		Path:        r.pathPass(held),
	}
	if scopes != nil {
		r.routePass.HoldPieceBudget = holdPieceBudget
	}
	r.reportCover(r.routePass.Cover)
	r.reportUnderlay(holes, beneath)
	if len(bareCredit) != 0 {
		if assigned, sampled := sample.sampledAddrs(); sampled {
			for _, family := range bareCredit {
				if hasFamily(assigned, family) {
					pending("a later tun listing contradicts a bare family")
				}
			}
		}
	}
	// Handback can displace a piece after a skip, and cleanup can remove its holder.
	if len(nonlocal) != 0 && missingDisplacedPiece(r.plat, displaced, nonlocal) {
		pending("a skipped source displaced a required route")
	}
	return evaluated, errors.Join(errs...)
}

// exitNeeds reports a route without which the exit asked for does not carry the
// host's traffic: one that counts as a default, one at a key of the switch, and
// each part of whole's that the cuts and the splits made of such a route. With
// no exit asked for there is none.
func (r *Reconciler) exitNeeds(route Route, whole []Route, keys []netip.Prefix) bool {
	if r.table.Mode() == nil {
		return false
	}
	needs := func(route Route) bool { return r.captures(route) || slices.Contains(keys, route.Destination) }
	if needs(route) {
		return true
	}
	var of Route
	for _, w := range whole {
		if w == route {
			return false
		}
		part := w
		part.Destination = route.Destination
		if part == route && encloses(w.Destination, route.Destination) && (!of.Destination.IsValid() || w.Destination.Bits() > of.Destination.Bits()) {
			of = w
		}
	}
	return of.Destination.IsValid() && needs(of)
}

func missingDisplacedPiece(plat platform, displaced map[Route]bool, nonlocal map[netip.Prefix]bool) bool {
	holder, _ := plat.(interface{ holdsPiece(Route) bool })
	for piece := range displaced {
		if nonlocal[piece.Destination] && (holder == nil || !holder.holdsPiece(piece)) {
			return true
		}
	}
	return false
}

// reportUnderlay logs and records the endpoints a pass began or stopped
// cutting out of the mesh's routes and the routes it began or stopped scoping
// beneath the host's, once for each change of either set
func (r *Reconciler) reportUnderlay(holes []Hole, beneath []Beneath) {
	var around []netip.Addr
	for _, hole := range holes {
		around = append(around, hole.Endpoints...)
	}
	slices.SortFunc(around, netip.Addr.Compare)
	around = slices.Compact(around)
	var under []netip.Prefix
	for _, b := range beneath {
		under = append(under, b.Route)
	}
	began, restored := outside(around, r.cutAround), outside(r.cutAround, around)
	scoped, unscoped := outside(under, r.beneath), outside(r.beneath, under)
	r.cutAround, r.beneath = around, under
	if len(began) == 0 && len(restored) == 0 && len(scoped) == 0 && len(unscoped) == 0 {
		return
	}
	attrs := []slog.Attr{
		slog.String("cut", listed(began)), slog.String("restored", listed(restored)),
		slog.String("scoped", listed(scoped)), slog.String("unscoped", listed(unscoped)),
	}
	slog.LogAttrs(context.Background(), slog.LevelInfo, "kernel changed the endpoints it cuts out of the mesh's routes or the routes it scopes beneath the host's", attrs...)
	r.rt.Events.Emit("kernel.underlay", "", attrs...)
}

// outside is each item of these that others lacks
func outside[T comparable](these, others []T) []T {
	var out []T
	for _, item := range these {
		if !slices.Contains(others, item) {
			out = append(out, item)
		}
	}
	return out
}

// listed is items as an event's attribute carries them, none for none
func listed[T fmt.Stringer](items []T) string {
	if len(items) == 0 {
		return "none"
	}
	names := make([]string, len(items))
	for i, item := range items {
		names[i] = item.String()
	}
	return strings.Join(names, " ")
}

func (r *Reconciler) reportCover(now []Family) {
	for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
		was, is := slices.Contains(r.cover, family), slices.Contains(now, family)
		if was == is {
			continue
		}
		slog.Info("kernel changed the cover a zero route is installed as", "family", family, "installed", is)
		r.rt.Events.Emit("kernel.cover", "", slog.String("family", string(family)), slog.Bool("installed", is))
	}
	r.cover = now
}

// reportMemberless returns the zero routes of desired in families a cover
// installs as nothing, those inside ::/8 holding no NAT64 prefix, and warns
// once for each while the mesh keeps announcing it. desired holds none inside
// 0.0.0.0/8, a class schema.Unroutable names.
func (r *Reconciler) reportMemberless(desired []Route, families []Family) []Route {
	var out []Route
	for _, route := range desired {
		if !memberless(route) || !slices.Contains(families, familyOf(route.Destination.Addr())) {
			continue
		}
		out = append(out, route)
		if r.memberless.mark(route) {
			slog.Warn("kernel is not installing a route its cover holds nothing of",
				"destination", route.Destination,
				"detail", "the cover leaves ::/8 but NAT64's prefixes to the host, and every address of the route lies there")
			r.refusedAnew = true
		}
	}
	r.memberless.end()
	return out
}

// desired projects one forwarding table snapshot onto the routes the kernel
// can hold. The peer is dropped here: it says the route exists, not where it
// goes, because the mesh picks the peer after the kernel hands over the
// packet.
func (r *Reconciler) desired(snapshot []sadr.Route[*netstack.Peer], network passNetwork) []Route {
	return r.projected(snapshot, network, false)
}

func (r *Reconciler) projected(snapshot []sadr.Route[*netstack.Peer], network passNetwork, sourced bool) []Route {
	capacity := len(snapshot)
	if !sourced {
		capacity += len(r.rt.Overlay)
	}
	out := make([]Route, 0, capacity)
	// the throw rows stand with the policy rules that read them, which linux
	// alone has, and the overlay holds with them or with a platform writing
	// the holds apart from the tun, which darwin's on lo0 is
	exit, policy, steered := r.exit(), r.rules != nil, r.table.steers()
	apart := r.keyer != nil
	// Only explicit wildcard sources can alias an unsourced kernel key.
	// Allocate their index lazily, keeping ordinary source-free passes unchanged.
	var wildcards map[netip.Prefix]int
	// rootSources is each source of a learned ::/0 mode 2 installs, and
	// defaults each route that counts with the source it was learned from
	var rootSources []netip.Prefix
	var defaults []Route
	leftOut := false
	for _, entry := range snapshot {
		// the host's kernel holds every address cap.table assigns as one of its
		// own already, so the mirror copies no entry for one this node does not
		// originate, and an overlay prefix equal to such an address still gets its
		// hold from overlayHolds where no carve-out equals it
		if entry.Value == netstack.Assigned {
			continue
		}
		destination, ok := canonicalPrefix(entry.Destination)
		if !ok {
			continue
		}
		if reason, whole := schema.Unroutable(destination); whole {
			if !sourced && r.warned.mark(Route{Destination: destination}) {
				slog.Warn("kernel is not installing a prefix the mesh cannot carry",
					"destination", destination, "detail", reason)
			}
			continue
		}
		// Local inside the overlay is a hold unless a connected main route
		// takes this node's own site, where the mirror throws to main.
		unreachable := entry.Value == netstack.Unreachable || entry.Value == netstack.Local
		route := Route{
			Destination: destination,
			Metric:      routeMetric(destination, unreachable),
			Unreachable: unreachable,
		}
		counts := r.captures(route)
		// A hold or this node's own entry that counts as a default is declined,
		// since an unreachable route of that width would answer every lookup of
		// the host's own traffic that ends at it with an error. RFC 8966 section
		// 3.5.4 is kept for it by the mesh's own lookup, for each tun read no
		// steering policy takes past it.
		// An exit declines every learned route that counts, capture allowed or
		// not: with another exit's default in this table, on linux what comes
		// from its own prefixes would take it into the tun at 5430 and out of
		// that exit (routing.md, where a lookup ends on Linux). The two
		// defaults of a path it names go in below, beside ownFlowRules.
		// Mode 3 declines every route that counts as well, and installs its
		// own two defaults below in their place: what such a route covers
		// would otherwise leave by an exit the path does not name.
		// Declined defaults must not affect source selection or wildcard matching.
		if counts && (sourced || unreachable || !r.capture || exit || steered || r.table.decline) {
			continue
		}
		// This node's own prefix outside the overlay is a throw. Inside it,
		// only a connected main route for the same prefix can replace the
		// hold with a throw. Without policy rules nothing reads a throw.
		if entry.Value == netstack.Local && (!schema.InsideOverlay(destination, r.rt.Overlay) ||
			policy && !entry.Source.IsValid() && r.ownSiteMainRoute(destination, network.network)) {
			if !policy {
				continue
			}
			route.Unreachable, route.Throw = false, true
		}
		if entry.Source.IsValid() {
			source, ok := canonicalPrefix(entry.Source)
			if !ok || source.Addr().Is4() || destination.Addr().Is4() {
				// the IPv4 FIB has no source-specific lookup, and installing
				// such a route as an ordinary one would steal traffic from
				// every other source. Report it and leave it to the mesh's
				// own table, where forwarding still honors it.
				if r.warned.mark(Route{Destination: destination, Source: entry.Source}) {
					slog.Warn("kernel cannot install source-specific IPv4 route",
						"destination", destination, "source", entry.Source)
				}
				continue
			}
			if policy && !sourced && source.Bits() > 0 && !counts {
				continue
			}
			if r.leavesOut(source, destination) {
				if r.warned.mark(Route{Destination: destination, Source: source}) {
					slog.Warn("kernel is not installing a route whose source holds the unspecified address but not every IPv6 address of the tun",
						"destination", destination, "source", source,
						"detail", "the traffic it would carry goes where the routes that stand and any kill switch send it")
				}
				leftOut = leftOut || counts
				continue
			}
			if source.Bits() > 0 {
				route.Source = source
			}
			if counts {
				defaults = append(defaults, route)
			}
			switch {
			case source.Bits() == 0 || !counts || r.table.Mode() == nil:
			case r.sourcer != nil && destination.Bits() == 0:
				rootSources = append(rootSources, source)
			case r.sourcer == nil && r.ownsAddressIn(source):
				route.Source = netip.Prefix{}
			}
			if !route.Source.IsValid() && wildcards == nil {
				wildcards = make(map[netip.Prefix]int)
				for i, held := range out {
					if held.Destination.Addr().Is6() && !held.Source.IsValid() {
						wildcards[held.Destination] = i
					}
				}
			}
		} else if counts {
			defaults = append(defaults, route)
		}
		if wildcards != nil && destination.Addr().Is6() && !route.Source.IsValid() {
			if i, exists := wildcards[destination]; exists {
				// Among eligible entries, explicit ::/0 outranks no source,
				// including when it holds a destination the plain peer offers.
				if entry.Source.IsValid() {
					out[i] = route
				}
				continue
			}
			wildcards[destination] = len(out)
		}
		out = append(out, route)
	}
	if sourced {
		return out
	}
	r.warned.end()
	r.pickable, r.defaultLeftOut, r.defaultStrayed = nil, leftOut, r.sourcer == nil && r.strays(defaults)
	if r.sourcer != nil {
		r.pickable = r.pickPreferred(rootSources)
	}
	if len(r.pickable) > 0 {
		out = append(out, unsourcedDefault(r.pickable[0]))
	}
	out = r.withEntries(out)
	if policy || apart {
		out = r.overlayHolds(out, network.carved)
	}
	if policy {
		out = r.carveThrows(out, network.carved, snapshot)
	}
	if steered {
		out = r.steeredDefaults(out)
	}
	return out
}

// ownSiteMainRoute requires the actual main lookup to reach this link's
// connected route before letting the overlay rule throw past the mesh
func (r *Reconciler) ownSiteMainRoute(destination netip.Prefix, network NetworkState) bool {
	looker, ok := r.plat.(looker)
	if !ok {
		return false
	}
	family := network.IPv4
	if destination.Addr().Is6() {
		family = network.IPv6
	}
	for _, link := range family.Links {
		if link.Name == Loopback {
			continue
		}
		for _, address := range link.Prefixes {
			if address.Masked() != destination {
				continue
			}
			probe := lastAddress(destination).Prev()
			for slices.ContainsFunc(link.Prefixes, func(p netip.Prefix) bool { return p.Addr() == probe }) {
				probe = probe.Prev()
			}
			if !destination.Contains(probe) || probe == destination.Addr() {
				continue
			}
			answers, err := looker.lookups([]RouteRead{{Destination: probe, Mark: schema.UnderlayMark}})
			if err != nil {
				if r.warned.mark(Route{Destination: destination}) {
					slog.Warn("kernel cannot verify the main route for this node's site", "destination", destination, "error", err)
				}
				return false
			}
			route := answers[0].Route
			if answers[0].Err != nil || route.Table != uint32(schema.TableMain) || route.Prefix != destination || route.Type != "unicast" {
				continue
			}
			if slices.ContainsFunc(route.NextHops, func(hop NextHop) bool {
				return hop.Device == link.Name && !hop.Gateway.IsValid() && !hop.Dead && !hop.LinkDown
			}) {
				return true
			}
		}
	}
	return false
}

// overlayHolds adds an unreachable hold to the pass's routes, once, for each
// prefix of the overlay that no carve-out equals. The loader refuses an
// overlay prefix holding an address of a class schema.Unroutable names
// (egress.Border.Validate), the unspecified addresses among them, so no hold
// sits at a key of those classes or counts as a default. A lookup the walk
// ends at the hold is refused (routing.md, where a lookup ends on Linux and on
// macOS), where without it an overlay destination no route of the mesh covers
// would follow an exit's default into the mesh, or leave by the host's routes,
// which on a host whose uplink shares the space carries it to a stranger
// holding the same address.
func (r *Reconciler) overlayHolds(out []Route, carved []netip.Prefix) []Route {
	for _, entry := range r.rt.Overlay {
		destination, ok := canonicalPrefix(entry.Prefix)
		if !ok || slices.Contains(carved, destination) {
			continue
		}
		hold := Route{Destination: destination, Metric: holdMetric, Unreachable: true}
		if !slices.Contains(out, hold) {
			out = append(out, hold)
		}
	}
	return out
}

// carveThrows adds a throw to the pass's routes, once, for each carve-out, so
// a lookup inside it that no route of the mesh answers goes on to the rules
// after the mesh's table and meets main's route for the link. A carve-out
// lies inside an overlay prefix, so it holds no address of a class either. An
// entry of the mesh's table for the carve-out's own prefix and every source
// keeps the prefix in the mesh where desired installs it, which it does not for
// an address cap.table assigns.
func (r *Reconciler) carveThrows(out []Route, carved []netip.Prefix, snapshot []sadr.Route[*netstack.Peer]) []Route {
	for _, destination := range carved {
		throw := Route{Destination: destination, Metric: holdMetric, Throw: true}
		held := slices.ContainsFunc(snapshot, func(entry sadr.Route[*netstack.Peer]) bool {
			prefix, ok := canonicalPrefix(entry.Destination)
			return ok && prefix == destination && !entry.Source.IsValid() && entry.Value != netstack.Assigned
		})
		if !held && !slices.Contains(out, throw) {
			out = append(out, throw)
		}
	}
	return out
}

// exit reports whether this node is an exit, as schema.Exit says
func (r *Reconciler) exit() bool {
	return schema.ExitOf(r.rt.Advertised, r.rt.Announced, r.rt.EgressSegment, r.rt.Overlay).Is()
}

// ownFlows reports whether the table in force sends this exit's own new flows
// alone over its path, as exitView.ownFlows does where the pass judges the mode
func (r *Reconciler) ownFlows() bool {
	mode := r.table.Mode()
	return mode != nil && exitView{on: true, anExit: r.exit(), fallback: mode.Refuses()}.ownFlows()
}

// localPorts is the range of the host's new flows as Runtime.LocalPorts reads
// it now, the zero value beside an error
func (r *Reconciler) localPorts() (Ports, error) {
	if r.rt.LocalPorts == nil {
		return Ports{}, errors.New("kernel: this node is an exit and nothing reads the ports the host gives its own flows, so none takes the path")
	}
	ports, err := r.rt.LocalPorts()
	if err != nil {
		return Ports{}, err
	}
	return ports, nil
}

// limitedBroadcast is the one entry the darwin kernel installs that carries no
// flag separating it from a route of ours: scoped, RTF_STATIC, and leaving
// through the interface itself, the same shape that backend writes.
var limitedBroadcast = netip.MustParsePrefix("255.255.255.255/32")

// holdMetric is where a retraction sits among the routes to the same prefix:
// last. A lookup is longest prefix first and only then by metric, so a hold
// still outranks the covering route it exists to keep a packet away from,
// while anything else holding that exact prefix wins.
const holdMetric = ^uint32(0)

// routeMetric is the value the kernel will actually hold, so a dump compares
// equal to what was installed: a hold's, or the kernel's own default, which
// differs by family. Both the reconciler and the darwin backend answer through
// here, because darwin's FIB keeps no metric and mirrors this onto every route
// it decodes: two answers to the same question make a diff that adds and
// deletes the same route on every pass.
func routeMetric(destination netip.Prefix, unreachable bool) uint32 {
	switch {
	case unreachable:
		return holdMetric
	case !destination.Addr().Is4():
		return defaultIPv6Metric
	}
	return 0
}

// diffRoutes reports the routes the kernel is missing and the reconciler's
// own routes it still holds that the mesh no longer wants. Both results are
// sorted so a pass is reproducible and its log lines are stable.
//
// scopes says which routes this platform files under interface scope, which on
// darwin is how the kernel keys them and everywhere else is nothing. A desired
// route is compared under the scope it would be installed with, and a route
// read back under the scope the kernel actually holds, so the two agree for
// every route this reconciler installed. They disagree only for a scoped route
// it did not install, and that has to be replaced rather than accepted: an
// unbound lookup reaches a scoped route only where its longest unscoped match
// leaves by the tun, so leaving one in place of an unscoped route the mesh
// asked for strands what that route should carry, which the diff would never
// notice again.
func diffRoutes(desired, actual []Route, scopes func(Route) bool) (add, del []Route) {
	if scopes == nil {
		scopes = func(Route) bool { return false }
	}
	wanted := func(r Route) Route { r.Scoped = scopes(r); return r }
	held := func(r Route) Route { return r }
	want := make(map[Route]bool, len(desired))
	for _, route := range desired {
		want[wanted(route)] = true
	}
	have := make(map[Route]bool, len(actual))
	for _, route := range actual {
		have[held(route)] = true
	}
	emitted := make(map[Route]bool, len(desired)+len(actual))
	for _, route := range desired {
		if k := wanted(route); !have[k] && !emitted[k] {
			emitted[k] = true
			add = append(add, route)
		}
	}
	clear(emitted)
	for _, route := range actual {
		if k := held(route); !want[k] && !emitted[k] {
			emitted[k] = true
			del = append(del, route)
		}
	}
	slices.SortFunc(add, compareRoutes)
	slices.SortFunc(del, compareRoutes)
	return add, del
}

func boolOrder(b bool) int {
	if b {
		return 1
	}
	return 0
}

func compareRoutes(a, b Route) int {
	return cmp.Or(
		comparePrefixes(a.Destination, b.Destination),
		compareSourceSpecificity(a.Source, b.Source),
		cmp.Compare(a.Metric, b.Metric),
		cmp.Compare(boolOrder(a.Unreachable), boolOrder(b.Unreachable)),
		cmp.Compare(boolOrder(a.Throw), boolOrder(b.Throw)),
		cmp.Compare(boolOrder(a.Scoped), boolOrder(b.Scoped)),
	)
}

func comparePrefixes(a, b netip.Prefix) int {
	return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
}

// compareSourceSpecificity prefers the longer source at equal destinations
// (RFC 9079 section 4). An existing scoped route or a previous refusal
// tried first can give a wider source the slot on darwin.
func compareSourceSpecificity(a, b netip.Prefix) int {
	return cmp.Or(cmp.Compare(b.Bits(), a.Bits()), a.Addr().Compare(b.Addr()))
}

// listTun is the tun's addresses where the address step read none and a route
// asks for them. A listing that fails fails no pass.
func (r *Reconciler) listTun() (tun []netip.Prefix, listed bool) {
	tun, err := r.plat.Addrs()
	if err != nil {
		r.warnUnlisted(err)
		return nil, false
	}
	r.unlisted = false
	return tun, true
}

// warnUnlisted logs a listing that no address of cap.table's asked for, once
// until one answers
func (r *Reconciler) warnUnlisted(err error) {
	if !r.unlisted {
		slog.Warn("kernel could not list the tun's addresses, so it keeps what the last listing found",
			"interface", r.rt.Interface, "err", err)
	}
	r.unlisted = true
}

// applyAddresses brings the link to the configured addresses. The only ones it
// removes are recorded in owned: an address on the link that is not configured
// and not recorded belongs to somebody else. It returns the link's addresses
// as the pass leaves them, another writer's among them, and whether it listed
// them: modes 2 and 3, and every pass on a covering platform, which skips a
// route of a family the link holds no address of, read them even where
// cap.table assigns nothing. A listing that serves the covering platform's
// read alone fails no pass (warnUnlisted).
func (r *Reconciler) applyAddresses() (tun []netip.Prefix, listed bool, err error) {
	r.assigned = nil
	_, covering := r.plat.(coverer)
	bareOnly := len(r.addresses) == 0 && len(r.owned) == 0 && r.table.Mode() == nil
	if bareOnly && !covering {
		return nil, false, nil
	}
	actual, err := r.plat.Addrs()
	if err != nil && bareOnly {
		r.warnUnlisted(err)
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("list addresses: %w", err)
	}
	r.unlisted = false
	// an address of ours the listing does not show as it was added is no longer this reconciler's, whatever holds its prefix later
	for prefix := range r.owned {
		if !slices.Contains(actual, prefix) {
			slog.Warn("kernel no longer owns an address it added, which the tun does not hold as added", "interface", r.rt.Interface, "address", prefix)
			delete(r.owned, prefix)
		}
	}
	keysByLength := func(netip.Addr) bool { return false }
	if p, ok := r.plat.(lengthKeyer); ok {
		keysByLength = p.keysByLength
	}
	var relengthed, stale []netip.Prefix
	for prefix := range r.owned {
		if slices.Contains(r.addresses, prefix) {
			continue
		}
		if !keysByLength(prefix.Addr()) && slices.ContainsFunc(r.addresses, func(wanted netip.Prefix) bool { return wanted.Addr() == prefix.Addr() }) {
			relengthed = append(relengthed, prefix)
		} else {
			stale = append(stale, prefix)
		}
	}
	slices.SortFunc(relengthed, comparePrefixes)
	slices.SortFunc(stale, comparePrefixes)
	// before the adds, so an address of ours given another length is replaced rather than left as another writer's
	removed, errs := r.release(relengthed, actual)
	for _, prefix := range removed {
		slog.Info("kernel address removed", "interface", r.rt.Interface, "address", prefix)
		r.changed = true
	}
	have := make(map[netip.Prefix]bool, len(actual))
	held := make(map[netip.Addr]netip.Prefix, len(actual))
	for _, prefix := range actual {
		// a stale prefix at a wanted address is ours at another length on a platform that keeps the two apart
		if slices.Contains(removed, prefix) || slices.Contains(stale, prefix) {
			continue
		}
		have[prefix] = true
		held[prefix.Addr()] = prefix
		// the kernel puts a link-local address on the tun itself, and RFC 4291 section 2.5.6 has nothing forwarded to its network
		if r.owned[prefix] || len(r.rt.Classes) == 0 || prefix.Addr().Is6() && prefix.Addr().IsLinkLocalUnicast() {
			continue
		}
		if class, ok := ConnectedNoneClass(prefix, r.rt.Overlay, r.rt.Classes); ok && r.warnedConnected.mark(prefix) {
			slog.Warn("kernel is leaving an address it does not own whose network reaches a none class outside overlay",
				"interface", r.rt.Interface, "address", prefix, "class", class.From, "fix", "delete the address")
		}
	}
	for _, prefix := range r.addresses {
		if have[prefix] {
			continue
		}
		// An address the listing shows at another length is left to whoever
		// holds it: darwin's SIOCAIFADDR would rewrite that entry in place
		// and linux refuses an IPv6 address held at any length. Only an
		// address the reconciler added itself is ever removed, and ranet3
		// attaches to a tun it did not necessarily create.
		if existing, taken := held[prefix.Addr()]; taken {
			if r.warnedAddrs.mark(prefix) {
				slog.Warn("kernel is leaving an address another writer holds",
					"interface", r.rt.Interface, "address", prefix, "held_as", existing)
			}
			continue
		}
		if err := r.plat.AddAddr(prefix); err != nil {
			errs = append(errs, fmt.Errorf("add address %s: %w", prefix, err))
			continue
		}
		r.changed = true
		r.assigned = append(r.assigned, prefix)
		// the platform holds no evidence that its own request created the entry, which stays whoever's it is
		if r.custody != nil && !r.custody.claimed(prefix) {
			if r.warnedAddrs.mark(prefix) {
				slog.Warn("kernel assigned an address it cannot prove it created, so it never removes it",
					"interface", r.rt.Interface, "address", prefix)
			}
			continue
		}
		slog.Info("kernel address assigned", "interface", r.rt.Interface, "address", prefix)
		r.owned[prefix] = true
	}
	// the rest after the adds, so a renumbered tun is never left without an IPv4 address
	// linux flushes every IPv4 route out of a device that has none, another writer's among them
	gone, failed := r.release(stale, actual)
	errs = append(errs, failed...)
	for _, prefix := range gone {
		slog.Info("kernel address removed", "interface", r.rt.Interface, "address", prefix)
		r.changed = true
	}
	r.warnedAddrs.end()
	r.warnedConnected.end()
	tun = slices.DeleteFunc(slices.Clone(actual), func(prefix netip.Prefix) bool {
		return slices.Contains(removed, prefix) || slices.Contains(gone, prefix)
	})
	return append(tun, r.assigned...), true, errors.Join(errs...)
}

// mendDownSet lists the rules once more after the last withdrawal for cause,
// which no pass follows, and restores missing down rules, including those
// another writer deleted between the withdrawal's listing and its writes
func (r *Reconciler) mendDownSet(cause error) error {
	if r.rules == nil || !r.leavesDownSet(cause) {
		return nil
	}
	held, err := r.rules.Rules()
	if err != nil {
		return fmt.Errorf("list rules: %w", err)
	}
	var errs []error
	for _, rule := range r.downSet() {
		if rule.Priority == priorityDownMain {
			refusal, _ := pairOf(rule.To)
			if !slices.Contains(held, refusal) {
				if slices.Contains(held, rule) {
					if err := r.rules.DelRule(rule); err != nil {
						errs = append(errs, fmt.Errorf("delete rule %s: %w", rule, err))
					}
				}
				continue
			}
		}
		if slices.Contains(held, rule) {
			continue
		}
		if err := r.rules.AddRule(rule); err != nil {
			errs = append(errs, fmt.Errorf("add rule %s: %w", rule, err))
			continue
		}
		held = append(held, rule)
	}
	return errors.Join(errs...)
}

// errStopped is the cause of a withdrawal the control socket's stop asks for
var errStopped = errors.New("stopped over the control socket")

// withdraw removes what this reconciler holds for a stop of cause: every route
// still carrying its marker, every address it added itself, and the kill
// switch it manages, an earlier run's too, but where cause is ErrMeshFailed or
// ErrStartRefused, the capability in force asks for the switch and nobody
// disabled the reconciler, which a down does too. That switch it leaves,
// listing it only to say in a warning, and in left, whether one is there. A
// switch another process manages stays whole after any cause (enterSwitch).
// Routes are read back rather than remembered, so routes an earlier crashed
// instance left behind go with them.
//
// Where it cannot read who manages the switch, or no process is known to, the
// switch stays, and beside a rule of the switch's everything else too
// (leaveUnread).
//
// Where the sourced part does not let the rest follow, nothing else goes. A
// warning, and after ErrMeshFailed left too, then names a switch that is still
// there, or that the listing could not read, even if the capability asks for
// none or the reconciler is disabled. After ErrStartRefused it names the
// sourced failure too, since the rules stand beside that switch. The retries of
// a stop over the control socket do not warn again. No warning calls a switch
// this process's own whose manager could not be read, and the error names it
// first.
//
// What the rules become is withdrawRules'. A family whose rules did not all
// go as asked keeps its routes, and the error says so.
// The rules go first, and the routes after them. A rule of the switch's that
// stays is named with the commands that delete it (nameSwitchRules).
func (r *Reconciler) withdraw(cause error) error {
	failure, leaves := StopLeaves(cause)
	unread := r.enterStop()
	whole, switchErr := r.leaveUnread(unread, func() bool {
		// rules that do not list the sourced part meets first, which refuses its pairs then and lets nothing else go
		held, err := r.rules.Rules()
		return err == nil && takesRules(held)
	})
	if whole {
		r.countHeld(r.rules.Rules())
		return switchErr
	}
	safe, sourcedErr := r.withdrawSourced()
	if !safe {
		switch {
		case r.sw == nil || r.fallbackClear || r.switchElsewhere || switchErr != nil:
		case errors.Is(cause, ErrMeshFailed):
			r.left = r.leaveSwitch(failure)
		case cause != errStopped || !r.switchNamed:
			r.switchNamed = r.leaveSwitch("the sourced withdrawal failed") != nil
		}
		r.nameSwitchRules(cause)
		if switchErr != nil {
			// on one line with the switch, since the command shows the first line of an error alone
			return fmt.Errorf("%w, and the withdrawal failed: %w", switchErr, sourcedErr)
		}
		return sourcedErr
	}
	// Asked again right ahead of the switch's first delete, since the sourced part takes its time. Where nobody could say before, the
	// switch's rules alone are listed again, since one of them can have come. One that comes behind this listing can still go with the
	// others.
	if unread == nil {
		unread = r.enterStop()
	}
	// one listing decides whether the rules stay and is the one they are deleted by
	var listed []Rule
	var listErr error
	if r.rules != nil {
		listed, listErr = r.rules.Rules()
	}
	if whole, switchErr = r.leaveUnread(unread, func() bool { return listErr != nil || takesRules(listed) }); whole {
		r.countHeld(listed, listErr)
		return errors.Join(switchErr, sourcedErr)
	}
	r.report(nil)
	r.reportExit(nil)
	// what an earlier process left in the table of captured entries is read while a rule still tells of it
	steerErr := r.bringSteer(&ruleView{r: r, rules: listed}, &exitView{})
	kept, rules, added, errs := r.withdrawRules(cause, listed, listErr)
	if sourcedErr != nil {
		errs = append(errs, sourcedErr)
	}
	if !r.routePass.HeldUnknown {
		steerErr = errors.Join(steerErr, r.dropSteer(r.standing, exitView{}))
	}
	if steerErr != nil {
		errs = append(errs, steerErr)
	}
	if switchErr != nil {
		// ahead of the others, since the command shows the first line of an error alone
		errs = slices.Insert(errs, 0, switchErr)
	}
	for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
		if kept[family] {
			errs = append(errs, fmt.Errorf("left the %s routes and every %s rule not deleted in place", family, family))
		}
	}
	routes, err := r.plat.Routes()
	// the capture stands where the listing failed or a capturing route's delete does
	r.capturing = r.capturing && err != nil
	if err != nil {
		errs = append(errs, fmt.Errorf("list routes: %w", err))
	}
	withdrawn := 0
	var stayed []Route
	for _, route := range routes {
		if !kept[familyOf(route.Destination.Addr())] {
			err := r.plat.DelRoute(route)
			if err == nil {
				withdrawn++
				continue
			}
			errs = append(errs, fmt.Errorf("delete route %s: %w", route, err))
		}
		r.capturing = r.capturing || r.captures(route)
		stayed = append(stayed, route)
	}
	// where the listing failed, what the last pass left stands as told. The
	// routes whose delete failed stay, and the listing read every add.
	if err == nil {
		r.unanswered = nil
		r.installed = make(map[Route]bool, len(stayed))
		for _, route := range stayed {
			r.installed[route] = true
		}
		if sink, ok := r.src.(InstalledSink); ok {
			sink.Installed(stayed)
		}
	}
	// An address is removed only while the link still carries exactly what was
	// installed. darwin's SIOCDIFADDR matches on the address alone, so another
	// writer that rewrote ours under a different prefix length, which its
	// SIOCAIFADDR upsert lets it do, would otherwise have its entry taken away
	// by this shutdown. applyAddresses reads the link back rather than
	// trusting the record for the same reason, and refuses on the same
	// failure: a readback that did not happen is not one that said yes.
	held, err := r.plat.Addrs()
	addresses := slices.SortedFunc(maps.Keys(r.owned), comparePrefixes)
	if err != nil {
		errs = append(errs, fmt.Errorf("list addresses: %w", err))
		slog.Warn("kernel is leaving every address it installed, the link would not read back",
			"interface", r.rt.Interface, "addresses", len(addresses))
		addresses = nil
	}
	removed, failed := r.release(addresses, held)
	errs = append(errs, failed...)
	// the switch goes after the rules and the routes, so it holds the host's traffic while they go
	if sw := r.sw; sw != nil && !r.fallbackClear && switchErr == nil {
		asked := leaves && r.table.writesFallback() && r.enabled.Load()
		if asked && !r.switchElsewhere {
			var ways []any
			if errors.Is(cause, ErrStartRefused) {
				ways = r.waysPastRefusal()
			}
			if r.left = r.leaveSwitch(failure, ways...); r.left == nil {
				then := "so the host's traffic leaves by its routes"
				if kept[FamilyIPv4] || kept[FamilyIPv6] {
					then = "and could not withdraw every rule, so one that stands can still refuse the host's traffic"
				}
				slog.Warn("kernel found no kill switch to leave after "+failure+", "+then, "where", sw.form().where, "state", r.fallbackState)
			}
		} else {
			if err := r.deleteSwitch(); err != nil && !errors.Is(err, errNoNFTables) {
				r.forgetRefusals()
				errs = append(errs, fmt.Errorf("delete the kill switch, %s: %w", sw.form().where, err))
			} else {
				r.fallbackClear, r.fallbackDropped, r.fallbackBytes = true, 0, 0
				// what another run left fails no withdrawal
				r.tellRefusals(sw)
			}
			if asked {
				// the claim has warned of it, and the capability goes on asking for one
				r.left = fmt.Errorf("a kill switch it does not manage may still stand, %s", sw.form().where)
			} else {
				r.reportFallbackState(nil)
			}
		}
	} else if sw != nil && r.refusalsLeft != "" {
		// the next withdrawal looks again for what the last one found
		r.tellRefusals(sw)
	}
	// behind the delete of the chains, so the ways name them only where they stand
	if manager, ok := r.sw.(switchManager); ok && !manager.managesSwitch() || kept[FamilyIPv4] || kept[FamilyIPv6] {
		r.nameSwitchRules(cause)
	}
	if r.table.Sourced != nil && r.dropHold.Load() && len(errs) == 0 {
		clear, ok := r.plat.(interface{ clearSourcedStanding() error })
		if !ok {
			errs = append(errs, fmt.Errorf("sourced standing withdrawal is unavailable on this platform"))
		} else if err := clear.clearSourcedStanding(); err != nil {
			errs = append(errs, err)
		}
	}
	// Every count is of something that left, so a line reporting nothing
	// removed is a shutdown that removed nothing. A pass of a stopped reconciler
	// logs only where it wrote.
	if !logsOnlyAWrite(cause) || withdrawn+len(removed)+rules+added > 0 {
		slog.Info("kernel reconciler withdrawn", "routes", withdrawn, "addresses", len(removed), "rules", rules, "held", r.routePass.Held)
	}
	return errors.Join(errs...)
}

// countHeld records the count of the pairs that stand by the listing held, for
// a withdrawal that leaves everything (leaveUnread), or that the count is not
// known where that listing failed for err
func (r *Reconciler) countHeld(held []Rule, err error) {
	r.routePass.Held, r.routePass.HeldUnknown = heldPairs(held), err != nil
}

// deleteSwitch deletes the switch behind a withdrawal's rules, and where the
// withdrawal's claim ahead of them found no switch of this process's it only
// ends the watch on the chains. Whatever may be taken since stands with the
// rules that stayed, and either without the other closes or opens the host.
func (r *Reconciler) deleteSwitch() error {
	if manager, ok := r.sw.(switchManager); ok && r.switchElsewhere {
		return manager.unwatchFallback()
	}
	return r.sw.deleteFallback()
}

// withdrawSourced takes the sourced part ahead of the rest of a withdrawal, a
// removed key's or the admission of the one in force, and reports whether the
// rest is safe to follow. An error can come with either.
func (r *Reconciler) withdrawSourced() (safe bool, err error) {
	if err := r.cleanupSourcedKey(); err != nil {
		return false, err
	}
	if r.table.Sourced == nil {
		return true, nil
	}
	withdraw, ok := r.plat.(interface {
		withdrawSourcedAdmission(*Reconciler) (bool, error)
	})
	if !ok {
		return false, fmt.Errorf("sourced withdrawal is unavailable on this platform")
	}
	safe, err = withdraw.withdrawSourcedAdmission(r)
	if !safe {
		r.sourcedFailure(err)
	}
	return safe, err
}

// leaveSwitch lists the kill switch a stop leaves after a failure, warns that
// it stands or could not be listed, and returns the same for the stop's answer,
// nil where none is there. One it cannot list it leaves too. Either warning
// carries ways.
func (r *Reconciler) leaveSwitch(failure string, ways ...any) error {
	form := r.sw.form()
	attrs := []any{"where", form.where, "state", r.fallbackState}
	held, err := r.sw.holdsFallback()
	switch {
	case err != nil:
		slog.Warn("kernel is leaving any kill switch there after "+failure+", which it could not list", append(append(attrs, "err", err), ways...)...)
		return fmt.Errorf("its kill switch may still stand, %s, which could not be listed: %w", form.where, err)
	case held:
		slog.Warn("kernel is leaving its kill switch after "+failure, append(attrs, ways...)...)
		return fmt.Errorf("its kill switch still stands, %s", form.where)
	}
	return nil
}

// waysPastRefusal gives the warning of the switch a refused start leaves, where
// no node stays to ask, two attributes more than any other: how the switch
// treats the host's traffic, which only a pass that read its chains back as
// written can tell, and the ways past the refusal, with the commands for the
// switch's rules where the withdrawal ahead of it left one
func (r *Reconciler) waysPastRefusal() []any {
	detail := "this start did not read the switch back as written, so the host's own traffic may leave by a link outside the mesh"
	if r.fallbackChained {
		// the chains alone bear this out, whatever rule of the switch was missing beside them
		detail = "the last pass read the switch's chains back as written, so while nothing changes them the host's own traffic leaves by no link outside the mesh but for what they pass"
	}
	byHand := ": " + r.sw.form().fix
	if _, ruled := r.sw.(switchManager); ruled {
		rules, left := r.mayLeaveSwitchRules()
		if !left {
			rules = ""
		}
		byHand = ", " + rulesThenChains(rules, r.sw.form().fix)
	}
	return []any{"detail", detail,
		"fix", "remove the cause and start again, or start on a file without cap.table.sourced, which takes the switch over, " +
			"or deletes it if that start asks for none. To open the host by hand instead, with RANet3 stopped" + byHand}
}

// leavesDownSet reports whether a withdrawal for cause leaves the down set: a
// stop has a cause, and a withdrawal with none, which only a test asks for,
// takes the down set with the rest, as DropHold has the operator's stop do
func (r *Reconciler) leavesDownSet(cause error) bool {
	return cause != nil && !r.dropHold.Load()
}

// logsOnlyAWrite reports whether a withdrawal for cause logs only where it
// wrote: a pass of a stopped reconciler, which runs at every wake, does
func logsOnlyAWrite(cause error) bool { return cause == errStopped }

// withdrawRules brings this reconciler's rules, which held lists, to what a
// stop of cause leaves: it brings the down rules to the down set where the stop
// leaves it, in the order a start that stages writes them (rePair), so a
// withdrawal that finds the kernel as the stop asks writes nothing, and deletes
// every other rule of its protocol in withdrawOrder. Where the listing failed
// for listErr it adds each refusal before its lookup, trying the lookup's delete if the refusal fails.
// Rules go the same way routes do, read back under this reconciler's own
// protocol rather than remembered, so one an earlier instance left behind
// leaves with them. A family whose down set did not all go in, or
// whose rules could not all be listed or deleted, is kept: it keeps every rule
// not deleted. It records the count of the pairs that stand, or that the count
// is not known where the rules could not be listed, and returns the families
// kept, the rules deleted and the rules added.
func (r *Reconciler) withdrawRules(cause error, held []Rule, listErr error) (kept map[Family]bool, deleted, added int, errs []error) {
	kept = map[Family]bool{}
	r.released = false
	if r.rules == nil {
		r.routePass.Held, r.routePass.HeldUnknown = 0, false
		return kept, 0, 0, nil
	}
	r.derived.Store(nil)
	if listErr != nil {
		errs = append(errs, fmt.Errorf("list rules: %w", listErr))
		kept[FamilyIPv4], kept[FamilyIPv6] = true, true
	} else {
		r.noteDeleted(held)
	}
	leaves := r.leavesDownSet(cause)
	v := &ruleView{r: r, rules: held, broken: listErr != nil}
	if leaves {
		v.held = heldOverlay(r.rt.Overlay, r.readNetwork().carved)
	}
	down := downRules(v.held)
	switch {
	case listErr != nil:
		refusalStands := false
		for _, rule := range down {
			if rule.Priority == priorityDownMain && !refusalStands {
				continue
			}
			err := r.rules.AddRule(rule)
			if rule.Priority == priorityDownRefused {
				refusalStands = err == nil
				if !refusalStands {
					_, lookup := pairOf(rule.To)
					if delErr := r.rules.DelRule(lookup); delErr != nil {
						errs = append(errs, fmt.Errorf("delete rule %s: %w", lookup, delErr))
					}
				}
			}
			if err != nil {
				errs = append(errs, fmt.Errorf("add rule %s: %w", rule, err))
				continue
			}
			added++
		}
	case leaves:
		r.rePair(v)
		for _, rule := range down {
			if rule.Priority != priorityDownRefused || !v.broken && v.has(rule) {
				continue
			}
			_, lookup := pairOf(rule.To)
			// a broken view cannot tell which refusals stand
			// so it tries the delete of each lookup it reaches
			// each delete still reads the rules first, as every DelRule does
			// a lookup gone beside a refusal that stands leaves the refusal to answer, which is stricter
			// the next pass that reads the rules, or mendDownSet, adds that lookup back
			if v.broken {
				if err := r.rules.DelRule(lookup); err != nil {
					v.errs = append(v.errs, fmt.Errorf("delete rule %s: %w", lookup, err))
				}
			} else {
				v.del(lookup)
			}
		}
		errs = append(errs, v.errs...)
		held, added, deleted = v.rules, v.added, v.removed
		for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
			kept[family] = slices.ContainsFunc(down, func(rule Rule) bool { return rule.Family == family && !v.has(rule) }) ||
				slices.ContainsFunc(held, func(rule Rule) bool { return rule.Family == family && isDownRule(rule) && !slices.Contains(down, rule) })
		}
	}
	standing := []Rule{}
	for _, rule := range withdrawOrder(held) {
		if leaves && isDownRule(rule) {
			standing = append(standing, rule)
			continue
		}
		if !kept[rule.Family] {
			err := r.rules.DelRule(rule)
			if err == nil {
				deleted++
				continue
			}
			errs = append(errs, fmt.Errorf("delete rule %s: %w", rule, err))
			kept[rule.Family] = true
		}
		standing = append(standing, rule)
	}
	// a listing or a reread that failed reads no count, as the writes alone do not say what stands
	r.routePass.HeldUnknown = v.broken
	if v.broken {
		r.routePass.Held, r.standing = 0, nil
	} else {
		r.routePass.Held, r.standing = heldPairs(standing), standing
	}
	return kept, deleted, added, errs
}

// release takes each address of ours in prefixes off the link while held shows it as it was added
// it forgets one held shows otherwise, which is no longer this reconciler's to take, and one the platform's read right before the
// delete shows is no longer the entry its own request made: another writer's delete and add of the same prefix between two listings
// leaves them alike
func (r *Reconciler) release(prefixes, held []netip.Prefix) (removed []netip.Prefix, errs []error) {
	for _, prefix := range prefixes {
		if !slices.Contains(held, prefix) {
			slog.Warn("kernel is leaving an address it no longer holds as it installed it",
				"interface", r.rt.Interface, "address", prefix)
			delete(r.owned, prefix)
			continue
		}
		if r.custody != nil {
			ours, err := r.custody.intact(prefix)
			if err != nil {
				errs = append(errs, fmt.Errorf("read the custody of address %s: %w", prefix, err))
				continue
			}
			if !ours {
				slog.Warn("kernel is leaving an address it cannot prove is still the one it added",
					"interface", r.rt.Interface, "address", prefix)
				delete(r.owned, prefix)
				continue
			}
		}
		if err := r.plat.DelAddr(prefix); err != nil {
			errs = append(errs, fmt.Errorf("delete address %s: %w", prefix, err))
			continue
		}
		delete(r.owned, prefix)
		removed = append(removed, prefix)
	}
	return removed, errs
}

// custodian is a platform that tells the entry its own AddAddr made from one another writer put at the same prefix
// claimed answers right after AddAddr returned whether the platform holds evidence that its request created the entry, and intact
// answers right before DelAddr, by a read made then, whether the entry at prefix is still that one
// the reconciler owns only a claimed entry and deletes only an intact one
type custodian interface {
	claimed(netip.Prefix) bool
	intact(netip.Prefix) (bool, error)
}

// lengthKeyer is implemented by a platform whose kernel keys an address of a family by its prefix length as well, which is linux IPv4 alone
// there a new length goes on beside the old one, which comes off after it
// a family keyed by address alone takes the old length off first
type lengthKeyer interface{ keysByLength(netip.Addr) bool }

// canonicalPrefix puts a prefix in the one form the kernel reports, so a diff
// key built from a snapshot compares equal to one built from a route dump. The
// 4-in-6 form is deliberately left alone rather than unmapped: sadr keeps such
// a prefix in its IPv6 table and the kernel would hold it as an IPv6 route, so
// unmapping here would make the two sides disagree about the family.
func canonicalPrefix(prefix netip.Prefix) (netip.Prefix, bool) {
	if !prefix.IsValid() {
		return netip.Prefix{}, false
	}
	canonical := netip.PrefixFrom(prefix.Addr().WithZone(""), prefix.Bits())
	if !canonical.IsValid() {
		return netip.Prefix{}, false
	}
	return canonical.Masked(), true
}

// scoper is implemented by a platform whose kernel keys a route by interface
// scope as well as by its destination, which is darwin alone.
type scoper interface{ scopes(Route) bool }

// ownRewriter is implemented by a platform whose kernel rewrites a host route
// out of the tun at one address of the tun's into a form the platform cannot
// read back as its own, which is darwin alone
// (routePlatform.rewritesOwnRoutes). The reconciler writes such a platform no
// route there out of the tun, a hold or a reachable one. The cut in
// applyRoutes declines each route at such an address in every list its splits
// and its cut make, the members handed back after a refused route among them,
// all but a hold with no source at a key of the overlay in force, which the
// platform writes on lo0 (atOwnAddress). For an IPv6 address, whoever put it
// on the tun, the host's own route at it is the kernel's (in6_ifaddloop),
// which sends the packet out of the tun into the mesh, and for an IPv4 address
// in the form the reconciler assigns, the far end the address itself, the
// kernel's host route to the far end is at the address and out of the tun too
// (in_ifinit). The mesh sends what it reads there by its own table, so a route
// written there would carry nothing that route does not. An IPv4 address
// another program put on the tun with another far end or none has no route of
// the kernel's at it, and a route there is declined all the same, since the
// kernel would mark it local (in_addroute).
type ownRewriter interface{ rewritesOwnRoutes() }

// atOwnAddress reports a route of the pass, a hold or a reachable one,
// whatever its source, a route of the mesh's or a half or a piece of one, at
// one address the tun held at the last listing, on a platform that rewrites
// one. It keeps each hold with no source at a key of the overlay in force,
// which the platform writes apart from the tun: the hold overlayHolds gives
// the key, and the mesh's own entry there, the latter also where a carve-out
// equals the key and overlayHolds gives none.
func (r *Reconciler) atOwnAddress(route Route) bool {
	return r.rewriter != nil && route.Destination.IsSingleIP() &&
		slices.ContainsFunc(r.tun, func(address netip.Prefix) bool { return address.Addr() == route.Destination.Addr() }) &&
		!(route.Unreachable && !route.Source.IsValid() && slices.Contains(overlayKeys(r.rt.Overlay), route.Destination))
}

// coverFamilies is the families whose zero routes the pass installs as the
// cover: on a covering platform in modes 2 and 3, each the tun holds an
// overlay address of as status, the last that judged the mode, found it, and
// none in mode off or before such a pass.
func (r *Reconciler) coverFamilies(status *ExitStatus) []Family {
	if _, ok := r.plat.(coverer); !ok || status == nil {
		return nil
	}
	return slices.DeleteFunc([]Family{FamilyIPv4, FamilyIPv6}, func(family Family) bool {
		return slices.Contains(status.Unaddressed, family)
	})
}

// bareFamilies is each family held, the tun's addresses, holds no address of,
// whoever wrote it
func bareFamilies(held []netip.Prefix) []Family {
	return slices.DeleteFunc([]Family{FamilyIPv4, FamilyIPv6}, func(family Family) bool {
		return slices.ContainsFunc(held, func(address netip.Prefix) bool { return familyOf(address.Addr()) == family })
	})
}

func (r *Reconciler) platformScopes() func(Route) bool {
	if p, ok := r.plat.(scoper); ok {
		return p.scopes
	}
	return nil
}
