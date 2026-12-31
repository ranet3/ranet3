---
# SPDX-FileCopyrightText: 2026 Nick Cao
# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: MIT AND CC-BY-4.0
title: "What it deliberately doesn't do"
description: "What RANet3 deliberately does not do, and why."
created: 2026-08-17
updated: 2027-01-01
order: 10
---

This page covers what RANet3 leaves to the host and the bounds it holds itself
to. [Limits by area](#limits-by-area) lists the bounds in tables.

## Transit

**A node carries transit where `cap.transit` allows it.** The Babel speaker
re-advertises the routes it selects, except as
[direct neighbors](../routing.md#direct-neighbors) describes. Loop freedom comes
from the source table and the feasibility condition of
[RFC 8966 section 3.5.1](https://www.rfc-editor.org/rfc/rfc8966.html#section-3.5.1).
A node that carries transit decrypts other nodes' packets from one session and
encrypts them again onto the next, so it sees their plaintext.

The one way RANet3 offers to read that plaintext is `ranet3 debug trace`, which
[the socket's users](../control-socket.md#who-may-use-it) may run. A trace
record shows a packet's headers, and its bytes only where the trace asked for
them with `--payload`, as [debugging](../development/debug.md#trace-records)
describes. A relayed packet never crosses the tun, so `tcpdump` on the tun shows
none of them. A trace record of a packet its next peer's send budget refused
follows that packet's `forward` record. A packet the peer's queue drops for its
delay, or the session's SA refuses, is counted in
`ranet3_peer_send_dropped_total` and has no record.

The node forwards transit itself. A packet a session delivers goes to the next
session by the mesh's own route table, with its hop limit or TTL taken down, and
never through the host. A relay needs its tun and nothing more: the host's
forwarding settings, its firewall's forward chain and its kernel tables play no
part in transit. The tun carries what the mesh delivers to this host and the
networks behind it, what the host sends or its kernel forwards into it from its
other links, which [the checks at the mesh's edge](../routing.md#transit) meet,
and, on an exit on Linux, the egress it hands the host to carry out. An exit or
a subnet router carries transit the same way, so transit for a prefix another
node announces never leaves by the uplink.

A packet this node does not forward is answered as a router answers it: Time
Exceeded at a hop limit or TTL of 1, Packet Too Big or Fragmentation Needed past
the next session's size, and Destination Unreachable with no route or inside a
held prefix. A packet from a source only this node's own default reaches draws
no answer, but for the beyond scope answer to an IPv6 link-local source, which
goes back on the session it came by, so an exit answers none from a host beyond
the mesh. [Routing](../routing.md#transit) lists the answers, their codes and
the address each comes from.

On Linux [`cap.egress`](../exit-nodes.md) still reads the host's forwarding, for
what the kernel exit sends out of its uplink. A prefix an exit node offers to
carry is advertised only while its family is
[ready](../exit-nodes.md#readiness), which takes the host's forwarding among the
rest on Linux and a link to the prefix on macOS, and is retracted on the first
pass that finds it not ready. A pass runs every 30 seconds unless
`cap.egress.sweep` names another interval.

With transit off, a node advertises only the prefixes it announces and never
relays one it learned. A packet for another node that reaches it all the same is
answered administratively prohibited, unless an End.DT46 SID of this node
delivering to the mesh took it out of its outer header. Transit is off unless
the file writes [`cap.transit`](../configuration-reference.md), and a leaf
leaves it out. Refusing to advertise cannot close a loop, so this only narrows
what the feasibility condition already bounds.

**A host's own tunnel through the mesh has its inner sources checked.** The
forwarding decision opens every IPv6 read off the tun that ends at an inner IPv4
or IPv6 packet, one level deep, since the mesh keeps no registry of other nodes'
SIDs to tell a host's own IP-in-IPv6 or 6in6 tunnel from a packet steered to a
SID. A tunnel to a peer's overlay address, carrying traffic a host forwards for
a LAN, therefore has its inner sources judged as the host's own. A LAN source
the node does not own is dropped as `unowned_source` toward a default, and on
every platform but Linux as [the platforms](../antispoof.md#platforms) say. A
source the table routes to another node is `forged`. An operator tunneling a LAN
through the mesh announces the LAN's prefix, which makes its sources the node's
own, or carries the tunnel in UDP, which the walk does not open.

**The inner check covers what RANet3's own SIDs decapsulate.** The walk reads
past every header RANet3's own `End.DT46` passes, an authentication header and
an atomic fragment's header among them, or drops the packet at a routing header
the edge refuses, and stops at a fragment of a larger packet, which that SID
drops. An `End.DT46` of another implementation processes the extension headers
before the upper-layer header, as
[RFC 8986 section 4.8](https://www.rfc-editor.org/rfc/rfc8986.html#section-4.8)
has it, and may decapsulate a packet behind a header the walk does not open. A
packet carried that way to such a SID passes this node with its inner packet
unchecked.

**A prefix only one of two nodes announces is dropped at the other.** A packet
from a subnet two nodes can reach, announced by only one of them, has at the
other a source the table routes to the announcing node, so a read of it is
dropped there as `forged`, whatever its destination. An anycast source a node
does not announce is dropped there the same way, as `forged` where another node
announces it or it lies in the overlay, and otherwise as `unowned_source` toward
a route that counts as a default, and on every platform but Linux as
[the platforms](../antispoof.md#platforms) say. Both are fixed by announcing the
prefix at the node that drops them.

**Where no entry chain runs, an error from behind the node is dropped.** On
every platform but Linux the tun read passes no reply, since it cannot tell one
from a new flow. An answer or ICMP error about a peer's flow that comes from a
source this node does not own is dropped as `unowned_source`: a Packet Too Big
or Time Exceeded from a router behind the node at an address the node does not
announce, or the host's own error under another interface's source. Linux passes
such an error as a reply, as [the entry chain](../antispoof.md#the-entry-chain)
gives. An operator fixes the first by announcing that router's link.

**A steered packet is checked before it is steered.** A packet
[`cap.segment.steer`](../segment-routing.md#steering) steers is judged by the
destination it was read with, before the steer puts its segment list on. It is
dropped as `forged` wherever any read would be, and on Linux a steered packet
whose source this node does not own is otherwise dropped, as `unowned_source`,
only where a route counting as a default covers that destination. A steer toward
a destination no route covers has no owned-source check there but in
[mode 3](../routing.md#mode-3-on-linux), where a read toward such a destination
outside the overlay is dropped from a source this node does not own, as
[transit](../routing.md#transit) gives. On every other platform a steered packet
whose source this node does not own is dropped as
[the platforms](../antispoof.md#platforms) say.

## The antispoof filter

**An untracked reply enters the mesh only by its addresses.** Chain `entry` of
[the antispoof filter](../antispoof.md#the-entry-chain) passes a reply by
conntrack's direction. A packet a host rule exempts from connection tracking,
such as a `notrack` rule in a raw chain, has no direction, so it enters the mesh
only from a source this node owns, toward a destination a `none` class takes, or
toward an IPv6 link-local or multicast destination. A host that exempts a flow
into the mesh from conntrack announces the flow's source, or keeps it tracked.

**A reply behind an extension header conntrack does not walk is no reply.**
Linux's conntrack walks past hop-by-hop, routing, fragment, destination options,
AH and no next header alone, as `ipv6_ext_hdr` in
[exthdrs_core.c](https://github.com/torvalds/linux/blob/940de590b839f71d6dc846160534bf202401b8b7/net/ipv6/exthdrs_core.c)
lists them, to find a flow's protocol. An IPv6 reply carrying a Mobility (135),
HIP (139), Shim6 (140) or experimental (253, 254) header is tracked under that
header, not as its flow's reply, so `entry` passes it only by its addresses, as
an untracked one, and drops it otherwise as no reply. RFC 7045 section 2.1 asks
a forwarding node to discard a packet for its extension headers only by a policy
it can configure, and this drop is fixed.

**At an exit in `cap.exit`'s mode, a forwarded link meets a LAN's learn before
the order does.** Rule 5440 sends a packet from a link `forward` expands to
through the mesh's default into the tun, as
[where a lookup ends on Linux](../routing.md#where-a-lookup-ends-on-linux)
gives. A packet from a host on such a link toward a LAN another node starts
advertising inside a `none` class, from a source this node does not own, enters
the tun through the default while the none sets still let it in, and the mesh
carries it on to the LAN. This opens at each learn of the LAN, one after babel
flushed it among them, and ends at the first of two passes: the filter's pass
that writes the none sets without the LAN, and the first reconciler pass after
the learn that installs the hold the route source puts at the LAN's key, which
ends a lookup in the mesh's table refused ahead of the default, as
[the entry chain](../antispoof.md#the-entry-chain) gives. A reconciler pass
whose listing fails writes nothing and installs no hold. An IPv4 LAN routed for
one source gets no hold, since the reconciler installs no IPv4 route with a
source, so only the filter's pass ends it there. While the filter's passes and
the reconciler's both fail, it has no end. The order reaches the kernel's routes
alone, and the tun read routes by the mesh's table as it is.

**A filter left on 2 overlays lets go only behind a table the reconciler
confirms.** A reload whose old table
[could not be restored](../reloading.md#an-overlay-that-moves-under-captable),
or whose way back failed at the table or went unanswered, leaves the filter
holding its none sets inside both overlays and its `Reload` row in the status.
One that left the overlay as it was leaves the filter on that overlay alone, and
the filter then keeps that one the same way. A later reload lets go of what is
held once the reconciler has confirmed that reload's table, or the previous
table where the reload hands it back and the answer comes within its wait. The
state ends once the filter's request behind that table, where it needs one, has
read back. The reconciler owes that answer only where the offered table, the
table in force or one it is still judging carries `cap.table.sourced`. It takes
every other table before any pass ran, so the reload of a node with no key in
either table cannot tell which routes the kernel still holds. The filter then
stays on every overlay it held, and an address outside any one of them counts as
outside the overlay for the none sets.
[The entry chain](../antispoof.md#the-entry-chain) gives which of those
addresses the sets leave out, another node's LAN held unreachable among them. A
first `cap.table.sourced` that the reconciler refused and could not restore from
ends there as well: the node serves the file without the key, so a reload that
leaves the key out is owed no answer and releases nothing. So does a previous
table without the key that the reconciler put back after the daemon had ended
its wait. A reload whose table carries the key and which the reconciler confirms
clears the state, the refused file offered again among them, and so does a
restart. Until then each reload to another overlay adds that overlay to those
the filter holds, with no bound on their number, unless the reconciler refuses
its table and has the one before in place again, which puts the filter back on
what it held. This reopens once the reconciler answers a table without the key
as well, within a bound, and the reload waits for that answer.

**An overlay moved with no key is let go of at the hand-over.** A reload that
[moves `overlay` under `cap.table`](../reloading.md#an-overlay-that-moves-under-captable)
holds the filter on both overlays until the reconciler has answered for the
table. With no `cap.table.sourced` in either table the reconciler owes no
answer, so the filter takes the new overlay alone once the table is handed over.
The reconciler adopts that table later. One that brings the kill switch in waits
until the switch stands, and a newer table that needs no answer takes its place
if it is handed over first. This goes for every such move and for the way back
from one, unless an earlier reload left the reconciler's table apart from the
served file. Then the limit above applies: the filter lets go of no overlay and
keeps the one the move leaves as well. Until the reconciler adopts it, the none
sets count an address the move brought into the overlay as inside it while the
kernel's routes are still the earlier table's. The sets admit nothing the file
moved to does not admit. Holding both overlays there would hold them for good,
since no answer comes. This reopens with the limit above, once the reconciler
answers a table without the key within a bound.

**An address of a carve-out that no node announces belongs to the interface.**
Inside a [carve-out](../antispoof.md#carve-outs) the mesh keeps only the
prefixes its table holds. Every other address of the carve-out leaves by the
interface, and its source arriving on that interface is accepted, so a node
numbered there that does not announce its address is reached as the interface's
neighbor, not through the mesh.

**An exemption trusts every host on the interfaces it names.** A source inside
an [exemption](../antispoof.md#exemptions) that the carved sets do not hold
passes from those interfaces whoever sends it, so a host there reaches this
host's services under that source. A range this node announces passes so even
where another node announces the same range, but where
[the carve-outs](../antispoof.md#carve-outs) keep it carved.

**On macOS a pass of the filter ends pf's evaluation.** Every rule of
[the anchor](../antispoof.md#on-macos) is `quick`, so a packet its loopback
pass, a carve-out's pass or an exemption's pass takes meets no rule pf would
evaluate after the anchor: none of the main ruleset's after the call to
`com.apple/*`, and none of a child of `com.apple` whose name sorts after
`ranet3`. Linux's accept ends chain `antispoof` alone, and a later chain still
sees the packet. An operator's own block of a source the filter passes goes
ahead of that call, as [pf on macOS](../coexistence.md#pf-on-macos) gives. Each
pass reaches only its family, its prefix or the overlay, and its interface, or
every interface but the mesh's utun for the shared exemptions.

**On macOS a translation rule with `pass` outside the anchor decides first.** A
translation rule with `pass` in the main ruleset, in another child of
`com.apple`, which the stock `rdr-anchor "com.apple/*"` of `/etc/pf.conf` calls,
or in an anchor below `com.apple/ranet3` that a call from outside it names,
passes the packets it translates without the filter rules
([pf.conf(5)](https://keith.github.io/xcode-man-pages/pf.conf.5.html#TRANSLATION)),
the anchor's drops among them, and the anchor still reads back as written. The
filter reads and flushes its own anchor's rulesets and tables alone, so an
anchor below it outlives a stop, and a rule in the anchor itself, a call into
such an anchor included, is a fault, as [readiness](../antispoof.md#readiness)
gives. A state a translation rule in the anchor made before a pass replaced it
is matched ahead of the anchor, as the limit on states below gives.

**On macOS a pass ahead of the anchor's call decides first.** A `quick` pass in
the main ruleset ahead of `anchor "com.apple/*"`, or in a child of `com.apple`
whose name sorts before `ranet3`, passes a packet before the anchor's drop meets
it, and the anchor still reads back as written. A pass that sorts after it meets
no packet the drop takes, since the drop is `quick` too, and a state it made is
matched ahead of both, as the next limit gives.

**On macOS a state another rule made passes ahead of the anchor.** pf matches a
packet against its state table before any rule, and passes one that matches a
state without evaluating a rule, as `pf_test` does for a UDP datagram
([pf.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/net/pf.c#L9934-L9953))
and
[pf.conf(5)](https://keith.github.io/xcode-man-pages/pf.conf.5.html#PACKET_FILTERING)
gives. A state matches on every interface unless the rule that made it is
if-bound
([pf.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/net/pf.c#L1164-L1169)),
a flag each rule carries for itself
([pf.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/net/pf.c#L474-L475)).
Where a stateful rule of the operator's or another program's made a state for a
flow over the mesh's utun, such as a `pass out`, which keeps state unless it
says `no state`, a forged overlay source that matches the state, as a UDP
datagram does by the flow's addresses and ports alone, passes on any interface
ahead of the anchor's drop, and the anchor still reads back as written. XNU's
input then checks a datagram pf passed against the interface it came up
([ip_input.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/netinet/ip_input.c#L1247),
[ip_input.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/netinet/ip_input.c#L1569)).
With `net.inet.ip.forwarding` at 0, it drops one for an address of a utun or an
ipsec interface other than the one it came up where
`net.inet.ip.check_interface` reads 1, its default, and one for any address of
another interface where it reads 2
([ip_input.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/netinet/ip_input.c#L243-L280),
[ip_input.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/netinet/ip_input.c#L1377-L1387)).
IPv6 does the same under `net.inet6.ip6.forwarding` and
`net.inet6.ip6.check_interface`
([ip6_input.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/netinet6/ip6_input.c#L1096),
[ip6_input.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/netinet6/ip6_input.c#L1197),
[ip6_input.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/netinet6/ip6_input.c#L243-L272),
[ip6_input.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/netinet6/ip6_input.c#L647-L657)).
So on a Mac that does not forward, with the check at 1 or 2, the forged datagram
reaches no socket where the flow's local address is this node's own address on
the mesh's utun. It reaches the flow where that local address belongs to the
interface the datagram came up, where it belongs to an interface that is neither
a utun nor an ipsec interface with the check at 1, and wherever the check reads
0 or the Mac forwards. `set state-policy if-bound` in the main ruleset keeps the
states its rules make to the interface each was made on, the mesh's utun for
such a flow, and `(if-bound)` does the same for one rule, in an anchor of one's
own too
([pf.conf(5)](https://keith.github.io/xcode-man-pages/pf.conf.5.html#OPTIONS)).
Another program's stateful rule keeps the policy that program loads it with.

**On macOS a link the watch does not report gets no wildcard exemption.** pf
matches no interface name ending in `*`, so the filter writes such an exemption
as 1 rule per link [the network watch](../platforms.md#moving-hosts) reports. A
link that attaches drops the exemption's sources until the pass its report wakes
rewrites the anchor, and one the watch never reports drops them throughout. The
gap drops, never passes.

**On macOS a carved entry pf cannot hold fails the pass.** pfctl reads a prefix
inside `fe80::/10` with its second 16-bit group cleared, the group in which a
BSD kernel keeps a link-local address's zone
([XNU's `in6.c`](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/netinet6/in6.c#L4476-L4481)).
A prefix of the mesh's table such as `fe80:1:2::/48` that an exemption of
`fe80::/16` carves would join `<carved>` and cannot be written, so the pass that
meets it fails, the filter reads not ready with the reason, and the anchor keeps
what it held.

**On macOS a crash leaves the anchor naming a utun unit.** The anchor's drops
name every interface but the utun the crashed process held, and pf binds a rule
naming a unit no interface holds to whichever utun later takes that unit. Until
the next start rewrites the anchor for its own utun, an overlay source on a utun
another program opens under that unit passes as the mesh's own.
[The anchor's lifetime](../antispoof.md#the-pf-anchor-on-macos) gives the
commands that clear it while RANet3 stays down.

**On macOS a crash during a take leaves a reference no record names.** The
daemon takes a reference with `DIOCSTARTREF` and then writes its token into
`pf.json`, and a crash between the two leaves pf enabled under a token no record
holds, so no start gives it back. `pfctl -s References` lists it under the dead
process's pid until a reboot or a `pfctl -X` of it ends it.

**On macOS a release may end a value pf handed on.** The daemon gives back a
reference only where `pfctl -s References` lists its token under the pid the
record holds, and then runs `pfctl -X <token>`, a second command. pf releases by
value alone
([pf_ioctl.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/net/pf_ioctl.c#L371-L389)),
so where the reference ends and pf hands its value to another program's in the
few milliseconds between the two, the release ends that program's reference.
Neither pfctl nor `DIOCSTOPREF` releases by value and pid.

**On macOS some interfaces pass pf.** pf's hook skips an interface the kernel
marks as a co-processor or management interface, as `pf_af_hook` in
[pf_ioctl.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/net/pf_ioctl.c#L4621-L4626)
returns early for them, so the anchor drops nothing arriving on them, a forged
overlay source among them.

**On macOS pf is one switch for the whole host.** The daemon's reference enables
pf for every interface, and pf then evaluates the main ruleset and every anchor
it calls on every packet, those of other programs among them. A Mac with no
`overlay` leaves pf as it found it, once it gives back what an earlier run's
record names.

**On macOS every sweep runs pfctl.** pf tells no program of another's change, so
the pass reads pf every 5 seconds, and one that finds the anchor as written
starts 7 pfctl processes and 1 more for each of the anchor's tables, which are
at most 2: 3 to read pf's references, the main ruleset's call and the skipped
interfaces, and 4 to read the anchor back. A pass that finds the reference gone
and records a new one adds 2, a read of whether pf runs and a read of pf's
references before it gives the old token back, or 1 where pf hands the new
reference the old token's value, which it then keeps. One that moves the carved
sets adds the table load and the reads of a steady pass again. One that rewrites
the anchor after a fault starts the 3 reads of pf first, then reads the anchor
back as far as the first line its parsers cannot read or the first translation
or dummynet rule, or else whole with 1 read for each table it holds, another
program's included, and after that readback starts the load, a read of the
anchor's tables, a removal of each table the load does not define, and the reads
of a steady pass again. A pass the mesh's table or the network watch wakes that
asks for what the last good pass read starts none.

## Who a node dials

`dial.all` dials every other node the trust document names. Entries in `dial.to`
still apply and win for their node, which is the only way to pin a `serial`. A
node needs `dial.all` when its peers relay no learned routes, as a node with
transit off does. It then learns each prefix only from the node that originates
it, so dialing a few exits reaches those exits and nothing behind them.

## The underlay socket

On Linux the UDP sockets that carry IKE and ESP stay out of reach of the routes
the mesh installs where the process may set the mark: a marked datagram bound to
no device ends at row L1 or L2 of
[where a lookup ends on Linux](../routing.md#where-a-lookup-ends-on-linux), an
IPv4 reply pinned to the interface its request arrived on as row B1 gives, and
an IPv6 one, which also names the address its request arrived at, as row L2
gives. The head of that account says what another program's rule or another
writer's route does. On macOS, in mode off and under `cap.exit` alike, a
datagram sent without a pin leaves as row D4 of
[where a lookup ends on macOS](../routing.md#where-a-lookup-ends-on-macos)
gives, and one sent from its pin as row D5 gives, as
[the underlay's interface](../routing.md#the-underlays-interface-on-macos) says.
No datagram enters the utun. A route of the mesh holding an address the underlay
sends to, a literal endpoint, the address a dialer last resolved and a live
session's alike, goes in as the pieces of it around that address in the cases
[where a lookup ends on macOS](../routing.md#where-a-lookup-ends-on-macos)
gives, in a pass a change of those addresses starts at once, as
[when a pass runs](../routing.md#when-a-pass-runs) lists. A dialer's first
datagram to a newly resolved address goes out before that pass has run and can
be refused. The dial then fails, and the dialer dials again after its reconnect
delay, by which time the pass has cut the address. The Mac's own traffic to such
an address leaves by the host's route too, where on Linux it would take the
mesh's.

On macOS a datagram sent on the shared socket while another send on it is in
flight can leave by the interface that other send names, or by the one an
earlier send to its destination named. Once those sends end, every datagram
leaves by the interface it names, as
[the underlay's interface](../routing.md#the-underlays-interface-on-macos) says.

On macOS an endpoint at a link-local address whose zone names its interface by
name, such as `fe80::1%en5`, keeps the index that name had at the first answer
that found an interface by it. If that interface comes back under the same name
with another index, a send to the endpoint that names no source carries the old
index, so it fails or leaves by whichever interface now holds that index, until
the peer's next authenticated request replaces the endpoint or the daemon
restarts.

On Linux the transport binds the wildcard address, and for a session this node
dialed it lets the kernel pick each datagram's source by route. On a node whose
mesh address is its only global address of a family, the kernel picks that
address. An unmarked datagram looked up from it, as on a socket connected from
it, would end as rows L6 to L12 give, and where that is row L11, the ESP
underlay would go into the tun that carries it.

On Linux every underlay socket carries `SO_MARK` 0x72, a constant no key sets,
where the process may set it, as
[sharing a host](../coexistence.md#the-underlays-mark) says. The mark and the
rules that read it come from 1 constant, so neither can name a mark the other
does not. A node configuring its routes elsewhere writes no `cap.table`, and a
rule reading the mark goes wherever those routes do.

On Linux the endpoint resolver marks its query the same way, where the process
may set the mark, when the nameserver lies outside `overlay`. Where `cap.table`
is written the query then ends at row L1 or L2, on the host or by its own
routes, so it never waits on a session that only the name it asks for can dial.
A nameserver in a subnet another node announces outside the overlay keeps the
mark for that reason, since the subnet is reached through a session. A
nameserver on the host itself, such as systemd-resolved's `127.0.0.53`, takes
the query at row L1, and its own query upstream carries no mark, so it can wait
on such a session. A query to a nameserver inside the overlay carries no mark,
whatever zone follows its address in `/etc/resolv.conf`, and where `cap.table`
is written ends as rows L1 to L5 give. A link-local nameserver lies outside the
overlay, since `overlay` refuses a link-local prefix, so its query is marked
where the process may set the mark. An IPv6 one ends by main's route out of the
link its zone names, and an IPv4 one at row L2 by main's route for it.

## Routes that carry the host's own traffic

On Linux and macOS, a route that would carry this host's own traffic is held
back until at least 1 session is live. It is withdrawn once none has been live
for `cap.table.grace` (10 seconds by default), and restored on the next live
session. Such a route is one that
[counts as a default](../routing.md#routes-that-count-as-a-default). A hold of
such a route, and this node's own prefix that counts, are never installed, and
an [exit](../exit-nodes.md#an-exits-own-traffic) installs no such route at all,
live session or not.

On Linux the kernel's holds do not refuse a socket bound to the uplink's device,
as rows B1 and B2 of
[where a lookup ends](../routing.md#where-a-lookup-ends-on-linux) give. Its
packet to a held subnet outside the overlay leaves by a route of main longer
than /0 out of the uplink where one covers it. Otherwise, and to an overlay
address under the overlay's hold, an unmarked one goes over IPv4 onto the
uplink's link for the destination itself, where before RANet3 it went by main's
route, and a host of that link holding the address receives it, and over IPv6 by
main's route out of the uplink, where it went before RANet3. A marked one, such
as RANet3's own paired IPv4 socket, goes by main's route, as rows L2 and B1
give. None of it enters the mesh.

On macOS an overlay prefix's hold on `lo0` does not refuse a send bound to an
address of the utun where the longest route scoped to the utun that holds the
destination is a route of the mesh's and no hold, such as the mesh's default in
mode off, but an IPv4 TCP connect bound to that address and to no interface,
which it refuses, as
[the kill switch on macOS](../routing.md#the-kill-switch-on-macos) gives with
where such a send goes. Linux's hold refuses it where that route is shorter than
the overlay prefix, as row L4 of
[where a lookup ends](../routing.md#where-a-lookup-ends-on-linux) gives. A
nondefault source-specific IPv6 route is absent from Linux's ordinary table and
does not displace its overlay hold. Where such a send reaches an exit through a
route that counts as a default, it leaves by that exit's uplink unless the
exit's own `overlay` holds the address, as
[what an exit carries out](../exit-nodes.md#what-an-exit-carries-out) gives.

Wherever the mesh's table holds no default, traffic toward a default under
[exit mode](../routing.md#exit-mode-on-linux), the host's own and a forwarded
link's, leaves by main under `fallback = "uplink"`, with no rule of RANet3's
refusing it: before the first session is live, after `cap.table.grace`, while
the mesh's defaults are retracted, and after the daemon is killed with `SIGKILL`
and the tun goes with it. The mode's rules stay until the next start. A
successful withdrawal removes them even after a mesh failure. A family the tun
holds no usable overlay address of, as
[exit mode on Linux](../routing.md#exit-mode-on-linux) defines, is left out of
the mode and runs mode off's rules whatever the mesh's table holds, with 5445
and 5450 beside them under
[the kill switch](../routing.md#the-kill-switch-on-linux). A lookup of that
family ends where rows L1 to L12 of
[where a lookup ends](../routing.md#where-a-lookup-ends-on-linux) give, but
where they give main at 32766 an unmarked lookup of the host's own or of a link
`forward` names ends at 5450 under the switch, or at 5445 to this node's own
prefixes or a carve-out, and a packet they send into the tun meets the
[tun read](../routing.md#transit). One from a source in this node's own
prefixes, the host's or a forwarded link's, follows the mesh at 5430 where row
L11 gives, and
[what forwarded traffic meets](../coexistence.md#what-forwarded-traffic-meets)
says what source a forwarded link's packet carries.
[Mode 3](../routing.md#mode-3-on-linux) is mode 2 family by family, with the
path in place of the mesh's choice: in such a family 5440 is absent, so a lookup
ends as above, at 5450 under the switch and by main under `fallback = "uplink"`,
and a socket bound to an address of this node's own on `lo` meets 5430 and the
steered default and leaves by the path's exit. `status --long` names the family,
and a usable overlay address on the tun, from `cap.table` or another writer,
brings mode 2's rules back on the pass it
[wakes](../routing.md#when-a-pass-runs). Another program's rule ahead of 5440,
such as Tailscale's at 5270 while it uses an exit node, takes the host's traffic
first, as [sharing a host](../coexistence.md#exit-mode-beside-other-programs)
measures.

Another program's default route in the mesh's table is unknown to
`ranet3 status` and `ranet3 exit list`, since the reconciler lists its own
routes alone. Under `fallback = "uplink"` such a route into the tun takes the
host's traffic of its family while the exit carries nothing, and the tun refuses
it, yet both name the uplink.

On macOS exit mode is the routes of
[the zero-free cover](../routing.md#the-zero-free-cover-on-macos). Under
`fallback = "uplink"`, wherever the mesh's table holds no default, the host's
traffic toward one leaves by the host's own default: before the first session is
live, after `cap.table.grace`, while the mesh's defaults are retracted, in mode
3 while a segment of the path is down, and after `SIGKILL`, since the cover goes
with the utun. Under the kill switch it meets the rejects of
[the kill switch on macOS](#the-kill-switch-on-macos) instead, with the costs
that section gives. A family the tun holds no overlay address of is left out of
the mode, its routes scoped to the utun as in mode off, and `status --long`
names it. Its traffic stays on the host's own routes under
`fallback = "uplink"`. Under the kill switch the rejects, which hold both
families, refuse its unbound traffic, but not what a route longer than theirs
carries nor what goes by the zero-free cover's hole.
[The kill switch on macOS](#the-kill-switch-on-macos) names what else passes
them.

macOS refuses a route out of an interface that holds no address of the route's
family, scoped or not, with `ENETUNREACH`
([ifa_ifwithroute_common_locked](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/net/route.c#L1862)),
which a test utun holding an IPv4 address alone answers for a scoped `::/0`. So
where the utun holds no address of a family at all, in mode off as in a family
the mode leaves out, the reconciler installs none of that family's routes but a
hold with no source at a prefix of `overlay`, which goes on `lo0`, an interface
holding an address of each family. It counts each route it leaves out as
skipped, logs
`kernel is leaving a route uninstalled: the tun holds no address of its family, and macOS routes a family only out of an interface holding one of its addresses`
once for each, and the pass after the utun gains an address of the family
installs them. The mesh's own table still carries the family.
[The zero-free cover](../routing.md#the-zero-free-cover-on-macos) gives what a
pass keeps when it cannot list the tun's addresses.

In a family the mode covers, a packet the Mac forwards toward an exit follows
the cover into the utun as the host's own does, and the tun read drops it, since
its source is not this node's, so a host the Mac forwards for loses what it
sends toward an exit. This build has no rule that picks a forwarded packet's
route by the link it arrived on, and
[refuses `forward`](../platforms.md#gaps-on-macos). At the start, at each reload
and at each `ranet3 exit use`, where `net.inet.ip.forwarding` or
`net.inet6.ip6.forwarding` reads 1 and the node takes or holds an exit, the
daemon warns
`config: this node forwards IPv4 under cap.exit, and on macOS a forwarded packet toward an exit in a family the mode covers follows the mode into the tun, which drops a source this node does not own`,
naming each family it forwards, and records an `exit.forwarding` event for each,
as [debugging](../development/debug.md#events) lists. Forwarding switched on
later is read at the next of these.

[The kill switch on Linux](../routing.md#the-kill-switch-on-linux),
`fallback = "none"`, whose section lists the lines that let that traffic leave
by the uplink, has these costs over the reach that page gives. The one on macOS
has [its own](#the-kill-switch-on-macos).

- Outside the overlay, the LAN is only the part of a connected network inside
  the private and link-local ranges, as
  [the kill switch](../routing.md#the-kill-switch-on-linux) defines it, and
  `cap.exit.lan` adds a part outside them, but for a link `forward` names, whose
  networks count whole. This closes the LocalNet attack of "Bypassing Tunnels:
  Leaking VPN Client Traffic by Abusing Routing Tables" (USENIX Security 2023)
  for public destinations, where a hostile network hands out a public prefix as
  its own so a VPN client sends traffic to that prefix in the clear. It leaves
  it open for the private ranges: a hostile network's on-link `10.0.0.0/8` wins
  at 5410 over a mesh subnet inside it at 5420, and the chains pass it as LAN. A
  host at a public IPv4 address or a global IPv6 address outside the overlay, on
  a link `forward` leaves out, a container's among them, is not passed by the
  LAN's line until `cap.exit.lan` lists its network, and status names the
  network public. It gets of the host's own packets only those another line of
  [the list](../routing.md#the-kill-switch-on-linux) passes.
- While the kill switch's chains do not read back, a route of main longer than
  /0, such as a DHCP option 121 pair of `/1`s (TunnelVision), wins at 5410 as in
  mode 2 and sends the host's traffic out of the uplink. While it holds, the
  chains' drop takes that traffic beyond the LAN unless another line passes it.
- Postrouting judges a send from a socket bound to the uplink's address or
  device by the link it leaves by
  ([IPv4](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv4/ip_output.c?id=940de590b839f71d6dc846160534bf202401b8b7#n437),
  [IPv6](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv6/ip6_output.c?id=940de590b839f71d6dc846160534bf202401b8b7#n248)).
  Where that is the uplink, the send meets the lines
  [the list](../routing.md#the-kill-switch-on-linux) gives. The socket lab
  measured such a socket, unmarked and opening its own flows, reaching the LAN
  and this node's own prefixes and nothing beyond, in both families with the
  mesh's defaults present, retracted and after `SIGKILL`, with no NAT or route
  chain at output. Where this node owns the uplink's address, an address-bound
  socket's flows go through the exit.
- The reply line of a port `inbound` lists passes a service's replies on flows
  conntrack saw the far side open, and a reply beyond the LAN that no line of
  [the list](../routing.md#the-kill-switch-on-linux) passes meets the drop. So
  `inbound` has conntrack track every flow of the namespace, with its memory and
  its table's limit, `nf_conntrack_max`. The reply lines cannot match a flow
  under `notrack`, which conntrack does not track, nor an ICMP echo's reply,
  since they read TCP and UDP alone, so those answer beyond the LAN only where
  another line passes them.
- A flow to a listed service open before conntrack runs in the namespace may be
  picked up first from the host's own packet, which the reply lines then cannot
  match, so the drop takes it beyond the LAN unless another line passes it. A
  refused packet confirms no entry, so the far side's next segment picks the
  flow up with the far side as its sender, and the service's replies pass again.
  Only such a flow where the host alone sends stalls. This was measured in both
  families. A host with a stateful firewall has conntrack running already.
- Another VPN's underlay and the host's own IPsec leave by the uplink under
  their own mark or none, Tailscale's `0x80000` among them, so the mark line
  passes none of them and they meet the other lines as the host's own does, and
  the drop beyond the LAN unless one of them passes them. So does RANet3's own
  underlay where a firewall clears its mark at output with a full restore, so an
  exit whose peer no other line passes cannot be reached and the switch holds
  closed. A kernel tunnel's outer packet, GRE, IPIP, SIT or WireGuard, meets
  output with no input link
  ([IPv4](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv4/ip_output.c?id=940de590b839f71d6dc846160534bf202401b8b7#n120),
  [IPv6](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv6/output_core.c?id=940de590b839f71d6dc846160534bf202401b8b7#n116)),
  so output's lines judge it as the host's own, as
  [sharing a host](../coexistence.md#the-kill-switch-beside-other-programs)
  says. An outer packet first routed into the tun or `lo` and then routed beyond
  the LAN by another program's chain at output passes output's `oifname` line,
  and postrouting's forwarded line, which reads the tunnel as its input link
  ([IPv4](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv4/ip_output.c?id=940de590b839f71d6dc846160534bf202401b8b7#n429),
  [IPv6](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv6/ip6_output.c?id=940de590b839f71d6dc846160534bf202401b8b7#n231)),
  where the tunnel is outside `forwarded` and `fib daddr type` does not read its
  destination local, a type taken as the next item says.
- The forwarded line passes a forwarded packet from a link outside `forwarded`
  whose destination `fib daddr type` does not read as local, a type the kernel
  takes
  [in IPv4](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv4/netfilter/nft_fib_ipv4.c?id=940de590b839f71d6dc846160534bf202401b8b7#n58)
  and
  [in IPv6](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv6/netfilter/nft_fib_ipv6.c?id=940de590b839f71d6dc846160534bf202401b8b7#n89).
  So a packet forwarded from a link `forward` leaves out toward a destination
  the line reads as local is not passed by it and meets the other lines as the
  host's own does.
- The `output` chain reads the link of a packet's first route
  ([IPv4](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv4/ip_output.c?id=940de590b839f71d6dc846160534bf202401b8b7#n120),
  [IPv6](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv6/output_core.c?id=940de590b839f71d6dc846160534bf202401b8b7#n116)),
  so a packet of the host's own first routed out of a link outside the mesh and
  steered into `lo` or the tun by a route chain at output meets output's lines
  by that first link, and its drop unless another line passes it, as
  [sharing a host](../coexistence.md#the-kill-switch-beside-other-programs)
  says. A transparent proxy of the host's own traffic, a mark and a local route
  that deliver its flows to the proxy, is the usual case: in the labs a route
  chain at output marking a send beyond the LAN into a table holding a local
  default on `lo` met output's drop in both families. Output's fib line passes a
  packet whose destination `fib daddr type` reads local
  ([IPv4](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv4/netfilter/nft_fib_ipv4.c?id=940de590b839f71d6dc846160534bf202401b8b7#n58),
  [IPv6](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv6/netfilter/nft_fib_ipv6.c?id=940de590b839f71d6dc846160534bf202401b8b7#n89)),
  whatever gave the packet that destination, NAT at output or a route chain
  rewriting it, and postrouting's lines judge the link it leaves by, which the
  reroute at output looks up again
  ([IPv4](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv4/netfilter.c?id=940de590b839f71d6dc846160534bf202401b8b7#n49),
  [IPv6](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv6/netfilter.c?id=940de590b839f71d6dc846160534bf202401b8b7#n44)).
- A program that sets the mark 0x72 on its packets, by `SO_MARK` or a chain at
  output or at postrouting ahead of 2147483646, passes. It needs
  `CAP_NET_ADMIN`.
- A packet socket, a tc or eBPF program on a link's egress, and an IPsec policy
  found after source translation pass the chain or skip it.
- A query systemd-resolved sends through one link to a DNS server outside the
  LAN fails where no other line passes it, exit live or not, and status names
  that server. An endpoint name that fails to resolve while the switch holds is
  named too. A DHCP client's unicast renewal to a server beyond the LAN is
  refused where no other line passes it, and falls back to its broadcast, and so
  is a DHCPv6 client's message to a server beyond the LAN under Server Unicast,
  which falls back to `ff02::1:2`.
- The switch holds from RANet3's start, not from boot. The NixOS module starts
  the daemon after `network-online.target` and loads no earlier filter. Before
  the daemon starts, RANet3 provides no kill switch. What each stop leaves of
  it, and how to remove that by hand, is in
  [its lifetime](../routing.md#the-kill-switch-on-linux).
- A TCP connect the chain refuses waits out its retransmissions rather than
  failing at once: an IPv6 connect bound to no address beyond the LAN while no
  exit is live, whose second lookup passes 5450, and every connect bound to the
  uplink's address or device. An IPv4 connect bound to no address meets 5450's
  `ENETUNREACH` at once where 5450 is there, which
  [the switch's lifetime](../routing.md#the-kill-switch-on-linux) gives for each
  stop.
- A source-specific announcement of this node's, D from S, gets no 5445, so the
  host's own unmarked lookup to D the mesh's table passes on fails at 5450.

An unwritten `fallback` is `"none"`, so the switch's costs above are the default
in mode 2 and [mode 3](../routing.md#mode-3-on-linux) alike. In mode 3
`fallback = "uplink"` leaks as in mode 2 while the path is down. Three more
limits are mode 3's own:

- Every packet of the host that only a default would carry is encapsulated at
  this node, so the Time Exceeded and Parameter Problem a waypoint sends to the
  path's outer source reach this node, the headend, and are not relayed to the
  host, the gap [the deviations](protocol-deviations.md#icmp-answers) name for
  RFC 8754 section 5.4. `End`'s Packet Too Big reaches the host, and an error
  about the inner packet takes the return path a reply does, as
  [exit nodes](../exit-nodes.md#the-return-path) give.
- The path's state is one for both families. An exit serves its egress segment
  while at least one family is ready and every family its host carries out is,
  as [egress segments](../exit-nodes.md#egress-segments) give. So an exit whose
  host carries out a family it cannot translate withdraws its SID, and a leaf
  behind it is refused in both families under the default. An exit whose host
  carries out one family keeps serving, and the leaf's other family is lost at
  the exit, counted in `ranet3_segments_not_ready_total` and answered as that
  section gives, while the first works.
- A waypoint can send the host's packets to another node through that node's
  subnet, in the case [mode 3](../routing.md#mode-3-on-linux) names.

The rule about the unspecified address follows the macOS kernel's fallback of a
scoped lookup, which
[the zero-free cover](../routing.md#the-zero-free-cover-on-macos) describes. A
route out of the tun as small as `0.0.0.0/24` would take that fallback away, so
in [mode 2](../routing.md#choosing-the-exit), in a family the mode covers, such
a route goes in as the zero-free cover's members it contains, and one inside
[the hole](../routing.md#the-zero-free-cover-on-macos), which contains none, not
at all.

`cap.table.grace` has a floor of 1 second. A value above 0 and under 1 second is
refused by name, and 0 takes the default. The hold is checked once a pass, and
each pass reads the routing table, so a shorter grace would only make passes
more frequent. While a capturing route is in play and a session is live, the
reconciler runs a pass at least once a grace.

A session counts as live for 20 seconds after the last message from its peer
that the session follows, as
[endpoint updates](protocol-deviations.md#endpoint-updates) gives, and for 20 to
30 seconds after its last authenticated ESP, which the session notices up to 10
seconds late. Without the hold a laptop whose mesh has gone loses every network
it has rather than only the mesh. With literal endpoints its sessions still
redial over the uplink, since the underlay keeps off the mesh's routes. An
endpoint name resolves only where its query keeps off them too, as
[the underlay socket](#the-underlay-socket) gives for Linux and the next
paragraph for macOS.

On macOS RANet3 resolves an endpoint name with Go's own resolver, as on Linux,
and its query to a nameserver outside `overlay` names the interface
[the selection](../routing.md#the-underlays-interface-on-macos) answers for that
nameserver, with `IP_BOUND_IF` or `IPV6_BOUND_IF`. A lookup scoped to that
interface passes the zero-free cover and the kill switch's rejects over
([rt_lookup_common](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/net/route.c#L3316)),
so the query leaves by that interface whether or not an exit is live. Where the
selection holds no route for the nameserver, the query is refused. A query to a
nameserver inside the overlay names no interface. A nameserver on the host
itself takes the query on `lo0`, and its own query upstream names no interface,
so under `cap.exit` it follows the cover, as a stub's does on Linux. A query to
a nameserver only another program's tun routes names that tun, as the host's own
route to it does, so it leaves through that program's tunnel. On iOS and Android
RANet3 prepares no query socket for its endpoint lookups.

Application DNS is not yet kept on the exit, on Linux or macOS. Under `cap.exit`
the host's DNS settings stay as the host has them, and RANet3 runs no DNS server
or forwarder. An application's query leaves as any other packet of the host's
does, as
[where a lookup ends on Linux](../routing.md#where-a-lookup-ends-on-linux) and
[on macOS](../routing.md#where-a-lookup-ends-on-macos) give, so a query to a
server on the LAN, a link-local server or one reached through a named link can
leave by the uplink.

On macOS an unscoped `/0` out of the tun would collide with the host's own
default, because macOS has no route replace. Under `cap.exit`, in a family the
tun holds an overlay address of, the reconciler installs it as the zero-free
cover instead, and the hold judges the cover by its `/0`. A member goes in whole
over an address the underlay sends to wherever the host's route to it is the one
holding the zero address, because no member holds the zero address a datagram
that names its interface falls back to, as
[the zero-free cover](../routing.md#the-zero-free-cover-on-macos) describes. An
exit serving Macs advertises the `/0` only, as
[exit nodes](../exit-nodes.md#what-to-advertise) describes.

**While the down set of a Linux node stands, its overlay refuses an operator's
route shorter than an overlay prefix no carve-out equals.** The down set of
[the overlay while a node is down](../routing.md#the-overlay-while-a-node-is-down)
stands where a stop installed it until a start releases it, a disable takes it
or another writer deletes a rule of it, as below. Each pair lets main answer
only with a route as long as the prefix or longer. Where overlay prefixes nest,
main's route as long as the shorter prefix answers an address in the longer one.
A shorter reject route of main refuses with its own error. Another program's
rule at a priority below 32765, or at 32765 added before the stop wrote the down
set, still answers what 32764 leaves before the refusal does, and one added at
32765 after it answers no destination the refusal covers. The command
`ranet3 disable reconciler` asks to withdraw the down set too, even one already
in place. Each later stop asks the same until the reconciler starts again. See
[`disable reconciler`](../control-socket.md#acting-on-a-running-node) for what
the command waits for. Where [withdrawal fails](#kernel-routes), rules can still
stand. A reboot clears the down set, so from the boot until the next start an
overlay destination leaves by the host's routes, main's default among them. A
prefix a carve-out equals has no pair, and a carve-out's link lost after the
network watch's last read before a stop of the daemon leaves its prefix to the
host's routes, main's default among them, until the next start, while a prefix
that a link coming up after the stop covers by a shorter network stays refused
until then, as
[the overlay while a node is down](../routing.md#the-overlay-while-a-node-is-down)
gives. After a stop of the daemon no pass runs, so a rule of the down set
another writer deletes, as systemd-networkd does where
[sharing a host](../coexistence.md#routes-on-linux) gives, stays out until the
next start. Where that writer deletes the 32764 of a prefix alone, that prefix's
32765 still refuses its addresses, unless a rule ahead of it answers first, the
32764 of a shorter prefix where prefixes nest among them. Where it deletes the
32765, a lookup to an address of the prefix can reach the host's routes, main's
default among them, unless the pair of another prefix of the down set that holds
the address, or a rule ahead of 32765, answers it first.

## The kill switch on macOS

[The kill switch on macOS](../routing.md#the-kill-switch-on-macos) is reject
routes on `lo0`, and its one list gives what leaves by a link outside the mesh
while no exit is live and after a crash. Against Linux's filter, which drops
what leaves by a link other than the tun beyond the LAN and this node's own
prefixes, it has these costs:

- A socket scoped to the uplink, or bound to its address, passes the rejects
  over, but for an IPv4 TCP connect bound to its address, as
  [the one list](../routing.md#the-kill-switch-on-macos) gives.
- Another program's route longer than a reject's key, such as another VPN's,
  carries the traffic inside it, and one at a reject's key keeps the switch from
  reading back.
- [The zero-free cover's hole](../routing.md#the-zero-free-cover-on-macos)
  leaves by the host's own route.
- A TCP connection or a connected UDP socket opened over the uplink before the
  rejects went in keeps sending by the uplink while it lasts, in either family,
  where Linux's filter drops it from the next packet on.
- This node's own prefixes outside the overlay pass only where a route of the
  host's reaches them, where Linux passes them by 5445.
- A hold a crashed instance left at a prefix the next configuration no longer
  holds stays on `lo0` until the Mac restarts or the operator deletes it, where
  Linux's next start deletes its holds by their protocol.
- `cap.exit.inbound` is refused, since a service's replies pass or not by its
  protocol and how its socket is bound, and `cap.exit.lan` widens nothing.
- The switch reports no drops, since RANet3 reads no count of the rejects.

## Source-specific routing

The mesh routes by source as well as destination
([RFC 9079](https://www.rfc-editor.org/rfc/rfc9079)). The mesh's route table is
keyed by `(source, destination)` prefix pairs. A lookup uses each packet's real
source address as it arrives on the tun, not a single configured address.

The destination comes first. The longest destination that holds an entry whose
source matches wins. Among that destination's entries, the longest matching
source wins. A destination with no matching source falls back to a shorter
destination.

The route of a packet read off the tun is decided, where it is at all, by the
table as it stands then. A route that changes reaches every route decided after
it, that of the next packet of the same source and destination in the same read
included. [The checks at the mesh's edge](../routing.md#transit) judge a
packet's source by answers they may keep until the first read that begins after
the write of the change completes.

The kernel's table is not the mesh's.
[What a send with no source meets](../routing.md#a-send-with-no-source-in-mode-2)
there, and which routes
[stay out of it](../routing.md#a-source-holding-the-unspecified-address), are
the reconciler's, and
[the protocol deviations](protocol-deviations.md#source-specific-routes-in-the-kernel)
say where the two differ.

An ICMPv6 error this host sends about a packet it forwards
[has no source yet](https://github.com/torvalds/linux/blob/c03c1a14507dfaf8b856c2608f9ac216021fc222/net/ipv6/icmp.c#L746-L765)
either where the route it takes has a preferred source. So in mode 2 on Linux a
node forwarding between its uplink and a LAN outside the mesh sends its time
exceeded and packet too big about a packet from beyond the uplink into the tun,
where no route of main longer than `/0` holds the remote. The error quotes the
start of that packet, and the exit has no flow to match it to, so path MTU
discovery and traceroute toward that LAN's hosts fail. This stands until a
router in use takes a mesh exit and forwards for such a LAN, or a flow stalled
this way is reported.

Linux records a smaller path MTU on
[the route it finds from the quoted packet's source](https://github.com/torvalds/linux/blob/c03c1a14507dfaf8b856c2608f9ac216021fc222/net/ipv6/route.c#L3015-L3033),
the learned default. In mode 2 a UDP socket bound to no address, connected or
not, sends by
[the route for a send with no source](../routing.md#a-send-with-no-source-in-mode-2)
instead. It goes on sending datagrams the path does not carry, and each is
dropped and answered with Packet Too Big, where a socket bound to an address of
the tun fits from the second datagram on. A connected socket reads `EMSGSIZE`,
"Message too long", from the send after each answer, and an unconnected one
reads it only where it
[sets `IPV6_RECVERR`](https://github.com/torvalds/linux/blob/c03c1a14507dfaf8b856c2608f9ac216021fc222/net/ipv6/udp.c#L772-L780).
With [`link.mtu`](../path-mtu.md) at what the path carries, which a reload
applies, the host cuts such datagrams itself. A TCP connection
[looks its route up again from its address](https://github.com/torvalds/linux/blob/c03c1a14507dfaf8b856c2608f9ac216021fc222/net/ipv6/tcp_ipv6.c#L361-L374)
and fits from then on. It loses the segments in flight, and Linux 6.1 and 6.18
can lose a lone one twice, one retransmission timeout apart. Each later
connection from a socket bound to no address loses its own first segments again.
An MTU on the route would hold every such connection to the narrowest path, so
the reconciler writes none. This stands until an application whose datagrams are
lost this way is reported, or Linux records the answer where such a socket's
next send reads it.

## The tun device

**The daemon does not manage the tun device's address or routes unless you ask
it to.** It creates the device and brings it up. On Linux it attaches instead to
an existing device that `link.tun` names, but never to one of the default name
`ranet3`. An optional reconciler, `internal/kernel`, mirrors the learned routes
into its ordinary table on Linux and, under `cap.table.sourced`, into a separate
table for the sourced mirror, or on macOS into the single table that platform
has, and it can assign the configured addresses. On macOS in mode off it scopes
the routes that would otherwise capture the host, and under `cap.exit` installs
them as [the zero-free cover](../routing.md#the-zero-free-cover-on-macos) gives
for each mode and family. On Linux its policy rules give a route that counts as
a default by its length the traffic from this node's own prefixes to a
destination outside the overlay, for a lookup bound to no device where the rows
before it pass the lookup on, as rows L6 to L12 of
[where a lookup ends](../routing.md#where-a-lookup-ends-on-linux) give. The
`cap.table` block in
[the configuration reference](../configuration-reference.md) turns it on. It is
off unless enabled. Without it, another program assigns the addresses and
installs the kernel routes.

**On a tun that outlives the mesh, a shutdown leaves the exit's stopped rules
behind.** The translator under `cap.egress` keeps its chains until the mesh has
closed, so each frame the mesh wrote to the tun meets them, and then asks the
kernel of the daemon's own network namespace for the device of the index the tun
held at the start. Closing the tun the daemon makes unregisters the device
before the mesh's close returns, and unregistering a device
[flushes every CPU's backlog of its frames](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/core/dev.c?id=940de590b839f71d6dc846160534bf202401b8b7#n12496)
and
[waits out each of its frames in flight](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/core/dev.c?id=940de590b839f71d6dc846160534bf202401b8b7#n12498),
so where the kernel answers that no device holds the index, the translator
withdraws and leaves nothing of its own. A tun that `link.tun` attaches to
stays, and the kernel can hold a frame it took past the mesh's close: in another
CPU's backlog where its receive is steered, in a cpumap where generic XDP
redirects into one, in an ifb its ingress is redirected to, or in a queue
waiting for a userspace verdict. A withdrawal there lets such frames leave under
their leaf's address. So wherever a device holds the index, or the kernel's
answer does not say for that one index, the translator ends the shutdown as
`ranet3 down` does, its stopped rules written and the translation's chain kept,
and warns. The index can name another device by then, since the kernel
[gives a device made with an index it asks for that index where it is free](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/core/dev.c?id=940de590b839f71d6dc846160534bf202401b8b7#n10869)
and
[lets one moved in from another namespace keep its own where it is free](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/core/dev.c?id=940de590b839f71d6dc846160534bf202401b8b7#n12772),
and that device reads as the tun, which leaves the stopped rules. The tree's
test of such a tun, steered, not steered, and beside another namespace's sysfs
naming a device of its name and index, reads the stopped rules left and no frame
under the leaf's address after each of its shutdowns. What stays, what it does
and how it goes are on [the exit page](../exit-nodes.md#reloads-down-and-up).

**A tun another program takes out of the daemon's namespace while the shutdown
reads whether it is there can let a frame out.** A removal
[takes the device out of the namespace's list](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/core/dev.c?id=940de590b839f71d6dc846160534bf202401b8b7#n12491)
ahead of that flush and wait, and a move to another namespace
[takes it out](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/core/dev.c?id=940de590b839f71d6dc846160534bf202401b8b7#n12791)
and flushes no backlog, so a translator reading in that moment finds the tun
gone and withdraws while a frame it took can still reach the forward hook and
leave under its leaf's address. And a device another program makes with the
tun's old index, or moves in holding it, takes a frame an ifb held for the tun,
since the ifb
[hands each frame to the device its index names](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/drivers/net/ifb.c?id=940de590b839f71d6dc846160534bf202401b8b7#n115)
then: the frame comes in by that device, which no rule of the exit's holds, and
leaves under its leaf's address whether the translator withdraws or not. Only
another program acting on the tun or its index at the shutdown meets these.

**Once the tun's routes are withdrawn, what the host itself sends to a leaf can
leave by another link.** A packet the host sends to a leaf's mesh address meets
none of the exit's drops, and
[the exit page](../exit-nodes.md#what-the-host-itself-sends-to-a-leaf) gives
when it leaves, the kinds a run or the kernel's source shows and what each
family needs for one to leave.

## Babel

Babel only exchanges control packets inside authenticated ESP tunnels. A local
routing daemon cannot peer with the embedded speaker over the tun. Learned
routes select the outgoing ESP peer after the kernel has routed a packet to the
tun.

IPv4 announcements use the control link's IPv6 link-local next hop, AE 4 of
[RFC 9229](https://www.rfc-editor.org/rfc/rfc9229). A peer has to accept IPv4
routes with an IPv6 next hop. AE 4 updates are accepted on receive, and so are
ordinary IPv4 updates that follow an IPv4 Next Hop TLV in their packet.

The Babel control state and forwarding publication share 1 mutex. Selection
takes feasible routes only, against the source table. Of the routes of finite
cost, it checks the selected one and each that would take the lead from those
before it, since no other changes the result. A speaker that re-advertises what
it learns cannot rely on the structural loop freedom of
[RFC 8966 Appendix E](https://www.rfc-editor.org/rfc/rfc8966.html#appendix-E).
Every finite advertisement leaves through 1 function, which records the
feasibility distance before the packet is built. A Hello or IHU reruns selection
only for the prefixes its neighbor's changed cost can move: those whose selected
route is the neighbor's, those the neighbor's route now costs less than the
selected one for, and those whose selection a timer or a cheaper route held back
by the switching margin has left open. Each session's receive path takes the
mutex for every Babel packet it delivers, and a full reselection of every prefix
a neighbor offers walks every neighbor's route for each. A packet or a run-loop
pass reads the hold clock once, and every route cost it weighs takes that
reading. Local prefixes take precedence even after a router id change. Remote
Hello, IHU, and Update expiration is scheduled independently of local send
intervals.

No log line and no file is written under the mutex. The speaker's log lines wait
in a queue for 1 writer, which keeps their order, and a seqno limit is saved
beside the speaker's work, so neither a slow log nor a slow disk holds up the
Hellos, the updates or the packets it reads. A line said while the queue is full
is dropped and counted in `ranet3_babel_log_dropped_total`, which
[the metrics](../metrics.md) serve while the log still takes no line. The routes
a full route table or a full source table refuses are counted there too, so a
dropped warning leaves its count. When the speaker stops, it waits up to 1
second for the lines still in the queue, and a process that exits after that
loses those still waiting.

A missed Multicast Hello reruns selection for the whole table, as
[RFC 8966 section 3.4.1](https://www.rfc-editor.org/rfc/rfc8966.html#section-3.4.1)
asks. A pass counts every Hello missed by then in one step, and the misses wake
one no sooner than a quarter of this node's Hello interval after the last pass,
and no sooner than 25 ms after it where that is longer, however short the
interval the neighbor names. That is at most 1 pass a second at the defaults and
40 at the shortest intervals, and the cost trails the misses by up to that long.
Once the neighbor's last 16 Hellos are all missed ones, another miss changes
nothing, and none wakes the speaker however long the neighbor's Unicast Hellos
keep it up. With `cap.babel.quality` at `"etx"` the link's cost is infinite by
then. At `"none"` the cost is not adjusted for loss, so no miss moves it: it is
still the cost the neighbor reports, the round-trip penalty and the configured
extra.

A wildcard retraction,
[RFC 8966 section 4.6.9](https://www.rfc-editor.org/rfc/rfc8966.html#section-4.6.9),
reads the whole table the first time. The neighbor's next one reads only the
prefixes it sent up to 128 finite updates for in between, and passes over the
routes that are retracted already. One after 129 finite updates or more reads
the whole table again. A packet of the 1232 octets this node sends holds fewer
updates than that, so one that alternates updates and wildcard retractions has
the table read once at most. A neighbor's packet cut into fragments is put back
together up to 65,535 octets, and it has the table read once more for each
wildcard retraction behind 129 finite updates or more.

When a neighbor comes up, a node sends it a Hello at once and asks it for its
whole table with a wildcard Route Request, which
[RFC 8966 section 3.8.2](https://www.rfc-editor.org/rfc/rfc8966.html#section-3.8.2)
allows at any time. The end that dialed, which can start its session just after
its neighbor, then learns the neighbor and its routes about 1 round trip after
the neighbor hears it, not after the neighbor's next Hello and next periodic
update, up to 4 and 16 seconds at the defaults. A neighbor that sends no Hello
when a session comes up is learned at its next Hello, up to 1 hello interval
later.

## Dataplane

On Linux, RANet3 opens 1 tun queue per CPU the Go runtime uses, up to 256, and
keeps each inner flow on 1 queue. When the Go runtime uses more than 1 CPU, an
existing named tun must therefore be created with `IFF_MULTI_QUEUE` (for a
systemd-networkd `.netdev`, set `MultiQueue=yes` in its `[Tun]` section). A
process on 1 CPU can also attach to a single-queue tun. The daemon sets that
device's `gso_max_segs` to the 128 packets 1 read holds, so the kernel splits a
larger GSO frame before a read would cut it. 1 read lays its packets out in 1
buffer of 131070 bytes, which holds the largest GSO frame the tun hands over and
a packet of 65535 bytes, whatever `link.mtu` is.

Tun readers hand bounded batches to shared encryption workers. For each of its
peers, a read takes that peer's sequence range and a place in its queue in one
step, so each peer's batches leave in the order of their sequence numbers,
whichever worker seals them first. Each peer's sender sends from the head of its
queue once that batch is sealed, adding the sealed batches behind it to the call
while it holds fewer than 128 packets. Each peer admits a read's packets against
a budget of its own, 5,734,400 bytes with each packet counted as at least 1400
bytes, without waiting. The packets of a read bound for a peer whose budget
lacks room are dropped and counted, so a peer whose transport stalls costs the
others nothing. The budget lasts about 5 milliseconds at 10 Gbit/s and 15
milliseconds at 3 Gbit/s, and holds at most 4096 packets. A read larger than the
whole budget is taken only when the peer holds nothing else, and above a
`link.mtu` of about 45 KB such a read, cut into fragments for a narrow session,
can carry more than 4096. Its sender bounds the delay through that queue with
CoDel, dropping 1 packet at the head once the delay has stayed above 5
milliseconds for 100 milliseconds and at least the session's MTU stays queued
behind it. The readers wait only for the read batches every peer shares, and for
room in the queue of batches the workers take, which the sessions' forwarded
packets share with them.

A peer's send budget does not bound session teardown. If its transport stalls
inside a send, closing the session closes its mux first, then waits up to 5
seconds for the peer's sender. If the send remains blocked, `Peer.Close` returns
after that grace and the sender can remain alive after session teardown, until
the transport unblocks or its hub closes.

Packet lookups read an immutable SADR trie snapshot without locking. Route
changes copy the affected path and publish it atomically. Diagnostics iterate
the same snapshot. ESP batches similarly capture an immutable set of installed
SAs, retaining keys for work already in flight during a rekey. Receive
processing on 1 core runs inline. Multicore receive workers authenticate
concurrently and commit replay state in intake order before delivering tun
batches. Each packet is decrypted in place and written to the tun from the
buffer it was received or copied into, where its 16 bytes of ESP header and IV
are the room a tun write takes in front of it. Linux UDP receive reads a full
vector, of 128 messages on a shared socket and 4 on a socket connected to 1
peer, each message into a 64 KiB buffer from a pool the node keeps, and macOS
reads 1 datagram a call into one. The node takes the datagrams of a read at most
128 at a time. A datagram of up to 32 KiB that is the only one of its buffer
among the datagrams taken with it is copied once its session has room for its
batch, into a buffer from the pool of the least power of two from 2 KiB that
holds it, and its batch does not hold the 64 KiB buffer. On macOS, and on a
Linux socket whose reads the kernel does not coalesce, every datagram is the
only one of its buffer. A datagram of a coalesced message is the only one of its
buffer among those taken with it where a split at 128 separates it from the rest
of its message. No other packet is copied between the socket and the tun, and a
packet an exit on Linux takes out of its outer header is written from the buffer
it was received or copied into. A read goes into the same buffer again where
nothing else holds it, and into a fresh one from the pool in place of each
buffer still held, which goes back to the pool once every batch with a packet in
it has been released, as a copy does. A session merges the batches that have
finished decrypting, consecutive from the next in receive order, into 1 delivery
in that order, or makes 1 delivery of each batch where receive runs inline, and
releases a delivery's batches together once every packet of that delivery has
been written to the tun, sealed toward another peer, dropped or, on macOS,
handed to the exit, which copies it and keeps nothing of the delivery. The
userspace exit on macOS copies each packet the mesh hands it into a buffer of
its own. It sends a UDP datagram it takes straight from the mesh through the
host's socket from that buffer, copies an echo request once more to write its
mapping's identifier into it, and copies a datagram it hairpins to another
mapping into a new packet toward the mesh. Each packet it hands its stack, each
TCP segment among them, is copied again into a buffer of gVisor's, and a small
segment once more where gVisor appends it to the last in a receive queue. A UDP
datagram or an ICMP message the stack hands back is copied twice more, gathered
out of the stack's buffers and then written after its headers as 1 packet. For a
TCP connection the exit copies what the stack received into a buffer of its own
and writes it to the host's socket from there. Replay checks and nonce storage
are amortized across ESP batches, and already-completed send/receive batches are
combined without waiting for additional traffic, but for control packets, each
of which is sent alone. Encryption workers reuse packed ciphertext buffers only
after the ordered sender finishes its UDP call, retaining separate storage for
work in flight. Replaced inbound SAs remain usable for 5 seconds after their
Delete acknowledgment, or until their lifetime ends if that comes first, so
queued and reordered packets can drain during a rekey. The end that answered a
peer's rekey can go on sending on the replaced SA after the rekey, as
[Rekeying](protocol-deviations.md#rekeying) describes.

## Paths under 1280 bytes

On Linux and macOS RANet3 does not let its own datagrams fragment, outside 1
case. There each session searches its path for the largest packet it carries,
between 1280 and `link.mtu`, and a larger packet is answered with Packet Too Big
or fragmentation needed, or cut when it is IPv4 without DF, or dropped where it
cannot be cut, as [path MTU](../path-mtu.md) describes. A path that cannot carry
1280 bytes in 1 datagram is under the floor. 1280 bytes is the least IPv6 asks
of any link. An IPv4 path is under the floor below 1344 bytes, and an IPv6 path
below 1364 bytes. A session on such a path holds its budget at 1280 and lets the
host fragment its datagrams.

On Linux, while any session of a family is under the floor, that family's
sockets let the host fragment their datagrams, the shared one and each one
connected to 1 peer. The IPv4 sockets set `IP_PMTUDISC_DONT` and send without
DF. The IPv6 sockets set `IPV6_PMTUDISC_WANT`. Every other session of that
family pauses its search meanwhile, because a probe the host may fragment
measures nothing. macOS does the same for IPv4, because `IP_DONTFRAG` holds for
a whole socket. For IPv6 it lets only that session's datagrams fragment. A
session under the floor sends 1 datagram per message rather than segmenting.

Fragmenting has 3 limits. IPv6 is fragmented only where it is sent, so an IPv6
path under 1364 bytes whose narrow hop sends no Packet Too Big stays a black
hole. Every 10 minutes the session confirms the floor with DF again, so behind
such a hop it can lose its largest datagrams for up to 18 seconds every 600
seconds. And under sustained loss of fragments the receiver's 4 MB of reassembly
memory fills with datagrams that never complete, and it then reassembles nothing
until they expire, in both families. A steered IPv6 packet of 1280 bytes through
a narrow session is lost too, as [segment routing](../segment-routing.md)
describes.

An IKE message does not wait for the host to fragment it. Where both ends sent
`IKEV2_FRAGMENTATION_SUPPORTED` in `IKE_SA_INIT`, as RANet3 always does, a
message larger than the path goes in the fragments of
[RFC 7383](https://www.rfc-editor.org/rfc/rfc7383.html), each cut to fit the
threshold: the path MTU the host holds for the peer, or 1280 bytes for IPv6 and
576 for IPv4 where the host knows none or a smaller one. `IKE_SA_INIT` always
goes whole. A request that goes unanswered twice under a threshold above its
family's floor steps to the floor at its next send, the schedule's, or a probe's
where the step cuts it again, as a move of the host's default or one of its
addresses ([moving hosts](../platforms.md#moving-hosts)) or `ranet3 debug probe`
asks for one, and stays there until its exchange ends. While a
[new address](protocol-deviations.md#the-check-of-a-new-address) of the peer's
waits for a check, that floor is the smaller one of the 2 addresses the request
goes to. A request too large to go whole at the floor is cut for it at the step,
and its waits start over. A request that fits the floor whole, such as a
liveness check, only moves its threshold and keeps the sends and waits the
[IKE limits](#ike) give it. The session's next exchange starts at the path's
threshold again. A narrower hop that sends no ICMP message, or one beyond the
interface on macOS, which reads only the interface's MTU, then delays each
exchange whose request it drops by 6 seconds instead of failing it. An answer
never steps down by itself. It is cut for the path's threshold at each send, and
within the largest datagram of the peer's request in fragments, or of the repeat
that draws it again, where that is smaller, never under the floor, which for an
answer of a running session is the smaller one of the peer's stored address and
the address it goes to. A responder behind such a hop thereby follows the
initiator's step, and the first answer to a request in fragments already fits
the datagrams that request came in, or the floor where that is larger.

## One-sided kex reload

An IKE SA of `x25519+mlkem768` cannot rekey after only 1 end reloads
`cap.crypto.ike.kex` to classical entries while the other still lists
`x25519+mlkem768`. The reloaded end offers only classical entries, which the
unchanged end refuses because its rekeys must keep ML-KEM-768. The unchanged end
offers only entries joining ML-KEM-768, which the reloaded end no longer
permits. Both answer `NO_PROPOSAL_CHOSEN`. The refused rekeys leave the session
on its existing joined IKE SA and retry with
[backoff](../configuration-reference.md#capcryptorekeyretry).

Reload both ends with lists that permit a common classical entry to let rekey
proceed, or wait for the existing IKE SA's
[lifetime](../configuration-reference.md#capcryptorekey) to end the session and
the dialing node to reconnect under the new lists. Waiting does not end an IKE
SA whose lifetime is disabled. A one-sided reload therefore leaves a session
interruption at the lifetime unless the lists are reconciled before it.

## ML-KEM and the path

A kex entry joined by `mlkem768` or `mlkem1024` adds 1 `IKE_INTERMEDIATE`
exchange to the handshake, as
[`cap.crypto.ike`](../configuration-reference.md#capcryptoike) describes. Its
request carries the ML-KEM-768 encapsulation key in an IKE message of 1249
octets, a datagram of 1281 bytes over IPv4 and 1301 over IPv6 with the Non-ESP
Marker and the UDP and IP headers. Its response carries the ciphertext in 1153
octets, a datagram of 1185 and 1205 bytes. ML-KEM-1024's key makes the request
1633 octets, a datagram of 1665 bytes over IPv4 and 1685 over IPv6.
`IKE_SA_INIT` carries no ML-KEM key. A joined entry adds to the `IKE_SA_INIT`
request a proposal of its own, which holds an `ADDKE1` transform of 8 octets,
and an `INTERMEDIATE_EXCHANGE_SUPPORTED` notify of 8 octets.

An IKE SA rekey that runs a joined entry, either end's, and a peer's Child SA
creation or rekey that runs one add 1 `IKE_FOLLOWUP_KE` exchange after the
`CREATE_CHILD_SA`. Its request carries the same key and the 16-octet
`ADDITIONAL_KEY_EXCHANGE` notify that links it to the `CREATE_CHILD_SA`, an IKE
message of 1265 octets, a datagram of 1297 bytes over IPv4 and 1317 over IPv6.
Its response carries the ciphertext in 1153 octets, as above. With ML-KEM-1024
the request is the 1265 octets with the 384 more that its key adds, 1649 octets,
a datagram of 1681 bytes over IPv4 and 1701 over IPv6.

Linux and macOS send IKE with DF, so a message larger than the path never
arrives whole. To a peer that supports RFC 7383 it goes in fragments, as
[paths under 1280 bytes](#paths-under-1280-bytes) describes. The ML-KEM-768
request of 1301 bytes over IPv6 crosses a 1280-byte path that way, and the
requests of ML-KEM-1024 cross a 1500-byte one, in a rekey's `IKE_FOLLOWUP_KE`
too and at the IPv4 floor of 576 bytes as well. A peer without RFC 7383 still
needs the whole path. There a path that carries less than the request, such as
an IPv6 path at the 1280-byte minimum or a tunnel of 1280 bytes, loses it. The
handshake then fails, and a rekey's `IKE_FOLLOWUP_KE` goes unanswered until the
IKE SA is deemed failed and the session ends. The one exception is a family
whose sockets let the host fragment while a session of that family is under the
floor, as above.

## Limits by area

Each table gives a fixed bound, its value, and what happens past it. Bounds you
can configure are in
[the configuration reference](../configuration-reference.md).

### IKE

| Limit                                                             | Value                                                                                                                                                     | Past it                                                                                                                       |
| ----------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| Half-open SAs before a cookie                                     | 32 in all, or 2 from 1 address, including concurrent requests                                                                                             | An `IKE_SA_INIT` without a valid cookie is answered with one (RFC 7296 section 2.6)                                           |
| Half-open SAs                                                     | 256 in all, 16 from 1 address                                                                                                                             | A further `IKE_SA_INIT` is dropped unanswered, and its sender retransmits                                                     |
| Error answers sent in the clear                                   | 256 at once, then 32 a second, for the whole node                                                                                                         | A further one is not sent, and at most 1 log line every minute counts those held back                                         |
| Responder handshake                                               | 30 seconds until it answers an authenticated `IKE_AUTH`                                                                                                   | The handshake is abandoned                                                                                                    |
| `IKE_INTERMEDIATE` exchanges in a handshake                       | 1 where the chosen kex entry joins an additional key exchange, 0 otherwise                                                                                | A further one, or an `IKE_AUTH` ahead of it, is answered `INVALID_SYNTAX` and the handshake ends                              |
| Wait for a peer's `IKE_FOLLOWUP_KE`                               | 62 seconds from this end's answer to the rekey's `CREATE_CHILD_SA`                                                                                        | The peer's rekey is dropped, and its `IKE_FOLLOWUP_KE` is answered `STATE_NOT_FOUND`                                          |
| Rekeys in a row answered `STATE_NOT_FOUND`                        | 3                                                                                                                                                         | The IKE SA is deleted, and the session ends, where no SA of the peer's chained rekey is held                                  |
| Canceled dial's wait for its `IKE_AUTH` answer                    | 2 seconds                                                                                                                                                 | The dial ends, and a peer whose answer is late keeps its session until liveness fails                                         |
| Sends of a request not cut again                                  | 5, waiting 2, 4, 8, 16 and 32 seconds after each                                                                                                          | The exchange fails after 62 seconds, and its IKE SA is deemed failed, unless one of the next 2 rows applies                   |
| Sends while the peer's other traffic continues                    | 20, about 9 minutes in all                                                                                                                                | The exchange fails, and its IKE SA is deemed failed though the peer's ESP still arrives                                       |
| A check, question or `INVALID_SPI` hearing the peer after 5 sends | 6, the sixth at the fifth's deadline, waiting 2 seconds after it                                                                                          | It fails after 64 seconds, 2 to 34 after the proof that earned the sixth send, and its IKE SA is deemed failed                |
| Silence before a liveness check                                   | No exchange, and the check not [held back](../development/debug.md#commands): 10 seconds after authenticated IKE, 10 to 20 after ESP                      | The session sends a check, declaring a silent peer dead after 72 to 82 seconds of silence                                     |
| Check of a stored endpoint in doubt                               | At once, or 10 seconds after the answer that ended the last doubt if no probe asks, and none started from 62 seconds after the first request of the doubt | The session ends, and the node that dialed it dials again                                                                     |
| Live session                                                      | 20 seconds since the peer's last authenticated IKE, 20 to 30 seconds since its last ESP                                                                   | The session no longer counts as live                                                                                          |
| Reconnect delay                                                   | 10 seconds                                                                                                                                                | A dialer whose session ended waits this long before it dials again                                                            |
| Dial failures logged before a wait                                | 1 every 10 minutes, or 1 a minute while the reason changes                                                                                                | A further one is logged at debug as `peer dial failed again`. After a session that holds the path, the next failure is logged |
| Wait after a dial the host has no route for                       | 10 seconds, doubling after each such dial in a row up to 1 minute                                                                                         | A dialer waits this long before it dials again, unless [woken](../platforms.md#moving-hosts)                                  |
| Sends of the Delete that ends an IKE SA                           | 2, waiting 2 and 4 seconds after each                                                                                                                     | The IKE SA is deemed failed after 6 seconds                                                                                   |
| SA lifetime                                                       | `cap.crypto.rekey.child` and `cap.crypto.rekey.ike`                                                                                                       | A Child SA goes unused and an IKE SA starts only its Delete, and with no rekey the IKE SA is deleted                          |
| `TEMPORARY_FAILURE` answers to rekeys on 1 IKE SA                 | 5 minutes with no rekey of either SA completed by either end                                                                                              | The IKE SA is deleted, and the session ends                                                                                   |
| Peer rekeys                                                       | 1 per second for each kind of SA                                                                                                                          | A faster rekey is answered `TEMPORARY_FAILURE`                                                                                |
| Replaced Child SA awaiting the peer's Delete                      | up to 30 seconds, then this end deletes it                                                                                                                | Every Child SA rekey in either direction, and a peer's IKE SA rekey, is refused meanwhile                                     |
| Replaced IKE SA awaiting the peer's Delete                        | up to 2 minutes after this end replaced it, and no longer than its lifetime, or as long as it keeps an answer for the peer's resends                      | It is dropped, and a later rekey of the current IKE SA, the peer's or this end's, drops it sooner                             |
| Answer kept for the peer's resends of its IKE SA rekey            | 1 a session, up to the later of 542 seconds after it went out and 2 minutes after this end replaced the IKE SA, and no longer than that IKE SA's lifetime | A resend draws nothing                                                                                                        |
| Peer's IKE SA of a crossing rekey                                 | as long as this end's own rekey of the same IKE SA runs, then up to 2 minutes, and no longer than its lifetime                                            | Dropped. A peer's IKE SA rekey draws `TEMPORARY_FAILURE` while held. [Crossing rekeys](protocol-deviations.md#rekeying)       |
| Replaced IKE SA past this end's lost Delete                       | the earlier of its lifetime and 2 minutes after the rekey, answering requests, or as long as it keeps an answer for the peer's resends                    | It is dropped, and a later rekey of the current IKE SA, the peer's or this end's, drops it sooner                             |
| Messages in reassembly                                            | 1 for each direction of an IKE SA, beside the repeats below                                                                                               | A fragment of another message drops the fragments held                                                                        |
| Fragments of 1 message in reassembly                              | 16 KiB of charged datagrams, descriptor capacity and map storage                                                                                          | The IKE SA ends, and a dial fails                                                                                             |
| Alias data, largest AUTH and `SUPPORTED_AUTH_METHODS`             | 11356 octets with an `ip4` endpoint, 13624 without, which a request reassembles within at the floor beside the 27 octets of its Vendor ID                 | The start or reload is refused                                                                                                |
| Wait for the rest of a message's fragments                        | 62 seconds from the first fragment of its cut                                                                                                             | The fragments held are dropped                                                                                                |
| Questions of the address a peer sees                              | 1 a session every 30 seconds and 1 more at each count of a network change, none while it has a request outstanding or its liveness checks are held back   | The session is not asked. `debug nat` shows the last accepted observation, if any                                             |
| Data of a `COOKIE2` copied into an answer                         | 8 to 64 octets (RFC 4555 section 4.2.5)                                                                                                                   | The `COOKIE2` is ignored, and the answer goes without a copy                                                                  |
| New addresses of a peer                                           | 1 a session, with 1 check outstanding                                                                                                                     | The address of the peer's newest fresh request on the current IKE SA takes the place                                          |
| Sends of a check to a peer's new address alone                    | 2, waiting 2 and 4 seconds after each                                                                                                                     | From the third on its sends go to the stored address too, and its answer moves nothing                                        |
| Wait after a check of a new address drew `TEMPORARY_FAILURE`      | `first` of `cap.crypto.rekey.retry`, doubled for each in a row up to its `max`, drawn from the upper half                                                 | No check goes meanwhile. The newest address waits for it, and other requests go                                               |
| Copies of a request outstanding to a peer's new address           | 1 at once for each new address, 4 a request, counted toward neither its sends nor its deadline                                                            | The address gets the request at its next scheduled send, up to 32 seconds later                                               |
| Answers to the peer's repeats of 1 request                        | 20 from the origin, the session's stored peer endpoint defined below, and 20 from all other addresses together                                            | A further repeat from there draws nothing                                                                                     |
| Other addresses repeating 1 request                               | 4, each with a credit of the bytes it sent repeating it                                                                                                   | A newcomer takes the place of the one heard from least recently                                                               |
| Received IKE datagram                                             | 65,532 octets, after the non-ESP marker                                                                                                                   | The receive buffer cannot retain more                                                                                         |
| Decoded payload descriptors of 1 datagram                         | 524,032 octets on 64-bit builds                                                                                                                           | The datagram cannot carry another payload header                                                                              |

The second row holds even for a request with a valid cookie. More than 16 nodes
behind 1 NAT that restart at once therefore wait for their retransmissions.

The first 4 rows are those of configured sessions, and
[direct sessions](#direct-sessions) take nothing from them. The responders of
direct sessions count their half-open SAs and their error answers in the clear
apart, the errors with the same burst and rate, and the handshake of an exchange
has 10 seconds in place of 30.

An `IKE_AUTH` request in fragments carries the Vendor ID of
[the address a peer sees](protocol-deviations.md#the-address-a-peer-sees), 4
octets of payload header and 23 of data. The alias row's budgets leave room for
those 27 octets. A request between ends without negotiated fragmentation carries
no Vendor ID. Between ends that negotiated it, a request small enough to go
whole carries the Vendor ID too.
[`auth.aliases`](../configuration-reference.md#authaliases) gives what a start
and a reload count against those budgets.

The 30 seconds between a session's questions run from the first send of its last
question that left the host, so a question whose first attempt the host refused
counts from its retry. They end early once this node notices that the host's
default route or one of its addresses changed, since the answer to that question
says nothing of the network after the change. This node counts a change twice,
before and after it closes its
[sockets connected to 1 peer](../platforms.md#sockets-connected-to-1-peer), and
one move of the host can bring several changes. A question goes by the count
read right before its first send that left the host. If the count moves after
that reading and before the answer, even while the question is being sent, the
answer is dropped and the session may ask again at once. The session may then
ask once more, however many counts came since its last question, and the next 30
seconds run from the first send of that question that left the host. No change
starts a question by itself. Someone on the host's link who can change its
default route or addresses, with false router advertisements for example, can so
end the 30 seconds early and let a session that is asked send 1 more question at
each count, but they cannot start a question.

[The check of a new address](protocol-deviations.md#the-check-of-a-new-address)
has the sends of a liveness check, 5 or 6 by the table's rows. The first 2 go to
the new address alone. Each later one goes to the stored address and, while an
address waits for a check, to that one as well, so a check takes at most 10
datagrams, or 11 where it could move nothing before its second send, beside the
copies the table gives. Someone who copies an empty request of 89 octets, as an
IPv4 packet, to an address draws there at most the answer and 6 sends of the
check, 623 octets, or 767 where the check holds a `COOKIE2`. No ESP goes to an
address the peer did not answer a check at. A request already outstanding goes
to that address as well, whatever its size, by the 4 copies and by each of its
scheduled sends, at most 20 where a hostile peer withholds the answer. A rekey
that comes due behind a check waits 6 seconds and a round trip where the stored
address answers the third send, 14 seconds and a round trip where that send or
its answer is lost, and at most 64 seconds. Such a rekey can miss a `margin`
near its minimum of 10 seconds, as it can behind any liveness check.

A send the host refuses spends 1 of a request's sends in the rows above, and the
next follows on the same schedule, so an exchange with a peer the host cannot
reach fails as one with a silent peer does. In the exchanges of a handshake
after `IKE_SA_INIT` only `EHOSTUNREACH`, `ENETUNREACH` and `ENOBUFS` are taken
that way, and any other refusal ends the exchange at once. A refused
`IKE_SA_INIT` ends the dial, which then waits the reconnect delay, or the wait
after a dial the host has no route for where the refusal is `ENETUNREACH`. Once
the session runs, every refusal spends a send, and the first of a run of them is
recorded in an `ike.send.failed` event.

The errors the third row limits are `INVALID_MAJOR_VERSION`,
`UNSUPPORTED_CRITICAL_PAYLOAD` and `NO_PROPOSAL_CHOSEN`, sent in the clear to a
request that no IKE SA protects. None of them ends the handshake of a RANet3
initiator or takes it further: they are not authenticated, so it goes on sending
and waiting as if none had come. A `COOKIE`, an `INVALID_KE_PAYLOAD` and an
`IKE_SA_INIT` response that carries the handshake forward are outside the limit:
an initiator goes on after each of them, and one source that spends the limit
cannot stop another's dial. A `COOKIE` is 69 IKE octets, no larger than the
request it answers. It is the defense against a flood of `IKE_SA_INIT` requests
that
[RFC 7296 section 2.6](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.6)
gives a responder. An `INVALID_KE_PAYLOAD` is 1 IKE message of 38 octets
answering a request of at least 102 octets, and it gives its half-open slot back
as it is sent. Neither cookies nor the half-open limit bound how many go out. An
`IKE_SA_INIT` response holds its half-open slot until the handshake ends, which
for an `IKE_AUTH` whose Child SA this end refuses is once the Delete of the IKE
SA that follows the answer has ended, and the half-open limits and cookies bound
it. The burst of 256 error answers can answer every half-open slot at once, and
the rate of 32 a second fills the burst again within the reconnect delay.

Datagrams refused by their headers are dropped before payload decoding. A
decoded chain allocates one descriptor array, with one descriptor for each
payload. The opening request's array lives through proposal selection, not
through the wait for authentication. This transient allocation is separate from
the retained data below. The responder starts a goroutine for each unclaimed
datagram, so the half-open cap does not bound the number of concurrent decodes.

No ML-KEM key travels in `IKE_SA_INIT`. A responder runs ML-KEM only for an
initiator that holds a half-open slot, past the cookies. Its handshake deadline
covers `IKE_INTERMEDIATE` too. Until the handshake ends it keeps the opening
request whole. The initiator chooses its size up to the received-datagram bound
above, with no smaller admission limit.

After an intermediate exchange, the largest retained byte buffers and digests
come of an offer of P-384 for the key exchange, ML-KEM-1024 for the additional
one, AES-256-GCM and HMAC-SHA2-384, cut at the IPv4 floor, from a responder
whose `sig` list holds all four sets, the longest `SUPPORTED_AUTH_METHODS` it
sends:

| Retained data                       |     Octets |
| ----------------------------------- | ---------: |
| One half-open SA                    |     71,605 |
| All half-open SAs at the node's cap | 18,330,880 |

These figures include the opening request and answer, the responder nonce, both
key generations, the sealed intermediate answer and its plaintext and fragments,
request digests and both intermediate authentication values. The initiator nonce
shares the opening request. Each key generation occupies one prf+ stream, which
the old encryption keys keep whole. Shared bytes are counted once.

The figures exclude reassembly, counted below, and each half-open SA's
[IKE receive queue](#dataplane-and-sockets). That queue can hold its full
datagram count while the handshake goroutine is busy, each datagram up to the
received-datagram bound above. Add those stores for every occupied half-open
slot when sizing a node. Also excluded are the transient decoded descriptors
above and the datagrams waiting for the responder in the same socket table.
Concurrent unclaimed handshakes have no aggregate memory bound from admission.

These are data lengths, not heap-use limits. Unused byte-slice capacity, fixed
objects, goroutine stacks and [allocator overhead](https://go.dev/doc/gc-guide)
are outside them.

An IKE SA gathers one message of the peer's in fragments for each direction. Its
reassembly charge includes each stored datagram's full length, including
headers, IV and ICV, the capacity reserved for cleartext payload descriptors and
the final encrypted descriptor, and allowances for the queue's map and each
stored entry. Cleartext bodies share the retained header rather than copies.
Allocator size-class slack in the byte and descriptor arrays is outside the
charge. Past the reassembly limit above:

- an established session closes without a Delete, logs a warning and records
  `ike.sa.closed` with the reason `fragment limit`
- a replaced or redundant IKE SA still kept for a Delete ends alone
- a half-open SA ends
- a dial fails

Fragments left incomplete go after 62 seconds, the sends of one cut of a
request. That is shorter than the 68 seconds of a request that the step cuts for
its family's floor, as
[RFC 7383 section 2.6](https://www.rfc-editor.org/rfc/rfc7383.html#section-2.6)
allows: "Implementations can use a shorter timeout to conserve memory." Each new
cut, which comes with a larger Total Fragments, starts the message over. A
half-open SA's fragments go with the SA at the 30 seconds of its handshake,
before that.

Beside its own queues, the exchange an IKE SA last answered holds up to 4
repeats from other addresses in reassembly, one for each credit below, and a
half-open SA whose `IKE_SA_INIT` answer another address drew 1 more from its
origin, in the origin's own credit, each within the same bound and gone at the
next exchange, at the reassembly timeout or with the SA. An IKE SA thus holds at
most 6 messages in reassembly, established or half-open, since a half-open SA
takes no answer. The node's half-open cap allows at most 24 MiB of reassembly
charges, separate from the other stores above. Fragments from a peer that did
not send `IKEV2_FRAGMENTATION_SUPPORTED` are dropped before anything of them is
held.

A peer's repeat of a request this end has answered draws the kept answer again
under 1 rule wherever it comes: in a half-open SA's wait for `IKE_AUTH`, whose
`IKE_SA_INIT` request goes in the clear and whose initiator holds the keys
before it has authenticated, and past `IKE_AUTH`, where anyone who captured the
request or a fragment of it can replay it from any address. The origin is the
session's stored peer endpoint: for an initiator it stays at the dialed endpoint
until `Run` moves it, while a responder starts at the `IKE_SA_INIT` source and
adopts the `IKE_AUTH` request's source before `Run` can move it. A responder
holds its origin to a byte credit of its own, as any other address is held
below, in the `IKE_SA_INIT` exchange, whose request goes in the clear whether or
not it carries a cookie, and for the rest of a half-open SA whose `IKE_SA_INIT`
answer another address drew, since only a reader of that answer holds the SA's
keys and that reader may then be elsewhere.
[RFC 7296 section 2.4](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.4)
has an implementation "limit the rate at which they take actions based on
unprotected messages". Held to that credit or not, the origin draws the answer
at most 20 times in each exchange, the bound on the sends of 1 request that
RANet3 counts, and where it is not held to it a repeat from there draws the
answer on the request whole as it came or on its fragment 1. Every counted
repeat of a peer that resends as RANet3 does is answered, the 7 sends of a
request that the step cuts for its family's floor among them. A probe sends no
unchanged cut, and a cut again only within the 20 sends, so no request can
exceed 20 sends. From any other address and port, only the request whole as it
came, or the whole set of its fragments from there reassembled to the request's
content, draws the answer, which goes there. It draws it only within the bytes
that address sent repeating the request in the exchange, each datagram counted
with its IP header, UDP header and Non-ESP Marker. Each answer there spends its
datagrams as that send cuts them. An `IKE_SA_INIT` answer spends every byte but
its `SUPPORTED_AUTH_METHODS` notification, which no request carries, from the
origin's credit as from any other. An answer the credit does not cover draws
nothing, a later repeat adds to the credit, and the answer spends that address's
credit alone and nothing of the origin's 20. The other addresses together draw
at most 20 answers in each exchange, since a credit bounds the bytes of the
answers and not their number. The exchange keeps such a credit, with that
address's repeat in fragments, for at most 4 addresses besides the origin, whose
credit never takes one of their places. A newcomer past them takes the place of
the one whose last datagram came least recently, and the exchange forgets them
all at the next one. A repeat of an exchange's request draws nothing once the
next exchange's request is answered, the `IKE_SA_INIT` request's once the first
`IKE_INTERMEDIATE` is.
[RFC 7296 section 2.1](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.1)
keeps an answer until a request numbered its own plus the window or larger
comes, and
[section 2.3](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.3) holds the
window at 1 until the initial exchanges complete. A repeat never touches the
queue the next request is gathered in.

So in answers to repeats an address other than the origin draws no more bytes
than were sent in its name repeating the request, and so does the origin
wherever that credit holds it, but for the `SUPPORTED_AUTH_METHODS` notification
of each `IKE_SA_INIT` answer. That notification is 18 to 66 bytes, so in an
`IKE_SA_INIT` exchange the origin's 20 answers draw at most 1,320 bytes more
than its repeats sent, 66 an answer, and the 20 of the other addresses as many
together. An address that has not shown it receives there gets nothing else from
the announcements. An ML-DSA AUTH is thousands of bytes longer than an Ed25519
one, so the responder selects its AUTH by the initiator's list only where the
request came from the origin and no other address drew the `IKE_SA_INIT` answer.
The origin draws at most 20 answers an exchange and the other addresses at most
20 together, counted by answers whatever their bytes. A request forged in
another address draws its answer there, and its repeats from there draw more
only within their bytes, the notification aside, and the origin's 20. Each
answer exceeds the request that drew it by at most 138 bytes: 72 from the nonce
and 2 `NAT_DETECTION` notifies, and at most 66 from the notification. The factor
is largest at the smallest request the responder answers. Where the lists hold
ChaCha20-Poly1305, HMAC-SHA2-256 and the kex entry X25519 alone, as the defaults
do, that request is 166 bytes on the IPv4 wire and draws 256, 1.54 times as
many, 18 of them the notification of the default `sig` list. Twenty repeats draw
13 more answers, so its 21 sends of 3,486 bytes draw 3,584, or 4,256 where the
`sig` list holds all four sets, 3,332 in either case without the notifications.
One address holds at most 2 such half-open SAs and the node 32, the cookie row
of the table above, each for as long as the responder's handshake lasts, and a
request past them without a valid cookie draws a `COOKIE`. An initiator whose
request is at least its answer on the wire less the notification, as RANet3's
is, draws the answer with each retransmission, a lost first answer included. A
moved initiator is answered 1 retransmission later, and a datagram replayed from
a third address takes nothing from its credit or from the origin's 20. To hold a
moved initiator, an observer has to send from more than 3 fresh addresses
between every 2 of its datagrams, and one that keeps up that rate can hold it
until its exchange times out. An observer whose replays from elsewhere draw the
20 answers the other addresses share, sending the bytes of each, holds it for
the rest of that exchange too. A datagram replayed in the origin's own address
and port spends the origin's count, so a captured fragment 1 can aim at most 20
answers an exchange at the origin: 38,960 bytes on the wire for an ML-KEM-1024
answer at the IPv4 floor. When the path MTU falls before every answer, the 20
come to up to 78,020 bytes over IPv4 and up to 83,500 over IPv6. An ML-KEM-1024
answer is kept in at most 4 datagrams at or above the IPv4 floor and in at most
2 at or above the IPv6 floor, and each fall cuts it into 2 more. Its 20 answers
then run from 6 to 44 datagrams over IPv4 and from 4 to 42 over IPv6, where each
datagram's IP header takes 40 bytes against IPv4's 20.

The wait for a peer's `IKE_FOLLOWUP_KE` is the time this end resends 1 cut of a
request to a silent peer, 62 seconds, from this end's answer to the rekey's
`CREATE_CHILD_SA`. A peer's new rekey of the same SA drops the earlier one
before its wait ends. Either way the dropped rekey records
`ike.followup.dropped`, as [debugging](../development/debug.md#events)
describes. This end's own `IKE_FOLLOWUP_KE` is resent as any request is, until
it is answered or the IKE SA is deemed failed, and its answer settles the rekey
whenever it comes. Through a step to the floor and 1 or 2 falls of the path MTU
its sends still come within the peer's wait. The last comes at most 40 seconds
after the answer before it where the schedule's own sends see the falls, and at
most 52 where probes see them, since each cut starts the count of sends toward
the step over and a probe's send adds nothing to it. A chain of falls can carry
the last send past it: 4 falls that probes see, or 13 that the schedule's sends
see. A `STATE_NOT_FOUND` that answers a send made 62 seconds or more after the
answer before it fails the rekey without counting toward the 3 in a row, since
the peer was free to drop the rekey by then. The schedule retries a failed rekey
after its backoff, and no SA is lost. The liveness checks a session holds back
during a rekey are those [`debug probe`](../development/debug.md#commands)
lists.

An IKE SA deemed failed ends the session when it is the session's current IKE
SA, and the node that dialed it dials again. A replaced or redundant IKE SA
still kept for a Delete holds no Child SA once the rekey has moved them to its
successor. It alone ends, and the session goes on. The IKE SA this end's own
rekey replaced is the exception when its Delete goes unanswered within its
lifetime: the Delete is not sent again, and the IKE SA stays as the table's row
for it gives, for the peer [Rekeying](protocol-deviations.md#rekeying) names.

A dialing end that keeps its peer's endpoint learns that the peer moved only
from a request of the peer's, as
[endpoint updates](protocol-deviations.md#endpoint-updates) gives. A RANet3 peer
that hears nothing sends one within 20 seconds. A peer of another implementation
can send ESP alone and never ask. While that ESP proves the peer alive, no check
of this node's falls due either, and what this node sends to the peer is lost
until a rekey. At [the defaults](../configuration-reference.md#capcryptorekey)
this node's Child SA rekey falls due 54 to 55 minutes after the Child SA was
made, and goes unanswered. The peer's ESP keeps that request going only until
the Child SA's lifetime of 1 hour ends, since its keys go then. The session ends
at the request's first deadline that finds the peer's last packet 10 seconds old
or older. For the first Child SA of a session that is 60 to 61 minutes after it
was made. With a later one the session can end sooner, once the IKE SA's
lifetime of 3 hours is over. A rekey of the peer's that comes first opens the
doubt. This node runs no clock that asks sooner, and
[`redial`](../control-socket.md#acting-on-a-running-node) ends the session at
once.

The answer a replaced IKE SA keeps for the peer's resends of its rekey is the
one that IKE SA keeps for any repeat, so it holds no bytes beside that SA's own,
only for longer: 542 seconds is the sends of 1 request whose peer keeps its
traffic flowing, the table's row above for them. A session keeps 1 such answer,
and a later rekey that replaces the current IKE SA displaces it with its SA.
[Rekeying](protocol-deviations.md#rekeying) gives what the IKE SA takes while it
keeps the answer. Where the IKE SA that answer made is current, the peer's first
fresh request on it ends the keeping, and the replaced IKE SA then stays no
longer than 2 minutes after the answer last went out. A fresh request the
replaced IKE SA answers within 2 minutes after this end replaced it ends the
keeping too, and the IKE SA then stays no longer than those 2 minutes.

A rekey can leave the 2 ends on different IKE SAs, whether the 2 ends' rekeys
crossed or not. The end that moved to the new IKE SA keeps the old one for the
time the table's rows for a replaced IKE SA give, while the other end may still
resend a request on the old one: an initiator that lost every answer to its
rekey, or a peer that lost every refusal of its crossing rekey. Where the end
that moved answered that rekey and the old IKE SA keeps the answer, the table's
row for it gives how long a resend still draws it, and the first answer that
arrives settles that rekey as an answer in time would. Otherwise a RANet3 end
ends its session when that request fails, after the scheduled sends the next
paragraph gives a request: 62 seconds after its first send, or 68 where the step
to its family's floor cuts it again, with no path MTU fall during it and no
authenticated traffic keeping the peer alive at the deadline after the fifth
send of its last cut. A fall of the path MTU or such traffic can carry it later,
up to 20 sends. So a party on the path that drops what the moved end sends on
the old IKE SA until that end drops it, or until the other end's request fails
where that comes first, ends the session at that failure.

The 5 scheduled sends of a request are those of 1 cut. A request that steps to
its family's floor from a threshold above it, and is too large to go whole
there, is cut for the floor at the step as
[paths under 1280 bytes](#paths-under-1280-bytes) describes. It is sent 7 times,
at 0, 2, 6, 8, 12, 20 and 36 seconds, and fails after 68 seconds. A request
whose threshold is already the floor takes no step. That covers an IPv6 path of
1280 bytes, an IPv4 path of 576 and a path whose MTU the host cannot read. Such
a request, where it is too large to go whole, is cut for the floor at its first
send, and keeps its 5 sends over 62 seconds. Each cut again for a path MTU that
fell starts its waits over, up to 20 sends, which bound all sends of every
request, a probe's included. A probe, from a move of the host's default or one
of its addresses or from `ranet3 debug probe`, and the start of a close send
nothing of a request's unchanged cut. Its sends keep the schedule, each wait
twice the one before, as
[RFC 7296 section 2.4](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.4)
has retransmission times "increase exponentially", and a probe sends a request
at once only where it goes cut again. After the fifth send of a cut, an
unanswered request that can take the longer schedule continues toward the
20-send limit only if authenticated traffic keeps the peer alive at the
retransmission deadline. A fresh authenticated IKE message counts at receipt,
but for the 2 kinds on a replaced IKE SA that
[endpoint updates](protocol-deviations.md#endpoint-updates) excludes and an
answer to a check of a new address that the session drops for its source, and
ESP counts when the session takes it in on its next pass, at most one liveness
interval later while a request is outstanding and sooner if another event wakes
the loop. ESP counts only while the Child SA's replay window is on, since with
`cap.crypto.replay` at 0 a copy of a packet would pass as fresh, as
[RFC 7296 section 2.4](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.4)
asks of proof. Only IKE then proves the peer, for the table's ESP figures as
well. At the deadline, the latest such receipt or intake must be less than the
liveness interval of 10 seconds old. For ESP alone, a packet less than 10
seconds old therefore always qualifies, one at least 20 seconds old never does,
and between those ages it qualifies only if its intake is less than 10 seconds
old at the deadline. A steady flow with gaps shorter than one interval cannot
end a request that can take the longer schedule on the silent peer's budget, but
the 20-send limit and the IKE SA's lifetime still end it. The exchange holds the
only outstanding request this end allows. Rekeys, Deletes and liveness checks
wait until it ends. A liveness check, a question of the address a peer sees, an
`INVALID_SPI` notify and a Delete of an IKE SA never take the longer schedule,
and neither does an exchange still outstanding when its IKE SA reaches its
lifetime or while the session has a
[doubt](protocol-deviations.md#endpoint-updates) open. A liveness check, a
question or an `INVALID_SPI` notify on the session's current IKE SA sends once
more at its deadline where the peer proved alive on that IKE SA after its fifth
send, by a fresh authenticated IKE message on it at its receipt or by ESP of its
Child SAs at the time the session noted the packet, not when the loop took it
in, under a replay window. A message on a replaced IKE SA the session still
holds does not count. The request then waits 2 seconds, as a first send does,
for the answer a peer that took an earlier send keeps. So it fails 64 seconds
after its first send where no answer comes within those 2 seconds, a late or
lost one included. That is 2 to 34 seconds after the proof that earned the send,
and proof that arrives in that last wait earns no further send, so the session
can end at any moment after it. It takes that send once, and not while the
session holds its liveness checks back as
[`debug probe`](../development/debug.md#commands) lists. A request on the
session's current IKE SA waits behind the Delete of a replaced or redundant IKE
SA for no more than the sends the table gives that Delete. Behind a liveness
check or a question left on an IKE SA the peer rekeyed, it waits for that
request to end. If no answer arrives, the request fails at most 62 seconds after
its first send where the rekey came before any sixth send, and at most 64 where
it came after one, unless the peer's Delete of that IKE SA ends it first.

Every Delete of an IKE SA has the sends of the table's row for it, since a peer
that took it has deleted the SA and ignores a resend, as
[RFC 7296 section 2.1](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.1)
asks of a responder that has forgotten its response. They are the sends of a
session that ends its IKE SA itself once it runs, at a lifetime, after 5 minutes
of `TEMPORARY_FAILURE` with no rekey completed by either end in between, or on a
failure of its own, of either end of an `IKE_AUTH` whose Child SA the responder
refused, of a rekey's Delete of the replaced or redundant IKE SA, of the Delete
of an IKE SA whose PRF a reload left out, as
[reloading](../reloading.md#capcrypto) describes, and of a node closing a
session. A session whose dataplane refuses its first Child SA has not started to
run, and sends its Delete once without waiting for an answer. The session's own
Delete waits for an exchange already out, which keeps its schedule. Once the IKE
SA starts to close, that exchange takes no send early, and the session takes no
request but a Delete of an IKE SA and starts no liveness check, as
[`debug probe`](../development/debug.md#commands) lists. A rekey under way then
stops at its next request, unless that request is its Delete of the IKE SA it
replaced or of a redundant one, which still goes, since
[RFC 7296 section 2.8](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.8)
makes it the last request on that SA. The session's Delete can follow that
exchange's answer or end, or the rekey's Delete where one goes. When the node
closes a session it tries to send a Delete and allows 2 seconds of grace for the
answer. Time behind another exchange counts.

Only a `down` that takes the node off the mesh and a shutdown can extend the
grace. They close live sessions in parallel and wait alongside them for closes
already under way. Each new close can use up to 5 more seconds, including the
time spent asking the session for its schedule. The 7 seconds apply per session
and do not bound `down` or shutdown.

To extend the wait, the node asks the session once at the end of the grace for
the next scheduled send. For its own unanswered Delete that can be the second
send. An earlier request blocking the Delete must have a send left and have gone
out fewer than 5 times. The session checks that count only when the node asks
for the schedule. If 5 sends have already gone unanswered, the node waits no
longer, even if other peer traffic keeps the exchange alive. A fifth send during
an extension does not cut it short. For a rekey's Delete of a replaced or
redundant IKE SA, the session reports its scheduled end instead, 6 seconds after
its first send, even if its second send already went. A peer that took that
Delete ignores resends, so the window can stay busy until the exchange ends.

The node extends the wait only if the scheduled send or end plus 1 second fits
within the 5 extra seconds. If the scheduled time has passed when the node
learns it, the margin starts then and lasts up to 1 second, subject to the same
cap. With no qualifying time the wait ends. An extension can allow about 3
seconds in all for a Delete sent at once or reach the third send of a request
whose first 2 sends were lost. The margin allows for the earlier answer to free
the window and for the Delete's answer. A late send or peer response does not
restart the margin.

Shutdown can interrupt the extension even while the node asks for the schedule.
This happens if shutdown cannot take the command lock at once, if `down` takes
it after shutdown begins or if a confirmed
[pending reload](../reloading.md#a-pending-reload) resumes then. The grace still
runs. Any wait already past it ends at once and later closes get only the grace.
See [the service units](../service.md#the-nixos-unit).

[RFC 7296 section 2.4](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.4)
says an endpoint SHOULD send a Delete unless the peer is no longer responding.
An earlier request can still block the send when the wait ends, even for a
responsive peer. Neither transmission nor an answer is assured. See
[Closing SAs](protocol-deviations.md#closing-sas) for the deviation.

Other closes allow only the grace because a new session, a reload, a `redial` or
a stop waits behind them. This applies to a session that is replaced, removed
from the configuration, closed by the operator or revoked, and to a handshake
that finishes as the node stops. A RANet3 peer resolves a replacement by the
rule both ends share and ends the old session itself, and after a restart this
node's first IKE SA to it carries `INITIAL_CONTACT`, which ends the old one once
the peer takes the new session. Otherwise a RANet3 peer with the default timers
keeps an IKE SA closed without a Delete until its own liveness check fails, 72
to 82 seconds after it last heard this node, as the table gives. An independent
peer keeps it as its configuration says, up to the SA's lifetime where it runs
no liveness check, as after this node crashed. This node sends no
`INVALID_IKE_SPI`. It reports `INVALID_SPI` for ESP on a closed SA's SPI only
over another session to the same address of the peer that has no request of its
own outstanding, from 10 seconds after the close and at most once every 10
seconds for the whole node. Once a Delete of the session's IKE SA has gone out,
whoever sent it, the session starts no other request or liveness check on that
IKE SA, and sends no Delete of its own when it then ends.

An `INVALID_SYNTAX`, sent or received, ends the IKE SA it came on at once and
without a Delete. On the session's current IKE SA the session ends, and the node
that dialed it dials again. On a replaced or redundant IKE SA still kept for a
Delete, that IKE SA alone ends, and the session goes on. A peer that answers
this end's Delete of a Child SA with an error still holds its inbound and
outbound SAs of that Child SA. This end keeps both of its own out of the
dataplane, does not ask again, and gives the Child SA's inbound SPI to no later
Child SA of the session.

[The configuration reference](../configuration-reference.md#capcryptorekey) says
what happens at an SA's lifetime, and
[Lifetimes](protocol-deviations.md#lifetimes) what an IKE SA still carries past
it. A replaced Child SA's keys leave the dataplane at its lifetime where its
drain would end later. A replaced IKE SA the peer owes a Delete is dropped at
its lifetime. One this end deletes is kept past its lifetime for that Delete
alone, and dropped when the Delete ends there.

The limit on peer rekeys counts a rekey once the offer is settled, before its
key exchange. A rekey answered with `INVALID_KE_PAYLOAD` does not count, so the
retry in the group asked for is taken. A rekey whose key exchange then fails
counts, and is answered with `INVALID_SYNTAX`.

### Babel

| Limit                                                                   | Value                                                                                                                                                            | Past it                                                                                                                                                                                   |
| ----------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Route table and own keys with an offer                                  | 16,384 destination and source pairs                                                                                                                              | A route or offer for a new pair is refused, with a warning. One from an ordinary neighbor first takes the place of a pair known over [direct links](../routing.md#direct-neighbors) alone |
| Source table                                                            | 65,536 entries                                                                                                                                                   | An update from an ordinary neighbor that names a new origin is taken as a retraction, see [why](protocol-deviations.md#babel)                                                             |
| Origins of 1 prefix                                                     | 1,024, of which 256 through 1 neighbor                                                                                                                           | The same                                                                                                                                                                                  |
| Source entries through 1 neighbor                                       | 8,192                                                                                                                                                            | The same                                                                                                                                                                                  |
| Control packets queued for 1 neighbor                                   | 256                                                                                                                                                              | A periodic update that needs more packets goes in parts                                                                                                                                   |
| Full dumps for wildcard Route Requests                                  | 1 per update interval for each neighbor                                                                                                                          | A further wildcard request within the interval goes unanswered                                                                                                                            |
| Seqno requests tracked                                                  | 4,096, of which 1,024 from 1 neighbor                                                                                                                            | A request past either cap is not forwarded                                                                                                                                                |
| Seqno requests being repeated                                           | 4,096, of which 1,024 charged to 1 neighbor                                                                                                                      | The request is not repeated                                                                                                                                                               |
| Seqno requests for [direct links](../routing.md#direct-neighbors) alone | 16 origins for each host and neighbor asked, each kept for 2 seconds. 16 for each host being repeated, and 64 such hosts for each direct neighbor that lost them | The request is not made, or not repeated                                                                                                                                                  |
| Routes of 1 [direct neighbor](../routing.md#direct-neighbors)           | 64                                                                                                                                                               | A new route is refused and counted as `limit`                                                                                                                                             |
| Updates between 2 wildcard retractions                                  | 128 finite ones from 1 neighbor                                                                                                                                  | The second one reads the whole table                                                                                                                                                      |
| Passes for missed Multicast Hellos                                      | 4 per own Hello interval, 40 a second                                                                                                                            | A further miss is counted at the next pass                                                                                                                                                |
| Log lines behind a slow log                                             | 4,096, and as many being written                                                                                                                                 | A line is dropped, and a warning and a metric count them                                                                                                                                  |
| Wait for log lines as the speaker stops                                 | 1 second                                                                                                                                                         | A process that exits loses the lines still waiting                                                                                                                                        |

The queue's 256 packets carry about 9,700 prefixes of length 64 from distinct
origins, and more when prefixes share an origin. They carry about 7,900
source-specific pairs, a destination of length 64 from a source of length 32,
and fewer with longer prefixes. The rest of a larger update follows in parts,
spaced as [triggered updates](../routing.md#route-selection) are. Each update
can start its walk of the table at another place, so a prefix in the first part
of one update can be in the last part of the next. It then comes later than the
interval the first one named. In the example of a full table of those
source-specific pairs, each from an origin of its own, on a session that empties
its queue within a second, the whole update takes a few seconds at the defaults
and a prefix can come about 2 seconds late. Longer prefixes, a slower session or
other packets in the queue can make both longer. The neighbor holds a route for
3.5 of those intervals, 56 seconds at the defaults.

The per-neighbor caps on the source table keep 1 neighbor from spending the
whole table. A peer that draws a new router id at each start adds a new origin
for every prefix it announces each time it restarts. The caps sit far above what
such restarts produce.

### Direct sessions

These bound what a node spends on
[direct sessions](../routing.md#direct-sessions) with other nodes. Nothing of
them is taken from what configured dials and their answers have.

| Limit                                                           | Value                                             | Past it                                                                                                         |
| --------------------------------------------------------------- | ------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| Attempts under way, in either role                              | 32, and 1 with each other node                    | This node asks once a place is free, and answers another node that it is busy                                   |
| Exchanges being refused                                         | 32                                                | The exchange is closed without an answer to its question                                                        |
| Nodes with a session, delay, wait or traffic of the last minute | 1,024                                             | No attempt with a further one, and an exchange of its is answered that this node is busy                        |
| Requests for an exchange, by the overlay address they come from | 3 in 10 seconds for each node, 32 a second in all | The `IKE_SA_INIT` is dropped unanswered, and its sender retransmits                                             |
| Half-open SAs of exchanges and attempts                         | 256, of which 32 for attempts on a link alone     | A further `IKE_SA_INIT` is dropped unanswered                                                                   |
| Exchange up to the answer to its question                       | 10 seconds                                        | The attempt fails                                                                                               |
| Handshake on the link                                           | 10 seconds at the end that dials                  | The attempt fails. The other end expects the dial until the exchange ends                                       |
| Lifetime of an exchange                                         | 20 seconds after `IKE_AUTH`, and 2 for its Delete | The IKE SA goes                                                                                                 |
| Addresses a question lists                                      | 4                                                 | The others are not named                                                                                        |
| IKE datagrams from the mesh that wait to be read                | 128 for each address family, 160,256 octets       | The datagram is refused as `unclaimed_full`                                                                     |
| Requests on a link that wait for an attempt                     | 16                                                | Refused as `unclaimed_full`, or with `link.listen` on counted in `ranet3_handoff_tagged_requests_total` instead |
| Destinations of traffic noted                                   | 1,024 a second, 64 of them waiting                | A destination is noted with a later packet. As long as another keeps its place, it draws a new one each minute  |
| Hello interval on a direct session                              | 2 seconds, whatever `cap.babel.hello`             | A link lost without a sign on this host is found after 7 seconds                                                |

The number of direct sessions has no other bound than those 1,024 nodes. Each
takes about 0.2 MB with 1 receive worker. The Babel speaker keeps at most 64
routes over each.

- Two nodes with a configured session between them stay on it, on a link they
  share too.
- A direct session needs addresses of one network at both ends. It passes no
  NAT, and 2 nodes that see each other only in different prefixes stay on their
  other path. An IPv4 address held as a `/32` is in no network. An IPv6 address
  held as a `/128` is in none on macOS, and on Linux only in one
  [`main` routes to its link](../platforms.md#moving-hosts).
- An exchange goes only between 2 addresses that are each announced as an
  unsourced `/32` or `/128`. An address that lies only inside a wider announced
  prefix gets no direct session, whichever node asks.
- A node gets no direct session with any other where its `link.endpoints` leaves
  out the first endpoint with an `id` in its signed record and its first single
  address in each family has no such route. With the first alone, only what this
  node asks can lead to one, and with the second alone, only what the others
  ask.
- The half-open SA of an attempt on a link holds its place until the handshake
  ends. That of an exchange holds it until this node has counted the exchange
  under 1 of the first 2 limits or closed it.
- The nodes on the path of an exchange read the headers of its IKE messages, and
  none of the addresses it names.
- A node that asked this one and restarts within 10 seconds of that exchange, or
  within 22 seconds if it left it open, gets the answer that this one is busy,
  and asks it again after 62 seconds.
- On macOS a direct session cannot start from an IPv4 address that 2 interfaces
  hold, since a send on the socket all sessions share cannot name one of them.
  The node leaves such an address out and takes another of its addresses, where
  it has one. Where 1 of the 2 interfaces is down, it prefers another only after
  2 failures. A session ends as a second interface takes its IPv4 address.
- On Linux a session on an IPv6 address keeps to its interface only among the
  best routes to the other address, those of the longest prefix and then of the
  lowest metric. Its source address holds in any case.
- A UDP datagram from port 29584 to port 29584 of a node's own overlay address
  that comes over a session is taken as one of an exchange. No application on
  that host gets it, and one in a packet past 1,280 octets is
  [refused](../metrics.md#refused-datagrams). One with IPv4 options, with an
  IPv6 extension header or in fragments goes to the host as any other datagram
  does, since no node sends an exchange in one. So does one without a checksum
  in a packet of at most 1,280 octets.

### Dataplane and sockets

| Limit                                                                                                                                                                                        | Value                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              | Past it                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Receive buffers of 1 session                                                                                                                                                                 | 16 MiB, the batch itself and each 64 KiB buffer and each copy its datagrams lie in counted whole, a buffer of at most 128 datagrams once since one receive call hands it out whole, and a buffer of more once for each call it spans, from the queue until every packet of the delivery the batch is merged into has been written to the tun, sealed toward another peer or dropped, or 1,024 queued batches. Past its share, its even part of the receive budget R among the open sessions that installed an inbound SA, never less than one 64 KiB buffer and its batch, a session borrows toward 16 MiB only while all sessions hold at most R. A 64 KiB buffer is taken only where it leaves room under each of these bounds, and under the 2R of all sessions, for 4 datagrams read alone, each in a copy of 2 KiB and a batch of its own, so the Hellos and path MTU probes of a session whose data fills the rest are still read, but for a session past its share while sessions within theirs hold all past R. A share, or the 2R of a small host, that holds less than that past one buffer and its batch leaves what it has, so a session that holds nothing always fits one buffer in its share. Where all sessions come within that room and one buffer of 2R, a session's next buffer is refused though its share has place for it, since what is read alone comes first there. Data read alone takes that room as well, as may the buffers two sockets read at the same moment, and a Hello that arrived merged with data in one buffer is taken or refused with it | The datagrams of a read past it are dropped before decryption and counted in `ranet3_receive_dropped_total`, those the session had no room for as they were read under the `cause` of the check that refused the first of them, and those it took that the same checks refused as their batch was queued under the refusing check's own `cause`, as [dropped on receive](../metrics.md#dropped-on-receive) lists                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| Receive buffers of all sessions                                                                                                                                                              | 2R, counted as for 1 session: the batches queued or on their way to the tun, a buffer the datagrams of two sessions share counted for each, not the free buffers that wait in a pool for a later read until the collector frees them. R is a sixteenth of Go's memory limit where the daemon was started with one, else of the host's physical memory, else 128 MiB. The shares together come to at most R, and what sessions past their shares borrowed to at most the other R, since a session borrows only while all hold at most R. A session within its share takes up to 2R, and what a 64 KiB buffer leaves of a share for datagrams read alone counts as past it for such a buffer, so a session that starts after the others filled R finds its share, its buffers all but that room, unless the others hold a whole R past their present shares. Past 2R / (64 KiB and a batch) sessions, about 3,800 for an R of 128 MiB, the least share no longer holds for each                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      | A batch past it is dropped before decryption, and each of its datagrams is counted the same way, under `hub_ceiling`. `ranet3_receive_held_bytes` and `ranet3_receive_held_peak_bytes` read what all sessions hold against it                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| IKE receive queue of 1 session                                                                                                                                                               | 16 datagrams                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       | A datagram is dropped and counted the same way, under `ike_queue`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| IKE datagrams waiting for the responder                                                                                                                                                      | 64                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 | A datagram is counted in `ranet3_receive_refused_total{cause="unclaimed_full"}`, and its sender retransmits                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| UDP socket buffers                                                                                                                                                                           | 7 MiB each way                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     | Linux grants more than `net.core.rmem_max` or `net.core.wmem_max` only with `CAP_NET_ADMIN`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| Datagrams in 1 `UDP_SEGMENT` send                                                                                                                                                            | 64                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 | Linux 6.9 and later and a stable kernel carrying that change, as 6.1.192 does, take 128, and a kernel without it refuses more                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| Datagrams of several batches in 1 such send over IPv4, a batch being 1 read from the tun or the packets forwarded from 1 receive                                                             | 8 at least                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         | Fewer go 1 batch to a send, since [a send takes 1 IP ID for all its datagrams](https://github.com/torvalds/linux/blob/c03c1a14507dfaf8b856c2608f9ac216021fc222/net/ipv4/ip_output.c#L1471) and [a receiver merges only IDs that run on](https://github.com/torvalds/linux/blob/c03c1a14507dfaf8b856c2608f9ac216021fc222/include/net/gro.h#L443-L463)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| Packets of 1 backlog whose batches share such sends                                                                                                                                          | 256, and the rest of the transmit that reaches them                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                | The batches of the next as many go 1 to a send, and the 2 turns take each other's place for as long as the backlog lasts                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| Sockets connected to 1 peer each                                                                                                                                                             | 256                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                | A busy peer past the cap stays on the shared socket                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| Bytes before a peer gets such a socket                                                                                                                                                       | 1 MiB within 30 seconds, sent and received                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         | Less leaves the peer on the shared socket, and the count starts over every 30 seconds                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| Socket buffers of such a socket                                                                                                                                                              | 4 MiB each way                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     | Linux grants more than `net.core.rmem_max` or `net.core.wmem_max` only with `CAP_NET_ADMIN`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| Read buffers of such a socket                                                                                                                                                                | 4 messages of 64 KiB on Linux, 256 KiB                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             | 64 MiB at the cap. A read takes 4 messages at most, and the kernel holds the rest for the next                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| ICMP errors to 1 source                                                                                                                                                                      | 6 at once, then 1 a second over IPv4 and 1 every 100 milliseconds over IPv6, Packet Too Big and fragmentation needed included                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      | The error is not sent, and `ranet3_icmp_withheld_total{limit="source"}` counts it                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| Sources the ICMP limit keeps a bucket for                                                                                                                                                    | 6,144, in 64 shards of 96 by a seeded hash of the address                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          | In a full shard, the source that drew least recently gives its place, and starts full when it returns                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| ICMP errors of the whole node                                                                                                                                                                | 10,000 at once, then 10,000 a second, of either family and every kind, Packet Too Big and fragmentation needed included                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            | The error is not sent, and `ranet3_icmp_withheld_total{limit="node"}` counts it                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| Open flows of 1 mesh source through an exit                                                                                                                                                  | `cap.egress.share` in each family, 4096 by default, the userspace exit on macOS counting each of its [held slots](../exit-nodes.md#host-ports)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     | Once the exit counts that many of the source's flows, its next new flow is refused, answered from the exit, and each of its packets counted in `ranet3_egress_refused_total`, as [its share](../exit-nodes.md#each-sources-share-of-the-flows) gives                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| Mesh sources the kernel exit counts flows for                                                                                                                                                | 65,535 in each family                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              | A further source's flows go uncounted and unlimited until [the kernel frees a count](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/netfilter/nft_set_hash.c?id=940de590b839f71d6dc846160534bf202401b8b7#n393)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| Flows of 1 mesh source the kernel exit's count misses                                                                                                                                        | Not bounded by the share, which the kernel exit holds through [the kernel's own count](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/netfilter/nf_conncount.c?id=940de590b839f71d6dc846160534bf202401b8b7#n101)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      | That count can leave a flow open and uncounted for its lifetime, as can [the set's collection](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/netfilter/nft_set_hash.c?id=940de590b839f71d6dc846160534bf202401b8b7#n466). A set of flows a pass makes anew holds no count. A pass makes one anew after a flush of the whole ruleset, after a read of the set under another share and after a refusal of its transaction with `file exists`. The flows open at that moment stay uncounted for their lifetime, since the limit's rule judges a flow's first packet alone, and a source can then open its whole share beside them. Behind [a rule that holds forwarded packets](../coexistence.md#a-rule-that-holds-forwarded-packets) a source's flows are not bounded by the share. The userspace exit counts exactly |
| Flows of 1 mesh source to the node itself                                                                                                                                                    | Not bounded by the share                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           | Each takes an entry in the host's connection tracking table beside the flows through the exit, uncounted                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| Dumps of links, addresses or main's routes a change interrupts, on Linux                                                                                                                     | 3 in a row                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         | The network watch's read fails, and with it the daemon's start, until the changes pause                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| Dumps of the nftables table a change interrupts, on Linux                                                                                                                                    | 3 in a row, a commit to any table in the daemon's network namespace [interrupting one](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/netfilter/nf_tables_api.c?id=940de590b839f71d6dc846160534bf202401b8b7#n11011)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   | The pass reading it fails and is retried: the antispoof filter is not ready and at its first pass refuses the start, the exit withdraws its advertisement, and the kill switch cannot confirm protection until a pass reads back. An interrupted read before any write leaves existing chains alone. A failed readback after a successful rewrite does not undo that rewrite or prove which chains now hold. A stop whose read fails leaves the chains                                                                                                                                                                                                                                                                                                                                                                                            |
| Processes whose writers the nftables table's deletion counts, on Linux                                                                                                                       | 1, the daemon's own: the antispoof filter, the translator and the kill switch                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      | A writer in another process keeps the table as [sharing a host](../coexistence.md#the-nftables-table) gives                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| Dumps of the routing table that outgrow the size read for them, on macOS                                                                                                                     | 4 fetches in a row, failing with `ENOMEM` or `ENOBUFS`, each [x/net's `FetchRIB`](https://github.com/golang/net/blob/v0.65.0/route/route.go#L109), which tries again on `ENOMEM` alone, up to 3 tries in all                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       | The reconciler's pass fails and is retried, and the underlay's selection keeps its last answers, or at its first read refuses the daemon's start. A stop leaves the kill switch and the holds, and a start with no `cap.table` leaves any of an earlier instance's until a later try deletes them, as [the switch's lifetime](../routing.md#the-kill-switch-on-macos) gives                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| Reads of the interface list by the reconciler, a start with no `cap.table`, the underlay's selection, the network watch and the route monitors that outgrow the size read for them, on macOS | 4 fetches in a row, failing with `ENOMEM` or `ENOBUFS`, each [x/net's `FetchRIB`](https://github.com/golang/net/blob/v0.65.0/route/route.go#L109) or a call of Go's `net`, each of which tries again on `ENOMEM` alone, up to 3 tries in all                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       | The reconciler's pass fails and is retried, except one that reads the tun's addresses only to find the families it holds none of, which keeps the last listing's and warns at the first failure of a run. A stop leaves every address the reconciler installed, and a start with no `cap.table` leaves any kill switch and holds of an earlier instance until a later try deletes them, as [the switch's lifetime](../routing.md#the-kill-switch-on-macos) gives. At the daemon's start a failed lookup of the tun or `lo0` by the reconciler, the underlay's selection, the network watch or a route monitor, or a failed first read of the network watch, refuses the start, and a later read of the watch fails as [the network watch](../platforms.md#moving-hosts) gives                                                                     |

[Platforms](../platforms.md) lists the tun queues and the socket differences
between Linux and macOS, and describes the
[sockets connected to 1 peer](../platforms.md#sockets-connected-to-1-peer).
[Path MTU](../path-mtu.md#packets-that-do-not-fit) describes the ICMP rate
limits. Packet Too Big and fragmentation needed share a source's bucket with its
other errors, so a burst of those can hold back the source's path MTU answers
until the bucket earns 1 back, a trade-off
[the deviations](protocol-deviations.md#icmp-answers) give the reason for.

### The userspace exit

[The exit on macOS](../exit-nodes.md#the-exit-on-macos) sizes everything it
holds from 1 budget B of bytes when it starts, and no key sets any of it.

| Limit                                            | Value                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                | Past it                                                                                                                                                                                                                                                                                                                                                                                                   |
| ------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| The bytes it holds, B                            | half of what Go's memory limit leaves past the node's own heap, else a sixteenth of the host's physical memory                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       | A start with neither figure is refused, and so is a budget that holds fewer than 16 connections                                                                                                                                                                                                                                                                                                           |
| TCP connections                                  | `Connections`, as many as T holds at 2 windows and 136 KiB beside them, T being seven eighths of R, B less reassembly and the 2 queues, about 985 on a 64 GiB Mac. A leaf still closing keeps its connection and flow, counted under `tcp` in status, until TIME_WAIT, closed or error. A [held slot](../exit-nodes.md#host-ports) and that leaf share one flow, returned by the last to end. Each mesh source may hold at most half of `Connections`, rounded down, reserving slots for other sources even when the flow share is larger than the global TCP cap.                                                                                                                                                   | A new connection is refused with Host Unreachable or administratively prohibited, and each of its packets counted                                                                                                                                                                                                                                                                                         |
| TCP left closing                                 | The [closing user timeout and retry limit](#closing-tcp)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             | A stalled send expires. A leaf that keeps progressing is bounded in count, not elapsed time                                                                                                                                                                                                                                                                                                               |
| Open flows                                       | `Flows`, the connections and the UDP and echo mappings the other eighth of R holds at a share of 8 KiB each, within half the descriptors past the node's 256, and `Connections` cut to it, each [held slot](../exit-nodes.md#host-ports) counted on macOS. A UDP flow that carries its mapping holds at most 11 KiB of Go's heap and goroutine stacks together before its two readers relayed and 16 KiB once they did, so mappings that fill their eighth hold up to twice it. Both bounds are shown on Linux and not measured on macOS                                                                                                                                                                             | A new flow is refused the same way, and each of its packets counted                                                                                                                                                                                                                                                                                                                                       |
| Host ports of the TCP connections, on macOS      | `HostPorts`, the least of half the host's automatic range and half of `Flows`, against the host ports the exit counts as [host ports](../exit-nodes.md#host-ports) states them                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       | A new connection is refused the same way, and each of its packets counted as `host ports`                                                                                                                                                                                                                                                                                                                 |
| A held slot, on macOS                            | for as long as the state table in [host ports](../exit-nodes.md#host-ports) gives for the state read at the relay's end and at each later sweep, then the 2-second margin past a close with a linger of 0, 35 to 40 seconds past the relay's end for a leaf-first close at the default MSL                                                                                                                                                                                                                                                                                                                                                                                                                           | Its socket closed with a linger of 0 at the deadline that table gives its state, the slot back at the first sweep past the margin, or back with no margin at the sweep that reads the socket closed. A socket in CLOSING or LAST_ACK never closed while the exit runs. The stop closes each socket and gives every slot back, as host ports gives for the stop                                            |
| Connections being dialed                         | `Dials`, below gVisor's bound on connections in flight                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               | A new connection is refused the same way, and each of its packets counted                                                                                                                                                                                                                                                                                                                                 |
| Endpoints in TIME_WAIT                           | `TimeWait`, 1 a connection                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           | The oldest is closed, and counted                                                                                                                                                                                                                                                                                                                                                                         |
| A TCP flow's window                              | `Window`, T over 2,048, within 64 KiB and 6 MiB, the most memory gVisor's buffer holds each way                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      | The leaf or the server is held to the window                                                                                                                                                                                                                                                                                                                                                              |
| The lanes' and the link's bytes                  | a thirty-second of B each, within 256 KiB and 32 MiB, 1,024 packets in each lane worker's queue, and 4,096 packets in the link's queue                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               | Each packet past them is dropped at the tail, and counted as `lane full` past either bound of the lanes or `link full`. A packet handed to an exit before it runs, once it is withdrawn or once it stops is dropped and counted as `not taking`                                                                                                                                                           |
| The delay through the link's queue               | 5 ms below the queue's 4,096 packets, held by RFC 8289's controlled delay with an interval of 100 ms, as a peer's sender runs it                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     | Past 5 ms for 100 ms with at least its leaf session's MTU queued up behind it, the pump drops the head by RFC 8289's schedule, counted as `link codel`, until the delay is back under 5 ms or less than that MTU stays behind the head, or the queue is empty                                                                                                                                             |
| Reassembly                                       | 4 MiB a family, fixed                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                | gVisor drops the oldest fragments                                                                                                                                                                                                                                                                                                                                                                         |
| Idle UDP mappings                                | 5 minutes, 30 seconds toward port 53                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 | The mapping ends                                                                                                                                                                                                                                                                                                                                                                                          |
| Idle echo mappings                               | 60 seconds                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           | The mapping ends                                                                                                                                                                                                                                                                                                                                                                                          |
| An echo request's sends                          | 1, on its mapping's socket                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           | Dropped and counted, what the leaf is told and when the mapping ends as [the exit on macOS](../exit-nodes.md#the-exit-on-macos) gives                                                                                                                                                                                                                                                                     |
| A UDP mapping's hairpin record                   | the last 16 distinct addresses and ports its hairpinned datagrams went to                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            | The oldest leaves, and the filter keeps every address, with what a hairpinned datagram and an error then take as [the userspace exit](protocol-deviations.md#the-userspace-exit) gives                                                                                                                                                                                                                    |
| A UDP destination's record for errors            | the IP and UDP headers of the first datagram the exit wrote to it, 68 bytes at most, which of their fields a later written datagram carried otherwise, and the shortest and the longest UDP length written, a datagram the host sent and one it refused alike, within what the flow holds                                                                                                                                                                                                                                                                                                                                                                                                                            | An error about a datagram the exit wrote to the destination quotes what the record holds, and which errors are relayed and what their quotes hold is as [the userspace exit](protocol-deviations.md#the-userspace-exit) gives                                                                                                                                                                             |
| A UDP datagram's writes                          | 4. A first write that failed with an errno an ICMP error hands is followed by a second whatever the socket queued, and a failed second or third by another only where an error the socket queued came with it, which Linux alone queues. A datagram with DF whose write failed with `EMSGSIZE` ends at that write where it passes the path's MTU or no MTU reads, and within the MTU read is written again as for any other errno an ICMP error hands. One whose write failed with an errno no ICMP error hands ends at that write, as for Linux's EPERM for a firewall rule of its output path. What macOS's pf hands a write it refuses is not known here, and an errno an ICMP error hands would be written twice | Dropped: counted as `udp error pending` where all 4 failed so, answered too big where it carries DF and failed with `EMSGSIZE` past the path's MTU, else counted as `udp unsent`, a failure past the first with nothing queued among them whatever raised it. One whose socket the exit closed meanwhile is sent once more on a socket opened again, and counted as `udp closed` where that is closed too |
| A UDP reply or hairpinned datagram toward a leaf | 65,527 bytes of payload over IPv6 and 65,507 over IPv4, the most each family's length names                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          | A larger one a host socket hands over, an IPv6 jumbogram, is dropped and counted as `udp truncated`                                                                                                                                                                                                                                                                                                       |
| Descriptors                                      | 1 per TCP flow and 2 while it is dialed, 1 per host socket held past its relay's end on macOS, 2 for a UDP mapping's first destination and 1 for each after, 1 per echo mapping on Linux, so `Flows` at 2 each stays within the process's limit less 256 for the node under any mix                                                                                                                                                                                                                                                                                                                                                                                                                                  | A flow that cannot open one is refused, and each of its packets counted, and a start where half the limit less 256 holds fewer than 16 connections is refused                                                                                                                                                                                                                                             |
| Other programs' ICMP the relay reads             | every message macOS hands its ICMP sockets                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           | A message the exit hands no flow of its own is discarded, and counted as `icmp not ours`: on either platform among them an error about a UDP destination the exit wrote nothing to, and on macOS an error about a TCP connection of the exit's past its dial                                                                                                                                              |

**Go's memory limit, L = 2B + N.** Go's collector lets the heap grow to twice
what is live before it collects, so L holds B twice, live and as the collector's
headroom, beside N, the most heap the node holds outside the exit. N counts the
receive buffers of 1 session, 16 MiB, for each path the configuration and the
trust document allow, each local endpoint to each endpoint of every other node
the document names where `link.listen` is on, else each peer dialed, at most the
2R of all sessions, and the mesh's read and forward batches and its tun queues.
Where the daemon was started with Go's memory limit, B is (L - N) / 2, and a
start whose budget holds fewer than 16 connections is refused naming L, N and B.
Where it was started with none, the node sets L to 2B + N before the exit runs.
Either way N is taken again at each reload: with a limit the node set, the
reload sets L again, and with a given one, a reload whose N passes L - 2B is
applied, logged and recorded as `daemon.memory`, and a restart sizes the exit
again. The node puts L back to none once the exit stops. The `Memory` row of
`ranet3 debug egress` shows L, whether it was given, N and L - 2B.

**The link's queue.** Every packet the exit's stack sends toward the leaves
waits in 1 queue for the pump, the one goroutine that takes from it and writes
each packet to its lane. Its bound drops at the tail and the controlled delay at
the head, and `ranet3 debug egress` counts the two apart among the drops by
reason, as `link full` and `link codel`. Which of the two takes more at full
rate is in [the deviations](protocol-deviations.md#the-userspace-exit).

**The windows.** gVisor holds a flow's received segments within its receive
buffer of `Window`, each segment's bytes counted with its structs. It may append
a small one to the last in the queue, and then counts it by its bytes alone. Its
send queue is counted against its send buffer of `Window`, every segment with
its structs, so the send side holds about `Window` however short the server's
reads. That count is [the fork's](protocol-deviations.md#the-userspace-exit).

#### Closing TCP

When copying ends, the exit applies the stack's user timeout to the leaf
endpoint still closing. Its interval is 2 hours 11 minutes 15 seconds, the
stack's default keepalive horizon.

The clock starts at a retransmitted segment's send time or the start of
zero-window probing, which can precede the end of copying. Acknowledging all
transmitted data or reopening a zero window clears it, not every acknowledged
octet. A leaf that repeatedly clears the clock can stay closing without an
elapsed-time bound. `Connections` and the source's share bound how many such
flows it can hold.

Expiration discards queued bytes and sends no packet, even when every
zero-window probe was acknowledged. With no endpoint left, a later segment other
than SYN or RST gets a reset. If the clock is already older than the interval
when copying ends, the next retransmission or probe timer can end the connection
at once, including one whose leaf keeps acknowledging. Retransmission and
unanswered-probe retries already spent are also kept when copying ends. Their
exhaustion can end a silent leaf's closing connection before four minutes, and
before the user timeout.

When the leaf endpoint ends, its connection admission is returned, and its flow
too unless a host hold still owns it. Expiration is not counted as an early
TIME_WAIT close.

### Kernel routes

**On macOS the mesh's utun has one route writer.** RANet3 identifies its routes
by their output interface and shape, not by a reserved protocol bit. Nothing
else may write routes out of a utun RANet3 created. A matching route another
program writes there is treated as RANet3's and may be withdrawn. Routes on
other interfaces, routes with a gateway on another interface or an address
gateway, and the utun's next-hop, local, multicast, broadcast, cloned and
blackhole entries are excluded. Neighbor entries (`RTF_LLINFO`) are excluded
unless they are host routes (`RTF_HOST`) whose link gateway names the utun. The
other exclusions still apply to those host routes. The loopback rejects and
overlay holds have their own
[ownership rules](../routing.md#the-kill-switch-on-macos).

| Route                                                                                                                                 | What the reconciler does                                                                                                                                                                                |
| ------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| An IPv4 source-specific route                                                                                                         | Never installs it, and warns once. The mesh's own table still applies it                                                                                                                                |
| On Linux, a nondefault IPv6 route with a source prefix longer than `::/0`                                                             | Installs it only in the separate table `cap.table.sourced` asks for, never in the ordinary table. Its `id` defaults to the ordinary table's plus 1 where that fits and is not reserved                  |
| A prefix lying wholly in a range `overlay` refuses, such as a multicast, link-local or loopback prefix                                | Never installs it, and warns once. Each names a link, a group, the host or no host rather than a destination                                                                                            |
| On macOS, a route of a family the utun holds no address of                                                                            | Installs none out of the utun, as [the host's own traffic](#routes-that-carry-the-hosts-own-traffic) gives                                                                                              |
| On macOS, a hold around live routes of the mesh, as [holds around live routes](../routing.md#holds-around-live-routes-on-macos) gives | Cuts it into its pieces around them, up to 4,096 pieces in place of the holds a pass cuts, both families together, and `status --long` or JSON `kernel.holds_whole` counts those left whole in that run |
| A route another program changed without a notification                                                                                | While running, tries to repair it at the next pass. A sweep comes every 30 seconds unless `cap.table.reconcile` says otherwise                                                                          |

The kernel's IPv4 table has no source-specific lookup. Installing such a route
as an ordinary one would take traffic from every other source. The mesh's own
table applies it to packets the kernel sends into the tun.

The [sourced mirror](../routing.md#sourced-routing-on-linux) reserves
`16,384 * (max(2, N * max(1, C)) + 1)` route slots from configuration only,
where N is the number of named destinations and C is the number of configured
supported source prefixes. These are this node's unsourced announcements except
those it also advertises as an exit, and assigned addresses as `/128`s. They
count once per global unicast IPv6 prefix, nested prefixes separately. The
per-table reservation bound is 278,528 slots, derived from the mesh's 16,384-key
limit and the 16-pair admission bound.

The [fixed two-root representation](../routing.md#sourced-routing-on-linux)
actually needs at most 32,768 mirror rows and 16,384 temporary anchors, 49,152
rows together. Link and foreign routes add no slots. Kernel probes stream in
batches of 16, not a Cartesian array.

An oversized reservation fails load and reload with the named error
`cap.table.sourced mirror expansion`. That check refuses a reload before it
changes the running configuration or writes to the kernel. A separate check
counts the host's IPv6 link prefixes among the sources too. It allows 16
destinations and 16 destination-source pairs. The reconciler checks both counts
at creation and on handover, and again when it first stands the sourced rules or
stands them on an enable. Later link changes can take the count past 16 pairs
without enlarging the reservation. Above 16 pairs the reconciler skips missing
5403 peer rules. [Routing](../routing.md#sourced-routing-on-linux) gives the
conditions for keeping one already in place.

For N destinations and P pairs the reconciler writes up to `1 + 2 * N + 4 * P`
IPv6 rules including guards, 97 at the limits. Extra 5401 rules for forwarded
traffic come on top where distinct routes of main qualify for the same pair, so
the installed count can exceed 97.

A [reload](../reloading.md) can hand over even an unchanged `cap.table`. Excess
slots, destinations or pairs can cause immediate refusal.

A pass wait can end with kernel work still outstanding. See
[A pending reload](../reloading.md#a-pending-reload) for the limits on waiting
in a reload, `up` or `enable reconciler` and what can still change afterward.

A [sourced change](../routing.md#sourced-routing-on-linux) can fail before
adoption or on the pass that judges it. Even after selecting the previous table,
the reconciler can fail to restore its policy or still owe the removal of a
refused first key.

A failed read or an extra tun address can leave
[restoration](../routing.md#sourced-routing-on-linux) unverified and keep a
later pass from arming pairs.

Where ownership or a kernel lookup fails, the reconciler tries to withdraw or
guard whole pairs. It probes a sourced answer only where a 5403 rule matches and
the answer so far is not `unknown`. A failing sourced status with an unknown
answer gives no assurance of restored delivery.

A failed rule dump never authorizes first-match deletion, which could remove a
foreign selector lookalike. The daemon tries an exact 5402 refusal instead for
each recorded owned admission, including a peer write awaiting readback.
Acknowledged guards block peer admission for those pairs at 5403. A 5401 lookup
of main can still answer first. Repeated read failures reuse that protection. A
failed guard write is reported and retried on later passes while still needed,
never treated as proof of refusal.

The same holds for every delete of a policy rule. Each reads the rules first,
and is refused where it cannot read them or where the kernel would take another
writer's rule for it. A refused delete leaves its rule in place and is reported.
Where the reconciler cannot safely withdraw sourced admission it stops before
withdrawing the ordinary rules and routes. Where a foreign lookalike prevents
deletion of a 5403 rule, a 5402 guard can let ordinary withdrawal proceed
despite the error.

A 5402 guard can outlast the source or destination that called for it. Even
without a matching 5404 refusal, the filter can then cover more than 16 pairs.

A stopped reconciler that owes protection can retire obsolete rules and filter
lines only after it stands that protection and
[withdrawal](../routing.md#sourced-routing-on-linux) succeeds. Even an explicit
disable cannot clear the standing rules and filter if the rest of the withdrawal
fails or an IPv6 guard of the same protocol remains.

A withdrawal that cannot list the ordinary rules keeps both families' routes.
Where the down set is incomplete or an ordinary rule delete fails, the affected
family can keep its routes and remaining rules. Failure to add a 32765 refusal
and to delete its 32764 lookup can leave the lookup with no refusal behind it.

The budget of pieces is a quarter of the mesh's table at its limit, so a full
table's kernel routes grow by a quarter at most. Without it, a peer's
announcements inside a wide prefix it then retracts could cut one hold into more
pieces than the table has entries. The budget is one for every peer, taken in
the order
[holds around live routes](../routing.md#holds-around-live-routes-on-macos)
gives, so one peer's routes inside a prefix it withdrew can spend it ahead of
another peer's hold, which then goes in whole and answers as that section gives.
`status --long`, JSON and the pass's event count the pieces and the holds left
whole, and name neither whose routes spent the budget nor whose hold went in
whole.

A route of the mesh that arrives, leaves or changes can leave one hold whole and
cut thousands of others in its place, or the reverse. So a pass deletes at most
8,192 pieces and holds, twice the budget, plus one for each hold at or around
the routes that changed, and adds at most as many.
[Platforms](../platforms.md#macos) describes which routes macOS scopes to the
tun.

### ESP

| Limit                                                      | Value                                                                                                                                                                                                                                                   | Past it                                                                                                                                             |
| ---------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| Sequence numbers                                           | 32 bits, no extended sequence numbers                                                                                                                                                                                                                   | An SA asks for a rekey 2^31 packets before they run out                                                                                             |
| Last sequence number                                       | `2^32 - 1`                                                                                                                                                                                                                                              | The SA refuses to send                                                                                                                              |
| Replaced inbound SA after its Delete                       | 5 seconds, and no longer than its lifetime                                                                                                                                                                                                              | The SA is removed                                                                                                                                   |
| Replaced inbound SA without a Delete                       | 30 seconds after the rekey, then 5 seconds                                                                                                                                                                                                              | This end deletes the SA, which drains and is removed                                                                                                |
| Looks for the session that ESP on an unknown SPI came from | 1 every 10 seconds for the whole node, whoever sent the ESP                                                                                                                                                                                             | Further such ESP is counted in `ranet3_receive_refused_total{cause="unknown_esp"}` alone, so a stranger's can take the look a session's peer needed |
| SPI let go of that draws no `INVALID_SPI`                  | 10 seconds from its SA's Delete, the end of its drain or the peer's `CHILD_SA_NOT_FOUND` for it, or from the end of an exchange that installed no SA with it, or from the session's end. An SA withdrawn at its lifetime keeps its SPI until its Delete | ESP on it from the session's peer is reported at the next look                                                                                      |

The scheduled rekey, hourly by default, comes long before the sequence numbers
run out. The early request covers a link fast enough to use them up within 1
rekey interval, and the 2^31 packets left past the mark last at least a minute
up to 20 million packets a second on an SA, time for a rekey that fails to be
retried. An inbound SA asks too, once it receives an authenticated packet past
the mark, so a peer that does not rekey on a packet count is asked before its
sequence numbers run out. An outbound SA's first ask past the mark waits a
random 0 to 1 second, so 2 ends whose outbound SAs cross it at the same time ask
at once only when their delays fall within a round trip of each other. An
inbound SA's first ask waits a random 1 to 2 seconds, so a peer that rekeys on a
packet count, as RANet3 does, asks first, and once its request has arrived, the
new SA it has this end hold keeps this end from asking too. Later packets past
the mark ask again, at most every 250 milliseconds, until a rekey completes.
Once the last sequence number is used, the SA refuses to send, and the session
logs `ike Child SA ran out of sequence numbers` once for the SA, with both SPIs,
both identities, the local socket address, the peer's address and the sequence
number the refused packet needed. An inbound SA that commits an authenticated
packet with the peer's last sequence number, `2^32 - 1`, tells the session too,
once for the SA, and the session logs
`ike Child SA received its last sequence number` with its SPI, both identities
and that number. The SA tells it at the commit, before the trailer is read, so
an authenticated last packet with a malformed trailer tells it too, since an
authenticated last packet has spent the peer's last number whatever its trailer
holds. Telling the session changes neither the replay check nor the packet's own
trailer and byte-limit checks, which deliver or refuse it as they would any
other. A Child SA is logged as spent once, by whichever of these, or of a packet
refused past its byte lifetime, comes first. Once no rekey is under way and none
has replaced the SA, as after a rekey that failed, the session deletes the IKE
SA as at the end of a lifetime. A last packet lost on the way, or a peer that
stops 1 short of it, closes nothing at this end. This is revisited once a peer
is seen stopping short of `2^32 - 1`, or a last packet is seen lost while rekeys
fail.

A look that finds the session whose peer's address and port sent ESP on an SPI
no session holds has that session send its peer 1 `INVALID_SPI` notify, unless a
request of the session's is outstanding, as
[protocol deviations](protocol-deviations.md#errors-outside-an-exchange)
describes. The 10 seconds are the liveness interval, so the node looks at most
as often as a session sends a liveness check.

### Configuration bounds

[The configuration reference](../configuration-reference.md) gives the range of
every setting. These bounds have consequences the ranges do not show:

| Setting           | Bound                                  | Consequence                                                                                     |
| ----------------- | -------------------------------------- | ----------------------------------------------------------------------------------------------- |
| `cap.babel.hello` | up to 655.35 seconds                   | IKE liveness checks follow their [own schedule](#ike)                                           |
| `link.port`       | not checked against the trust document | Peers dial the port the trust document lists, so a mismatch leaves the node unreachable by them |

The signed trust file is at most 64 MiB, checked before reading the whole file.
An authored canonical JSON document is at most 256 MiB for each signer, never
the daemon's input. Each node, endpoint and overlay array holds at most 131,072
entries. All nodes of a document together hold at most 262,144 overlay addresses
and ranges, and one node may hold them all. Together they hold at most 524,288
endpoints, room for two IPv4 and two IPv6 endpoints on every node of a document
with the most nodes. A node lists at most four keys, one of each algorithm.

Before the JSON or the CBOR reader decodes an entry, a count of its own checks
five limits: the nodes, the overlay prefixes, the addresses of all nodes, the
endpoints of all nodes and at most four entries in the `keys` of each node. A
document over one of them is refused before typed decoding. That `key` and
`keys` together name no algorithm twice is checked in validation after decoding.
So is the limit of 131,072 endpoints on one node, which until then the limit on
the endpoints of all nodes bounds. A JSON text that breaks inside an entry is
refused as a parse error before decoding starts, never as one entry too many,
unless the text went over a limit before that, since the fault that comes first
gives the reason. The keys of a node count only once the whole node was read, so
a break in that node, or another limit it passes, gives the reason instead of
its keys. A text that holds the bytes `null` anywhere, inside a string too, is
first read whole for a `null` value, and there the first `null` value or break
gives the reason, even where a limit was passed before it. The stored image is
capped at 64 MiB plus 192 KiB, room for a signed file at its limit with an
ML-DSA-87 signer and 64 ML-DSA-87 compromised keys. These are input bounds, not
resident-memory limits. The [reason](../trust.md#the-reason-of-a-refused-file)
of a refused signed file is at most 512 bytes and gives up the middle of a
longer text.

The endpoint limit follows from the peak RSS of a process that loads a signed
file as the daemon does, once at a first start and once more for a reload, which
holds the old snapshot until the new one is ready. Measured on Linux amd64 with
Go 1.27.4 and 12 CPUs, with no memory limit set, and not asserted by a test:

| Signed document                                                                                  | First start | Reload    |
| ------------------------------------------------------------------------------------------------ | ----------- | --------- |
| 67,000,000 endpoints of one byte, which no check accepts, without the limit                      | 2,286 MiB   |           |
| The same, refused by the count                                                                   | 153 MiB     |           |
| 255 nodes of 262,144 empty keys each, without the count of keys                                  | 3,009 MiB   |           |
| The same, refused by the count                                                                   | 152 MiB     |           |
| 5,400,000 endpoints with an `id`, without the limit                                              | 1,273 MiB   | 2,693 MiB |
| 40,000 nodes, each with an ML-DSA-44 key, 13 endpoints with an `id` and 2 addresses, in 58.6 MiB | 748 MiB     | 1,390 MiB |
| 20,000 nodes, each with an ML-DSA-87 key, 26 endpoints with an `id` and 2 addresses, in 56.5 MiB | 702 MiB     | 1,221 MiB |
| 131,070 nodes, each with an Ed25519 key, 2 endpoints with an `id` and 2 addresses, in 22.0 MiB   | 448 MiB     | 821 MiB   |

The ML-DSA-44 document is the largest of the documents measured within the
limits. Its reload peaked at 1,390 MiB in the run of the table and at 1,467 MiB
in an earlier run of the same document. A third run, of the same shape built by
another test with two more nodes, peaked at 1,340 MiB, of which 739 MiB was live
heap. On a host with 2 GiB of memory these peaks leave about 580 to 710 MiB for
the daemon's sessions and routes, the kernel and whatever else the host runs,
none of which these figures hold. They are the peaks of one process that loads
the file and does nothing else, with no memory limit set, and say nothing of a
document not measured.

A historical probe with different record types measured 127.9 MiB in outer
payload copies and 473.6 MiB in decoded records for its 63.97 MiB file. Roughly
256 MiB pre-signature copying versus roughly 128 MiB with slices are inferred
figures. Roughly 0.9 to 1.1 GiB for a held and offered snapshot is a sizing
estimate before index and runtime headroom, not a measured peak or a
small-device budget. Two tests record a peak, with no bound asserted.
`TestPeakMemory` records the isolated peak RSS of a process that verifies and
indexes a signed file with 524,288 identified endpoints and host names that fill
the 64 MiB, and of the same process once it holds a second such snapshot.
`TestHostMapMaxEntries` records the isolated peak RSS of a process that builds
the `trust.Index` of 262,144 addresses under two overlay prefixes, for two
addresses on each of 131,072 nodes, for the same addresses marked shared, and
for all of them on one node, which takes the least.
[Trust residual tradeoffs](trust-residual-tradeoffs.md) separates those
estimates from the other availability and security risks.

For NAT traversal, see
[protocol deviations](protocol-deviations.md#nat-traversal-and-ports).
[The trust document](../trust.md) lists each node's port.
