---
# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: CC-BY-4.0
title: "Routing"
description: "How Babel picks a route, and how the reconciler puts it into the kernel."
created: 2026-10-16
updated: 2026-12-31
order: 45
---

Babel (RFC 8966) decides which neighbor carries each prefix. The node forwards
by those decisions in its own table, keyed by source and destination prefix. The
route reconciler copies the same decisions into a kernel routing table, out of
the tun, and each lookup the host makes ends as
[where a lookup ends on Linux](#where-a-lookup-ends-on-linux) and
[on macOS](#where-a-lookup-ends-on-macos) give. Without `cap.table`, the
reconciler does not run, and the host routes into the tun however it is
configured to. On macOS, `cap.exit` decides whether a route that counts as a
default goes in scoped to the utun, as
[where a lookup ends on macOS](#where-a-lookup-ends-on-macos) and
[the zero-free cover](#the-zero-free-cover-on-macos) give.

[The configuration reference](configuration-reference.md) lists every key under
`cap.route`, `cap.babel` and `cap.table`.

## The Babel speaker

Each node runs a Babel speaker over its ESP sessions. Each ESP session is a
point-to-point Babel link. Babel packets use UDP port 6696 and the group
`ff02::1:6`, sent from a random link-local address. They travel inside ESP and
never pass through the tun.

Each neighbor gets a Hello and an IHU every Hello interval less a sixteenth, and
a full route update every update interval less a sixteenth, so each is sent
before the time the last one named (RFC 8966 section 3.1). A Hello and IHU, or
an update, that the session refuses goes on the next pass, which comes at most a
quarter of the Hello interval later, and an update also waits out the pace of
triggered updates to its neighbor. The Hello carries a timestamp (RFC 9616). The
IHU carries this node's receive cost and echoes the neighbor's timestamps. Each
Babel packet other than a path MTU probe fits in a 1280-byte inner IPv6 packet.

| Timer           | Default    | Rule                                                                                                                      |
| --------------- | ---------- | ------------------------------------------------------------------------------------------------------------------------- |
| Hello interval  | 4 seconds  | `cap.babel.hello`                                                                                                         |
| Update interval | 16 seconds | `cap.babel.update`, or 4 x the Hello one                                                                                  |
| Neighbor dead   | 14 seconds | 3.5 x the neighbor's Hello interval                                                                                       |
| IHU expiry      | 14 seconds | 3.5 x the interval the IHU names                                                                                          |
| Route hold      | 56 seconds | 3.5 x the interval of the carrying Update                                                                                 |
| Route refresh   | 40 seconds | 2.5 x the interval of the carrying Update                                                                                 |
| Lost route hold | 60 seconds | the latest estimated expiry of any update this node built naming it reachable: 3.5 x that update's interval, plus 1 Hello |

Losing a Babel neighbor does not end its session. If the neighbor goes down
after its Hellos time out while the session remains up, `ranet3 status` names up
to five such sessions in notes below the table and counts the rest in one more
note. The `babel_neighbors_down` JSON field lists them all. The warning clears
when the neighbor returns or the session ends. A session still waiting for its
first Hello does not warn. The `babel.neighbor.timeout` event records a timeout
for a neighbor registered with the speaker. A departing session can remain
registered between leaving the live set and detaching its handle, unless a new
registration replaces it first. The event can therefore be the last one of a
session that has just left. The status warning, unlike the event, names only
live sessions. See [Events](development/debug.md#events).

The router id is random. The speaker keeps it in the state directory
(`--state-dir`) together with a limit on the seqnos it sends. While the state
file stays readable, names this node and can be synced, a restart keeps that
router id and resumes behind no seqno the last run sent. Any other file draws a
new router id instead. A limit that cannot be saved holds the seqno back, as
[the state directory](service.md#the-state-directory) describes.

## Link cost

A link's cost has 2 parts, and a third where `cap.babel.cost.extra` names the
neighbor. The first is the receive cost the neighbor reports in its IHU, scaled
by the share of the neighbor's last 16 Hellos this node received (ETX, RFC 8966
Appendix A.2.2). Each node computes the receive cost it reports the same way, as
`cap.babel.cost.rx` (96 by default) scaled by its own reception. To a neighbor
it hears no Hello from, one never heard or one silent past its dead time, it
reports infinity.

The second part is a round-trip penalty (RFC 9616). The penalty is 0 at or below
`cap.babel.cost.rtt.min` (10 milliseconds). It is `cap.babel.cost.rtt.weight`
(1024) at or above `cap.babel.cost.rtt.max` (1024 milliseconds), and linear
between them. Each new sample moves the smoothed round trip 16.4 percent of the
way toward it. A neighbor that timestamps its Hellos but whose link has no
usable sample, before the first or after the last expired, takes the whole
penalty until one comes, and a neighbor whose Hellos carry no timestamps takes
none. The smoothed round trip goes with a neighbor that goes down, one whose
Hello comes back after its hold ran out, and one that restarted, as
[RFC 8966 Appendix A.1](https://www.rfc-editor.org/rfc/rfc8966.html#appendix-A.1)
reads a Hello whose seqno is more than 16 ahead of the one expected or behind
it. Each is then measured afresh from its next sample, which the packet that
brings it back can carry. No IHU sent while a neighbor is down echoes a Hello it
sent before. This node adds the penalty to its own cost of the link and does not
advertise it.

A third part is the amount `cap.babel.cost.extra` charges the neighbor, chosen
by the identity its session authenticated: by its node, by its organization, or
for any organization other than this node's own
([configuration reference](configuration-reference.md)). This node adds it last
to its own cost of the link, and also to the receive cost in every IHU it sends
that neighbor, so the neighbor's cost of the link back rises too. Each direction
of the session pays it once, at the end that sends into it, and the neighbor
needs no setting of its own: a BIRD neighbor takes the receive cost from the IHU
as any Babel speaker does. `ranet3 neighbors` shows the amount in its Extra
column, apart from the cost that holds it.

This node first adds the round-trip penalty to the receive cost after any
reception scaling. If that sum reaches 65535, the link cost is infinite and a
route through that neighbor is not selected. Only the subsequent extra-cost sum
stops at 65534: an extra amount cannot make a finite link cost infinite here,
and one that is already infinite stays infinite. The neighbor holds no such
bound. One that scales by its reception, as RANet3 does with `cap.babel.quality`
at its default `etx`, multiplies the receive cost it is sent by its own loss and
takes a product past 65534 as infinite: a receive cost of 30000 becomes infinite
at a neighbor that heard 7 of this node's last 16 Hellos. At either end, a
route's metric through the link is the link cost plus the metric advertised over
it, and that sum stops at infinity too. A large amount can therefore leave a
path with no finite metric, and so no fallback.

The amount suits a deployment where some paths cost more than their round trip
says. Another organization's nodes may price every hop at a fixed 96 while this
node prices a hop by its round trip, so a path across their nodes undercuts a
direct session. With `foreign = 1024`, the most the round-trip penalty can add,
a direct session to a node of this organization wins over a path through another
organization's node, which stays the fallback, since 1024 is far from either
bound above. A node name is only as strong as its organization's key, since
every holder of that key can claim any of its names.

With `cap.babel.quality` set to `"none"`, this node's own reception does not
scale the cost, and the receive cost a neighbor reports, which that neighbor may
scale by its own loss, is taken as it comes. A route's metric is the link cost,
at least 1, plus the metric the neighbor advertises. A metric of 65535 is
infinite and means unreachable.

## What a node announces

`cap.route.announce` lists the prefixes this node originates. It advertises them
with metric 0, under its own router id and seqno. An entry is a prefix, or a
prefix with the source it serves (`{ prefix, from }`). A source-specific entry
is IPv6 only (RFC 9079).

The node holds each prefix it originates as its own in its table. It holds each
address `cap.table` assigns the same way, as a host route that it announces only
if it originates that route too. A route a neighbor offers for the same
destination and source prefix as one of these never replaces it. The node keeps
it as that neighbor's offer, outside its route table, with a route's expiry
time, and drops it with no hold when that time passes, when the neighbor
retracts it, or when the neighbor goes down or its session closes. While the key
is this node's own no offer is selected, installed or advertised, and
`ranet3 routes` lists none. Each route the node holds for a key when the key
becomes its own becomes its neighbor's offer, unless it is retracted or has
expired. Once the node neither announces the key nor `cap.table` assigns it, the
offers that have not expired become its routes and selection runs on them at
once, as [retracted routes](#retracted-routes) describes. An address `cap.table`
assigns or an unsourced `/32` or `/128` this node originates is delivered
whatever the source, so a neighbor's source-specific route to it is dropped. A
sourced local host route covers only its own source. A learned route to that
destination from a disjoint source remains usable. A key from a source to an
unsourced host that the node gives back while the host stays its own drops its
offers. For a wider prefix, a source-specific route a neighbor offers for the
same destination is another route: the node learns it and prefers it for packets
from its source, by RFC 9079 section 4's destination-first ordering. A peer's
packet for an address inside a prefix this node originates goes to the tun, and
the host decides it. A read off the tun for such an address goes back into the
tun where it is an address `cap.table` assigns, and is otherwise dropped,
answered or not as [transit](#transit) gives. Neither follows a covering route
such as a default.

With transit on, the node relays every route it selects to its other neighbors,
except as [direct neighbors](#direct-neighbors) describes, and forwards the
packets they bring, as [transit](#transit) describes. With transit off, it
advertises only the prefixes it originates, and still learns and installs every
route. Transit is off unless the file writes
[`cap.transit`](configuration-reference.md), and a change to it takes a restart,
as [reloading](reloading.md) lists.

`cap.egress` adds the prefixes it is ready to carry, without a source prefix.
[Exit nodes](exit-nodes.md) describes when it does. A node with an egress
segment also originates each egress SID as a `/128` while the exit is ready, as
[exit nodes](exit-nodes.md#readiness) describes.

## Route selection

For each prefix, the speaker selects the feasible route with the lowest metric.
A tie goes to the neighbor whose peer ID sorts first. The feasibility condition
of RFC 8966 section 3.5.1 is per origin, and an unfeasible route is never
selected. It does not prevent a transient cross-origin forwarding cycle when
competing origins' old advertisements remain at different relays. Such a cycle
ends when those routes expire. For the same origin, the speaker keeps its
feasibility distance for 3 minutes after it last advertised the prefix, and
through the last advertised update's expiry where that comes later, even if a
retraction is lost or a reload shortens the update interval.

Selection has hysteresis (RFC 8966 Appendix A.3) with a time constant of 3 Hello
intervals. The speaker leaves the selected route only for one with a lower
metric whose smoothed metric is lower by more than `cap.babel.margin`, 4 by
default. An equal metric keeps the current next hop, and a margin of 0 asks only
that both be lower. Where no route is selected, or the selected one is gone,
unfeasible or unreachable, the route with the lowest metric is selected at once.

An unfeasible route is kept, though never selected. Selection reserves an
origin's source-table share before the next key is considered. An update from an
ordinary neighbor that names a new origin without capacity creates no route and
retracts the one its neighbor held, and no seqno request asks about that origin.
An existing origin in the share of another neighbor, offered by an ordinary
neighbor with no free share, stays unfeasible until room is freed. When only
unfeasible routes remain, the speaker sends a seqno request. It repeats that
request up to 4 times, 3, 3, 6 and 12 seconds apart. A route that would win
selection if it were feasible draws 1 seqno request to its neighbor, not
repeated. Once 2.5 intervals of the update that refreshed a selected route have
passed with no other, the speaker asks that route's neighbor for the prefix with
1 unicast route request, once for each update (RFC 8966 section 3.8.2.3). A
route whose 2.5 intervals passed while it was not selected is asked for as soon
as selection takes it. The speaker holds back a second request to a neighbor for
the same prefix and origin inside 2 seconds, but not one for a newer seqno, and
a starvation request it holds back is still repeated. A route is sent back
toward its own next hop as a retraction, which is split horizon. An update a
neighbor sends under this node's own router id, which is this node's route come
back, takes out the route or offer that neighbor last sent for the prefix, as a
retraction does.

A route that appears or goes away sends a triggered update, as do a change of
origin and a metric rise of at least `rx` (RFC 8966 section 3.7.2). A new seqno
sends one only where it answers a seqno request this node forwarded in the last
10 seconds or is still repeating. A change of next hop alone, and any other
change, waits for the next full update. Triggered updates to one neighbor are
spaced by the least of 1 second, half the update interval and half the Hello
interval, and one that falls inside that time goes out at its end.

Every seqno request that asks past this node's own seqno before the next update
is built shares 1 raise, which that update carries for each prefix asked about.
Where the seqno has reached the limit in the
[state file](service.md#the-state-directory), the raise waits for a save: the
next update goes out at the old seqno, and the whole table at the raised one
once a save succeeds. The node's other prefixes carry the new seqno in the next
full update, and the full update a start sends at once carries the seqno it
raised. A steady requester raises the seqno at most once an update interval, as
[the deviations page](design/protocol-deviations.md#request-driven-seqno-raises)
says. A new session is sent the full update at once, and the other neighbors are
not.

| Limit                                  | Value |
| -------------------------------------- | ----- |
| Route table and own keys with an offer | 16384 |
| Origins of 1 prefix                    | 1024  |
| Origins of 1 prefix from 1 neighbor    | 256   |

## Direct sessions

Two nodes on one link that reach each other through a third node can take their
traffic over that link. A node opens such a direct session by itself, with no
setting for it, once traffic asks for one. Without traffic it sends nothing for
it, at startup, while idle or after a change of its network.

A packet asks for a direct session where all of these hold:

- It comes out of the tun, from this host or from a network behind it, or is an
  answer this node sends as an exit, and goes to another node over a session. A
  packet this node forwards between two sessions does not count.
- It follows an ordinary route of the mesh. No steer entry and no exit path
  takes it, and its route does not
  [count as a default](#routes-that-count-as-a-default).
- The [signed document](trust.md#host-addresses) gives its destination to the
  other node alone, as a single address. An address inside a signed range or a
  shared one does not count. The configuration's `overlay` has no part in this.
- Each of the two nodes has a key that no other record of the document holds,
  both of one algorithm that `cap.crypto.ike.sig` lists at this node.
- This node holds no session with the other one.

The node then opens an IKE SA to the other one between their overlay addresses,
over the sessions that carry the traffic, so each node on the way forwards it
without reading it. The two prove themselves to each other in it before either
names an address. Here and on the link each goes by the first endpoint with an
`id` in its signed record, so a node whose `link.endpoints` leaves that one out
answers no other node. The node that asks uses the first single address of the
family in its own record. That address and the one it asks each have to be
announced as an unsourced `/32` or `/128`. No direct session starts from or to
an address that lies only inside a wider announced prefix. A node that answers
no other one, and whose first single address in each family is not announced
that way, gets no direct session with any node.

The node that asked then lists up to 4 of its addresses on links other hosts can
share, those of its default route's interface first. An address where 2 attempts
with the other node failed or led to a session that ended early goes behind the
others, until this host's network changes or a session there lasts 10 minutes
with payload. The other one picks the first that is in one of its own networks,
and answers with its own address there. An address counts only where the node's
signed record has an endpoint of its family with the port of `link.port`, and
none inside the overlay does. The node that asked dials the other one from the
first address to the second, and the two prove themselves again. The other one
answers this dial with `link.listen` off too, and sends 1 octet to the first
node ahead of it, which opens a firewall that lets answers in.

The session keeps to this interface and this pair of addresses. Traffic moves to
it once the other node's host routes arrive over it, by the rules
[below](#direct-neighbors), and the sessions with the third node stay as they
are. A direct session ends when:

- it carried no payload in either direction for 10 minutes, looked at once a
  minute
- it has no route to an address of the other node 20 seconds after it began
- this host loses the address or the interface, which starts a
  [hold](#direct-neighbors) for the next session. An interface that is set down
  and keeps the address takes the session's routes out of use at once, and the
  session ends once its liveness checks fail. A lost carrier alone, such as a
  pulled cable, shows once the other node's Hellos stay away for 7 seconds
- a configured session with the other node begins
- a new trust document, or a reload of the `cap.crypto` lists, no longer lets
  the two prove themselves as they did, or that reload leaves out the PRF of its
  IKE SA, which no rekey changes. This starts no [hold](#direct-neighbors), so
  the next session's routes are used at once
- a reload [leaves out its interface](#interfaces-left-out), which starts no
  hold either
- the node goes [down](control-socket.md#taking-a-node-off-the-mesh) or stops

After an attempt that failed, or a session that ended by itself within 10
minutes or without payload, a node asks the same node again no sooner than 62
seconds later. An attempt that something else ended, such as a change of this
host's network or a new trust document, starts no such delay. The node that was
asked starts none either where the other one's list of addresses never arrived.
Each further failure doubles the delay, up to 20 minutes, and an hour without
one or a session of 10 minutes with payload that ended by itself clears it. An
attempt whose address on this host was gone as the other node's answer came
starts a delay of its own, which the next change of this host's network ends.
The node that dialed on the link in the failed attempt waits 30 seconds more and
asks 10 seconds after the next packet, so the other one gets its turn. A node
that is refused, because the other one holds a configured session with it or is
busy, waits 62 seconds. A change of this host's network asks each node its
traffic went to in the last minute without regard to the delay after a failure,
at most every 10 seconds and no sooner than 22 seconds after the last exchange
with that node, which can still hold its place there.

The command `ranet3 debug handoff` lists the sessions, the attempts and the
delays, [the metrics](metrics.md#series) count them, and
[the limits](design/limits.md#direct-sessions) bound them.

### Interfaces left out

The other hosts of a link can be strangers, as at an internet exchange.
[`link.direct.exclude`](configuration-reference.md#linkdirect) lists the
interfaces that direct sessions leave out:

```toml
[link.direct]
exclude = ["ens4"]
```

In both address families the node then names no address of such an interface to
another node, answers with none and dials from none. The first request of a dial
that an attempt expects draws no answer where it comes in on such an interface,
and it counts there as [`interface`](metrics.md#refused-datagrams). The attempt
goes on, so a copy of the request that comes in on another interface still meets
it. Once a session on a permitted interface stands, its packets are taken from
any. On Linux a handshake that began on a permitted interface also goes on if
its path moves to one that is left out, and an IPv6 session can send over one
that has a better route to the other address, as
[the limits](design/limits.md#direct-sessions) say of each direct session.

The list is about direct sessions alone. Configured sessions, the mesh traffic
they carry over that interface and the exits stay as they are. Where one
interface has both the exchange and an address in use for the mesh, the
configured sessions on that address stay, and every direct session over the
interface falls away, one with a host of this node's own network there included.

The list holds for this node alone, and the other node needs no such key.
Nothing tells the other one of it. Its attempts over that link fail, and it
waits between them as after any failure, up to 20 minutes.

A reload applies a new list at once. A session on an interface that the list now
matches ends, and so does an attempt there, or one that waits for the answer to
a question that names an address of such an interface. Neither is a failure at
this node, and the traffic goes back to the sessions with the third node.

## Direct neighbors

The Babel speaker applies these rules only to a
[direct session](#direct-sessions). Configured sessions keep the ordinary
routing rules. A packet for another node that comes over a direct session is
[dropped](#transit) with no answer. One without a route is answered as on any
session, and one that a segment of this node sends on goes on.

A direct neighbor may announce an ordinary host route at metric 0 for an address
that the current signed allocation gives to that peer alone. The most specific
allocation decides. A shared allocation has no single owner. The speaker checks
each update and withdraws a route or offer as soon as a new allocation removes
that authority. Each direct neighbor may hold 64 routes, including offers for
local destinations and retractions still held. A refresh uses the same place. A
refusal of a replacement withdraws the previous claim. A direct route is never
advertised, so it takes no place in the source table, and no limit of that table
refuses it.

The first matching reason counts in `ranet3_handoff_routes_refused_total`.

| Reason            | Update                                               |
| ----------------- | ---------------------------------------------------- |
| `source_specific` | Has a source prefix                                  |
| `default`         | Has a destination prefix of length 0                 |
| `exit`            | Outside the signed overlay at metric 0               |
| `outside`         | Outside the signed overlay at a higher finite metric |
| `covering`        | Covers more than one address                         |
| `third_party`     | Has a higher finite metric than 0                    |
| `unbound`         | Lacks a unique allocation to this peer               |
| `limit`           | Would exceed the neighbor's 64 routes                |

Retractions still apply. The speaker advertises to the direct neighbor only its
own ordinary host routes with a unique signed allocation to itself. For all
other neighbors it selects routes as if the direct link were absent, including
for split horizon, triggered updates and retractions. It makes this choice anew
whenever the direct neighbor sends something about the prefix or its link
changes, so the choice can move earlier than it would without the link. This
keeps the lower metric of a direct route out of the feasibility distance for the
transit path. It is a
[protocol deviation](design/protocol-deviations.md#updates-and-requests). When
either choice loses its last feasible route, the speaker sends the seqno
requests [route selection](#route-selection) describes, 1 to a neighbor where
both lose the same route. For the choice it tells other neighbors these are the
requests and repeats it would send without the direct link, also while a direct
route carries the packets. It keeps a separate account, with
[limits](design/limits.md#babel-1) of its own, of the requests to a direct
neighbor and of those it sends only because no route is left to carry the
packets, and queues them behind everything else it sends at the same moment. So
they delay no other request, take no place from one, and hold back none that
another neighbor asks it to forward. An ordinary request of the last 2 seconds
serves them too, while one of them never stands in for an ordinary request, so a
neighbor can be asked for the same twice within that time.

A Hello timeout holds the direct neighbor out of selection for 10 seconds.
Another outage within 10 minutes doubles the hold, up to 160 seconds. After 10
minutes without a new outage the next hold starts at 10 seconds. Hellos continue
and the speaker keeps measuring the link. Ordinary route expiry, feasibility and
hysteresis still apply.

An interface that is set down or an address that is removed starts the same hold
immediately at the end that saw it. A session that a trust document or the
configuration forbids starts none, and leaves one that runs as it is. After such
a loss selection also waits for evidence once the link is up again, however long
that takes. The evidence is an IHU that echoes the timestamp of one of the last
16 Hellos queued since link-up and arrives within 3 minutes of that Hello. The
echo shows that the neighbor read that Hello, and says nothing of a Hello whose
packet the session refused. A stale echo counts only where a Hello queued since
link-up carries the same 32-bit timestamp, which repeats every 72 minutes.
Another local loss notice clears the echo history. Until evidence arrives,
repeated notices and timeouts share the first hold. The far end uses its own
timers. Traffic may return to transit with per-hop protection at any time.

A new session to the same peer on the same path takes over the hold, the wait
for evidence and the length of the next hold. The speaker keeps them for a path
with no session until 10 minutes after its last hold started, or for as long as
it waits for evidence, and drops them once the trust document no longer lists
the node.

## Retracted routes

A retracted or expired route is held at infinity for the hold time of the Update
it replaced, then flushed. While it is held, the forwarding entry answers
"unreachable" (RFC 8966 section 3.5.4). A packet for that prefix is dropped
instead of following a shorter covering route, such as a default another node
carries. The [forwarding decision](#transit) answers one a peer sends with
Destination Unreachable, and RANet3 answers one the tun hands it the same way,
back into the tun, unless a steering policy takes it or the checks at the mesh's
edge drop it, as [transit](#transit) says. The reconciler installs the same hold
in the kernel where [what it installs](#what-it-installs) gives, which is not
for a route that [counts as a default](#routes-that-count-as-a-default), nor on
macOS for one at an address the utun holds, except as that table gives. Once the
route is flushed, the prefix stays held until the latest estimated expiry, at a
neighbor, of any update this node built naming it reachable, if that is later,
as the next paragraph says. Neither hold waits for every neighbor to acknowledge
the retraction, as
[the protocol deviations](design/protocol-deviations.md#updates-and-requests)
say.

A prefix loses its last route when that route is flushed, when the session of
the neighbor that offered it closes or is replaced, or when this node gives back
a prefix of its own, one it stops announcing while `cap.table` does not assign
it or the host route of an address `cap.table` stops assigning while this node
does not announce it, and selection takes none of the offers it kept for the
prefix. The neighbor of each unfeasible offer among them is then sent a seqno
request for the offer's origin, repeated as it is when only unfeasible routes
remain. A neighbor this node told the prefix is reachable may still send packets
for it here until that update expires there, even after a retraction, which is
sent once and never acknowledged. So the prefix is held the same way until the
latest estimated expiry, at a neighbor, of any update this node built naming it
reachable, unless a neighbor's route for it is selected first. Each update's
estimated expiry is the route expiry of
[RFC 8966 Appendix B](https://www.rfc-editor.org/rfc/rfc8966.html#appendix-B),
"3.5 times the advertised update interval", counted from when this node built
that update and taken from the interval it carried, plus 1 Hello interval for it
to arrive. That covers a neighbor that expires a route at the multiple Appendix
B suggests, as RANet3 does. RFC 8966 section 3.5.3 lets a neighbor choose "a
small multiple". A shorter update interval set later does not shorten the hold,
since a neighbor that missed the update built under it still counts toward the
one before. The prefix stays unreachable for that time even when every neighbor
read the retraction, since this node cannot know that they did. A prefix that no
update this node built named reachable in that time is not held, and a covering
route serves it at once.

A hold refuses transit for as long as it lasts. The kernel's copy of a hold
refuses the traffic this host sends or forwards into it only where the lookup
ends at it, as rows L4 and L9 of
[where a lookup ends on Linux](#where-a-lookup-ends-on-linux) and rows D2 and D3
of [where a lookup ends on macOS](#where-a-lookup-ends-on-macos) give, where a
hold scoped to the utun refuses only the datagrams the paragraph below that
table names, and any other lookup ends where those tables give. A retracted
prefix covered by a shorter route is answered unreachable until the latest
estimated expiry of any update this node built naming it reachable, 60 seconds
at the defaults. While an exit originates its own default it keeps another
exit's as an offer, so once its readiness withdraws its default its transit for
the internet moves at once to the other exit's default that selection takes.
With none taken, it holds its own the same way and answers that transit
unreachable, IPv6 code 0 and IPv4 Network Unreachable, until the hold ends.
[The protocol deviations](design/protocol-deviations.md#updates-and-requests)
list the departure. Where the hold counts as a default the kernel keeps none,
and that traffic ends as
[where a lookup ends on Linux](#where-a-lookup-ends-on-linux) and
[on macOS](#where-a-lookup-ends-on-macos) give for the routes left: by the
host's own routes, or by a shorter route of the mesh back into the tun, where
RANet3 answers it, or drops it at the mesh's edge, as a
[read off the tun](#transit). A leaf holding no other feasible default holds its
own for its own hold time, 56 seconds at the defaults.

## Transit

This node decides each packet a session delivers in its own table, after its
[segments](segment-routing.md) take the ones addressed to them. Nothing of the
host takes part: its forwarding settings, its firewall's forward chain and its
kernel tables do not. The tun carries what the mesh delivers to this host and
the networks behind it, what the host sends or its kernel forwards into it from
its other links, which the checks at the mesh's edge below meet, and, on an exit
on Linux, the egress it hands the host to carry out, as
[exit nodes](exit-nodes.md#what-an-exit-carries-out) describe. The checks run in
this order for both families, each before any answer, so a malformed packet
draws none but the first check's:

1. A frame that holds no whole IP packet is dropped with no answer, but for an
   End.DT46's inner IPv6 packet whose Payload Length runs past its octets, or is
   0 with octets after its header, which is answered with Parameter Problem,
   code 0, pointing at that field, unless its source or destination is one the
   next 2 checks drop. A session's own packet that holds no whole IP packet is
   dropped before its segments or this decision read it.
2. An IPv4-mapped IPv6 source in `::ffff:0:0/96` is dropped without an answer on
   every platform, with or without `overlay`, before any destination can deliver
   or forward it. A segment leaves a mapped outer source to this decision. An
   egress segment's mapped-source check follows decapsulation, the allow list
   and ECN checks, and precedes the inner destination checks. Both source checks
   count [`martian`](metrics.md#transit-counters). The inner drop also counts in
   [`segments dropped`](metrics.md), not `segments refused`. For other sources,
   whatever the table holds, a multicast or limited broadcast destination is
   dropped without an answer and counted
   [`session_multicast`](metrics.md#transit-counters). An IPv6 link-local
   destination does not go to the tun, from any source, since
   [RFC 4291 section 2.5.6](https://www.rfc-editor.org/rfc/rfc4291.html#section-2.5.6)
   says "Routers must not forward any packets with Link-Local source or
   destination addresses to other links", and each session is a link of its own,
   the tun another. Nor does an IPv4 link-local destination, since
   [RFC 3927 section 7](https://www.rfc-editor.org/rfc/rfc3927.html#section-7)
   says "A router MUST NOT forward a packet with an IPv4 Link-Local source or
   destination address". The next check drops both.
3. A source no router forwards is dropped, and so is a destination no router
   forwards, each as the table of the rule below lists them. Each is dropped
   with no answer but one: a session's own packet from an IPv6 link-local source
   with a wider destination a router forwards is answered with code 2, as the
   rule below says. Only a peer that forwards such a packet draws that answer,
   since a node answers its host's own at the read, as below.
4. The table answers the packet as [route selection](#route-selection) leaves
   it. An IPv4 header failing RFC 1812 section 5.2.2's checks is then dropped
   with no answer, unless an entry of this node's own holds the destination, in
   which case the host's kernel checks the header. This node's own destination
   goes to the tun. A destination no entry holds, and one inside a held prefix,
   is answered unreachable. A destination this node holds through a route that
   [counts as a default](#routes-that-count-as-a-default) is egress, which an
   exit carries out as [exit nodes](exit-nodes.md#what-an-exit-carries-out)
   describe: one inside `overlay` is answered as one no entry holds, and any
   other goes to the exit, or to the tun through a route `cap.route` announces,
   only where the mesh routes a reply to its source, through a peer, a held
   prefix, or a network or address of this node's own.
5. With `cap.transit` off, a packet for another node is answered
   administratively prohibited, unless an End.DT46 SID of this node delivering
   to the mesh took it out of its outer header. One that came over a
   [direct session](#direct-sessions) is dropped with no answer, with
   `cap.transit` on or off, but for the same End.DT46.
6. A hop limit or TTL of 1 or less is answered Time Exceeded, before the size is
   looked at.
7. An IPv4 header with options has them processed. A source route is dropped,
   Record Route and Timestamp record the IPv4 router-id, and options that cannot
   be read are answered Parameter Problem.
8. A packet larger than the next session carries is answered Packet Too Big, or
   Fragmentation Needed where it sets DF, naming that session's size. An IPv4
   packet without DF is cut into fragments, or dropped with no answer and
   counted [`too_big`](metrics.md#transit-counters) where its data, from its
   fragment offset, runs past 65535 octets. Any other packet has its hop limit
   or TTL taken down and a TCP SYN's MSS lowered to the next session's, and goes
   on.

| Packet                                      | IPv6 answer                     | IPv4 answer                                                                                                                                                                                  |
| ------------------------------------------- | ------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Hop limit or TTL of 1 or less               | Time Exceeded, code 0           | Time Exceeded, code 0                                                                                                                                                                        |
| No entry holds the destination              | Destination Unreachable, code 0 | Host Unreachable, code 1, inside `overlay`, Network Unreachable, code 0, elsewhere                                                                                                           |
| Inside a held prefix                        | Destination Unreachable, code 0 | Host Unreachable, code 1, under a hold that does not [count as a default](#routes-that-count-as-a-default) or inside `overlay`, Network Unreachable, code 0, elsewhere under one that counts |
| `cap.transit` off                           | Destination Unreachable, code 1 | Destination Unreachable, code 13                                                                                                                                                             |
| Larger than the next session                | Packet Too Big                  | Fragmentation Needed with DF, cut without                                                                                                                                                    |
| Options that cannot be read                 |                                 | Parameter Problem                                                                                                                                                                            |
| A Payload Length not its own                | Parameter Problem, code 0       |                                                                                                                                                                                              |
| Link-local source of a session's own packet | Destination Unreachable, code 2 | none                                                                                                                                                                                         |

An answer comes from the node's router-id of the family. With no IPv4 router-id
it comes from `192.0.0.8`, and with no IPv6 one from the answer SID, the first
`End` SID an announced prefix covers as
[path MTU](path-mtu.md#where-answers-come-from) describes, or not at all. A
Packet Too Big with no IPv6 router-id and no SID, and a Fragmentation Needed
with no IPv4 router-id, come from the packet's destination. An answer to a
packet from this host or a network behind it, a source an entry of this node's
own reaches that does not count as a default, goes into the tun instead, from
the answered packet's destination, the one source every reverse path check of
the host takes. A source only this node's own default reaches gets no answer,
but for the beyond scope answer to an IPv6 link-local source, which goes back on
the session the packet came by. [Path MTU](path-mtu.md#packets-that-do-not-fit)
gives the rate limits the answers draw on, and
[the protocol deviations](design/protocol-deviations.md#icmp-answers) say where
each departs from the RFCs.

A read off the tun that is not exactly one IP packet is dropped and counted as
invalid before the checks below. A read to a multicast destination, link scope
included, or to the limited broadcast 255.255.255.255 is dropped and counted as
multicast before its route is looked up or it is steered. The mesh routes no
multicast, and
[RFC 1812 section 5.3.5.1](https://www.rfc-editor.org/rfc/rfc1812.html#section-5.3.5.1)
says "Limited broadcasts MUST NOT be forwarded", where a covering route such as
a default would carry either to the one peer it names.

No packet the data path sends on a session carries in its IP header a source or
a destination among the addresses below, in the roles the table gives. Each
session is a link of its own, so this node holds on every session what the texts
in the last column restrict to a link, a node or a scope. Where a text lets a
router forward one of these, as RFC 1812 section 5.3.7 does with a SHOULD NOT
and a switch that defaults to the check, the refusal on a session is this node's
policy:

| Addresses                                            | Refused as                   | Basis                                                                                                                                                      |
| ---------------------------------------------------- | ---------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `::`                                                 | source, destination, segment | [RFC 4291 section 2.5.2](https://www.rfc-editor.org/rfc/rfc4291.html#section-2.5.2), never forwarded                                                       |
| `::1`                                                | source, destination, segment | [RFC 4291 section 2.5.3](https://www.rfc-editor.org/rfc/rfc4291.html#section-2.5.3), never sent outside one node                                           |
| `fe80::/10`                                          | source, destination, segment | [RFC 4291 section 2.5.6](https://www.rfc-editor.org/rfc/rfc4291.html#section-2.5.6), never forwarded to another link, each session being a link of its own |
| `ff00::/8`                                           | source, segment              | [RFC 4291 section 2.7](https://www.rfc-editor.org/rfc/rfc4291.html#section-2.7), never a source or in a routing header                                     |
| `::ffff:0:0/96`                                      | source, destination, segment | [RFC 6890 section 2.2.3](https://www.rfc-editor.org/rfc/rfc6890.html#section-2.2.3), not forwardable                                                       |
| `127.0.0.0/8`                                        | source, destination          | [RFC 1122 section 3.2.1.3](https://www.rfc-editor.org/rfc/rfc1122.html#section-3.2.1.3), never outside a host                                              |
| `169.254.0.0/16`                                     | source, destination          | [RFC 3927 section 7](https://www.rfc-editor.org/rfc/rfc3927.html#section-7), never forwarded                                                               |
| `0.0.0.0/8`, `240.0.0.0/4` but the limited broadcast | source, destination          | [RFC 1812 section 5.3.7](https://www.rfc-editor.org/rfc/rfc1812.html#section-5.3.7), not forwarded by a router that keeps the check                        |
| `224.0.0.0/4`, `255.255.255.255`                     | source                       | [RFC 1812 section 5.3.7](https://www.rfc-editor.org/rfc/rfc1812.html#section-5.3.7), not forwarded by a router that keeps the check                        |

A multicast destination is dropped because the mesh routes no multicast, as
above, which is this node's policy and not those sections, and a limited
broadcast destination because RFC 1812 section 5.3.5.1 forbids forwarding one.
The rule takes a read off the tun, plain or steered, `End`'s forward of a
segment, and the answers the node builds about a session's or a segment's
packet. A read off the tun from or to one of these addresses meets the checks at
the mesh's edge below first, in their order: a routing header or one of this
node's SIDs, a forged source, the unowned-source check, then the packet an IPv6
read carries. A read one of them drops keeps that check's counter and gets no
answer. A read to an address the tun holds meets every one of them, so where the
unowned-source check takes every destination, one from a source this node does
not own is still dropped `unowned_source`. Otherwise such a read is written back
into the tun and never steered, even where a steer claims it. For a link-local
payload that is this node's choice: the scope RFCs do not forbid carrying one
inside an outer packet, and this node starts no such detour for a packet that is
delivery on one link. Where the kernel's tun does not hold that address yet and
the host forwards IPv6, as
[`net.ipv6.conf.all.forwarding`](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/Documentation/networking/ip-sysctl.rst?id=940de590b839f71d6dc846160534bf202401b8b7)
sets, the kernel routes a read written back to it into the tun again, and the
read comes back until its hop limit runs out. A read to an address the tun holds
whose own addresses a router forwards leaves inside a steer's outer packet where
a steer claims it, as any steered read does. Any other read from an IPv6
link-local source to a destination a router forwards is counted `martian` and
answered with Destination Unreachable, code 2. Any other read from or to one of
these addresses is dropped with no answer and counted as
[`martian`](metrics.md#transit-counters), whatever its route, and skips the
unowned-source check, which the packet it carries meets all the same. Where its
source is `::` or a group,
[RFC 4443 section 2.4](https://www.rfc-editor.org/rfc/rfc4443.html#section-2.4)
(e.6) bars an answer, and where it is an IPv4 source RFC 1812 section 5.3.7
calls invalid, network 0, 127/8, a group or class E,
[RFC 1812 section 4.3.2.7](https://www.rfc-editor.org/rfc/rfc1812.html#section-4.3.2.7)
bars one. Every other such silence is this node's policy, and
[the protocol deviations](design/protocol-deviations.md#icmp-answers) list the
IPv6 ones the RFCs would answer.

The code 2 answer to a read goes into the tun from the read's destination, the
source [the protocol deviations](design/protocol-deviations.md#icmp-answers)
give every answer to a read. The answer to a session's packet comes from the
IPv6 router-id, else a SID, and goes back as
[transit answers](design/protocol-deviations.md#transit-answers) say. Either
draws on the source's bucket and the node's cap. Either is withheld, the packet
still counted, where the source is `fe80::`, the Subnet-Router anycast address
RFC 4443 section 2.4 (e.6) has no error answer, where the packet is an ICMPv6
error or a Redirect, (e.1) and (e.2), where the search for one stops unfinished,
whatever header follows, as
[the protocol deviations](design/protocol-deviations.md#icmp-answers) say, where
the bucket or the cap is empty, (f), and for a session's packet where the node
has neither an IPv6 router-id nor a SID. A read to the unspecified address `::`
draws no answer of any kind into the tun, since such an answer would come from
`::`.
[RFC 4443 section 3.1](https://www.rfc-editor.org/rfc/rfc4443.html#section-3.1)
sets code 2 where "the packet cannot be delivered to the destination without
leaving the scope of the source address". For a host's packet that happens at
this node. An inner packet an `End.DT46` of this node unwrapped draws none, for
the reason the row on RFC 4443 section 3.1 code 2 of
[the protocol deviations](design/protocol-deviations.md) gives. `End` drops a
next segment that is a group or one of these addresses before it looks its route
up, counted `martian`, with no answer, as
[segment routing](segment-routing.md#local-segments) says.
[`cap.segment`](configuration-reference.md#capsegment), the paths of
[`cap.exit`](configuration-reference.md#capexit) and `ranet3 exit use --sids`
refuse one of these addresses as a segment, a tunnel source or a local SID.
Outside the rule: a packet carried inside another, judged by the outer packet's
addresses at the read and going on inside it where the unowned-source check
passes its own source, as below, Babel's own packets on a session, the code 2
answer on the session a packet came by, answers into the tun, and the entries of
a segment list `End` has not reached yet.

A read off the tun is also checked at the mesh's edge before it enters, since a
node that forwards for others can put a packet into the tun with a source or a
header of their choosing. The decision drops a read from a source the table
routes to another node or holds unreachable, through a route that does not count
as a default, or from an overlay source this node does not own (`forged`), one
carrying an IPv6 routing header the mesh refuses (`routing_header`), one to this
node's own SIDs (`sid`), or one from a source this node does not own
(`unowned_source`) bound toward an exit's default, or under
[mode 3](#mode-3-on-linux) toward a destination outside `overlay` that no entry
holds, and on every platform but Linux as
[the platforms](antispoof.md#platforms) say. Every IPv6 read whose walk ends at
an inner IPv4 or IPv6 packet has that packet checked one level deep, whatever
its destination, since the mesh cannot tell another node's SID from any other
address, as [the limits](design/limits.md#transit) say. An inner packet that is
itself encapsulated is dropped (`nested`). A read the table answers as this
node's own whose destination the tun holds, an address `cap.table` assigns, goes
back into the tun and is counted `delivered`, for the host's kernel to take as
arriving for that address, as macOS takes it
([IPv4](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/netinet/ip_input.c#L1357),
[IPv6](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/netinet6/ip6_input.c#L625)).
It goes back as read, but for the checksum of an IPv6 UDP or TCP read that does
not verify, which the mesh completes, since macOS leaves it to
[its loopback interface's offload](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/netinet6/ip6_output.c#L4303).
Linux never routes such a packet into the tun, since its
[local table](https://man7.org/linux/man-pages/man8/ip-rule.8.html) delivers it
first. Any other read the table answers as this node's own, which the mesh could
only hand back to the host, is dropped (`looped`) and answered from its
destination into the tun within the
[rate limits](path-mtu.md#packets-that-do-not-fit), over IPv6 with Destination
Unreachable, code 3, and over IPv4 with Host Unreachable, code 1, or Network
Unreachable, code 0, where an entry of this node's own that counts as a default
answers a destination outside `overlay`. One to the base address of a prefix of
this node's own wider than a host, or over IPv4 to its directed broadcast, is
not answered, but in a /31 or a /127, whose 2 addresses are hosts. None of the
edge's other drops is answered, as [the antispoof filter](antispoof.md) and
[segment routing](segment-routing.md#at-the-border-of-the-mesh) describe for the
mesh's edge.

A read off the tun that passes those checks and that no steering policy takes,
whose destination no entry holds or that lies inside a held prefix, is answered
as the table above gives for that destination. The answer goes back into the tun
from the packet's destination, whatever the packet's source, since the tun is
the one link the packet came by: on Linux an uplink address the mesh routes
nothing to is answered too, unless the check above drops the read as
`unowned_source`, and on every other platform that check drops it, unanswered.
It draws on the same rate limits. In [mode 3](#mode-3-on-linux), a read that no
steering policy takes, whose destination lies outside `overlay` and that the
table answers through an entry that counts as a default or through none, is
steered along the chosen path instead. While the tun refuses a default, such a
read is counted `exit_declined` and answered as prohibited, with ICMPv6 type 1
code 1 or ICMP type 3 code 13. It refuses one while a choice is
[held](#a-choice-that-is-held), and on a node with `cap.table` while
[a start, a stop or a change of exit](#how-a-change-goes-in) is not in yet,
under direct egress and without `cap.exit` only
[where an exit can have led traffic into the tun](#a-node-without-capexit). A
steered packet goes by its first segment, and one whose first segment has no
route, or, along a chosen path, has no route of its own as
[mode 3](#mode-3-on-linux) gives, is counted and answered as one whose
destination no entry holds, from its destination into the tun.

`ranet3 status` counts each outcome on its `Transit` line, and
`ranet3_transit_packets_total` exports the same counts, as
[metrics](metrics.md#transit-counters) lists. Each drop they count also records
the event `netstack.transit.dropped` with its reason, at most once every 30
seconds, except the reads [debugging](development/debug.md#events) lists in its
paragraph on `netstack.transit.dropped`, which only the counters count. A trace,
`ranet3 debug trace`, shows the packets the decision takes as it takes them,
each with what it met and why, and `ranet3 debug route` the checks one packet
would meet, as [debugging](development/debug.md) describes.

## The route reconciler

Writing a `cap.table` block turns the reconciler on. It mirrors the mesh's
selected routes and its holds into a kernel table. Each prefix this node
originates is a hold there inside `overlay`, and outside it a throw on Linux and
nothing on macOS, but for one that
[counts as a default](#routes-that-count-as-a-default), which gets nothing. On
macOS a route at one address the utun holds, whoever put the address there, gets
no route out of the utun, from any source, a hold whether this node originates
the address or the mesh holds it back and a route the mesh learned alike, and so
does a half or a piece of a wider route the reconciler cuts at such an address,
since XNU rewrites a host route out of the utun at it, onto `lo0` over
[IPv6](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/netinet6/nd6.c#L2969-L3002)
and as a local route over
[IPv4](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/netinet/in_rmx.c#L160-L172).
The host routes an IPv6 address on the utun as its own, out of the utun into the
mesh, which sends the packet on by its own table, by the route XNU adds for
[every IPv6 address](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/netinet6/in6.c#L3000-L3003),
and so it does an IPv4 address the reconciler assigns, whose far end it sets to
the address itself, by the route XNU adds to the
[far end](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/netinet/in.c#L1790-L1803).
An IPv4 address another program put on the utun with another far end or none has
no route of XNU's at it, and the reconciler, which leaves another writer's
address on the utun, declines a route there all the same. An overlay prefix
equal to any address the utun holds, a `/32` or a `/128`, still gets its hold on
`lo0`, unless a carve-out equals it. A hold of the mesh's with no source at such
an overlay prefix goes there too, this node's own prefix among them, even where
a carve-out equals the overlay prefix. An address `cap.table` assigns gets no
route of its own there unless this node originates it too, since the host's
kernel holds it as one of its own already, though an overlay prefix equal to it
still gets its hold, unless a carve-out equals it, where on Linux it gets the
carve-out's throw, and nothing where the mesh's table holds that prefix itself
for every source but as an address only `cap.table` assigns, as the table below
gives. On Linux a hold or a throw names no device, though an IPv6 one reads back
as `dev lo`, and every other route leaves through the tun. On macOS every route
it installs is on the utun, but the hold of each overlay prefix and the kill
switch's rejects, which are on `lo0`. The reconciler also assigns the tun's
addresses. On Linux it also installs the [policy rules](#policy-rules-on-linux)
it derives.

### What it installs

| Property    | Value                                                                                                                                                                                                                                                                                                                  |
| ----------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Table       | `cap.table.id`, 200 by default                                                                                                                                                                                                                                                                                         |
| Protocol    | `cap.table.proto`, 155 by default                                                                                                                                                                                                                                                                                      |
| Metric      | the kernel's default, 0 for IPv4 and 1024 for IPv6, on Linux                                                                                                                                                                                                                                                           |
| Hold        | an `unreachable` route at metric 4294967295, with no device, read back over IPv6 as `dev lo`, on Linux, and on macOS a reject route scoped to the utun, or its pieces around the live routes inside it, as [holds around live routes](#holds-around-live-routes-on-macos) gives, an overlay prefix's unscoped on `lo0` |
| Throw       | a `throw` route at metric 4294967295, with no device, read back over IPv6 as `dev lo`, on Linux only                                                                                                                                                                                                                   |
| IPv6 source | on Linux nondefault sourced entries use only the explicit keyed path below, while default-counting entries retain their source, beside [the route for a send with no source](#a-send-with-no-source-in-mode-2) in mode 2. On macOS scoped to the utun, but for a default mode 2 installs with none                     |
| IPv4 source | none written, so the kernel picks the tun's own IPv4 address, or another link's where the tun has none                                                                                                                                                                                                                 |

Each entry of the mesh's table becomes:

| Entry in the mesh's table                                                                                     | In the kernel table                                                                                                                                                                                                                                                                                                                                                                       |
| ------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A learned route                                                                                               | a route out of the tun, but on macOS nothing at one address the utun holds                                                                                                                                                                                                                                                                                                                |
| A learned route that [counts as a default](#routes-that-count-as-a-default)                                   | out of the tun once a session has been live, and never on an exit, in [mode 3](#mode-3-on-linux) or while a choice is [held](#a-choice-that-is-held). On macOS under `cap.exit`, in a family the tun holds an overlay address of, one holding its family's zero address goes in as the members of [the zero-free cover](#the-zero-free-cover-on-macos) it contains, on the same condition |
| A hold that does not count                                                                                    | a hold, but on macOS nothing at one address the utun holds unless the hold has no source and a prefix of `overlay` equals the address, where it goes on `lo0`                                                                                                                                                                                                                             |
| A hold that counts, or this node's own prefix that counts                                                     | nothing                                                                                                                                                                                                                                                                                                                                                                                   |
| This node's own prefix outside `overlay`                                                                      | on Linux a throw, for one that counts as no default, that the mesh can carry and that carries no IPv4 source, and nothing on macOS                                                                                                                                                                                                                                                        |
| This node's own prefix inside the overlay                                                                     | a hold, but on macOS nothing at one address the utun holds unless the hold has no source and a prefix of `overlay` equals the address, where it goes on `lo0`                                                                                                                                                                                                                             |
| An address only `cap.table` assigns                                                                           | nothing                                                                                                                                                                                                                                                                                                                                                                                   |
| Each prefix of `overlay`                                                                                      | a hold for each but one a carve-out equals, on macOS on `lo0` in every mode, as [the kill switch on macOS](#the-kill-switch-on-macos) gives                                                                                                                                                                                                                                               |
| Each [carve-out](antispoof.md#carve-outs), where a link's network or point-to-point far end meets the overlay | in place of an overlay prefix's hold of the same prefix, on Linux a throw at metric 4294967295, and nothing where the mesh's table holds that prefix itself for every source but as an address only `cap.table` assigns, and on macOS nothing                                                                                                                                             |

A throw ends the table's lookup, and the rules after the one that looked it up
decide, as row L10 of [where a lookup ends](#where-a-lookup-ends-on-linux)
gives. A hold of an overlay prefix refuses an unmarked lookup bound to no device
for an overlay destination that neither a route of the mesh nor a carve-out's
throw holds, row L4, rather than letting it follow another route, such as an
exit's default, or leave by main. A route for a longer prefix inside the overlay
still wins by its length. A route of the mesh wider than an overlay prefix
carries a peer's packet for an address inside that prefix, since the forwarding
decision keeps no hold of an overlay prefix, while the host's own packet for the
same address ends as rows L2, L4 and B1 to B4 give, by its mark and the device
its lookup is bound to.

A node is an exit when its `cap.route` announces, or its `cap.egress`
advertises, a prefix that counts, or its `cap.segment` holds an egress segment.
An exit installs no learned route that counts, whatever the sessions, since with
another exit's default in its table its own traffic from its own prefixes would
end at row L11 of [where a lookup ends](#where-a-lookup-ends-on-linux), into the
tun and out through that exit. The two defaults of a path it takes itself stand
beside [rules of their own](#an-exits-own-connections-on-linux).

#### A send with no source in mode 2

A learned default from a source prefix, `::/0 from S`, answers a lookup only
from a source inside S. A send whose socket binds no address is looked up before
it has a source,
[from the unspecified address](https://github.com/torvalds/linux/blob/c03c1a14507dfaf8b856c2608f9ac216021fc222/net/ipv6/ip6_output.c#L1156-L1188),
so that default alone answers it only where S
[holds that address](#a-source-holding-the-unspecified-address). In
[mode 2](#choosing-the-exit) the reconciler writes one more route on Linux,
`::/0 from ::/128` out of the tun, with an address of the tun's inside S as the
[preferred source](https://github.com/torvalds/linux/blob/c03c1a14507dfaf8b856c2608f9ac216021fc222/include/net/ip6_route.h#L145-L169)
the send then takes:

- It stands beside a learned `::/0` the reconciler installs from a source prefix
  holding an address `cap.table` assigns and the tun holds, and goes with the
  last of them. A split default from S, such as `::/1` and `8000::/1`, gets
  none.
- The address is the first such one in the order `cap.table` keeps them, the
  file's sorted and then the announced prefixes. An address a pass assigns waits
  for the pass its notification [wakes](#when-a-pass-runs), since Linux
  [refuses](https://github.com/torvalds/linux/blob/c03c1a14507dfaf8b856c2608f9ac216021fc222/net/ipv6/route.c#L3936-L3942)
  a preferred source that is still tentative. The pass that restores the old
  addresses after a refused [sourced](#sourced-routing-on-linux) reload leaves
  it to that pass too.
- A pass that finds the route with another address, or with none after the one
  it named
  [left the tun](https://github.com/torvalds/linux/blob/c03c1a14507dfaf8b856c2608f9ac216021fc222/net/ipv6/route.c#L4747-L4772),
  replaces it in place ahead of its deletes. A replace that fails fails the
  pass, and the next pass works its writes out again.
  [Sharing a host](coexistence.md#routes-on-linux) gives the one window a
  replace has.

The mesh decides a packet it reads off the tun by the packet's own source, as
[source-specific routing](design/limits.md#source-specific-routing) gives,
whatever route of the kernel's brought it there.

macOS's table keys no route by its source. There mode 2 installs a default from
a source prefix holding an address `cap.table` assigns, while the utun holds
that address, with no source, as
[the zero-free cover](#the-zero-free-cover-on-macos) gives, so a packet this
host forwards from outside that prefix enters the utun by it too, and the mesh
decides it by its source. A send whose socket binds no address can take any
address of the utun, as
[macOS selects its source](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/netinet6/in6_src.c).
From one outside the prefix that no other default of the mesh's takes, the mesh
answers the packet as one it has no route for, ICMPv6 type 1 code 0, and hands
it to no peer, and [the kill switch's state](#the-kill-switchs-state) notes that
the utun holds such an address.

#### A source holding the unspecified address

A learned route whose source prefix holds the unspecified address, such as
`::/0 from ::/2`, answers the first lookup of a send with no source itself,
whatever source the send then takes. On Linux, at `::/0` and in every mode, the
reconciler installs such a route only while the tun holds an IPv6 address other
than a link-local one and the prefix holds each of those, whoever assigned them.
On macOS it asks the same at every destination. Otherwise it leaves the route
out and logs
`kernel is not installing a route whose source holds the unspecified address but not every IPv6 address of the tun`,
once while it stays out. At `::/0` a learned route from `::/128` is always left
out. The mesh's own table holds the route throughout, and the next pass after
the address outside the prefix is gone installs it.

Where [the route from `::/128`](#a-send-with-no-source-in-mode-2) stands beside
such a `::/0`, as it can in mode 2 on Linux, it has the longer source and
answers that first lookup in the other's place.

While a `::/0` is left out, a lookup from inside its prefix, such as a send
bound to the tun's address there or a packet forwarded from there, walks the
same [rules](#where-a-lookup-ends-on-linux) without it. Where no other route of
the mesh's answers it goes on to main, or under `fallback = "none"` to 5450.

At another destination that counts as a default, such as `2000::/3 from ::/2`,
Linux keeps the route whatever the tun holds, and no change of the tun's
addresses writes there, since a route with a source deleted at such a
destination can leave
[another beside it unmet](https://github.com/torvalds/linux/blob/c03c1a14507dfaf8b856c2608f9ac216021fc222/net/ipv6/ip6_fib.c#L1612-L1706).
The first lookup of a send with no source ends at that route, in the tun, and
Linux can give the send an address of the tun outside the prefix. The mesh
answers such a packet as one it has no route for, ICMPv6 type 1 code 0, and
hands it to no peer, and [the kill switch's state](#the-kill-switchs-state) does
not count the route.
[The protocol deviations](design/protocol-deviations.md#source-specific-routes-in-the-kernel)
list the departure.

A pass with such a route reads the tun's addresses in mode off with nothing to
assign as well. A reading that fails there keeps the last one, fails no pass and
is logged as
`kernel could not list the tun's addresses, so it keeps what the last listing found`
once until one answers.

### Choosing the exit

A node with a [`cap.exit`](configuration-reference.md#capexit) block chooses
while it runs where its host's traffic that only a default would carry leaves.
The block's `paths` names paths, each a list of SIDs in the order the packets
visit them with an exit's egress segment last. Its `default` names the choice in
force until a command makes another, a path or `auto`.

| Command                              | Where that traffic leaves                                                |
| ------------------------------------ | ------------------------------------------------------------------------ |
| `ranet3 exit use <path>`             | through the path of that name, which is mode 3                           |
| `ranet3 exit use --sids <SID>,<SID>` | through those segments, in mode 3 too, whether or not `paths` holds them |
| `ranet3 exit use auto`               | by the default route the mesh selects, which is mode 2, but on no exit   |
| `ranet3 exit use default`            | where `default` says, since this removes the saved choice                |
| `ranet3 exit clear`                  | by the host's own uplink, which is direct egress                         |

Direct egress has the rules and routes of a node without the block, called mode
off, the learned routes that
[count as a default](#routes-that-count-as-a-default) among them. So what the
host sends from one of its overlay addresses can leave by the exit the mesh
selects, while the rest of its internet traffic leaves by its uplink. Both
`ranet3 status` and `ranet3 exit list` name that exit in each family the node
has an overlay address of, or say that the mesh selects none. A node that is an
exit itself [takes none the mesh selects](exit-nodes.md#an-exits-own-traffic),
so there all of it leaves by the uplink. Direct egress has no kill switch,
whatever `fallback` says. A block with no `default` and no saved choice is
direct egress as well. The daemon then logs at each start and each reload that
no exit is chosen and that `fallback` holds nothing until one is. Under a
written `fallback = "uplink"` it leaves `fallback` out of that line. A saved
`ranet3 exit clear` outranks a `default` in the file, and each start and each
reload of such a file logs that. On a Linux host that forwards for devices
numbered from one of its own prefixes, their traffic is routed as that of its
overlay addresses. A block that writes `fallback = "none"` and no `default` is
[refused](configuration-reference.md#capexit), whether or not a choice is saved.
On a block with no `default`, `ranet3 exit use default` is refused. Where these
pages describe a node under `cap.exit`, they mean one in mode 2 or mode 3, or
one that holds a choice. Under `fallback = "none"` they mean such a node whose
block writes `"none"` or no `fallback`, which asks for
[the kill switch](#the-kill-switchs-state).

The daemon saves the choice in the file `exit` of
[its state directory](service.md#the-state-directory). It lasts through restarts
and reboots and outranks `default`, so a reload that writes another `default`
changes the exit only where no choice is saved. A reload to a file without
`cap.exit` removes it. One that makes the node an exit and writes the block an
exit takes keeps it, so a saved path then carries
[the exit's own connections](exit-nodes.md#an-exits-own-connections-over-a-path)
and a saved `auto` is [held](#a-choice-that-is-held). A start without the block
removes it once a pass of the reconciler has gone through with no error, or at
once with no `cap.table`, also on a node that is down. A file that brings
`cap.exit` back without `default` then gives direct egress. A start that is
refused, or whose passes fail, leaves it for the next start, and so does a node
with `cap.table` that stays down or whose reconciler stays disabled. An applied
reload in between removes it as well. One that brings `cap.exit` back removes it
ahead of its first table, even where a later step then refuses that reload, but
leaves it where a check of the file or of its trust document refuses it before.

A path's name is 1 to 64 letters, digits, `.`, `_` and `-`, starts with a letter
or a digit, and is not `auto`, `default`, `direct` or `none`.

#### How a change goes in

A change of exit interrupts the host's traffic. From before the reconciler gets
the change, the tun refuses what only a default would carry, until the daemon
has read that one pass put in the change's routes and rules and, where the
change asks for [the kill switch](#the-kill-switchs-state), found the whole
switch standing as written. That takes a moment, up to 250 milliseconds more
right after a change in the mesh or a write of another program
[that starts a pass](#when-a-pass-runs), and as long as the passes fail. So the
traffic leaves neither by an exit that is no longer asked for nor by one that
did not go in, and by a new exit only behind its kill switch. An exit under
`fallback = "uplink"` asks for no switch and waits for none.

A reload makes the interruption longer where it also changes
[what the antispoof filter holds](antispoof.md#reloads): `overlay`,
`cap.antispoof`, a prefix inside the overlay or a single address in `cap.route`,
or an address `cap.table` assigns. The tun then takes the new exit only once the
filter has read back, which
[can take up to 5 seconds](reloading.md#how-long-it-takes), although the pass is
over. To avoid this wait, use 2 reloads. The first changes the exit alone, with
any peer the new exit needs added. The second changes the rest, once
`ranet3 exit list` gives the new exit as `in force`, or for direct egress names
nothing it waits for. An address of `cap.table.addresses` that is also the outer
source of a path changes both at once, so there the wait stays. It stays as well
where another `overlay` gives a path without `cap.segment.source` another outer
source.

These changes interrupt the traffic of a chosen exit:

- another exit, by `default` or a saved choice, or none
- the segments of the chosen path or their order
- `fallback`, `lan`, `inbound` or `forward` of `cap.exit`
- under a path or a list, its outer source: `cap.segment.source`, or without it
  the first IPv6 address of `cap.table.addresses` inside `overlay`

Any other reload interrupts nothing, unless it hands the reconciler a new table,
is refused, and the previous table `could not be restored` or the
[way back](reloading.md#prepublication-failures) after a later step of the
reload fails. Neither does asking for the exit in force in another form, as with
`--sids` and the segments of the chosen path, or with a path that lists those of
the list in force. The daemon saves the choice in its new form, and
`ranet3 exit list` and `ranet3 status` show that one. A node under direct egress
or [without `cap.exit`](#a-node-without-capexit) that never had an exit is not
interrupted by such a refused reload either.

With an exit chosen or held, a start of the daemon, `ranet3 up` and
`ranet3 enable reconciler` interrupt the traffic in the same way, until the
first pass has put in what the node asks for. A second change before the first
is in makes the interruption longer.

An old exit carries on in one case: the daemon has read that it is in, and the
change is to direct egress. That is `ranet3 exit clear`, a file without
`default` where no choice is saved, a file without `cap.exit`, or
[a choice that is held](#a-choice-that-is-held) under `fallback = "uplink"`. The
tun then steers to the old exit until the change is in. The next change,
`ranet3 down`, `ranet3 disable reconciler` or a stop of the daemon ends that
too, but not a change between direct egress and a file without `cap.exit`, which
ask for the same. A reload that also lowers `link.mtu` below what the old path
needs refuses the traffic at once.

A reload that makes the node an exit, or no exit any more, while its path stays
puts other rules in place of those that stand, and a connection opened in that
moment can leave by the uplink.

Direct egress and a file without `cap.exit` have no exit in the tun. On a change
from either the host's own uplink carries, in each family, until a pass puts in
the new exit's default or its kill switch. The family's traffic is then refused
until the tun steers to the new exit. On both the mesh's own default carries
what the host sends from an overlay address, but on a node that is an exit
itself, and a change to an exit interrupts that too. A change from one of the
two to the other interrupts nothing. Once a change to either is in, an open
connection from an overlay address goes on by the exit the mesh selects.

1. The tun refuses the traffic, but for the old exit in that one case. Where the
   new path has more segments than the old one, it also takes the smaller MTU
   the new one needs.
2. The daemon saves the choice.
3. A pass of the reconciler writes the routes, the rules and the kill switch of
   the new exit, and reads the switch back.
4. On a change to direct egress or to a file without `cap.exit`, the daemon
   waits for the link's queue discipline to run empty and reads out the tun's
   queues. So no packet that waited there for the old exit leaves by the mesh's
   own default. It does the same behind a start on either that finds the tun
   there, or the rules of an exit that a crash left, since it cannot tell what
   they led there. A node that had no exit, on a tun the daemon makes, waits for
   nothing here.
5. The tun steers to the new exit. Where that one has fewer segments, the tun
   then takes the larger MTU.

While passes keep failing the tun keeps refusing. That ends once the cause is
gone and a pass puts the change in. After a reload without `cap.exit` it ends
once a pass has [taken the exit out](#a-node-without-capexit). Until then
`ranet3 status` and the log name the cause, and a pass that failed has a line of
its own there. The daemon logs what any other change waits for, once for each
cause. Under direct egress and on a file without `cap.exit` a start whose rules
go in over several passes logs nothing of that while they succeed, and a route
left out since another program holds its key has
[its own line](coexistence.md#routes-on-linux). In mode 3 the `state` of
`kernel.exit_path` is then `waiting`, with that cause in `verdict` where the
path is the one asked for. A change waits:

- while another program's route holds a key the new exit needs: that of a route
  that [counts as a default](#routes-that-count-as-a-default), or on macOS that
  of a [member of the cover](#the-zero-free-cover-on-macos) or of a route of the
  mesh at a key of the [kill switch](#the-kill-switch-on-macos). The reconciler
  retries with the backoff of a failed pass until that route goes. Any other
  route of the mesh that a pass leaves out since another program holds its key,
  as [sharing a host](coexistence.md#routes-on-linux) gives, holds no change
  back. A reload or an `exit use` that
  [waits for the kill switch](#the-kill-switch-on-macos) has a backoff of its
  own
- while a pass cannot list the addresses of the tun, or on macOS the host's own
  routes
- on macOS, while a route of the mesh stays at a key of the kill switch, since
  one that replaces it is not in yet
- on macOS, while a pass leaves out a route of the mesh for want of an address
  that `cap.table` asks for and the tun does not hold. The tun then refuses what
  the host sends to the internet in both families, for as long as macOS refuses
  that address
- on macOS, while a route of the mesh with a source prefix in which neither the
  tun nor `cap.table` has an address has displaced a piece of the cover or of a
  route the new exit needs, and no other route of the daemon holds that piece.
  The tun then refuses the same traffic, for as long as that lasts
- while the kill switch cannot be written or does not read back as written.
  `kernel.exit.fallback` then gives the switch as `not holding` with the reason
- after an answer that the state before a refused reload
  [`could not be restored`](#sourced-routing-on-linux), until a pass finds
  nothing of that reload left
- on a change to direct egress or to a file without `cap.exit`, while the tun or
  the queue discipline of its link still holds what the host sent for the old
  exit. That takes only a moment in most cases. Behind a shaper on the tun that
  an upload keeps full it takes until the upload pauses, since the queue
  discipline does not run empty before. Traffic within the mesh goes on
  meanwhile. What goes to the internet from an overlay address leaves by the old
  exit where that carries on, and is refused otherwise. The daemon logs the wait
  after a second, and `ranet3 status` then gives the same reason. Pausing the
  upload or taking the shaper off the tun ends it
- on such a change, while the kernel does not say how much the queue discipline
  holds, or the daemon cannot wait for a packet that a core is just moving. The
  log names the error as `waiting`, and `ranet3 status` gives it too. Where that
  lasts, as on a kernel without `CONFIG_NET_SCHED`, stop the daemon and start it
  again. That ends it once the stop has taken the rules of the exit out and the
  start makes a new tun. Delete a tun that was there before the daemon in
  between. An error reading the queue length of the tun is named the same way,
  and that wait ends without a restart, once each of its queues was found empty
- after a refused reload whose table stays in force, since a step behind the
  table failed and the [way back](reloading.md#prepublication-failures) did too.
  No pass can put the change in then. The log and `ranet3 status` name the
  refused reload. The next reload hands the table of the change over again, even
  if the file is unchanged, and a command that changes the exit hands over its
  own

The wait for the queues has these limits:

- a packet already routed and still upstream of the queues that can be observed
  at the change (a preempted or sleeping sender, a datagram held open with
  `MSG_MORE` or `UDP_CORK`, NFQUEUE or an equal delayed handoff) may follow the
  new choice of the mesh
- so may a packet the queue discipline holds and does not count, since each
  queue discipline keeps its own count
- on macOS, so may a packet that the interface of the tun holds back while the
  queue is full, since the kernel gives no count of those

On Linux the daemon also waits for a packet that a core is just moving into a
queue or out of one. Where the kernel refuses the direct way to wait, as on a
host booted with `nohz_full`, the daemon makes and closes a tun instead, once
before the count and once after it. That tun is called `ranet3-wait0`, or takes
the next free number, and never comes up. A program that watches the host's
links sees it for a moment.

A lookup that another program [takes](coexistence.md#another-programs-rules)
fails each pass as well, and holds back no change the reconciler has taken. With
[`cap.table.sourced`](#sourced-routing-on-linux) the reconciler refuses each
reload that hands it a table while a lookup is taken.

Once an exit is in, another program that removes its kill switch does not
interrupt it. The next pass writes the switch again, and the tun steers to the
exit meanwhile. If that pass cannot write it, the daemon no longer takes the
exit as in, and a change to direct egress refuses the traffic. The exit carries
on, and `ranet3 status` and `ranet3 exit list` then say that its kill switch is
not confirmed, and why. Of an exit in use under `fallback = "uplink"`, both say
that it has no kill switch.

If the device refuses the larger MTU, the new exit stays in force on the smaller
one, and the daemon asks the device again after each pass. While the node is
down or `ranet3 disable reconciler` has stopped the reconciler, no pass applies
the change. The daemon saves the choice all the same. The tun refuses from the
command that stopped the reconciler on, and again from each change on, until the
reconciler has taken out all it wrote in a pass without an error, and then
follows the exit asked for. The routes, rules and kill switch go in when the
reconciler runs again.

[The control socket](control-socket.md#changing-the-exit) says how long the
command waits, what it answers and what it refuses.

#### A node without `cap.exit`

On a node with `cap.table` and without `cap.exit`, the mesh's own default
carries what the host sends to the internet from an overlay address. So it does
[under direct egress](#choosing-the-exit), and what this section says holds
there as well, but for the one difference it names. The tun refuses none of that
traffic behind a start, `ranet3 up`, `ranet3 down`, `ranet3 enable reconciler`
or `ranet3 disable reconciler`, before the first pass and while passes fail. The
routes, rules and addresses that bring it to the tun are still withdrawn by
`ranet3 down` and `ranet3 disable reconciler`. A route that fails costs what
goes by that route.

It is otherwise where an exit can have led the host's traffic into the tun,
which the mesh's own default would then send to an exit nobody chose. The daemon
takes that to be so:

- after a reload that removed `cap.exit`, a change to direct egress, or a reload
  that asked for an exit and was refused once it had begun to hand the
  reconciler its table
- at a start that finds, under the `proto` of `cap.table`, the rules of an exit
  that a crash left, or that cannot read the rules
- at a start on a tun that was there before it, such as one another program made

There the tun refuses that traffic, or steers it to the old exit where that
[carries on](#how-a-change-goes-in), until a pass has put in every rule the node
asks for and taken out every other of its `proto`, or a stop has withdrawn
everything, and the tun holds nothing any more of what the host sent before. A
reload that is refused in the meantime does not end the refusal. Beside a
[kill switch](#the-kill-switchs-owner-on-linux) this daemon does not manage, its
rules at 5445 and 5450 stay, and 5405 and 5435 with them, and hold nothing up.
On Linux a route that fails does not hold that up either, on a file without
`cap.exit`. Under direct egress it does, so that a change there which failed
keeps its protection, and on macOS, where routes and not rules lead to an exit,
it does on both. No restart is needed: behind a pass that failed the next ones
come after 1, 2, 4, 8 and 16 seconds and then every `cap.table.reconcile`, 30
seconds where the file does not set it. No wait is longer than that interval,
and a change in the mesh, the network or the kernel's routes ends one early. So
the refusal lasts until the first pass that puts in all its rules, under direct
egress and on macOS its routes as well, with nothing left of a refused reload,
and `ranet3 status` names what the last one failed at. A pass under
`cap.table.sourced` that fails ahead of its rules is no such pass. There is one
exception: where a refused reload could not put the table before it back, no
pass ends the refusal. The next reload hands the table over again, even if the
file is unchanged, and `ranet3 status` names the refused one until then.

#### A choice that is held

The daemon never replaces a saved choice by another exit. It holds one it cannot
follow: a path `paths` no longer names, a list that the file's other keys no
longer allow, `auto` on a node that has become an exit, or a file `exit` it
cannot read. The node then takes no exit, and the kill switch stands as it does
in mode 2 and mode 3. So the host's internet traffic is refused, or with
`fallback = "uplink"` leaves by the uplink, until a command chooses again or a
reload allows the choice. With `"uplink"` that holds for what it sends from an
overlay address too, so the answer to a connection that reached such an address
through an exit does not go back by one. The daemon reads the file `exit` at its
start alone. So a hold for a file it cannot read ends with a command, with a
reload to a file without `cap.exit`, or with a restart once the file can be
read, and no other reload ends it. Where `exit` is a directory, a symbolic link
or anything else but a regular file, the daemon does not touch it, so remove it
by hand first. Both `ranet3 exit list` and `ranet3 status` name the choice, why
it is held and, once a pass has gone through, where the host's internet traffic
goes. The daemon logs `exit choice held` with the `reason` at each start and
each reload.

#### The exit under `cap.table.sourced`

A node with [`cap.table.sourced`](#sourced-routing-on-linux) refuses `exit use`
and `exit clear`. It changes its exit with another `default` and a reload. A
choice saved before the key was written still outranks `default`, held or not.
Two reloads end it: one of the file without the `cap.exit` block, which removes
the choice, and one with the block written again and the `default` to take.
Between them the node is one [without `cap.exit`](#a-node-without-capexit), and
with no kill switch its host's internet traffic leaves by the uplink.

### Sourced routing on Linux

With `cap.table.sourced`, the Linux reconciler protects each named IPv6
destination D for host output and for forwarded packets from up non-tun
ingresses, including an unnumbered ingress carrying a source this node
announces. Its marked transport keeps its separate lookup. For each supported
source network it chooses an eligible peer in the configured sourced table
(`cap.table.sourced.id`), or holds the packet against the uplink. A non-throw
route in main at least as specific as D wins first for host output, regardless
of origin. For forwarded traffic, a main route must also be installed for the
matching destination and source before its 5401 lookup is armed. Its rule covers
only that installed prefix, so a cached exception under a shorter route alone
cannot arm a new 5401 rule. The IPv6 forward filter refuses a protected sourced
pair leaving through any non-tun, non-loopback interface even if a cached
exception survives withdrawal of its installed main route, unless the packet
leaves straight to its own destination. Connected `kernel` routes and on-link
routes installed by router advertisements still count for host output when
present. Router-advertisement routes naming a router select gatewayed delivery,
which the filter refuses for protected packets. A throw continues to the sourced
policy. Where status names a route of main, it gives the winning prefix and
numeric protocol from the listing, including a more specific route within D. A
held child remains held even when another part of its source and destination
pair has a peer.

The keyed mirror preserves each original destination prefix and selects the
longest destination before the longest source, as RFC 9079 requires. Wildcard
sources become two fixed nonzero source roots. Other source prefixes stay whole.
This avoids Linux's plain-sibling miss without deriving expansion from link
state or foreign routes. Replacements withdraw or guard each pair lookup, anchor
each old sourced destination, remove all source siblings, then remove the
anchors before installing and checking the replacement. An entry in the sourced
table is the daemon's only where the mirror could have written exactly that
entry, at a nondefault destination meeting one the key names, or one an earlier
key named until its entries are retired. Startup and reload refuse any other
route there, and no withdrawal deletes it.

The ordinary mesh table omits nondefault IPv6 entries with a source longer than
`::/0`, key on or off. Outside protection left from an earlier pass, unsupported
forwarded sources and tun ingress with mark 0 at 5399 keep ordinary Form N route
selection without a copied D/S route. The filter checks a packet arriving on the
tun only for a protected pair, a reply from D to a supported source among them,
so unprotected tun ingress keeps its ordinary outcome. Default-counting entries
keep their existing admission policy, which at `::/0`
[leaves one out](#a-source-holding-the-unspecified-address) whose source holds
the unspecified address but not every address of the tun.

An explicit source `::/0` and an absent source share the kernel's wildcard
source selector. The ordinary table and the mirror each select at most one
eligible wildcard per destination. If both qualify, `::/0` wins, so an unsourced
peer cannot bypass its hold. The mirror then expands the wildcard into two `/1`
roots. At either root an entry for the same destination with that `/1` as its
original source wins.

Before adding the lookups of main at 5401 the reconciler installs the refusals
at 5404 and reads the IPv6 filter back as written. With the refusals in, it
takes out its lookup of main for a wider destination that the key does not name,
which would find routes of main that the key refuses. So a reload to a narrower
key refuses the rest of the wider one until the pass retires its rules, or for
as long as the passes fail. If it cannot list main's routes for D there or when
retiring old rules, it tries to remove the forwarded lookups at 5401 and reports
the error. To add a peer lookup at 5403 it needs the down set gone, the IPv6
rule at 5410 in place and the tun up. It checks for foreign occupants, reads
back the jump at 5399 to 5410 for tun ingress with mark 0, then checks the whole
mirror. It admits a pair only where a nondefault peer route overlaps D and takes
all or part of the supported source.

The read-back answer distinguishes `tunnel`, `main`, `refused`, `pending` and
`unknown`. With the filter `held`, protection means a refusal at 5404 or a guard
at 5402 read back. The lookup at 5401 can answer first without either. A guard
refuses the pair ahead of 5403. A `tunnel` answer requires both a peer in the
mesh and a route in the mirror that neither holds nor throws. A requested hold
missing from the mirror can leave the answer `pending`, where an older route may
still answer.

To check admission the reconciler divides D and each supported source at the
finer prefixes of rules ahead of 5401, main routes, the mirror and the routes it
wants. It samples each resulting pair of sections with a matching 5403 and an
answer other than `unknown`, from loopback and each other up interface but the
tun. It asks no such lookup for the separate host answer.

For `tunnel` the lookup must give unicast in the keyed table, with at least one
hop and every hop live on the tun. For `main` it must give the expected prefix
in main with no hop naming a router. For `refused` the check takes
`ENETUNREACH`, `EHOSTUNREACH`, `EACCES` or `EINVAL`, an `unreachable`,
`prohibit` or `blackhole` route, or the expected prefix in main with one or more
hops, each naming a router. No lookup confirms `pending`. The probes do not
check the protocol number, packet delivery in either direction or the health of
a gateway or translator.

A failed or incomplete batch or a disagreement fails the check. On that error, a
failed read of the rules, mirror, main or ingress list, or a foreign route in
the mirror, the reconciler tries to withdraw or guard the peer lookups. If the
rules cannot be read, it tries exact guards for the admissions it recorded,
including writes awaiting readback. A guard can fail too.

Where an earlier rule might answer, even because its table could not be read, a
`main` or `tunnel` answer can become `unknown`. A missing refusal with no guard
or main answer also leaves `unknown`. An unknown answer makes the state
`failing`. That alone returns no error from the check and disarms no pair.

The reconciler enforces the [limits](design/limits.md#kernel-routes) on named
destinations and destination/source pairs before writing sourced policy at
startup, enable or reload. If a new source later puts the pass over the pair
limit, no missing 5403 goes in. An eligible 5403 can stay armed only if the pass
is unstaged, the down set is gone, the tun is up and the verified mirror has not
changed. The pass can then report the state `limited`. The destination and pair
limits do not bound installed main-route exceptions. A restart with that source
already up can refuse admission again. `status --long` reports N named
destinations, S supported source networks, P=N*S, the observed rule count R,
protection and each distinct answer. JSON keeps the numeric last stored
`sourced.rules` while `sourced.state` is `failing`, but it is not verified
current then: `status --long` prints `R unknown` and the error. The
`kernel.sourced` event reports committed answer changes, not each packet.

A forwarded packet of a protected pair, either way, and the host's own packet to
D that does not carry the underlay's mark 0x72, go to one check at packet time.
The check passes a packet leaving by the tun or loopback, or by a route whose
next hop is the packet's own destination, which only a route without a router
gives. It drops every other packet, one whose route or output device cannot be
read among them, and counts the drops. A route read never adds a delivery. Even
after an installed main route withdraws, the drop still takes a protected packet
leaving through a router outside the tun and loopback.

The filter starts with the named destinations and supported sources. It adds the
destinations and sources of the refusals and guards that still read back as the
reconciler's. It checks every combination both ways for forwarded packets. A
retained destination pairs with a newly supported source, and a retained source
with a new D. A guard keeps the host refusal for D and the refusal for its pair
where they stand, and keeps the filter lines even where neither stands. If the
filter cannot be installed or read back at the start of the pass, the pass adds
no 5401 or 5399. Earlier rules can remain.

Under `fallback = "none"` a sourced start dials only past a first pass that read
the chains of [the kill switch](#the-kill-switch-on-linux) back as written, as
the switch's lifetime gives. A stopped daemon or reboot before startup does not
install a new filter. External boot or link isolation is an operator option, not
a daemon guarantee. This policy applies only to the named D and protected pairs
on Linux, including the protection still standing from an earlier pass.

A clean shutdown or a `ranet3 down` that takes the node off the mesh asks to
withdraw peer admission and keep the standing rules at 5401 and 5404 and the
filter unless the reconciler was explicitly disabled. Keeping them does not by
itself verify protection. A stopped pass with a key checks the sourced state
after a successful withdrawal. It can report `withdrawn` with protection still
in place. The check runs even after an explicit disable clears the filter. A
withdrawal that fails can leave the last answers out of date.

With no key in force, withdrawal first tries any cleanup still due for a refused
first key. With a key, it checks for an ambiguous lookalike of 5399. It tries to
withdraw the pair lookups at 5403, then the jump at 5399, then the mirror,
before the ordinary rules go.

For an ambiguous 5403 it first adds and reads back a guard at 5402 and leaves
any lookup a delete could not safely reach. A lookalike alone can still call for
a guard where the key names the destination, or the previous key names it during
a reload. Withdrawal takes the guard out only if neither the lookup nor a
lookalike stands, both before and after it rereads the ordinary and sourced
rules. It asks no route lookup for this. A running pass makes the same checks
for a lookalike but can release a guard over an admitted lookup.

A guard keeps any matching refusal and the pair's filter lines. It keeps the
lines even if the refused table's pass wrote no refusal. A guard left by a
running pass can still keep them after `ranet3 down`.

Withdrawal stops before the ordinary rules if cleanup fails, 5399 is ambiguous
or a delete at 5403 fails. A guarded lookalike at 5403 or a failed mirror delete
can leave an error and still let ordinary withdrawal go on. An explicit disable
clears the standing rules and filter only after the rest succeeds. Any IPv6 rule
at 5402 under the reconciler's protocol blocks that clear, including a guard
left after withdrawal. The lookups of main go before the refusals and the filter
goes last.

The reconciler checks each offer. A queued table can be superseded or refused
before adoption. An applied reload's table that needed no answer can still be
queued when a newer reload offers one that needs an answer. The reconciler then
adopts the applied table and runs a pass for it before it checks the newer one,
so the applied table stays in force if the newer one is refused or left. That
pass counts in the newer reload's wait. A newer table that needs no answer
replaces every queued one. The queue is internal to the kernel reconciler. The
daemon serializes reloads. See [A pending reload](reloading.md#a-pending-reload)
for which offers need an answer and when the daemon refuses another
`ranet3 reload`.

For a queued table that needs an answer, the reconciler checks again against the
table now in force before saving kernel state or checking occupancy. Another
change may have put a key in force. If both tables now have keys with different
normalized sourced IDs, the reconciler refuses the change and asks for a
restart. It makes no writes, runs no judging pass and leaves the current table
and its published answers intact.

A removal can succeed or a first key can fail while an offer waits in the kernel
queue. If the reconciler still owes an answer but neither table has a sourced
key at adoption, it takes no new sourced snapshot and runs no judging pass. It
still owes any cleanup or verification left by an earlier refusal. If adoption
fails or the caller withdraws the offer before confirmation, the previous table
stays in force. Otherwise the reconciler puts the new table in force before
answering. Success confirms adoption alone and says nothing about installation.

For a change with a key in either the current or the proposed table, the
reconciler saves the tun addresses and which it owns, ordinary routes and rules,
the mirror and the sourced rules. A failed read or a foreign route in the mirror
refuses the change before adoption. A new or retained key must also pass the
occupancy check. For removal it first checks for unread selectors on IPv6 rules
of its protocol at the sourced priorities. If that fails the old table stays in
force. Removal repeats the check, withdraws admission, checks again and clears
the standing rules and filter, with readback before adoption.

An error removing the key calls for restoration. After adoption the reconciler
judges a keyed change in one pass, a withdrawal while stopped. If the pass fails
or the caller withdraws the change before confirmation, the reconciler first
tries to disarm any peers the pass armed, even if the pass succeeded. It
discards any tentative sourced status from that pass.

If the change introduced the first key, the reconciler tries to remove it and
remembers any cleanup still due under that key. It then selects the previous
table and tries to put its policy back, even if removal failed. Selecting a
table does not establish that its protection stands.

While running, the reconciler applies the previous table again. Even if that
pass fails, it compares what it reads back with what it saved, including address
ownership. It counts every copy of each entry regardless of order. It leaves out
only mode 2's ordinary [route from `::/128`](#a-send-with-no-source-in-mode-2),
which can wait for the next pass. Where the refused table had put in the kill
switch and the previous one asks for none, the switch goes with that pass, and a
deletion that fails is logged and retried.

If the reconciler is stopped when it judges a table or puts one back, it
withdraws under that table, even if the stop came during the failed pass. After
`ranet3 down` it first tries to restore the key's refusals, filter and main
lookups. It withdraws even if that fails and retires obsolete rules and filter
lines only if both steps succeed. With no key or after explicit disable it skips
both restoration of that protection and retirement. A guard can defer retirement
without error if it keeps an obsolete refusal or names a destination or source
outside the current sets.

When putting a table back while stopped, the reconciler starts observation only
if withdrawal and any required protection and retirement succeed. It first
checks the tun addresses against any earlier unverified snapshot. It then reads
the sourced state unless that check failed or the restored table has no key.
Even if observation failed or could not start, the reconciler next checks the
tun addresses against the snapshot for the current reload.

While stopped and on later passes, the reconciler compares only the tun
addresses with saved state, even without a key. It looks for addresses the tun
gained that the table does not assign, excluding IPv6 link-local unicast
addresses. An unreadable listing or any such address fails the check. The error
names the first such address the reconciler finds.

After readback, if restoration itself failed without naming such an address, the
reconciler checks any earlier unverified snapshot for one. It makes this extra
check whether running or stopped, even if the failure prevented the usual check.

If restoration fails or readback fails or differs, the answer says the state
`could not be restored` and the sourced state reads `failing`. This includes
failure to remove a key the reload added. The reconciler logs
`kernel could not put back the cap.table before a refused reload` at `warn` with
the answer as `err`, even if the caller has left or shutdown ends a pending
reload without reading the answer.

On that failure the reconciler tries to disarm the peers of the key in force. It
keeps the first unverified snapshot and its failure, even if the previous table
had no key. The failure lasts until a pass succeeds with no such address left or
the daemon restarts. If the address check before admission fails, a running pass
arms no pair and releases no guard but can still retire old refusals. A proposed
table assigning the address can arm peers during its pass. Only confirmation
lets that table clear the earlier failure.

If a running pass to put a table back fails, the next pass tries again. Later
stopped passes retry failed protection, withdrawal or retirement and any
retirement a guard deferred. If shutdown comes first, the final withdrawal tries
to put back any protection still due before withdrawing.

See [A pending reload](reloading.md#a-pending-reload) for what can still be
outstanding when a wait ends and [kernel routes](design/limits.md#kernel-routes)
for what can prevent withdrawal.

After the reconciler accepted a table, the antispoof filter can still refuse its
next request before it takes it, and the device can refuse the new tun MTU. The
daemon then offers the previous table once as a new change, even during
shutdown. It offers none where the filter took that request and its readback
failed, or where a filter request ahead of the previous table fails. The
reconciler then keeps the reload's table, as
[prepublication failures](reloading.md#prepublication-failures) gives. After
confirmed key removal the offer is a request to add the key. Only confirmation
puts the key back in force. If the reconciler refuses, the table still has no
key. The reload refusal includes that failure if the daemon receives it.

Once the reconciler itself begins its last withdrawal it accepts no new table.
It refuses a queued change awaiting judgment and puts the previous table back
for one taken but left without a pass. If taking it removed the key, it tries to
stand the old protection again unless explicitly disabled. It retries any work
still due on withdrawal. An error in the final withdrawal is logged and fails
shutdown. No pass follows to verify the result.

See [A pending reload](reloading.md#a-pending-reload) for when a start by
`ranet3 up` or `ranet3 enable reconciler` can be withdrawn or committed and
[Taking a node off the mesh](control-socket.md#taking-a-node-off-the-mesh) for
the down flag and disabled subsystems.

Routed protected delivery is refused. Off the tun and loopback a router as next
hop meets the drop for a forwarded packet of a protected pair, a reply to a
sub-LAN inside a supported source among them, and for host output to D without
the underlay's mark. No route read or configuration grants it. This stays until
the coordinated managed control-plane design, or until a real supported
deployment regresses and needs a minimal local remedy. For a protected pair with
such a route to D, `status --long` can show
`Sourced: D from S refused, protection true, main P protocol N`, where P is
main's winning route through the router, and the line
`Sourced: forward refusal held, L lines, N packets refused` counts the packets
the check dropped. JSON carries them as a `sourced.answers` entry of kind
`refused` with `main_prefix`, and as `sourced.filter`. Where the filter does not
read back `held`, the observation reports `failing` with every answer `unknown`.
It sets protection to `false` on every answer. Here `false` does not mean that
the refusal and guard were absent.

Another writer's change can wake the reconciler for a pass, as
[the nftables table](coexistence.md#the-nftables-table) gives. A pass that
stands or retires sourced protection tries to rewrite a filter it reads as
changed. The status gives the last published answers. A proposed table's answers
wait for confirmation. Where the previous table goes back, the reconciler
discards the proposed table's answers.

An ordinary stopped pass writes the filter in one case alone. Another writer has
deleted all three of its chains, the table they were in still stands with no
flag, and the filter deleted was this run's: a stopped pass read it whole after
the node last ran and after this run last stood it, and since that read the
filter's monitor lost nothing and read no other writer make or change anything
under those names. The write names the generation of the ruleset that the read
began at, so nf_tables refuses it where any other transaction came between. It
also refuses it beside a chain of one of the names. Once the kernel has taken
the write, the pass logs
`kernel put back its sourced filter, which another writer had deleted` at
`warn`, and then reads the filter back. For a write whose answer was lost it
logs
`kernel lost the answer to its write of the sourced filter, which another writer had deleted`,
and the status gives what stands.

A filter is this run's only where this run has stood it and a stopped pass has
read it whole since, exactly as this run writes it. A running pass stands it,
and so does a stopped pass that is not an ordinary one, also where it finds the
filter in place. A put back stands it too, so one deleted again before a read
found it whole is only reported. An equal filter that somebody else wrote reads
the same, so this run cannot tell it from its own.

An ordinary stopped pass leaves everything else as it finds it: a filter changed
or deleted in part, one gone with its table, even where the table was made
again, one in a table that carries a flag, one another daemon wrote over, one
deleted before a stopped pass read it whole after the node last ran and after
this run last stood it, and one the pass cannot read or whose write is refused.
It logs `kernel leaves its sourced filter as it found it while the node is down`
at `warn`, and again only where the `reason` changed, the filter was whole or
the node ran in between. A filter an earlier run left, which this one has not
stood, it leaves with no such line. Each pass decides anew, so the next one, at
the latest the periodic one, tries a refused write again where the filter still
counts as deleted by another writer and as this run's. An ordinary stopped pass
whose withdrawal fails, as where it cannot read who manages the kill switch,
ends there and is retried, so a deleted filter stays away at least until one
succeeds. The put back moves no policy rule and no route. The next running pass
writes whatever is missing.

A stopped pass is not an ordinary one where it judges a
[reload that hands the reconciler `cap.table`](reloading.md#captable) or puts
the table before that reload back, nor where it still owes protection or a
retirement, since it failed after such a reload or a guard deferred it. With a
key, and unless the reconciler was explicitly disabled, such a pass tries to
write the whole filter wherever that is missing or changed, also where its table
is gone or carries a flag, and logs none of the lines above about that write.
Where it succeeds, it then reads the filter as an ordinary one does, so the next
ordinary pass can put back a filter deleted behind it.

A stopped pass waits at most one second for the monitor to read the last change
to its end. It begins no wait while the monitor is not reading, as while it
subscribes again, nor where no stopped pass has read the filter whole after the
node last ran and after this run last stood it, as in the first pass of a down,
in one that is not ordinary and behind a put back. A transaction of another
program that clears the table's dormant flag and then fails has the table read
awake until the kernel sets the flag again, which moves no generation. A pass
that reads in that moment can write the filter into the dormant table, where it
drops nothing, and its reading back then logs the flag.

Direct delivery trusts the router advertisements of the link a packet leaves by:
an advertisement can install an on-link route, on that link or another, that the
check then takes as delivery to the destination itself. A binding of D to one
named link is a later change.

### Policy rules on Linux

The reconciler derives its policy rules from `overlay` and this node's own
prefixes, and installs them in two blocks at fixed priorities, each rule in both
families unless it names a prefix, and each carrying `cap.table.proto`. At
Tailscale's default base the first block sits below its rules at 5210 to 5270,
and the second above them, as [sharing a host](coexistence.md#routes-on-linux)
notes. `<table>` is `cap.table.id`.

| Priority | Rule                                                                 | What it does                                                                               |
| -------- | -------------------------------------------------------------------- | ------------------------------------------------------------------------------------------ |
| 5100     | `fwmark 0x72 goto 5190`                                              | a marked lookup skips 5110                                                                 |
| 5110     | `to <prefix> lookup <table>`, for each prefix of `overlay`           | an overlay destination reads the mesh's table, every length counted                        |
| 5190     | `nop`                                                                | where the goto at 5100 lands                                                               |
| 5400     | `fwmark 0x72 goto 5490`                                              | a marked lookup skips 5410 to 5430                                                         |
| 5410     | `lookup main suppress_prefixlength 0`                                | main's table, its routes of /0 skipped                                                     |
| 5420     | `lookup <table> suppress_prefixlength 7` for IPv4, `15` for IPv6     | the mesh's table, its routes of /7 or shorter for IPv4 and /15 or shorter for IPv6 skipped |
| 5430     | `from <prefix> lookup <table>`, for every own prefix in no other one | the mesh's table for a lookup from this node's own prefixes, every length counted          |
| 5490     | `nop`                                                                | where the goto at 5400 lands                                                               |

A skipped length skips only a route the lookup found, never an `unreachable`,
`blackhole` or `prohibit` one.

This node's own prefixes are every address `cap.table.addresses` writes, and
every prefix this node originates, such as one `cap.route` announces, that does
not count as a default, but a prefix the mesh cannot carry, such as a link-local
one, a prefix `cap.egress` advertises for the hosts behind this node, and an
announcement with a source, D from S. Under the destination-first ordering of
[RFC 9079 section 4](https://www.rfc-editor.org/rfc/rfc9079.html#section-4) the
mesh routes D to this node only for packets from S, so a reply to D from outside
S would never come back through the mesh. With no `overlay`, no 5110 rule is
installed. While a node is down the rules at 32764 and 32765 of
[the overlay while a node is down](#the-overlay-while-a-node-is-down) stand in
place of these ordinary rules after a successful withdrawal, unless
`ranet3 disable reconciler` stopped the reconciler.
[Sourced routing](#sourced-routing-on-linux) gives what stands beside them.

#### Exit mode on Linux

With [`cap.exit`](configuration-reference.md#capexit) the reconciler adds three
rules to each family the tun holds an overlay address of, derived on every pass
from the links outside the mesh as the network watch last read them, and from
the links `cap.exit.forward` expands to among them. A node that is an exit
itself has [rules of its own](#an-exits-own-connections-on-linux) in their
place, and what this section and [mode 3's](#mode-3-on-linux) say of the whole
host's traffic is a leaf's. A family the tun holds none of is left out of the
mode and keeps mode off's rules, as
[limits](design/limits.md#routes-that-carry-the-hosts-own-traffic) says. On
macOS the mode is routes, as
[the zero-free cover](#the-zero-free-cover-on-macos) gives. `iif lo` matches a
lookup whose input link is `lo` (net/core/fib_rules.c:284-285 at Linux
`940de590`): the host's own, and the reverse path check of nftables' `fib`
expression, which looks up from `lo` in a prerouting chain for a forwarded
packet too (net/ipv6/netfilter/nft_fib_ipv6.c:212-213 and 33-35).

On Linux, an overlay address of scope host does not address its family for exit
mode, regardless of `route_localnet`. The reconciler leaves another writer's
address unchanged. A usable address of the same family beside it still addresses
the family.

| Priority | Rule                                                                                                                                                      | What it does                                                                                                   |
| -------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------- |
| 5405     | `from <address> iif lo lookup main`, for each address of a link outside the mesh                                                                          | a socket bound to a link's address, the uplink's among them, leaves by main                                    |
| 5435     | `from <network> iif lo lookup main`, for each connected network shorter than a host prefix and each point-to-point far end of a link `forward` leaves out | a `fib` expression's reverse path check of a reply main routes to such a link finds main's route, not the mesh |
| 5440     | `iif lo lookup <table>`, and `iif <link> lookup <table>` for each link `forward` expands to                                                               | the mesh's table, every length counted, for the host's own traffic and the forwarded links'                    |

- Neither 5405 nor 5435 selects a source overlapping `overlay` or this node's
  own prefixes, which 5430 sends into the mesh. 5405 comes ahead of 5430, so an
  overlay address on `lo` or on a dummy link, as a host checking the mesh puts
  one there, or an address in a LAN this node announces, would otherwise leave
  by main where mode off sends it into the mesh. A selector overlapping either
  is left out whole, but one a [carve-out](antispoof.md#carve-outs) holds whole
  and no entry of the mesh's table holds is kept for the overlay, since the
  link's neighbors hold its addresses. A selector overlapping this node's own
  prefixes is left out even there.
- 5435 reaches a reverse path check only where 5405 to 5430 did not answer it. A
  `/32` or `/128` address is its own network, which 5405 already selects, so it
  takes no rule at 5435. 5405 comes ahead of 5410 to 5430, so a socket bound to
  a link's address reaches a mesh subnet by main, and 5405 alone covers a
  forwarded link's addresses and an address whose network 5435 leaves out.
- The tun, `lo` and the link either family's default leaves by are never
  forwarded. A pattern matching one is skipped with the reason, and the next
  pass takes the link once it no longer is one.
- 5440 counts every length, so the mesh's default, which 5420 skips, answers
  there. Where the mesh's table holds no route for the destination, the lookup
  goes on to main at 32766, the declared limit
  [limits](design/limits.md#routes-that-carry-the-hosts-own-traffic) lists with
  the states it holds in.
- A packet 5440 sends into the tun toward the mesh's default meets the
  owned-source rule
  [what forwarded traffic meets](coexistence.md#what-forwarded-traffic-meets)
  states, with what it leaves of a Docker bridge's flows and a LAN's.

#### An exit's own connections on Linux

A node that is an exit itself and
[takes a path](exit-nodes.md#an-exits-own-connections-over-a-path) writes these
rules in place of 5405, 5430, 5435 and 5440 above, in each family the tun holds
an overlay address of and one of this node's own prefixes inside `overlay`
belongs to. In any other family it writes none of them, the 5430 of mode off
among those, and its internet traffic there goes on to main. `<range>` is
`net.ipv4.ip_local_port_range`, read on every pass, and every rule carries
`iif lo`, so none takes a packet the exit forwards. Where the range cannot be
read, the pass writes neither these rules nor the path's defaults and fails, and
`ranet3 exit list` gives the cause:

| Priority | Rule                                                                                                                                    | What it does                                                             |
| -------- | --------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------ |
| 5429     | `ipproto tcp goto 5490`, once with `dport 179` and once with `sport` for the ports on each side of `<range>`                            | a BGP session, and TCP from a port no new connection gets, go on to main |
| 5430     | `from <prefix> lookup <table>`, for each own prefix inside `overlay`, once with `ipproto tcp` and once with `ipproto udp sport <range>` | the mesh's table for a new connection whose source is chosen             |
| 5435     | `from ::/1 goto 5490` and `from 8000::/1 goto 5490`, for IPv6 alone                                                                     | a send from any other source goes on to main                             |
| 5440     | `lookup <table>`, once with `ipproto tcp` and once with `ipproto udp sport <range>`, for IPv4 with `from 0.0.0.0`                       | the mesh's table for a new connection that has no source yet             |

- The mesh's table holds the path's two defaults only while the path is up, so a
  lookup goes on to main at 32766 while it is down.
- Linux looks a TCP connect up more than once, before and after it chooses the
  source, and over IPv4 also before it chooses the port. A rule's range cannot
  hold port 0, so 5430 and 5440 name no port for TCP and 5429 takes the other
  ports out first. Every lookup of one connect ends in the same table.
- An IPv4 lookup with no source compares as one from 0.0.0.0. An IPv6 one
  matches no rule that names a source, which is why 5435 stands ahead of 5440.
- A range that ends at 65535 is cut at 65534, the last port a rule can hold, and
  TCP from 65535 counts with the range.
- The 5430 of an exit with no path carries no `iif lo` and selects what the exit
  forwards from its own prefixes too. It never stands beside the path's
  defaults: a pass takes it out before it installs them, and brings it back only
  once they are gone. Where one of the two cannot go, the other stays out, the
  pass fails and the next one tries again.
- A lookup at 5430 or 5440 stands only beside every `goto` ahead of it and the
  `nop` at 5490, since Linux passes over a `goto` with nothing to land on, and
  one at 5440 also only beside the 5430 of its protocol, which takes the same
  connection once it has a source. When the host's range changes, the next pass
  takes these lookups out first, and new connections leave by the uplink until
  it has put the new ones in.
- A pass that cannot list the rules writes no route, so the tun goes on refusing
  while one path gives way to another. The first pass of a daemon that cannot
  takes out the defaults an earlier one left.
- The rules stand in `ranet3 debug rules` with their protocol and ports. A
  lookup by `ranet3 debug route` carries neither, so the command names these
  rules as assumed not to take the packet and answers with the uplink.

#### Captured steer entries on Linux

For each `cap.segment.steer` entry
[with `capture`](segment-routing.md#capturing-what-the-host-sends) that the tun
steers by, the reconciler adds these rules in the family of its `to`, each with
`iif lo` and `to <to>`. `<own>` is the entry's `from`, or without one each of
this node's own prefixes that 5430 names, and `<steer table>` is `cap.table.id`
plus 2:

| Priority | Rule                                                                                | What it does                                              |
| -------- | ----------------------------------------------------------------------------------- | --------------------------------------------------------- |
| 5411     | on an exit alone, the three gotos of [its 5429](#an-exits-own-connections-on-linux) | what is no new connection of the host goes past the entry |
| 5412     | `from <own> lookup <steer table>`                                                   | a send whose source is chosen goes into the tun           |
| 5414     | `from ::/1 goto 5418` and `from 8000::/1 goto 5418`, for IPv6 without a `from`      | a send from any other source goes past the entry          |
| 5416     | `lookup <steer table>`, for IPv4 with `from 0.0.0.0`, for an entry without a `from` | a send that has no source yet goes into the tun           |
| 5418     | `nop`, once in each family                                                          | where the gotos land                                      |

- `<steer table>` holds one default out of the tun for each family with an
  entry, and nothing else of RANet3's. All entries share it, since every one
  leads into the same tun. It is empty while the tun is gone or down, and the
  rules then lead nowhere and refuse nothing.
- Another program's route in `<steer table>` could lead these packets out of
  another link. Each pass looks for one, and while a unicast route of another
  protocol is there, the pass takes the rules and its own defaults out in both
  families. It logs one warning as such a route comes. The route wakes no pass,
  so it can take these packets until the next one, `cap.table.reconcile` later
  at most, and the status says `captured` meanwhile.
- On an exit 5412 and 5416 stand once with `ipproto tcp` and once with
  `ipproto udp sport <range>`, as its 5430 and 5440 do.
- The rules stand behind 5410, so main's routes longer than /0 go first. They
  stand ahead of 5420 and 5430, so an entry goes ahead of the mesh's routes and
  holds outside the overlay, and of a chosen exit.
- A lookup goes in only beside 5400, 5410, 5490 and its own gotos and `nop`, and
  goes out where one of them is gone, so none takes the marked underlay or what
  main answers at 5410.
- A pass writes the default first, then new rules, and takes old ones out last,
  so a reload that widens `to` leaves no moment in which a send misses the tun.
  While the kernel refuses a new lookup, the old one it would replace stays.
  Lookups that stand beside an empty `<steer table>` go out ahead of the
  default.
- A rule here that the kernel refuses is named in the log and holds up no exit.
- Whether the path is up changes nothing here. The tun refuses what it cannot
  send.
- `down`, a clean stop and `disable reconciler` take the rules and the defaults
  out. What a killed daemon leaves stands until the next start, whose first pass
  takes out what the file does not ask for. The table is empty by then, since
  its routes went with the tun. A tun that was there before the daemon keeps
  them, and drops what they lead into it until the daemon is back.

#### The kill switch on Linux

macOS's switch is routes, as
[the kill switch on macOS](#the-kill-switch-on-macos) gives. On Linux it is
three chains in `inet ranet3`. [`cap.exit`](#choosing-the-exit) asks for the
switch in mode 2, in mode 3 and while a choice is held, unless
`fallback = "uplink"` is written. An unwritten `fallback` is `"none"`. Direct
egress and a node without `cap.exit` do not ask for it. While the switch reads
back as written, its chains pass only the packets below, whether an exit is live
or not. The forward chain checks packets the kernel routes through this host,
including packets from links that `forward` does not name. Two more rules close
the routing side, in each family:

| Priority | Rule                                                                                                                                  | What it does                                                                                                               |
| -------- | ------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| 5445     | `to <prefix> lookup main`, for each of this node's own prefixes and each [carve-out](antispoof.md#carve-outs) the mesh's table throws | the host reaches its own prefix beyond the gateway and a carved link's neighbors, which 5440's lookup passes on as a throw |
| 5450     | `iif lo unreachable`, and `iif <link> unreachable` for each link `forward` expands to                                                 | an unmarked lookup of the host's own or a forwarded link's that no rule above answered fails at once                       |

5450 fails a connect with `ENETUNREACH` at once while the mesh holds no default,
where a drop after routing would leave it waiting out its retransmissions. A
source-specific announcement's throw is left out of 5445, so the host's own
unmarked lookup from its source the mesh's table passes on meets 5450. A family
the tun holds no overlay address of runs [mode off's rules](#exit-mode-on-linux)
with 5445 and 5450 beside them, so an unmarked lookup of the host's own or of a
link `forward` names that rows L1 to L12 of
[where a lookup ends](#where-a-lookup-ends-on-linux) send to main at 32766 meets
5450 first, but one to this node's own prefixes or a carve-out, which 5445 sends
to main, and one that a route of main longer than /0 answers at 5410 meets the
chains below.

The routing side leaves open a socket bound to the uplink's address, which 5405
sends by main, one bound to the uplink's device, and a mark another program's
rule sends to main. At priority 2147483646, `fallback` at `postrouting` judges
the link a packet leaves by, `output` at `output` checks the host's own packets,
and `routed` at `forward` judges forwarded packets before postrouting source
translation. A packet accepted at one hook still meets the chains at later
hooks. The first two chains share the lines below, with `output` adding
`fib daddr type local accept` before the drop. Their `fib daddr type` test
follows the kernel's
[IPv4](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv4/netfilter/nft_fib_ipv4.c?id=940de590b839f71d6dc846160534bf202401b8b7#n58)
and
[IPv6](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv6/netfilter/nft_fib_ipv6.c?id=940de590b839f71d6dc846160534bf202401b8b7#n89)
address types. A reply line is present only for a protocol `inbound` lists:

```text
oifname { "lo", "<tun>" } accept
meta mark 0x00000072 accept
meta iif != 0 iifname != @forwarded fib daddr type != local accept
ip daddr @lan4 accept
ip6 daddr @lan6 accept
ip daddr { 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255 } accept
ip6 daddr { fe80::/10, ff00::/8 } accept
icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept
meta iif 0 icmpv6 type packet-too-big accept
meta iif 0 icmp type destination-unreachable icmp code 4 accept
ip daddr @self4 accept
ip6 daddr @self6 accept
ct direction reply ct protocol tcp ct original proto-dst @tcpports accept
ct direction reply ct protocol udp ct original proto-dst @udpports accept
counter drop
```

`routed` applies these lines in first-match order. The two reply lines are
present only when `inbound` lists the respective protocol:

```text
oifname { "lo", "<tun>" } accept
meta mark 0x00000072 accept
iifname @forwarded accept
ip saddr != @from4 accept
ip6 saddr != @from6 accept
ip daddr @lan4 accept
ip6 daddr @lan6 accept
ip daddr { 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255 } accept
ip6 daddr { fe80::/10, ff00::/8 } accept
ip daddr @self4 accept
ip6 daddr @self6 accept
ct direction reply ct protocol tcp ct original proto-dst @tcpports accept
ct direction reply ct protocol udp ct original proto-dst @udpports accept
icmp type { destination-unreachable, time-exceeded, parameter-problem } ct state related ct original ip saddr != @from4 ct reply ip saddr != @from4 counter accept
icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } ct state related ct original ip6 saddr != @from6 ct reply ip6 saddr != @from6 counter accept
counter drop
```

`from4` and `from6` hold exactly the outermost own-prefix source list of rule
5430, including prefixes inside `overlay`. `self4` and `self6` hold the own
destination prefixes outside it. A forwarded packet from an own prefix on a link
outside `forwarded` to a public destination meets the last drop, even after a
main-table route longer than the default has selected an uplink and even if
another writer translates its source later. Packets into the tun, onto a named
forwarding link, to the LAN, to an own prefix or to a link-local or multicast
destination pass the earlier lines. An outside client's flow to an own-prefix
server passes in the reply direction if `inbound` lists its original destination
port. This includes any RELATED ICMP error quoting that flow, regardless of the
error's type, before the later ICMP lines test it.

The two counted ICMP accepts pass RELATED errors of the listed types, at every
code, only when neither quoted-connection endpoint lies in `from4` or `from6`.
The outer sender is not checked. A matching unauthenticated quote with
additional payload can pass. IPv4 Source Quench and Redirect, ICMPv6 types
outside 1-4, errors quoting no live flow and errors about own-endpoint flows
without an earlier exception meet the counted drop. The separate
[mesh transit decision](#transit) has its own policy.

- The priority runs ahead of conntrack's
  [confirmation at 2147483647](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/include/uapi/linux/netfilter_ipv4.h?id=940de590b839f71d6dc846160534bf202401b8b7#n43),
  so a refused packet confirms no entry, and
  [a drop is final](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/netfilter/core.c?id=940de590b839f71d6dc846160534bf202401b8b7#n612)
  whatever another chain at the same hook accepts. The host's own sender meets
  `EPERM`.
- `output` is there for what a kernel tunnel or IPsec sends. At postrouting a
  packet carries as its input link the device it held before its route
  ([IPv4](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv4/ip_output.c?id=940de590b839f71d6dc846160534bf202401b8b7#n429),
  [IPv6](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv6/ip6_output.c?id=940de590b839f71d6dc846160534bf202401b8b7#n231)),
  the tunnel for a GRE, IPIP, SIT or WireGuard outer packet, so postrouting's
  forwarded line meets it as a forwarded packet. At output a packet carries no
  input link
  ([IPv4](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv4/ip_output.c?id=940de590b839f71d6dc846160534bf202401b8b7#n120),
  [IPv6](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv6/output_core.c?id=940de590b839f71d6dc846160534bf202401b8b7#n116)),
  so output's lines meet such a packet as they meet the host's own.
- Output's `fib daddr type local accept` passes a packet whose destination
  `fib daddr type` reads local
  ([IPv4](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv4/netfilter/nft_fib_ipv4.c?id=940de590b839f71d6dc846160534bf202401b8b7#n58),
  [IPv6](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv6/netfilter/nft_fib_ipv6.c?id=940de590b839f71d6dc846160534bf202401b8b7#n89)),
  whatever gave the packet that destination. Postrouting's lines then judge the
  link the packet leaves by, which the reroute at output looks up again with a
  bound socket's device
  ([IPv4](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv4/netfilter.c?id=940de590b839f71d6dc846160534bf202401b8b7#n49),
  [IPv6](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv6/netfilter.c?id=940de590b839f71d6dc846160534bf202401b8b7#n44)).
  Which type and which link a send gets rests on the routes and rules. In the
  labs, in both families with no rule ahead of the local table, a send that NAT
  at output redirected to 127.0.0.1 or ::1 passed output's fib line and was
  delivered by `lo`. A send bound to the uplink toward an address the host held
  on another link, which the bound lookup
  [passes over](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv4/fib_trie.c?id=940de590b839f71d6dc846160534bf202401b8b7#n1413),
  passed the fib line and met postrouting's drop as it left by the uplink. One
  bound to the uplink that NAT at output sent to the uplink's own address left
  by `lo` and was delivered. A GRE tunnel bound to the uplink toward an address
  the host held on `lo` sent no outer packet out of the uplink, with the
  defaults present, retracted and after `SIGKILL`. Where a rule keyed on the
  source ahead of the local table routed the host's send to its own address on
  another link out of the uplink, IPv4 read that address as local and
  postrouting refused the send, and IPv6 read it as unicast and output's drop
  refused it.
- The first two chains' lines pass what the listing above names. The forward
  chain applies its own first-match listing before postrouting.
- `forwarded` holds `lo` and the links `forward` expands to. `lan4` and `lan6`
  hold the LAN: the connected networks of the links `forward` names, whole, and
  of the connected networks of every other link outside the mesh, the parts
  inside the private ranges of
  [RFC 1918](https://www.rfc-editor.org/rfc/rfc1918), the unique local
  `fc00::/7` of [RFC 4193](https://www.rfc-editor.org/rfc/rfc4193), the
  link-local `169.254.0.0/16` and `fe80::/10`, and the prefixes `cap.exit.lan`
  lists. A network holding such a range counts for that range alone. Of a
  network that shares an address with `overlay`, its part outside the overlay
  counts by the same rules, so a lease wider than an overlay prefix keeps its
  gateway outside it, and each [carve-out](antispoof.md#carve-outs) less the
  mesh's prefixes inside it is held. A network as short as a route that
  [counts as a default](#routes-that-count-as-a-default) is left out whole.
  Status names it, and as public a network, or a prefix of its part outside the
  overlay, that the ranges and `cap.exit.lan` leave out in whole or in part.
  `self4` and `self6` hold the prefixes 5445 names but the carve-outs, `from4`
  and `from6` the source prefixes 5430 names, and `tcpports` and `udpports` the
  ranges `inbound` lists. The rules and sets come from one derivation each pass.
- The [far end](platforms.md#moving-hosts) of a point-to-point link, such as a
  PPP server's address or the peer address of another VPN's tunnel, is no
  connected network here, and neither is a network routed through such a link.
  Outside the overlay `lan4` and `lan6` hold one only where they hold a
  connected network it lies in. What the host sends to any other, or forwards
  there from a link `forward` names, meets the drop unless another line passes
  it, inside a private range too. Neither `cap.exit.lan` nor `forward` adds such
  a network, and status does not name it as left out. Two ways reach it with the
  switch on:
  - Where the link can take an address whose prefix holds the network, without a
    peer address, the network is connected and counts as above.
  - A network [`cap.route`](configuration-reference.md#caproute) announces with
    no source passes as this node's own prefix. The node then offers it to the
    whole mesh, and once the link is gone, what the host sends there, or
    forwards there from a link `forward` names, can leave by main's default, the
    uplink's, unless a refusal of [sourced routing](#sourced-routing-on-linux)
    answers first. This way is for a node without
    [`cap.table.localize`](configuration-reference.md#captable), which also
    assigns the announced prefix to the tun: a host prefix, such as the far
    end's, is then an address of this node, and what the host sends there stays
    on the host.

On Linux the table `inet ranet3` carries no owner flag, so the kernel does not
delete the chains with the process that wrote them. Each withdrawal and takeover
below is one by [the switch's owner](#the-kill-switchs-owner-on-linux), and any
other daemon leaves the switch alone. The withdrawals below describe the
ordinary rules and the kill switch. [Sourced routing](#sourced-routing-on-linux)
can keep its own rules and filter, and a failure there can stop a withdrawal
before it reaches the ordinary rules and the switch. The stop then
[warns](#watching-it) of chains that still stand or that it could not list.

- They are written by the reconciler's first pass, which the start waits up to
  10 s for before it dials a session, and again by each pass whose inputs moved,
  in one transaction with their sets. A pass that cannot list the tun's
  addresses, the first among them, is logged as
  `kernel reconcile failed, retrying` and writes the chains all the same. So
  does a pass that fails at [sourced routing](#sourced-routing-on-linux) before
  the ordinary route writes, which also tries to disarm the pair lookups. Either
  pass mends the rules that go with the chains: it deletes 5405 and 5435 while
  the chains do not hold and the exit in force asks for them, deletes a rule at
  5445 or 5450 that is no longer wanted and, once a start has finished, writes
  one that is missing. It writes none in a family that lacks 5400, 5410 or 5490,
  without which 5450 would refuse the LAN or the mesh's own packets, and no 5405
  or 5435. It writes no 5445 while the chains do not hold, nor one whose prefix
  meets a destination that `cap.table.sourced` names in the file in force, in
  the one a reload brings or in a refused reload whose key is still to be
  removed. What it leaves out is written at the latest by the next pass that
  fails at neither. Where the exit in force asks for no switch, a pass that
  fails at sourced routing deletes the chains and the rules at 5445 and 5450
  that a refused reload or an earlier instance left. A reload that asks for no
  switch and fails there is refused and leaves the chains and those rules as
  they stand. One that fails later in its pass is refused too and may have
  deleted those rules by then, but not the chains, so until the pass that puts
  the exit before it back has written the rules again only what the chains pass
  can leave by the host's own routes. Any pass that asks for no switch leaves
  the chains while the rules do not list, since a start behind a killed run
  knows the rules for its own by the chains alone. While passes fail,
  `ranet3 status` shows the `Kernel` row as `not ready` and gives the last
  pass's error in the `Kernel:` note below the table. With a sourced key the
  start dials only past a first pass that failed nothing and read the chains
  back as written, whatever the [state](#the-kill-switchs-state). A first pass
  that fails, one whose chains still do not read back as written after its own
  write, and one that has not ended within the 10 s each refuse the start,
  whether the host holds no rule of the reconciler's or the rules an earlier
  instance left. The daemon logs the refusal's error, which where the chains do
  not read back leads with the switch's fault, that they do not read back as
  written and then what the read found, as
  `daemon part failed, so the exit status is 1` with `part=kernel`, stops as the
  item on a refused first pass below gives and exits 1 for
  [the supervisor's restart](service.md#restarts-and-the-network). Chains left
  by an earlier instance
  [whose writer has ended](#the-kill-switchs-owner-on-linux) are taken over: a
  pass that reads them back as written keeps them, with their drop's count, and
  one that does not rewrites them.
- A clean stop, `ranet3 down`, `ranet3 disable reconciler`, `ranet3 exit clear`
  and a reload to `"uplink"`, to direct egress or without `cap.exit` withdraw
  its chains and sets with the rules, and the table as
  [sharing a host](coexistence.md#the-nftables-table) gives. A start or a reload
  that asks for no switch deletes those an earlier instance left. A pass that
  fails before it reaches the switch's rules, or that cannot delete one of them,
  leaves the chains too while one of those rules stands, or may stand since they
  do not list, and the next pass that deletes the rules deletes the chains with
  them. A start that finds the
  [`down` flag](control-socket.md#taking-a-node-off-the-mesh) deletes them once
  it has built the node, before it builds the antispoof filter, even if a later
  part refuses the start. It and a start without `cap.table` delete
  [the switch's rules](#the-switchs-rules-after-a-killed-run) too. A node with
  no `cap.table` whose start could not delete the chains tries again while it
  runs, after 1 s and then after twice the last wait, 30 s at most. Until a try
  succeeds [`ranet3 exit list`](control-socket.md#changing-the-exit) says that a
  kill switch may still refuse the traffic, with the last error. Where a try
  could not read the table, whether a switch is there is not known, and the
  error says so.
- A start that a refusal, as beside another program's rule at a sourced
  priority, or `SIGINT` or `SIGTERM` ends before its build completes runs no
  pass, so it writes no chain. It leaves those an earlier instance left, with
  the rules and routes of its protocol, unless it found the `down` flag and got
  as far as deleting the chains and the switch's rules. See
  [the ways out of a refused start](#ways-out-of-a-refused-start-on-linux).
- The stop a failed tun or
  [an unread antispoof request](reloading.md#prepublication-failures) causes
  withdraws the rules, routes and addresses, 5445 and mode 3's steered defaults
  among them, but it first adds
  [the down set](#the-overlay-while-a-node-is-down) and leaves it, unless
  `ranet3 disable reconciler` stopped the reconciler. The antispoof filter's
  chains follow [its lifetime](antispoof.md#where-it-runs). Where the
  reconciler's table asks for the kill switch, it deletes no chain of it: chains
  that are there it leaves as found, with no rule behind them, whatever the last
  pass read or wrote, and before any pass an earlier instance's. A `ranet3 down`
  or `ranet3 disable reconciler` taken before it withdraws has it delete them as
  those do. The chains alone then judge what leaves, by main's routes and the
  sets the last pass wrote: what 5445 sent to a carve-out or this node's own
  prefix leaves by the LAN's line or the own prefixes' line, what the mesh's
  default or the steered defaults carried meets the drop unless another line
  passes it, and a connect they refuse waits out its retransmissions rather than
  meeting 5450's `ENETUNREACH`. Where no chain is there the host's traffic
  leaves by its routes, but for what a rule the stop could not withdraw still
  refuses. It [logs a warning](#watching-it) that says whether a listing found
  the chains, found none, or failed, but where the chains were deleted or found
  absent since the last pass that asked for them, as after `ranet3 down`,
  `ranet3 disable reconciler` or a pass under `"uplink"`, the stop lists nothing
  and logs nothing. Where the reconciler's table asks for no switch it deletes
  the chains as the stops above do. That table decides whether they stay, not
  the file the node serves: after an unread request behind a reload's table it
  is the reload's. A reload that no longer asks for the kill switch, as from
  `"none"` to `"uplink"` or without `cap.exit`, hands over
  [2 tables](reloading.md#a-pending-reload), and the request comes between them.
  The first still asks for the kill switch, so the chains stay, and they hold
  the host's traffic until a start whose pass deletes them. The stop keeps only
  chains that are there and writes none, so behind a reload from `"uplink"` to
  `"none"` no chain stands until a pass under the reload's table has written
  them. The daemon exits 1 for
  [the supervisor's restart](service.md#restarts-and-the-network). While RANet3
  stays down, the operator can delete the chains left, which
  [can open the host](#the-switchs-rules-after-a-killed-run), with
  `nft delete chain inet ranet3 routed`, `nft delete chain inet ranet3 fallback`
  and `nft delete chain inet ranet3 output`.
- The stop of a start its first pass refuses, which takes a file with
  `cap.table.sourced`, does the same: it withdraws the rules, 5445 and 5450 and
  an earlier instance's among them, the routes and the addresses, and leaves the
  down set and any sourced protection. Where the kill switch is asked for and
  the node is not down it leaves the chains it finds, an earlier instance's or
  its own, and otherwise it deletes them. Its [warning](#watching-it) gives the
  last pass's state, whether the host's traffic can leave outside the mesh, and
  [the ways out](#ways-out-of-a-refused-start-on-linux). A signal that comes
  while the start waits for the pass, before a refusal, deletes them as a clean
  stop does. Stopping the service between two refused starts leaves them, since
  no daemon runs then to delete them.
- Chains left that way that the last pass read back as written, and that nobody
  has changed since, go on keeping the host's traffic off the uplink for as long
  as every start is refused, even where no start has ever got past its first
  pass. The chains pass the LAN and the services `inbound` lists. Both work
  then, unless a rule the stop could not withdraw refuses their replies, as 5450
  for `lo` does. The mesh does not run, so a remote host that is reached over
  neither may need its console. This ends once a start gets past its first pass,
  or once someone takes one of the ways out.
- After the stop of a failed tun or of a refused start the state `holding` or
  `passing` says that the last pass read the chains back as written, and so does
  `not holding` behind the [log line](#watching-it)
  `kernel's kill switch does not hold, though its chains read back as written`.
  RANet3 does not watch them once it has stopped. In any other case, with no
  chain there, or with chains the stop could not list, the host's traffic can
  leave by its own routes, since 5450 went with the rules. Where the stop could
  not withdraw every rule, one that stands can still refuse that traffic.
- Where a failure of [sourced routing](#sourced-routing-on-linux) cut the
  withdrawal short, the ordinary rules stay beside the chains, which the log
  names, and under `fallback = "none"` 5450 refuses the host's traffic even once
  the chains are gone. While the file has `cap.table.sourced`, a start is
  refused beside another program's rule at a sourced priority, and the log names
  the rule and a kill switch that stands, or that may, where it could not be
  listed. Take that rule away at the program that wrote it. Only where no
  program does any more, and the rule stands at 5399 under `cap.table.proto`,
  delete it by hand with RANet3 stopped:
  `ip -6 rule del priority 5399 protocol 155`, at the default protocol, repeated
  until `ip -6 rule` shows no rule of that protocol there. That takes every rule
  of that protocol there, not the one alone. Look at each in `ip -6 rule` first,
  and do not begin while another program may still use one of them. The
  reconciler's own goes too, and the start writes it again. The other ways back
  are [those out of a refused start](#ways-out-of-a-refused-start-on-linux).
- Each stop, `ranet3 down` and `ranet3 disable reconciler` first read who
  [manages the switch](#the-kill-switchs-owner-on-linux). Where three reads
  fail, the chains and the rules at 5445 and 5450 stay as they are, so neither
  stands without the other. If one of those rules stands, or the rules cannot be
  listed, nothing else is withdrawn either: without the rules ahead of it 5450
  for `lo` would also refuse the LAN and the services `inbound` lists. Where
  they worked before the stop, they go on working this way. If none stands,
  everything but the chains goes. The log names what stands and the commands
  that delete it. After `ranet3 down` or `ranet3 disable reconciler` the
  reconciler tries again until the read succeeds. A stop of the daemon adds
  [the down set](#the-overlay-while-a-node-is-down) to what stands, if the rules
  list as it ends, and exits 1. A stop does the same while
  [no daemon is known to manage](#the-kill-switchs-owner-on-linux) such a rule,
  as one with an older version's chains, and where it then cannot list the
  rules.
- Any other stop that leaves a rule at 5445 or 5450 under its own
  `cap.table.proto` [names it](#watching-it) with the ways out. Where the next
  start can take the switch, that start comes first, since the host can stay
  closed until then. The chains refuse the host's traffic without the rules, and
  a 5450 for `lo` refuses that of its family without the chains, while a 5445
  alone refuses nothing. That start is left out where a stop by `ranet3 down`
  leaves rules and no chain, since a start on a node that is down does not go on
  with them: it deletes them where its exit asks for the switch, and otherwise
  leaves them. After `ranet3 disable reconciler` it is named for a node that is
  not down, since a start runs the reconciler again. The other way opens the
  host by hand: the commands for the rules, 5450 ahead of 5445, and then those
  for the chains that stand. The rules go first, since a start that asks for no
  switch takes the chains without the rules but leaves the rules without the
  chains, and a 5450 for `lo` would then go on refusing. Where a command would
  take another program's rule that stands ahead of one of them, it gives none
  for the rules of that family and says so, and the chains wait until no rule of
  the switch stands. Beside another daemon that holds the table
  `inet ranet3switch` it names none, since the rules are that daemon's. A daemon
  without `cap.table` looks for no rule at its stop, one under another protocol
  finds none of them, and one that a second signal ends at once logs nothing.
  `ip rule` and `ip -6 rule` list what stands then. Read both whole before a
  delete by hand. Linux deletes the first rule the command matches, also one
  that has more to it, such as `not` or `oif`. Stop where a rule that is not one
  of the switch's stands ahead of the one you mean at the same priority and
  protocol, whoever wrote it.
- After `SIGKILL`, or another stop that withdraws nothing, the chains and the
  rules stay and the tun goes with the process. A start followed by
  `ranet3 down` withdraws them. That is the safer way, and it leaves the down
  set. Three other starts
  [take the switch away](#the-switchs-rules-after-a-killed-run) as well. With
  RANet3 stopped, the operator opens the host by deleting the switch's rules and
  then its chains, `nft delete chain inet ranet3 routed`,
  `nft delete chain inet ranet3 fallback` and
  `nft delete chain inet ranet3 output`. Where a rule has to stay, the chains
  stay too, since a later start takes the switch by its chains. `ip -4 rule` and
  `ip -6 rule` list a rule of the switch in one of these two forms and with
  nothing more, where `<link>` is `lo` or a link `forward` names, with
  `[detached]` behind it once that link is gone, and 155 is `cap.table.proto`:

  ```text
  5445: from all to <prefix> lookup main proto 155
  5450: from all iif <link> unreachable proto 155
  ```

  Linux deletes
  [the first rule that matches](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/core/fib_rules.c?id=940de590b839f71d6dc846160534bf202401b8b7#n439)
  what the delete names, whatever else that rule selects by. So a rule of
  another program at 5450 with the same protocol and link that also selects
  `ipproto tcp` can go in place of the switch's. The operator deletes a rule at
  one of these priorities only where every rule listed there has its form and
  none is listed twice, and otherwise leaves that priority as it is until the
  other program has withdrawn its rule. The rules at 5450 go ahead of those at
  5445, and in a family where a 5450 has to stay the 5445 stay too, since
  without them it would also refuse this node's own prefixes and the carve-outs.
  The other rules of the protocol stay, since they refuse the overlay and hold
  [sourced routing](#sourced-routing-on-linux).
- The sourced filter can stay after a stop too. It drops protected packets
  alone, so the host's other traffic does not need its chains deleted. Only to
  give up that protection as well the operator deletes them in this order, with
  RANet3 stopped, since a node that is only down puts them back:
  `nft delete chain inet ranet3 sourced`,
  `nft delete chain inet ranet3 sourcedoutput` and
  `nft delete chain inet ranet3 sourcedcheck`.
- Nothing outlives a reboot, so the switch holds from RANet3's start, not from
  boot.

A pass that asks for the switch reads its chains back, their hooks, priorities,
lines and set elements, unless it keeps what the last read found, as given
below. A read that fails with
[`ENOENT`](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/netfilter/nf_tables_api.c?id=940de590b839f71d6dc846160534bf202401b8b7#n1008)
is taken for a table that is not there when a fresh dump of the tables then
holds no table `inet ranet3`: the pass logs
`kernel's kill switch table was deleted during its read, and the pass writes the switch again`
and writes the chains. A read that follows a write takes no table for one that
is not there, and fails with `ENOENT` where its dump of the tables holds no
table `inet ranet3`. Any other failed read writes nothing, a read that follows a
write and a read whose fresh dump fails or still holds the table among them: the
pass logs `kernel reconcile failed, retrying`, `status --long` names the switch
`not holding` with the error, and the pass is [retried](#when-a-pass-runs).
While the chains do not read back as written, or cannot be written, a pass that
can list the rules leaves 5405 and 5435 out and keeps 5445 and 5450. As long as
the 5450 for `lo` of its family stands, an unmarked lookup of the host's from
the uplink's address then meets 5440, 5445 or 5450 rather than main. A route of
main longer than /0 still wins at 5410 as in mode 2, the cost
[limits](design/limits.md#routes-that-carry-the-hosts-own-traffic) names, and
5445 looks its destinations up in main with the default. Where a 5450 is
missing, as behind a pass that may not write it as given above, where the rules
did not list, or where this daemon does not manage them, main's default can take
[what that rule would refuse](#the-switchs-rules-after-a-killed-run), and the
`detail` of the [log line](#watching-it) says so. Only a reload's pass that
fails at [sourced routing](#sourced-routing-on-linux) or cannot list the tun's
addresses leaves 5405 and 5435 as they stand, where the exit in force asks for
no switch. While the chains hold, their drop takes that route's traffic beyond
the LAN unless another line passes it. `status --long` names the switch
`not holding` with the reason, which for a flag another writer set on the table
reads as [sharing a host](coexistence.md#the-nftables-table) gives. Until the
chains read back, as long as 5405 and 5435 are out and each 5450 stands, the
services on the uplink's address answer only where 5410 or 5445 routes the
reply, or the mark 0x72 sends it past them to main. The reconciler's monitor
watches the notifications of the table and of the switch's chains and sets, so a
line another writer adds to or deletes from one of its chains, a flush of one of
its chains or sets and an element another writer adds to or deletes from one of
its sets each start a pass 250 milliseconds later, as
[when a pass runs](#when-a-pass-runs) gives. What else wakes the switch is as
[sharing a host](coexistence.md#the-nftables-table) gives.

A pass started by any trigger but a change in the mesh or a kernel notification
reads the chains. A pass started only by one of those two keeps what the last
read of the chains found, their drop counts with it, where all of these hold:

- the reconciler's monitor reads, and has read without a stop since that read
  began
- it reported no change and no lost notification since the pass that made that
  read took its report, at the start of that read
- the sets the pass derives are those that read found
- that read found the chains as written

A change the monitor reports while a pass runs has that pass or the next one
read the chains. The monitor stops reading at a loss of notifications, an
overflow or a notification it cannot parse, until the read that finds its queue
empty has read the handles of the switch's chains again. It stops at a read
error that is not a loss, or a failed read of those handles after a loss, until
it has subscribed again, after 100 milliseconds and twice as long after each
failure, 5 seconds at most, and read those handles. Every pass reads the chains
while the monitor is stopped, and so does the first pass after it reads again,
which takes what another writer changed meanwhile. The drop counts status and a
scrape show are as old as the last read of the chains, which the periodic pass
every `cap.table.reconcile` makes at the latest.

A rule in a chain of another writer's own in the table `inet ranet3` that adds
elements to or deletes them from the set `forwarded` leaves the switch reading
that set back under a size it did not write. While that rule stays, the switch
keeps the set under that size, fills it and writes its chains and its other
sets, and reads `not holding` with a reason that names the set and the chain
whose rule holds it, as
[sharing a host](coexistence.md#a-writers-own-that-another-writer-holds) gives.
Neither the rule nor an element a packet adds or deletes through it starts a
pass: the rule's chain is not one the reconciler watches, and such an element
sends no notification. The switch finds the set at the next pass that reads its
chains, as given above, the periodic pass every `cap.table.reconcile` at the
latest. The first write of the switch after the rule is gone makes the set
again.

#### The kill switch's owner on Linux

One daemon at a time manages the switch of a network namespace. It alone writes
and deletes the three chains, their sets and the rules at 5445 and 5450. While
it does, it holds the empty nftables table `inet ranet3switch`, which its own
socket owns. That takes Linux 5.12, the first with the table's owner flag. The
kernel
[refuses every other process's change](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/netfilter/nf_tables_api.c?id=940de590b839f71d6dc846160534bf202401b8b7#n1000)
to an owned table and deletes it as soon as the socket closes, after `SIGKILL`
too. `nft flush ruleset` leaves it. The switch's chains stay in `inet ranet3`
and outlive the process.

The last line of each chain carries a comment that names `ranet3switch`. Chains
with that comment, while nobody holds the table, were written by a daemon that
has ended. Chains without it may belong to an older version of RANet3 that still
runs, so a daemon that does not hold the table leaves them alone. The one that
holds it writes its own chains again where another program flushed them.

- A start that asks for the switch, by its file or by a saved
  [choice](#choosing-the-exit), takes the table before it makes anything but its
  control socket. A reload or an `exit use` that begins to ask for it takes the
  table before it is accepted. The daemon keeps the table until it ends, or
  until a pass that asks for no switch has deleted the switch. A reload or a
  command that is refused before a pass has taken it up lets the table go again
  and leaves a switch that stands as it is. One that is refused later has taken
  that switch over, and the next pass deletes it where the exit in force asks
  for none. On a node that is down, a reload or a command that begins to ask
  deletes a switch whose daemon has ended, as a start that finds the `down` flag
  does.
- Such a start exits 1, such a reload is refused and leaves the file in force,
  and such a command is refused and saves no choice, where another daemon holds
  the table, where chains stand without that comment, where the table stands
  with no owner, and on a kernel without the owner flag. None of them changes
  the switch, and the error names the cause and the way out.
- A daemon that asks for no switch runs in each of these cases. It leaves the
  chains and the rules at 5445 and 5450 as they are, through its passes,
  `ranet3 down` and its stop, and [warns once](#watching-it). It does not take
  the switch until it is started again or asks for the switch itself, so it also
  leaves the switch of a daemon that crashes and comes back. While the chains
  stand, or a 5450 for `lo`, `ranet3 exit list` gives the reason, as the kill
  switch that the change of exit still waits for. For the chains it adds the way
  out. A 5450 without them it names, and the command that deletes it is the
  `fix` of the warning. The exit is in all the same.
- Where the chains carry the comment and nobody holds the table, a start that
  asks takes the switch over, and one that does not ask deletes it.
- Rules at 5445 and 5450 carry no such comment. Where they stand without a
  chain, a daemon that asks for no switch leaves them and names them, with the
  commands that delete them where those take no other rule. The first pass of
  one that asks for the switch takes those of its `cap.table.proto` over.
- Where the chains come to carry an older version's comment while a daemon holds
  the table, that daemon no longer changes them or the rules at 5445 and 5450,
  on a node that was already down as well, also once that comment is gone and
  none is left. The rules stay as they are even where its exit, its prefixes or
  the host's links change, so 5450 can refuse what a new 5445 would let out. A
  link that `forward` begins to name gets no 5450 then, and what it forwards can
  leave by the uplink where the older version's chains do not hold that link
  either. The log says once that the switch there is left alone. On a node that
  is up each pass whose exit asks for the switch then fails with the reason and
  is tried again, and `status --long` names the switch `not holding` with it.
  Once those chains are gone, or carry this version's comment again, the next
  pass writes the switch again and brings the rules to what its exit asks for. A
  node that was already down makes no pass, so there the rules stay until it is
  up, until its daemon starts again, or until somebody deletes them with the
  commands the log gives.
- Without 5405 and 5410 ahead of it a 5450 would refuse the LAN and the answers
  of the services `inbound` lists. So while no other daemon holds the table, a
  daemon that leaves a rule at 5445 or 5450 alone leaves every rule and every
  route at its stop, its `ranet3 down` and its `ranet3 disable reconciler`, as
  `SIGKILL` does. Where an earlier withdrawal already took the rules ahead of
  5450, a stop ends as usual. A daemon under direct egress or without
  `cap.exit`, whose own rules have no 5405 and no 5435, leaves those that stand
  beside such a rule. One whose exit asks for the switch keeps 5410, but its
  passes take 5405 and 5435 out while its own chains do not read back, so those
  services then answer only as [given above](#the-kill-switch-on-linux) for a
  switch that does not read back.
- That stop exits 1. After the two commands, which answer ahead of the
  withdrawal, the daemon logs
  `kernel could not withdraw everything it was asked to stop holding, retrying`.
  Either way the error names the commands that open the host again, and a reboot
  does the same. A daemon that still runs takes the rest away by its next try
  once the rules at 5445 and 5450 are gone. One that holds the table takes those
  rules too once no chain stands.
- An `exit use` beside such chains is refused where it begins to ask for the
  switch. Where the exit in force asks for it already, the choice is saved and
  [waits](#how-a-change-goes-in) for the switch to read back.
- A reload beside such chains is refused where it begins to ask for the switch.
  Where the exit in force asks for it already, the reload is accepted for
  everything else, and its answer names those chains. With `cap.table.sourced`
  it is refused instead, and the file in force stays. The answer then says that
  the state `could not be restored`, since the pass that puts the old file back
  meets the same chains. Each pass that begins beside them fails, arms no
  sourced pair and tries to
  [disarm those that stand](#sourced-routing-on-linux). A reload that is refused
  behind a pass that deleted the rules at 5445 and 5450 does not put them back
  while such chains stand.

The table settles who manages the switch and nothing else. A second daemon under
the same `cap.table.proto` still deletes the first one's other rules, so each
needs a `cap.table.id` and a `cap.table.proto` of its own. An older version
knows nothing of the table and can overwrite or delete a newer one's switch.
Linux changes chains and policy rules in separate steps. So a stop, a pass or a
start of the newer version that takes its switch away can delete the rules at
5445 and 5450 and leave the chains, where the older version writes them in
between. Never run both on one host.

#### The switch's rules after a killed run

After `SIGKILL`, or a stop that a failure of
[sourced routing](#sourced-routing-on-linux) cut short, 5450 goes on refusing
the host's traffic, also once the chains are gone. Without the chains each rule
at 5450 refuses only what reaches it: traffic of its own family that no rule
ahead of it takes, the host's own where it names `lo`, and what a link forwards
where it names that link. The rest leaves by the host's own routes, so a command
that deletes the chains can open the host at once. Two starts take the whole
switch away without a pass, since somebody asked for that: one of a node that is
[down](control-socket.md#taking-a-node-off-the-mesh), once it has built the
node, and one whose file has no `cap.table`. Each does so only where it may
[manage the switch](#the-kill-switchs-owner-on-linux). It deletes the chains
first and then, only behind chains it deleted itself and only if none is left,
the switch's rules in both families, 5450 ahead of 5445. Where no chain stood,
the reconciler of a node that is down deletes them behind that, if its exit asks
for the switch. Any other start that is refused before the reconciler's first
pass leaves the chains and the rules. The first pass itself takes the whole
switch away as well where the start asks for none, a chain of the switch stands
and the daemon may manage it. It brings the other ordinary rules to what that
start asks for. The list below is for the two starts without a pass.

- A rule goes only where it is exactly one the switch writes, under the protocol
  of `cap.table.proto`: 5445 to one prefix, or 5450 for one link. Every other
  rule stays, those of the killed run and another program's.
- Where a 5450 cannot be deleted, the 5445 of its family stay too, since without
  them it would also refuse this node's own prefixes and the carve-outs. That
  happens beside another program's rule that Linux would delete in its place.
  [The log](#watching-it) names each rule that stays. No later try of a node
  without `cap.table` deletes it. Once the chains are gone they only look
  whether a 5450 for `lo` still stands.
- Without `cap.table` the file names no protocol, so such a start looks for the
  rules under the default 155 alone. Those a run wrote under another protocol
  stay.
- A 5450 for `lo` that stays refuses the traffic of the host that no rule ahead
  of it takes. A node with no `cap.table` tells of one under any protocol. One
  with `cap.table` tells of one under another protocol than its own where a pass
  asks for no kill switch or the reconciler stops. The log warns of it once,
  with the command that deletes the rule, or where that delete can take another
  rule, or the rules could not be read, the one that lists the rules at 5450.
  Then `ranet3 exit list` names the rule until it is gone, also on a node that
  is down. The rules of a daemon that holds the table `inet ranet3switch` are
  that daemon's, so neither names them, only
  [the switch](#the-kill-switchs-owner-on-linux) while its chains stand.

#### An upgrade with the kill switch on Linux

A version from before `inet ranet3switch` that was killed, or whose mesh failed,
leaves chains that a newer one does not touch. A newer one also refuses a file
with `fallback = "none"` and no `default`, as
[the reference](configuration-reference.md#capexit) says, and the host is then
off the mesh. Change such a file in step 4 and not ahead of it, since the older
version can refuse a key it does not know. Hand the switch over clean before the
upgrade:

1. Run `uname -r` and check that it names Linux 5.12 or later. Do not go on
   below that: the newer version refuses every start that asks for the switch
   there, which would leave the host off the mesh and without the switch.
2. Have the console of a remote host at hand, since a rule that stays can end a
   login from the LAN too, as step 3 says. Connect to the host over its uplink
   or its LAN and not over the mesh, since the next command ends the mesh and
   the node stays down through restarts and reboots until step 5. It takes the
   switch away as well, and from then until step 5 the host's own traffic leaves
   by its own routes. That command needs a running daemon, so start the older
   version first if it does not run. Where it does not start, delete its chains
   and rules as
   [the next section](#an-older-kill-switch-that-still-stands-on-linux) gives.
   Then run `ranet3 down`.
3. Run `nft list table inet ranet3` and check that it shows none of the chains
   `fallback`, `output` and `routed`. A table that is not there is as good. The
   answer of `ranet3 down` alone does not show this: on a healthy node it comes
   before the chains are deleted, and it does not report a delete that fails.
   Then run `ip rule` and `ip -6 rule` and check that neither shows a rule at
   5445 or 5450 under `cap.table.proto`, `proto 155` at the default. A 5450 for
   `lo` that stays refuses the host's own traffic, the replies to a login from
   the LAN among it, and one for another link what that link forwards. Where a
   chain or such a rule still shows after a few seconds, the log says why. Do
   not go on before it is gone.
4. Stop RANet3. Change its file where the newer version needs it, then upgrade
   RANet3 and start it again. The node stays down.
5. Run `ranet3 up`, and check that `ranet3 status --long` names the switch
   `holding` or `passing`.

A clean stop of the older version deletes its chains too. A service manager that
kills a slow stop leaves them, so check as in step 3 before the new version
starts.

#### An older kill switch that still stands on Linux

A start of the newer version that asks for the switch then exits 1, and the log
says that the kill switch that stands `does not carry this version's mark`.
Until someone deletes it or the host reboots, the older switch stays as it is.
Nothing says that it still holds the host's traffic. Its chains pass at most
what [its lines](#the-kill-switch-on-linux) name, such as the LAN and the
services `inbound` lists. Whether those work is up to the rules as well: where
5450 for `lo` stands without 5405 and 5410 ahead of it, they do not, but for the
prefixes of 5445. The mesh does not run, so have the console of a remote host at
hand.

1. Make sure that no other RANet3 runs on the host, an older version above all.
   One that runs has to be stopped first, and a clean stop deletes its switch.
2. Look with `ip rule` and `ip -6 rule` which rules at 5450 stand. Once the
   chains are gone and until step 3 has written the switch,
   [they alone refuse](#the-switchs-rules-after-a-killed-run), and where none
   stands, as after a stop that withdrew it, the host's traffic leaves by its
   own routes. Leave them and those at 5445 as they are, since the start of step
   3 takes both over. Then delete the chains with the commands the log gives:
   `nft delete chain inet ranet3 routed`,
   `nft delete chain inet ranet3 fallback` and
   `nft delete chain inet ranet3 output`.
3. Start RANet3 again. It writes the switch, and brings the rules of
   `cap.table.proto` to what that start asks for. On a node that was taken down
   `ranet3 up` does that. Check that `ranet3 status --long` names the switch
   `holding` or `passing`.

To open the host instead, delete the rules at 5445 and 5450 first and the chains
behind them, as [the switch's lifetime](#the-kill-switch-on-linux) gives.

Where that start no longer asks for the switch, the rules at 5445 and 5450 stay,
and its log names them. It gives the commands that delete them, but for a family
where another program's rule stands ahead of one of them, which the command
would take.

#### Ways out of a refused start on Linux

[The switch's lifetime](#the-kill-switch-on-linux) gives which chains and rules
a refused start leaves, for a refusal before the reconciler's first pass and for
one at it. While every start is refused no daemon answers `ranet3 down`. The
ways below are for a switch this version wrote. One an older version left has
[a way of its own](#an-older-kill-switch-that-still-stands-on-linux).

Two ways keep the switch, or write it again, where the start still asks for it:

- Remove the cause the log names and start RANet3 again with the same file. A
  first pass that does not refuse the start in its turn takes the chains over
  and brings the rules to what the start asks for. This is the safer way.
- Past a refusal of [sourced routing](#sourced-routing-on-linux), start RANet3
  with a file without `cap.table.sourced`. Its first pass takes the chains over
  too, or writes them where they are gone. The sourced rules and filter an
  earlier instance left stay as they are, and no pass brings them up to date.

The others end the switch. Unless a rule still refuses it, what the mesh does
not carry then leaves by the host's own routes, the uplink's default among them:

- A `ranet3 down`, once one of the two ways above has a daemon running,
  withdraws the chains and the ordinary rules. It leaves the down set, which
  refuses the overlay's destinations, and the sourced protection.
- A start that is not refused in its turn and asks for no switch, with
  `fallback = "uplink"`, to direct egress or without `cap.exit`, deletes the
  chains and brings the ordinary rules to what it asks for. Without `cap.table`
  it deletes the chains and
  [the switch's rules](#the-switchs-rules-after-a-killed-run), and the other
  rules stay.
- On a node that is down, where a chain stands, a start that gets as far as
  building the node deletes the chains and
  [the switch's rules](#the-switchs-rules-after-a-killed-run), whatever it asks
  for. With `cap.table` its first pass then puts the down set in place of the
  ordinary rules, unless a failure of sourced routing ends it first. A start
  that runs no pass, since a later part refuses it or its file has no
  `cap.table`, leaves the other rules.
- With RANet3 stopped, the operator deletes the switch by hand, as
  [the switch's lifetime](#the-kill-switch-on-linux) gives. After a stop that
  withdrew the ordinary rules, as at a refused first pass, its chains are all
  there is to delete, and the down set stays. Where the rules stayed, the
  switch's own go first and the chains behind them. The other rules of the
  protocol stay, and with them the hold on the overlay.

#### Mode 3 on Linux

With a path [chosen](#choosing-the-exit) the host's traffic that only a default
would carry leaves by the one exit the path names, and a route the mesh holds
that [counts as no default](#routes-that-count-as-a-default) is followed as in
mode 2. Mode 3 is [exit mode's](#exit-mode-on-linux) rules, family by family,
with the path in place of the mesh's choice of default:

- The reconciler installs no learned route that
  [counts as a default](#routes-that-count-as-a-default), so the kernel sends
  nothing of the host's by another exit's default or `/1` pair. It installs two
  steered defaults instead, `0.0.0.0/0` and `::/0` out of the tun, while every
  segment of the path resolves to a peer through its own `/128`, the entry whose
  prefix is the segment, or for a segment after the first to this node, looked
  up from the path's outer source. The capture hold of
  [limits](design/limits.md#routes-that-carry-the-hosts-own-traffic) applies to
  them as to any route that counts.
- A pass that finds a segment of the path unresolved, with no route, held, this
  node's own as the first, reached only through a route that counts, or by no
  route of its own, withdraws both, and the first pass that finds every segment
  resolved installs them again. Each change is logged and recorded as
  `kernel.path`.
- A packet the steered defaults send into the tun is steered along the path by
  [the tun read](#transit), from the outer source
  [the configuration reference](configuration-reference.md#capexit) gives. A
  packet whose first segment the tun read reaches by no route of its own is
  answered as one with no route to that segment. Through a route that counts,
  the exit behind it would egress the packet where the segment lies outside the
  overlay and answer it inside, and through another node's subnet that node may
  hand it to its own host.
- An `End` drops a packet whose next segment only a route that counts reaches,
  as [local segments](segment-routing.md#local-segments) gives. A waypoint that
  loses the exit's `/128` while this node still reaches the exit's segment, and
  whose table then reaches that segment through another node's subnet, a route
  that counts as no default, sends the host's packets on to that node. This node
  reads each segment in its own table, so nothing withdraws the steered defaults
  then, and before typed SIDs no node can tell an exit's segment from a subnet's
  address.
- While the path is down, the host's traffic meets
  [the kill switch](#the-kill-switch-on-linux), its state passing while the
  steered defaults are installed and holding while they are withdrawn. With
  `fallback = "uplink"` written, the host's traffic leaves by main while the
  path is down and after the daemon is killed, as in mode 2.

#### Where a lookup ends on Linux

These tables are where an ordinary lookup ends under the derived rules, and the
other pages link here for it. They hold where `cap.table` is written and the
reconciler is enabled, with every rule of the reconciler's last pass in place,
no rule of another program in the policy database, and no route of another
writer in `cap.table.id`'s table. Where a lookup ends while a node is down is
[the overlay while a node is down](#the-overlay-while-a-node-is-down).
`ranet3 debug route` names the rule and route a lookup of one packet ends on, as
[debugging](development/debug.md) describes.

Where that does not hold, the reconciler does this:

- A pass adds each `nop` before the `goto` that lands on it. Where a `nop`'s add
  fails, or another program deletes it, the kernel passes its `goto` over, as it
  would a missing one (net/core/fib_rules.c:324-330 at Linux `940de590`, where
  the walk passes a `goto` whose target is unresolved, and :936-944 and
  1078-1098, where an add and a delete leave it so), so a marked lookup meets
  that block's lookups as an unmarked one does until a later pass adds the
  `nop`.
- The reconciler never removes another writer's route from its table. It warns
  once at startup where another writer's unicast route is in its table, and once
  for each route it would install whose key another writer holds. The rows below
  leave such a route out.
- The gotos jump from 5100 to the first rule at 5190 and from 5400 to the first
  rule at 5490, so another program's rule at 5101 to 5189 or 5401 to 5489 meets
  only unmarked lookups, and one at 5190 or 5490 meets marked ones, ahead of the
  reconciler's `nop` where it was added first. Another program's `goto` that
  lands among the reconciler's rules goes on from the rule it lands on.
- Another program's rule ahead of 5100 can take any lookup it selects, a marked
  one among them, before the reconciler's rules see it. The reconciler asks the
  lookups [sharing a host](coexistence.md#another-programs-rules) describes, an
  overlay prefix's and each live session's send under the mark, and reports such
  a rule where it takes one of them, as [watching it](#watching-it) lists.

[Sharing a host](coexistence.md#another-programs-rules) gives how another
program's rule changes where a lookup ends, with the layouts measured.

- A lookup is marked when its mark is exactly 0x72, which RANet3's underlay
  sockets carry where the process may set it, as
  [sharing a host](coexistence.md#the-underlays-mark) says. Any other mark, such
  as kube-proxy's 0x4000, counts as unmarked.
- A lookup carries a source where its socket is bound to an address, or an
  earlier lookup gave it one, such as at a connect. A datagram of a socket bound
  to no address carries none, but over IPv6 the kernel looks a lookup with no
  source that the walk refuses up again from the source it then picks
  (`ip6_dst_lookup_tail`, net/ipv6/ip6_output.c:1147-1188 at Linux `940de590`),
  and that lookup ends by the rows as one from that source: at L11 where the
  source is one of this node's own prefixes and no row before L11 answers it,
  and refused again where L4, L7 or L9 refused it. A forwarded packet is an
  unmarked lookup carrying its own source.
- The mesh's longest match is the longest ordinary route of `cap.table.id`
  covering the destination, a hold or a throw among them. Nondefault sourced
  IPv6 entries are absent there. The [sourced path](#sourced-routing-on-linux)
  keeps their destination-first ordering and can answer ahead of the ordinary
  rules below.
- Within a table the first row that matches gives where the lookup ends. Each
  row holds for both families unless it names one.

A lookup bound to no device:

| Row | Destination                                                                                                                            | Lookup                                              | Where it ends                                                                            |
| --- | -------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------- | ---------------------------------------------------------------------------------------- |
| L1  | an address of the host's own                                                                                                           | any                                                 | the local table at 0, which delivers it on the host                                      |
| L2  | any other                                                                                                                              | marked                                              | main at 32766, since the gotos at 5100 and 5400 skip every rule reading the mesh's table |
| L3  | inside `overlay`, where the mesh's longest match is a route                                                                            | unmarked                                            | 5110, into the tun                                                                       |
| L4  | inside the overlay, where the mesh's longest match is a hold                                                                           | unmarked                                            | 5110, refused                                                                            |
| L5  | inside the overlay, where the mesh's longest match is a throw or the table holds nothing for it                                        | unmarked                                            | on through the rows below, as for a destination outside the overlay                      |
| L6  | outside the overlay, under a route of main longer than /0                                                                              | unmarked                                            | 5410, by main's route, whatever the mesh's table holds for it                            |
| L7  | outside the overlay, where main's best default is an `unreachable`, `blackhole` or `prohibit` route                                    | unmarked                                            | 5410, refused, whatever the mesh's table holds and whatever the source                   |
| L8  | outside the overlay, where the mesh's longest match is a route longer than /7 for IPv4 or /15 for IPv6                                 | unmarked                                            | 5420, into the tun                                                                       |
| L9  | outside the overlay, where the mesh's longest match is a hold                                                                          | unmarked                                            | 5420, refused                                                                            |
| L10 | outside the overlay, where the mesh's longest match is a throw                                                                         | unmarked                                            | past 5420 and 5430 to main at 32766                                                      |
| L11 | outside the overlay, where the mesh's longest match is a route of /7 or shorter for IPv4 or /15 or shorter for IPv6, such as a default | unmarked, from a source in this node's own prefixes | 5430, into the tun                                                                       |
| L12 | outside the overlay, any other                                                                                                         | unmarked                                            | main at 32766                                                                            |

- L3 and L5: every overlay prefix has a hold of its own, or where a carve-out
  equals it, in its place that carve-out's throw or the mesh's own route at it,
  the throw where the carve-out is an address `cap.table` assigns this node. So
  inside the overlay the mesh's longest match is never a route shorter than the
  prefix. Without `overlay` no destination is inside the overlay.
- L5: a [carve-out](antispoof.md#carve-outs)'s throw is the mesh's longest match
  for an address of the carve-out no route of the mesh holds, so a lookup to the
  link's gateway or neighbor ends at L6 by main's route for the link.
- L4, L7 and L9: a skipped length never skips an `unreachable`, `blackhole` or
  `prohibit` route. That is why the reconciler installs no hold of a route that
  counts.
- L10: the throw is this node's own prefix outside the overlay. Main's route out
  of the uplink for the host's subnet, its LAN or a prefix `cap.egress`
  advertises has already answered at L6.
- L11: an exit installs no learned route that counts, so on an exit no lookup
  ends there. With a path chosen,
  [its own rules](#an-exits-own-connections-on-linux) take the place of L11.

With [exit mode](#exit-mode-on-linux), in a family the tun holds an overlay
address of, these rows hold for an unmarked lookup, the host's own and a `fib`
expression's check carrying `iif lo` and a forwarded one the link it arrived on.
In a family it holds none of, the rows above hold alone.

| Row | Lookup                                                                                                                                    | Where it ends                                                                                                   |
| --- | ----------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| E1  | the host's own, from an address of a link outside the mesh outside the overlay and this node's own prefixes, that L3 and L4 do not answer | 5405, by main's route, ahead of L6 to L11                                                                       |
| E2  | one carrying `iif lo`, from a network 5435 selects of a link `forward` leaves out, where L12 held                                         | 5435, by main's route                                                                                           |
| E3  | the host's own, or one arriving on a link `forward` expands to, where L12 held                                                            | 5440, into the tun by the mesh's route, refused by its hold, and on to main at 32766 where it holds neither one |
| E4  | any other, where L12 held                                                                                                                 | main at 32766, as L12                                                                                           |

- E1: the mesh's subnet, which L8 sends into the tun, leaves by main too, so a
  service bound to the uplink's address answers by the uplink.
- E2: the lookup is a `fib` expression's reverse path check of a reply main
  routes to that link. Without it the check would find the tun at E3 and drop
  the reply.
- E3: the mesh's default, which 5420 skips at L11, answers here for each source
  it holds, and beside one from a source prefix
  [the route for a send with no source](#a-send-with-no-source-in-mode-2)
  answers that send. A throw goes on to main.
- Under [the kill switch](#the-kill-switch-on-linux), E3's lookup goes on to
  5445 rather than main: to one of this node's own prefixes or a carve-out it
  ends by main's route there, and any other ends refused at 5450. E1 and E2
  still end by main, and meet the switch's chains.
- On an exit with a path chosen none of E1 to E4 holds. TCP and UDP that
  [its own rules](#an-exits-own-connections-on-linux) select end in the tun by
  the path's default, and every other lookup ends as L12.
- [A captured steer entry](#captured-steer-entries-on-linux) takes the place of
  L8 to L12 and of E2 and E3 for what the host itself sends to its `to`, from
  the sources its rules select: such a lookup ends in the tun at 5412 or 5416.
  L6, L7 and E1 answer ahead of it.

A lookup bound to a device, such as by a socket bound with `SO_BINDTODEVICE`,
ends by the rows above with these changes. An address of the host's own ends at
L1 only for a lookup bound to the device that holds it.

| Row | Bound to   | Family | Where it ends                                                                                                                                                                                                                                                                                                              |
| --- | ---------- | ------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| B1  | the uplink | IPv4   | the walk counts only a route out of the uplink, so a route of the mesh never answers. Main's route answers at 5410 or 32766, and where the walk meets a hold first, the overlay's behind a live route of the mesh among them, or a refusal, or no route, the packet goes onto the uplink's link for the destination itself |
| B2  | the uplink | IPv6   | the walk counts only a route out of the uplink, so neither a route of the mesh nor a hold answers. Main's route answers, and with none the lookup is refused                                                                                                                                                               |
| B3  | the tun    | IPv4   | into the tun, by the mesh's route where the walk meets one, and onto the tun's link where it meets a hold, a refusal or no route                                                                                                                                                                                           |
| B4  | the tun    | IPv6   | the walk counts only a route out of the tun, so a hold is passed over for a shorter route out of the tun, the mesh's at 5110, at 5420 where it is longer than /15, or at 5430, or main's at 5410. With none the lookup is refused                                                                                          |

B1 and B2 are a declared limit, also listed in
[limits](design/limits.md#routes-that-carry-the-hosts-own-traffic) and
[the protocol deviations](design/protocol-deviations.md#updates-and-requests).
Such a packet never enters the mesh, and an application that binds the uplink's
device asked for the uplink. Over IPv4 a packet B1 puts on the uplink's link for
a held destination went by main's route before RANet3, and a host of that link
holding the address receives it.

A pass derives the rules again from what the mesh holds, so a prefix this node
starts announcing, or a reload moving the overlay, moves them in the next pass.
Each `nop` goes in before the `goto` that lands on it. A rule another program
deletes comes back within a second, as
[sharing a host](coexistence.md#routes-on-linux) describes. `ranet3 debug rules`
lists the rules the reconciler derives beside every rule the kernel holds.

Protocol 155 differs from BIRD's 12 and babeld's 42. The reconciler asks for
each route exclusively. A key another writer already holds stays as it is, and
the reconciler warns once. Linux logs
`kernel is leaving a route that another writer holds`. macOS logs
`kernel is leaving a route that another program holds`, or for a member of the
zero-free cover the line [the cover](#the-zero-free-cover-on-macos) gives.

Some routes are never installed:

- a prefix lying wholly in a range `overlay` refuses, such as `ff02::/16`,
  `169.254.0.0/16` or `0.0.0.0/8`, with the warning
  `kernel is not installing a prefix the mesh cannot carry`. A route that only
  holds such addresses, such as `128.0.0.0/1`, is installed as any other
- source-specific IPv4 routes, with the warning
  `kernel cannot install source-specific IPv4 route`

The mesh's own table still holds both kinds and forwards a source-specific IPv4
route, while a destination of the first kind meets the checks
[transit](#transit) lists.

### When a pass runs

A pass applies, in order, the addresses, the routes and the rules. It removes
what the mesh no longer wants before it installs. A pass that applied all 3, and
the kill switch where it asks for one, without error then asks the lookups
[sharing a host](coexistence.md#another-programs-rules) describes, on macOS the
overlay's alone. A pass that failed earlier asks none, and it and a pass whose
lookups failed keep the last answers. A lookup found taken fails the pass, as
lookups that cannot be asked do. A failed delete of the switch warns without
failing a running pass, but counts as an error on withdrawal. On Linux a pass
that cannot read [whose switch it is](#the-kill-switchs-owner-on-linux) fails,
also where its exit asks for none. [Sourced routing](#sourced-routing-on-linux)
gives the order for the mirror, its rules and its own lookups.

- A change in the mesh, or a kernel notification, starts a pass 250 milliseconds
  later. Changes in that window join the same pass. On Linux the notifications
  are a route of the mesh's table coming or going that the reconciler did not
  write itself, a rule of the reconciler's protocol going that it did not delete
  itself, and an address of the tun coming or going, another writer's among
  them, and another writer deleting the table `inet ranet3` or setting a flag on
  it, or changing the kill switch's chains and sets or the sourced filter's
  chains in it, while the reconciler writes them. On macOS they are a route of
  the utun, or of `lo0`, where the holds and the kill switch's rejects are,
  coming, going or changing, another writer's among them.
- A periodic pass runs every `cap.table.reconcile` (30 seconds by default) and
  corrects drift.
- A failed pass is retried after 1 second, doubling up to the periodic interval.
  So is one that could not delete the kill switch, and one that found a key
  [the exit needs](#how-a-change-goes-in) held by another program. Any other
  route left out for such a key is tried again at the next pass and starts none.
- On macOS each try of a reload or an `exit use` that
  [waits for the kill switch](#the-kill-switch-on-macos) starts a pass.
- While the last pass wanted a route that
  [counts as a default](#routes-that-count-as-a-default), a pass runs one
  `cap.table.grace` after the most recent pass that found a session live, so
  those routes leave on time once no session is live.
- An accepted [table change](reloading.md#captable) wakes the reconciler. So
  does a command that [changes the exit](#choosing-the-exit), and a start or
  stop of the reconciler. For repeated commands see
  [`down`](control-socket.md#taking-a-node-off-the-mesh) and
  [`disable reconciler`](control-socket.md#acting-on-a-running-node).
- A change of a default or an address the network watch reads starts a pass. So
  does a change of links alone, a link coming, going, giving its name to another
  interface or moving a prefix or a far end, since the
  [carve-outs](antispoof.md#carve-outs) follow the links. With `cap.exit` on
  Linux that pass also expands `forward` again and derives 5405, 5435 and 5440
  from the links as they are. A change of links alone probes no session.
- On macOS a read of the host's routes by
  [the selection](#the-underlays-interface-on-macos) that finds them changed
  starts a pass at once, and so does each change of the addresses the underlay
  sends to: a reload that changes the trust document's literal endpoints, a
  dialer's first resolution or one to another address than its last, a dialer
  that ends after resolving, and a session that starts, ends or moves to another
  endpoint.

See [the control socket](control-socket.md#acting-on-a-running-node) for what
`ranet3 disable reconciler` withdraws. A start by `ranet3 enable reconciler`
applies the table in force, asynchronously where it has no sourced key. Both
commands are refused on a node with no `cap.table`.

### The overlay while a node is down

On Linux, taking the node down with `ranet3 down` or stopping the daemon,
including after a mesh failure, requests the down set unless
`ranet3 disable reconciler` stopped the reconciler first. The down set goes in
first in the ordinary withdrawal, which
[sourced withdrawal](#sourced-routing-on-linux) can prevent. It has 2 rules for
each prefix of `overlay` but one a [carve-out](antispoof.md#carve-outs) equals,
in its family and carrying `cap.table.proto`. Here `<n>` is the prefix's length.

| Priority | Rule                                                  | What it does                                                           |
| -------- | ----------------------------------------------------- | ---------------------------------------------------------------------- |
| 32764    | `to <prefix> lookup main suppress_prefixlength <n-1>` | main's table to the prefix, its routes shorter than the prefix skipped |
| 32765    | `to <prefix> unreachable`                             | refuses the rest with `Network is unreachable`                         |

32765 goes in first, so once its add succeeds no lookup meets 32764 alone. Both
sit just ahead of the kernel's rule for main at 32766. Another program's rule
ahead of 32764 answers first, as
[sharing a host](coexistence.md#another-programs-rules) gives. Past those rules,
a lookup to an overlay destination ends at 32764 at a route of main as long as
the overlay prefix or longer, and otherwise at 32765. Where overlay prefixes
nest, main's route as long as the shorter prefix answers an address in the
longer one at the shorter prefix's 32764. Main's default and a shorter route of
main covering the prefix are refused like the rest. A prefix a carve-out equals,
such as one the uplink's own network covers, gets no rules, as it gets no hold
while the node runs, so its addresses go onto the carve-out's link while down as
they do then. A reject route of main, `unreachable`, `prohibit` or `blackhole`,
ends the lookup at 32764 at any length, shorter than the prefix too, and refuses
it there with its own error, `No route to host`, `Permission denied` or
`Invalid argument`, in place of `Network is unreachable`, since the kernel skips
a shorter route only where its lookup found one to send by. A `throw` route of
main goes on to 32765. A destination outside `overlay` meets neither rule, and
nothing is written into main. An IPv4 socket bound to a device, by
`SO_BINDTODEVICE` or `ping -I`, whose lookup 32765 refuses sends on-link out of
that device all the same, as it does while the node runs. An IPv6 socket bound
to a device meets the refusal.

Once the down set is in, the stop deletes the other ordinary rules from the last
priority to the first, each `nop` just after its `goto`, and then the ordinary
routes and addresses. Every ordinary rule of the running node that looks main up
goes before 5110, so until 5110 goes a lookup to an overlay destination meets
the mesh's table as it does while the node runs, and after it the down set. An
ordinary lookup outside `overlay` meets the rules not yet deleted and then main
at 32766.

Where the down set lacks a rule or keeps an obsolete one, or an ordinary rule
cannot be deleted, the stop leaves that family's ordinary routes and each of its
ordinary rules not yet deleted. Its error names each family kept, both where the
listing of ordinary rules fails, but where
[no daemon is known to manage](#the-kill-switchs-owner-on-linux) the kill
switch, this one included. There the stop then withdraws nothing, and adds the
down set as it ends, if the rules list by then. A `ranet3 disable reconciler`
leaves the same where listing or deleting them fails. A stopped reconciler tries
again on its retry. On its last withdrawal the reconciler tries again, then
lists the rules and tries to mend the down set where asked, even if sourced
withdrawal stopped it before the ordinary rules. This includes rules another
writer deleted in between. Each lookup goes in only while its own refusal
stands. If a refusal cannot be established, the stop deletes its lookup,
including one already standing before the stop. That delete reads the rules
first, as every delete of a rule does, and is refused where it cannot read them
or where it would take another writer's rule. A refused or failed lookup
deletion is reported, and a lookup left without its refusal answers nothing its
whole pair would not answer. During a stop, if 32765 is lost after its last
confirmation, by a foreign root writer or during a crash in the transition, and
the kernel refuses to add it again and to delete the 32764 lookup, the daemon
reports both errors and exits 1. Once the tun closes, overlay destinations of
that family may follow main's default. Restore the 32765 refusal ahead of 32766
for each affected prefix, or start the daemon to establish it. Keep uplink
traffic isolated until then. That last pass does not retry, so what its
withdrawal could not delete stays, apart from the routes through the tun, which
go with it.

While the reconciler is stopped, each of its passes, at each wake, the sweep,
the retry, a verb, a reload and a change of the network or the endpoints among
them, tries withdrawal again. When it reaches the ordinary rules and routes it
lists them again and asks only for the down set of the `overlay` in force,
unless `ranet3 disable reconciler` stopped it. Each such pass reads the
carve-outs from the links as the network watch last read them, so a link that
comes or goes while the node is down moves the pair of each prefix it holds
whole at the next pass that reaches it. A down set another writer deletes while
the node is down goes back in at the next successful withdrawal that calls for
the down set. After a stop of the daemon no pass runs, so a carve-out's link
lost after the network watch's last read before the stop leaves its prefix to
main's routes, main's default among them, until the next start, and a prefix
that a link coming up after the stop covers by a shorter network stays refused
until then. A rule of the down set another writer deletes after that stop, as
systemd-networkd does where [sharing a host](coexistence.md#routes-on-linux)
gives, stays out until the next start too. Where that writer deletes the 32764
of a prefix alone, that prefix's 32765 still refuses its addresses, unless a
rule ahead of it answers first, the 32764 of a shorter prefix where prefixes
nest among them. Where it deletes the 32765, a lookup to an address of the
prefix can reach main's routes, main's default among them, unless the pair of
another prefix of the down set that holds the address, or a rule ahead of 32765,
answers it first.

After a stop, an IPv6 route exception for an address of a prefix the down set
holds passes 32764, so the host's packets to that one address leave by main's
route to it, or by the target of the redirect that made it. A `Packet Too Big`
makes one while main answers the address, its default route among them, whether
or not the node sent the packet it quotes. It lasts until
`net.ipv6.route.mtu_expires` runs out from its making, 10 minutes by default. A
router's redirect makes one too, which goes 30 to 60 seconds after its last use,
so one the host keeps sending through stays. A redirect the host takes while the
node runs makes one for an overlay address as well, the mesh's or one the hold
refuses, which no lookup meets while 5110 stands and which passes 32764 once the
node stops, through the redirect's target, for up to 60 seconds after its last
use. `ip -6 route flush cache root <prefix>` clears the exceptions inside an
overlay prefix alone. The flush after a stop clears those a redirect made while
the node ran too. While the down set stands main answers an address of its
prefixes only by a route as long as the prefix or longer, and a start that has
not finished adds no rule that looks main up, so no exception is made by a
shorter one, and one flush after a stop lasts until the next start. IPv4's are
refused.

A start that finds the down set a stop left, and no running rules beside it,
keeps the down set until it has finished, also where its listing of the tun's
addresses fails. Until then it adds no rule that looks main up, and no rule that
sends a lookup into the mesh but the lookup at 5110 of an overlay prefix where a
route of the reconciler's at the prefix itself stands: its hold, a carve-out's
throw, or the mesh's own route there. It adds the pair of an overlay prefix a
reload added, 32765 first. It deletes the pair of a prefix a reload removed or a
carve-out now equals, 32764 first, and its 32765 only once a pair that stands
covers each prefix of the down set it overlaps, the prefix's own or that of an
overlay prefix that holds it. An add of a pair that fails is reported, and the
next pass adds it again. A pass that replaces or deletes a prefix's hold or the
mesh's own route at the prefix, or adds a throw inside it, first deletes that
prefix's 5110, so beside an exit default no lookup to the prefix goes into the
mesh while no route at the prefix itself holds it. Under `fallback = "none"` the
start adds 5490, 5400 and 5450 right after those pairs and before any address or
route write, whether the kill switch holds or not, 5450 for `lo` and for each
link `forward` expands to then. A link `forward` names that appears later gets
its 5450 at the next pass, and until then its traffic leaves as a completed down
sends it. A pass that cannot list the rules adds the three all the same, before
any address or route write, as a stop adds its down set where its listing fails
and a daemon is known to manage the kill switch, whether or not it can list the
tun's addresses. The kernel answers the add of one that stands with `EEXIST`,
which the reconciler takes as done, so none stands twice.

While a start has not finished, each kind of traffic gets, in every mode:

- A lookup to an overlay destination meets the hold at 5110, which refuses it
  (`EHOSTUNREACH`), or at a prefix a carve-out equals the throw, which sends it
  on to main, and a destination the mesh routes goes into the mesh there. Where
  5110 is not in, the down set answers it as a completed down does, but under
  `fallback = "none"` 5450 refuses the host's own lookup and each forwarded
  link's first. The underlay's marked packet passes 5110 and 5450 and meets
  32764, which answers it by a route of main as long as the prefix or longer,
  and otherwise 32765. Under `fallback = "none"`, where the add of 5490 fails
  and 5400 lands, the kernel passes the goto at 5400 over, so the marked packet
  of that family meets 5450 and is refused, the daemon's own underlay traffic
  among it, until a pass adds 5490. That holds for a pass that cannot list the
  rules as for a start that can.
- In mode off and under `fallback = "uplink"` a destination outside `overlay`,
  the host's own send, its reply from the uplink's address and what a link
  forwards leave as a completed down sends them, by main, the host's send from
  its own prefix and a subnet only the mesh's table holds among them.
- Under `fallback = "none"` 5450 refuses with `ENETUNREACH` every lookup of the
  host's own and of each link `forward` expands to that the down set and 5110
  leave to it: the host's send outside, the reply to an inbound connection
  `inbound` exempts, a carve-out's neighbor and the LAN `forward` names. A link
  `forward` leaves out keeps main. That is the cost of a start under `none` that
  has not finished. Where the add of 5450 fails, a destination outside `overlay`
  leaves by main as a completed down sends it until a pass adds 5450, with the
  kill switch alone in its way, and the status and the log report the failed add
  without saying whether the switch holds.

A start finishes once a pass has listed the routes, every hold stands and every
rule the start keeps stands. In each family it then adds 5490 and 5400 where
they are not in, then 5405, 5410, 5429, 5435 and 5445. Where one of those adds
fails, or one of them does not stand once all are written, the pass deletes what
it added, last first, and the down set stays whole until a later pass finishes.
A rule whose delete fails too stays beside the down set, owed in the status and
named in the warning, and each pass deletes it first until one does. Once every
one of them stands, each pair goes, 32765 and then 32764, then 5420, 5430, 5440,
and 5450 where it is not in. From then on the pass deletes none of the running
rules: a delete of the down set or an add that fails is owed, and every pass
writes it again. Until they all stand no destination outside `overlay` leaves
another way than a completed down sends it. For a destination an old pair
covered, where the restart keeps `cap.table.proto` and no carve-out equals the
prefix at the start, a lookup meets the mesh's table or the down set throughout
a restart. A prefix a reload added gets its pair at the first pass, and until
its 32765 is in, a lookup to it leaves by main's route that holds it. A prefix a
carve-out equals has no pair, so a lookup inside it that no rule of the start
answers meets main and leaves by the carve-out's link, as the running node sends
it. A reload while the node is down that changes `overlay` writes the down set
of the new prefixes in the same order, so the 32764 of an old prefix that
overlaps a new one goes ahead of the new pairs.

With [a captured steer entry](#captured-steer-entries-on-linux) such a start
adds 5418, 5411, 5414, 5412 and 5416 in this order behind 5420. What the
paragraph above says of 5420 to 5450 holds for them too.

Two cases stay as they are. Under `fallback = "none"`, a pass that cannot tell
whether those adds stand and whose delete of a 5410 fails too leaves that 5410
beside the down set until a later pass deletes it, owed meanwhile: a subnet main
holds by a route longer than its default leaves by that route, as a completed
down sends it, where 5450 would refuse it. A process that starts after a pass
whose deletes of the down set and whose adds after them all failed finds the
down set and none of 5420, 5430 and 5440 beside it, and starts as after a stop.

A completed withdrawal after `ranet3 disable reconciler` clears the down set
with the rest. No stop after it asks for one until `ranet3 enable reconciler`
succeeds. A reboot clears the down set. A `SIGKILL` adds none and leaves the
kernel as that instant had it, a pass's or a stop's writes in part among them,
but the routes the tun takes with it.

A start with no `cap.table` deletes no rule of the down set, only
[the kill switch](#the-kill-switch-on-linux) an earlier instance left. It warns
once, as [watching it](#watching-it) gives, of each such rule at a prefix of its
`overlay` under protocol 155. A rule left under another protocol, after a change
of `cap.table.proto`, or at a prefix the file no longer holds goes unnamed. Such
a rule stays after an uninstall too. Where no other rule at its priority names
its prefix, since a delete can otherwise take that one, as
[the kill switch](#the-kill-switch-on-linux) gives for its own rules, each is
deleted by `ip -4 rule del priority <priority> to <prefix> protocol <proto>`, or
`ip -6 rule del priority <priority> to <prefix> protocol <proto>` for an IPv6
prefix.

The `Kernel` row of `ranet3 status` always counts installed, skipped, refused
while down and owed writes, even when each is zero. Refused while down counts
distinct overlay prefixes whose down-set rules the last pass found standing, not
refused packets. When the listing failed it says `unknown refused while down`,
and `kernel.held_unknown` in JSON is true. `status --long` carries the last-pass
detail, and `kernel.owed` lists each owed write in JSON. The warning also lists
them once each time the list changes. Beside a running set a delete of the down
set is owed by prefix, `delete the pair of <prefix> (32765, 32764)` or
`delete the refusal of <prefix> (32765)`: either refuses the underlay's marked
packet to an endpoint main reaches by a shorter route, and for a prefix a reload
removed the host's own send there. An add that did not land reads
`install <rule>`. Where that rule is not 5110, 5110 answers each overlay lookup
ahead of it, so it opens no way out of the overlay. A missing 5110 lets its
prefix's lookups reach the lookups of main at 5405 and 5410, which send them by
main's routes that hold them. A rule left beside the down set reads
`delete <rule>`. `--json` always carries the count as `kernel.held`, 0 where it
is not known, and `kernel.held_unknown` true then.

### Routes that count as a default

Some routes would carry the host's own traffic into the mesh, and they count as
a default. Such a route lies outside `overlay` and is shorter than `/8` for IPv4
or `/16` for IPv6, or contains its family's unspecified address however long it
is. A default and its `/1` halves count, and so do a split internet such as four
IPv4 `/2`s or `2000::/3`, and a wide prefix such as `fd00::/8`, `fc00::/7` or an
IPv4 `/7`. A route at or longer than the floor, or inside the overlay, is a
subnet, unless it contains the unspecified address. A route lies inside the
overlay when each of its addresses lies in some entry, whether one entry holds
it or several together do. Without `overlay` no route lies inside the overlay.
macOS's interface scope applies the same test with the overlay, so a route
inside the overlay that is shorter than the floor, such as one equal to an IPv6
`/12` overlay, goes in unscoped.

The floors are `/8` and `/16` because a route shorter than either takes a share
of a host's traffic as a default does, a split internet above all, while the
subnets a mesh routes outside its overlay are longer. The unspecified address
counts at any length because a send on macOS that names its interface, as each
of RANet3's underlay datagrams without a pin does, falls back to it, as
[the zero-free cover](#the-zero-free-cover-on-macos) describes.

The reconciler installs a route that counts only after a session has been live.
It withdraws them all once no session has been live for `cap.table.grace` (10
seconds by default, 1 second at least), and restores them on the first live
session. On macOS under `cap.exit`, in a family the tun holds an overlay address
of, a route holding its family's zero address goes in as the members of the
zero-free cover it contains, as
[the zero-free cover](#the-zero-free-cover-on-macos) describes.

A session is live for 20 seconds after the last message from its peer that the
session follows, as
[endpoint updates](design/protocol-deviations.md#endpoint-updates) gives, and
for 20 to 30 seconds after the last authenticated ESP packet, as
[the design's limits](design/limits.md#ike) list. A pass that installs such a
route that [meets a send with no source](#the-kill-switchs-state), where its
listing held none, logs
`kernel is installing the routes that carry this machine's own traffic over the mesh`,
and the withdrawal of one once no session is live logs
`kernel is withdrawing the routes that would carry this machine's own traffic`.
An exit logs neither for the default it announces, which it never installs, nor
does a node whose only default is from a source prefix holding no address of it.

The reconciler never installs a hold of a route that counts, nor this node's own
prefix that counts, whatever the sessions. An `unreachable` route of that width
in the kernel would answer with an error every lookup of the host's own traffic
that ends at it, as
[where a lookup ends on Linux](#where-a-lookup-ends-on-linux) and
[on macOS](#where-a-lookup-ends-on-macos) give, while other sessions stay live,
and a retracted split internet would cut the host off there. The mesh's own
table keeps the hold, and a packet the tun hands RANet3 for an address inside it
is answered unreachable rather than following a shorter route (RFC 8966 section
3.5.4), unless a steering policy takes it or the checks at the mesh's edge drop
it, as [transit](#transit) says. A peer's packet for such an address never
reaches the host, and the [forwarding decision](#transit) answers it
unreachable. A packet the host sends or forwards for one ends as
[where a lookup ends on Linux](#where-a-lookup-ends-on-linux) and
[on macOS](#where-a-lookup-ends-on-macos) give for the routes left: by the
host's own routes, or by a shorter route of the mesh back into the tun, where
RANet3 answers or drops it the same way.
[The protocol deviations](design/protocol-deviations.md) list the departure.

A node whose `cap.route` announces, or whose `cap.egress` advertises, a prefix
that counts and is not a default makes itself an exit for that family, as if it
announced a default: every other node's reconciler treats a route to the prefix
as above. On Linux, and on macOS for a `cap.egress` advertisement, the file
still loads, and the daemon logs a warning at startup and on each reload it
applies, such as
`config: cap.route announces fd00::/8, outside the overlay and shorter than /8 for IPv4 or /16 for IPv6 or holding the unspecified address, which counts as a default and makes this node an exit for its family, as routing.md says`.
On every platform but Linux such a `cap.route` announcement, a default among
them, is refused at startup and on a reload, as
[gaps on macOS](platforms.md#gaps-on-macos) gives. A gateway to a network
numbered from `fd00::/8` that should stay a subnet router announces the prefixes
it carries, each `/16` or longer, instead.

`ranet3 exit list` lists a `/0` or the two `/1` halves one node advertises
together, and nothing else. A node whose other advertisement counts, such as
`2000::/3`, carries its family's traffic with no row there: `ranet3 routes`
shows its route, and `ranet3 whois` names the peer an address inside it takes.

### Ownership

The reconciler deletes and withdraws only what it owns. For
[sourced routing](#sourced-routing-on-linux) it checks a rule's full shape. The
protocol alone cannot distinguish a foreign lookalike. On Linux it owns the
routes in its own table that carry its protocol and leave by its tun, and its
holds and throws there. It also owns the ordinary rules of its protocol and the
addresses it added to the tun. Of the rules it owns those at 5445 and 5450 only
while it is [the kill switch's owner](#the-kill-switchs-owner-on-linux), and
then also the chains `fallback`, `output` and `routed` and their sets in the
nftables table `inet ranet3`, which it writes, reads back and deletes as
[the kill switch](#the-kill-switch-on-linux) gives. On macOS it is the routes of
its own shape out of its own utun, and on `lo0` the reject routes of the
switch's shape at the switch's keys and the overlay's, whoever wrote them, as
[the kill switch on macOS](#the-kill-switch-on-macos) gives. An address counts
as one it added only on evidence that its own request made the entry, read again
right before the delete: on Linux the exclusive add, the address notifications
from before the add until the delete, and for IPv4 the creation stamp the kernel
echoes to its request, and on macOS, where no assignment is exclusive, a listing
right before the assignment and the kernel's address events from before it until
the delete, for IPv4 with the assignment's own new address event. An IPv6
address on macOS is its own only on the utun the daemon created and holds open,
since no event proves an IPv6 entry new, and on any other device it never owns
one. A write of another writer's in the gap between one such read and the next
write is the window that remains, which
[addresses and the tun](coexistence.md#addresses-and-the-tun) spells out.
[Sharing a host](coexistence.md) describes the rules in full.

## Linux and macOS

|                                                  | Linux                                                                                                                                 | macOS                                                                                                                                                                                                                                                                                                                                                                                                                    |
| ------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Table                                            | `cap.table.id`                                                                                                                        | the single forwarding table, `id` must stay 200                                                                                                                                                                                                                                                                                                                                                                          |
| Ownership                                        | the protocol `cap.table.proto`                                                                                                        | the utun and the route's shape, `proto` must stay 155                                                                                                                                                                                                                                                                                                                                                                    |
| Metric                                           | installed                                                                                                                             | not stored                                                                                                                                                                                                                                                                                                                                                                                                               |
| Hold                                             | `unreachable` route                                                                                                                   | reject route scoped to the utun, or its pieces around the live routes inside it, and an overlay prefix's unscoped on `lo0`                                                                                                                                                                                                                                                                                               |
| A live route of the mesh inside a held prefix    | carries the host's sends to it, being longer than the hold                                                                            | where the hold is scoped to the utun and the live route is unscoped and no host route, the hold goes in as its pieces around the live route, and [holds around live routes](#holds-around-live-routes-on-macos) gives which of the host's sends the live route then carries. A live host route, a `/32` or a `/128`, answers ahead of a whole hold, as measured on darwin 27 on Apple silicon and as rows D2 and D3 give |
| Source-specific IPv6 route                       | installed with its source                                                                                                             | scoped to the utun where its source prefix holds an address of the utun, and otherwise not installed                                                                                                                                                                                                                                                                                                                     |
| A route holding an address the underlay sends to | installed, and the underlay's mark takes its datagrams past it                                                                        | the pieces of it around the address where it goes in unscoped, longer than the host's own route to it, which is not the one holding its family's zero address, in mode off and under `cap.exit` alike                                                                                                                                                                                                                    |
| A route inside a host route longer than `/0`     | installed, and the host's route answers ahead of it at rule 5410, as row L6 of [the policy rules](#policy-rules-on-linux) gives       | outside the overlay, where the host's route is unscoped and out of another interface, scoped to the utun in mode off and under `cap.exit` alike, a member of the zero-free cover among them                                                                                                                                                                                                                              |
| A `/0` default                                   | installed                                                                                                                             | scoped to the utun. Under `cap.exit`, in a family the tun holds an overlay address of, installed as its zero-free cover, unscoped                                                                                                                                                                                                                                                                                        |
| Any other route that counts as a default         | installed                                                                                                                             | scoped to the utun. Under `cap.exit`, in a family the tun holds an overlay address of, one holding its family's zero address as the zero-free cover's members it contains, and another unscoped                                                                                                                                                                                                                          |
| `cap.exit`                                       | the rules of [exit mode](#exit-mode-on-linux), `forward`, [the kill switch](#the-kill-switch-on-linux) and [mode 3](#mode-3-on-linux) | the routes of [the zero-free cover](#the-zero-free-cover-on-macos), mode 3 among them, [the kill switch](#the-kill-switch-on-macos) as reject routes on `lo0`, and `forward` and `inbound` refused, as [the configuration reference](configuration-reference.md#capexit) gives                                                                                                                                           |
| Policy rules                                     | derived and installed                                                                                                                 | none                                                                                                                                                                                                                                                                                                                                                                                                                     |
| An underlay datagram                             | marked 0x72, so its lookup ends past the mesh's routes                                                                                | names the interface the selection answers, or the source its pin holds, as [the underlay's interface](#the-underlays-interface-on-macos) says                                                                                                                                                                                                                                                                            |
| This node's own prefix outside the overlay       | throw route, for one that counts as no default, that the mesh can carry and that carries no IPv4 source                               | nothing, so a lookup for it from a socket bound to no interface and no address of the utun ends as row D2 of [where a lookup ends on macOS](#where-a-lookup-ends-on-macos) gives                                                                                                                                                                                                                                         |
| Hold of each overlay prefix                      | installed for each, but one a carve-out equals, as [carve-outs](antispoof.md#carve-outs) describe                                     | the same, on `lo0` in every mode                                                                                                                                                                                                                                                                                                                                                                                         |
| `where` in the logs                              | `table 200 protocol 155`                                                                                                              | `interface utun6`, for example                                                                                                                                                                                                                                                                                                                                                                                           |

On both platforms a route that counts as a default, the `/0` default among them,
goes in only once a session has been live, and never on an exit, in mode 3 or
while a choice is held, but for mode 3's steered defaults, as
[what it installs](#what-it-installs) says. On macOS a route scoped to the utun
reaches a socket bound to the utun or to an address of it, as
[where a lookup ends on macOS](#where-a-lookup-ends-on-macos) says. An address
the underlay sends to is a literal address of a node's endpoint in the trust
document, the address a running dialer last resolved an endpoint written as a
hostname to, or the address a live session sends to.

iOS and Android have no reconciler. [Platforms](platforms.md) covers each
platform in full.

### Where a lookup ends on macOS

macOS has no policy rules, and the reconciler writes into the one forwarding
table every program shares. A socket bound to no interface and no address of the
utun takes the longest match among the table's unscoped routes, the host's and
the reconciler's alike, but where that match leaves by the utun, as row D2
gives. A route scoped to an interface answers a socket bound to that interface,
and one scoped to the utun also answers a socket bound to an address of the
utun, which the source-specific row below relies on, but for the IPv4 TCP
connect row D6 gives. A route that counts as a default goes in only once a
session has been live, and never on an exit, in mode 3 or while a choice is
held, but for mode 3's steered defaults, as
[what it installs](#what-it-installs) says. Under `cap.exit` a family the tun
holds an overlay address of takes the second column, where a default
[mode 2 installs with no source](#a-send-with-no-source-in-mode-2) is read as
having none, and a family it holds none of is left out of the mode and takes the
first. A family the utun holds no address of at all goes in in neither, as
[the zero-free cover](#the-zero-free-cover-on-macos) gives, but for a hold with
no source at a prefix of `overlay`, which goes on `lo0` all the same. The first
row that matches gives how an entry of the mesh's table goes in:

| Entry of the mesh's table                                                                                      | Mode off                                                                                                                                    | `cap.exit`                                          |
| -------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------- |
| This node's own prefix outside the overlay, a hold that counts, or a prefix the mesh cannot carry              | nothing                                                                                                                                     | nothing                                             |
| A hold with no source at a prefix of `overlay`                                                                 | unscoped on `lo0`                                                                                                                           | unscoped on `lo0`                                   |
| A route at one address the utun holds                                                                          | nothing                                                                                                                                     | nothing                                             |
| A source-specific IPv4 route, or a source-specific IPv6 route whose source prefix holds no address of the utun | nothing                                                                                                                                     | nothing                                             |
| A hold                                                                                                         | scoped to the utun, or its pieces around the live routes inside it, as [holds around live routes](#holds-around-live-routes-on-macos) gives | the same                                            |
| A source-specific IPv6 route                                                                                   | scoped to the utun                                                                                                                          | scoped to the utun                                  |
| A route outside the overlay inside an unscoped route of the host's longer than `/0` on another interface       | scoped to the utun                                                                                                                          | scoped to the utun                                  |
| A route holding its family's zero address                                                                      | scoped to the utun                                                                                                                          | the zero-free cover's members it contains, unscoped |
| A route at a member's destination, such as a real `128.0.0.0/1`                                                | scoped to the utun                                                                                                                          | unscoped                                            |
| A route that counts as a default                                                                               | scoped to the utun                                                                                                                          | unscoped                                            |
| Any other route                                                                                                | unscoped                                                                                                                                    | unscoped                                            |

A destination takes one scoped route. The reconciler offers the entry with the
most specific source first, and leaves another entry that would go in scoped at
the same destination uninstalled, such as `::/0` beside `::/0` from a prefix of
the utun, and logs it once. Under `cap.exit`, a route holding its family's zero
address goes in as the members of
[the zero-free cover](#the-zero-free-cover-on-macos) it contains, and each
member takes the rows above, so one inside an unscoped route of the host's
longer than `/0` out of another interface goes in scoped. That row keeps the
order row L6 of [the policy rules](#policy-rules-on-linux) gives on Linux, where
such a route of `main` answers ahead of the mesh's table for every destination
outside the overlay. A route of the mesh that holds a prefix of the overlay and
lies inside such a route of the host's goes in as the pieces of it around the
overlay's prefixes it holds, each keeping the route's other fields, a member's
among them, so the pieces outside the overlay take that row. The piece at a
prefix with a hold of its own gives way to the hold, as row D7 gives, and the
piece at any other prefix goes in unscoped in both columns, as row L3 sends an
address of the overlay into the tun. The reconciler reads the host's routes from
[the selection](#the-underlays-interface-on-macos), once each pass.

A route of the mesh that goes in unscoped and holds an address the underlay
sends to, longer than the host's own route to that address, goes in as the
pieces of it around the address, unless the host's route is the one holding its
family's zero address. Each piece keeps the route's other fields, a member's
among them, and a route cut around one address goes in as at most one piece for
each bit past its length. A datagram that names the host route's interface is
looked up scoped to it by
[rt_lookup_common](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/net/route.c#L3183),
which passes over an unscoped route of another interface. A route scoped for any
reason is never cut around such an address. Where a lookup ends:

| Row | Lookup                                                                                                                                                                    | Where it ends                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| --- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| D1  | a socket bound to no interface and no address of the utun                                                                                                                 | the longest unscoped match, so a route of the mesh installed unscoped takes it into the utun wherever no longer route covers the destination, the host's or a hold or reject of RANet3's on `lo0`, as rows D7 and D8 give, but where a route scoped to the utun holds the destination, as row D2 gives                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| D2  | a socket bound to no interface and no address of the utun, for a destination under a scoped route of the mesh, a scoped hold among them, or inside this node's own prefix | the scoped route is passed over where the longest unscoped match leaves by another interface, or there is none, and D1 gives the end, but under an overlay prefix holding the destination, where row D7 gives the end. Where that match leaves by the utun, the longest route scoped to the utun that holds the destination answers instead, wider than the match or narrower ([rt_lookup_common](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/net/route.c#L3329-L3386)). The match stays where it is a host route and the scoped answer is not, or, as that source reads, where the scoped answer's destination address is all zeros and the match's is not. A scoped hold that answers ends the send as the paragraph below the table gives                                                                                                                                                                                                                                                           |
| D3  | a socket bound to the utun                                                                                                                                                | the longest route scoped to the utun that holds the destination answers it, and a scoped hold that answers ends the send as the paragraph below the table gives. Where the longest unscoped match leaves by the utun, that unscoped route answers instead where it is a host route and the scoped answer is not, where the scoped answer's destination address is all zeros and its own is not, or where no route scoped to the utun holds the destination. An overlay prefix's hold on `lo0` is passed over, as a socket scoped to the uplink passes the kill switch's rejects over ([the kill switch on macOS](#the-kill-switch-on-macos)). So for a destination whose unbound send that hold refuses, as row D7 gives, the longest route scoped to the utun that holds it answers, which in mode off may be the mesh's default, and with none the kernel has no route for it                                                                                                                                                    |
| D4  | RANet3's underlay datagram that names no source, in mode off and under `cap.exit` alike                                                                                   | names the interface [the selection](#the-underlays-interface-on-macos) answers, never the utun, and the kernel's lookup scoped to it gives where it ends                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| D5  | RANet3's underlay datagram answering from the address a peer reached, in mode off and under `cap.exit` alike                                                              | names that address as its source, and an IPv6 one also the interface holding it, or for a link-local one its arrival interface. An IPv6 one leaves by the kernel's lookup scoped to that interface ([selectroute](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/netinet6/in6_src.c#L1021)), an IPv4 one by the interface the kernel takes ([ip_output](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/netinet/ip_output.c#L707)), and either as D4 once the kernel refuses the address or the interface                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| D6  | a socket bound to an address of the utun and to no interface                                                                                                              | a route scoped to the utun answers it, a source-specific route whose source prefix holds that address among them, past an overlay prefix's hold on `lo0` but over IPv4 TCP, as [the kill switch on macOS](#the-kill-switch-on-macos) gives with where such a send goes. A scoped hold that answers ends the send as the paragraph below the table gives                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| D7  | a socket bound to no interface and no address of the utun, for an overlay destination no unscoped route of the mesh at or inside its overlay prefix covers                | the overlay prefix's hold on `lo0` refuses it with `ENETUNREACH`, while RANet3 runs and after a crash, as [the kill switch on macOS](#the-kill-switch-on-macos) gives its lifetime, or a reject of the kill switch inside the prefix does. No unscoped route of ours that comes of a route of the mesh shorter than the prefix goes in at or inside it, neither a piece of a cut around the overlay or around an address the underlay sends to, nor a half of a key of the kill switch, nor a member of the zero-free cover, as Linux's hold wins over every such route (row L4), and a route of the mesh at or inside the prefix that goes in scoped, one from a source or a hold, keeps none there, since this lookup passes it over. A route of the mesh at the prefix goes in as its two halves and wins by length, or at a `/32` or `/128` prefix as a host route beside the hold, which the kernel matches first, a route of the mesh inside the prefix wins by length, and a connected network inside it wins by length too |
| D8  | a socket bound to no interface and no address of the utun under `fallback = "none"`, for a destination no route longer than a member of the zero-free cover covers        | while no exit is live, and after a crash, the member's reject on `lo0` refuses it with `ENETUNREACH`, as [the kill switch on macOS](#the-kill-switch-on-macos) gives. While one is live the members' halves out of the utun win by length, and at a key a shorter route of the mesh's holds, that route's halves win at any time, but where a route of the host's as long as that route or longer holds the key. A member inside an overlay prefix with a hold is withheld, and a shorter route's halves at a key inside one whose hold is longer than that route give way to the hold, so there row D7 gives the end                                                                                                                                                                                                                                                                                                                                                                                                              |

A hold scoped to the utun that answers a UDP datagram refuses it with
`ENETUNREACH` where it is IPv6 from a socket bound to no address, whose source
the kernel picks
([in6_selectif](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/netinet6/in6_src.c#L1559-L1560)),
whether the hold is narrower than the longest unscoped match or wider. An IPv4
datagram, from any socket, and an IPv6 one from a socket bound to an address of
the utun enter the utun, as measured on darwin 27 on Apple silicon, and the mesh
takes such a read as
[RFC 8966 section 3.5.4's row](design/protocol-deviations.md#updates-and-requests)
gives.

#### Holds around live routes on macOS

A hold scoped to the utun refuses such an IPv6 datagram to an address the host
has not yet sent to through a live route of the mesh inside it that goes in
unscoped and is no host route, so the reconciler cuts that hold around its live
routes. Its live routes are the routes of the mesh's table inside it and longer
than it that carry traffic, scoped to the utun or not, of a family the utun
holds an address of, and from no source or from a source holding an address of
the utun. A host route is none of them, since it answers ahead of the hold, as
rows D2 and D3 give. Neither is a route the hold lies inside nor a part another
cut leaves of one, so the hold stays over such a part as Linux's does (rows L4
and L9).

The hold goes in as its pieces: the fewest prefixes that hold every address of
it outside its live routes, each a reject route scoped to the utun with the
hold's other fields. A piece gives way to another scoped route of the mesh at
its destination. The hold is cut only where one of its live routes is unscoped,
since a scoped one answers by its own length.

An unscoped live route then takes every send from each socket to an address it
goes in with that no longer hold of the mesh inside it holds, unless another
hold around it goes in whole. A longer hold inside it that the platform writes
is the route that answers at its addresses, whole or as its pieces around its
own live routes, as Linux's hold is where the mesh's longest match is one (rows
L4 and L9). Row D2 gives that answer, and the paragraph below table D what it
does with a UDP datagram: it refuses an IPv6 one from a socket bound to no
address, and an IPv4 one enters the utun, where the mesh takes it. What it does
with an IPv6 datagram from a socket bound to an address of another interface is
not known here. The rest of the cut hold answers as the whole hold did. A longer
hold the platform does not write refuses nothing there. Two kinds of address of
a live route lie under neither the route nor a piece. One is an address the
underlay sends to, which the route goes in without, as the paragraph before row
D1 gives. The other is each address of a live route the platform refuses, at a
key another program holds or by a write that fails. Rows D1 to D3 give where a
send to either ends.

A hold cut around one live route goes in as at most one piece for each bit
between their lengths. A pass takes its IPv6 holds first, since only IPv6
datagrams meet the refusal above, and its IPv4 holds after them. Within a family
it takes them in address order, a shorter prefix before a longer one at the same
address. It cuts each while its pieces fit in what is left of
[the budget](design/limits.md#kernel-routes) of pieces in place of the holds a
pass cuts, and a hold whose pieces do not fit goes in whole, and answers at an
address of its live routes as the next paragraph gives. A hold inside a cut hold
is charged its pieces again, though the outer hold's pieces hold the same
addresses. A hold of a family the utun holds no address of, from a source
holding none of the utun's addresses, or at a destination another scoped route
of the mesh takes is not cut. It goes in or is skipped as it would whole.

In the runs on macOS, a hold that went in whole refused an IPv6 datagram from a
socket bound to no address to an address of a live route inside it that the host
had not yet sent to through that route. An IPv6 datagram from such a socket to
an address already sent to through that route kept being carried. The runs
watched an address already sent to for under a second and do not show how long
it stays carried. They did not cover a socket bound to the interface or TCP.

A pass deletes before it adds, so the pieces and holds it deletes, as many as
[limits](design/limits.md#kernel-routes) gives, leave before what replaces them
arrives. In that gap a send to an address they held whose unscoped match is a
route of the mesh enters the utun, where the mesh forwards it or answers it as
[transit](#transit) gives.

### The underlay's interface on macOS

On macOS RANet3's own datagrams keep off the utun by what each names, as Linux's
mark takes its lookup past the mesh's routes
([the underlay's mark](coexistence.md#the-underlays-mark)). A datagram sent
without a pin names the interface the selection answers, in `IP_PKTINFO` or
`IPV6_PKTINFO`
([udp_check_pktinfo](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/netinet/udp_usrreq.c#L1580)).
A datagram sent from a pin, the address a peer reached, names that address as
its source, and an IPv6 one also the interface holding the address, or for a
link-local one its arrival interface, as the answers below give, and
[moving hosts](platforms.md#moving-hosts) gives which sends carry a pin. The
selection's interface is the longest match for the destination among the host's
unscoped routes, those out of RANet3's utun, the kill switch's rejects and the
holds of the overlay in force on `lo0`, cloned routes and multicast and
broadcast entries left out. Another program's reject route stays a candidate. A
link-local destination takes the interface its zone names, and a zone that names
it by name takes the index the name had at its first answer, as
[limits](design/limits.md#the-underlay-socket) gives. The daemon reads the
routing table once at its start, reads it again 250 milliseconds after a
change's first notification, and again after any that arrives later, so a
datagram sent before that read names the interface the last read found. A
notification is a route, address or link message of the routing socket or a
kernel network event of a subclass that can move a link, the utun's own left
out, the ones the network watch of [moving hosts](platforms.md#moving-hosts)
follows. A table it cannot read at the start refuses the start, and a later read
that fails keeps the last answers and logs
`kernel keeps the underlay's last selection, since it could not read the routing table`
once.

A datagram that names no source carries the selection's interface in
`IP_PKTINFO` or `IPV6_PKTINFO`
([udp_check_pktinfo](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/netinet/udp_usrreq.c#L1580)),
and the kernel's lookup scoped to that interface gives where it ends
([rt_lookup_common](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/net/route.c#L3183)).
A socket connected to 1 peer for a session whose sends leave the source to the
kernel is bound to the selection's interface with `IP_BOUND_IF` or
`IPV6_BOUND_IF`, and a change of interface opens a new one. One for a session
the peer opened binds the address the peer's latest fresh request or answer that
[endpoint updates](design/protocol-deviations.md#endpoint-updates) has the
session follow reached, and an IPv6 link-local one its arrival interface. Where
the selection holds no route for a peer, the datagram is refused with
`ENETUNREACH` and nothing is written, as a marked lookup ending in an empty
`main` refuses on Linux.

The kernel keeps the route the shared socket cached for a destination whatever
interface a later send to it names
([in_pcbladdr](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/netinet/in_pcb.c#L1610),
[selectroute](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/netinet6/in6_src.c#L1278)).
The socket releases that route, by setting `IP_BOUND_IF` or `IPV6_BOUND_IF` to 0
([inp_bindif_common](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/netinet/in_pcb.c#L3198)),
whenever a send names another interface than the send before it did, and
releases it again after a write where another send named another interface
meanwhile. A datagram that names its source counts as naming the interface
holding that address, or for an IPv6 link-local one its arrival interface, and
one from an address no interface holds as naming an interface of its own. The
interface holding each address is read at most once for each read of the routing
table the selection makes, which an address that moves wakes as a route does, at
the first send from a pin after it, and again at the next such send where that
read failed. Each change of interface costs 1 `setsockopt`, which waits for the
socket's sends in flight
([ip_ctloutput](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/netinet/ip_output.c#L2343),
[ip6_ctloutput](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/netinet6/ip6_output.c#L2457)),
and 1 route lookup at the next send
([ip_output](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/netinet/ip_output.c#L785),
[selectroute](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/netinet6/in6_src.c#L1278)),
and sends at once naming 2 interfaces cost up to 2 `setsockopt` a datagram.
[Limits](design/limits.md#the-underlay-socket) gives the datagram sent while
another send is in flight.

An answer to a peer names the address the peer reached as its source (RFC 7296
section 2.11). An IPv6 answer also names the interface holding that address, or
for a link-local one its arrival interface, so the kernel looks its route up
scoped to that interface
([selectroute](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/netinet6/in6_src.c#L1021)).
An IPv4 answer names no interface, and the kernel takes the interface holding
the address
([ip_output](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/netinet/ip_output.c#L707)).
Once the kernel refuses that address, or the interface an IPv6 answer names, the
datagram names the selection's interface instead. The path MTU is read from the
interface a datagram names, or for one that names its source, the interface
holding it.

The interface each endpoint's datagrams name is recorded as the
`transport.underlay.selected` event when it is first found and each time it
changes ([debugging](development/debug.md#events)). `ranet3 debug rules` lists
as `underlay` rows each address live sessions send to, with the interface of the
pin their sends carry where that pin has one
([debugging](development/debug.md#commands)). A row with a pin's interface shows
that interface in its answer, a zoned link-local row without one its zone's
interface with no matched route, and the others the interface the selection
names with the route it matched, or `no route`. Each row's `Source` and
`Interface` columns, which Linux's lookups fill, read `-`.

### The zero-free cover on macOS

Exit mode on macOS is routes in the one table. In [mode 2](#choosing-the-exit),
in each family the tun holds an overlay address of, it covers the routes Babel
selects with no source and the defaults from a source prefix that
[mode 2 installs with none](#a-send-with-no-source-in-mode-2). One that holds
its family's zero address goes into the kernel as the members of the zero-free
cover it contains, and every other one that counts as a default goes in
unscoped, but for one outside the overlay inside an unscoped route of the host's
longer than `/0` out of another interface, which goes in scoped to the utun. In
[mode 3](#mode-3-on-linux) the reconciler declines every route that counts as a
default and installs its steered defaults alone, as below. A family the tun
holds no overlay address of keeps mode off's form, and any other source-specific
route stays scoped to the utun in either mode, as
[where a lookup ends on macOS](#where-a-lookup-ends-on-macos) gives. The members
of each family together hold every address but the hole, which is `0.0.0.0/8`,
and `::/8` less NAT64's two prefixes, the well-known `64:ff9b::/96`
([RFC 6052](https://www.rfc-editor.org/rfc/rfc6052#section-2.1)) and the
local-use `64:ff9b:1::/48` ([RFC 8215](https://www.rfc-editor.org/rfc/rfc8215)),
which are IPv6 members of their own:

| Family | Members                                                                                                                      |
| ------ | ---------------------------------------------------------------------------------------------------------------------------- |
| IPv4   | `1.0.0.0/8`, `2.0.0.0/7`, `4.0.0.0/6`, `8.0.0.0/5`, `16.0.0.0/4`, `32.0.0.0/3`, `64.0.0.0/2`, `128.0.0.0/1`                  |
| IPv6   | `100::/8`, `200::/7`, `400::/6`, `800::/5`, `1000::/4`, `2000::/3`, `4000::/2`, `8000::/1`, `64:ff9b::/96`, `64:ff9b:1::/48` |

A plain `/0` goes in as all of its family's, and a real `0.0.0.0/1` as the 7
from `1.0.0.0/8` to `64.0.0.0/2`. While
[the kill switch](#the-kill-switch-on-macos) is asked for, each member, and any
other unscoped route of the mesh at a member's destination, goes in as its two
halves, so a plain `/0` goes in as twice its family's members, and
`ranet3 debug route` names a half as a member, as
[route rows](development/debug.md#route-rows) give. An unscoped `/0` out of the
utun would collide with the host's own default, and macOS has no route replace.
A send that names its interface, as each of RANet3's underlay datagrams without
a pin does, falls back to the host's default, which the kernel finds by a lookup
of its family's zero address
([rt_lookup_common](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/net/route.c#L3390)).
A route of the mesh holding that address would answer that lookup and leave the
send no route. No member holds it, so a member holding an address the underlay
sends to goes in whole wherever the host's own route to that address is the one
holding the zero address, and nothing is written outside the utun.

An IPv6 route holding `::` but neither NAT64 prefix, such as a `::/16`, contains
no member, and but for `::/128` the reconciler installs nothing of it, counts it
as desired and skipped, and logs
`kernel is not installing a route its cover holds nothing of` once while the
mesh announces it. `::/128` and a route inside `0.0.0.0/8`, such as
`0.0.0.0/24`, never reach the cover: each lies wholly in a range `overlay`
refuses, so the reconciler never installs it and logs
`kernel is not installing a prefix the mesh cannot carry` instead.

Only the kernel's table holds the cover. Babel's table, the updates it sends and
`ranet3 exit list` keep the route, so no route's prefix is replaced by a longer
one inside the protocol (RFC 8966 Appendix C).

A member is withheld while the kernel holds another route of the reconciler's at
the member's own destination, unscoped, or scoped beneath a route of the host's
as the member would be, or the pieces of one there cut around the overlay's
prefixes it holds. The kernel then forwards every address outside the hole by
the route Babel's longest match would, or by a member where that match holds the
zero address. A route the kernel refuses or fails to install withholds nothing,
and the member it would withhold is tried in its place, but for a route refused
against this node's own member, described below. A route that another program's
route refuses at a member's own key leaves that member refused too, which takes
the family's cover out as described below.

The hole stays on the host's own route. NAT64's prefixes are members, so on a
network with DNS64 the traffic to an IPv4-only destination the resolver names
inside them takes a live exit, and while none is live meets the kill switch's
rejects where `fallback = "none"`, or leaves by the uplink with
`fallback = "uplink"`, as Linux's table carries it into the exit and its kill
switch drops it.

The cover of a family goes in and out whole, with the route it stands in for.
That route counts as a default, so the cover waits for a live session and leaves
when no session has been live for `cap.table.grace`. Each family's cover a pass
puts in or takes out logs
`kernel changed the cover a zero route is installed as` and records a
`kernel.cover` event, which the withdrawal of `ranet3 down` or
`ranet3 disable reconciler` does not, as
[debugging](development/debug.md#events) says. `status --long` and JSON
`kernel.cover` name the covered families.

A member that another program's route at its key refuses, or that fails to
install, takes its family's cover out whole, since part of a cover would split
that family's traffic between the mesh and the other route. Each of the family's
members that no route withholds counts as skipped, but for one that failed to
install, which the pass reports as an error. The refusal logs
`kernel is leaving a default's cover out, since another program holds a route at one of its members`
once, with `held_by` naming that route. The family's traffic then takes the
routes already in the host's table.

A mesh route at a member's own destination, such as a real `128.0.0.0/1` a node
advertises, takes that member's key. The reconciler deletes the member before it
installs the route. When the delete fails, the pass reports it as an error, and
macOS refuses the route against this node's own member, which counts as skipped.
Each later pass deletes the member again and tries the route, so the error and
the skipped count last until a delete succeeds. Meanwhile the member leaves by
the utun as the route would, and traffic is forwarded as Babel selects.

A family the tun holds no overlay address of is left out of the mode. Its routes
keep mode off's form, scoped to the utun. Where
[the kill switch](#the-kill-switch-on-macos) is asked for, its rejects hold both
families, so they refuse the family's unbound traffic, but for what that section
lists, also while an exit is live. Under `fallback = "uplink"` that traffic
stays on the host's own routes. `status --long` and JSON
`kernel.exit.unaddressed` name the family. The change logs
`kernel leaves a family out of the exit mode, the tun holding no overlay address of it`
and records a `kernel.exit` event, as [watching it](#watching-it) lists. Where
the utun holds no address of a family at all, in mode off as in a family the
mode leaves out, the reconciler installs none of that family's routes out of the
utun, as [limits](design/limits.md#routes-that-carry-the-hosts-own-traffic)
gives.

Both sets of families come from the pass's listing of the tun's addresses: those
the mode leaves out, and those the utun holds no address of. A pass whose
listing fails keeps both as the last listing that answered found them, and the
first pass covers none until a listing answers. Where nothing else of the pass
needs the listing, in mode off with no address `cap.table` assigns or takes off,
that pass does not fail, and the reconciler logs
`kernel could not list the tun's addresses, so it keeps what the last listing found`
once until a listing answers.

A reload or a [change of exit](#how-a-change-goes-in) that takes the node from
direct egress or a file without `cap.exit` to an exit, or the other way, and a
family that gains or loses its overlay address move the routes on the next pass
with no restart: the scoped routes out and the cover in, or the reverse. The
reconciler removes before it installs. Where the exit asks for the kill switch,
its rejects refuse the Mac's unbound traffic in between, but for what
[that section](#the-kill-switch-on-macos) lists. Under `fallback = "uplink"`,
and on the way to direct egress or to a file without `cap.exit`, the Mac's
unbound traffic leaves by the uplink in between.

In [mode 3](#mode-3-on-linux) the steered defaults hold the zero address, so
they go in as the cover, and the path counts a family whose cover is in as
installed. While a segment of the path is down they are withdrawn, and the
host's traffic meets the kill switch's rejects, or with `fallback = "uplink"`
written leaves by its uplink.

In mode 2 a Mac takes whichever `/0` Babel selects, once a session has been
live. Babel, its updates and `ranet3 exit list` keep the `/0`. A default that
[keeps its source](#a-send-with-no-source-in-mode-2) is not covered. It is a
route like any other, and a hold of a default is not installed at all.

### The kill switch on macOS

Where `cap.exit` asks for the switch, as [on Linux](#the-kill-switch-on-linux),
the reconciler writes a reject route on `lo0` at each of the zero-free cover's
18 keys, both families whether or not the tun holds an address of each:
unscoped, `RTF_UP`, `RTF_STATIC`, `RTF_REJECT` and `RTF_GATEWAY` via `127.0.0.1`
or `::1`, which `netstat -rn` shows as `UGRSc`. While the switch is asked for,
every route of the mesh's at a reject's key goes in as its two halves, since the
kernel holds one unscoped route per key and mask, so the cover is twice its
members and wins by length while an exit is live. While none is, and after a
crash, an unbound send that ends at a reject is refused with `ENETUNREACH`
([rt_lookup_common](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/net/route.c#L3279)),
as row D8 of [where a lookup ends](#where-a-lookup-ends-on-macos) gives. A route
of the mesh's shorter than a key that holds it, such as one holding NAT64's
prefixes, goes in whole with the key's two halves beside it, which carry its
fields and win over the reject, so the route carries all it holds, unless a
route of the host's as long as it or longer holds the key. That route of the
host's answers ahead of the mesh's there, so the key gets no halves and the
reject refuses it. `RTF_GATEWAY` keeps a route on a loopback interface out of a
scoped lookup
([route.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/net/route.c#L3316)),
so a send scoped to an interface passes the rejects over.

This is the one list of what leaves by a link outside the mesh while no exit is
live, and after a crash:

- a connected network, the LAN with its gateway and a resolver on it, by its own
  route, longer than the rejects
- multicast, the limited broadcast and link-local, each by a route of the host's
  longer than the rejects or scoped apart from them
- a destination inside another program's route longer than a reject's key, such
  as another VPN's on its own utun, or Tailscale's
- a destination in [the zero-free cover's hole](#the-zero-free-cover-on-macos),
  which no reject holds, by the host's own route
- a socket scoped to the uplink, or bound to the uplink's address, but an IPv4
  TCP connect bound to the uplink's address, which is refused
- a TCP connection or a connected UDP socket opened over the uplink before the
  rejects went in, in either family, whose sends keep leaving by the uplink
  while it lasts, where Linux's filter drops them from the next packet on
- this node's underlay and its queries for endpoint names to a nameserver
  outside the overlay, each naming the interface
  [the selection](#the-underlays-interface-on-macos) answers
- this node's own prefixes outside the overlay, only where a route of the host's
  longer than the rejects reaches them
- a service's replies over IPv6 TCP, whether its socket is bound to the uplink's
  address or to the wildcard, and over UDP where it is bound to the uplink's
  address. Its replies over IPv4 TCP and over UDP on the wildcard are refused,
  which is why macOS refuses `cap.exit.inbound`. `cap.exit.lan` widens nothing,
  since every connected network passes already

A reject is the reconciler's by its shape alone, `lo0`, those four flags and
that gateway, unscoped, at one of the 18 keys, whoever wrote it, so one another
program wrote in exactly that shape is taken over and deleted at a stop. A route
of another shape at a key is reported and never removed, and while it stands the
switch does not read back. Each pass reads the rejects back from its one dump of
the table and writes any that is missing. While one does not read back as
written, `status --long` names the switch `not holding` with the reason, such as
`another program's route 128.0.0.0/1 via 192.0.2.1 on en0 holds a key of the switch's`,
or for a route of the mesh's that stays at a key since its halves or its delete
failed,
`this node's own route 128.0.0.0/1 on utun5 holds a key of the switch's until it goes in as its halves`.
A delete on `lo0` wakes the reconciler, so a reject another program deletes is
written again at once, and a route another program adds at a key waits for the
next periodic pass.

The hold of each prefix of `overlay` is a reject route of the same shape on
`lo0`, unscoped, in every mode, so an unbound send to an overlay address no
route covers is refused while RANet3 runs and after a crash, as Linux's
`unreachable` route outlives one. A route of the mesh's at a hold's key goes in
as its two halves, a half at a reject's key as its own two halves in turn, and
wins by length, and so does a connected network inside the prefix. At a `/32` or
`/128` prefix, which has no halves, the route of the mesh's goes in as a host
route beside the hold, which the kernel keys apart from the hold and matches
first, so the hold stays beneath it and refuses again once the route is gone,
after a crash too, as Linux's hold stays beneath the route. A link whose network
holds an overlay prefix whole is a [carve-out](antispoof.md#carve-outs), and
that prefix takes no hold. A route of that shape on `lo0` is the reconciler's at
a prefix of the overlay in force, or at one this process held a hold at, and
another program's at any other key, since `route add -reject` writes the same
shape.

A send the hold refuses unbound leaves by the uplink where it is bound to the
uplink's address, as for the rejects. Bound to an address of the utun, it passes
the hold over too, as a scoped send passes the rejects, and the longest route
scoped to the utun that holds the destination answers it, as row D6 of
[where a lookup ends](#where-a-lookup-ends-on-macos) gives. An IPv4 TCP connect
bound to the uplink's address, or to an address of the utun and to no interface,
is refused by the hold with `ENETUNREACH` instead. The utun's case was measured
where no route scoped to the utun held the destination, and is inferred where
one does from the connect bound to the uplink's address, which the hold refused
though a route scoped to the uplink held the destination. Where the longest
route scoped to the utun that holds the destination is a hold, the send ends as
the paragraph below
[the table of where a lookup ends](#where-a-lookup-ends-on-macos) gives. The
kernel refuses the send where no route scoped to the utun holds the destination.
Any other route takes it into the utun: the mesh's default or a route that
counts as one, in mode off or in a family the mode leaves out, or a
source-specific IPv6 route, which goes in scoped where its source prefix holds
an address of the utun. Where the route that takes it counts as a default, the
exit announcing that route answers an overlay address it reaches through that
route as unreachable where its own `overlay` holds the address, as
[transit](#transit) gives, and sends it out of its uplink as any destination
outside the mesh where it writes no `overlay` or one that does not hold the
address, as [what an exit carries out](exit-nodes.md#what-an-exit-carries-out)
gives. Where it is a source-specific route that does not count, the mesh routes
the send by the address it is bound to: to the node announcing the route where
the route's source prefix holds that address, which hands it to its host, as
[what a node announces](#what-a-node-announces) gives, and otherwise as the
mesh's table routes a send from that address, through an exit's default as above
or with the Mac's own answer of unreachable where that table holds no route for
it. The announcing node's host refuses the send where its lookup ends at a hold,
which takes that node's `cap.table` and its own `overlay` holding the address,
as [the route reconciler](#the-route-reconciler) gives. Where the lookup ends
elsewhere, at a link whose network lies inside the prefix or with no hold there
at all, the host's own routes carry the send, such as onto its LAN or out of its
uplink. On Linux the hold refuses such a send where the route that takes it on a
Mac is shorter than the overlay prefix, as row L4 of
[where a lookup ends](#where-a-lookup-ends-on-linux) gives. The
[sourced path](#sourced-routing-on-linux) is separate from that ordinary table.

The switch's lifetime:

- A reload or an `exit use` that asks for it where the table in force does not
  takes effect only once each key holds a reject or a route of the mesh's, read
  back from a dump, so another program's route or a loopback route of another
  shape at a key holds it back. Until then the table in force stays, and the
  change is tried again on a backoff of its own, from 1 second doubling up to
  `cap.table.reconcile`, which no pass moves and a newer change of the table
  starts over.
- The rejects already written for a change that is held back stay, so the host's
  unbound traffic is refused under their keys before the table that asks for
  them is in force. The log warns of it at each try, and the `Kernel` row of
  `ranet3 status` reads `not ready` with a note that says why the table waits.
  The rejects leave with `ranet3 down`, `ranet3 disable reconciler`,
  `ranet3 exit clear` or a reload that asks for no switch, even while the other
  route still holds its key. The stop a failed tun causes meanwhile leaves them,
  as it does those of a table in force, unless `ranet3 down` or
  `ranet3 disable reconciler` came before it withdraws.
- Every pass that asks for it, the reconciler's first among them, which the
  start waits up to 10 s for before it dials a session, writes a reject at each
  key no route holds ahead of its route writes and keeps any route of the mesh's
  over a key that holds neither a reject nor a route of the mesh's. It puts a
  route of the mesh's at a key in as its halves, and deletes that route and
  writes the reject there once each half is in. Every pass that no longer asks
  for it deletes it before the routes. A route of the mesh's never meets a
  reject at its key. A pass that finds the rejects an earlier instance left
  takes them over with no warning.
- A clean stop, `ranet3 down`, `ranet3 disable reconciler`, `ranet3 exit clear`
  and a reload to `"uplink"`, to direct egress or without `cap.exit` delete the
  rejects, and every stop deletes the holds. Where
  [the dump of the routing table they read](design/limits.md#dataplane-and-sockets)
  fails, `ranet3 down`, `ranet3 disable reconciler`, `ranet3 exit clear` and the
  reload try again later, and a stop leaves the rejects and the holds as
  `SIGKILL` does below.
- The stop a failed tun or
  [an unread antispoof request](reloading.md#prepublication-failures) causes
  leaves the rejects where Linux's leaves its chains, and the daemon exits 1 for
  [the supervisor's restart](service.md#restarts-and-the-network).
- After `SIGKILL`, or another stop that withdraws nothing, the rejects and the
  holds stay, a hold beneath a route of the mesh's at a `/32` or `/128` prefix
  among them, and the utun goes with the process and its routes with it, so the
  Mac's unbound traffic is refused until RANet3 starts again. A start followed
  by `ranet3 down` deletes them, and so does a start that has built the node and
  finds the [`down` flag](control-socket.md#taking-a-node-off-the-mesh) or has
  no `cap.table`, the holds at its configuration's prefixes. A node with no
  `cap.table` whose start could not tries again as
  [on Linux](#the-kill-switch-on-linux). A hold at a prefix the next
  configuration no longer holds stays, as
  [limits](design/limits.md#the-kill-switch-on-macos) gives.
- With RANet3 stopped, the operator deletes each with `route -n delete`, such as
  `route -n delete -net 128.0.0.0/1` and `route -n delete -inet6 -net 8000::/1`.
- Nothing outlives a reboot.

The daemon reads no count of the sends a reject refuses, so the switch reports
no drops on macOS, and `ranet3 debug rules` lists each reject with no count, as
[debugging](development/debug.md#commands) gives.

### The kill switch's state

Where the kill switch is asked for, a pass that reads it back as written states
one of two things about it, by the routes its listing and its writes left
installed:

- `passing`: a family the mode covers holds a route that counts as a default and
  meets a send of the host's own with no source yet
- `holding`: no family does

On Linux these routes meet such a send:

- [the route from `::/128`](#a-send-with-no-source-in-mode-2), while the pass
  could still pick the address it names. One a failed write left with no
  address, or with one the pass could not pick, does not
- a route whose source prefix holds the unspecified address and, as
  [its section](#a-source-holding-the-unspecified-address) reads them, every
  address of the tun
- a route with no source, but at a destination other than `::/0` where another
  stands with one, or where the pass wants one

On macOS a route with no source does, and one with a source does not.

In either state a note names each family the mode covers, and `cap.table`
assigns the tun an overlay address of, that holds no such route, where one of
these holds. It is the first that holds of:

- `the mesh's ipv6 default takes only the sources it names`: a default of the
  family is installed with a source
- `the mesh's ipv6 default is left out for its source`: the rule on
  [a source holding the unspecified address](#a-source-holding-the-unspecified-address)
  left one out
- `no ipv6 default from the mesh is installed`: the other family is passing

On macOS a family with such a route has a note of its own,
`the tun holds an ipv6 address the mesh's ipv6 default does not take`: mode 2
installed a default with its source prefix dropped, and
[a send from an address outside it](#a-send-with-no-source-in-mode-2) that no
other default takes reaches no peer.

A pass that did not list the routes wrote none. It judges the routes the last
listing and the writes after it left by its own addresses, and puts
`the pass did not list the routes, so the state reads the last listing` ahead of
the other notes. Before any listing that reads `holding`. A failed listing is no
change of the state by itself.

`not holding` is the read back of the switch alone, with its reason in the
note's place. On Linux the switch's rules at 5450 count with its chains. Where
one is missing, main's default takes what the chains pass and 5450 would refuse,
such as IPv4 multicast, so the switch reads `not holding` and the reason names
the rule. It does too where the rules did not list and a 5450 is not known to
stand, and where this daemon does not manage them. While the chains read back as
written beside it, they go on dropping what they do not pass, and 5405 and 5435
stay in. A missing 5445 refuses more and passes nothing, so the state stays and
the note names the rule. A note that changes under the same state is neither
logged nor recorded as an event.

## Watching it

These commands show the routes. [Command line](cli.md) lists their flags.

- `ranet3 routes` shows Babel's table, every prefix, including the ones held
  unreachable. The prefixes this node announces and the addresses `cap.table`
  assigns show `this node` as their next hop. It is not the kernel's table.
- `ranet3 neighbors` shows each neighbor with its link cost, the amount
  `cap.babel.cost.extra` charges it, the cost it reports, its round trip and the
  routes it offers.
- `ranet3 whois <address>` shows the longest prefix covering an address first,
  then the shorter ones, each with the neighbor that is its next hop, or this
  node for one of its own.
- The `Kernel` row of `ranet3 status` has one state and four fixed counts:
  installed, skipped, refused while down and writes owed. `status --long` gives
  the reconciler's location, last pass and diagnostics, including each lookup
  the reconciler last found taken, an overlay prefix on Linux as
  `overlay 192.0.2.0/24 taken by table 51820 dev wg0`, or
  `a refusal (permission denied)` in place of the table, and on macOS by the
  route it ends at, as `overlay 192.0.2.0/24 taken by 192.0.2.0/25 on utun7`,
  and on Linux each live session's send whose lookup under the mark is taken as
  `the underlay's mark taken by table 200 dev ranet0 toward 203.0.113.70`, with
  the source and interface the send carries after it where it carries them, as
  `from 198.51.100.10 dev eth0`. With `cap.exit` it names the links the last
  pass forwarded as `exit mode forwarding br-1 docker0`, each link a `forward`
  entry matched and the pass left out as
  `forward e* skips eth0, the link the IPv4 default leaves by`, and a family the
  tun holds no usable overlay address of as
  `no usable IPv6 overlay address on the tun, so IPv6 is left out of the mode`,
  as [limits](design/limits.md#routes-that-carry-the-hosts-own-traffic) counts
  the family and says where its traffic goes. On Linux a family holding only
  scope-host overlay addresses is reported as unaddressed, as
  [exit mode](#exit-mode-on-linux) defines.
  [When a pass runs](#when-a-pass-runs) lists what wakes the pass that reads the
  tun again. On macOS under `cap.exit` it names the families whose cover is in
  as `zero-free cover for ipv4`, and a family left out of the mode as on Linux.
  On macOS it counts the pieces the last pass's routes put in place of the holds
  it cut, a piece the platform refused among them, as `31 pieces of cut holds`,
  and the holds it left whole, as
  `2 holds left whole past the budget of 4096 pieces`, as
  [holds around live routes](#holds-around-live-routes-on-macos) gives. Where
  the kill switch is asked for it names its state, `holding` or `passing` with
  the note [the kill switch's state](#the-kill-switchs-state) gives where there
  is one, or `not holding` with the reason, and on Linux what the last lines of
  its three chains had dropped at [the last read](#the-kill-switch-on-linux) of
  them, summed, as `fallback none holding, 12 packets, 720 B dropped`, or
  `drops not read yet` in place of the counts until a read of the chains by this
  process succeeds. On macOS it names no drops, since RANet3 reads no count of
  the rejects. It names a connected network left out of the LAN as
  `198.0.0.0/7 left out of the LAN as it captures the machine`, and one the
  private and link-local ranges and `cap.exit.lan` leave out in whole or in
  part, or of one sharing an address with the overlay each such prefix of its
  part outside the overlay, as
  `203.0.113.0/24 left out of the LAN as public, outside the private and link-local ranges and cap.exit lan`,
  an endpoint name whose last lookup failed, in any state of the switch, as
  `gateway.example.org does not resolve`, and a DNS server systemd-resolved
  queries through one link beyond the LAN, read when status is, as
  `DNS server 203.0.113.53 on eth0 lies beyond the LAN`. In mode 3 it names the
  path, its state and its counts, as [the command line](cli.md#reading-state)
  gives.
- The exit this node takes, the ones it can choose and the defaults the mesh
  offers are in `ranet3 exit list`, as
  [reading a node](control-socket.md#questions) gives. The `Exit` row of
  `ranet3 status` has one state and four fixed counts, and `ranet3 debug exit`
  adds the reconciler's last report on the change.
- `ranet3 debug netmon` lists each family's links outside the mesh with their
  networks and point-to-point far ends. On Linux exit mode derives its rules
  from them.
- `ranet3 debug rules` lists every lookup the reconciler last asked, taken or
  not, with the source and interface of an underlay lookup and its answer, as
  [debugging](development/debug.md#commands) gives, in mode 3 the steered
  defaults with the path's state, and where it is asked for the kill switch as
  the kernel holds it now, on Linux its chains and sets with each line's drop
  count and each set's elements, and on macOS each reject with no count. On
  Linux a catchall element in a set, the element a lookup in the set falls back
  to where it finds no other, shows as the whole range of the set's key,
  `0.0.0.0/0`, `::/0`, `0-65535` or `*` for a set of names, and an expression on
  an element shows as `an element's expression`.
- Where the kill switch is asked for a scrape carries it, and on Linux its
  drops, as [metrics](metrics.md#series) lists.

`SIGUSR1` writes the mesh's routes to the log, this node's own entries as
`via this node` and the holds as `via unreachable`.

| Log line                                                                                                                                                      | Level | When                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `babel neighbor up`, `babel neighbor down`                                                                                                                    | info  | a neighbor comes up or goes down                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `babel route installed`                                                                                                                                       | info  | a route is selected                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `babel route retracted`                                                                                                                                       | info  | a route is held unreachable                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `babel seqno limit not saved, so this node raises its seqno no further than the limit before it`                                                              | warn  | a write of `babel.json` failed, with the `limit` it was for, the `seqno` in use and `err`                                                                                                                                                                                                                                                                                                                                                                                                        |
| `babel dropped log lines that waited behind a slow log`                                                                                                       | warn  | the log took no line for so long that the speaker's lines filled [their queue](design/limits.md#babel-1), with how many were `dropped`, after the ones that waited                                                                                                                                                                                                                                                                                                                               |
| `kernel reconciler started`                                                                                                                                   | info  | the reconciler starts, naming where it writes                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `kernel routes reconciled`                                                                                                                                    | info  | a pass added or removed a route                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `kernel changed the endpoints it cuts out of the mesh's routes or the routes it scopes beneath the host's`                                                    | info  | on macOS, a pass began or stopped cutting an address out or scoping a route beneath the host's, with `cut`, `restored`, `scoped` and `unscoped`, once for each change                                                                                                                                                                                                                                                                                                                            |
| `kernel reconciler withdrawn`                                                                                                                                 | info  | shutdown reached the end of withdrawal, even with errors, or a stopped pass withdrew an ordinary route or address or added or deleted an ordinary rule, with `held`, the count of overlay prefixes with both down rules where known                                                                                                                                                                                                                                                              |
| `kernel is not installing a route whose source holds the unspecified address but not every IPv6 address of the tun`                                           | warn  | a pass left a learned route out by [that rule](#a-source-holding-the-unspecified-address), with `destination`, `source` and `detail`, once while it stays out                                                                                                                                                                                                                                                                                                                                    |
| `kernel found rules an earlier instance left to hold overlay prefixes, which refuse each prefix whose 32765 rule stands until they are deleted`               | warn  | a start with no `cap.table` found rules of the down set of its `overlay` under protocol 155, with `rules` and `fix`                                                                                                                                                                                                                                                                                                                                                                              |
| `kernel found a rule of its own that another writer deleted`                                                                                                  | warn  | a pass or a stopped pass found missing a rule that the pass or stop before it left standing, with `rule`. It is not warned of again until a listing has shown the rule standing, so another delete after a pass put it back and before such a listing goes untold. The hold routes are put back with no warning                                                                                                                                                                                  |
| `kernel put back its sourced filter, which another writer had deleted`                                                                                        | warn  | an ordinary [stopped pass](#sourced-routing-on-linux) wrote the sourced filter again after another writer had deleted all of it                                                                                                                                                                                                                                                                                                                                                                  |
| `kernel lost the answer to its write of the sourced filter, which another writer had deleted`                                                                 | warn  | an ordinary [stopped pass](#sourced-routing-on-linux) wrote the sourced filter again and cannot tell whether the kernel took the write, with `err`. The status gives what stands                                                                                                                                                                                                                                                                                                                 |
| `kernel leaves its sourced filter as it found it while the node is down`                                                                                      | warn  | an ordinary [stopped pass](#sourced-routing-on-linux) did not find the filter whole and did not write it, or any stopped pass did not find it whole after it stood or wrote it, with the `reason` and what it `found`, again only where the reason changed, the filter was whole or the node ran in between                                                                                                                                                                                      |
| `kernel is leaving an address it does not own whose network reaches a none class outside overlay`                                                             | warn  | a pass found an address this process did not add, other than IPv6 link-local, whose network the load would refuse, with `interface`, `address`, `class` and `fix`, once while it stays                                                                                                                                                                                                                                                                                                           |
| `kernel finds an overlay prefix answered outside the mesh's table`                                                                                            | warn  | an overlay prefix's lookup became taken, or a taken one's answer changed                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `kernel finds an overlay prefix answered through the tun or by a hold again`                                                                                  | info  | an overlay prefix's lookup stopped being taken                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `kernel finds the underlay's mark answered through the tun`                                                                                                   | warn  | a send's lookup under the mark became taken, or a taken one's answer changed                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `kernel finds the underlay's mark answered outside the tun again`                                                                                             | info  | a send's lookup under the mark stopped being taken                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `kernel no longer asks a lookup it found taken`                                                                                                               | info  | a taken lookup's prefix or send left the pass, or a withdrawal ended the lookups                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `kernel could not ask where its overlay and underlay lookups end`                                                                                             | warn  | the lookups failed, once until they answer again, and the last answers stay. The pass fails                                                                                                                                                                                                                                                                                                                                                                                                      |
| `kernel can ask where its overlay and underlay lookups end again`                                                                                             | info  | the lookups answered after failing                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `kernel leaves a link cap.exit forward matches out of the mode`                                                                                               | warn  | a `forward` entry matches the tun, `lo` or a default's link, once until it no longer                                                                                                                                                                                                                                                                                                                                                                                                             |
| `kernel no longer leaves a link cap.exit forward matched out of the mode`                                                                                     | info  | that link stopped being one of them, or stopped matching                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `kernel leaves a family out of the exit mode, the tun holding no overlay address of it`                                                                       | warn  | under `cap.exit`, the tun came to hold no overlay address of the `family`                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `kernel no longer leaves a family out of the exit mode`                                                                                                       | info  | the tun holds one again, `cap.exit` was removed, the node went to direct egress or the reconciler withdrew                                                                                                                                                                                                                                                                                                                                                                                       |
| `kernel is withdrawing the steered defaults`                                                                                                                  | warn  | in mode 3, a pass found a segment of the path unresolved, with `segment` and `verdict`, once until that changes                                                                                                                                                                                                                                                                                                                                                                                  |
| `kernel resolved every segment of the selected exit path`                                                                                                     | info  | in mode 3, a pass found every segment resolved, with `installed`, the families whose steered default, or on macOS its zero-free cover, it left in the table, once until that changes                                                                                                                                                                                                                                                                                                             |
| `the tun waits for the reconciler to apply the exit asked for`                                                                                                | warn  | [a change of exit](#how-a-change-goes-in) is not in yet after a pass judged it, or a refused reload took its place, with the reason as `waiting`, once for each reason. A larger MTU that alone still waits gives no such line. A file without `cap.exit`, and direct egress once the tun follows the mesh, have the next one                                                                                                                                                                    |
| `the reconciler is not done with the cap.table asked for`                                                                                                     | warn  | on a file without `cap.exit`, or under direct egress once the tun follows the mesh, a pass that failed at no route and no rule could not judge every route or left something of a refused reload in place, or a refused reload took the table's place, with the reason as `waiting`, once for each reason. Once the table is in and the node waits for nothing else, only a reload, or `exit use` and `exit clear`, which a node without `cap.exit` refuses, reads such a pass and logs it       |
| `the tun does not follow the exit asked for yet`                                                                                                              | warn  | a change to direct egress or to a file without `cap.exit`, a start on either or a refused reload of one waits for more than a second for [what the tun still holds](#how-a-change-goes-in), with the reason as `waiting`                                                                                                                                                                                                                                                                         |
| `the tun follows the requested exit at mtu <bytes>`                                                                                                           | info  | the tun took the exit that a reload or a command asked for, or a larger MTU, once a pass had put it in where the reconciler runs. A start of the daemon, `up` and `enable reconciler` log it only where a line named what the exit waited for. Where neither side of a change has an exit, only a larger MTU logs it                                                                                                                                                                             |
| `the tun keeps its smaller mtu, retrying at the next pass`                                                                                                    | warn  | the device refused the larger MTU the exit in force allows, with the tun's `mtu`, the larger one as `waiting` and `err`, once for each answer of the device                                                                                                                                                                                                                                                                                                                                      |
| `control: the exit choice is <outcome>`                                                                                                                       | info  | `ranet3 exit use` or `ranet3 exit clear` saved a choice or ended the saved one, with the choice as `exit`. At `warn`, with `err`, where that may not survive a crash                                                                                                                                                                                                                                                                                                                             |
| `exit choice held`                                                                                                                                            | warn  | at each start and each reload under [a choice that is held](#a-choice-that-is-held), with the `reason`                                                                                                                                                                                                                                                                                                                                                                                           |
| `no exit is chosen, host traffic leaves by its uplink, (...)`                                                                                                 | info  | at each start and each reload of a file whose `cap.exit` has no `default`, while no choice is saved, with where what the host sends from an overlay address can leave and the ways to choose an exit, and that `fallback` holds nothing until then where it is not a written `"uplink"`. Where a saved `ranet3 exit clear` outranks a `default`, the line begins with that instead and gives the `default`                                                                                       |
| `cannot read exit choice`                                                                                                                                     | error | at a start, the file `exit` could not be read or holds no choice, with `err`                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `cannot end exit choice`                                                                                                                                      | error | at a start without `cap.exit`, the file `exit` could not be removed, or the removal may not survive a crash, with `err`                                                                                                                                                                                                                                                                                                                                                                          |
| `a start without cap.exit ended the saved exit choice`                                                                                                        | info  | a start on a file without `cap.exit` removed the file `exit`, behind the first pass that failed at nothing, or at once with no `cap.table`                                                                                                                                                                                                                                                                                                                                                       |
| `a reload ended the saved exit choice`                                                                                                                        | info  | a reload to a file without `cap.exit` removed the file `exit`, or one that brings the block back removed a choice that a start had yet to end                                                                                                                                                                                                                                                                                                                                                    |
| `kernel's kill switch holds the host's traffic that no route of the mesh takes`                                                                               | info  | the switch came to [hold](#the-kill-switchs-state), or holds again once it reads back, with `where`, the chains or the rejects on `lo0`, and `note`                                                                                                                                                                                                                                                                                                                                              |
| `kernel's kill switch passes the host's traffic that a route of the mesh takes into the tun`                                                                  | info  | the switch came to [pass](#the-kill-switchs-state), with `where` and `note`                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `kernel keeps the cap.table in force until the kill switch of the changed one stands`                                                                         | warn  | on macOS, a reload or an `exit use` into the kill switch is [held back](#the-kill-switch-on-macos), with the reason as `err`, at each try. Where rejects are already in, the line goes on `, and the rejects already written for it refuse the host's unbound traffic`                                                                                                                                                                                                                           |
| `kernel's kill switch is no longer asked for`                                                                                                                 | info  | a reload, `ranet3 exit clear` or a withdrawal ended the switch, with `where`                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `kernel is leaving its kill switch after the mesh failed`                                                                                                     | warn  | where the kill switch is asked for, or where a failure of sourced routing ended the withdrawal first, the stop of a failed tun or an unread request left the one it found, with `where` and the last pass's `state`, empty before one                                                                                                                                                                                                                                                            |
| `kernel found no kill switch to leave after the mesh failed, so the host's traffic leaves by its routes`                                                      | warn  | where the kill switch is asked for, the stop of a failed tun or an unread request found none, with `where` and the last pass's `state`, empty before one                                                                                                                                                                                                                                                                                                                                         |
| `kernel found no kill switch to leave after the mesh failed, and could not withdraw every rule, so one that stands can still refuse the host's traffic`       | warn  | where the kill switch is asked for, the same stop found none and left rules, with `where` and `state`                                                                                                                                                                                                                                                                                                                                                                                            |
| `kernel is leaving any kill switch there after the mesh failed, which it could not list`                                                                      | warn  | where the kill switch is asked for, or where a failure of sourced routing ended the withdrawal first, the stop of a failed tun or an unread request could not list it and deleted none, with `where`, `state` and `err`                                                                                                                                                                                                                                                                          |
| `kernel is leaving its kill switch after the sourced withdrawal failed`                                                                                       | warn  | a failure of [sourced routing](#sourced-routing-on-linux) ended any other stop, `ranet3 down` and `ranet3 disable reconciler` among them, ahead of the switch it found, with `where` and the last pass's `state`, once, its retries included, until the reconciler runs again or the daemon stops                                                                                                                                                                                                |
| `kernel is leaving any kill switch there after the sourced withdrawal failed, which it could not list`                                                        | warn  | the same stop could not list the switch and deleted none, with `where`, `state` and `err`, once, its retries included, until the reconciler runs again or the daemon stops                                                                                                                                                                                                                                                                                                                       |
| `kernel is leaving its kill switch after the start was refused`                                                                                               | warn  | where the kill switch is asked for, the stop of a start its first pass refused left the one it found, with `where`, the last pass's `state`, `detail`, whether the host's traffic can leave outside the mesh, and `fix`, the ways out                                                                                                                                                                                                                                                            |
| `kernel found no kill switch to leave after the start was refused, so the host's traffic leaves by its routes`                                                | warn  | the same stop found no switch, with `where` and `state`                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `kernel found no kill switch to leave after the start was refused, and could not withdraw every rule, so one that stands can still refuse the host's traffic` | warn  | the same stop found no switch and left rules, with `where` and `state`                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `kernel is leaving any kill switch there after the start was refused, which it could not list`                                                                | warn  | the same stop could not list the switch and deleted none, with `where`, `state`, `err`, `detail` and `fix`                                                                                                                                                                                                                                                                                                                                                                                       |
| `kernel's kill switch does not hold, though its chains read back as written`                                                                                  | warn  | on Linux a rule at 5450 is missing or not known to stand, with `where`, `fault` and `detail`, what can leave meanwhile, once for each fault until the switch holds                                                                                                                                                                                                                                                                                                                               |
| `kernel's kill switch does not read back as written`                                                                                                          | warn  | the switch stopped reading back, with `where`, `fault` and `detail`, where the host's traffic goes meanwhile, once for each fault until it does, and again where main's default begins or ends to take what 5450 would refuse                                                                                                                                                                                                                                                                    |
| `kernel's kill switch table was deleted during its read, and the pass writes the switch again`                                                                | warn  | on Linux a pass's read found the switch's table gone, as [the kill switch on Linux](#the-kill-switch-on-linux) gives, with `where` and `err`, once for each pass that finds it                                                                                                                                                                                                                                                                                                                   |
| `kernel could not delete a kill switch an earlier instance may have left, and one that is there can go on refusing the host's traffic until it is deleted`    | warn  | a start, a reload or a [change of exit](#how-a-change-goes-in) asking for no switch, a start with no `cap.table` or one that comes up [down](control-socket.md#taking-a-node-off-the-mesh) could not delete the switch, on macOS or the holds at its configuration's prefixes, or on Linux one of these or a stop left a rule at 5450 in place that refuses the host's traffic, or the switch of another daemon that has ended since, or could not read the rules, with `where`, `err` and `fix` |
| `kernel no longer holds a kill switch an earlier instance may have left`                                                                                      | info  | with no `cap.table`, a later try deleted the switch, on macOS and the holds, or found none, and on Linux found no such rule at 5450 and no switch it leaves alone, with `where`. A try that fails warns as above that it could not delete the switch only where its `err` is new                                                                                                                                                                                                                 |
| `kernel is leaving the kill switch there alone, since`, followed by the cause                                                                                 | warn  | a daemon that may not take over or delete [the switch that stands](#the-kill-switchs-owner-on-linux) leaves it whole, with `where` and `fix`, once until it asks for the switch itself and takes it                                                                                                                                                                                                                                                                                              |
| `kernel is leaving the rules of a kill switch, and a 5450 refuses the host's traffic also once the chains are gone`                                           | warn  | a stop, `ranet3 down` or `ranet3 disable reconciler` left rules at 5445 or 5450 of its `cap.table.proto`, with `rules` and `fix`, a new start where that takes the switch, and to open the host the commands for those rules and then for the chains that stand, once, its retries included, until the reconciler runs again or the daemon stops                                                                                                                                                 |
| `kernel could not list the rules of a kill switch that its stop may leave`                                                                                    | warn  | the same stop could not list the rules, with `err` and `fix`, how to find and delete them, once in the same way                                                                                                                                                                                                                                                                                                                                                                                  |
| `kernel deleted the rules of a kill switch an earlier instance left`                                                                                          | info  | a start [took them away](#the-switchs-rules-after-a-killed-run) behind the chains, with `protocol` and `rules`                                                                                                                                                                                                                                                                                                                                                                                   |
| `kernel could not delete every rule of a kill switch an earlier instance left, and a 5450 that stands can go on refusing the host's traffic`                  | warn  | the same start left the rules it names, with `protocol`, `rules`, `err` and `fix`, the commands for those that then stand or, where the rules did not list, how to find and delete them. Where none stands by then `fix` is missing. A family where a command would take another program's rule gets none, and `fix` names it or, where no family gets one, has the commands that list the rules                                                                                                 |
| `kernel could not list the policy rules to find those of a kill switch an earlier instance may have left`                                                     | warn  | the same start deleted no rule, with `err`. Where the rules listed ahead of the chains' delete and not behind it, `fix` says how to find and delete them                                                                                                                                                                                                                                                                                                                                         |
| `kernel could not let its kill switch go, and tries again behind the next pass`                                                                               | warn  | a pass deleted the switch and its daemon could not give up [its table](#the-kill-switchs-owner-on-linux), so another daemon that asks for the switch is refused meanwhile, with `where` and `err`                                                                                                                                                                                                                                                                                                |
| `kernel's first pass has not ended within the wait`                                                                                                           | warn  | where the kill switch is asked for or with a sourced key, the start waited `waited` for the reconciler's first pass, and then dials without it, or with a sourced key refuses the start                                                                                                                                                                                                                                                                                                          |
| `kernel could not put back the cap.table before a refused reload`                                                                                             | warn  | [restoration](#sourced-routing-on-linux) failed or could not be verified, with the answer as `err`                                                                                                                                                                                                                                                                                                                                                                                               |
| `kernel could not read the DNS servers systemd-resolved queries through each link`                                                                            | warn  | status could not name the resolvers beyond the LAN, once until it can                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `nf_tables notification read failed, reconnecting`                                                                                                            | warn  | a read of the switch's notification socket failed, with `table`, `chains` and `err`, and the monitor subscribes again, every pass reading the switch until it has, and its rejoin wakes a pass                                                                                                                                                                                                                                                                                                   |
| `nf_tables notification subscription failed, retrying`                                                                                                        | warn  | the monitor's subscription after a read error failed, with `table`, `chains` and `err`, and it tries again after twice the last wait, 5 seconds at most                                                                                                                                                                                                                                                                                                                                          |
| `nf_tables chain handles unread after a loss, reconnecting`                                                                                                   | warn  | after lost notifications the monitor could not read the handles of the switch's chains, with `table`, `chains` and `err`, and subscribes again as after a read error                                                                                                                                                                                                                                                                                                                             |

The 2 route lines share 1 limit of 1 line per second. Each carries
`changes_since_last`, the number of changes since the last line. A lookup's
lines carry `family`, `prefix` and the `address` asked inside it for an overlay
prefix or `endpoint` for the underlay, with the `source` and `interface` the
send carries where it carries them, and `answer`. The events
`babel.neighbor.up`, `babel.neighbor.down`, `babel.route.selected` and
`babel.route.retracted` record each change. `kernel.pass` records each pass that
changed the kernel, met a newly refused route, failed or followed a reload, and
a withdrawal only when it fails or follows a reload, `kernel.taken` each line
that names a lookup, `kernel.forward` each line about a skipped link, with its
`entry`, `link`, `reason` and `skipped`, `kernel.exit` each line about a family
the tun holds no overlay address of, with its `family` and `addressed`,
`kernel.fallback` each change of the switch's state, with `state` and `was`,
each `holding`, `passing`, `not holding` or `off`, or with no `cap.table`
`deletion failed`, with `err`, and `off`, and `kernel.path` each line about the
path, with `state`, `segment`, `verdict` and `installed`, as
[debugging](development/debug.md#events) says.

[Metrics](metrics.md#series) lists the series of Babel and of the reconciler,
`ranet3_babel_` and `ranet3_kernel_` by their prefixes, with what each counts.

The neighbor cost includes the amount `cap.babel.cost.extra` charges, which no
series reports alone. `ranet3 neighbors` shows it apart. [Metrics](metrics.md)
describes the scrape.
