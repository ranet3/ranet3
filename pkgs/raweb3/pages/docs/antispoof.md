---
# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: CC-BY-4.0
title: "The antispoof filter"
description: "Dropping a mesh source that arrives from outside the mesh, carving an interface's own network out of the overlay, exempting what the operator names, and letting into the mesh only what this node owns."
created: 2026-10-19
updated: 2026-12-31
order: 55
---

The antispoof filter owns 2 chains of the nftables table `inet ranet3` on Linux,
and the pf anchor `com.apple/ranet3` on macOS. Chain `antispoof` runs wherever
the top-level `overlay` is written, and drops a packet that arrives on an
interface outside the mesh with a source in the mesh's own address space, but
where the interface's own network lies inside that space or an exemption passes
it. Chain `entry` runs on every Linux node with no key, and lets a packet the
host sends into the tun pass only from a source this node owns, as a reply,
toward a destination a `none` class takes, or toward an IPv6 link-local or
multicast destination. On macOS the tun read makes that check, as
[the platforms](#platforms) say. A mesh source arriving from anywhere else is
forged, and so is a packet entering the mesh under a source the mesh routes to
another node.

A protection is on by default, and its block only exempts. `overlay` turns the
filter on, and `[cap.antispoof]` holds nothing but exemptions:

```toml
overlay = ["203.0.113.0/24", "3fff:a::/36", "3fff:b::/48"]

[cap.antispoof]
exempt = ["203.0.113.128/25"]

[cap.antispoof.interface.eth1]
exempt = ["3fff:a:1::/48"]

[cap.antispoof.interface."wl*"]
exempt = ["203.0.113.64/26"]
```

[The configuration reference](configuration-reference.md#top-level) lists
`overlay` and its refusals, and
[`cap.antispoof`](configuration-reference.md#capantispoof) the exemptions'.

## What it defends

A node that forwards takes a packet from any of its interfaces and routes it by
its destination. Where the host routes a mesh destination into the tun, as
[where a lookup ends on Linux](routing.md#where-a-lookup-ends-on-linux) gives,
every peer then takes the packet as the mesh's own. Chain `entry` keeps a host
on the same network as such a node out of the mesh: what the host routes into
the tun passes only as [the entry chain](#the-entry-chain) lists, from an
address this node owns or translated to one, such as by Docker's masquerade,
among them. Such a host can still forge one of this node's own addresses. Chain
`antispoof` drops a forged source inside the overlay and a carved one where
`overlay` is written. A source inside a LAN this node announces or advertises
outside the overlay passes from any interface, and the host's own reverse path
filtering decides it, as [the packet filter](coexistence.md#the-packet-filter)
says.

An [egress segment](segment-routing.md#egress-segments) carries out of the mesh
only the sources its `allow` list names. The list is authorization. A forged
allowed source sent through a forwarding node is dropped there by `entry` unless
that node owns it, and, for a source inside the overlay, by `antispoof` unless
an exemption of that node passes it. A source an `allow` entry outside the
overlay admits, which [egress segments](segment-routing.md#egress-segments)
describe, meets `entry` alone. The filter on the exit itself keeps a forged mesh
source arriving from outside the mesh off the host's services, but what its
[carve-outs](#carve-outs) and [exemptions](#exemptions) pass. The
[forwarding decision's source checks](routing.md#transit) apply to a peer's
packet before this filter. The tun's accept ties no source to the session's
peer, as [ingress filtering](design/protocol-deviations.md#ingress-filtering)
says. Where `overlay` is written, the Linux mapped-source rule covers the host's
other interfaces, as [what it drops](#what-it-drops) gives. Another node's SID
that delivers to the mesh is protected by that node, as [below](#what-it-drops)
describes.

The filter guards the mesh's edge on the interfaces outside it. A packet this
host's own kernel routes into the tun enters the mesh by the other side of that
edge, where the
[forwarding decision checks what the tun hands this
node](segment-routing.md#at-the-border-of-the-mesh): it drops a read from a
source the table routes to another node or holds unreachable, through a route
that does not count as a default, or from an overlay source this node does not
own, one carrying a routing header the mesh refuses, one to one of this node's
own SIDs, one bound through an exit from a source this node does not own, or one
whose inner packet fails the same checks, and more on every platform but Linux,
as [the platforms](#platforms) say. Those reads count on the `Transit` line, not
among the filter's drops.

## What it drops

Each packet meets chain `antispoof`'s rules in this order, and the first that
matches decides:

| Rule                                          | Does                                                                                                | Family |
| --------------------------------------------- | --------------------------------------------------------------------------------------------------- | ------ |
| 1 for IPv4-mapped sources                     | drops a source in `::ffff:0:0/96` on any interface, inside or not, counted as `mapped_source`       | ipv6   |
| 1 per interface inside                        | accepts what arrives on it                                                                          | both   |
| 1 per family with a carve-out or an exemption | drops a source in `carved4` or `carved6`, which the carve-outs and the exemptions carve             | its    |
| 1 per carve-out                               | accepts a source inside the carve-out arriving on its own interface                                 | its    |
| 1 per exemption                               | accepts a source inside it arriving on an interface its name matches, or on any for the shared list | its    |
| 1 per `overlay` prefix                        | drops a source inside the prefix                                                                    | its    |

A packet matching none passes. A drop sends no ICMP error, as
[the deviations](design/protocol-deviations.md#drops-with-no-answer) explain.

A dual-stack socket reads a native IPv6 packet from `::ffff:203.0.113.5` under
the peer of an IPv4 packet from `203.0.113.5`, and Linux's IPv6 input does not
refuse such a source
([ip6_input.c](https://github.com/torvalds/linux/blob/940de590b839f71d6dc846160534bf202401b8b7/net/ipv6/ip6_input.c#L255-L300)),
so the first rule drops every
[IPv4-mapped address](https://www.rfc-editor.org/rfc/rfc4291.html#section-2.5.5.2)
as an IPv6 source. It comes ahead of the inside accepts because a packet
arriving on an inside interface, such as `lo`, need not have passed the mesh's
source checks.

The overlay is the address space every node of the mesh is numbered from, the
same on every node. An exit's `allow` entry admits an outer source only where
the overlay covers it, since a source outside the overlay passes every filter,
an IPv4-mapped one aside. The loader refuses an egress segment whose `allow`
list the overlay cannot admit, as
[egress segments](segment-routing.md#egress-segments) gives.

The overlay holds only addresses the mesh carries inside its tunnels. Every
address a peer's ESP comes from lies outside it, since that ESP arrives on an
interface outside the mesh and the filter would drop it. So does the source of
any other packet that reaches this node outside the tunnels, such as one another
node sends from its mesh address over the internet rather than through the mesh.
The loader cannot check either, since endpoints are often names.

The chain drops no routing header and no destination by its address. A routing
header from outside goes by its destination, and a packet to one of this node's
SIDs never reaches the tun, as
[segment routing](segment-routing.md#at-the-border-of-the-mesh) says. Every
local SID acts only on a packet whose outer source lies in the overlay's IPv6
prefixes, the per-node list of RFC 8754 section 5.1, as
[segment routing](segment-routing.md#local-segments) describes, so a file with a
local segment needs `overlay`, with an IPv6 prefix in it.

### On macOS

On macOS the chain is the rules of [the anchor](#the-pf-anchor-on-macos) in the
same order, and the anchor holds no drop of an IPv4-mapped source, since XNU's
IPv6 input drops one before pf sees the packet, as the source of xnu-12377.121.6
reads
([ip6_input.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/netinet6/ip6_input.c#L1039-L1045)).
pf matches an interface by its exact name and negates at most 1 in a rule, so
the mesh tun's accept folds into each drop as `on ! <tun>`, and the loopback
link's accept passes overlay sources alone. With the mesh tun `utun7`, the
overlay `192.0.2.0/24` and `3fff:10::/32`, a carve-out of `192.0.2.128/25` on
`en0` holding another node's `192.0.2.200`, the shared exemption
`192.0.2.32/27`, `en*`'s `3fff:10:1::/48` over the links `en0` and `en1`, and
`en1`'s `192.0.2.64/26`, the anchor holds:

```
table <overlay> const { 192.0.2.0/24, 3fff:10::/32 }
table <carved> const { 192.0.2.200 }
pass in quick on lo0 from <overlay> to any no state label "accept via lo0"
block drop in quick on ! utun7 inet from <carved> to any label "drop ipv4 source @carved4"
block drop in quick on ! utun7 inet6 from <carved> to any label "drop ipv6 source @carved6"
pass in quick on en0 inet from 192.0.2.128/25 to any no state label "accept via en0 source 192.0.2.128/25"
pass in quick on ! utun7 inet from 192.0.2.32/27 to any no state label "accept exempt source 192.0.2.32/27"
pass in quick on en0 inet6 from 3fff:10:1::/48 to any no state label "accept exempt via en0 source 3fff:10:1::/48"
pass in quick on en1 inet6 from 3fff:10:1::/48 to any no state label "accept exempt via en1 source 3fff:10:1::/48"
pass in quick on en1 inet from 192.0.2.64/26 to any no state label "accept exempt via en1 source 192.0.2.64/26"
block drop in quick on ! utun7 inet from 192.0.2.0/24 to any label "drop ipv4 source 192.0.2.0/24"
block drop in quick on ! utun7 inet6 from 3fff:10::/32 to any label "drop ipv6 source 3fff:10::/32"
```

- Every rule is `quick`, and each pass names 1 family or the overlay's table, 1
  prefix or that table, and 1 interface or `! utun7`, and keeps no state.
  [The limits](design/limits.md#the-antispoof-filter) give how far a pass
  reaches and what pf decides before the anchor: a `quick` pass ahead of the
  main ruleset's call to `com.apple/*`, and a state in pf's state table. An
  operator's own block of a source the anchor passes goes in the main ruleset
  ahead of that call.
- `lo0`'s pass carries the Mac's own datagrams from an overlay address to
  `127.0.0.1` and `::1`, which arrive on `lo0` with that source, and reaches no
  source outside the overlay. The mesh tun's packets match no rule, since each
  drop names every interface but `utun7`.
- Each table holds both families, and a rule of 1 family reads its own. A family
  no carve-out and no exemption is of has no carved drop, as on Linux.
- A rule's label is its spelling, which `pfctl -a com.apple/ranet3 -s rules`
  shows, where it fits pf's 63 bytes. A carve-out's or an exemption's that does
  not is `accept via <link> carve-out <n>`, `accept exempt <n>` or
  `accept exempt via <link> <n>`, `n` its place among the rules of its kind from
  1, and `ranet3 debug rules` still shows the whole spelling.

## Carve-outs

An interface outside the mesh can hold a network inside the overlay, such as a
lease from a carrier-grade NAT where the overlay is numbered from the same
shared space of RFC 6598, or reach a point-to-point far end inside it, such as a
PPPoE gateway's. For each interface but the loopback link, `lo` on Linux and
`lo0` on macOS, each of its networks and far ends that shares an address with an
overlay prefix is a carve-out on that interface: the network or far end where
the overlay prefix holds it, the overlay prefix where the network or far end
holds it. The filter follows the host's interfaces, as
[the network watch](platforms.md#moving-hosts) reads them, so a lease that comes
or goes moves the carve-outs on the next pass. On macOS the watch reads an IPv4
address on a point-to-point link as a host, so such a link's carve-outs are its
address and its far end, each a `/32`.

- `carved4` and `carved6` hold every prefix of the mesh's table inside a
  carve-out, learned, held or this node's own, but for what the next bullet
  lifts, and what [the exemptions](#exemptions) carve. The chain drops such a
  source from any interface, the carve-out's own among them, so a neighbor on
  the leased network cannot reach the host as a mesh peer or as this node.
- An address of a range this node announces leaves `carved4` and `carved6`
  where, for each carve-out holding it, an exemption under [a name](#exemptions)
  matching the carve-out's interface holds it too. The sets are one for every
  interface, so where any carve-out holding the address is on an interface no
  such exemption names, the address stays carved and is dropped from every
  interface. This node's addresses and another node's prefix inside the range
  stay carved, as [the exemptions](#exemptions) give.
- The carve-out's own accept then passes the rest of the carve-out from its own
  interface alone, so the gateway and the network's other neighbors reach the
  host. The same addresses from any other interface meet the overlay's drop,
  unless an exemption passes them from that interface.
- On Linux, with `cap.table`, the reconciler throws the carve-out in the mesh's
  table in place of an equal overlay hold, so the host reaches the network's
  neighbors by main, and a route of the mesh inside the lease still wins by its
  length, as rows L5 and L6 of
  [where a lookup ends](routing.md#where-a-lookup-ends-on-linux) give. Where the
  mesh's table holds the carve-out's own prefix for every source, but as an
  address only `cap.table` assigns, the reconciler throws nothing.
  [Exit mode](routing.md#exit-mode-on-linux) selects the lease's address and
  network for main at 5405 and 5435 unless an entry of the mesh's table inside
  the carve-out holds them, so an exit's default leaves them selected.
  [The kill switch](routing.md#the-kill-switch-on-linux) gives what a carve-out
  adds to its sets and to 5445, and what of its network outside the overlay its
  LAN holds.

Each carve-out that comes is logged at warning,
`antispoof carves the overlay for a link that holds part of it`, with `link` and
`prefix`, and one that goes at info,
`antispoof no longer carves the overlay for a link`. Both record an
`antispoof.carve` event with `link`, `prefix` and `carved`. An address of a
carve-out that no node announces belongs to the interface, as
[the limits](design/limits.md#the-antispoof-filter) say.

A carve-out serves this host alone. On an exit whose lease overlaps the overlay,
a node egressing through it reaches no address of the overlay that no node
announces, and no node reaches the lease's hosts at an address the mesh routes,
which departs from RFC 4787 REQ-7, as
[the deviations](design/protocol-deviations.md) list.

## Exemptions

An exemption passes overlay sources the operator names from the interfaces
outside the mesh, where the carve-outs pass only an interface's own network. It
serves a network inside the overlay the host does not hold as its own, such as a
range of the shared space of RFC 6598 a carrier routes to this host from further
away than its lease, or the site behind a gateway that
[announces it](#a-gateways-site).

- `cap.antispoof.exempt` passes its prefixes from every interface outside the
  mesh. `cap.antispoof.interface.<name>.exempt` passes them only from the
  interfaces the name matches: the interface of that name, or, for a name ending
  in `*`, every interface whose name starts with what comes before it, so `wl*`
  matches `wlan0` and `wlp3s0`. An interface takes the shared list and the list
  of every name that matches it.
- No exemption reaches an interface inside the mesh, where no overlay or carved
  drop applies. An exemption under the exact name of the mesh tun or the
  loopback link writes no rule, and the filter logs
  `antispoof leaves out an exemption naming a device inside the mesh, where no overlay or carved drop applies`
  at warning, with `interface` and `prefix`, once, at the start or the reload
  that brings it in.
- Each prefix lies inside `overlay`, each of its addresses in some entry. One
  outside exempts nothing, since the filter drops only an overlay source, and
  the loader refuses it, as it refuses a `*` anywhere but last, a name of `*`
  alone, which the shared list says, and a block exempting nothing. Interface
  names containing a NUL byte are refused, since the native match would see only
  the bytes before it.
- Each node address of this node inside an exemption, a host prefix `cap.route`
  announces or an address `cap.table` writes, joins `carved4` or `carved6`. So
  does the part of an exemption that another node's prefix inside the overlay
  holds, the exemption where the prefix covers it and the prefix where the
  exemption covers it, less every range this node announces inside that prefix.
  The carved drop comes before the exemption's accept.
- A range this node announces by `cap.route` is its own even if another node
  announces it too, and no exemption carves it, inside or covering.
  [Another router's offer](routing.md#what-a-node-announces) for such a range
  makes a conflict, as below. A held prefix, a default and a prefix wider than
  the overlay carve nothing.
- The loader refuses a `cap.antispoof.exempt` entry that overlaps a range inside
  the overlay that this node announces, since the shared list passes it from the
  uplink too, and names the `cap.antispoof.interface.<name>.exempt` form, which
  takes it.
- Exemptions covering the whole overlay pass every overlay source that no other
  node's prefix, no node address of this node and no carve-out's carved drop
  holds, from the interfaces they name. The filter has no setting that passes a
  mesh node's own address from outside the mesh.
- Each exemption but one naming an interface inside the mesh is 1 rule,
  commented `accept exempt source <prefix>` for the shared list and
  `accept exempt via <name> source <prefix>` for a name, which
  `nft list ruleset` shows as `iifname "<name>"`, or as `iifname "wl*"` for a
  name ending in `*`. An exemption of 1 family widens only that family's carved
  set.
- On macOS the shared list's rule passes on `! <tun>`, and a name's on that
  interface, as [the anchor](#on-macos) shows. An interface not attached yet is
  written as named, and pf matches it once it attaches. pf matches no name
  ending in `*`, so such a name is 1 rule per link
  [the network watch](platforms.md#moving-hosts) reports whose name it matches,
  in the links' order, but the mesh tun and `lo0`, and none while no link
  matches, rewritten as links come and go. A link whose exempt sources must pass
  from the moment it attaches is named exactly, as
  [the limits](design/limits.md#the-antispoof-filter) give. An exact name and a
  name ending in `*` that give the same link and prefix are 1 rule.

Each part of an exemption another node's prefix comes to hold is logged at
warning,
`antispoof drops part of an exemption, since another node's prefix holds it`,
with `exemption`, `interface`, `prefix`, `carved`, `routed_via` and `router_id`,
once, and records an `antispoof.conflict` event with the same and `own` false.
`routed_via` is the peer the mesh routes the prefix through and `router_id` the
router-id of the route babel selected for it. Neither names the node that
announces it. A part is the exemption, its interface, the prefix and what is
carved, so a route to the prefix that moves to another peer or router-id logs
nothing. One that goes is logged at info,
`antispoof no longer drops part of an exemption for another node's prefix`.

A range `cap.route` announces inside the overlay that babel keeps another
router's offer for, with no source prefix, is a conflict of each exemption
overlapping it, and the conflict carves nothing. Its `router_id` is the
router-id of the offer of least cost. [Watching it](#watching-it) gives its
lines and attributes.

### A gateway's site

Gateway G has the node address `203.0.113.1`, announces its site's
`203.0.113.0/25`, and reaches the internet by `eth0` and its site through a
router on `eth1`, whose own network, `198.51.100.0/24`, lies outside the
overlay:

```toml
overlay = ["203.0.113.0/24", "3fff:a::/36"]

[cap.table]
addresses = ["203.0.113.1/32"]

[cap.route]
announce = ["203.0.113.0/25"]

[cap.antispoof.interface.eth1]
exempt = ["203.0.113.0/25"]
```

- A host of the site at `203.0.113.65` reaches G from `eth1`, passed by
  `accept exempt via eth1 source 203.0.113.0/25`.
- The same source arriving on `eth0` meets `drop ipv4 source 203.0.113.0/24`,
  since the exemption names `eth1` alone.
- `203.0.113.1`, G's own address, joins `carved4`, and G drops it from `eth1`
  too.
- Another node announcing `203.0.113.96/28` inside G's range has its sources
  carved, so G drops them from `eth1`, logs the conflict and records
  `antispoof.conflict` with `prefix` `203.0.113.96/28`.
- Another node announcing exactly `203.0.113.0/25` changes nothing G passes or
  drops. G logs the conflict and records `antispoof.conflict` with `prefix`
  `203.0.113.0/25`, `own` true and that node's router-id as `router_id`.
- The same exemption under `[cap.antispoof]` is refused at load by a message
  naming `cap.antispoof.interface.<name>.exempt`, as
  [`cap.antispoof`](configuration-reference.md#capantispoof) gives it.
- A node that starts announcing a more specific prefix, such as
  `203.0.113.112/29`, is carved out on the pass its route wakes.

Where `eth1`'s own network holds the site's range instead, such as
`203.0.113.126/25`, `eth1` is a carve-out of `203.0.113.0/25`, and the exemption
under `eth1` lifts the range out of `carved4`, as [the carve-outs](#carve-outs)
give. The site's host passes from `eth1` by
`accept via eth1 source 203.0.113.0/25`, the carve-out's accept, and meets
`drop ipv4 source 203.0.113.0/24` on `eth0` as above, while G's own address and
the other node's prefix stay carved. Without the exemption on `eth1`, the carved
drop takes the range too, and the site's sources are dropped on `eth1` as well.

## The entry chain

Chain `entry` judges every packet the host sends or forwards out of the tun on
Linux, after every source translation. On every other platform the tun read
takes its place, as [the platforms](#platforms) say. The chain's first line that
matches decides:

| Rule comment                  | Does                                                                      |
| ----------------------------- | ------------------------------------------------------------------------- |
| `return via other than <tun>` | passes a packet leaving by any other interface                            |
| `return a reply`              | passes a packet conntrack reads as the reply of a flow, an ICMP error too |
| `return ipv6 to fe80::/10`    | passes an IPv6 link-local destination, neighbor discovery among them      |
| `return ipv6 to ff00::/8`     | passes an IPv6 multicast destination                                      |
| `return ipv4 source @owned4`  | passes a source this node owns, and the same for `owned6`                 |
| `return ipv4 to @none4`       | passes a destination a `none` class takes, and the same for `none6`       |
| `drop ipv4 entering the mesh` | drops the rest, counted, and the same for `ipv6`                          |

- `owned4` and `owned6` hold the addresses `cap.table` writes and every prefix
  this node originates that does not
  [count as a default](routing.md#routes-that-count-as-a-default), a
  source-specific one by its destination whole, the sources the tun read owns.
- `none4` and `none6` hold, on an exit, the addresses whose `cap.egress` class
  is `none`, a longer class inside one taking its own addresses out, less every
  LAN another node advertises outside the overlay, so a stranger's packet from
  the internet reaches such a class's hosts and no other node's LAN, through its
  hold either. The overlay's prefixes stay whole. A node with no `cap.egress`
  holds them empty.
- The chain sits at postrouting at priority `srcnat` + 10, 110, so it reads the
  source after the translator's, Docker's masquerade and any other source
  translation, as [sharing a host](coexistence.md#the-packet-filter) describes.
- A UDP datagram the host's own socket sends and the chain drops fails its send
  with `EPERM`, as `nf_hook_slow` in
  [core.c](https://github.com/torvalds/linux/blob/940de590b839f71d6dc846160534bf202401b8b7/net/netfilter/core.c)
  returns it. A forwarded one is dropped with no answer.
- An untracked packet, one a `notrack` rule exempts, matches no reply line, as
  [the limits](design/limits.md#the-antispoof-filter) say.

The sets follow the mesh's table on every change of it. Where the daemon writes
the routes, under `cap.table`, the route reconciler reads the mesh's table
through the filter's route source. The source hands the reconciler a hold in
place of each learned route whose own destination has an address outside the
overlay that `none4` or `none6` may hold, and the reconciler installs the hold
as an `unreachable` route at the LAN's key in the mesh's table. After each of
its passes, and after each withdrawal that listed its routes, the reconciler
tells the filter which of its routes the kernel may hold: after a pass, each
route of its record of what it installed and each add the kernel answered with
an error since its last listing, and after a withdrawal, each route whose delete
failed and each route of a family it kept. A pass whose listing fails writes
nothing and tells the record again. A withdrawal that listed its routes leaves
the record as that listing and its deletes left it, so such a pass after one
tells only the routes whose delete failed and the routes of a family the
withdrawal kept, whose rules did not all go as its stop asks. The filter leaves
out of the sets the addresses outside the overlay of each learned route into the
tun that the kernel may hold: each the reconciler names, and each the source
handed it since the reconciler's last report. A hold, a throw, a member of a
cover and a route that counts as a default leave no address out. Two orders
follow, whether a pass fails, a write lands late or the kernel refuses a route:

- The route to a LAN another node starts advertising inside a `none` class
  enters the kernel only once a pass has written the sets without the LAN. From
  the first reconciler pass after the learn that installs the hold, a lookup in
  the mesh's table toward the LAN that the hold matches, the host's own among
  them, ends refused at the hold, ahead of any shorter route there, the default
  among them, and of every rule after that lookup. The hold carries the LAN's
  source where it has one, so for an IPv6 LAN routed for one source it matches a
  lookup from that source alone. A lookup from another source passes it, as it
  would pass the LAN's route, and meets what else the table holds for it, the
  default among them. A lookup that ends before the mesh's table, as one a route
  of main longer than `/0` answers at rule 5410, never meets the hold, as
  [where a lookup ends on Linux](routing.md#where-a-lookup-ends-on-linux) gives.
  No hold lands for an IPv4 LAN routed for one source, since the reconciler
  installs no IPv4 route with a source, nor from a reconciler pass whose listing
  fails, which writes nothing. The hold and the LAN's route lie at two keys, so
  the pass that replaces the hold deletes it before it adds the route, and a
  lookup toward the LAN between the two goes as it went before the learn.
- An address of a LAN the mesh no longer carries comes back into the sets only
  once the reconciler has deleted each of its routes into the tun that covers
  the address and counts as no default, and the kernel has answered. While babel
  holds the prefix unreachable, while the delete waits for the reconciler's pass
  and while the kernel refuses it, the address stays out of the sets, so a LAN
  that comes back in between meets no address the sets let in through a route of
  its own. A wider learned route into the tun still in the kernel keeps out the
  addresses of a narrower LAN inside it in the same way. The mesh's default
  keeps none out, so on a node in `cap.exit`'s mode it takes a packet into the
  tun toward an address back in the sets.

A reload that takes addresses out of the overlay wakes the reconciler, and the
source then hands a hold in place of each route it holds back. The sets keep an
address the reload takes out of the overlay as the old overlay had it until the
reload's first pass that writes them and reads them back. Under `cap.table` that
pass comes before the reconciler is handed the new overlay, and an address the
reload brings into the overlay counts as inside it only after the hand-over:
after the reconciler's confirmation where it owes the table an answer, and after
the hand-over alone where it owes none, as
[reloading](reloading.md#an-overlay-that-moves-under-captable) describes. While
the filter's passes fail, the routes to the LANs learned inside a `none` class
since its last good pass wait, and the filter reads not ready. Every other
route, every removal and every route of a node with no `none` class reach the
kernel as before. A route the kernel makes itself lies outside both orders: the
connected route of an address `cap.table` assigns under a shorter length than
its own. The load refuses such an address in the cases
[`cap.table`](configuration-reference.md#captable) lists, so `none4` and `none6`
hold no address outside the overlay that such a route covers. An address that an
earlier instance left on a tun the operator created, such as one left by an
instance killed outright, stays there as another writer's address, as
[addresses and the tun](coexistence.md#addresses-and-the-tun) gives. Where it
lies under a shorter length than its own, its connected route stays with it
until the operator deletes the address or the device, since the load reads the
file alone. A pass that lists the tun's addresses warns
`kernel is leaving an address it does not own whose network reaches a none class outside overlay`
of each such address this process did not add whose network the load would
refuse were the file to assign it, other than an IPv6 link-local address, and
`kernel is leaving an address another writer holds` where the file asks for the
same address at another length. Neither line removes the address. In mode off a
Linux pass lists the tun only while `cap.table` assigns an address or this
process still holds one it added, so a node that assigns none writes neither
line. A pass judges an address by the address and length the listing gives, so
an address another program added with a peer address is judged on its own
network and not on the peer's network, which a Linux kernel routes. At an exit
in `cap.exit`'s mode, a forwarded link's packet meets the mesh's default from a
LAN's learn until the hold lands or the filter's pass writes the sets without
the LAN, as [the limits](design/limits.md#the-antispoof-filter) say.

Two kinds of route are reported, each by an event and a line: a route the source
holds back, `held`, and a route whose addresses the sets leave out while no
learned entry asks for them, `kept`. A route there as two passes in a row end
records its event true, and then false at the first pass end without it. `kept`
false means the route keeps no address out any more: neither the reconciler's
report nor the source's promise names it, or none of its addresses outside the
overlay lies in the sets as derived, as when a learned entry asks for them
again, a reload brings them inside the overlay or no `none` class covers them. A
warning names the routes an event named true that a pass still ends with, once
its spacing has passed since the last warning, and an info line names likewise
the routes an event named false that have not come back, so no warning names a
route that came and went within the spacing. Each line names the first routes in
order and counts them all. A peer that advertises and withdraws many LANs while
the filter's passes fail records an event for each, which can push the filter's
other events, `antispoof.ready` among them, out of the subsystem's history, as
[the events](development/debug.md#events) give. `ranet3 routes` lists the mesh's
table as babel holds it, and no view lists the routes the source holds back.

The chain's `ct` expression turns conntrack on in the network namespace, for
every Linux node, as `nft_ct_get_init` in
[nft_ct.c](https://github.com/torvalds/linux/blob/940de590b839f71d6dc846160534bf202401b8b7/net/netfilter/nft_ct.c)
asks it of `nf_ct_netns_get`, and with it both families' defragmentation, as
`nf_ct_netns_do_get` in
[nf_conntrack_proto.c](https://github.com/torvalds/linux/blob/940de590b839f71d6dc846160534bf202401b8b7/net/netfilter/nf_conntrack_proto.c)
turns it on.

## Which interfaces are inside

Chain `antispoof` accepts whatever arrives on an interface inside the mesh,
before any drop but the first of [what it drops](#what-it-drops). The list is
derived and has no setting:

1. the mesh tun, through which an egress segment's inner packets arrive as well
   on Linux
2. the loopback link, `lo` on Linux and `lo0` on macOS, through which a packet
   this host sends to its own address arrives

On macOS the tun's accept is each drop's `on ! <tun>`, and `lo0`'s pass takes
overlay sources alone, every source a drop there would take, as
[the anchor](#on-macos) shows.

A deployment that carries mesh sources on another interface, a subnet router of
mesh-numbered hosts, is refused at load: a `cap.egress` `advertise` entry that
overlaps the overlay is refused, since the hosts behind such a node arrive on an
interface outside the mesh with a mesh source and the filter would drop them.

## Where it runs

The filter writes these chains and the 6 interval sets `carved4`, `carved6`,
`owned4`, `owned6`, `none4` and `none6` in the nftables table `inet ranet3`,
where [the translator](exit-nodes.md#the-nftables-chains) and
[the kill switch](routing.md#the-kill-switch-on-linux) write their own:

| Chain       | Type     | Hook          | Priority          | Policy   | When                       |
| ----------- | -------- | ------------- | ----------------- | -------- | -------------------------- |
| `antispoof` | `filter` | `prerouting`  | -450              | `accept` | where `overlay` is written |
| `entry`     | `filter` | `postrouting` | 110 (`srcnat`+10) | `accept` | every Linux node           |

Prerouting comes before the routing decision, so a forged packet to one of this
node's own addresses is dropped as well as one to forward. Priority -450 comes
before defragmentation and conntrack, so a fragment with a forged source is
dropped before it waits for reassembly, and a forged packet creates no conntrack
entry. Each rule carries its spelling as its comment, which `nft list ruleset`
shows: `accept via ranet3`, `drop ipv4 source @carved4`,
`accept via eth0 source 203.0.113.0/26`,
`accept exempt via wl* source 203.0.113.64/26`,
`drop ipv4 source 203.0.113.0/24`, `drop ipv6 entering the mesh`. Only the drops
carry counters.

Chain `antispoof` needs no forwarding. With forwarding off the kernel routes
nothing from the node's interfaces into the tun, but a forged mesh source to the
node's own address still reaches the host's services, and a host firewall's
reverse path check in loose mode passes it wherever it finds a route back to
that source through the tun, as for a live node's address. The chain drops that
packet too, so it runs wherever `overlay` is written.

A pass reads its chains and sets back: every rule of both chains in order,
whoever wrote it, the table's flags, each chain's type, hook, priority and
policy, and each set's elements as the ranges a lookup in the set finds. A
catchall element, the element a lookup in the set falls back to where it finds
no other, reads as every address. An element that carries an expression reads as
a fault. When anything differs from what the configuration asks for, a rule
another writer added, a flushed set, a dormant table or a policy of drop among
it, the pass rewrites both chains and every set in 1 transaction and leaves the
table's other chains as they are, beyond
[what goes of another writer's](coexistence.md#what-goes-of-another-writers),
then reads them back again. When a chain or set of the filter's reads back
otherwise than written and the difference is one nf_tables will not change in
place, that transaction deletes it and makes it again, except where another
writer holds it, as
[sharing a host](coexistence.md#a-writers-own-that-another-writer-holds) gives.
Where nf_tables refuses that transaction with `file exists`, the pass sends it
once more as [sharing a host](coexistence.md#the-nftables-table) gives.

A change of the mesh's table or the host's interfaces that moves only a set
deletes each range that set no longer holds and adds each new one, a range's
start and end together, in 1 transaction, the chains left alone, so a lookup
meets the set before the change or after it. One LAN coming or going sends every
nf_tables listener a notification for each element of the ranges that differ: 2
to 6 for a LAN enclosing no other, and more for one that does, since the ranges
of the LANs inside it go or come with it.

nf_tables keeps a generation for the namespace, which each transaction of any
writer that
[commits](https://github.com/torvalds/linux/blob/c03c1a14507dfaf8b856c2608f9ac216021fc222/net/netfilter/nf_tables_api.c#L10927)
a change moves. A pass that changes only a set may send its transaction with no
read of the filter before it, where the generation it asks nf_tables for equals
the one it asked for before the last read that found the filter as written and
ready. The sweep, the start and a pass that another writer's change wakes read
first. A read that fails fails the pass. A pass reads the filter after its fill
or rewrite where that write returns success.

Equal generations do not show that the read between them saw every transaction
they count, since nf_tables
[can answer with the new generation of a commit](https://github.com/torvalds/linux/blob/c03c1a14507dfaf8b856c2608f9ac216021fc222/net/netfilter/nf_tables_api.c#L11021-L11037)
before a dump of the filter sees every change of that commit. Nor do they show a
transaction that commits after the pass asked for the generation and before its
own transaction. A pass over such a transaction can still end ready where the
transaction changed none of the filter's chains and sets, or changed only what
the pass's own transaction then writes as wanted. A change to the filter's other
chains and sets is caught by the read after, which reads back every chain and
set of the filter as above.

A pass that skipped its read is retried where nf_tables refuses its transaction,
and that pass logs `antispoof filter pass failed, retrying` and emits
`antispoof.pass` with the error. It is retried too where its read after finds
the filter otherwise, and that pass emits `antispoof.pass`. A pass whose
transaction's answer is lost fails as on a refusal, with no read after it, and
the retry reads. Each of these retried passes reads not ready until a later read
finds the filter as written, which the retry brings about by writing the filter
again or by finding the filter already as it wants.

A pass runs every 30 seconds, and a failed one is retried after 1 second,
doubling up to the 30. Another writer deleting the table or setting a flag on
it, or adding, changing or deleting one of the filter's chains, a rule in one or
an element of one of its sets, wakes a pass at once. The first pass to read the
change back, whatever woke it, the change's own wake, the sweep or lost
notifications, reads the filter not ready from that readback until a pass puts
them back in 1 transaction, and the filter stays not ready while another writer
holds a chain or set of the filter's that the pass would otherwise delete and
make again, as above. Where another pass read the change first, the pass the
change woke then reads the chains back as written and leaves the filter ready. A
pass whose rules changed since the last pass that read the filter ready, on a
reload or a move of the routes or the network, reads the chains back otherwise
against the new rules whatever another writer did, so it judges that one read
against the earlier rules too, and reads the filter not ready as above only
where they read back otherwise as well, as after a deletion. A filter already
not ready, as after a write the host refused, reports no change of another
writer's: its readiness does not move, and status keeps the reason its last pass
gave until the pass that reads the change ends. Between the change and that
transaction forged packets may pass. The filter's own writes wake no pass of the
filter's, nor do the translator's and the kill switch's writes of their chains,
rules and sets. Lost notifications wake passes as
[sharing a host](coexistence.md#the-nftables-table) gives. Such a pass leaves
readiness as it was where it reads the chains back as written, and where it
finds a change the lost notifications told of, a deletion among them, it reads
the filter not ready before the transaction that puts them back, as above.

The lifetime of its chains and sets:

- The start writes them with the filter's first pass, before the reconciler
  routes anything into the tun. Chains and sets an earlier instance left are
  taken over: a first pass that reads them back as it would write them keeps
  them, with their counters, and one that does not rewrites them in 1
  transaction, so `antispoof` drops forged sources throughout.
- `ranet3 down` leaves them: the kernel still forwards and the host's services
  still trust mesh sources.
- A stop on `SIGINT` or `SIGTERM` withdraws its chains and sets last, leaving
  the shared table as [sharing a host](coexistence.md#the-nftables-table) gives,
  after the reconciler withdrew the routes into the tun and the mesh closed its
  sessions, so nothing forwards into the mesh by the time they are gone.
- A start that a refusal or either signal ends before its build completes, after
  the filter's first pass, withdraws its chains and sets where that pass made
  them, and leaves those the pass found, taken over or rewritten, logging
  `antispoof filter is leaving the chains it found`. A first pass that fails
  ends the start the same way, and one whose read fails leaves whatever is there
  and logs nothing beyond the start's refusal.
- The stop a failed tun or
  [an unread request](reloading.md#prepublication-failures) causes leaves them,
  as [the kill switch's](routing.md#the-kill-switch-on-linux) stop leaves its
  chains, and logs
  `antispoof filter is leaving its chains after the mesh failed`. After a failed
  tun `antispoof` keeps dropping forged sources while the supervisor starts the
  daemon again. After an unread request the host may hold other rules than the
  file asks for. `entry` passes every packet at its first line with the tun
  gone, and the next start takes them over as above. While RANet3 stays down,
  the operator removes the chains, and with them their drops, by
  `nft delete chain inet ranet3 antispoof` and
  `nft delete chain inet ranet3 entry`, which leave the 6 sets for the next
  start to take over. The whole table also holds the kill switch's chains, whose
  delete [can open the host](routing.md#the-switchs-rules-after-a-killed-run),
  the sourced filter's and the translator's. All of them go by
  `nft delete table inet ranet3`.
- The stop of a start that
  [the reconciler's first pass refuses](routing.md#the-kill-switch-on-linux)
  leaves them too, those it wrote itself among them, whatever `fallback` asks
  for, and logs
  `antispoof filter is leaving its chains after the start was refused`. The next
  start takes them over, and the operator removes them, as after a failed tun.
- After `SIGKILL` they stay, since the table carries no owner flag: the tun goes
  with the process, `entry` passes every packet at its first line, and
  `antispoof` keeps dropping forged sources until RANet3 starts again and takes
  them over.

### The pf anchor on macOS

On macOS the filter writes the anchor `com.apple/ranet3`, a child of
`com.apple`, which the stock main ruleset of `/etc/pf.conf` calls with
`anchor "com.apple/*"`, so pf evaluates it among `com.apple`'s other children in
the order of their names. The filter runs only where `overlay` is written, and a
Mac with no `overlay` leaves pf as it found it but for what an earlier run's
record names, which its start gives back, as below.
[The limits](design/limits.md#the-antispoof-filter) give what turning pf on
means for the rest of the host. pfctl is the only program the daemon runs on pf,
and every load and flush names the anchor. `pfctl -a com.apple/ranet3 -f -`
loads the anchor whole in 1 transaction, which replaces every ruleset it holds
and leaves it as it was where pfctl refuses the text, then `-t <table> -T kill`
removes each table of the anchor the load does not define, which that
transaction keeps, by the whole name pf holds, a tab or a newline in it
included. `pfctl -a com.apple/ranet3 -T load -f -` loads its tables alone in 1
transaction, which keeps the rules and their counters, when only the carved sets
move. Each pass reads the anchor back with `-sr -vv` for its filter rules,
`-s nat` for its nat, binat and rdr rules, `-s dummynet`, `-s Tables -vv` and
`-T show` for each table, and `-F rules`, `-F nat`, `-F dummynet` and
`-F Tables` empty its rulesets and tables. The pass's other reads,
`pfctl -s References`, `pfctl -sr` of the main ruleset, `pfctl -s Interfaces -v`
and at times `pfctl -s info`, name no anchor and change nothing. The one write
that names no anchor gives back a reference by its token, with
`pfctl -X <token>`.

The daemon keeps pf enabled with a reference of its own, which `DIOCSTARTREF`
takes and `pfctl -s References` lists under the daemon's pid, and records its
token beside that pid in `pf.json`, in the directory
[`--state-dir`](cli.md#running-the-node) names, `/var/db/ranet3` by default,
before it writes the anchor. A reference outlives the process that took it, and
pf gives a freed token's value to later references of any process, since a token
is the hash of its allocation
([pf_ioctl.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/net/pf_ioctl.c#L341-L368)),
so the daemon counts a token as its own only where pf lists it under the pid the
record holds, and gives back nothing else. pf runs while any reference is held
([pf_ioctl.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/net/pf_ioctl.c#L1669-L1695)),
so the daemon never runs `pfctl -e` or `pfctl -d`.

The anchor's and the reference's lifetime:

- The start takes a new reference, records it, then gives back the one an
  earlier run recorded, where pf still lists it under that run's pid, so pf
  stays enabled throughout where that reference kept it so. Where pfctl refuses
  to give the earlier one back, the start fails naming the refusal, with both
  references held and recorded for the next start. Its first pass takes the
  anchor over as Linux's takes its chains.
- A start refused after it took its reference, its first pass not ready or a
  later step of the start failing, gives that reference back and empties the
  record, and empties the anchor where its own pass wrote it, as a refused Linux
  start removes the chains it made. Where the start found an anchor an earlier
  run left, that anchor stays, and so does the new reference where it took the
  place of an earlier run's that pf still listed, so pf runs as the start found
  it.
- A start without `overlay` takes no reference. Where the record names one, it
  empties the anchor, gives back each recorded reference pf lists under its pid,
  and empties the record, so pf runs as it would had that run stopped. Where pf
  listed one, it logs
  `antispoof filter gave back the pf anchor and reference an earlier run left, since overlay is not written`.
  Where pfctl refuses a release, the record keeps that token for the next start,
  and the start fails naming the refusal, with no such line.
- A stop on `SIGINT` or `SIGTERM` empties the anchor's own rulesets and tables,
  also where its readback fails, then gives the reference back and empties the
  record, which stops pf where no other program holds a reference. Each pfctl
  run is ended after 10 seconds, and a stop where every run hangs makes up to 6,
  so it can outlast the 30 seconds launchd gives a stopping daemon under
  [the nix-darwin module](service.md#nix-darwin) before it kills it, which
  leaves the anchor and the reference as a crash does, below.
- The stop a failed tun or
  [an unread request](reloading.md#prepublication-failures) causes leaves the
  anchor, the reference and its record, and logs
  `antispoof filter is leaving its chains after the mesh failed`. pf keeps the
  anchor's rules while the supervisor starts the daemon again, and the next
  start takes both over, or gives both back where it has no `overlay`.
- After a crash the anchor and the reference stay, and keep dropping forged
  sources. Its drops spare a utun that went with the process, so an overlay
  source on a utun another program opens under that unit passes until the next
  start rewrites the anchor for its own utun, as
  [the limits](design/limits.md#the-antispoof-filter) say. While RANet3 stays
  down, the operator empties the anchor with the 4 flushes
  [above](#the-pf-anchor-on-macos), each under `-a com.apple/ranet3`, and runs
  `pfctl -X <token>` with the token `pf.json` holds only where
  `pfctl -s References` lists that token under the pid `pf.json` holds beside
  it, the check the daemon makes, since pf may have given a freed value to
  another program's reference, which `-X` would end. A token listed under no
  such pid is left alone, and `pf.json` as it is for the next start.
- A reboot ends every reference and every rule. The next start finds the record
  naming a token pf does not list under its pid, drops it unreleased and takes
  its own.

## Readiness

The filter is ready while its chains and every set read back as the
configuration asks, holding nothing else, at their hooks, priorities and
policies, in a table with no flags. Readiness holds nothing back: an
[egress segment](exit-nodes.md#readiness) follows the translator alone. While
the filter is not ready the pass retries, the log warns,
`ranet3_antispoof_ready` reads 0, and `status` and `ranet3 debug rules` say why.
Where the reason is a set's, a catchall element shows as every address, as in
`its set carved4 holds { 0.0.0.0/0 }, where { 192.0.2.0/24 } was written`, and
an expression on an element shows as `an element's expression` after the ranges
the set holds.

At startup the daemon refuses to start on Linux when the first pass cannot
install its chains and sets and read them back, which on a host means a kernel
without nf_tables or conntrack, a daemon without `CAP_NET_ADMIN`, nftables
changes interrupting one of its reads
[3 times in a row](design/limits.md#dataplane-and-sockets), or another writer
holding a chain or set of the filter's that the pass would otherwise delete and
make again, as [where it runs](#where-it-runs) gives. A node does not run
without its entry chain.

On macOS the pass runs every 5 seconds, since pf tells no program of another's
change, so another program's change to the anchor goes unnoticed for up to 5
seconds. The first pass to read such a change back reads the filter not ready
from that readback until it loads the anchor again, as on Linux. The anchor
reading back as written is not enough there, and the filter is ready only while
pf evaluates it too:

- pf lists the daemon's reference under the daemon's pid. `pfctl -d` ends every
  reference and stops pf, and another program's `pfctl -X` ends one, which stops
  pf where no other reference holds it
  ([pf_ioctl.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/net/pf_ioctl.c#L1659-L1695)).
  A pass that finds the reference gone reads whether pf runs from
  `pfctl -s info`, then takes a new one and records it, and leaves the anchor,
  which pf keeps while stopped. Where pf was off, the new reference turns it
  back on. Where another holder kept pf running, pf was not off, and the new
  reference only takes the old one's place. Where `pfctl -s info` fails, the
  pass takes the new reference all the same, and says pf's state could not be
  read. The pass logs which at warning, with why it took the reference and how
  to turn the filter off, as [the log lines](#watching-it) list, and records
  `antispoof.pf`. Removing `overlay` is the way to turn the filter off, since a
  pass turns pf back on within 5 seconds of `pfctl -d`. Where the new reference
  cannot be taken, the filter reads not ready, naming the refusal.
- The main ruleset calls `com.apple/*` for every packet in, as the stock line
  does, which pfctl prints as `anchor "com.apple/*" all`, or the same with `in`.
  pf skips an anchor rule whose direction, interface, family, protocol or
  addresses a packet does not match before it steps in
  ([pf.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/net/pf.c#L5272-L5348)),
  so a call naming `out`, an interface, `inet`, `inet6`, a protocol or an
  address reads as no call. So does one inside an inline anchor's braces, which
  pfctl prints indented and pf resolves relative to that inline anchor
  ([pf_ruleset.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/net/pf_ruleset.c#L494-L519)).
  `pfctl -F all` or another program's ruleset replaces the stock one, and the
  filter reads not ready, naming the missing line and `pfctl -f /etc/pf.conf`,
  which loads the stock ruleset again. The daemon never edits the main ruleset.
- pf skips no interface outside the mesh. A `set skip` naming one, loaded with
  the main ruleset, makes pf pass every packet on it before any rule
  ([pf.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/net/pf.c#L9756)),
  a forged overlay source among them, and the filter reads not ready, naming
  each skipped interface and `pfctl -f /etc/pf.conf`, as
  [pf on macOS](coexistence.md#pf-on-macos) gives. A skip of the mesh utun or
  `lo0` changes nothing the filter passes or drops, since the tun's packets meet
  no drop and `lo0`'s pass takes every overlay source there.

None of these reasons rewrites the anchor, which reads back as written
throughout. The start refuses to run where the first pass reads any of them, as
a Linux start does, and [pf on macOS](coexistence.md#pf-on-macos) gives the
refusal and the host's fix. An anchor holding a rule or table the filter never
writes, another program's stateful pass, a translation or dummynet rule such as
an `rdr pass`, or a table of another name, whatever its bytes, is a fault like
any other the readback finds, which the next pass replaces by loading the anchor
whole. A rule, a table's line or a table's entry the readback's parsers cannot
read, and any translation or dummynet rule, are logged with the fault, cut past
1024 bytes with the count of bytes left out, as [the log lines](#watching-it)
list. The warning comes again only for a fault whose cut text differs from the
last one found, or for the first fault after a pass's readback that read every
ruleset and table of the anchor, so a change past the cut that keeps the fault's
length logs nothing. A program that puts its rule back after each load is logged
once a pass where the readback that follows the load finds the rule gone, and
where its rule is back by then, again only when the cut text changes. A pass
that finds such a rule back after a pass that read the filter ready reads the
filter not ready, and a readback after its load that finds the rule gone reads
it ready again. The filter logs `antispoof filter not ready`, with
`another writer changed its table`, and `antispoof filter ready` on these moves
alone, so a filter the rule holds not ready across passes logs neither again
until it reads ready.

## Nodes that forward without it

Where no antispoof filter runs, a node whose host forwards logs a warning at
startup and at every reload, naming the families it reads as forwarding and the
platform, as
`config: this node forwards IPv4 and IPv6 and android runs no antispoof filter, so a host on any of its links can reach this host's own services under a mesh source`.
No filter runs on a Mac with no `overlay` or on Android and iOS, and a node with
no `overlay` says `and writes no overlay,` after the families.

A family whose setting the node cannot read is not named, and a node that can
read neither logs no warning. The warning is of the inbound side alone, since
the tun read judges what enters the mesh there, as [the platforms](#platforms)
below say, though a host on the node's links can still send under one of the
node's own addresses. On Linux the tun read and `entry` keep a forged source out
of the mesh and chain `antispoof` runs wherever `overlay` is written, on a Mac
with `overlay` the tun read and chain `antispoof` do, and neither logs the
warning.

## Platforms

The filter's nftables chains are Linux's alone. On macOS `overlay` turns pf on
and the filter writes chain `antispoof` into
[its anchor](#the-pf-anchor-on-macos), as [the chain on macOS](#on-macos) gives,
with every carve-out and exemption. `status` reads
`pf anchor com.apple/ranet3, inside utun7 lo0, 2 overlay prefixes, carving 192.0.2.128/25 on en0, dropped 11 overlay sources and 1 carved sources`
on the antispoof line, with no drops entering the mesh, since the anchor holds
no entry chain. A Mac with no `overlay` leaves pf as it found it, once it gives
back what [an earlier run left](#the-pf-anchor-on-macos).

The start and a reload on macOS refuse an exemption under an exact interface
name the anchor cannot write, one holding a byte other than an ASCII letter, a
digit or `_`, such as `br-lan`, and the error names it.

Android and iOS load `overlay` and `cap.antispoof`, with every refusal of
theirs, and enforce neither, so a host on one of a node's interfaces can reach
the node's services under an overlay source. With `overlay` written, `status`
reads `not enforced on android, 2 overlay prefixes` on the antispoof line and
`ranet3 debug rules` reads `Antispoof filter, not enforced on android`, naming
the platform, and no pass logs anything. A node there, or on a Mac with no
`overlay`, that forwards gets
[the warning above](#nodes-that-forward-without-it).

The entry chain's place on every other platform, macOS among them, is the tun
read's own: it drops a read from a source this node does not own toward every
destination and counts it `unowned_source` on the `Transit` line and in
`ranet3_transit_packets_total`, as [metrics](metrics.md#transit-counters) lists.
A multicast destination never reaches the check, since the read drops it first,
and a read [the rule on addresses no router forwards](routing.md#transit) drops
or answers skips it. No reply passes it, since the read cannot tell one from a
new flow, as [the limits](design/limits.md#transit) say of the errors it drops.
The drop applies to the packet an IPv6 read carries as well.

There the overlay still bounds what the process does itself. Every local segment
loads and acts only on an outer source in the overlay's IPv6 prefixes, and the
[forwarding decision](segment-routing.md#at-the-border-of-the-mesh) reads the
overlay, as on Linux. With `cap.table` a Mac holds each overlay prefix with a
reject route on `lo0`, so an overlay destination no node announces is refused
there, as [the kill switch on macOS](routing.md#the-kill-switch-on-macos) gives,
and a link whose network holds an overlay prefix whole is carved and takes no
hold there. [Platforms](platforms.md) lists what each one carries.

## Reloads

`overlay` appearing or going is a restart, since the filter and its pass are
built once at startup, as the translator is, and a reload refuses it with
`config: overlay added, restart to apply` or
`config: overlay removed, restart to apply`. A changed `overlay` list or
`cap.antispoof` block applies in place, named `overlay` and `cap.antispoof`
among the capabilities the reload applied: the reload hands both to the filter,
with the ranges inside the overlay that `cap.route` announces and the node
addresses of this node, among them each address `cap.table.localize` assigns
where it is set, and the pass that wakes rewrites chain `antispoof` and the
carved sets from what the filter was handed, not the file the reload stores
after, with the mesh's table and the host's links as they are then. A reload
that moves only those ranges or addresses hands them on too. With `cap.table`,
the reconciler's pass moves the policy rules and holds it derives from the
overlay too, as [routing](routing.md#policy-rules-on-linux) lists them. A moved
overlay then reaches the filter in 2 requests, where no earlier reload left the
reconciler's table
[apart from the served file](reloading.md#an-overlay-that-moves-under-captable).
The first comes before the reconciler is handed the table and holds the none
sets inside both overlays. The second lets go of the old overlay, behind the
reconciler's confirmation where it owes the table an answer and behind the
hand-over alone where it owes none. A table the reconciler could not put back,
refused on the way back or has yet to answer for leaves the filter on both. From
then on, and after a way back with the overlay unmoved that failed at the table
or at the filter or went unanswered, the filter lets go of an overlay only
behind a table the reconciler confirmed, as
[reloading](reloading.md#an-overlay-that-moves-under-captable) describes.
Reordering a list is no change.

## Watching it

`status` prints 1 line for the filter, after the egress line: the table and its
chains, the interfaces inside, the overlay prefixes, each carve-out as
`carving <prefix> on <link>`, and the packets each kind of drop counted as of
the last pass, the overlay's, the carved prefixes' and those entering the mesh.
A node with no `overlay` prints the table, chain `entry` and its drops alone,
and a Mac prints no drops entering the mesh, since its anchor holds no entry
chain. A filter whose chains are not read back reads `not installed`, with the
reason, also where they are there and hold another writer's rule or sit in a
dormant table. While the filter is asked to hold its none sets inside another
overlay beside its own, `status` adds the note
`Antispoof: the filter was last asked to hold its none sets inside 2 overlays`
and `ranet3 debug rules` a line for each, as
[reloading](reloading.md#an-overlay-that-moves-under-captable) gives.

`ranet3 debug rules` reads its chains' rules now, through a socket of its own,
so an operator who sends a test packet reads the counters of that moment rather
than of the last pass. It lists both chains with the hooks and priorities they
are written at and the rules read now, the exemptions' accepts among them, and
each set with the elements the last pass asked for, beside every policy rule the
kernel holds and the rules the reconciler derives from the overlay, as
[the debug page](development/debug.md) describes.

On macOS the status's `antispoof` object carries a `pf` block with the anchor,
the daemon's `token` and `pid`, `listed`, whether pf lists the one under the
other, and `called`, whether the main ruleset calls `com.apple/*`, as the last
pass read them. `ranet3 debug rules` heads the anchor's rules by their
direction, `in` for chain `antispoof`, with no priority and packet and byte
counters read now on drop rows. Labels matching desired rules are shown as those
rules' full spellings. The view then lists the carved table, the daemon's
reference and main ruleset call from the last pass, and every reference
`pfctl -s References` lists now, by pid and process name:

```
Antispoof filter, pf anchor com.apple/ranet3, read 2 seconds ago, ready
  chain antispoof, in
    accept  via lo0
    drop    ipv4 source @carved4  1 packets, 84 B
    drop    ipv6 source @carved6  0 packets, 0 B
    accept  via en0 source 192.0.2.128/25
    accept  exempt source 192.0.2.32/27
    accept  exempt via bridge100 source 3fff:10:2222:3333:4444:5555:6666:7777/128
    accept  exempt via en0 source 3fff:10:1::/48
    accept  exempt via en1 source 3fff:10:1::/48
    accept  exempt via en1 source 192.0.2.64/26
    drop    ipv4 source 192.0.2.0/24  2 packets, 168 B
    drop    ipv6 source 3fff:10::/32  9 packets, 936 B
  table carved     192.0.2.200, 3fff:10::/48
  pf reference     token 9223372036854775809 of pid 4242, listed
  pf main ruleset  calls com.apple/*
  pf enabler       pid 4242 ranet3
  pf enabler       pid 377 othervpn
```

The rule for `bridge100` is labelled `accept exempt via bridge100 2` in the
anchor, its spelling past 63 bytes.

| Log line                                                                                                                                                                                                                                                                      | Level | When                                                                                                                                                                                                      |
| ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `antispoof filter in <where>, inside <interfaces>`                                                                                                                                                                                                                            | info  | the daemon starts the filter                                                                                                                                                                              |
| `antispoof filter installed`                                                                                                                                                                                                                                                  | info  | a pass rewrote its chains, with `rules`, `replaced` and `where`                                                                                                                                           |
| `antispoof filter found its pf anchor holding what it never writes, which the pass replaces`                                                                                                                                                                                  | warn  | on macOS, a readback found what its parsers cannot read or a translation or dummynet rule in the anchor, with `fault`, cut past 1024 bytes, and `where`, repeated as [readiness](#readiness) gives        |
| `antispoof filter pass failed, retrying`                                                                                                                                                                                                                                      | warn  | a pass failed, with `err` and `retry_in`                                                                                                                                                                  |
| `antispoof filter not ready`                                                                                                                                                                                                                                                  | warn  | its chains stopped reading back, with the reason as `detail`                                                                                                                                              |
| `antispoof filter ready`                                                                                                                                                                                                                                                      | info  | its chains read back again                                                                                                                                                                                |
| `antispoof carves the overlay for a link that holds part of it`                                                                                                                                                                                                               | warn  | a carve-out came, with `link` and `prefix`                                                                                                                                                                |
| `antispoof no longer carves the overlay for a link`                                                                                                                                                                                                                           | info  | a carve-out went, with `link` and `prefix`                                                                                                                                                                |
| `antispoof drops part of an exemption, since another node's prefix holds it`                                                                                                                                                                                                  | warn  | another node's prefix came to hold part of an exemption, with `exemption`, `interface`, `prefix`, `carved`, `routed_via` and `router_id`                                                                  |
| `antispoof no longer drops part of an exemption for another node's prefix`                                                                                                                                                                                                    | info  | that prefix went, with `exemption`, `interface` and `prefix`                                                                                                                                              |
| `antispoof admits this node's range though another router announces it too`                                                                                                                                                                                                   | warn  | another router came to announce an own range an exemption overlaps, with `exemption`, `interface`, `prefix` and `router_id`                                                                               |
| `antispoof no longer sees another router announce this node's range`                                                                                                                                                                                                          | info  | that conflict went, with `exemption`, `interface` and `prefix`                                                                                                                                            |
| `antispoof leaves out an exemption naming a device inside the mesh, where no overlay or carved drop applies`                                                                                                                                                                  | warn  | the start or a reload brought in an exemption under the exact name of the mesh tun or the loopback link, which writes no rule, with `interface` and `prefix`                                              |
| `antispoof filter withdrawn`                                                                                                                                                                                                                                                  | info  | its chains and sets are removed at shutdown, or by a start that ended in its build after making them                                                                                                      |
| `antispoof filter is leaving its chains after the mesh failed`                                                                                                                                                                                                                | warn  | the stop a failed tun or an unread request causes left its chains, with `where`                                                                                                                           |
| `antispoof filter is leaving its chains after the start was refused`                                                                                                                                                                                                          | warn  | the stop of a start the reconciler's first pass refused left its chains, with `where`                                                                                                                     |
| `antispoof filter is leaving the chains it found`                                                                                                                                                                                                                             | info  | a start that ended before its build completed left the chains its first pass's read found, with `where`. A read that failed logs only the start's refusal                                                 |
| `nf_tables notification read failed, reconnecting`                                                                                                                                                                                                                            | warn  | a read of the filter's notification socket failed, with `table`, `chains` and `err`, and the monitor subscribes again, whose rejoin wakes a pass that reads what another writer changed meanwhile         |
| `nf_tables notification subscription failed, retrying`                                                                                                                                                                                                                        | warn  | the monitor's subscription after a read error failed, with `table`, `chains` and `err`, and it tries again after twice the last wait, 5 seconds at most                                                   |
| `nf_tables chain handles unread after a loss, reconnecting`                                                                                                                                                                                                                   | warn  | after lost notifications the monitor could not read the handles of the filter's chains, with `table`, `chains` and `err`, and subscribes again as after a read error                                      |
| `this daemon took its reference on pf again, since pf no longer listed it, which pfctl -d or another program's pfctl -X ends: pf was off, and this daemon turned it back on, so the host's protection was off until now, and removing overlay turns the antispoof filter off` | warn  | on macOS, a pass took a new reference where pf no longer listed the daemon's and pf was off, which the new one turned back on, with `token`, `pid` and `pf_off`                                           |
| `this daemon took its reference on pf again, since pf no longer listed it, which pfctl -d or another program's pfctl -X ends: pf was not off, as another holder kept it running, and removing overlay turns the antispoof filter off`                                         | warn  | on macOS, a pass took a new reference where pf no longer listed the daemon's and another holder kept pf running, with `token`, `pid` and `pf_off`                                                         |
| `this daemon took its reference on pf again, since pf no longer listed it, which pfctl -d or another program's pfctl -X ends: whether pf was off could not be read, and removing overlay turns the antispoof filter off`                                                      | warn  | on macOS, a pass took a new reference where pf no longer listed the daemon's and `pfctl -s info` failed, with `token`, `pid` and `err`                                                                    |
| `pf released the reference an earlier run left`                                                                                                                                                                                                                               | info  | on macOS, a start, with `overlay` or without, gave back the reference the record named, with `token` and `pid`                                                                                            |
| `pf dropped the record of a reference it no longer lists under its pid, which a reboot or another program stopping pf ends`                                                                                                                                                   | info  | on macOS, a start found the record naming a reference pf no longer lists under its pid, or a pass's renewal dropped the daemon's own ended reference beside the renewal's warning, with `token` and `pid` |
| `antispoof filter gave back the pf anchor and reference an earlier run left, since overlay is not written`                                                                                                                                                                    | info  | on macOS, a start without `overlay` found the record naming a reference pf still listed under its pid, emptied the anchor and gave it back, with `where`. One pfctl refused fails the start, naming it    |

A stop of a filter that is ready, the one a failed tun causes among them, logs
`antispoof filter not ready` at info. A stop of a filter that is not ready, as
it often is after an unread request, logs no such line.

A pass that rewrote its chains or a set, or failed, records an `antispoof.pass`
event with `trigger`, `took`, `installed`, `wrote` and, on failure, `err`. A
change of readiness records `antispoof.ready` with `ready`. A pass that read a
counter move records `antispoof.dropped` with the packets since the pass before
of each drop a rule of the pass writes, at most once per pass. A carve-out
coming or going records `antispoof.carve`, and another node's prefix coming to
hold part of an exemption, or another router's offer for a range of this node's
own that an exemption overlaps, records `antispoof.conflict`. The routes
[the entry chain](#the-entry-chain) reports record `antispoof.held` with `route`
and `held`, and `antispoof.kept` with `route` and `kept`. On macOS a pass that
took a new reference on pf records `antispoof.pf` with `token`, `pid` and
`pf_off`, whether pf was off, which it leaves out where pf's state could not be
read.

| Metric                                                  | Meaning                                      |
| ------------------------------------------------------- | -------------------------------------------- |
| `ranet3_antispoof_ready`                                | whether its chains read back, 1 or 0         |
| `ranet3_antispoof_dropped_packets_total{reason,family}` | packets dropped by kind, as of the last pass |

The reasons are `overlay_source`, `carved_source`, `mesh_entry` and
`mapped_source`, each in the families a rule of the last pass drops it in, and a
drop no rule writes has no series: `carved_source` in a family no carve-out and
no exemption is of, as [what it drops](#what-it-drops) gives, and `mesh_entry`
and `mapped_source` on macOS, since the anchor holds no entry chain and no
mapped drop. `mesh_entry` counts what the entry chain kept out of the mesh, and
`mapped_source`, in `ipv6` alone, the IPv4-mapped sources the first rule drops
from any interface, the tun included. A rewrite of its chains starts the
counters from 0, which a scrape reads as a counter reset. On macOS a load of the
tables alone keeps the counters.
