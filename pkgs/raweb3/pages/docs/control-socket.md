---
# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: CC-BY-4.0
title: "Control socket"
description: "Asking a running node questions, and the verbs that act on one."
created: 2026-09-21
updated: 2026-12-31
order: 80
---

`--control /var/run/ranet3/control.sock` is where the daemon answers, and is the
default, so a node is askable without having been configured to be.
`--control ""` turns it off. The socket is mode 0660, owned by the daemon's
user, root under both modules, and in the daemon's group, which the unit names.

The daemon bounds each connection by an idle timeout. It also bounds the
connections open at once across every caller. Each connection costs a
descriptor, and a node out of descriptors cannot answer anyone. Past the limit,
the daemon closes a new connection as it accepts it. That client learns at once
that it was refused, and a shutdown never waits for a free place.
[Limits](#limits) gives the values.

## Who may use it

Whoever can open the socket runs every command, the `ranet3 debug` tree
included, and nothing past the socket's mode checks the caller. Root, the
daemon's user and the members of the daemon's group can open it, which makes the
group root-equivalent for the daemon. A member can:

- take the node off the mesh with `down`, which holds through restarts and
  reboots until `up`
- withdraw [the kill switch's](routing.md#the-kill-switch-on-linux) rule and
  chains, or on macOS [its rejects](routing.md#the-kill-switch-on-macos), with
  `disable reconciler` or `exit clear`, as
  [the verbs](#acting-on-a-running-node) describe, and stop steering or the
  responder
- on a node with `cap.exit`, send the host's internet traffic through any
  segments with `exit use --sids`, whether or not the file names them. The
  choice holds through restarts and reboots
- read in plaintext with `debug trace` the packets the node's forwarding
  decision handles, up to the trace's rate, other users' and other nodes'
  traffic among them
- send probes as the node with `debug probe`, and questions of the address a
  peer sees with `debug nat`

Give the group only to someone who may already act as root on the daemon.
[Running it as a service](service.md#options) names the group each module uses.

The events `control.verb` and `control.trace.started` carry the caller's uid and
pid, as [debugging](development/debug.md) lists. They are an in-memory record,
the last 1024 events of their subsystem, which a restart clears. Each request
for a verb also writes a `control verb` line at info to the daemon's log, and
each `debug probe`, `debug nat` and `debug trace` request a `control debug call`
line, with its path, the caller's uid and pid, and a trace's query, before the
daemon checks the request. A read writes none. While the start waits for the key
or the trust document, the socket answers a reload alone and writes no such
line. These lines are the lasting record of who acted on the node, who probed
and who traced while the daemon logs at `info` or `debug` and its log is kept. A
`logLevel` of `warn` or `error` drops them, and so does nix-darwin's
`logFile = null`, which discards the daemon's output, as
[the options](service.md#options) say.

## Socket directory

The socket and each directory the daemon makes on the way to it take the
daemon's group before their mode lets that group in, whichever group the system
gives a new file ([Linux](https://man7.org/linux/man-pages/man2/open.2.html),
[macOS](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/open.2.html)).
A directory the daemon makes is mode 0750. The daemon binds the socket first in
a directory of its own beside the path, mode 0700 and named `.control-` and a
number, sets the socket's group and mode there and renames it onto the path, so
only the daemon's user can reach it before its mode is set. That directory is
removed once the socket is in place, and its name adds up to 20 bytes to the
path the socket is first bound at, which [limits](#limits) counts.

A directory that already exists keeps its group and mode. On macOS, a directory
in the group `daemon` keeps the socket out of reach of the daemon's group. Stop
the daemon, give the directory the daemon's group with `chgrp`, and start the
daemon again. A reboot works as well, because it clears `/var/run` and the
daemon makes the directory again.
[Running it as a service](service.md#nix-darwin) gives the commands for the
nix-darwin job. Under the NixOS module, systemd makes `/run/ranet3` in the
unit's group and removes it when the unit stops.

A custom `--control` path refuses startup when its directory or an ancestor is a
symlink, or its directory belongs to another user or is writable by one.
Root-owned sticky ancestors such as a temporary directory may contain a private
directory owned by the daemon. The default runtime path keeps its
service-managed directory behavior.

## Who owns the path

An exclusive lock on a sibling file decides which process owns the path. The
lock file is the socket's path with `.lock` appended. The daemon does not dial
the socket to see whether anything answers. A live daemon out of descriptors
fails to answer, as does one whose socket the caller cannot open, and both still
own their path.

Under the lock, the daemon removes a socket a dead instance left behind. A path
that is not a socket or one another daemon holds cannot be bound. If binding the
literal default `/var/run/ranet3/control.sock` path fails, the daemon warns and
continues startup without a control socket, even when `--control` names that
literal path, since a node carries traffic without its diagnostics. An error
binding any other nonempty path, including `--control /run/ranet3/control.sock`,
refuses startup at bind. `--control ""` disables the socket.

If another daemon owns the default socket, a second Linux start using the
default `link.tun` and `link.port` warns and can write `trust.store` in the
shared state directory. With otherwise valid startup inputs, the exclusive
default tun then refuses it before route reconciliation. A second daemon with
distinct `link.tun` and `link.port` can instead run without a control socket. On
Linux it leaves the kill switch of the first one alone, and its start is refused
if it asks for one too, as
[the kill switch's owner](routing.md#the-kill-switchs-owner-on-linux) gives. On
macOS a daemon deletes any [kill switch](routing.md#the-kill-switch-on-macos) it
finds where it starts without asking for one or comes up
[down](#taking-a-node-off-the-mesh), and where its own is withdrawn, as at its
stop. Each later try after a failed one does so too. That of another running
daemon is then gone until the reconciler there writes it again.

## Version

The version a node reports is `version.txt` and the commit the binary was built
from. The `ranet3 version` command reports the binary, without a node running.
The `ranet3 version --daemon` command reports the running node, which tells the
2 apart after an upgrade.

## Reading a node

The read subcommands print a table, or the wire form with `--json`. `metrics`
prints the scrape. [Command line](cli.md) lists every command and its flags.

The `Exit` row reads `off` where the file writes no `cap.exit`. It reads `ready`
if the reconciler has put what is asked for in place, direct egress or an exit
that carries a family, and `not ready` otherwise. The four counts always appear:
whether an exit is in force, whether a change is pending, the paths the file
names and the defaults the mesh gives this node. Where a command chose the exit,
an `Exit:` note below the table names the choice, the command and when it was
saved, and the `default` it overrides if the file writes another. Under direct
egress another note names the exit the mesh selects for what the host sends from
an overlay address, or says that it selects none.

The `Kernel` row reads `off` without a reconciler. With one it reads `ready` if
a pass is on record, the reconciler is neither disabled nor starting, the pass
reports no error, the down set's count is known, no writes are owed, no
`cap.table` of a reload or an exit command waits for
[its kill switch](routing.md#the-kill-switch-on-macos) with rejects already in,
and `kernel.sourced` is absent or its `state` is `active`. Otherwise it reads
`not ready`. The four counts always appear, with `unknown` for
`refused while down` where `held_unknown` is set. Use `status --long` for
location, pass timing, owed writes, taken lookups, exit and fallback details and
[sourced routing](routing.md#sourced-routing-on-linux). The same typed
`kernel.sourced` observation appears in status, socket and `debug report` JSON.
When its state is `failing`, `rules` is the last stored numeric count, not
verified current, and `status --long` reports `R unknown` with the error.

```console
$ ranet3 status
Node        example/laptop
Version     2026.912.0+860393bf1c2e
Uptime      3h12m
Port        13000
Endpoints   0/ip6 1/ip4
TUN         ranet0 MTU 1400 queues 16
Role        initiator, responder, full mesh, no transit
Forwarding  IPv4 on IPv6 on
Trust       /etc/ranet3/trust.cose, height 1, 6 nodes in 2 organizations, 0 sharing a key
Kernel      ready, 14 installed, 0 skipped, 0 refused while down, 0 writes owed
Exit        ready, 1 in force, 0 pending, 2 paths, 1 defaults
Egress      off, this node carries no traffic for others
Antispoof   nftables table inet ranet3 chains antispoof and entry, inside ranet0 lo, 3 overlay prefixes, dropped 2 overlay sources and 0 carved sources, dropped 0 entering the mesh, dropped 0 mapped sources
Dialers     5 running
Sessions    2
Neighbors   2, 2 alive
Routes      14 prefixes, 11 selected, 3 originated
Originate   203.0.113.10/32 3fff:a::203:0:113:10/128 3fff:b:0:100::/60
Segments    3fff:b:0:106::1 End.DT46 (0 forwarded, 5 delivered, 0 dropped)
Steering    from 3fff:a::203:0:113:10/128 via 3fff:b:0:206::1 (12 steered, 2 with no route to their first segment)
Transit     0 forwarded, 5 delivered, 4 dropped (3 multicast, 1 forged)
ESP         41822931 in, 0 dropped by their sessions, 14 datagrams refused

$ ranet3 neighbors
Peer                 State  Cost  Extra  Rx cost  RTT      Routes  Expires  Dropped  Failed
example/gateway:0@0  up     116   0      96       27.2ms   7       11.3s    0        0
other/relay:2@1      up     1218  1024   96       176.7ms  5       9.8s     0        0

$ ranet3 routes
Destination        From         Via                  Metric  Router ID         Seqno  Paths
::/0               3fff:a::/36  example/gateway:0@0  212     0a1b2c3d4e5f6071  42     2
3fff:b:0:100::/60               this node            0                         0      0
```

`neighbors` is the counterpart of `birdc show babel neighbors`. It shows the
neighbor's reported Rx cost beside this node's cost, which tells a link that
carries 1 way from one that carries neither. Extra is the part of the cost
`cap.babel.cost.extra` charges the neighbor, which this node's IHUs add to the
receive cost they report as well. It also shows 2 dataplane counters BIRD lacks.

`routes` is the counterpart of `birdc show route`. It reads the Babel route
table, not the forwarding table, so a prefix every neighbor has retracted still
shows as a row. A prefix this node announces and an address `cap.table` assigns
it show as rows via `this node`. `sessions` is the counterpart of
`swanctl --list-sas`. `peers` lists who this node dials, from the config file or
from the trust document under `dial.all`, and whether it got there.

### Naming a peer

A node is named `organization/name`. Each of its endpoints is named
`organization/name:serial`, as [configuration](configuration.md#names)
describes. `status` shows this node's own name in that form.

| Name     | Example               | Names                                                                                      |
| -------- | --------------------- | ------------------------------------------------------------------------------------------ |
| node     | `example/gateway`     | a node                                                                                     |
| endpoint | `example/gateway:0`   | 1 endpoint of a node                                                                       |
| session  | `example/gateway:0@0` | the session between the peer's endpoint and this node's endpoint `0`, whichever end dialed |
| dialer   | `example/gateway@0`   | the dialer of a node with no endpoint pinned, from this node's endpoint `0`                |

`peers` shows a peer by the endpoint `dial.to` pins, or by its node. The session
of a dialer with no endpoint pinned is named by the endpoint that answered.

- `rekey`, `debug probe`, `debug nat`, `debug pmtu` and `debug sender` take a
  session by its name, its peer's endpoint, that endpoint's node, or the node's
  name alone. The name alone takes that name in every organization. A dialer's
  name matches only a session of exactly that name. To take the sessions of a
  dialer with no endpoint pinned, name their node.
- `redial` takes the same names and a dialer by its name. The name of an
  endpoint or a session also wakes the dialer of that node with no endpoint
  pinned.
- `debug events --peer` takes the same names as `rekey` and a dialer's name. A
  dialer's name selects a dial's events until its endpoint resolves.

A name matches whole. `example/gateway` takes no session of `example/gateway2`.
A name with a serial and no organization, such as `gateway:1`, names nothing.
For `redial`, `rekey`, `debug probe` and `debug nat`, completion offers the
peers the daemon dials and the nodes it holds a session with. For `debug pmtu`
and `debug sender`, it offers the nodes of its sessions. For
`debug events --peer`, it offers the names the recorded events carry.

### Questions

3 more commands answer questions instead of printing 1 subsystem:

- `whois <address>` is a longest prefix match over the Babel route table. It
  prints the prefix that covers the address and the peer this node reaches it
  through, then what the address would fall back to. It names the peer, not the
  originating node, because Babel carries a router id and no name, and RANet3
  gives each speaker a random router id. A prefix of this node's own is named as
  originated by this node, or as assigned to it for an address `cap.table`
  assigns.
- `ip` prints this node's own mesh addresses, 1 per line, the `mesh_addresses`
  of its status.
- `exit list` prints which exit this node takes, whether a saved choice or
  `cap.exit.default` asks for it, and what a change still waits for. Then it
  lists what `exit use` can choose and the state of each: `not chosen`,
  `in force` where it carries a family, `requested`, `carries nothing`, `held`
  or `default`. `not chosen` does not say that the exit would carry traffic.
  Last come the defaults the mesh advertises, with the 2 `/1` halves of a family
  that 1 node advertises together. The one `auto` takes reads
  `selected by the mesh`, and a withdrawn one is told from one that carries
  traffic. Without `cap.exit` the list of what `exit use` can choose is left
  out.

`metrics` prints the same scrape the metrics listener serves, read over the
control socket, so a node's counters are readable without it binding a port a
fleet then has to firewall.

## Endpoints

Every path starts with `/v0`. A read answers GET and HEAD, and a verb answers
POST.

| Path                  | Method    | Request                                                            | Answer                                           |
| --------------------- | --------- | ------------------------------------------------------------------ | ------------------------------------------------ |
| `/v0/status`          | GET, HEAD | none                                                               | the node, a JSON object                          |
| `/v0/neighbors`       | GET, HEAD | none                                                               | Babel neighbors, a JSON list                     |
| `/v0/routes`          | GET, HEAD | none                                                               | Babel routes, a JSON list                        |
| `/v0/sessions`        | GET, HEAD | none                                                               | IKE sessions, a JSON list                        |
| `/v0/peers`           | GET, HEAD | none                                                               | dialed peers, a JSON list                        |
| `/v0/exit`            | GET, HEAD | none                                                               | the exit and those to choose from, a JSON object |
| `/v0/metrics`         | GET, HEAD | none                                                               | the Prometheus text format                       |
| `/v0/disable`         | POST      | `subsystem`                                                        | a result                                         |
| `/v0/enable`          | POST      | `subsystem`                                                        | a result                                         |
| `/v0/redial`          | POST      | `peer` or `all`                                                    | a result                                         |
| `/v0/rekey`           | POST      | `peer` or `all`                                                    | a result                                         |
| `/v0/reload`          | POST      | empty body                                                         | a result                                         |
| `/v0/down`            | POST      | empty body                                                         | a result                                         |
| `/v0/up`              | POST      | empty body                                                         | a result                                         |
| `/v0/exit/use`        | POST      | `exit` or `sids`                                                   | a result                                         |
| `/v0/exit/clear`      | POST      | empty body                                                         | a result                                         |
| `/v0/debug/events`    | GET, HEAD | query `kind`, `peer`, `attr`, `since`, `follow`                    | events, 1 JSON object per line                   |
| `/v0/debug/discovery` | GET, HEAD | none                                                               | LAN discovery view, a JSON object                |
| `/v0/debug/handoff`   | GET, HEAD | none                                                               | direct sessions view, a JSON list                |
| `/v0/debug/pmtu`      | GET, HEAD | query `peer`                                                       | path MTU view, a JSON object                     |
| `/v0/debug/sender`    | GET, HEAD | query `peer`                                                       | sender view, a JSON object                       |
| `/v0/debug/runtime`   | GET, HEAD | none                                                               | process view, a JSON object                      |
| `/v0/debug/updown`    | GET, HEAD | none                                                               | up and down view, a JSON object                  |
| `/v0/debug/netmon`    | GET, HEAD | none                                                               | network watch view, a JSON object                |
| `/v0/debug/rules`     | GET, HEAD | none                                                               | rules view, a JSON object                        |
| `/v0/debug/route`     | GET, HEAD | query `src`, `dst`, `iif`, `peer`                                  | route view, a JSON object                        |
| `/v0/debug/egress`    | GET, HEAD | none                                                               | exit view, a JSON object                         |
| `/v0/debug/exit`      | GET, HEAD | none                                                               | chosen exit view, a JSON object                  |
| `/v0/debug/segments`  | GET, HEAD | none                                                               | segments view, a JSON object                     |
| `/v0/debug/trust`     | GET, HEAD | none                                                               | trust view, a JSON object                        |
| `/v0/debug/probe`     | POST      | `peer` or `all`                                                    | a result                                         |
| `/v0/debug/nat`       | POST      | `peer` or `all`                                                    | IKE sessions, a JSON list                        |
| `/v0/debug/trace`     | GET       | query `src`, `dst`, `proto`, `decision`, `peer`, `rate`, `payload` | trace lines, 1 JSON object per line              |

The events query's `since` takes a nonnegative
[duration](cli.md#duration-input).

A trace's query takes `src` and `dst` each up to 16 times, a prefix or an
address, `proto` a protocol number, 0 selecting every protocol, or one of
`icmp`, `tcp`, `udp`, `gre`, `esp`, `ah`, `icmpv6` and `sctp`, `decision` one of
`deliver`, `forward`, `egress`, `answer` and `drop`, `peer` a peer named as
`redial` names one, `rate` from 1 to 10000 records a second, 1000 where it is
left out, and `payload` from 0 to 65535 bytes. Each line is an object holding a
`packet` or a `note`. A `note` is `stream.live` first, then `stream.dropped`
once a second while records were refused, with `rate` and `queue`,
`stream.heartbeat` on a quiet stream, and `stream.closed` with its `reason` when
the daemon ends the trace. A `packet` holds `time`, `arrival`, `from`,
`decision`, `reason`, `next`, `segment`, `src`, `dst`, `proto`, `headers`,
`transport`, `src_port`, `dst_port`, `tcp_flags`, `icmp_type`, `icmp_code`,
`hop_limit`, `length`, `fragments`, `answer`, `outcome` and `payload`, the bytes
in base64, as [debugging](development/debug.md#trace-records) describes, each
but `time`, `arrival`, `decision`, `src`, `dst`, `proto`, `hop_limit` and
`length` left out where it is empty or 0.

### Requests and answers

The body of `/v0/exit/use` is a JSON object with exactly one member, `exit`, a
path's name, `auto` or `default`, or `sids`, a list of 1 to 16 addresses. Every
other verb's body is a JSON object with the fields `subsystem`, `peer` and
`all`. Each verb reads the fields it needs and ignores the others. Once the node
runs, a body that names a field twice, names a member it does not take, a field
written in another case among them, or holds a string that is not valid UTF-8 is
answered 400 and the verb does not run. An empty body is the empty request,
which `reload`, `down`, `up` and `exit clear` take. When the node returns an
answer to a verb, it gives an error on refusal and otherwise the answer its row
above names, a result for every verb but `debug nat`. On cancellation or timeout
the handler can return with neither. A result's `acted` lists the subsystems or
paths the verb reached, its `missed` each path still pending or missed, by
`entry` and `reason`, and its `detail` is the sentence the command prints. A
command whose answer holds a `missed` exits 1 once it has printed the answer.

The reads answer JSON. A duration is a string in Go's form, such as `"4s"` or
`"26h0m0s"`, but for the bucket bounds and sums of `/v0/debug/sender`'s
`head_waits` and `seals`, which count nanoseconds. A time follows RFC 3339. An
address or a prefix is its text form. An optional field with no value is left
out, such as `down` on a node that is up or `err` after a pass that succeeded.
`endpoints`, `originate` and `mesh_addresses` are always present and read `[]`
when empty. Some counters are optional, among them
`kernel.exit.fallback.dropped`, which is absent until a read of the kill
switch's chains by this process has succeeded, and on macOS always. Optional
lists such as `segments`, `disabled`, `taken`, `acted` and `missed` are left out
when empty.

The status `ike_pq` object has a `kex` field and a `sig` field, each reading
`preferred` or `required`, as
[the policy](configuration-reference.md#capcryptoike) describes.

| Answer             | Fields                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| ------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| status             | `version`, `node`, `port`, `endpoints` (`serial/family`), `tun`, `mtu`, `mtu_waiting` (`mtu`, `error`: the larger MTU the tun has yet to take, absent where none waits, and the device's last refusal, set once the tun follows the exit and only the device keeps the MTU back), `queues`, `started_at`, `uptime`, `initiator` (this node has a peer to dial, from `dial.to` or `dial.all`), `responder` (`link.listen` is on), `full_mesh` (`dial.all` is on), `no_transit` (`cap.transit` is off), `ike_pq` (`kex` and `sig`: `cap.crypto.ike.pq.kex` and `cap.crypto.ike.pq.sig` in force), `forwards_ipv4`, `forwards_ipv6` (`null` where the node cannot read the setting, which `status` prints as `unknown`), `trust`, `kernel`, `exit`, `egress`, `antispoof` (absent off Linux where no `overlay` is written), `counts`, `babel_neighbors_down` (session paths whose Babel neighbor timed out, absent when empty), `esp`, `originate`, `mesh_addresses` (the address of each host prefix `cap.route` announces or `cap.table` assigns, once, among which an exit's in rule takes its address under `auto`, as [classes](exit-nodes.md#classes) describes), `segments`, `steering`, `capture` (absent where no `cap.segment` steer entry has it: `captured`, how many of them are, and `exceptions`, each other one and each one still leaving, with its state and the reason), `segment_counters`, `transit`, `disabled`, `down`, `reload`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `trust`            | `path`, optional `height`, `previous`, `digest`, `nodes`, `organizations`, `shared`, `read_at`, `compromised` (always an array), optional `not_persisted`, `reset`, `refused`, `floor_status`, `stored_height_status`, `file_mesh_status`, `stored_signer_status` ([trust](trust.md#signed-documents-and-running-nodes))                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `kernel`           | `enabled`, `disabled`, `starting`, `where`, `table`, `protocol`, `pass_at`, `installed`, `skipped`, `added`, `removed`, `held` (the distinct overlay prefixes whose pair of down rules the last pass found standing by its listing of the rules and its writes, rules that stand and not packets, as [the overlay while a node is down](routing.md#the-overlay-while-a-node-is-down) gives, while the reconciler is stopped or its start has not finished, may persist when live, 0 on macOS and 0 where `held_unknown` is set), `held_unknown` (true if the last pass could not list the rules, else absent), `owed` (each write the last pass owes, or where `held_unknown` is set those the last pass that listed the rules found, which every pass writes again until it lands and the status line counts: beside a running set `delete the pair of <prefix> (32765, 32764)` or `delete the refusal of <prefix> (32765)` for the down set and `install <rule>` for a rule whose add did not land, and beside the down set `delete <rule>` for a rule a start does not keep there, absent where none is owed), `hold_pieces`, `holds_whole` and `hold_piece_budget` (optional), `cover` (each family whose zero-free cover the last pass left in, on macOS), `taken` (each lookup another program's rule takes, or on macOS another program's route, overlay lookups alone, as [sharing a host](coexistence.md#another-programs-rules) describes: `family`, then `prefix` and the `address` asked inside it for an overlay prefix or `endpoint` for the underlay with the `source` and `interface` the live session's send carries, each absent where it carries none, and `answer`), `exit` (absent in mode off, and on macOS holding `unaddressed` and `fallback` alone: `forwarded`, the links `cap.exit.forward` expanded to on the last pass, `skipped`, each link an entry matched and the pass left out as `entry`, `link` and `reason`, and `unaddressed`, each family the tun holds no usable overlay address of, as [watching it](routing.md#watching-it) gives, and `fallback`, absent unless the kill switch is asked for: `state`, `holding`, `passing` or `not holding`, `reason`, why it does not hold or the note beside the other two, as [its state](routing.md#the-kill-switchs-state) gives, `dropped`, the `packets` and `bytes` the last lines of its three chains had dropped when [the chains were last read](routing.md#the-kill-switch-on-linux), summed, `uncounted`, true on macOS, whose [rejects](routing.md#the-kill-switch-on-macos) count no drops, where `dropped` stays absent, `captured`, each connected network left out of the LAN as it captures the machine, `public`, each one the private and link-local ranges and `cap.exit.lan` leave out in whole or in part, or of one sharing an address with the overlay each such prefix of its part outside the overlay, `unresolved`, each endpoint name whose last lookup failed, in any state of the switch, and `resolvers`, on Linux each DNS server beyond the LAN as `link` and `address`), `exit_path` (absent outside [mode 3](routing.md#mode-3-on-linux): `sids`, `source`, `state`, `up`, `down`, or `waiting` where every segment resolves and the tun does not steer to the path yet, `down` and `verdict`, the first segment that does not resolve and the mesh's answer, or in `waiting` `verdict` alone, what [the change waits for](routing.md#how-a-change-goes-in) where that asks for this path and a pass has said it, `installed`, the families whose steered default, or on macOS its zero-free cover, the last pass left in the table, and `steered` and `unrouted`, the path's part of `segment_counters`' totals since the tun last took another path, 0 while it does not steer to this one), `sourced`, `switch_waiting` (on macOS, why a changed `cap.table` is not in force yet while rejects of its [kill switch](routing.md#the-kill-switch-on-macos) already refuse the host's unbound traffic, absent where none do), `err` |
| `exit`             | `requested` and `applied` (each `kind`, one of `off`, `none`, `auto`, `path`, `list` and `unknown`, with `name` and `sids`: the exit asked for and the one the tun steers to), `traffic` (where the host's internet traffic goes, `exit` where the applied one carries at least one family, `refused` or `uplink`, absent where the reconciler's last report does not settle that, as on a stopped node while `switch` is `deletion failed`, and, with no `cap.table`, while `switch` is set), `left_out` (`family`, `reason` and `traffic`: the family the applied exit does not carry beside the one it does, why, and where its traffic goes instead), `mesh` (under direct egress that is in place, for each `family` this node has an overlay address of, the exit the mesh selects for what the host sends from the first such address that `cap.table` assigns, by `router`, its router ID, and `via`, both absent where it selects none and, in IPv4, where it has a default for given sources alone, which the kernel does not take), `own` (on a node that is an exit itself and writes `cap.exit`: `ports`, the ports of the new connections the applied exit carries, absent until a pass has read them, `longer` (`ipv4` and `ipv6`: how many routes longer than /0 main held when last read, which go ahead of that exit), and `strict`, set while the tun's `rp_filter` is 1, the strict check, under which Linux can drop the IPv4 answers that come back over it), `verified` (the tun steers to the requested exit, and the reconciler's last report shows its routes, its rules and the kill switch as asked), `fault` (the error of a step of the same pass that the exit does not wait for), `by` (`choice` or `default`), `at` (when the choice was saved), `default`, `held` (why the node takes no exit in its place), `sourced` (`cap.table.sourced` is in the file or still in force, so no command changes the exit), `pending` (`step`, `error`: what the change waits for, or on a stopped node the withdrawal that is not complete or the rule of another run that may still refuse the traffic, and with no `cap.table` the kill switch it could not delete), `stopped` (`down` or `disabled`), `uncarried` (why the applied exit carries no family), `record` (set where the last write or removal of the choice may not survive a crash, and `not removed` where the removal failed) and `record_cause` (why), `fallback`, `switch` (`holding`, `passing` or `not holding`, and once the switch is no longer asked for `deleted`, `deletion failed`, `kept for a newer table` or `not attempted`, which it also reads on a node whose stop took everything out, and with no `cap.table` only `deletion failed`, while the node tries again to delete one an earlier instance may have left), `paths` and `defaults`, both counts                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `egress`           | `enabled`, `where`, `ready` (`ipv4`, `ipv6`, the families judged ready, by the route lookups where they ran), `unready` (why a family it translates is not ready, such as a lookup that failed or left by another device, with the sysctls that explain it, or an address of its classes the host does not hold), `skipped` (the lookups left out and why), `translate` (each class's `from` and `to`, `none`, `auto` or an address), `return`, `advertise`, `announced`, `share` (the share in force), `refused` (`ipv4`, `ipv6`, the packets refused past it), `dropped` (`ipv4`, `ipv6`, the packets dropped as belonging to no flow the exit carries: on an exit that installs rules those out of the mesh under a class that translates and into it under `return` for which no flow is tracked, and under the userspace exit the leaves' ICMP messages its echo relay takes that are no echo request and their errors about no datagram of a live mapping), `pass_at`, `installed`, `flows`, `bytes`, `untranslated` (the connections a class of `none` left under their source), `conntrack_count` and `conntrack_max` (the host's connection table, each left out where the record holds no reading of it), `conflicts`, `err`, `userspace` (the userspace exit's detail, absent for an exit that installs rules, whose rules' counts then read zero and conntrack's are absent: `counted` (the flows it counts against `limits.flows`, read at one instant with `tcp`, `dialing` and `host`'s `held`, `ports` and `shared`), `tcp`, `udp` and `echo` (`ipv4`, `ipv6`, the flows open, a UDP mapping and each of its destinations one flow each), `dialing`, `time_wait`, `host` (on macOS, the bound on [the host ports](exit-nodes.md#host-ports): `held`, its [held slots](exit-nodes.md#host-ports), `ports`, the host ports it counts against `HostPorts`, `bound`, the most they may take, 0 refusing every new one, and `shared`, those of `held` whose leaf's connection is still closing, which `tcp` counts too, one flow for the two, absent elsewhere), `limits` (`budget`, `from` (`go_limit` or `host`), `flows`, `connections`, `dials`, `time_wait`, `window`, `lanes`, `link`), `buffered` (the bytes its TCP endpoints toward the leaves hold received and not yet read), `refused` (the packets refused, by the reasons [watching it](exit-nodes.md#watching-it) lists) and `dropped` (by reason), `reused` (the endpoints in TIME_WAIT a new SYN reused), `closed` (those closed early past the cap), `sources` (`source`, `flows`, `held` where it holds any, the sources holding the most flows, most first)). Under the userspace exit `refused` counts the packets of new flows refused past their source's share, as `share` or `share held`, as they happen. On an exit that installs rules `ready`, `unready`, `skipped`, `announced`, `refused`, `dropped`, `pass_at`, `installed`, `flows`, `bytes`, `untranslated`, `conntrack_count`, `conntrack_max`, `conflicts` and `err` are the record its last pass or last stop stored, and under the userspace exit `ready`, `unready`, `announced` and `pass_at` are, as [watching it](exit-nodes.md#watching-it) gives                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `antispoof`        | `where`, `inside`, `overlay`, `toward` (each further overlay the filter was last asked to keep its none sets inside, absent where there is none), `carved` (each carve-out's `link` and `prefix`), `ready`, `unready`, `pass_at`, `installed`, `dropped` (`overlay_source_ipv4`, `overlay_source_ipv6`, `carved_source_ipv4`, `carved_source_ipv6`, `mesh_entry_ipv4`, `mesh_entry_ipv6`, `mapped_source_ipv6`, each in packets as of the last pass and present where a rule of that pass writes the drop, which leaves out the last 3 on macOS), `err`, on macOS `pf` (`anchor`, `token`, a string since it uses all 64 bits, `pid`, `listed`, whether pf lists the token under the pid, and `called`, whether the main ruleset calls `com.apple/*` for every packet in, as the last pass read them), and on a platform that runs no filter `unenforced_on`, the platform, and `overlay`, with `inside` and `dropped` null, `ready` false and `installed` 0                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `counts`           | `dialers`, `sessions`, `neighbors`, `neighbors_alive`, `prefixes`, `selected`, `originated`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `esp`              | `inbound_packets`, `inbound_dropped`, `inbound_dropped_by_cause` (`no_sa`, `short`, `zero_sequence`, `too_old`, `replayed`, `authentication`, `trailer`, `byte_limit`, `payload`, `ecn`, `other`, as [dropped by a session](metrics.md#dropped-by-a-session) counts them, `inbound_dropped` their sum), `inbound_ce`, `inbound_ecn_unused`, `receive_dropped` (`session_share`, `borrow_limit`, `hub_ceiling`, `queue_full`, `closed`, `ike_queue`, as [dropped on receive](metrics.md#dropped-on-receive) counts them), `receive_refused`, `keepalives`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `originate`        | a list of `prefix` and `from`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `segment_counters` | `forwarded`, `delivered`, `dropped`, `steered`, `unsteered`, `unrouted`, `answered`, `egressed`, `refused`, `not_ready`, `ecn_unused`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `transit`          | `forwarded`, `delivered`, `expired`, `no_route`, `held`, `refused`, `invalid`, `martian`, `source_route`, `unrouted_source`, `not_ready`, `too_big`, `session_multicast`, `multicast`, `forged`, `routing_header`, `sid`, `unowned_source`, `nested`, `looped`, `exit_declined`, `answered`, `unanswered`, `unsent`, as [metrics](metrics.md#transit-counters) counts them                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `down`             | `since`, `for`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| neighbor           | `peer`, `address`, `alive`, `cost`, `extra`, `reported_cost` (absent until an IHU arrives), `rtt` (absent until a timestamped IHU arrives), `routes`, `expires`, `dropped`, `send_failed`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| route              | `destination`, `from`, `via` (absent for a prefix held unreachable and for this node's own), `metric`, `router_id`, `seqno`, `candidates`, `originated` (this node announces it), `assigned` (an address `cap.table` assigns, announced only where `originated` is set too)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| session            | `path`, `peer` (the peer's node), `remote` (address and port), `preferred` (whether the end whose endpoint sorts first dialed the session, the same at both ends, endpoints sorting by their unescaped organization, then name, then serial, each byte by byte: a session the other end dials does not replace that one unless its `IKE_AUTH` carried the other end's `INITIAL_CONTACT` and that one was taken before it started, as [closing SAs](design/protocol-deviations.md#closing-sas) describes, a newer one the same end dials does, and the other end's dialer stands down behind it, healthy or not, until it ends), `role` (`initiator` where this node sent the session's `IKE_SA_INIT` and `responder` where it answered it), `active`, `local_spi`, `remote_spi`, `ike_cipher`, `ike_prf` and `ike_kex` (the IKE SA's transforms by their `cap.crypto` names, `ike_kex` its whole kex entry, such as `x25519+mlkem768`), `ike_auth` and `ike_peer_auth` (the algorithms this node's AUTH and the peer's were signed under, by their `cap.crypto.ike.sig` names, such as `mldsa87`), `esp_cipher` and `esp_kex` (the Child SA's, `esp_kex` the kex entry of its own key exchanges, absent for a Child SA keyed from the IKE SA alone), `ike_fragments` (whether both ends said they support the IKE fragmentation of RFC 7383) and, where they did, `ike_fragment_threshold` (the path's threshold, the largest IP datagram this node cuts a new IKE message to fit, as [paths under 1280 bytes](design/limits.md#paths-under-1280-bytes) gives it), `started_at`, `age`, `idle`, `invalid_spi_reports` (the `INVALID_SPI` notifies the session sent its peer), `nat` (whether this node is behind a NAT, shown as `none`, `behind` or `unknown` in [the session listing](cli.md)), `announced` (whether both ends sent the Vendor ID of [the address a peer sees](design/protocol-deviations.md#the-address-a-peer-sees) in `IKE_AUTH`, which they do only where both support IKE fragmentation), `seen` (the last observation the session accepted from the peer, absent until the first). Its `address` is the source address and port the peer saw, `local` is the address and port the answer reached on this node and `ago` is the observation's age at the time of the read. A matched response without an [accepted observation](design/protocol-deviations.md#the-address-a-peer-sees) leaves `seen` unchanged. An accepted observation without a local address updates `seen`, omits `local` and replaces any previous `nat` result with `unknown`. Only the response to `POST /v0/debug/nat` includes `question` for each session. Its `asked` field says whether the session started a question. If `asked` is false, `not_asked` gives the [reason](development/debug.md).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| peer               | `path`, `peer`, `connected`, `generated` (taken from the trust document under `dial.all`)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| exit list          | `exit` as the status answer's, `paths` (`name`, `sids`), `defaults` (each a route)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| result             | `acted`, `missed` (`entry`, `reason`), `detail`, and from `exit use` and `exit clear` `exit` (`state`, `record`)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |

The `trust` status member reports the verified held snapshot, never the
unverified offered document. With no held snapshot it retains `path` and
`compromised`, and omits height, previous, digest, read time and counts. Each
`compromised` entry has a base64 DER `key`, optional `floor` and `entry` as a
height or `removed`. `not_persisted` has `keys` and `stage`. At D24 `reset` has
exactly one of `ready` or `waits`. `refused` has `reason`, `at`, and offered
`height` and `digest` only for a verified candidate. At D24, `floor_status`,
`stored_height_status` and `file_mesh_status` carry the applicable floor,
stored-height and file-mesh qualifiers, which the text `Trust` row adds with
persistence notes. `stored_signer_status` is `signer not listed` while the held
snapshot's signer is in neither `auth.authority` nor the compromised keys, as
[trust order](trust.md#order-and-refusals) gives, and the text `Trust` row adds
it as a note. `read_at` is when this daemon process read the held snapshot, at
its start or at the load that took it, never when the store was written. The
text `debug trust` view shows verified held facts and a refusal summary, never
the offered document. Its `/v0/debug/trust` JSON answer adds the held
`document`, `algorithm` and signing-key fingerprint in `key`. The refusal can
include held height and digest separately from an offered verified candidate. A
refused start has no running status or debug answer. See
[trust order](trust.md#order-and-refusals).

`kernel.enabled` says the node has a reconciler. `kernel.disabled` is true when
it is stopped, by `down` as well as by `disable reconciler`. `kernel.starting`
is true when it is enabled and the last pass on record ran stopped. `disabled`
and `starting` are absent when false. Under `cap.table.sourced` the reconciler
enables itself only when it takes the start. A `status` read can wait for `up`
or `enable reconciler` to release the lock on the disabled list and miss
`starting` altogether.

Optional `kernel.sourced` has `named`, `supported`, `pairs`, `rules`, `limited`,
`state`, `error` and `answers`, which is `null` where there are none. Each
answer has `to`, `kind`, `protection` and, where valid, `from`. A `main` or
`refused` answer with a valid main prefix also has `main_prefix` and numeric
`main_protocol`, even for protocol 0. No other answer has either.

Where the reconciler reports a filter state, `kernel.sourced.filter` gives the
last read of the forward refusal's chains, separate from the route answers. It
has `state` (`held`, `absent` or `unknown`), `lines`, the line count, `refused`,
the packets the last line dropped since the chains were written, and `error`
where there is one. An ordinary unkeyed node has no sourced object. Confirming
removal of the key clears it. An unverified restoration can leave one in
`failing` even where the previous table had no key.

### Status codes

| Code | When                                                                                                                                                                                                                                                                                                                                  |
| ---- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 200  | The read succeeded or the verb returned its answer. A result may include `missed`.                                                                                                                                                                                                                                                    |
| 400  | The node refused a verb, a body is past its limit, did not come whole within the request timeout or does not parse, a query does not parse or names more kinds, attributes or prefixes than the limits allow, or a trace's rate or payload is out of its bounds. The body says why.                                                   |
| 404  | No such path.                                                                                                                                                                                                                                                                                                                         |
| 405  | The method does not fit the path. `Allow` names the one that does.                                                                                                                                                                                                                                                                    |
| 500  | The daemon could not encode its answer. The body says why.                                                                                                                                                                                                                                                                            |
| 501  | The program serving the socket does not implement that verb or debug view. The daemon implements them all.                                                                                                                                                                                                                            |
| 503  | A 5th stream, of events or a trace, asked for while 4 are open, a trace asked for while the daemon stops, a [counted verb](#limits) asked for while 32 others run, or any request but `reload` while the start waits for the key or the trust document, as [restarts and the network](service.md#restarts-and-the-network) describes. |

### Limits

| Limit                                                                                                                                   | Value                                                                                     |
| --------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------- |
| Connections open at once                                                                                                                | 32, and the daemon closes the next one as it accepts it                                   |
| Idle connection between requests                                                                                                        | closed after 30 seconds                                                                   |
| Request headers and body together                                                                                                       | 5 seconds                                                                                 |
| From a request's headers read to its answer written, the wait for its body, the verb's run and the write all counted, a stream excepted | 30 seconds                                                                                |
| Verb body                                                                                                                               | 64 KiB, and a longer one is refused                                                       |
| Streams open at once, of events and traces together                                                                                     | 4                                                                                         |
| Source and destination prefixes in 1 trace query                                                                                        | 16 of each                                                                                |
| 1 stream write waiting on its reader                                                                                                    | 5 seconds, then the stream ends                                                           |
| Heartbeat on a quiet stream                                                                                                             | every 15 seconds                                                                          |
| Kinds in 1 events query                                                                                                                 | 16                                                                                        |
| Attributes in 1 events query                                                                                                            | 16                                                                                        |
| Socket path                                                                                                                             | 83 bytes, the 103 a unix socket holds less the 20 the directory it is first bound in adds |
| 1 read by `ranet3`, a stream excepted                                                                                                   | 10 seconds                                                                                |
| 1 verb sent by `ranet3`, from the start of the request through the answer                                                               | 36 seconds                                                                                |
| Wait of `rekey` for the rekeys it asked for                                                                                             | 5 seconds                                                                                 |
| Wait of `exit use` and `exit clear` for the change                                                                                      | 5 seconds from the request                                                                |
| Answer `ranet3` reads                                                                                                                   | 64 MiB                                                                                    |
| 1 stream line `ranet3` reads                                                                                                            | 1 MiB                                                                                     |

The client allows 5 seconds for the request headers, 30 seconds for the daemon
to answer and 1 second for the answer to arrive. The daemon closes the
connection if a verb outlasts its 30 seconds, freeing a place for reads such as
`status`. At most 32 verbs can run at once, those whose caller has gone
included. While all 32 run, the daemon refuses a new verb with 503 where one of
the 32 connections is free, and otherwise closes the caller's connection as it
accepts it. The limit counts the 9 subcommands of
[acting on a running node](#acting-on-a-running-node), not `debug probe` or
`debug nat`.

A verb can finish after its caller has gone. If the client loses the answer
after sending the request, it warns that the daemon may have carried it out and
does not retry. Check `ranet3 debug events --kind control.verb` before repeating
the command, with the same `--control` where the command had one. A verb still
running has no result there yet. For `reload` check `ranet3 status --long` too,
matching the file and request time. A pending answer puts neither the file nor
an error in `control.verb`. Check `daemon.reload` for `state=pending` without
`err`.

While the start waits for the key or the trust document, as
[restarts and the network](service.md#restarts-and-the-network) describes, the
table's bound on connections open at once already holds, and the socket bounds
reading a request and writing its answer to 10 seconds each. The daemon's rows
on idle connections, requests, verbs, queries and streams hold once it serves
the node.

## Acting on a running node

9 subcommands change what a node is doing right now. `disable` and `enable` stop
and start a subsystem, which is `reconciler`, `steering` or `responder`.
`redial` and `rekey` take a peer or `--all`. `rekey` asks each session to
replace its Child SA, all at once, and stops waiting when every rekey has ended,
after 5 seconds at most, or once its caller has gone away. Its `acted` lists the
sessions that rekeyed, and its `missed` each that did not with the error the
session's rekey gave, such as the peer's refusal, a rekey already under way, a
rekey still running at 5 seconds, or a failed Child SA rekey whose replacement
waits for the retry the session has scheduled, as `cap.crypto.rekey.retry` sets.
A rekey still running goes on, and `ike.rekey.completed` or `ike.rekey.failed`
tells how it ended. `reload` does what SIGHUP does once the node runs, so a
supervisor is not the only way to ask, and the start's wait for the key or the
trust document answers it otherwise, as
[restarts and the network](service.md#restarts-and-the-network) describes.
`down` takes the node off the mesh and `up` puts it back, as
[taking a node off the mesh](#taking-a-node-off-the-mesh) describes. `exit use`
and `exit clear` choose where the host's internet traffic leaves, as
[changing the exit](#changing-the-exit) describes. `debug probe` and `debug nat`
act as well.

None of them changes the configuration. A node's configuration is its file, and
that stays its only entry point. What these act on is operational state the file
already decides: `cap.table`, `cap.segment`'s steering, `link.listen`, the peers
list, `cap.exit` and the file itself. On Linux `down` can leave rules in place
to protect the host while the node is still off the mesh. No verb adds a peer, a
key or an address, and the subsystem names are a closed set. The one thing a
verb takes that the file need not name is the segments of `exit use --sids`. The
2 halves are told apart by method rather than by path: a read answers GET and
HEAD and nothing else, and a verb answers POST alone.

The state lives in the process, apart from the flag `down` leaves and the exit
that `exit use` and `exit clear` save. A restart forgets which subsystems
`disable` stopped. A reload leaves a stopped subsystem stopped. The trust
document changes whenever a node joins, and a reload that started a subsystem
again would undo an operator's decision.

The `Disabled` line of `ranet3 status` and `disabled` in its JSON list the
subsystems stopped with `disable`. Taking the node down adds none.

`disable` and `enable` refuse a name outside those 3. They also refuse a
subsystem the file never turned on:

- `reconciler` on a node without `cap.table`
- `steering` where `cap.segment` names no steer policy, whichever exit is chosen
- `responder` while `link.listen` is off

Repeating `disable` reports the existing state. A repeated `disable reconciler`
also wakes the reconciler to retry any withdrawal it still owes. See
[A pending reload](reloading.md#a-pending-reload) for the checks on `enable`,
`up` and `reload`.

Each verb acts as follows:

- `disable reconciler` asks the reconciler to withdraw its routes, addresses and
  rules, the down set of
  [the overlay while a node is down](routing.md#the-overlay-while-a-node-is-down)
  among them, as `birdc disable` does to a kernel protocol, instead of freezing
  a table nobody maintains. Under
  [the kill switch](routing.md#the-kill-switch-on-linux) that takes 5450 and the
  kill switch's chains and sets in `inet ranet3` too, or on macOS
  [the rejects](routing.md#the-kill-switch-on-macos). Once withdrawn the switch
  no longer keeps the host's traffic off the uplink. The command waits for no
  pass, but behind a failure of the mesh it answers as
  [`down`](#taking-a-node-off-the-mesh) does. It can cut short the
  [pass wait](reloading.md#a-pending-reload) of a `reload`, an `up` or an
  `enable reconciler`. It asks the reconciler to remove the standing protection
  of [sourced routing](routing.md#sourced-routing-on-linux) too. See that
  section for guards that can block removal. A failed withdrawal is retried on
  the backoff of a failed pass. `Kernel` reads `not ready` while disabled. See
  [events](development/debug.md#events) for withdrawal failures. `status --long`
  and JSON retain the last-pass detail.
- `disable steering` leaves the steer policies loaded and stops acting on them,
  so a diagnostic still reports what was stopped. It leaves the path of the
  chosen exit, which [`exit use` and `exit clear`](#changing-the-exit) change.
  It answers at once, also for an entry
  [with `capture`](segment-routing.md#capturing-what-the-host-sends), which
  `status` shows as `leaving` until the tun has sent what was queued for it.
- `disable responder` refuses the next handshake of a peer that dials this node
  by its configuration and leaves the sessions this node already holds alone. It
  has no part in [direct sessions](routing.md#direct-sessions).
- `redial` is for a peer that dials this node and cannot be dialed back. Such a
  peer does not retry on its own. `redial` is also for a peer this node dialed
  that has moved to an address the session does not follow, as
  [moving hosts](platforms.md#moving-hosts) describes. `redial` drops what this
  node holds for that peer and sets its dialers going at once, instead of after
  the reconnect delay. A dial still waiting for the peer's answer ends, and
  another begins in its place. `redial` waits 2 seconds at most for each
  session's Delete to be answered. Where an earlier request to the peer is still
  unanswered then, the session closes without its Delete, as
  [IKE limits](design/limits.md#ike) gives. A peer that only dials in then keeps
  its session, and does not dial again, until its own liveness check fails, 72
  to 82 seconds after it last heard this node for a RANet3 peer with the default
  timers.
- `redial --all` does the same for every session and every dialer. It is for a
  network change the node's watch cannot see, such as a captive portal that
  changes no address or route.
- `redial` of a peer closes a direct session with it too, and leaves the
  sessions with the nodes in between, which carry the traffic from then on. A
  direct session has no dialer. A packet that
  [asks for one](routing.md#direct-sessions) begins an attempt again 22 seconds
  after the last exchange with that node at the earliest. The delay an earlier
  failure left goes on past a `redial`. A packet that comes ahead of either
  leads to no attempt. The close starts no [hold](routing.md#direct-neighbors),
  and one that runs goes on. The other end counts it as a session that ended by
  itself.

`redial`, `rekey`, `debug probe` and `debug nat` refuse a call that names a peer
and `--all`, and a call that names neither.

`reload` re-reads the file the daemon was started with. If the reply reports
success, `acted` holds the file's path. If the command receives a refusal, it
prints the reason on standard error and exits 1. It does the same for a reload
that is applied but could not end the
[saved exit choice](routing.md#choosing-the-exit), and the reason then says that
the reload is applied. See [Reloading](reloading.md) for what a reload applies
and [Asking for a reload](reloading.md#asking-for-a-reload) for what the daemon
logs after `SIGHUP`.

The socket can time out before the command finishes. If the reply is lost, the
command's failure alone leaves the outcome open. See
[A pending reload](reloading.md#a-pending-reload) for the pass waits, what can
interrupt them and when another reload can start.

The daemon clears the previous `reload` status once the reconciler has taken the
reload's table, or as a reload that hands over no table is applied. A reload
refused before that leaves the previous status intact. The daemon keeps the
status of a reload that left the reconciler's table
[apart from the served file](reloading.md#an-overlay-that-moves-under-captable),
until a later reload ends that state, which takes the reconciler's confirmation
and the readback of the filter's request behind it, where it needs one, or
records a state of its own. A reload that reads the file and finishes within its
waits leaves no `Reload` row of its own, unless it is refused and its
[way back failed](reloading.md#prepublication-failures). See
[debug events](development/debug.md#events) for when the daemon records a
`daemon.reload` and the order of events.

A pending reply omits `acted` and lists one entry in `missed`. Its `entry` is
the file's path and its `reason` is
`the reload outlasted its wait for the reconciler`. The `detail` reads
`The reload of <path> was pending when its wait ended. Check ranet3 status --long for the recorded outcome.`
The daemon can apply or refuse the reload before the reply arrives. If the
command receives this reply, it prints the result and exits 1. There is no
second reply.

If the reload fails without first going pending, the daemon returns the refusal
as an error even if the daemon has yet to record the result of restoring the
previous table. The first state shown can be `restoring`. If the reconciler
confirmed removal of the sourced key before the refusal, the node can keep its
old configuration with both its sourced rules and its forward refusal filter
missing. Then `kernel.sourced` can be absent or its `state` can read `failing`
after a failed [restoration](routing.md#sourced-routing-on-linux).

Status JSON includes `reload` once a reload outlasts either pass wait, or is
refused inside them with its way back failed. When there is no such record, the
member is absent, never `null`. The object holds the file in `path`, the request
time in `since` and the state in `state`. Only `applied` and `refused` have
`at`, the end time. Only `restoring` and `refused` have `error`, the refusal
with any restoration errors received, and `applied` where a
[saved exit choice](routing.md#choosing-the-exit) did not end with `cap.exit`.
The socket data and JSON preserve the path, state and error, including line
breaks.

The `Reload` row and the JSON object show the last state the daemon recorded.
Both can still show `pending` or `restoring` after the reconciler has answered,
even if the daemon has already received the answer. The daemon must take the
lock again to record the outcome. After confirmation the row can still read
`pending` while the daemon publishes the new configuration and membership and
finishes the reload.

From `pending` the reload can go to `applied`, `refused` or `restoring`. From
`restoring` it can only go to `refused`.

The `Reload` row of `ranet3 status` shows only the state, below `Down` if
present and otherwise below `Node`. The `Reload:` note starts with
`<path>, asked <time> UTC`, using the request time. For `pending` it adds
`, no result recorded yet for the requested cap.table`. For `restoring` it adds
`, refused, no result recorded yet for restoring the previous cap.table:`
followed by a space and the refusal.

For `applied` and `refused` the note gives the end time and any error. Only
`status --long` prints the note for `applied` without an error. Only the two
text views replace each CRLF pair and each remaining CR or LF in the path and
refusal with one space.

The daemon binds the socket while it starts. While the start waits for the key
or the trust document, the socket answers at once, as
[restarts and the network](service.md#restarts-and-the-network) describes. From
the end of that wait the node serves the socket once it may dial. Startup has a
separate wait of up to 10 seconds for the reconciler's first pass or withdrawal
under [the kill switch](routing.md#choosing-the-exit) or `cap.table.sourced`.
With a sourced key the node serves only after that pass or withdrawal succeeds.
With the kill switch alone, the daemon can go on to dial and serve after the
wait expires. A command sent while the daemon waits for that pass can reach its
own timeout first. A stop while the daemon builds its parts or waits for that
pass closes the socket without serving it, and a command sent in the meantime
fails with the connection reset. Once a daemon that serves the socket has begun
to stop, on a signal or the mesh's failure, `up`, `reload`, `redial`,
`exit use`, `exit clear` and an `enable reconciler` that starts a disabled one
are refused with an error saying the node is stopping, or for `enable` on a down
node that the node is down, and the reads answer until the socket closes as the
daemon exits. A refusal rather than a closed socket keeps `status` and the debug
views answering through a slow withdrawal. After the mesh's failure, `status`
and the other commands that read the status can still wait, for as long as a
`down`, a `disable reconciler` or an `up` that the stop overtook
[waits for the last withdrawal](#taking-a-node-off-the-mesh). No verb sent once
the stop has begun starts a dialer.

On a [normal stop request](service.md#the-nixos-unit), the daemon emits
`daemon.stopping`, closes the event stream and waits for the reconciler to
return. Only then does it cancel the mesh context. This stops the remaining
dialers, including any started by an `up` already under way. A concurrent `down`
can stop dialers sooner. If the mesh client closes independently, this order is
not guaranteed, but the daemon still emits `daemon.stopping` before it exits. A
forced exit guarantees neither.

After the mesh closes, the daemon waits for the egress translator if it is still
running. The translator withdraws its chains or leaves its stopped rules, as
described in [down and up](exit-nodes.md#reloads-down-and-up).

## Changing the exit

`exit use` and `exit clear` save a choice and move the node to it.
[Choosing the exit](routing.md#choosing-the-exit) says what each choice does and
in which order a change goes in.

```console
$ ranet3 exit use east
This node takes east, chosen with ranet3 exit use at 2026-10-12 21:04:05 UTC. Kill switch passing.

$ ranet3 exit clear
This node sends its internet traffic by its own uplink, chosen with ranet3 exit clear at 2026-10-12 21:06:11 UTC. What it sends from an overlay address can leave by the exit the mesh selects, now router ID 0123456789abcdef via example/exit@0. The fallback holds nothing until ranet3 exit use chooses an exit.
```

The command waits until the change is in place, for 5 seconds at most from when
it was asked. Those 5 seconds also cover its turn behind other commands and
reloads. A reload under way can hold that turn past them, and the command is
then refused later. Its `exit.state` is one of:

- `applied`: the reconciler has read the routes, the rules and the kill switch
  back, that one standing where the change asks for it and deleted where not,
  and the tun steers to the exit. That says nothing of whether the exit carries
  traffic, which the answer and `exit list` add
- `saved`: the node is down or its reconciler is disabled, so the change goes in
  when it runs again
- `pending`: the wait ended first. The change goes on, and `exit list` shows
  what it waits for
- `replaced`: during the wait a later command made another choice, or a reload
  ended this one or holds it. A reload that keeps the choice does not end the
  wait

A pass can fail at something no change waits for, as at a lookup that another
program [takes](coexistence.md#another-programs-rules). The change is `applied`
all the same, and the answer, `status` and `exit list` name what failed. The
tun's addresses are no such thing. An exit takes the families they give, so one
that cannot be written or removed leaves it `pending`. Every change that needs
them is `pending` while they cannot be listed.

From one exit to another the host's internet traffic is refused until `exit use`
is in place, with its kill switch where the change asks for one. That takes a
moment, up to 250 milliseconds more right after a change in the mesh or a write
of another program, and as long as the reconciler's passes fail. The exit in
force goes on where the command names it again or gives its segments. On
`exit clear` the exit goes on carrying it until direct egress is in place, where
no other change is pending, as
[how a change goes in](routing.md#how-a-change-goes-in) gives. From then on what
the host sends from an overlay address, an open connection too, can leave by the
exit the mesh selects.

From direct egress, as on a first `exit use` where the file writes no `default`,
nothing is refused at first. The host's own uplink carries the traffic, in each
family, until a pass puts in the new exit's default or its kill switch, and for
as long as passes fail before that. On Linux a pass that cannot write
[the kill switch's chains](routing.md#the-kill-switch-on-linux) refuses the
traffic all the same as long as
[a rule at 5450 that matches it](routing.md#the-switchs-rules-after-a-killed-run)
stands. What the host sends from an overlay address by the mesh's own default is
refused at once. A reload that brings an exit to a file without `cap.exit`
begins the same way.

The answer opens with where the host's internet traffic goes now, by what the
tun steers to, the mesh's routes and the reconciler's last report. The exit
asked for and what the change waits for, such as the kill switch with its error,
come after that. While the tun refuses, the answer says that the node takes no
exit, and that the traffic is refused or, on a change from direct egress, that
it leaves by the uplink. Where the report shows neither, the answer says one of
these:

- the kill switch does not hold, where the last pass did not find it as written
- a kill switch may still refuse the traffic, where the last pass did not come
  to it or could not delete it, or on a node with no `cap.table` the last try to
  delete one an earlier instance may have left failed. Where the deletion failed
  at reading the switch's table, the error says so, and no switch need be there.
  On Linux a rule at 5450 for `lo`
  [of a killed run](routing.md#the-switchs-rules-after-a-killed-run) that the
  node does not delete counts as such a failure, on a node that is down as well,
  and the error names the rule. Such a rule refuses the host's traffic of its
  family that no rule ahead of it takes, so an exit that is in carries on beside
  it. So does
  [a switch the node leaves alone](routing.md#the-kill-switchs-owner-on-linux),
  as another daemon's
- part of the traffic can go nowhere, where the switch is gone and a route or a
  rule is not in or not out yet, as while another program's route holds the key
  a change waits for

An exit that carries nothing is named so, with the cause. One that carries a
single family is named as taken, and the other family below it with the cause
and where its traffic goes. Where the rules could not be read, the answer says
that the pass could not tell.

On a node that is down or whose reconciler is disabled the answer says so. For a
[choice that is held](routing.md#a-choice-that-is-held) under
`fallback = "none"` it also says that `ranet3 up` or `ranet3 enable reconciler`
has the traffic refused again.

An exit that was in before its kill switch was lost carries on. The answer then
says that the node still sends its traffic by that exit and that the switch is
not confirmed, until a pass has written it again.

The reconciler lists its own routes alone, so the answer can name the uplink for
a family whose traffic another program's default takes, as
[limits](design/limits.md#routes-that-carry-the-hosts-own-traffic) gives.

`exit.record` is `saved`, or `ended` after `exit use default`, also where no
choice was saved. It is `saved, durability unknown` or
`removed, durability unknown` where the directory could not be synced, so that a
crash can undo the change. The answer, the log and `exit list` then give the
error.

A refusal gives its reason and leaves the choice and the exit as they were. One
by the tun's device or by the state directory comes once the change has begun,
so the traffic of a chosen exit can be refused until a report of the reconciler
shows that exit in place. These are the reasons:

- the file writes no `cap.exit`, as on every exit
- `cap.table.sourced` is in the file or still in force. Such a node changes its
  exit with `cap.exit.default` and a reload, or where a choice is saved with the
  2 reloads that [end the choice](routing.md#the-exit-under-captablesourced)
  first. The refusal names the way that works
- the name is not in `cap.exit.paths`, or `default` is asked for and the file
  writes none
- the segments fail a check a path of the file has to pass too: 1 to 16 distinct
  IPv6 addresses that `link.mtu` leaves room for and that this node's own
  `cap.segment.local` does not break. So do segments on a node that has no IPv6
  prefix in `overlay`, or no outer source for them inside it
- the exit begins to ask for the kill switch and this daemon cannot manage it,
  where another daemon does, where chains without its comment stand or on Linux
  before 5.12, as
  [the kill switch's owner](routing.md#the-kill-switchs-owner-on-linux) gives
- the reconciler refuses the table, or the tun's device the smaller MTU that the
  segments need
- other commands or a reload held the node for the whole 5 seconds or longer, or
  the reconciler was still deleting the kill switch when they were over
- [a reload is pending](reloading.md#a-pending-reload), or `down`,
  `disable reconciler` or a stop came first
- the choice could not be saved or removed

A daemon that stops before the change is in place answers with an error too.
That error says what the next start takes: the saved choice, or after
`exit use default` the file's default.

## Taking a node off the mesh

Before taking a node off the mesh, `ranet3 down` writes a timestamp to the
`down` flag in the daemon's state directory. If the write fails, the command
fails and the node stays up. The daemon stays running but stops every dialer,
the responder and the Babel speaker. It closes the live sessions in parallel and
tries to send an IKE Delete for each. An earlier request can prevent the send.
Shutdown can interrupt the wait beyond the grace, as
[IKE limits](design/limits.md#ike) describes. See the
[protocol deviations page](design/protocol-deviations.md#closing-sas) for how
this can fall short of RFC 7296 section 2.4.

[LAN discovery](discovery.md) closes its socket and drops its entries. After the
transition it sends no query or answer. With `cap.table`, the transition asks
the reconciler to withdraw routes, rules, tun addresses and
[the kill switch's](routing.md#the-kill-switch-on-linux) chains, or on macOS
[its rejects](routing.md#the-kill-switch-on-macos). From before that until the
reconciler reports all of it withdrawn, the tun
[refuses what only a default would carry](routing.md#how-a-change-goes-in),
under direct egress and without `cap.exit` only
[where an exit can have led traffic into it](routing.md#a-node-without-capexit).
Where it refuses, a withdrawal that fails keeps it so until a later one
succeeds, and so does a pass of the stopped reconciler that cannot put the
filter of sourced routing back. Unless explicitly disabled, the Linux reconciler
tries to keep the standing refusals, main rules and filter of
[sourced routing](routing.md#sourced-routing-on-linux) and to install the down
set before removing ordinary rules, as
[the overlay while a node is down](routing.md#the-overlay-while-a-node-is-down)
describes.

On an exit node the exit withdraws its advertisement. On Linux it keeps its
translation's chain and writes a stopped translator's rules in place of its own,
whose drops [down and up](exit-nodes.md#reloads-down-and-up) gives, while on
macOS it ends each dial, resets each connection and ends each mapping. The
daemon, the tun, the control socket, the metrics and the debug views stay, and
the node still answers every read. A RANet3 peer drops its routes through the
node when the Delete arrives, rather than when the Babel neighbor would have
timed out.

The command waits for the sessions to close and the mesh loops to stop. With a
reconciler, withdrawal runs asynchronously. A stalled pass can delay it
indefinitely. The command waits for no pass. See
[events](development/debug.md#events) for where to find later withdrawal
failures.

Where the daemon stops after
[a failure of the mesh](service.md#restarts-and-the-network), a `down` that
finds the reconciler's last withdrawal begun waits for it to end. If that left
the kill switch, or failed, the command returns an error. Where a failure of
[sourced routing](routing.md#sourced-routing-on-linux) ended the withdrawal
before it reached the kill switch, the error names a switch that still stands,
or that could not be listed, ahead of that failure. The daemon can end before it
has sent that reply. A `down` that comes before the last withdrawal has begun
waits for no pass, as at any other time. If that withdrawal then fails to delete
the switch, only the log says so. The node is down all the same, and its next
start tries again to delete the switch once it has built the node. An `up` that
such a stop overtakes waits in the same way, once the daemon has marked the node
down again. A caller that leaves ends the wait of its command.

On an already down node, `down` checks the flag and restores it with the
recorded time if missing. If the check or repair fails, the command returns an
error. The node stays down, but without the flag a restart can bring it up. A
successful repeat reports the recorded time. Repeating `down` runs no session
sweep. It asks for the withdrawal again only once the daemon has begun to stop,
where it waits and fails as a first `down` does. See
[A pending reload](reloading.md#a-pending-reload) for the effect on pass waits.

The flag outlives the process. A daemon that finds it at startup stays down
through restarts and reboots while it remains. The tun, control socket and
metrics open, but the mesh and LAN discovery stay off. The directory named by
`--state-dir` defaults to `/var/lib/ranet3` on Linux and `/var/db/ranet3` on
macOS. The daemon creates it at mode 0700 if missing.

If the flag is empty or its timestamp is malformed, the daemon still starts
down. It logs a warning and uses the flag's modification time as the time the
node went down.

The daemon writes the flag beside its final name, syncs the file and renames it
into place. It syncs the directory after writing, restoring or removing the
flag. A directory sync failure logs a warning and leaves the operation in
effect. A crash before the next write can undo the last `down` or `up`.

On a node that is down, `ranet3 up` checks the flag after the
[request checks](reloading.md#a-pending-reload) and restores it with the
recorded time if missing. If either step fails, the command fails and the node
stays down. A restart without the flag can bring it up.

With the flag in place, `up` starts the reconciler if configured and enabled,
then enables any configured exit. If the start fails or is withdrawn, or the
daemon begins to stop during it, `up` does not remove the flag and the node
stays down. A restart by the service manager is such a stop too. The error then
names the stop, the next start comes up down and `up` has to be repeated. The
daemon can end before it has sent that reply. If someone else removed the flag
during that attempt, repeat `down` before restarting the daemon to restore the
flag with the recorded time. If the write fails, the node stays down, but a
restart can bring it up. After the [start](reloading.md#a-pending-reload)
succeeds, or if no pass is required, `up` removes the flag before starting the
speaker, responder, dialers and LAN discovery. A flag already gone counts as
removed. If removal fails, `up` reports
`the down flag could not be removed, so this node stays down` and asks the
reconciler and exit to stop again. If enabled, the reconciler restores the
addresses, rules and routes, and
[the kill switch's](routing.md#the-kill-switch-on-linux) chains, or on macOS
[its rejects](routing.md#the-kill-switch-on-macos), where the exit asks for it,
on its next successful pass. Until that pass the tun
[refuses what only a default would carry](routing.md#how-a-change-goes-in),
under direct egress and without `cap.exit` only
[where an exit can have led traffic into it](routing.md#a-node-without-capexit).
`up` wakes the reconciler. On an exit node the advertisement, and on Linux the
translator's own rules in place of the stopped ones, come back on the exit's
next pass, which `up` wakes too. Without keyed admission `up` can dial while the
switch is still absent. A subsystem somebody disabled stays disabled. While
down, the node refuses otherwise valid requests for `redial`, `rekey`, `enable`,
`debug probe` and `debug nat` with an error saying it is down. See
[A node that is down](reloading.md#a-node-that-is-down) for how a reload applies
the file and the trust document while the node is down.

```console
$ ranet3 down
This node is off the mesh with 2 session(s) closed, and it stays off through a restart until ranet3 up
  example/bravo:0@0
  example/charlie:0@0

$ ranet3 status
Node        example/gateway
Down        since 2026-10-12 21:04:05 UTC, 3 minutes ago, until ranet3 up
Version     2026.912.0+860393bf1c2e
Uptime      1d2h
Port        13000
Endpoints   0/ip4 1/ip6
TUN         ranet3 MTU 1400 queues 4
Role        initiator, responder, transit
Forwarding  IPv4 on IPv6 on
Trust       /etc/ranet3/trust.cose, height 1, 12 nodes in 1 organizations, 0 sharing a key
Kernel      not ready, 0 installed, 0 skipped, 0 refused while down, 0 writes owed
Exit        off, 0 in force, 0 pending, 0 paths, 0 defaults
Egress      off, this node carries no traffic for others
Dialers     0 running
Sessions    0
Neighbors   0, 0 alive
Routes      0 prefixes, 0 selected, 1 originated
Originate   2001:db8:a::/48
Segments    off
Steering    off
Transit     0 forwarded, 0 delivered, 0 dropped
ESP         0 in, 0 dropped by their sessions, 0 datagrams refused
Kernel: reconciler disabled

$ ranet3 up
This node is back on the mesh
```

The `ranet3 status` output carries the `Down` line under the node's name while
the node is down. The `ranet3 debug updown` view adds where the flag is and
whether it is there. It also shows the last move between up and down with its
cause, and the Babel router id and seqno in use, with the seqno limit
`babel.json` holds. Each move is recorded as a `node.down` or `node.up` event,
as [debugging](development/debug.md#events) describes.

The state directory also holds `babel.json`, the node's Babel router id and a
seqno limit, which a restart starts from, as
[running it as a service](service.md#the-state-directory) describes. A `down`
and an `up` keep the router id, and the speaker the `up` starts sends a seqno
past every one it sent before the `down`.

There is no login flow. A node's identity is its private key and its entry in
the trust document, both in place before the daemon starts.
