---
# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: CC-BY-4.0
title: "Reloading"
description: "What a reload applies, how it can drop sessions, and what needs a restart."
created: 2026-09-12
updated: 2026-12-15
order: 70
---

`SIGHUP` re-reads the config file and evaluates its signed trust snapshot
against the snapshot in force. A reload applies an accepted trust document, the
peers dialed, `auth.aliases`, the prefixes originated, `cap.babel`,
`cap.segment`, the transform lists of `cap.crypto`, `link.listen`,
`link.discover`, `link.mtu` and most of `cap.table`. A node joining or leaving
the mesh then starts or stops the dialers toward that node. On success, sessions
follow the [trust revocation](#sessions-the-trust-document-no-longer-admits) and
[`cap.crypto`](#capcrypto) rules. A changed border whose
[readback fails or times out](#prepublication-failures) closes the client and
drops all sessions. The document can change when a node joins.

## Asking for a reload

The `ranet3 reload` command asks for the same reload over the
[control socket](control-socket.md). Both re-read the file the daemon was
started with. When the daemon refuses the reload, `ranet3 reload` prints the
refusal and exits 1. After `SIGHUP`, a reload that fails goes to the log as the
warning `reload failed`, with the reason in `err`, and to the `err` of the
`daemon.reload` event. A reload that outlasts its wait for the reconciler is
[pending](#a-pending-reload), which is neither, and `ranet3 reload` exits 1 for
it as well. A `SIGHUP` that comes while the daemon starts is applied once the
node dials. While the start waits for the key or the trust document,
`ranet3 reload` reads the file again, as
[restarts and the network](service.md#restarts-and-the-network) describes. Once
the daemon has begun to stop, a `SIGHUP` applies nothing, at most logging the
refusal, and `ranet3 reload` is refused, as
[the control socket](control-socket.md#acting-on-a-running-node) says. On NixOS,
`systemctl reload ranet3` runs `ranet3 reload`, and on nix-darwin an activation
that leaves the job loaded as it was runs it, as
[running it as a service](service.md) describes.

## What a reload does with each key

The table lists every key of the configuration file. The
[configuration reference](configuration-reference.md) gives each key's default.
A key marked "refused when its effective value changes" can be written out as
its default, or reordered, without a restart. A refusal before border
application keeps the serving membership and configuration, but an ordered trust
load can already have changed the compromise list or its store image. For a
border readback failure, see
[prepublication failures](#prepublication-failures). See
[trust order](trust.md#order-and-refusals) for the trust effects.

| Key                                                            | Reload                                   | Notes                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| -------------------------------------------------------------- | ---------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `node`                                                         | refused                                  |                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `auth.keys`                                                    | refused when the key material changes    | New paths or a new order naming the same keys apply.                                                                                                                                                                                                                                                                                                                                                                                                   |
| `auth.trust`                                                   | applied                                  | The path and signed candidate, selected against the stored snapshot as [trust](trust.md#signed-documents-and-running-nodes) describes.                                                                                                                                                                                                                                                                                                                 |
| `auth.authority`, `auth.revoked`                               | applied                                  | Eligible signers and compromised keys for the signed snapshot. The ordered loader checks authority and compromise changes against the held and offered snapshots. An empty authority list refuses at step 1. A refused reload can retain a step-9 compromise change.                                                                                                                                                                                   |
| `auth.floor`                                                   | applied                                  | The least family of the signer of the snapshot served. A reload raising it applies only in the same load as an offered snapshot that meets it, and otherwise fails whole, keeping the old floor, store and serving snapshot. A reload lowering it applies.                                                                                                                                                                                             |
| `auth.aliases.remote`, `auth.aliases.local`                    | applied                                  | To the handshakes after the reload, without changing an existing session's peer. A changed border whose [readback fails or times out](#prepublication-failures) closes the client. An empty table and none are the same.                                                                                                                                                                                                                               |
| `link.port`                                                    | refused                                  |                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `link.endpoints`                                               | refused                                  | Compared as a set, so a new order is no change.                                                                                                                                                                                                                                                                                                                                                                                                        |
| `link.listen`                                                  | applied                                  |                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `link.discover`                                                | applied                                  | On starts [LAN discovery](discovery.md) on eligible links. Off closes the discovery socket and drops its entries and cache. No session is moved or opened.                                                                                                                                                                                                                                                                                             |
| `link.tun`                                                     | refused                                  | Compared as written. Writing the default name where the file left it out is a change.                                                                                                                                                                                                                                                                                                                                                                  |
| `link.mtu`                                                     | applied                                  | An omitted `mtu` and `1400` are the same.                                                                                                                                                                                                                                                                                                                                                                                                              |
| `dial.all`, `dial.to`                                          | applied                                  |                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `cap.route.announce`                                           | applied                                  | Refused when it moves a mesh address of a family `cap.egress` translates, and off Linux when it announces a prefix that [counts as a default](routing.md#routes-that-count-as-a-default). A prefix it drops is retracted and held, as [routing](routing.md#retracted-routes) describes. On Linux a default it starts announcing makes the node an [exit](exit-nodes.md#an-exits-own-traffic) from the reconciler's next pass.                          |
| `cap.transit`, written or removed                              | refused                                  |                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `cap.babel` and every key under it                             | applied                                  |                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `cap.table`, written or removed                                | refused                                  |                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `cap.table.id`, `cap.table.proto`                              | refused when its effective value changes |                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `cap.table.reconcile`, `cap.table.grace`                       | applied                                  |                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `cap.table.addresses`, `cap.table.localize`                    | applied                                  | Refused when it moves a mesh address of a family `cap.egress` translates.                                                                                                                                                                                                                                                                                                                                                                              |
| `cap.segment` and every key under it                           | applied                                  | Refused when it adds the first egress segment or removes the last.                                                                                                                                                                                                                                                                                                                                                                                     |
| `cap.crypto.ike`, `cap.crypto.esp` and every key under them    | applied                                  | To each exchange after it. An SA holding a transform they leave out is rekeyed or replaced, as [`cap.crypto`](#capcrypto) says. A required `pq.kex` policy admits only the listed hybrids, and a required `pq.sig` policy only sessions whose AUTH payloads are of listed ML-DSA sets.                                                                                                                                                                 |
| `cap.crypto.replay`, `cap.crypto.rekey` and every key under it | refused when its effective value changes |                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `cap.egress`, written, removed, or any key under it            | refused when its effective value changes | A new order of `advertise` or `translate`, a class of `auto` from `0.0.0.0/0` or `::/0`, and `share` or `sweep` written as its default are no change.                                                                                                                                                                                                                                                                                                  |
| `overlay`, written or removed                                  | refused                                  |                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `overlay`, changed                                             | applied                                  | [The filter](antispoof.md#reloads) takes it in place, and the forwarding decision answers by the new overlay at once, every route judged again for whether it counts as a default. With `cap.table`, the reconciler's pass moves its rules at 5110 and its holds of the overlay. A new order is no change.                                                                                                                                             |
| `cap.antispoof` and every key under it                         | applied                                  | [The antispoof filter](antispoof.md#reloads) takes it in place.                                                                                                                                                                                                                                                                                                                                                                                        |
| `cap.exit`, written, removed, or `forward`                     | applied                                  | The reconciler's next pass adds or removes [exit mode's](routing.md#exit-mode-on-linux) rules, or on macOS moves the routes into [the zero-free cover](routing.md#the-zero-free-cover-on-macos) and back, with no restart. Refused on an exit, off Linux and macOS, on macOS for `forward` and `inbound`, and where `forward` names the tun or a default's link. A new order of `forward` is no change.                                                |
| `cap.exit.fallback`, `cap.exit.inbound`, `cap.exit.lan`        | applied                                  | The reconciler's next pass writes or deletes [the kill switch's](routing.md#the-kill-switch-on-linux) rules and chains, or on macOS [its rejects](routing.md#the-kill-switch-on-macos), or on Linux rewrites the switch's sets, in one pass. A reload to `"uplink"` or without `cap.exit` withdraws the switch. A new order or spelling of `inbound` that lists the same ports, or a new order of `lan`, is no change. Refused on macOS for `inbound`. |
| `cap.exit.via`, written, changed or removed                    | applied                                  | The dataplane swaps its steering table and moves the tun's MTU by the path's overhead, and the reconciler's next pass installs or withdraws [mode 3's](routing.md#mode-3-on-linux) steered defaults and, with `fallback` unwritten, the kill switch. Nothing restarts.                                                                                                                                                                                 |

Adding `cap.table.sourced` is subject to
[initial admission](routing.md#sourced-routing-on-linux). Key-only removal
withdraws the policy after read-back. When both old and new keys exist, a
different normalized sourced ID refuses the reload with
`config: cap.table.sourced id changed, restart to apply`. An omitted ID and an
equal explicit derived ID compare equal.

A reload whose pass fails while the old or the new table has the key puts the
old table back. Where the reconciler still runs, it then compares what the
kernel holds with what it held before, but for mode 2's
[route from `::/128`](routing.md#a-send-with-no-source-in-mode-2), which the
next pass puts back. Where the two differ the answer says the state
`could not be restored` and the sourced state reads `failing`. The next pass
that succeeds ends that, whatever the mesh or another program changed meanwhile.
Only an address on the tun that was not there before the reload keeps it, IPv6
link-local ones aside. Each pass names that address until it is off the tun, an
accepted reload lists it in `cap.table.addresses`, or the daemon restarts.

Where the reconciler is stopped by the time it puts the old table back, since a
`ranet3 down` or a `ranet3 disable reconciler` came during the pass that failed,
it withdraws under the old table, as that command asks, and compares nothing:
the state before the reload was that of a running reconciler. The answer then
says `could not be restored` where the withdrawal failed, where a key the reload
added could not be removed, or where the read of the kernel's sourced state that
verifies the withdrawal failed.

The answer names each failed delete of a peer rule and each failed write of a
pair's [guard](design/limits.md#kernel-routes), including those of a pair that a
later write guarded. Where the old table `could not be restored`, no peer pair
is admitted unless the last write of its guard failed and a rule still admits
it: its peer rule, or another program's lookalike, which the daemon never
deletes. The sourced state's error names those failures only there, and keeps
the error of an earlier such reload until a pass succeeds.

The [sourced mirror budget](design/limits.md#kernel-routes) is reserved from
configuration alone. An over-budget load or reload fails with
`cap.table.sourced mirror expansion` before kernel changes. A refused reload
keeps the previous configuration and running delivery, with no partial table.

### A pending reload

While the old or the new table has the key, the reconciler judges a changed
`cap.table` in one pass and answers the reload when that pass ends. A reload
waits 10 seconds for the reconciler, all its waits together and counted from
when it was asked: for the commands that held the node before it, for the pass
that judges its own table, and for the pass that takes the old table back where
a later step of the reload fails. A `ranet3 down`, a `ranet3 disable reconciler`
or the daemon's stop ends the wait at once. A reload with the key in neither
table waits for no pass.

A reload that gets the node only once its 10 seconds have passed reads nothing
and is refused, with nothing pending, and its refusal says that the commands
before it held the node. This holds with and without the key.

A reload whose wait ends before the pass does is pending. It has handed the
reconciler its `cap.table` and applied nothing else, so the node serves the old
file, the old [antispoof filter](antispoof.md#reloads) and the old steering. The
command `ranet3 reload` prints that the reload is pending and exits 1. After
`SIGHUP` the log says so at `info`. The `daemon.reload` event carries
`state=pending`.

The daemon ends a pending reload when the pass ends:

| The pass                          | The reload                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| --------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| confirms the table                | The remaining steps run, from the antispoof filter on, and each can still refuse the reload, as [prepublication failures](#prepublication-failures) gives. A step that fails there refuses the reload and hands the reconciler the old table, as in a reload that never waited. Where none fails the reload is applied.                                                                                                                                                               |
| fails                             | The reload is refused. The reconciler has put the old table back, or says that it could not, as above.                                                                                                                                                                                                                                                                                                                                                                                |
| is cut short by the daemon's stop | The reload is refused as the stop begins, with its event recorded ahead of `daemon.stopping`, and nothing more is applied. So is a reload whose table the pass confirmed and whose remaining steps had not begun by then. Remaining steps that had begun run to their end, which the stop waits for, and can still apply the reload. A refusal the reconciler gave beside the stop keeps its reason. Nothing pending survives a restart: the next start reads the file as it is then. |

A refused reload has applied nothing of the file, so the same reload asked again
hands the reconciler the table again. Where the pass that takes the old table
back outlasts the wait as well, the reload is refused at once, and it stays in
the node's way as a pending one does until that pass has ended or the daemon
stops. Its outcome keeps every failure of its rollback, such as a filter or a
device MTU that could not be put back.

The reload shows in the `Reload` row of `ranet3 status`, and in `reload` of its
JSON, from the pending answer until the next reload starts. The row holds the
state alone: `pending`, then `applied` or `refused`, and `restoring` in between
for a refused reload whose old table is yet to be judged. A `Reload:` note below
the rows gives the file, when the reload was asked and, for a refused one, when
it ended and why. An applied reload has that line in `ranet3 status --long`
alone. Each end is recorded as a `daemon.reload` event of its own, as
[events](#events) gives.

While a reload is pending, the node refuses another reload, by `ranet3 reload`
or `SIGHUP`, a `ranet3 up` on a node that is down and a start of a stopped
reconciler by `ranet3 enable`, with a message that names the pending reload's
file and when it was asked. A `ranet3 down` and a `ranet3 disable reconciler` go
through and wait for nothing. Nobody may take the previous configuration to stay
in force after a pending answer: once the pass confirms the table, the daemon
runs the remaining steps with no further command.

A pass that never ends leaves its reload pending until the daemon stops. A
`ranet3 down` still takes the node off the mesh at once, closing the sessions
and stopping the dialers, the responder and Babel. The withdrawal of the routes,
rules and addresses is the reconciler's own, so a reconciler stalled in a pass
withdraws them only once that pass has ended.

### LAN discovery

The discovery consumer reads the newly selected configuration, signed snapshot
and index as one serving view. A reload or trust change that leaves discovery
closed records its reason and is not refused. See
[LAN discovery's closed states](discovery.md#visibility-and-shared-keys) for the
reasons and retry conditions.

## Sessions the trust document no longer admits

A reload closes with a Delete every session whose authenticated peer the
selected trust document no longer names, or whose node entry now holds another
key than the one that verified the session. A keyless node is not an eligible
peer. These sessions close in parallel, and the reload waits for their Deletes
as long as [IKE limits](design/limits.md#ike) gives every close but a shutdown's
and `down`'s. A session whose close was under way as the reload began, such as
one a newer session replaced, is judged as well. One the reload refuses ends at
once, whatever is left of that wait. The reload returns once each session it
refused has handed on the last packet it received.

The log line `peer <path>: <reason>, closing the session` and an
`ike.session.revoked` event say which and why. A refused or unverified offered
file is never published or swept against. A read of a partly written signed file
does not publish its membership.

A handshake that began under the old document is checked against the new one
when its session is installed. A revoked peer cannot slip in between the sweep
and the end of its handshake. The responder checks each handshake against the
document and the `auth.aliases` in force when it arrives. It refuses an
initiator that names this node itself, whatever the document says. It also
refuses one whose ID names a node and no endpoint, or an endpoint the document
lists in the other family than the one the request arrived in, and a request
whose IDr names an endpoint it does not answer as. A request arriving in a
family where `link.endpoints` holds none or more than 1 entry is refused unless
its IDr names one of them. [The trust document](trust.md#families) lists these
refusals, each with `AUTHENTICATION_FAILED`. The families the document lists
therefore decide which handshakes are taken. Once a reload moves a peer's
endpoint to the other family, its next handshake in the old family is refused.

A session this node dialed also ends when its dialer does, and taking the peer
out of `dial.to` stops that dialer. The session closes with a Delete and the
wait of [a reload's close](design/limits.md#ike), and the reload returns once
every such close has. A session the peer opened against this node is not closed
just because `dial.to` stops, since nothing was dialing it. It still follows
[trust revocation](#sessions-the-trust-document-no-longer-admits) and
[`cap.crypto`](#capcrypto), and closes if the reload turns `link.listen` off or
a changed border's [readback fails or times out](#prepublication-failures).

A dialer stopped while its `IKE_AUTH` request is unanswered waits up to 2
seconds for the answer, and closes with a Delete the session that answer opened
on the peer. When no answer comes in that time it sends nothing more, and the
peer's session ends once its liveness check goes unanswered.

Revocation tests whether the document still names the peer node and still gives
that node the key the session was verified under, not which endpoint the peer
asserted.

Renumbering a peer's serial is an edit, not a revocation. Its session remains
subject to [trust revocation](#sessions-the-trust-document-no-longer-admits) and
[`cap.crypto`](#capcrypto), and a changed border whose
[readback fails or times out](#prepublication-failures) closes the client.
Renumbering this node's own endpoints refuses the reload, as
[checks against the trust document](#checks-against-the-trust-document)
describes.

## `cap.table`

A reload hands a changed `cap.table` to the running reconciler. It takes new
`addresses`, `localize` with the `cap.route` announcements it expands into,
`reconcile` and `grace`. The reconciler checks the block as it would at startup
and runs a pass at once. From then on the periodic pass runs every `reconcile`,
and an announced default outlives the last live session by `grace`. A reload
that moves `overlay` hands the reconciler the new overlay with its block too,
and its pass judges again which routes
[count as a default](routing.md#routes-that-count-as-a-default).

A reload also hands the reconciler changed `cap.route` announcements with its
block when `cap.table.sourced` is set, even when `localize` is off and the
announcements do not make this node an
[exit](exit-nodes.md#an-exits-own-traffic). Sourced protection for an announced
source is read back before the reload applies, or the reload is refused with the
previous configuration kept. A change that starts or stops making the node an
exit likewise updates the reconciler. On Linux, announcing a default makes the
node an exit from the next pass, which withholds every route that counts as a
default, including a learned one already installed. Once it stops making the
node an exit, that pass can install them again while a session is live. Every
other platform refuses a reload announcing a default, as
[the configuration reference](configuration-reference.md#caproute) gives.

On Linux that first pass derives the policy rules again, as
[routing](routing.md#policy-rules-on-linux) lists them, from the new overlay and
this node's own prefixes, deletes the ones it no longer derives and installs the
new ones. It takes off the tun each address it added that the block no longer
assigns. An address another writer put on the tun stays, named or not. The
mesh's own table holds each newly assigned address as this node's at once, and
gives back each one the block no longer assigns at once too, unless this node
still announces its host route. An address given back is held only while an
update this node built naming it reachable has yet to reach its estimated expiry
at a neighbor, as [routing](routing.md#retracted-routes) describes.

On Linux the tun keeps an IPv4 address throughout while the new block assigns
one, because Linux drops every IPv4 route through a device left with none,
another writer's included. A block that assigns none removes the last address
this node added, and the IPv4 routes through the tun go with it. A new prefix
length of an IPv4 address goes on before the old one comes off, and the
reconciler turns on `promote_secondaries` for the tun when it starts, so a new
address within the old one's subnet takes its place instead of leaving with it.
On macOS the old prefix length of an address comes off before the new one goes
on.

A reconciler stopped with `ranet3 disable reconciler` takes the block as well,
and installs it once it is started again. A running exit takes a new overlay or
a renumbered tun without dropping a session or withdrawing the mesh table from
the rest of the fleet. [Routing](routing.md) describes the reconciler.

A change to `cap.table.id` or `cap.table.proto` is refused by name, and so is
writing the block where there was none or taking it out. The reconciler reads
and writes its routes and rules in the table and under the protocol it started
with, so a restart applies them.

## `cap.babel`

A reload hands a changed `cap.babel` to the running speaker, every field of it:
`hello`, `update`, `quality`, `margin` and `cost`. The speaker keeps its
sequence number and the Hello history of every neighbor, computes each link cost
again and reruns route selection under the new cost and margin. It then sends
every neighbor a Hello with its IHU and its whole table at once, and runs its
timers on the new intervals from there, with the exception below for a longer
Hello interval. RFC 8966 sections 3.4.1 and 3.4.2 let a node lengthen its Hello
and IHU intervals only when it sends a Hello announcing them at once. A neighbor
expires a route at 3.5 times the last update interval it heard (RFC 8966
Appendix B), and the table sent at once names the new interval before that. A
`cap.babel` that describes the speaker already running, an omitted field written
out as its default for instance, changes nothing and sends nothing.

A neighbor that loses the Hello announcing a longer interval still holds this
node by the last one it heard, for 3.5 times the shorter interval that one
named. Until that time has passed, the node keeps sending Hellos on the shorter
interval, each naming the longer one, so losing one of them does not take the
neighbor down.

A changed `cost.extra` takes the same path. The speaker charges every running
neighbor the amount the new block selects for it, before selection reruns, so a
route through a neighbor whose amount rose moves at once, and the Hello it sends
carries the new receive cost in its IHU. A reload naming an organization with no
node in the new trust document, or a node it does not hold, is refused by name,
and so is one naming this node.

## `cap.segment` and `link.mtu`

A reload builds the tables a changed `cap.segment` describes, as a startup does,
and installs them: the segments this node answers for and its steering. A packet
already in flight is acted on under the table it met. The tun runs at `link.mtu`
less the header the longest steer list puts in front of a packet, and a reload
whose steering has a longer or a shorter longest list moves the tun with it. A
table whose longest list is longer than the one in force goes in after the tun
moves. Any other table goes in before the tun moves. Either way, the tun's MTU
plus the steering header in force stays within the larger of the old and the new
`link.mtu`. A steering stopped with `ranet3 disable steering` stays stopped with
the new table installed.

The families the translator translates are fixed at startup, and a node with an
egress segment translates both, whatever it advertises. A reload adding the
first egress segment is refused with
`config: cap.segment adds the first egress segment, restart to apply`, and one
removing the last with
`config: cap.segment removes the last egress segment, restart to apply`. A
reload moving an egress segment to another SID, adding a second or editing an
`allow` list applies, and the originated `/128` follows the SIDs. A reordered
`allow` list is no change.

A changed `link.mtu` moves the tun the same way. A read off the tun takes a
packet of up to 65535 bytes whatever `link.mtu` the node started with, so the
tun moves to any MTU its kernel takes. A running session whose budget is past a
lower `link.mtu` drops to it at once, and one whose search has settled searches
up toward a higher one, probing each size before its budget moves there. A
session made after the reload searches within the new `link.mtu` from its start,
and one under the floor stays there. [Path MTU](path-mtu.md) describes the
search.

## `link.listen`

Turning `link.listen` on starts the responder. Turning it off stops it answering
as the reload takes effect, before the reload waits for any session to close. It
closes every session this node answered with a Delete and the wait of
[a reload's close](design/limits.md#ike), and then wakes every dialer, so a peer
this node also dials comes back at once rather than after the reconnect delay.
The reload returns once every such close has. Turning `link.listen` off does not
itself close the sessions this node dialed. A changed border whose
[readback fails or times out](#prepublication-failures) closes the client and
drops all sessions. The daemon drops the handshakes it had queued for the
responder and queues none while it is off, so a responder started again later
answers only what arrives after it. A responder stopped with
`ranet3 disable responder` stays stopped across a reload.

## `cap.crypto`

A reload applies the lists of `cap.crypto.ike` and `cap.crypto.esp` in place.
Every exchange after it, a new handshake or a rekey of a live session, offers
and accepts what the new lists hold, and a new order changes which transform an
answering node takes. `cap.crypto.replay` and `cap.crypto.rekey` need a restart,
as [what a reload refuses](#what-a-reload-refuses) describes. The
`ranet3 sessions` command shows the transforms each session runs, and a reload
can be seen taking hold there. Its column for the Child SA names the cipher,
followed by the kex entry of the Child SA's own key exchanges where it ran any,
as the `suite` of an `ike.suite.unlisted` does, which the session records once a
reload left that entry out.

Each live session then checks its SAs against the new lists. An SA whose cipher
or kex entry they leave out is rekeyed under them, and the session records an
`ike.suite.unlisted` with `action=rekey`. The rekey starts after a delay drawn
up to `cap.crypto.rekey.jitter`, so 2 ends that reload the same lists at once
rarely rekey the SA together and refuse each other's rekey, as
[RFC 7296 section 2.8.1](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.8.1)
asks. The delay ends no later than the SA's scheduled rekey, which keeps the
margin before its lifetime. When one reload leaves out a transform of both the
IKE SA and its Child SA, the IKE SA rekeys first, since the Child SA's keys come
from it. The Child SA draws its own delay once the IKE SA's rekey has ended, its
Delete of the replaced IKE SA included. A rekey already under way at the reload
runs under the lists it started with, and the forced rekeys wait for it. The
removed transform can stay in use for up to 2 delays, a rekey already under way,
the IKE SA's rekey with its Delete, and the Child SA's rekey. A Child SA that an
earlier reload already left out keeps the delay it drew then, and can rekey
before an IKE SA that a later reload left out. A reload that only adds
transforms or kex entries, a joined entry among them, starts no rekey.

A forced rekey the peer refuses is retried on the backoff of
`cap.crypto.rekey.retry` for as long as the lists leave the SA out. Once a later
reload lists it again, the SA goes back to its scheduled rekey, or to none where
its interval is 0. A forced rekey runs inside the SA's lifetime like any other:
an SA whose peer keeps refusing reaches its lifetime and closes the IKE SA, as
[the configuration reference](configuration-reference.md#capcryptorekey)
describes. An SA whose interval is 0 has no lifetime, and its forced rekey keeps
retrying while the lists leave it out.

An IKE SA whose PRF the lists leave out is not rekeyed, since a rekey keeps the
PRF. The session records an `ike.suite.unlisted` with `action=replace`, deletes
the IKE SA, which closes its Child SA, and ends, and the node that dialed it
dials again at once under the new lists. A node that only answered the session
wakes its own dialer of that peer, if one stood down behind the session. When
both ends replace the same IKE SA and their Deletes cross, each session still
ends for a new handshake, and each end dials again or wakes its dialer as above.
The Delete is the last request the session sends, and it has the 2 sends of
[the Delete that ends an IKE SA](design/limits.md#ike) from its first send. Past
the IKE SA's lifetime it goes out as that IKE SA's own Delete, and no second
Delete follows. When both sends go unanswered, the session still ends for a new
handshake, and its log line says the session ended before its Delete was
answered, with `peer unresponsive after 2 attempts`. A lost answer alone does
that: the peer answers no resend of a Delete it took.

A reload that turns `cap.crypto.ike.pq.kex` to `required` or narrows its
hybrid-only `kex` list closes with a Delete, before it returns, every session
holding an SA the new policy refuses. The log line
`peer <path>: <reason>, closing the session` and an `ike.session.revoked` event
with `reason=reload` name each. The `daemon.reload` event lists
`cap.crypto.ike.pq.kex` among what it applied when the policy changes. A
handshake that ends after the sweep is checked again when its session is
installed. A dialer whose session closed dials again under the new policy. A
rejected reload keeps the old policy and its sessions. A reload may also turn
`required` back to `preferred` and keeps sessions it still admits. See
[the key exchange policy](configuration-reference.md#capcryptoike).

A reload that turns `cap.crypto.ike.pq.sig` to `required` or leaves out of
`cap.crypto.ike.sig` the algorithm either AUTH of a session was signed under
closes that session the same way, since a rekey signs nothing, and the
`daemon.reload` event lists `cap.crypto.ike.sig` and `cap.crypto.ike.pq.sig`
among what it applied when they change. A reload is refused whose
`cap.crypto.ike.sig` names no algorithm of a key of `auth.keys`, or whose
aliases with the largest AUTH it signs pass the budget
[`auth.aliases`](configuration-reference.md#authaliases) gives. From a reload
that changes `cap.crypto.ike.sig` on, a handshake selects the algorithm it signs
under from the new list, by
[the configured-order rule](configuration-reference.md#capcryptoike).

A peer's offer the new lists refuse with `NO_PROPOSAL_CHOSEN` has the session
check its SAs as well. A peer's rekey of an SA the lists left out then starts
this end's own rekey or replacement of it.

## Events

A reload is recorded as a `daemon.reload` event that names the file in `path`.
Its `applied` lists the blocks the reload changed among `auth.aliases.local`,
`auth.aliases.remote`, `cap.antispoof`, `cap.babel`, `cap.crypto.esp.cipher`,
`cap.crypto.ike.cipher`, `cap.crypto.ike.kex`, `cap.crypto.ike.pq.kex`,
`cap.crypto.ike.pq.sig`, `cap.crypto.ike.prf`, `cap.crypto.ike.sig`, `cap.exit`,
`cap.route`, `cap.segment`, `cap.table`, `link.listen`, `link.mtu` and
`overlay`, comma separated, such as `applied=cap.table` for one that changed the
table. A reload that changed only the trust document or the peers dialed carries
no `applied`. A refused reload carries `err` instead. Where the device refused
the new tun MTU, it also names `tun mtu` in `stage` and carries in `tun_mtu` the
MTU the device reads back, the one in force, unless the device cannot answer.
`cap.route` is listed when `announce` changed. `cap.transit` is never listed,
since a reload that would change it is refused.

A [pending reload](#a-pending-reload) is recorded with `state=pending` and
neither `applied` nor `err`. A second `daemon.reload` records how it ended, with
`applied` or `err` as for any reload. A refused reload whose old table the
reconciler answered for only later is recorded once more then, with
`stage=retable back` and the reason in `err`, and the same event records a
daemon's stop that came before that answer. A reload refused for the 10 seconds
it waited behind other commands is recorded as any refused reload.

The speaker records a `babel.config.applied` with the intervals, the cost and
the margin it took, and a `babel.neighbor.extra` for each neighbor whose amount
the reload changed. Turning `link.listen` on or off records a
`responder.changed` with `listen`, and its `closed` counts the answered sessions
it closed. The reconciler's pass after it is a `kernel.pass` with
`trigger=reload`, recorded whether or not it moved anything. A reconciler
stopped with `ranet3 disable reconciler` runs its stopped pass when it takes the
block, which installs nothing, and the pass that installs the block once the
reconciler is started again is recorded with `trigger=enable`.

A reload reads the host's default TTL and hop limit again for the answers the
node builds and the userspace exit's, and records a `daemon.ttl` where it cannot
read one, keeping the last. On a node whose userspace exit was sized within a
budget, a reload weighs the node's own heap again, as
[the userspace exit's limits](design/limits.md#the-userspace-exit) count it. A
Go memory limit the node set is set again to hold it. Where the daemon was
started with one, a heap past what that limit leaves beside the exit's budget is
applied all the same, logged, and recorded as a `daemon.memory` with `limit`,
`node` and `room`, and a restart sizes the exit again.

## A node that is down

A node `ranet3 down` took off the mesh applies a reload and stays down. Its
dialers, its responder, its speaker and its LAN discovery start at `ranet3 up`
as the new file describes them, the dialer of a peer the reload added included,
and the reconciler takes a changed `cap.table` as a stopped one does and
installs it at `ranet3 up`. The `ranet3 down` command withdraws the kill switch
with the rest, as a clean stop does, so a node taken off the mesh sends its
traffic by its own default until `ranet3 up`, but on Linux with `cap.table` its
traffic to `overlay` meets the down set of
[the overlay while a node is down](routing.md#the-overlay-while-a-node-is-down)
unless `ranet3 disable reconciler` stopped the reconciler first.

## What a reload refuses

Everything else is refused rather than applied, because a reload cannot reach
it. Identity, port, tun and local endpoints each change what peers have already
authenticated or what the dataplane is attached to. So does turning
[`cap.transit`](configuration-reference.md) on or off, since the speaker reads
transit as it builds each packet and keeps it for its life, and the forwarding
decision reads it once at startup.

So does the private key. It is read once at startup, and the responder holds its
own copy. A reload reads the key file only to compare it. A new key is refused
by name, whether the path moved or the file was rewritten in place. The node
keeps signing with the key it started with until a restart.

`cap.egress` is read once at startup as well. On Linux the capability owns the
chains, sets and timeout objects it wrote for the families it translated at
startup, the advertised ones and both beside an egress segment. A new block
applied here would leave the host holding rules from a configuration nothing is
running.

`overlay` appearing or going is refused, and a changed `overlay` list and
`cap.antispoof` reload in place, as [the antispoof filter](antispoof.md#reloads)
gives. The reload also hands the new overlay to the
[forwarding decision](routing.md#transit) at once, which answers an IPv4
destination no route holds Host Unreachable inside it and Network Unreachable
outside it. In the same step the decision judges again, for every route the mesh
holds, whether it
[counts as a default](routing.md#routes-that-count-as-a-default), which decides
where an exit [carries a packet out](exit-nodes.md#what-an-exit-carries-out). A
reload of a node that runs no antispoof filter and whose host forwards logs the
warning [the antispoof filter](antispoof.md#nodes-that-forward-without-it)
describes, and a reload of a Mac under `cap.exit` whose host forwards logs the
warning and the `exit.forwarding` event
[the limits](design/limits.md#routes-that-carry-the-hosts-own-traffic) give.

The daemon reads this node's global unicast and private mesh addresses of each
family `cap.egress` translates once at startup, among the host prefixes
`cap.route` announces and those `cap.table` assigns. Under `return`, the In
direction translates to one of them where the class from `0.0.0.0/0` or `::/0`
names no address. This node's own traffic from each leaves under that address's
class. A reload that moves one is refused with
`config: cap.route or cap.table moved a mesh address cap.egress translates under, restart to apply`.
With `cap.egress.return` set, a reload that leaves none or more than 1 to pick
from, in a family whose class from `0.0.0.0/0` or `::/0` names no address, is
refused as a startup would be, and the refusal asks for the address as the `to`
of that class in `cap.egress translate`, or, where that class is `none`, for
exactly 1 mesh address through `cap.route` and `cap.table`. A reload that moves
only other addresses is applied: one of a family the node does not translate, a
link-local one, or one assigned under a prefix shorter than a host prefix,
`203.0.113.7/24` for instance.

The rekey and replay settings are captured by a session when it is created.
Applying them to new sessions alone would run 2 policies at once, so a change to
them needs a restart.

### Prepublication failures

A refusal before publication retains the prior serving membership and
configuration. The later dialer, speaker, segment-table, tun and responder
reconciliation does not run. The trust loader may still have updated its
in-memory compromise list or the store at step 9b. Retable and reborder act on
policy before publication. If reborder accepts a new border but its host pass
fails readback or exceeds 5 seconds, the filter keeps the requested policy for
retries rather than restoring the prior border. The client closes, so the mesh
stops serving and refuses packets instead of running under unverified policy. A
failed reload is logged as the warning `reload failed`, and the `daemon.reload`
event carries the error in `err` and `stage=reborder`. The `ranet3 reload`
command prints the error and exits 1. If retable ran, the daemon tries to
restore the prior table, and a failed restore is included in the error. An
unchanged border, or a reborder error before the border changes, does not close
the client for this reason. A prepublication refusal does not guarantee
unchanged kernel policy or persistent state. A durable image can also be left
unapplied by a later prepublication failure. A tun MTU the device refuses is a
prepublication refusal as well, after which the daemon tries to restore the
prior MTU, steering, border and table, and the same file reloaded again retries
the write.

### Checks on the file

A reload loads the file as a startup does. A file that fails to parse or names
an unknown key is refused whole. The checks across blocks run again:

- the longest `cap.segment` steer list or `cap.exit.via` path must leave the tun
  at 1280 bytes or more
- a `cap.segment` steer `to` must not count as a default, and `cap.exit.via`
  needs an IPv6 prefix in `overlay` and an outer source inside it, as
  [the configuration reference](configuration-reference.md#capexit) lists with
  its other refusals
- a `cap.segment.local` SID must not be an address `cap.table` assigns to the
  tun
- a `cap.route` announcement must not equal a `cap.egress.advertise` prefix,
  which it would announce whether or not the translation rule is installed
- an egress segment needs `cap.egress`, and `cap.route` must not announce its
  SID's `/128`
- an egress segment needs `overlay` and an `allow` list it admits, as
  [egress segments](segment-routing.md#egress-segments) gives, and a
  `cap.egress.advertise` entry longer than 0 bits must not overlap the `overlay`
- `auth.aliases.local` needs at most 1 `link.endpoints` entry in each family,
  and its `keyid` values must not spell an endpoint of another node, as
  [the configuration reference](configuration-reference.md#authaliases) lists
  with the other refusals of `auth.aliases`

### Checks against the trust document

A reload is refused when the selected trust document:

- does not name this node with a key
- holds a different key for this node than the public half of `auth.keys`
- does not list one of this node's `link.endpoints`, or lists it in another
  family

The ordered [trust load](trust.md#order-and-refusals) runs these checks against
the membership it would serve, and rejects an empty authority list before
reading the store. An entry of `cost.extra`, `auth.aliases` or explicit
`dial.to` naming a keyless node is logged and ignored on startup and reload. A
genuinely missing node or endpoint has a distinct startup refusal or reload
diagnostic.

An equal offered snapshot retains the held read time and clears a prior refusal.
An older one retains the held membership, applies the rest of a valid
configuration and reports the mismatch. A verified snapshot with a conflicting
digest, wrong parent or another mesh refuses the reload whole. An absent or
unverified configured file fails reload while the old held snapshot remains
serving. A start with a usable stored snapshot can run with a warning instead. A
failed write or a failed `retable` or `reborder` before publication can report
persistence or apply failure without publishing the offered snapshot. The reset
and recovery cases, including D24 readiness, are defined by the same
[order](trust.md#order-and-refusals).

### Peers the trust document cannot support

A reload logs a configured peer or endpoint the held document cannot support.
The warning reads
`reload: <reason>, each dialer toward it gives up at the next pass that finds it unsupported`.
A dialer asks before each dial whether the published snapshot supports its pair.
An attempt started before a reload may still be answered, but adoption is
checked against the newly published membership. Sessions whose authenticated
peer is no longer admitted are closed, including one made by an in-flight
handshake.

An `auth.aliases` entry naming a node or endpoint absent from the document is
logged with `reload: <reason>, so no handshake can use it`. At startup the
corresponding missing entry retains its refusal.
