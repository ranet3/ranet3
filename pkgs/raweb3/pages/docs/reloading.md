---
# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: CC-BY-4.0
title: "Reloading"
description: "What a reload applies, how it can drop sessions, and what needs a restart."
created: 2026-09-12
updated: 2026-12-31
order: 70
---

`SIGHUP` re-reads the config file and evaluates its signed trust snapshot
against the snapshot in force. A reload applies an accepted trust document, the
peers dialed, `auth.aliases`, the prefixes originated, `cap.babel`,
`cap.segment`, the transform lists of `cap.crypto`, `link.direct.exclude`,
`link.listen`, `link.discover`, `link.mtu` and most of `cap.table`. A node
joining or leaving the mesh then starts or stops the dialers toward that node.
On success, sessions follow the
[trust revocation](#sessions-the-trust-document-no-longer-admits) and
[`cap.crypto`](#capcrypto) rules. A changed border whose
[readback fails or times out](#prepublication-failures) closes the client and
drops all sessions. The document can change when a node joins.

## Asking for a reload

The `ranet3 reload` command asks for the same reload over the
[control socket](control-socket.md#acting-on-a-running-node). Both ask the
daemon to read the file it started with. See
[restarts and the network](service.md#restarts-and-the-network) for how the two
requests differ during startup.

If the reload returns an error to the `SIGHUP` handler, the daemon logs
`reload failed` at `warn` with the reason in `err`. This includes a refusal for
lack of time to start, a refusal because another reload is outstanding and a
refusal returned with the reload already `restoring`. A reload that went in, but
left behind the [saved exit choice](routing.md#choosing-the-exit) it was to
remove, logs `reload applied with an error` instead. If the wait for the
proposed table expires and leaves the [reload pending](#a-pending-reload), the
handler gets no error. A pending reload skips that warning even if the reload
later fails.

Once the daemon has begun to stop, a new `SIGHUP` applies nothing and at most
logs a refusal. The daemon refuses a new `ranet3 reload` too. On NixOS,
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

| Key                                                            | Reload                                   | Notes                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| -------------------------------------------------------------- | ---------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `node`                                                         | refused                                  |                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `auth.keys`                                                    | refused when the key material changes    | New paths or a new order naming the same keys apply.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `auth.trust`                                                   | applied                                  | The path and signed candidate, selected against the stored snapshot as [trust](trust.md#signed-documents-and-running-nodes) describes.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `auth.authority`, `auth.revoked`                               | applied                                  | Eligible signers and compromised keys for the signed snapshot. The ordered loader checks authority and compromise changes against the held and offered snapshots. An empty authority list refuses at step 1. A refused reload can retain a step-9 compromise change.                                                                                                                                                                                                                                                                                                                                                                                                               |
| `auth.floor`                                                   | applied                                  | The least family of the signer of the snapshot served. A reload raising it applies only in the same load as an offered snapshot that meets it, and otherwise fails whole, keeping the old floor, store and serving snapshot. A reload lowering it applies.                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `auth.aliases.remote`, `auth.aliases.local`                    | applied                                  | To the handshakes after the reload, without changing an existing session's peer. A changed border whose [readback fails or times out](#prepublication-failures) closes the client. An empty table and none are the same.                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `link.port`                                                    | refused                                  |                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `link.endpoints`                                               | refused                                  | Compared as a set, so a new order is no change.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `link.listen`                                                  | applied                                  |                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `link.discover`                                                | applied                                  | On starts [LAN discovery](discovery.md) on eligible links. Off closes the discovery socket and drops its entries and cache. No session is moved or opened.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `link.tun`                                                     | refused                                  | Compared as written. Writing the default name where the file left it out is a change.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `link.mtu`                                                     | applied                                  | An omitted `mtu` and `1400` are the same.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `link.direct.exclude`                                          | applied                                  | An attempt or a direct session on an interface that the new list matches ends, as [interfaces left out](routing.md#interfaces-left-out) describes. Compared in any order, and an empty list and none are the same.                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `dial.all`, `dial.to`                                          | applied                                  |                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `cap.route.announce`                                           | applied                                  | Refused when it moves a mesh address of a family `cap.egress` translates, and off Linux when it announces a prefix that [counts as a default](routing.md#routes-that-count-as-a-default). A prefix it drops is retracted and held, as [routing](routing.md#retracted-routes) describes. On Linux a default it starts announcing makes the node an [exit](exit-nodes.md#an-exits-own-traffic) from the reconciler's next pass.                                                                                                                                                                                                                                                      |
| `cap.transit`, written or removed                              | refused                                  |                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `cap.babel` and every key under it                             | applied                                  |                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `cap.table`, written or removed                                | refused                                  |                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `cap.table.id`, `cap.table.proto`                              | refused when its effective value changes |                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `cap.table.reconcile`, `cap.table.grace`                       | applied                                  |                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `cap.table.addresses`, `cap.table.localize`                    | applied                                  | Refused when it moves a mesh address of a family `cap.egress` translates.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `cap.segment` and every key under it                           | applied                                  | Refused when it adds the first egress segment or removes the last.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `cap.crypto.ike`, `cap.crypto.esp` and every key under them    | applied                                  | To each exchange after it. An SA holding a transform they leave out is rekeyed or replaced, as [`cap.crypto`](#capcrypto) says. A required `pq.kex` policy admits only the listed hybrids, and a required `pq.sig` policy only sessions whose AUTH payloads are of listed ML-DSA sets.                                                                                                                                                                                                                                                                                                                                                                                             |
| `cap.crypto.replay`, `cap.crypto.rekey` and every key under it | refused when its effective value changes |                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `cap.egress`, written, removed, or any key under it            | refused when its effective value changes | A new order of `advertise` or `translate`, a class of `auto` from `0.0.0.0/0` or `::/0`, and `share` or `sweep` written as its default are no change.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `overlay`, written or removed                                  | refused                                  |                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `overlay`, changed                                             | applied                                  | [The filter](antispoof.md#reloads) takes it in place, and the forwarding decision answers by the new overlay at once, every route judged again for whether it counts as a default. With `cap.table`, the reconciler's pass moves its rules at 5110 and its holds of the overlay, and the filter takes [up to 2 requests around the table's hand-over](#an-overlay-that-moves-under-captable). A new order is no change.                                                                                                                                                                                                                                                            |
| `cap.antispoof` and every key under it                         | applied                                  | [The antispoof filter](antispoof.md#reloads) takes it in place.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `cap.exit`, written, removed, or `forward`                     | applied                                  | The reconciler's next pass adds or removes [exit mode's](routing.md#exit-mode-on-linux) rules, or on macOS moves the routes into [the zero-free cover](routing.md#the-zero-free-cover-on-macos) and back, with no restart. A reload that removes the block ends a [saved choice](routing.md#choosing-the-exit). If that fails, the reload stays applied, answers with the error and records it, and the next reload or start without the block tries again. Refused on an exit but for its own connections, off Linux and macOS, on macOS for `forward` and `inbound`, and where `forward` names the tun or a default's link. A new order of `forward` is no change.               |
| `cap.exit.fallback`, `cap.exit.inbound`, `cap.exit.lan`        | applied                                  | The reconciler's next pass writes or deletes [the kill switch's](routing.md#the-kill-switch-on-linux) rules and chains, or on macOS [its rejects](routing.md#the-kill-switch-on-macos), or on Linux rewrites the switch's sets, in one pass. A reload to `"uplink"` or without `cap.exit` withdraws the switch, and so does one without `default` and `fallback` where no choice is saved. A new order or spelling of `inbound` that lists the same ports, or a new order of `lan`, is no change. Refused on macOS for `inbound`. On Linux a reload that begins to ask for the switch is refused where [this daemon cannot manage it](routing.md#the-kill-switchs-owner-on-linux). |
| `cap.exit.default`, `cap.exit.paths`                           | applied                                  | The node [chooses its exit](routing.md#choosing-the-exit) again and hands the reconciler the table where the choice or its path changed. The next running pass installs or withdraws the exit's routes, rules and kill switch, and [the tun follows](#capsegment-and-linkmtu). A path that is not chosen can change with nothing to apply. Nothing restarts. Refused without `default` where `fallback = "none"` is written, which keeps the exit in force and its kill switch. On Linux a reload that begins to ask for the switch is refused where [this daemon cannot manage it](routing.md#the-kill-switchs-owner-on-linux).                                                   |

On macOS a reload that asks for the kill switch where the table in force does
not [can wait for it](routing.md#the-kill-switch-on-macos). Until then the
reconciler keeps the table it has, and what the rows above leave to its next
pass waits as well.

See [sourced routing](routing.md#sourced-routing-on-linux) for initial admission
and removal of `cap.table.sourced`. When both old and new keys exist, a
different normalized sourced ID refuses the reload with
`config: cap.table.sourced id changed, restart to apply`. An omitted ID and an
equal explicit derived ID compare equal.

After confirmed key removal, a refused return to the previous table can leave
the old configuration without sourced rules or filter. See
[restoration](routing.md#sourced-routing-on-linux).

The answer names each failed delete of a peer rule and each failed write of a
pair's [guard](design/limits.md#kernel-routes), including those of a pair that a
later write guarded. Where the old table `could not be restored`, no peer pair
is admitted unless the last write of its guard failed and a rule still admits
it: its peer rule, or another program's lookalike, which the daemon never
deletes. The sourced state's error names those failures only there, and keeps
the error of an earlier such reload until a pass succeeds. Where that reload
moved `overlay` as well, the antispoof filter stays on both overlays, as
[an overlay that moves under `cap.table`](#an-overlay-that-moves-under-captable)
describes.

The [sourced mirror budget](design/limits.md#kernel-routes) is reserved from
configuration alone. An over-budget load or reload fails with
`cap.table.sourced mirror expansion` before kernel changes. A reload refused for
that reason keeps the previous configuration and running delivery, with no
partial table.

### A pending reload

The daemon serializes reloads. The reconciler can queue a table behind one it is
still judging. See [`cap.table`](#captable) for the changes that make a reload
offer a table to the reconciler.

The reconciler can refuse the offer at once. It looks for `cap.table.sourced` in
the offered table, the table in force and any table it is still judging. If any
of them has the key, the reconciler refuses the offer until its first pass or
withdrawal has ended. It owes an answer for each such offer it accepts,
including removal of the key. If none has the key, acceptance queues the change
for a later pass and the reload continues without waiting for an answer.

Acceptance does not mean the reload has applied. If the reconciler owes an
answer but neither the queued table nor the table in force has the key when it
takes the offer, success confirms only that the reconciler adopted the table. In
that case it answers without waiting for a pass or promising installation. See
[sourced routing](routing.md#sourced-routing-on-linux) for the checks on a
queued table. Shutdown can still prevent judgment.

A reload, an `up` from down and an `enable reconciler` that starts a disabled
reconciler each have 10 seconds for pass waits from the time of the request. The
reload's wait for the proposed table and any wait to put the previous table back
share that budget. Time waiting for the node lock counts. The budget cannot
interrupt that wait, bound the whole command or guarantee a reply. A reload that
finds the reconciler deleting the kill switch waits for that within the same 10
seconds, and is refused and recorded with nothing started if they end first. On
a node with `cap.exit` a `down`, a `disable reconciler` or the daemon's stop
ends that wait too, and refuses the reload with
`config: the reload of <path> was not started: a down, a disable of the reconciler or the daemon's stop came first`.
A node without `cap.exit` can wait there too, such as during the first pass
after a start, and only a stop of the daemon that begins during that wait
refuses the reload, with `control: this node is stopping, so it cannot reload`.
The pass wait's timeout error reads
`the wait of 10 seconds for the reconciler's pass expired`.

A `down` or `disable reconciler`, even a repeat, can cut a pass wait short
without gaining priority for the lock. The daemon's stop can also cut it short.
Ending the wait alone leaves the table with the reconciler. On either wait a
reload takes an answer that is there as the wait ends.

On a running node a socket reload needs a configured path, and `up` and `down`
need a state directory. The node makes the following checks under the lock.

- For `reload` and `SIGHUP` it checks for shutdown, then for a reload still
  `pending` or `restoring`, then for time left. The last check records the
  refusal as a `daemon.reload`, and the first 2 record none.
- For `up` it checks for shutdown first. If the node is already up, the command
  then succeeds. A node that is down checks for an outstanding reload and then
  for time left, even if the reconciler is disabled.
- For `enable` it checks that the subsystem is configured, then refuses if the
  node is down, even for an enabled subsystem. On a node that is up, only a
  request to start a disabled reconciler checks for shutdown, then for an
  outstanding reload and then for time left. Other subsystems skip these checks.
  An already enabled subsystem reports success.

If no time remains at the check, the node says earlier commands held it too long
and starts nothing, even without a sourced key. A reload refused at any of these
checks reads no file and leaves nothing new pending. One that passes can still
offer a table after the budget expires.

A reload becomes pending if its wait for the proposed table ends before the
daemon takes the answer. By then the daemon has handed the reconciler its
`cap.table` and run the ordered trust load. That load may already have changed
the compromise list or written the snapshot the reload offers to the trust
store, as [trust order](trust.md#order-and-refusals) gives.

When the wait for the only table or the first of 2 ends, the serving
configuration and membership, the steering and the rules of the
[antispoof filter](antispoof.md#reloads) have yet to change. Where the reload
moves `overlay`, the filter already holds its none sets inside both overlays, as
[an overlay that moves under `cap.table`](#an-overlay-that-moves-under-captable)
describes. The reconciler can already be changing the host's routes and rules.

A reload that removes `cap.exit` or no longer asks for the kill switch hands the
reconciler 2 tables. The first holds the rest of the new file with the exit and
the kill switch in force before it. The filter's request behind it and the tun's
new MTU and steering follow, as far as they
[need not wait for the new exit](#capsegment-and-linkmtu). The second table,
which has the new exit and releases the switch, goes last. The reload waits for
each answer the reconciler owes it inside the same 10 seconds and can become
pending on either table. A reload pending on its second table still serves the
old configuration and membership. The filter already runs the new file's rules,
inside the new overlay alone, and the tun already has that MTU and steering.
Once the reconciler confirms the second table, nothing can refuse the reload any
more. If it refuses that table, the daemon takes the
[way back](#prepublication-failures) it takes after a refused tun MTU.

The daemon logs
`reload of <path> is pending after its wait for the reconciler ended` at `info`.
It records the pending reload, releases the lock and takes it again to finish.
It needs no further command and can still apply the file if the reply is lost.

| The reconciler                          | The reload                                                                                                                                                                                     |
| --------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| confirms the table                      | The remaining steps run, from the antispoof filter on. Where none fails the reload is applied. A later step can still refuse it, as [prepublication failures](#prepublication-failures) gives. |
| refuses the table                       | The reload is refused with the reason the reconciler gave. A failed pass can leave [restoration](routing.md#sourced-routing-on-linux) unfinished.                                              |
| gives no judgment before the node stops | The reload is refused as unjudged and the remaining steps do not run.                                                                                                                          |

At shutdown, if the daemon still awaits the answer for a pending proposal, the
node tries to leave the proposed table. If it cannot leave, the daemon waits for
the answer, which can still be a refusal. If confirmation wins, even after
shutdown begins, the remaining steps run. See
[shutdown](service.md#the-nixos-unit) for what the daemon waits for.

The reconciler cannot confirm a table the node has left. If the node leaves
before the reconciler takes the table, the reconciler skips it. A pass already
under way can finish, but the reconciler then tries to restore the previous
policy as after a failed pass. The daemon takes any answer ready when it checks
after leaving. Otherwise it ends the reload without one.

A refusal already received keeps its reason. If the table goes unjudged, the
refusal explains that the node stopped before judgment. That explanation stands
alone if the daemon gets no answer or just a plain stop or withdrawal notice.
The refusal preserves any extra context or error received with the notice,
including a failure to restore the previous policy.

If a step fails after confirmation but before publication, the daemon keeps the
previous configuration selected. It asks for the previous table back unless the
filter took its request behind the new table and the readback failed, or a
filter request ahead of the previous table fails, as
[prepublication failures](#prepublication-failures) gives. The reconciler can
refuse the previous table too. If the daemon ends this wait without taking the
answer and records `restoring`, the reload is already refused. The refusal
includes
`config: the daemon has not recorded a result for restoring the previous cap.table`.
The daemon keeps the original refusal even if restoration succeeds and adds any
error it gets putting the table, filter or tun MTU back.

At shutdown the request to put the previous table back stays with the
reconciler. The daemon can end the reload without a restoration result. In that
case the refusal also says the node stopped before the reconciler judged the
previous table.

On Linux a successful final withdrawal leaves
[the down set](routing.md#the-overlay-while-a-node-is-down) of the `overlay` the
reconciler holds. An explicit disable leaves none. A confirmed change gives the
new `overlay` even where a later step failed, until the reconciler takes the old
table back. A pass already putting it back can still succeed, which gives the
old `overlay`. If it fails, or the reconciler stops before judging the old
table, the new `overlay` stands. Where the node left the reload's own table, the
`overlay` of the file the node serves stands, even if the reconciler had yet to
take that file's table. Where a reload refused since that file was applied left
[its confirmed table](#an-overlay-that-moves-under-captable) with the
reconciler, that table's `overlay` stands instead. Nothing pending survives a
restart. The next start reads the file as it is then.

When a reload that outlasted either wait ends, the daemon logs
`reload of <path> that outlasted its wait for the reconciler is applied` at
`info` or `reload that outlasted its wait for the reconciler is refused` at
`warn` with `path` and `err`. Where the reload went in and left behind the
[saved exit choice](routing.md#choosing-the-exit) it was to remove, the line is
`reload that outlasted its wait for the reconciler is applied with an error`, at
`warn` with the same two. See
[the control socket](control-socket.md#acting-on-a-running-node) for the reply,
the `Reload` row of `ranet3 status` and the JSON. See also [events](#events).

The check for an outstanding reload refuses the request, including another
`ranet3 reload`, in both `pending` and `restoring`. The error names the file,
the UTC request time and the blocked action and directs you to
`ranet3 status --long`. For `pending` it says the daemon still has to record the
reconciler's decision on the proposed table. For `restoring` it says the reload
was refused and the daemon still has to record the decision on the previous
table.

For `up` and `enable`, only a start of the reconciler with `cap.table.sourced`
in force waits for a pass. The reconciler refuses such a start until its first
pass or withdrawal has ended. If the wait expires or is cut short, the command
can fail before submitting the start or try to withdraw a submitted start. If
shutdown wins before the loop takes the start or between taking it and starting
the pass, the command reports that the reconciler is stopping.

A start withdrawn before the loop takes it gets no pass of its own. The loop
enables the reconciler provisionally when it takes the start. Withdrawal can
still win until the loop claims the result, even after the pass returns. Once
the loop claims the result, cancellation cannot change it, even if the pass
failed.

A failed pass or a withdrawn start fails the command. For `enable reconciler`
the daemon still lists the reconciler as disabled. Once the start commits,
`enable reconciler` succeeds.

On a down node, `up` checks the down flag and restores it if missing. Only then
does the daemon provisionally clear the down state. Earlier refusals leave the
node down without asking the reconciler to stop. If admission fails, the daemon
begins to stop during the start, or it cannot remove the flag, `up` fails. The
daemon marks the node down again with the original timestamp and asks the
reconciler, if configured, to stop. This holds even if the start itself
succeeded. See
[Taking a node off the mesh](control-socket.md#taking-a-node-off-the-mesh).

After either command fails, an unfinished pass can still write to the kernel.
Unless a stop intervenes, the reconciler can stay provisionally enabled after
the start is withdrawn until the loop handles the result. The last stop decides
whether to keep the down set and standing protection. Route withdrawal can
outlast the command. Cleanup can still be due at the next start.

A stalled pass can leave a reload `pending` or `restoring` until shutdown.
Neither state bars `down` or `disable reconciler`. Both commands must take the
lock. See [`down`](control-socket.md#taking-a-node-off-the-mesh) and
[`disable reconciler`](control-socket.md#acting-on-a-running-node) for what each
command waits for and what can delay withdrawal.

### LAN discovery

The discovery consumer reads the newly selected configuration, signed snapshot
and index as one serving view. A reload or trust change that leaves discovery
closed records its reason and is not refused. See
[LAN discovery's closed states](discovery.md#visibility-and-shared-keys) for the
reasons and retry conditions.

## Sessions the trust document no longer admits

A reload tries to send a Delete as it closes each session whose authenticated
peer the selected trust document no longer names or whose node entry now holds a
different key from the one that verified the session. A keyless node is not an
eligible peer. These sessions close in parallel. The reload waits for their
Deletes only for the grace [IKE limits](design/limits.md#ike) gives. A Delete
still waiting behind an earlier request then never goes. A session whose close
was under way as the reload began, such as one a newer session replaced, is
judged as well. One the reload refuses ends at once, whatever is left of that
wait. The reload waits for each session it refused to hand on the last packet it
received. These waits can come after a [pending answer](#a-pending-reload).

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

A session this node dialed also ends when its dialer does. Removing the peer
from `dial.to` stops that dialer. The node tries to send a Delete within the
wait for [a reload's close](design/limits.md#ike). The reload waits for every
dialer it stops. If a confirmed [pending reload](#a-pending-reload) resumes
during shutdown, it starts and stops no dialer. It still closes sessions it no
longer admits and cuts short any wait beyond the Delete grace. The daemon stops
the remaining dialers at shutdown and waits for them together. A session the
peer opened against this node is not closed just because `dial.to` stops, since
nothing was dialing it. It still follows
[trust revocation](#sessions-the-trust-document-no-longer-admits) and
[`cap.crypto`](#capcrypto), and closes if the reload turns `link.listen` off or
a changed border's [readback fails or times out](#prepublication-failures).

A dialer stopped with `IKE_AUTH` outstanding waits up to 2 seconds for the
answer. If it arrives, the dialer tries to send a Delete for the session the
peer opened. Otherwise it sends nothing more and the peer's session ends once
its liveness check goes unanswered.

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

A reload hands the reconciler `cap.table` when the normalized block changes or
the addresses it assigns change. The latter include both `addresses` and what
`localize` takes from `cap.route`. With `cap.table` present, the reload also
hands it over for a change to `overlay`, the effective `cap.exit` or the chosen
path or its outer source. It compares the old and new configurations under the
new overlay and hands the block over if only one makes this node an
[exit](exit-nodes.md#an-exits-own-traffic).

With `cap.table.sourced` in the new block, the reload also compares the
normalized table prepared for the reconciler and the prefixes `cap.route`
announces, the latter in any order. A difference in either counts, even with
`localize` off and no change of exit. Where a running pass judges the change, it
must read back the sourced protection for an announced source before the reload
can apply. See [a pending reload](#a-pending-reload) for when the daemon waits
for the answer.

The reconciler checks the block as it would at startup and wakes for a pass on
acceptance. Once it takes the block, the periodic pass runs every `reconcile`
and an announced default outlives the last live session by `grace`. With the new
overlay the reconciler judges again which routes
[count as a default](routing.md#routes-that-count-as-a-default).

On Linux, announcing a default makes the node an exit from the next pass, which
withholds every route that counts as a default, including a learned one already
installed. Once it stops making the node an exit, that pass can install them
again while a session is live. Every other platform refuses a reload announcing
a default, as [the configuration reference](configuration-reference.md#caproute)
gives.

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
and waits until it starts again to install the running policy. A running exit
takes a new overlay or a renumbered tun without dropping a session or
withdrawing the mesh table from the rest of the fleet. [Routing](routing.md)
describes the reconciler.

A change to `cap.table.id` or `cap.table.proto` is refused by name, and so is
writing the block where there was none or taking it out. The reconciler reads
and writes its routes and rules in the table and under the protocol it started
with, so a restart applies them.

### An overlay that moves under `cap.table`

On a node with `cap.table` that runs the [antispoof filter](antispoof.md), the
filter's [none sets](antispoof.md#the-entry-chain) and the reconciler's routes
each read the overlay. A reload that moves `overlay` there moves the two in 3
steps:

1. The filter takes both overlays. For `none4`, `none6` and the routes its route
   source holds back, an address then counts as inside the overlay only where
   the old overlay and the new one both hold it. Every rule and every other set
   stay the old overlay's. The reload waits for the pass that reads this back.
2. The reconciler takes the new table with the new overlay. Where it owes the
   table an answer, the reload waits for it inside the
   [budget for pass waits](#a-pending-reload).
3. The filter takes the new overlay alone, and the reload waits for that
   readback.

An address the reload takes out of the overlay is outside it for the sets before
the reconciler is handed the new overlay. An address the reload brings in stays
outside it for them until step 3. Where the reconciler owes the table an answer,
step 3 follows its confirmation, so it no longer routes by the old overlay then.
Where it owes none, step 3 follows the hand-over alone, and the reconciler still
routes by the old overlay until it adopts the table, as
[the limits](design/limits.md#the-antispoof-filter) give. A reload that leaves
the overlay as it was asks the filter at most once on its way forward, after the
table, and one that moves no table asks the reconciler nothing. These are the
steps where no earlier reload left the reconciler's table apart from the file
the node serves. Where one did, the end of this section gives what changes, also
for a filter that holds its own overlay alone.

A reload left [pending](#a-pending-reload) on the table of step 2 stops between
steps 2 and 3, and one left pending on a second table stops behind step 3, with
the filter on the new overlay alone. Between the 2 steps the filter stays on
both overlays until the daemon has the reconciler's answer, and `ranet3 status`
shows the `Reload` row reading `pending` and the note below together. Step 3
runs once the reconciler confirms the table. Another reload, an `up`, a `down`
and a start or stop of the reconciler in between ask the filter nothing.

A table the reconciler refuses puts the filter back as the reload found it, and
the reload is refused with `stage=retable`. The filter stays on both overlays
instead in 3 cases, since the kernel may then hold routes of either table:

- the answer says the old table `could not be restored`
- the node stops before the reconciler has judged the table of step 2, also
  within the reload's own wait
- a later step fails and the way back does not end with the previous table in
  place: the reconciler refuses it, says it `could not be restored`, or has not
  answered when the daemon ends its wait, which the `Reload` row shows as
  `restoring`, or as `refused` at once where the daemon's stop has already ended
  a pending reload's wait

In the last case, if the filter runs the new file's rules, the daemon asks it
once more for the old file's rules with both overlays held. The node still
serves the old file. A refusal inside the wait and one after it leave the filter
in the same state. The filter stays there once the reconciler has put the
previous table back late too, since the daemon asks the filter nothing at that
answer.

From the first or the last case on, the daemon counts the reconciler's table as
apart from the file the node serves. A way back that fails at the table or at
the filter, or whose table goes unanswered, counts the same where the overlay
did not move, with no second overlay for the filter to hold, and so does a
filter that refuses to go back behind a table the reconciler refused. So does a
way back that ends because the filter refused a request ahead of the old table:
the reconciler then keeps the reload's table, and the filter stays as the reload
left it. A way back that fails at the tun MTU alone does not count, as
[prepublication failures](#prepublication-failures) gives. The node keeps
serving. The state ends once the reconciler has confirmed a later reload's
table, or within that reload's wait the previous table it hands back, and the
filter's request behind that table, where it needs one, has read back. A request
that does not read back [stops the node](#prepublication-failures) with the
state as it was. The `Reload` row shows the state in each of these, and the 4
places below it show it where the filter holds a second overlay:

- the `Reload` row of `ranet3 status` reads `refused`, with the refusal in its
  note, and stays until the state ends or a later reload records a state of its
  own
- the output of `ranet3 status` includes the note
  `Antispoof: the filter was last asked to hold its none sets inside 2 overlays`,
  with the count of those overlays, the filter's own among them
- the status's `antispoof` object lists each of them but the filter's own under
  `toward`
- the output of `ranet3 debug rules` includes
  `none sets last asked to be held inside this overlay as well: <prefixes>` for
  each of them, and its JSON carries the same `toward`
- an `antispoof.toward` event records each change of them, as [events](#events)
  gives

The note, `toward` and the line of `ranet3 debug rules` show the requested
overlays, even while the host check is pending. `ready` says whether the last
check verified the filter's rules and sets. While a check is pending, it can
still be that of the request before. A reload goes on only once its own request
has read back. `ready` can change before the pass publishes its statistics. On
error, `ranet3 status` keeps the previous drop counters. The sets in
`ranet3 debug rules` show what the last completed pass requested. The command
reads the counters as it runs.

While the state lasts, every later reload hands the reconciler its table,
whatever the file changed, and the filter keeps every overlay it holds, its own
among them where it holds no other. It is asked nothing ahead of the table where
it already holds every overlay that request would name. It lets go of them only
behind a table the reconciler owed an answer and confirmed: the reload's own, or
the previous one where a step behind the table refuses the reload and the
reconciler confirms the return within the reload's wait. The row of the earlier
reload ends once the filter's request behind that table, where it needs one, has
read back. A reload whose previous table came back that way is refused all the
same, and leaves a row of its own only where the old tun MTU did not go back. A
return confirmed after the wait ends nothing. A reload left pending has put its
own states in place of the earlier row, and the row then keeps its end.

The reconciler owes an answer where the offered table, the table in force or one
it is still judging carries `cap.table.sourced`, as
[a pending reload](#a-pending-reload) gives. This goes for the old file put
back, for the refused file offered again, for a file that changes
`cap.antispoof` alone and for one that takes the key out. A reload to another
overlay adds it to the overlays held from step 1 on, so a filter that held its
own overlay alone then holds 2. It stays among them where the reload is applied
on a table the reconciler owes no answer, and where its way back fails or is
owed no answer. A table the reconciler refuses, with the one before in place
again, puts the filter back as the reload found it. A reload that hands over no
table leaves the row and the filter as they are: one whose file does not load,
one the checks or the trust document refuse, and one refused at the
[initial checks](#a-pending-reload). A reload whose table the reconciler owes no
answer moves the table and releases nothing, as
[the limits](design/limits.md#the-antispoof-filter) give, and a restart ends the
state.

#### How long it takes

Each request to the filter waits up to 5 seconds for its readback. That wait is
no part of the [budget for pass waits](#a-pending-reload), which ends 10 seconds
after the request whatever the filter took. The table adds up those 2 kinds of
wait alone, the filter's and the passes', from the request on.

| The reload                                                                                  | waits for the filter and the passes |
| ------------------------------------------------------------------------------------------- | ----------------------------------- |
| got the node at once                                                                        | up to about 15 seconds              |
| got the node at once, and the device refuses the tun MTU or the reconciler the second table | up to about 25 seconds              |
| waited for the node                                                                         | up to about 20 seconds              |
| waited for the node, and the device refuses the tun MTU or the reconciler the second table  | up to about 30 seconds              |

A reload that got the node at once makes its first request and waits for the
reconciler inside the same 10 seconds, and its last request follows, so it waits
no longer than a reload that leaves the overlay as it was. A refused tun MTU, or
a refused [second table](#a-pending-reload), adds the 2 requests of the way
back, whose wait for the previous table has what the budget left. A reload can
wait up to 10 seconds for the node and still start. Its requests to the filter
then begin where the budget is about to end.

These waits are not the whole reload. It also reads the files and the trust
store and writes the device. One that publishes then closes the
[sessions the trust document no longer admits](#sessions-the-trust-document-no-longer-admits),
waits for each dialer it stopped and stops a responder it no longer runs, all
while it holds the node. A changed exit does not wait for these. It goes into
the tun behind the reload's last request to the antispoof filter, so only a
changed filter can
[interrupt the host's traffic](routing.md#how-a-change-goes-in) for longer.
Until that request has read back, `ranet3 status` and `ranet3 exit list` name
the exit from before the reload as the one asked for. Where `cap.table.sourced`
has the reconciler [owe the reload an answer](#a-pending-reload), they do so
until it has answered as well, which the reload waits for up to 10 seconds.

The daemon bounds a socket request at 30 seconds, as
[the control socket's limits](control-socket.md#limits) give. The last row
reaches that bound with the waits alone, and any row can pass it with the work
above, so the reply to a reload can be lost. The `daemon.reload` event tells how
it ended, and so does the `Reload` row where the way back failed.

A `down`, a `disable reconciler` and the daemon's stop end the reload's wait for
the reconciler and still wait for its requests to the filter, up to about 10
seconds of them, and about 20 where the device refuses the tun MTU or the
reconciler the second table, and for the work above. Where they end the wait for
the reload's own table, the reload is left `pending` behind its first request.
Where they end the wait for the previous table on the way back, the reload has
failed already: the filter is still asked for the old file's rules where it runs
the new one's, the reload is refused, and its row reads `restoring` until the
daemon has recorded the reconciler's answer or has stopped waiting for it. The
way back of a pending reload whose wait the stop has already ended skips
`restoring`, as [prepublication failures](#prepublication-failures) gives.

An `up`, an `enable reconciler` and the next reload end nothing and wait for the
node. A reload, an `up` from down and a start of a disabled reconciler each
count 10 seconds from their own request, as
[a pending reload](#a-pending-reload) gives. One that gets the node later than
that is refused for lack of time and has to be asked again. A reload brings that
about where it holds the node for longer, which the waits alone allow for about
15 seconds, or 25 where the device refuses the tun MTU or the reconciler the
second table. On a node that is up, `up` answers that it is whenever it gets the
node. A reload, an `up` from down or a start of a disabled reconciler that gets
the node while an earlier reload is still `pending` or `restoring` is refused.
One sent while the daemon finishes a confirmed reload, whose row can still read
`pending`, waits for the node and can then start.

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
less the header the longest steer list puts in front of a packet. The tun keeps
its MTU where that difference stays the same. Where the reload itself moves the
tun's MTU, a table whose longest list is longer than the one in force goes in
after the tun moves. Any other table goes in before the tun moves. Either way,
the tun's MTU plus the steering header in force stays within the larger of the
old and the new `link.mtu`. A steering stopped with `ranet3 disable steering`
stays stopped with the new table installed.

An entry [with `capture`](segment-routing.md#capturing-what-the-host-sends) that
a reload takes out, or leaves without `capture`, goes on steering until its
rules are out and the tun has sent what was queued for it, and the reload does
not wait for that. The tun has the MTU of the new table by then. A packet of
that entry that no longer fits the old path is cut or answered as too big, as
[path MTU](path-mtu.md#where-answers-come-from) gives.

The families the translator translates are fixed at startup, and a node with an
egress segment translates both, whatever it advertises. A reload adding the
first egress segment is refused with
`config: cap.segment adds the first egress segment, restart to apply`, and one
removing the last with
`config: cap.segment removes the last egress segment, restart to apply`. A
reload moving an egress segment to another SID, adding a second or editing an
`allow` list applies, and the originated `/128` follows the SIDs. A reordered
`allow` list is no change.

Changing `link.mtu` alone moves the tun the same way. A read off the tun takes a
packet of up to 65535 bytes whatever `link.mtu` the node started with, so the
tun moves to any MTU its kernel takes where the platform supports changing it in
place. Otherwise the change is refused. A running session whose budget is past a
lower `link.mtu` drops to it at once, and one whose search has settled searches
up toward a higher one, probing each size before its budget moves there. A
session made after the reload searches within the new `link.mtu` from its start,
and one under the floor stays there. [Path MTU](path-mtu.md) describes the
search.

With `cap.exit` in the old file or the new one, a running reconciler applies the
table a reload hands it before the tun follows. Until a pass has applied that
table and read back the kill switch it asks for, the tun takes no new exit path
and its MTU does not grow, for a later change of `link.mtu` alone as well. A
reload that changes the exit
[interrupts the host's traffic](routing.md#how-a-change-goes-in) until then, and
longer where [the antispoof filter](#how-long-it-takes) changes too. Then the
requested exit goes in first and the larger MTU after it, and the daemon records
an [`exit.published`](development/debug.md#events). On a node that is down, or
whose reconciler is disabled, both go in once the reconciler has taken the table
and holds nothing it wrote. If the device refuses the larger MTU, the requested
exit stays in force on the smaller one. The daemon asks the device again after
each later pass, stopped passes included, so at least once every
`cap.table.reconcile`, and refuses no later reload for it.

## `link.listen`

Turning `link.listen` on starts the responder only where the node is on the mesh
and no responder runs. Turning it off stops it answering as the reload takes
effect, before the reload waits for any session to close. The node closes each
session the responder answered, trying to send a Delete within the wait of
[a reload's close](design/limits.md#ike), and then wakes every dialer, so a peer
this node also dials comes back at once rather than after the reconnect delay.
The reload waits for every such close. Turning `link.listen` off does not itself
close the sessions this node dialed, nor a
[direct session](routing.md#direct-sessions) at either end. A changed border
whose [readback fails or times out](#prepublication-failures) closes the client
and drops all sessions. The daemon drops the handshakes it had queued for the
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

A reload that changes one of these lists ends each dial of a configured peer
that began under the old ones and has no session yet. Its `dial.failed` event
says so, and the dialer dials again at once under the new lists, or first waits
up to [2 seconds](design/limits.md#ike) for the answer to an `IKE_AUTH` it sent.
A reload that leaves the lists as they are ends no dial. A peer that refuses the
offer ends none either, since its `NO_PROPOSAL_CHOSEN` to an `IKE_SA_INIT` is
not authenticated: the dial sends the offer again up to 30 seconds after its
first send and ends 32 seconds after its last one. Where only the node that
reloaded first dials, its offer holds the new lists already, and the other node
takes it at the dialer's next send after its own reload, up to 42 seconds later
with the reconnect delay between 2 dials.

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
hybrid-only `kex` list closes each session holding an SA the new policy refuses.
Before the reload ends, it tries to send a Delete for each. The log line
`peer <path>: <reason>, closing the session` and an `ike.session.revoked` event
with `reason=reload` name each. The `daemon.reload` event lists
`cap.crypto.ike.pq.kex` among what it applied when the policy changes. A
handshake that ends after the sweep is checked again when its session is
installed. A dialer whose session closed dials again under the new policy after
[the reconnect delay](design/limits.md#ike). A rejected reload keeps the old
policy. A failed [border readback](#prepublication-failures) can still close the
sessions. A reload may also turn `required` back to `preferred` and keeps
sessions it still admits. See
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

See [debug events](development/debug.md#events) for when the daemon records a
`daemon.reload`, which changes it lists in `applied`, what it carries on a
refusal and the order of events for a [pending reload](#a-pending-reload).

The speaker records a `babel.config.applied` with the intervals, the cost and
the margin it took, and a `babel.neighbor.extra` for each neighbor whose amount
the reload changed. Turning `link.listen` on or off records a
`responder.changed` with `listen`, and its `closed` counts the answered sessions
it closed. A reload need not ask for a pass. Where a pass judges the new table
it comes before the change of responder. A stopped pass can still have work to
do. See [debug events](development/debug.md) for `kernel.pass`, including
`trigger=reload` and `trigger=enable`.

The antispoof filter records an `antispoof.toward` each time a request changes
the overlays it is asked to hold beside its own, with their count in `overlays`
and their prefixes in `toward`. The event is of the request as the filter takes
it, ahead of the pass that reads it back. Where no earlier reload left the
reconciler's table
[apart from the served file](#an-overlay-that-moves-under-captable), a reload
that moves the overlay under `cap.table` and is applied records one with
`overlays=1` before the table moves and one with `overlays=0` after it. A reload
left pending records the second once the reconciler confirms its table. One
whose table [could not be restored](#an-overlay-that-moves-under-captable)
records the first alone. A way back records its own requests the same way. One
that failed at the table with the overlay moved ends on an event whose
`overlays` is not 0, and one whose first request the filter refused records
none. Where an earlier reload did leave it apart, the counts start from what the
filter holds, and a request that names the same overlays records nothing. A
reload that then moves the overlay on a table the reconciler owes no answer ends
on a count that is not 0: from a filter on its own overlay alone it records
`overlays=1` twice, for the new overlay ahead of the table and for the old one
behind it.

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

A node `ranet3 down` took off the mesh can apply a reload and stays down. Its
dialers, responder, speaker and LAN discovery start at a successful `ranet3 up`
as the new file describes them. This includes the dialer of a peer the reload
added and LAN discovery the reload turned on with `link.discover`. A subsystem
somebody disabled stays disabled. The reconciler takes a changed `cap.table` as
a stopped one does.

See [A pending reload](#a-pending-reload) for when the node can go up or start a
disabled reconciler and what happens if the wait ends during a pass.

See [Taking a node off the mesh](control-socket.md#taking-a-node-off-the-mesh)
for the down flag, withdrawal and repeated `down` requests, and
[Acting on a running node](control-socket.md#acting-on-a-running-node) for
repeated `disable reconciler` requests.

After successful withdrawal the node uses its own default until `ranet3 up`. On
Linux with `cap.table`, traffic to `overlay` still meets the
[down set](routing.md#the-overlay-while-a-node-is-down) unless the reconciler is
explicitly disabled.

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

A reload that writes `cap.exit` again is refused while the
[saved choice](routing.md#choosing-the-exit) that ended with the block cannot be
removed, or its removal may not survive a crash. Each such reload tries the
removal first, and the refusal gives its error.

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
describes, and a reload of a Mac that forwards and takes or holds an exit logs
the warning and the `exit.forwarding` event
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
configuration. The later dialer, speaker, segment-table and responder
reconciliation does not run. The trust loader may still have updated its
in-memory compromise list or the store at step 9b. Retable, reborder and a write
of the tun MTU act before publication. A prepublication refusal does not
guarantee unchanged kernel policy or persistent state. A durable image can also
be left unapplied by a later prepublication failure.

One rule holds for every request a reload makes to the antispoof filter: on the
way forward, on the way back and in what is left of a
[pending reload](#a-pending-reload). If the filter accepts the request but its
host pass fails readback or exceeds 5 seconds, the filter keeps the requested
policy for retries. The client closes, so the mesh stops serving and refuses
packets, and the error reads `config: antispoof readback failed, node stopped`.
The rule covers both requests of
[an overlay that moves under `cap.table`](#an-overlay-that-moves-under-captable),
the border put back after a refused table, and each request of the way back
after a refused tun MTU or second table, the one that follows a table that
`could not be restored` among them. The last request of a way back that restores
the table can ask for the very border the filter held before the reload, and a
failed readback of it stops the node all the same, since the host proved none of
it. After such a request the daemon moves the table no further, so the table
stays where the filter's kept request expects it. The node is then stopping: a
further reload, an `up`, a `redial`, an `exit use`, an `exit clear` and a start
of a disabled reconciler are refused, one that waited behind this reload among
them, while `down` and `disable` still act.

The `daemon.reload` event carries the error in `err` and the step that failed in
`stage`, `retable`, `reborder` or `tun mtu`. The event at the end of `restoring`
has `retable back` there, as [debug events](development/debug.md#events) gives.
A request the filter refuses before it takes it does not close the client. Ahead
of the table it ends the reload with nothing handed to the reconciler. Behind
the table, the daemon asks for the previous table back and, once the reconciler
has taken it, has the filter follow under the old file's border. Overlays an
earlier reload left the filter on go only where the reconciler confirmed that
table. Where the reconciler does not take the table, the filter stays as its
last request left it, on both overlays under the old file's rules. A border the
reload leaves unchanged asks the filter nothing, unless an earlier reload left
the reconciler's table
[apart from the served file](#an-overlay-that-moves-under-captable).

Where the device refuses the new tun MTU, the daemon tries to put the prior MTU
back if it can read both the prior and the current MTU and they differ. It
restores the prior steering and takes the table and the border back by the steps
that brought them. A reload of the same file that reaches this step again
retries the write. Where the reconciler refuses the old table on that way back
or says it `could not be restored`, the error says the old policy could not be
restored. Where it has not answered when the wait ends, the return is
outstanding and has not failed: the error adds that the daemon has recorded no
result for restoring the previous `cap.table`, and the `Reload` row reads
`restoring` until the answer comes, then `refused`, with the reconciler's
refusal added where the answer is one. Where the daemon's stop has already ended
a pending reload's wait, nothing waits for that answer any longer: the error
adds that the node stopped before the reconciler had judged the previous table,
and the row goes from `pending` to `refused`. In each of the 3 the filter then
runs the old file's rules, which the node still serves, with both overlays held
where the overlay moved, as
[an overlay that moves under `cap.table`](#an-overlay-that-moves-under-captable)
gives. Where the way back asks the filter ahead of the old table and the filter
refuses that request before it takes it, the way back ends there, as a reload
does ahead of its table. The daemon does not ask for the previous table, the
reconciler keeps the reload's, the filter stays as the reload left it, and the
error says the old policy could not be restored. A node the way back stopped
starts again from the file on disk.

A reload that [changes the exit](routing.md#how-a-change-goes-in) has the tun
refuse a default before the reconciler gets the new table. If that reload is
refused, the tun goes back to what it did before. It does so at once where the
reconciler did not take the table or has put the previous one back, but for 3
cases: the previous exit asks for the kill switch, the node was under direct
egress or without `cap.exit` and the refused file asked for an exit, or an older
exit still [carried on](routing.md#how-a-change-goes-in) as the reload came.
There, and where the reconciler did neither, it does so after a pass that
applies the previous table again and reads its switch back, and under direct
egress or without `cap.exit` once the tun has let go of what the host sent for
the refused exit. Where the refused table `could not be restored`, that takes a
pass that finds nothing of it left. If the reconciler did not take the previous
table back, the tun refuses until a later reload or a command that changes the
exit has applied its own. A node that
[has no exit in the tun](routing.md#a-node-without-capexit) and was refused a
change between direct egress and a file without `cap.exit` keeps its traffic in
all of these.

A refused reload that keeps the exit leaves the tun as it is, also while the
return of the previous table is outstanding. Only one that had handed the
reconciler a table can change that. Where the table before it
`could not be restored`, or the way back after a later step of the reload fails,
the tun refuses a default from then on, under direct egress and without
`cap.exit` only
[where an exit can have led traffic into it](routing.md#a-node-without-capexit).
That ends as after a refused change of the exit: with a pass that applies the
previous table again and finds nothing of the refused one left, or with a later
reload or a command that changes the exit. Where the filter alone refuses to go
back behind a table the reconciler refused, the tun stays as it is. The previous
table is in force then, and the filter on both overlays still drops all that the
old file has it drop.

Where the reconciler refuses the [second table](#a-pending-reload) of a reload,
the stage is `retable`. The daemon first puts back the tun MTU and the steering
this reload changed, and then takes the table and the border back by the same
steps. An old MTU that does not read back fails the way back, and the error says
the old policy could not be restored. If the refusal itself says the table
before it `could not be restored`, the reconciler's table counts as
[apart from the served file](#an-overlay-that-moves-under-captable) until the
way back or a later reload ends that. A refusal that comes after the reload's
wait finds the budget spent, so the row mostly goes on as `restoring`.

A start sets the tun MTU as it opens the device. Where the device refuses it
there too, the start fails, and
[the service manager](service.md#restarts-and-the-network) decides whether to
try again.

A reload refused inside its waits whose way back failed stays in `ranet3 status`
as a `Reload` row reading `refused`, with the refusal in its note. The node then
serves a file that the kernel's table, the filter or the tun may not be of.
Where the reload handed the reconciler a table and its way back failed at the
table or at the filter, the row stays until a later reload ends that state or
records one of its own, as
[an overlay that moves under `cap.table`](#an-overlay-that-moves-under-captable)
gives. A reload whose table the reconciler refused keeps its row the same way
where the old table `could not be restored` or the filter did not go back. Where
the way back failed at the tun MTU alone, or the reload handed over no table,
the row stays until the reconciler has taken a later reload's table or a later
reload without one is applied, and past that too while an earlier reload's table
is still apart from the served file's.

If the daemon handed the reconciler a table, see
[restoration](routing.md#sourced-routing-on-linux) for when the daemon asks for
the prior table back and [A pending reload](#a-pending-reload) for what the
refusal includes if that return is still outstanding.

### Checks on the file

A reload loads the file as a startup does. A file that fails to parse or names
an unknown key is refused whole. The checks across blocks run again:

- the longest `cap.segment` steer list or path of `cap.exit.paths` must leave
  the tun at 1280 bytes or more
- `cap.exit` with `fallback = "none"` needs `default`, so a file that drops
  `default` for direct egress drops `fallback` too
- a `cap.segment` steer `to` must not count as a default, and a path of
  `cap.exit.paths` needs an IPv6 prefix in `overlay` and an outer source inside
  it, as [the configuration reference](configuration-reference.md#capexit) lists
  with its other refusals
- a `cap.segment` steer entry with `capture` must be one the kernel can lead
  into the tun, as
  [the configuration reference](configuration-reference.md#capsegmentsteer)
  lists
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
