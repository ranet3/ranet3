---
# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: CC-BY-4.0
title: "Running it as a service"
description: "Running RANet3 from the NixOS and nix-darwin modules."
created: 2026-09-22
updated: 2026-12-31
order: 40
---

The NixOS module runs the daemon from this flake's package, writes the config
file from `networking.ranet3.settings`, and gives the control socket a
`RuntimeDirectory` and a group:

```nix
{
  imports = [ inputs.ranet3.nixosModules.ranet3 ];

  networking.ranet3 = {
    enable = true;
    group = "ranet3";
    openFirewall = true;
    settings = {
      node = "example/gateway";
      auth = {
        keys = [ "/var/lib/ranet3/key.pem" ];
        trust = "/var/lib/ranet3/trust.cose";
        authority = [ "MCowBQYDK2VwAyEA7vRDY0q9Dah4orYnH+P9+VDDuev6ghmNsdhocuu9duc=" ];
      };
      link = {
        port = 13000;
        endpoints = [
          {
            serial = "0";
            family = "ip4";
          }
        ];
        listen = true;
      };
      dial.all = true;
    };
  };
}
```

An enabled [sourced policy](routing.md#sourced-routing-on-linux) that exceeds
its initial admission bounds refuses startup before kernel writes, so the unit
fails instead of starting with a partial policy. A newly up link has no
unconditional admission time bound.

`inputs` is the inputs of the host's own flake, as
[the host's flake](#the-hosts-flake) shows.

A node answers a configured dial only with `link.listen` on, so such a session
forms only where one end dials and the other listens. The example sets it, as
every node that other nodes dial does. A leaf, which has no address another node
could dial, may leave it off and dial out alone.

A node that other nodes dial takes their IKE and ESP on UDP `link.port`, which
`openFirewall` lets in through `networking.firewall`.

`settings` is written to the store and world readable there, so the private key
and signed distribution file are named by path, not included inline. A config
file that must stay out of the store is named by `configFile` instead.

Replace the sample public authority key with the key that signed the deployed
document. The private authority key stays outside the Nix store.

`systemctl reload ranet3` requests a reload without restarting the daemon. The
ordered [trust load](trust.md#order-and-refusals) can retain the held snapshot,
reject the whole reload or apply a new snapshot. On success, sessions follow the
[trust revocation](reloading.md#sessions-the-trust-document-no-longer-admits)
and [`cap.crypto`](reloading.md#capcrypto) rules. A changed border whose
[readback fails or times out](reloading.md#prepublication-failures) closes the
client and drops every session. An unchanged border does not close the client
for this reason. A refusal can still persist compromised-key facts before
publication. A restart drops every session.

When `extraArgs` moves the control socket with `--control`, `ranet3 reload` asks
the socket the last `--control` names, the one the daemon binds. `--control ""`
turns the socket off and leaves a reload nothing to ask. The module refuses that
at evaluation unless `systemd.services.ranet3.reloadTriggers` is empty.

## The host's flake

The example reads the module from `inputs`, the inputs of the host's own flake.
A host whose configuration is not a flake yet gets one in
`/etc/nixos/flake.nix`, beside its `configuration.nix`:

```nix
{
  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/nixos-unstable";
    ranet3.url = "github:ranet3/ranet3";
  };

  outputs =
    { nixpkgs, ... }@inputs:
    {
      nixosConfigurations.gateway = nixpkgs.lib.nixosSystem {
        specialArgs = { inherit inputs; };
        modules = [ ./configuration.nix ];
      };
    };
}
```

`specialArgs` hands `inputs` to every module, so `configuration.nix` names it
among its arguments, as in `{ config, pkgs, inputs, ... }:`, and holds the
example above. With flakes turned on, as
[enabling flakes](https://wiki.nixos.org/wiki/Flakes#NixOS) gives, the host
switches to the configuration its flake names `gateway` under
`nixosConfigurations`:

```sh
sudo nixos-rebuild switch --flake /etc/nixos#gateway
```

[Defining NixOS as a flake](https://wiki.nixos.org/wiki/NixOS_system_configuration#Defining_NixOS_as_a_flake)
describes such a host further. Whatever nixpkgs the host follows, the module
runs the `ranet3` package this flake builds unless `package` names another.

## Options

Both modules take the same options under `networking.ranet3`. Every option
applies on NixOS and on nix-darwin. The defaults of `group` and `logFile` differ
between the two, and so does what `openFirewall` opens.

| Option               | Type                                              | Default                                                | What it does                                                                                                                                  |
| -------------------- | ------------------------------------------------- | ------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------- |
| `enable`             | bool                                              | `false`                                                | Runs the daemon, as a systemd unit on NixOS and a launchd daemon on nix-darwin.                                                               |
| `package`            | package                                           | the `ranet3` package of this flake                     | The build the host runs. The module adds it to `environment.systemPackages`, which puts `ranet3` on every user's path.                        |
| `settings`           | TOML attribute set                                | `{ }`                                                  | The config file, in the schema of `examples/config.toml`. The module writes it to the store.                                                  |
| `settings.link.port` | port                                              | none, required with `settings`                         | The UDP port IKE and ESP share.                                                                                                               |
| `settings.auth.keys` | nonempty list of absolute paths outside the store | none, required with `settings`                         | The private keys. A store path fails evaluation.                                                                                              |
| `configFile`         | path                                              | the file written from `settings`                       | A config file to run in place of `settings`.                                                                                                  |
| `logLevel`           | `"debug"`, `"info"`, `"warn"` or `"error"`        | `"info"`                                               | The daemon's `--log-level`.                                                                                                                   |
| `extraArgs`          | list of strings                                   | `[ ]`                                                  | Further arguments to `ranet3 daemon`, such as `[ "--metrics" "127.0.0.1:9669" ]`.                                                             |
| `openFirewall`       | bool                                              | `false`                                                | NixOS opens `settings.link.port`, and UDP 49472 when `link.discover` is on. On nix-darwin, lets the binary through the application firewall.  |
| `group`              | string                                            | `"ranet3"` on NixOS, `"admin"` on nix-darwin           | The group that may use the control socket. NixOS creates it. nix-darwin creates none, and its default, `admin`, is a group macOS already has. |
| `logFile`            | absolute path outside the store, or `null`        | `null` on NixOS, `"/var/log/ranet3.log"` on nix-darwin | Where the daemon's output goes. `null` keeps it in the journal on NixOS and discards it on nix-darwin.                                        |

Members of `group` run every subcommand, as
[who may use it](control-socket.md#who-may-use-it) describes.

## The NixOS unit

| Setting                                        | Value                                                                                                                        |
| ---------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| `ExecStart`                                    | `ranet3 daemon --config /etc/ranet3/config.<extension> --log-level <logLevel> --state-dir /var/lib/ranet3`, then `extraArgs` |
| `ExecReload`                                   | `ranet3 reload`, with the last `--control` that `extraArgs` gives                                                            |
| `Restart`, `RestartSec`                        | `on-failure`, `5s`                                                                                                           |
| `TimeoutStopSec`                               | `30s`, the stop timeout, as `systemd.service(5)` describes                                                                   |
| `RuntimeDirectory`                             | `ranet3` at mode 0750, the control socket's directory                                                                        |
| `StateDirectory`                               | `ranet3` at mode 0700                                                                                                        |
| `Group`                                        | `group`                                                                                                                      |
| `AmbientCapabilities`, `CapabilityBoundingSet` | `CAP_NET_ADMIN`, and `CAP_NET_BIND_SERVICE` when `settings` renders the file and `link.port` is below 1024                   |
| `wantedBy`                                     | `multi-user.target`                                                                                                          |
| `wants`, `after`                               | `network-online.target`                                                                                                      |
| `reloadTriggers`                               | `configFile`                                                                                                                 |
| `stopIfChanged`                                | `false`                                                                                                                      |
| `StandardOutput`, `StandardError`              | `append:<logFile>`, when `logFile` is set                                                                                    |

The daemon watches for SIGTERM and SIGINT through startup and shutdown. The
first stop signal it reads asks for a clean shutdown. If it reads a second, it
logs an error and exits 1 without waiting for the shutdown to finish.

The running daemon marks the node as stopping before it asks the reconciler and
the exit to stop. From then on the node refuses a reload, an `up`, a `redial`,
an `exit use`, an `exit clear` or a start of a disabled reconciler when it gets
the lock. A node that stops itself after a failed
[antispoof readback](reloading.md#prepublication-failures) is marked before it
gives the lock back. Shutdown can interrupt a pass wait but still has to take
the lock. It can wait behind a `down` requested even after the signal.

As it stops, the daemon waits until it has recorded the final event and status
of a [pending reload](reloading.md#a-pending-reload), including one in
`restoring`. It then emits `daemon.stopping` and closes the event stream. The
daemon exits only after that, and nothing in the daemon limits this wait. The
reconciler withdraws without this wait. After an antispoof readback failure the
mesh client has closed itself, so the exit and the antispoof filter end without
this wait too. After a failed tun, as on a stop signal, the mesh closes only
behind this wait. A Linux exit withdraws its chains or leaves its stopped rules
once the mesh has closed, and the filter stops last. Where either failure
started the stop, the filter leaves [its chains](antispoof.md#where-it-runs) in
place. None of this is guaranteed if the daemon is forced to exit.

A confirmed reload that resumes during shutdown can still apply the file or
fail. It leaves the dialers to shutdown. If a pending reload ends without an
answer, the reconciler can still have work to undo. A later failure to restore
kernel policy can then reach the log alone.

After closing the event stream on a stop signal or a failed tun, the daemon
waits for the reconciler to return before asking the mesh to stop. A stalled
pass or final withdrawal can delay shutdown's own session closes indefinitely. A
reload can close sessions it no longer admits before then, and a `down` that
takes the node off the mesh closes them all.

The node closes live sessions in parallel and waits alongside them for closes
already under way. It tries to send a Delete for each live session. After an
antispoof readback failure it sends none, as
[closing SAs](design/protocol-deviations.md#closing-sas) gives. Shutdown can
interrupt the wait beyond the grace, including during `down` or when a confirmed
reload resumes. An earlier request can prevent the send. See
[IKE limits](design/limits.md#ike) for the timing.

As the loops stop, a dial canceled while its `IKE_AUTH` request is unanswered
can take up to 2 seconds more. The userspace exit waits up to 2 seconds for
handshakes under way, beside the rest.
[The antispoof filter](antispoof.md#where-it-runs) stops after the mesh, the
reconciler and the exit.

The modules set `TimeoutStopSec` and `ExitTimeOut` to 30 seconds. The module
check requires each to exceed the sum of the Delete grace, its extension and the
userspace exit's handshake wait. A reload under way can itself wait 5 seconds
for each request it makes to the antispoof filter, up to 2 on its way forward
and 2 more where the device refuses the tun MTU, as
[reloading](reloading.md#how-long-it-takes) counts them. A confirmed reload that
resumes during shutdown still makes the requests it has left.

None of these times bounds the whole shutdown. These waits can outlast the 30
seconds:

- The reconciler's pass under way and its last withdrawal, which nothing bounds.
- The recorded end of a pending reload, which can wait for that pass.
- On Linux the pass under way and the last withdrawal of the exit and of the
  antispoof filter, which wait up to 10 seconds for each answer of nftables.
- On macOS those of the antispoof filter, where each run of pfctl can take 10
  seconds, as [the pf anchor](antispoof.md#the-pf-anchor-on-macos) counts them.

A daemon killed partway through can leave routes behind. If the reconciler, the
exit or the filter returns an error, the daemon logs which failed and exits 1 if
it finishes shutting down.

The unit sets no `User`, so the daemon runs as root with only those
capabilities. A `configFile` set by hand gets no `CAP_NET_BIND_SERVICE`, so its
`link.port` has to be 1024 or above.

The module refuses 5 configurations at evaluation:

- `settings` that write `cap.exit.fallback = "none"` and no `cap.exit.default`,
  which the daemon [refuses as well](configuration-reference.md#capexit).
- `settings` that write on an exit another `cap.exit` than
  [the block an exit takes](exit-nodes.md#an-exits-own-connections-over-a-path),
  which the daemon [refuses as well](configuration-reference.md#capexit).
  [What a switch does](#what-a-switch-does) gives the exits that pass the module
  and not the daemon.
- `openFirewall` with a `configFile` set by hand, because the module reads the
  port from `settings`.
- A `configFile` that names `/etc/ranet3/config.<extension>`, the path the
  module links it to.
- `--control ""` in `extraArgs` while a change to the config file still reloads
  the unit.

## The journal

With `logFile` at `null`, the daemon's standard error is the journal, and
systemd hands it `JOURNAL_STREAM` naming that stream by its device and inode.
Where `JOURNAL_STREAM` names standard error, each line the daemon writes starts
with the
[sd-daemon](https://www.freedesktop.org/software/systemd/man/latest/sd-daemon.html)
prefix of its level's syslog priority, which journald stores as the entry's
priority:

| Level   | Prefix | Priority  |
| ------- | ------ | --------- |
| `error` | `<3>`  | `err`     |
| `warn`  | `<4>`  | `warning` |
| `info`  | `<6>`  | `info`    |
| `debug` | `<7>`  | `debug`   |

The error a command prints there starts with `<3>` too, such as the refusal of
the `ranet3 reload` that the unit's `ExecReload` runs.
[`journalctl -u ranet3 -p warning`](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html#-p)
reads the priorities. Elsewhere, a `logFile`, a terminal, the log file on macOS
or a `JOURNAL_STREAM` that names another file, the lines carry no prefix.

## The state directory

The unit's `StateDirectory` is `/var/lib/ranet3`, at mode 0700, and the module
passes it to the daemon with `--state-dir`. It holds the flag `ranet3 down`
writes, which keeps a node taken off the mesh off it through
`systemctl restart ranet3` and a reboot until `ranet3 up`, as
[taking a node off the mesh](control-socket.md#taking-a-node-off-the-mesh)
describes.

The directory also holds `trust.store`, the last persisted signed snapshot, its
recorded verifying signer and compromised authority record. On restart, an older
file at `auth.trust` replaces that snapshot only by recovery, which needs a
compromised stored signer with a nonzero recorded floor and a file that verifies
in the same mesh at or above the greater of that floor and the signer's
configured height. Unlike the Babel state, an unreadable trust store refuses a
start without replacing its bytes.
[Trust document and keys](trust.md#signed-documents-and-running-nodes) describes
the selection, and [trust order](trust.md#order-and-refusals) the refusals.

It holds `exit` where an [exit choice](routing.md#choosing-the-exit) is saved.

It also holds `babel.json`, which keeps the node's Babel router id through
restarts, crashes and reboots. A restarted node is then the speaker it was to
the rest of the mesh, and its routes carry a seqno past every one it sent
before, which makes them feasible at once wherever its old routes are still
held. The file names the node it belongs to beside the router id and a seqno
limit, at mode 0600:

```json
{
  "node": { "org": "example", "name": "gateway" },
  "router_id": "7201020304050607",
  "seqno_limit": 523
}
```

The limit is never behind a seqno the node has sent. With fewer than 128 seqnos
left before it, the speaker saves a new one 256 past the seqno in use, and sends
no seqno past the old limit until that save has returned. The save writes the
whole file beside its name, syncs it, renames it into place and then syncs the
directory, while the speaker goes on sending Hellos and routes. A crash at any
point of a write leaves the old limit or the new one, and neither is behind a
seqno sent. A write whose directory sync fails has failed, and the node sends no
seqno past the old limit, but a restart reads the new one while a power loss can
still bring the old one back. A start therefore syncs the file and its directory
before it takes the limit, and then resumes one past it.

A file that is missing, names another node, is unreadable or cannot be synced
costs the router id and nothing else. A disk image or a backup taken from
another node holds a file that names that node. A file is unreadable when it
cannot be read or parsed, such as one that names a field twice, in another case
or other than those above, or holds a string that is not valid UTF-8. In each
case the node starts under a new router id at seqno 1, and its first write
replaces the file. The rest of the mesh then takes the node's routes from a new
origin, as from a node that never ran, and the process that started fresh sends
nothing under the router id the file named. Where the file could not be synced,
a power loss can bring back the copy of it last synced. The start after that
takes the old router id again and resumes one past the limit in that copy, which
is behind no seqno sent under it. The start's `babel.seqno.raised` event says
why the router id is new, and the log gives the reason too where the file names
another node, is unreadable or cannot be synced. An unreadable file also records
a `babel.state.unreadable` event.

A write that fails is logged and recorded as a `babel.state.unsaved` event. The
node then raises its seqno up to the last limit it saved and no further, so a
restart still resumes behind no seqno it sent. A start that cannot write the
file sends the limit it found there rather than the seqno after it. A start
under a new router id has the 256 seqnos after its first whatever the write
does, since a restart that finds no limit for that router id draws another.

At the limit, whether the write failed or the disk has yet to answer, the node's
routes go out at the seqno they have, and a neighbor that asked for a newer one
waits. The node tries a failed write again about an update interval after the
last try, whatever its neighbors send. Once it succeeds, the whole table goes
out at the raised seqno.

A start from an older copy of the node's own state directory, such as a snapshot
rollback or a backup restore, can resume at seqnos the node has already sent. A
node that holds this node's routes at a newer seqno finds the new ones
unfeasible. They stay unfeasible until seqno requests raise this node's seqno
past it, or until that node drops the feasibility distance it keeps for them, 3
minutes or more after it last advertised them, as
[route selection](routing.md#route-selection) describes. Removing `babel.json`
before such a start costs the router id alone, as a missing file does.

The `ranet3 debug updown` command shows the router id, the seqno, the limit in
force and the one the file holds, as [debugging](development/debug.md#commands)
describes.

## What a switch does

The unit starts the daemon with `/etc/ranet3/config.toml`, which the module
links to the file it generated from `settings`. A `configFile` is linked in its
place, and the link keeps the file's extension, so a YAML file is at
`/etc/ranet3/config.yaml`. The module names `configFile` as the unit's reload
trigger. A change to `settings` changes the trigger only where it changes the
generated file. The selected signed distribution file is named by
`settings.auth.trust`. A changed path or authority list can trigger a reload,
but the ordered loader still checks the new file and the store. The Nix store is
readable by every user of the host.

Where a switch reloads the unit, `ExecReload` runs `ranet3 reload` through the
control socket. A change the daemon refuses, such as a new port or key, fails
the switch with status 4, and the daemon's reason is in the unit's log. A
refusal before publication leaves the old configuration selected. A restart
drops every session and reads the file then linked, which it can still refuse. A
border readback failure can stop the mesh despite leaving the old configuration
selected, as [prepublication failures](reloading.md#prepublication-failures)
describes.

Both modules refuse `settings` that write `cap.exit.fallback = "none"` and no
`cap.exit.default`, or a `cap.exit` the daemon refuses on an exit, at
evaluation, with [the daemon's refusal](configuration-reference.md#capexit), so
no switch begins. On macOS that is every `cap.exit` on an exit, and on NixOS
every one but
[the block an exit takes](exit-nodes.md#an-exits-own-connections-over-a-path).
They do not read a `configFile` set by hand, and they can pass an exit by a
prefix other than `0.0.0.0/0` and `::/0` that
[counts as a default](routing.md#routes-that-count-as-a-default). That is one
beside entries of `overlay` of its family that hold as many addresses as it does
and leave part of it out, and one where it or an entry of `overlay` stands in a
spelling they do not read. The daemon refuses a reload to such a file and keeps
the old configuration, but the next restart or reboot reads that file, and the
node stays off the mesh until it is corrected.

A switch need not wait for kernel installation even when the command succeeds.
If `ExecReload` receives a pending reply or loses the reply, match the file and
request time in `ranet3 status --long` and check
[`daemon.reload` events](development/debug.md#events). See
[the control socket](control-socket.md#acting-on-a-running-node) for the
command's replies and exit status, the `Reload` row and the risk of missing
rules after a refusal with `restoring`. See
[A pending reload](reloading.md#a-pending-reload) for when another reload can
start. Leaving `configFile` unchanged gives the module no new trigger to ask
again.

A new build, or a change to `package`, `logLevel`, `extraArgs`, `group` or
`logFile`, changes the unit itself. So does moving `settings.link.port` across
1024 when the module generates the file, switching between `settings` with a
port below 1024 and a `configFile` set by hand, or changing the extension of
`configFile`. The module sets `stopIfChanged` to `false` so a switch over the
mesh need not stop the daemon ahead of the switch. See the NixOS manual for how
a switch handles changed units.

## Restarts and the network

The unit asks systemd to restart the daemon on failure, with `RestartSec` set to
5 seconds. See `systemd.service(5)` for the restart and `systemd.unit(5)` for
the limits on starts. The nix-darwin job sets `KeepAlive`.

A key or a trust document that a secrets tool has not installed yet costs no
failure. Once the daemon has read the config file and bound the control socket,
if any, it waits on every platform for the `auth.keys` files to exist, and for
the `auth.trust` file unless its state directory holds a `trust.store`, before
it builds anything else, however long they take, and looks again every 250
milliseconds. Each look reads the config file again, so the wait is for the
files the file names now, and the daemon builds from the file as the last look
read it, or refuses to start where the loader refuses that file. It logs
`waiting for a file the config names to exist` at warn once for each file
missing as the wait for it begins, and `a file the start waited for exists` at
info once that file is there. Where a stop ends the wait, the daemon closes what
it has built and exits 0 if those closes succeed. A path the daemon cannot stat
for a reason other than its absence, such as one under a regular file, ends the
wait for that file with a warning that holds the error, and the start then fails
on it.

With a `trust.store` the start goes on without the trust document, on the stored
snapshot where the [trust order](trust.md#order-and-refusals) allows one. A
document that is installed later, such as one that revokes a node, takes effect
only at the next reload or start.

During the wait the daemon answers a `ranet3 reload` it gets over the control
socket by reading the config file again. It reports the loader's refusal or
success, even though the node has yet to start. It refuses every other command
it gets there, naming the file it waits for. Without a working control socket a
switch or an activation gets no such answer. A reload of a running daemon never
waits for either file.

The daemon begins reading SIGHUP once the node may dial. A SIGHUP it reads, even
one queued during startup, asks for the running daemon's reload. See
[Asking for a reload](reloading.md#asking-for-a-reload) for the warning on a
returned error and [A pending reload](reloading.md#a-pending-reload) for the log
of the eventual outcome.

The mesh tun going away under a running node, such as one an operator deleted,
is a failure the daemon cannot repair. It logs `netstack tun failed` with the
interface and the error and records a `netstack.tun.failed` event. Where that
failure starts the [shutdown](#the-nixos-unit), the daemon marks the run as
failed and exits 1 if the shutdown finishes. Where a stop came first, the
failure does not replace its cause. A successful restart opens a new tun.

A node that closed itself over
[an antispoof readback failure](reloading.md#prepublication-failures) shuts down
as for this failure and exits 1, also where a stop signal follows the failure.
Where the daemon's stop had begun before the node closed itself, the failure
alone does not make it exit 1. A stop signal behind either failure still
releases the kill switch if it comes before the daemon has begun to stop for the
failure, and a `ranet3 down` or `ranet3 disable reconciler` does if it is
accepted before the reconciler withdraws. If every restart is refused,
[routing](routing.md#ways-out-of-a-refused-start-on-linux) gives what becomes of
the switch and the ways out. On macOS the operator then removes the switch by
hand as [its section](routing.md#the-kill-switch-on-macos) gives.

The reconciler tries to withdraw its routes and rules. On Linux with `cap.table`
it can leave [the down set](routing.md#the-overlay-while-a-node-is-down) and
[sourced protection](routing.md#sourced-routing-on-linux) in place. The command
[`ranet3 disable reconciler`](control-socket.md#acting-on-a-running-node) asks
to withdraw both until the reconciler starts again.

A Linux exit can leave its stopped rules. The antispoof filter's chains follow
[the filter's lifetime](antispoof.md#where-it-runs). If the mesh failure starts
the shutdown and the table in force asks for
[the kill switch](routing.md#the-kill-switch-on-linux), the reconciler leaves
any existing switch in place, its chains on Linux or
[its rejects](routing.md#the-kill-switch-on-macos) on macOS, unless a
`ranet3 down` or `ranet3 disable reconciler` was accepted before it withdraws,
as [routing](routing.md#the-kill-switch-on-linux) gives. The same section gives
what a start on Linux leaves that the reconciler's first pass refuses. An
earlier ordinary stop can remove the switch.

If the tun hands over a frame the daemon cannot read as packets, the failure
costs that frame alone, as [metrics](metrics.md#tun-reads) describes. An exit's
egress segments have no device of their own to lose: on Linux they write to the
same tun, and on macOS the userspace exit ends their TCP in a stack of its own
and relays their UDP and echo through the host's sockets. An uplink going away
does not stop the daemon either. On Linux the lookups of
[readiness](exit-nodes.md#readiness) run on an exit with `overlay` and a member
of the family, and they then fail, so the exit holds each family the uplink
carried not ready, and withdraws its egress SIDs, until the kernel routes the
family out again. A family whose lookups are skipped is judged by its chain, its
forwarding and the addresses its classes name, and stays ready unless one of
those addresses went with the uplink. On macOS a family is ready only while a
link outside the mesh reaches each prefix it advertises, or its default where it
advertises none, as [readiness](exit-nodes.md#readiness) gives, so the exit
holds each family the uplink alone carried not ready until a link reaches it
again.

dhcpcd and NetworkManager are told to leave the tun alone. The module adds
`ranet*` to `networking.dhcpcd.denyInterfaces`, and as an `interface-name:`
entry to `networking.networkmanager.unmanaged`. Where the module renders the
config file from `settings`, it adds the name `link.tun` gives to both as well.
Where `systemd.network.enable` is on, the module keeps networkd off the
reconciler's policy rules, as [sharing a host](coexistence.md#routes-on-linux)
describes.

## nix-darwin

The nix-darwin module, `darwinModules.ranet3`, takes the same options and runs
the daemon from `launchd.daemons.ranet3`. The log file takes the place of the
journal. The `modules` check evaluates the module on Linux beside a stand-in for
the nix-darwin options it reads and sets, and runs its activation steps below
with stand-ins for `ranet3` and `launchctl`.

| Key                                    | Value                                                                                                             |
| -------------------------------------- | ----------------------------------------------------------------------------------------------------------------- |
| `RunAtLoad`                            | `true`                                                                                                            |
| `KeepAlive`                            | `true`                                                                                                            |
| `UserName`                             | `root`                                                                                                            |
| `GroupName`                            | `group`                                                                                                           |
| `StandardOutPath`, `StandardErrorPath` | `logFile`                                                                                                         |
| `ExitTimeOut`                          | `30`, the stop timeout in seconds. See `launchd.plist(5)` and [the NixOS unit](#the-nixos-unit) for the shutdown. |

The job runs
`ranet3 daemon --config /etc/ranet3/config.<extension> --log-level <logLevel>`,
then `extraArgs`. The module links that path to the config file through
`environment.etc`, and the link keeps the file's extension, as on NixOS.

The daemon creates `/var/run/ranet3` in the job's group at mode 0750 for the
control socket. The daemon leaves a directory that already exists as it is. A
directory in another group keeps the control socket out of the job group's reach
until it takes the job's group. Change its group with the job stopped. The
commands below use the default group, `admin`:

```sh
sudo launchctl bootout system/org.nixos.ranet3
sudo chgrp admin /var/run/ranet3
sudo launchctl bootstrap system /Library/LaunchDaemons/org.nixos.ranet3.plist
```

A reboot does it as well, since macOS clears `/var/run` as it starts and the
daemon makes the directory afresh.

The daemon keeps the flag `ranet3 down` writes, the choice `ranet3 exit use` or
`ranet3 exit clear` saves in `exit`, `trust.store` and `babel.json`, as
[the state directory](#the-state-directory) describes each, in `/var/db/ranet3`,
its default state directory on macOS, and makes the directory at mode 0700 the
first time, which leaves the job no `--state-dir` to pass.

The module adds 2 activation steps. In `preActivation` it compares the job's
plist with the copy in `/Library/LaunchDaemons`. A new build, or a change to
`package`, `logLevel`, `extraArgs`, `group` or `logFile`, changes the plist.
Where the copies match, the second step asks `launchctl print` for the job in
the system domain. If the copies differ or either check fails, the step exits 0
without asking for a reload. Otherwise it runs `ranet3 reload`, with the last
`--control` that `extraArgs` gives.

Where one activation changes the plist and has a secrets tool install a new
trust document, the daemon starts before that install and can come up on the
older document, or on the snapshot in its `trust.store`. Once such an activation
has ended, run `ranet3 reload`, with the same `--control` where `extraArgs`
gives one.

The second step runs in `postActivation` past `mkAfter`, after a key or trust
document that a secrets tool installs there at `mkAfter`. Where the running
daemon applies the file, sessions follow the
[trust revocation](reloading.md#sessions-the-trust-document-no-longer-admits)
and [`cap.crypto`](reloading.md#capcrypto) rules. A changed border whose
[readback fails or times out](reloading.md#prepublication-failures) closes the
client and drops every session. An unchanged border does not close the client
for this reason.

The step that runs the command returns its status. A refusal leaves the previous
configuration selected. The step does not put the old file back. A later
activation, a rollback among them, can ask again even with the same files. An
activation never meets a [pending reload](reloading.md#a-pending-reload): only
`cap.table.sourced` brings one, and a node on macOS refuses that key.

The module refuses 4 configurations at evaluation:

- `settings` that write `cap.exit.fallback = "none"` and no `cap.exit.default`,
  which the daemon [refuses as well](configuration-reference.md#capexit).
- `settings` that write `cap.exit` on an exit, which the daemon
  [refuses as well](configuration-reference.md#capexit).
  [What a switch does](#what-a-switch-does) gives the exits that pass the module
  and not the daemon.
- A `configFile` that names `/etc/ranet3/config.<extension>`, the path the
  module links it to.
- `--control ""` in `extraArgs`, which leaves the activation's reload nothing to
  ask.

nix-darwin loads its launchd jobs before a secrets tool has installed the key
and the trust document. The daemon's own wait for them, as
[restarts and the network](#restarts-and-the-network) gives it, holds the start
until each file it waits for exists, whether `settings` or a `configFile` set by
hand names it, so the daemon does not exit and come back through `KeepAlive` in
the meantime.

`openFirewall` lets the binary through the application firewall when the
configuration is activated. Every build is a store path of its own, and
`socketfilterfw --add` never removes an entry, so activation also removes the
entries earlier builds left. An entry it cannot remove, or a listing that fails,
is reported and does not stop the activation.
