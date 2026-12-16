---
# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: CC-BY-4.0
title: "Running it as a service"
description: "Running RANet3 from the NixOS and nix-darwin modules."
created: 2026-09-22
updated: 2026-12-15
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

A node answers a dial only with `link.listen` on, so a session forms only where
one end dials and the other listens. The example sets it, as every node that
other nodes dial does. A leaf, which has no address another node could dial, may
leave it off and dial out alone.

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
| `TimeoutStopSec`                               | `30s`, the time a shutdown has to close every session and withdraw its routes, counted below                                 |
| `RuntimeDirectory`                             | `ranet3` at mode 0750, the control socket's directory                                                                        |
| `StateDirectory`                               | `ranet3` at mode 0700                                                                                                        |
| `Group`                                        | `group`                                                                                                                      |
| `AmbientCapabilities`, `CapabilityBoundingSet` | `CAP_NET_ADMIN`, and `CAP_NET_BIND_SERVICE` when `settings` renders the file and `link.port` is below 1024                   |
| `wantedBy`                                     | `multi-user.target`                                                                                                          |
| `wants`, `after`                               | `network-online.target`                                                                                                      |
| `reloadTriggers`                               | `configFile`                                                                                                                 |
| `stopIfChanged`                                | `false`                                                                                                                      |
| `StandardOutput`, `StandardError`              | `append:<logFile>`, when `logFile` is set                                                                                    |

A shutdown withdraws the routes and waits for a command under way that changes
the node, such as a `redial`, a reload or a `down`. It then closes every session
at once, and waits beside them for a close already under way, 2 seconds at most.
Each session waits 2 seconds for its Delete to be answered, and up to 5 seconds
more where that can still bring the answer, as
[IKE limits](design/limits.md#ike) gives. A shutdown that had to wait for a
command takes the 2 seconds alone. A dial canceled while its `IKE_AUTH` request
is unanswered then takes up to 2 seconds, and the loops stop. The userspace exit
waits up to 2 seconds for the handshakes under way, from the signal on and so
beside the rest. [The antispoof filter](antispoof.md#where-it-runs) goes last.

Those waits come to 9 seconds at most, and to 6 behind a `redial`. A `down`
under way closes the sessions itself, in the same 9 seconds. Behind a reload
they come to 13: 5 for the antispoof filter to read back where the reload
changes it, 2 for the sessions it no longer admits and those of the responder it
stops, 2 for those of the dialers it stops, beside any dial it cancels, then 4
for the shutdown's own. A `down` that gets the node once the shutdown has begun,
one that was waiting behind that reload among them, takes those 4 in the
shutdown's place. A command that waits for a pass of the reconciler adds nothing
to these: the shutdown ends that wait, and a
[pending reload](reloading.md#a-pending-reload) whose remaining steps have not
begun ends as refused when the shutdown begins. One whose remaining steps have
begun is a reload under way, which the shutdown waits for as above and which can
still be applied. All stay inside the 30 seconds `TimeoutStopSec` and
`ExitTimeOut` give, and the module check fails where either gives 9 seconds or
less.

The unit sets no `User`, so the daemon runs as root with only those
capabilities. A `configFile` set by hand gets no `CAP_NET_BIND_SERVICE`, so its
`link.port` has to be 1024 or above.

The module refuses 3 configurations at evaluation:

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
`/etc/ranet3/config.yaml`. A change to `settings` changes that link and the
unit's reload triggers, so a switch requests a reload where it would otherwise
restart the daemon. The selected signed distribution file is named by
`settings.auth.trust`. A changed path or authority list can trigger a reload,
but the ordered loader still checks the new file and the store. The Nix store is
readable by every user of the host.

A change the daemon refuses to reload, such as a new port or key, fails the
switch with status 4, and the daemon's reason is in the unit's log. An ordinary
refusal leaves the old configuration serving until `systemctl restart ranet3`
applies the new one, which drops every session. A border readback failure can
stop the mesh despite leaving the old configuration selected, as
[prepublication failures](reloading.md#prepublication-failures) describes.

With `cap.table.sourced`, a switch can also meet a
[pending reload](reloading.md#a-pending-reload), where the reconciler's pass
outlasts the 10 seconds the reload waits for it. There `ranet3 reload` exits 1,
so the switch reports a failed reload in the same way, but the daemon has
refused nothing yet. Once the pass has confirmed the new `cap.table`, the daemon
runs the remaining steps of the reload, and each of them can still refuse it, by
[the outcomes of a pending reload](reloading.md#a-pending-reload). Where the
pass fails, the reload is refused. Nobody may take the previous configuration to
stay in force after such a switch, nor the new one to be applied. The `Reload`
row of `ranet3 status` and a second `daemon.reload` event show how the reload
ended, and until it has ended the node refuses another reload, so a switch
repeated then fails with a message that names the pending one.

A new build, or a change to `package`, `logLevel`, `extraArgs`, `group` or
`logFile`, changes the unit itself. So does a `settings.link.port` that moves
across 1024, a switch between `settings` with a port below 1024 and a
`configFile` set by hand, or a `configFile` with another extension. The switch
then restarts the daemon. With `stopIfChanged` off, the restart comes once the
switch is done. A node switched over its own mesh then keeps the mesh while the
switch runs.

## Restarts and the network

The unit starts the daemon again 5 seconds after it fails, and it does not stop
trying. A port another IKE daemon still holds costs 5 seconds a try and nothing
else.

A key or a trust document that a secrets tool has not installed yet costs no
failure. Once the daemon has read the config file and bound the control socket,
on every platform, it waits for the files `auth.keys` and `auth.trust` name to
exist before it builds anything else, however long they take, and looks again
every 250 milliseconds. Each look reads the config file again, so the wait is
for the files the file names now, and the daemon builds from the file as the
last look read it, or refuses to start where the loader refuses that file. It
logs `waiting for a file the config names to exist` at warn once for each file
missing as the wait for it begins, and `a file the start waited for exists` at
info once that file is there. A stop signal ends the wait at once, and the
daemon exits 0. A path the daemon cannot stat for a reason other than its
absence, such as one under a regular file, ends the wait for that file with a
warning that holds the error, and the start then fails on it.

During the wait the control socket answers `ranet3 reload` by reading the file
again: a file the loader refuses fails the reload with the loader's reason, and
any other file succeeds. A switch or an activation during the wait reloads in
that way. Every other command is refused with the file the daemon waits for. A
reload of a running daemon never waits for either file.

The mesh fails where its tun goes away under a running node, such as one an
operator deleted, and where a read of the UDP socket the sessions share fails.
The daemon repairs neither. It logs `netstack tun failed` with the interface and
the error and records a `netstack.tun.failed` event, or for the socket
`transport socket failed` with the port and the error and a
`transport.socket.failed` event, and stops as it does on SIGTERM. After the
tun's failure it closes every session with its grace period. After the socket's
the sessions end with the socket while the daemon stops, so as a rule no Delete
reaches a peer, and the peer finds out as it does for a node that vanished, by
[its own liveness check](design/limits.md#ike). The daemon withdraws its routes
and rules and its translation rules, but on Linux with `cap.table` it first adds
[the down set](routing.md#the-overlay-while-a-node-is-down) and leaves it,
unless `ranet3 disable reconciler` stopped the reconciler. Its antispoof
filter's chains follow [the filter's lifetime](antispoof.md#where-it-runs).
Where `cap.exit.fallback = "none"`, or mode 3 with `fallback` unwritten, asks
for [the kill switch](routing.md#the-kill-switch-on-linux), it leaves the
switch's chains, or on macOS [its rejects](routing.md#the-kill-switch-on-macos),
as the switch's lifetime gives. It then exits 1, and the unit starts it again 5
seconds later, which opens the tun and the socket anew. On macOS launchd starts
it again through `KeepAlive`. A read of the shared socket that the kernel
answers with a lack of memory is tried again every millisecond and ends nothing,
and a socket [connected to 1 peer](platforms.md#sockets-connected-to-1-peer)
that fails costs that socket alone. A single frame the tun hands over that
cannot be read as packets costs that frame alone, as
[metrics](metrics.md#tun-reads) describes. An exit's egress segments have no
device of their own to lose: on Linux they write to the same tun, and on macOS
the userspace exit ends their TCP in a stack of its own and relays their UDP and
echo through the host's sockets. An uplink going away does not stop the daemon
either. On Linux the lookups of [readiness](exit-nodes.md#readiness) run on an
exit with `overlay` and a member of the family, and they then fail, so the exit
holds each family the uplink carried not ready, and withdraws its egress SIDs,
until the kernel routes the family out again. A family whose lookups are skipped
is judged by its chain, its forwarding and the addresses its classes name, and
stays ready unless one of those addresses went with the uplink. On macOS a
family is ready only while a link outside the mesh reaches each prefix it
advertises, or its default where it advertises none, as
[readiness](exit-nodes.md#readiness) gives, so the exit holds each family the
uplink alone carried not ready until a link reaches it again.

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
| `KeepAlive`                            | `true`, so launchd starts the daemon again whenever it exits                                                      |
| `UserName`                             | `root`                                                                                                            |
| `GroupName`                            | `group`                                                                                                           |
| `StandardOutPath`, `StandardErrorPath` | `logFile`                                                                                                         |
| `ExitTimeOut`                          | `30`, the seconds launchd gives a shutdown to close every session and withdraw its routes before it sends SIGKILL |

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

The daemon keeps the flag `ranet3 down` writes and `babel.json` in
`/var/db/ranet3`, its default state directory on macOS, and makes the directory
at mode 0700 the first time, which leaves the job no `--state-dir` to pass.

launchd has no reload of its own, so the module adds 2 activation steps. The
first runs ahead of nix-darwin's launchd step and compares the job's plist with
the copy in `/Library/LaunchDaemons`, as that step does. Where the two differ,
nix-darwin loads the job anew and the daemon reads the new files as it starts. A
new build, or a change to `package`, `logLevel`, `extraArgs`, `group` or
`logFile`, changes the plist, so it restarts the daemon. Where the two match and
the job is loaded, the second step runs `ranet3 reload`, with the last
`--control` that `extraArgs` gives. It runs in `postActivation` past `mkAfter`,
after a key or trust document that a secrets tool installs there at `mkAfter`,
and before nix-darwin links `/run/current-system`. On success, sessions follow
the
[trust revocation](reloading.md#sessions-the-trust-document-no-longer-admits)
and [`cap.crypto`](reloading.md#capcrypto) rules. A changed border whose
[readback fails or times out](reloading.md#prepublication-failures) closes the
client and drops every session. An unchanged border does not close the client
for this reason.

A reload the daemon refuses fails the activation with the reload's status before
`/run/current-system` moves, so the link still names the previous system. The
old configuration remains selected. If the daemon is still running, the next
activation reloads it onto the files it installs, a rollback among them. An
activation never meets a [pending reload](reloading.md#a-pending-reload): only
`cap.table.sourced` brings one, and a node on macOS refuses that key.

The module refuses 2 configurations at evaluation:

- A `configFile` that names `/etc/ranet3/config.<extension>`, the path the
  module links it to.
- `--control ""` in `extraArgs`, which leaves the activation's reload nothing to
  ask.

nix-darwin loads its launchd jobs before a secrets tool has installed the key
and the trust document. The daemon's own wait for them, as
[restarts and the network](#restarts-and-the-network) gives it, holds the start
until both exist, whether `settings` or a `configFile` set by hand names them,
so the daemon does not exit and come back through `KeepAlive` in the meantime.

`openFirewall` lets the binary through the application firewall when the
configuration is activated. Every build is a store path of its own, and
`socketfilterfw --add` never removes an entry, so activation also removes the
entries earlier builds left. An entry it cannot remove, or a listing that fails,
is reported and does not stop the activation.
