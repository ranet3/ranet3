---
# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: CC-BY-4.0
title: "Trust document and keys"
description: "The document naming who may join the mesh, and the key files nodes authenticate with."
created: 2026-10-16
updated: 2026-12-26
order: 38
---

The trust document names the nodes allowed to join the mesh, their endpoints,
and their device public keys. The daemon reads a signed snapshot from
`auth.trust`, verifies its signer against `auth.authority`, and keeps the
snapshot it serves in `trust.store` under `--state-dir`. A handshake succeeds
only when the selected document admits the peer and its signature verifies under
that peer's key. A record with no keys cannot authenticate, dial or answer. A
node's private keys are separate from the keys that sign snapshots.

## Signed documents and running nodes

The `ranet3 trust init` command creates a mesh's [admin state](#admin-state) and
signs an initial COSE_Sign1 snapshot at height 1 with a new mesh identifier. The
`ranet3 trust sign --previous` command compares an expected signed parent with
the [publisher head](#publisher-state). The authority private key signs each
snapshot. Put its public key, which `trust init` prints, in `auth.authority` on
every node that should accept that signature.
[Signed trust commands](cli.md#signed-trust-commands) gives the flags and file
checks.

An authored document is canonical JSON with a `nodes` array and, optionally, the
[overlay allocation](#host-addresses). The signed payload carries a height, an
optional previous payload digest, the document and a mesh ID. The digest is
SHA-256 of the payload, not of the signed file. Signing a snapshot again at the
same height does not create a new height. The mesh ID is a UUIDv7 created for a
first snapshot and copied from a verified parent by successor signing. It is not
a configuration setting. The snapshot has no expiry.

At startup the daemon checks `trust.store` and the signed file named by
`auth.trust`. A stored verified snapshot outranks an older signed file, even
across a restart. A valid successor can replace the stored snapshot after its
own membership checks and a successful store write. Reload also compares the
candidate to the snapshot in force. Keep `trust.store` with the node's state
directory, not with the authored JSON or the signed file.
[Reloading](reloading.md) describes which sessions a newly selected snapshot
closes.

At startup and reload, the daemon reads one ordered trust load before using the
membership. It verifies the configured file under eligible `auth.authority` keys
before decoding its payload. The first verified snapshot pins the mesh. Later
membership must name that mesh. The accepted snapshot and its verifying signer
are stored with the list of compromised authority keys in
`<state dir>/trust.store`. The daemon serves one published, immutable held
snapshot. A refused or equal offered file never replaces its held document.

The [signed trust commands](cli.md#signed-trust-commands) inspect or produce
files without contacting the daemon. `trust show` and `trust verify`
authenticate the file under the explicitly selected authority source before
reporting facts. Only `trust show` renders the verified document. Signing uses
the [publisher state](#publisher-state) before delivering output bytes.

`auth.revoked` identifies compromised authority keys and recovery heights. The
daemon keeps their record in `trust.store`. `trust reset` targets a stopped
daemon's existing store. It refuses an absent store or one without a stored
signer listed as compromised, verifies the configured signed file under an
eligible authority, checks its local membership and requires the expected digest
before replacing the store. Unlike automatic recovery, this digest-approved
reset can select a different mesh or a lower height than the stored snapshot. It
does not enforce the loader's successor, same-mesh or recovery-height checks. It
retains the store's compromise list. It does not contact or stop a running
daemon. A daemon that holds the store lock makes it refuse: such a daemon holds
a shared lock on `<state dir>/trust.store.lock` from before its start loads the
store until it exits, and reset holds the lock exclusively from before it reads
the store until after it replaces it, so a daemon starting meanwhile waits for
the reset to end. A start that still
[waits for a file](service.md#restarts-and-the-network) holds no lock yet. Leave
the lock file in place, since a reset cannot see a daemon holding a removed one.
A daemon that cannot open or lock the file warns
`trust store lock not taken, so trust reset cannot tell this daemon runs` and
starts without it. Such a daemon does not itself make reset refuse, so a reset
that passes its own checks, its lock among them, replaces the store under it.
The daemon's next reload detects a store that differs from the one it last read
or wrote and logs `trust store changed since this daemon last read or wrote it`,
as [store writes in the log](#store-writes-in-the-log) gives. Reset cannot
repair a malformed store.

Reset's refusal has empty stdout and this stderr grammar:
`reset refused: config <selected file>, store <state dir>/trust.store: <reason>`.
The reason names a malformed `--digest`, an absent or unreadable configuration
or store, a store whose lock a running daemon or another reset holds
(`a running daemon or another reset holds the store`) or that cannot be locked,
an absent configured file, [why](#the-reason-of-a-refused-file) a configured
file does not verify, a missing or uncompromised stored signer, a configured
file signed below `auth.floor`, a digest mismatch or
`the configuration refuses the replacement: load step <step>, <diagnostic>`. A
persistence failure uses
`reset failed <stage>: config <selected file>, store <state dir>/trust.store: <reason>`.
The stage is `while writing`, `at the file sync`, `at the rename` or
`at the directory sync`. The first three report `store unchanged`. Directory
sync reports `replacement not durable`, even if the replacement is at the path.
These are command diagnostics, not D24's running-daemon event grammar. A reset
that reaches its write prints the `trust store written` or
`trust store write failed` line of
[store writes in the log](#store-writes-in-the-log) to stderr before
`reset done` or `reset failed`.

### Store writes in the log

Each write of `trust.store` is logged. A write by the daemon, at a start or at a
reload asked for by `SIGHUP` or the control socket, goes to the daemon's own
output, as [the journal](service.md#the-journal) describes, and the host's
journal or log file settings decide how long it is kept. A write by
`trust reset` goes only to that command's standard error, kept only if the
operator keeps it. The daemon sends none of these lines off the node itself, and
it keeps no history of the store across restarts. The written and found lines
are at info, which `--log-level warn` or `error` drops, and the failure and
reload lines are at warn.

A write logs `trust store written` at info, or `trust store write failed` at
warn with `stage` and `err` added. The line carries `store`, `write` (`snapshot`
for a new signed file, `list` for a changed list of compromised keys around the
held snapshot), `trigger` (`start`, `sighup`, `socket` or `reset`), `row` for a
daemon load, `uid` and `pid` of the control socket's caller where the socket
reports them or of the reset's process, `input` and `input_digest`, the SHA-256
of the signed file's bytes, for a snapshot, `before_height`, `before_digest`,
`after_height`, `after_digest`, `signer` and `store_sha256`. `before_digest` and
`after_digest` are payload digests, the kind `trust reset --digest` takes.

`before_height` and `before_digest` name the snapshot this daemon last read or
wrote at the path, and for a reset the one it read. Where another writer changed
the store since, as a reset beside a daemon that holds no store lock or an edit
outside RANet3 does, they do not name the snapshot the store held, and the
reload's `trust store changed since this daemon last read or wrote it` warning
before the write line names what it held. On `trust store written`,
`after_height`, `after_digest`, `signer` and `store_sha256` name the image now
at the path. On `trust store write failed` they name the image the write
attempted, which is at the path only where `stage` is `directory sync`.

Each start logs `trust store found` with `store` and `store_sha256`, and with
`height`, `digest` and `signer` where the store holds a snapshot it can decode,
or `trust store absent`. A store the start cannot open or read logs neither
line, and one it cannot decode logs only `store_sha256`. Either refuses the
start with D14. A store changed while no daemon ran, by `trust reset` or
anything else, shows only as a `store_sha256` that differs from the one on the
last `trust store written` or `trust store found` line before the start, where
the log still holds both. A reload that finds the store other than the daemon
last read or wrote it logs the warning
`trust store changed since this daemon last read or wrote it`, with
`last_store_sha256`, `last_height` and `last_digest` of what it knew and the
fields of what it found, and repeats it at each reload until the daemon writes
the store. A reload that cannot read the store, or finds no regular file at the
path, logs `trust store unreadable at reload`.

A file more than one height above the held snapshot, at row D8 or D21, is taken
without the snapshots between, which the node never holds, and its line names
both heights. A recovery below the held height at D9 and a reset to a lower
height show as an `after_height` under the `before_height`, and a start after
the store was deleted as `trust store absent` and then a write without
`before_height`. Each line's time is the time of its write, which the status
`read_at` is not, as [the status answer](control-socket.md#requests-and-answers)
gives.

## Admin state

`trust init` and `trust sign` keep a mesh's signing state in its admin state, a
directory on the signing machine named by `--mesh` under `--admin-dir`. The
daemon does not read it. It holds:

- `authority.pub`, the public keys that may sign the mesh, the init signer first
- `authority.key`, the signer init generated, `mldsa87` unless `--type` named
  another, absent when `--key` named a signer that stays outside
- `admin.json`, the backup and output directories init recorded
- `publisher`, the first [publisher copy](#publisher-state)
- `snapshots`, the default output directory, unless `--out-dir` named another

Init creates the directory at mode 0700 and its files at mode 0600. Init and
sign refuse an admin state whose path lies under the daemon's default state
directory, by name or through a link, and sign refuses an admin state or a
stored signer that group or other can access. Init refuses a name that already
holds an admin state, except for an identical request, which delivers the
recorded first snapshot again. Before it creates an admin state, init refuses a
backup that already holds a `journal` or a `head`, an output that exists and a
document that enrolls an authority key. Such a refusal leaves nothing to remove.

An admin state can hold the only copy of its mesh's signer. Remove one only
where no snapshot of the mesh was ever delivered, to its output directory, to a
path given with `--out` or to a node. For a mesh that has one,
[publisher state](#publisher-state) says how to restore a copy.

If init stops later, before it records the first snapshot, nothing was delivered
and the admin state stays refused. Remove it. Where the backup holds a `journal`
and no `head`, and no other admin state uses that backup, remove that journal
too. Then run init again. A backup with a `head` holds the copy of a mesh that
was recorded, so leave both files and give the new mesh another backup.

`--backup` names the second publisher copy, a directory that belongs to one mesh
alone and differs from the first. Init and every signing write the journal and
head to both copies before any output. Two copies on one disk guard against a
torn or corrupt write in one copy, not against losing that disk. Keep the backup
on another device to guard against that, as init's notice says. The admin state
records the backup's path, and `trust sign --backup` names it for one call when
the device is mounted elsewhere. An absent or empty backup stops issuance.

The signer is the mesh's authority private key. A signer that init generated
exists only in `authority.key`, so copy it once to offline storage, as init's
notice says. Neither the admin state nor the backup copies it. With `--key` the
key stays where it is, and each `trust sign` names it with `--key`.
`trust sign --key` accepts a key whose public half the admin state lists and
refuses any other. `trust sign --config` also refuses a signer that a node
configuration's `auth.authority` does not list, since its nodes would refuse the
snapshot. `trust init --authority` lists another signer's public key, whose
private half is kept apart.

What recovery takes depends on what is lost:

- One publisher copy torn or lost: restore it from the other, as
  [publisher state](#publisher-state) gives.
- The signer lost while another listed signer is held: when every node also has
  that signer's key in `auth.authority`, continue with `trust sign --key` and
  that key. Then remove the lost key from `auth.authority`, or move it to
  `auth.revoked` if it may be compromised.
- The signer lost with no other listed signer, or both publisher copies lost:
  the mesh issues no more successors. Create a new mesh with a new signer, put
  its key in each node's `auth.authority` and the old key in `auth.revoked`, and
  start or reload each node with that configuration, which records the old key
  in its `trust.store`. Then stop the node and run `trust reset` with the new
  snapshot's digest.

## Publisher state

Each mesh has one logical publisher with recorded approval and custody. Its two
copies are the admin state's `publisher` directory and the recorded backup. Keep
the signing key offline during normal routing, and do not run independent
publishers with copies of that key or of the admin state.

The publisher locks both directories through delivery. Each holds an append-only
`journal` of pending, committed and burned heights, and a recoverable signed
`head`. Both journal appends and both head replacements are synced before any
output is distributed. The journal stores fixed 41-byte records and is bounded
to 256 MiB per copy when read. Preserve the journal and head together.

The `--previous` file is the expected parent, not an arbitrary source of a new
height. For a new issuance, its digest must match the durable head. A different
payload cannot reuse a recorded height. An identical retry of the latest
issuance delivers the exact stored signed bytes. An existing output is accepted
only for that retry when its bytes match. No output file is overwritten.

On restart, only the longer journal is parsed. If it is complete and valid, a
shorter exact-prefix copy is extended and synced. If the longer copy ends in a
partial record, issuance stops with `publisher: incomplete issuance journal`,
even when the other copy is complete. The partial record is not applied, but an
interrupted append can lose a requested burn bound. Stop signing and restore the
torn journal by copying the matching complete journal over it. An append whose
write fails while the command runs, as on a full disk, is cut back to what the
journal held before it. If that cut fails too, the journal can end in a partial
record, as above. If the sync behind a whole write fails, the record can stay,
and the next command treats it as after a restart.

A journal in the admin state that is empty or holds less than one record is not
extended, and issuance stops with an error that ends in `holds no whole record`.
Init leaves such a journal where it stops before its first record, and the
backup can hold the copy of another mesh by then. A restore that stops leaves
one too, so the files do not tell the two cases apart. Only where no snapshot of
the mesh was ever delivered does [admin state](#admin-state) say what to remove.

Otherwise keep the admin state and restore its `publisher` directory from the
mesh's own backup. Before anything is copied, read the last delivered snapshot,
the backup's `head` and the one in `publisher` with `trust show --mesh` and a
key of `authority.pub`, and note each height. The backup's `head` has to verify
and to have the mesh identifier of the delivered snapshot. If it does not, copy
nothing from that backup. A `head` in `publisher` that does not verify, as a
full disk can leave one, counts as none. Signing over it stops with
`publisher: head does not verify`.

- Where `publisher` holds no `head`, copy both files.
- Where it holds one, copy the journal alone. If the next signing then stops
  with `publisher: head does not match issuance evidence`, copy the backup's
  `head` too.

Where the backup's `head` was copied and its height is below the greatest one
noted, sign with the snapshot it holds as the parent and a `--burn-through` of
at least the greatest height.

Restoring journal integrity does not authorize new issuance, even if the
complete copy ends in a commit. Before any new issuance after restoration, carry
forward and reapply any known burn bound using the command below. Keep issuance
stopped if a required bound cannot be recovered.

A complete pending issuance with matching verified head bytes rolls forward. If
its signed bytes are unavailable but a prior head is recoverable, that head is
retained and the pending height is burned. The next issuance is at least 2 above
the burned height. For an observed fork or other known uncertainty, use
`trust sign --burn-through <bound>` with the expected parent and other required
signing options. Set `<bound>` at least as high as both the journal's highest
recorded height and the highest known uncertain height, including any bound
supplied to an interrupted `--burn-through`. This rule also applies after
restoring journal files. Recovery from a fork at height h starts at h+2 or
higher. A bound above 9007199254740989 is refused, since it leaves no height to
issue.

Missing journals, inconsistent evidence, or a head that cannot be recovered from
matching signed bytes stop successor issuance. Restore the preserved journal and
matching verified head, not just a reported digest. If the evidence is
irrecoverable, recover as the last case of [admin state](#admin-state) gives.
The highest height reachable peers report is only a lower bound. A consistent
rollback of both publisher copies cannot be detected locally. Nodes can keep
using last-verified membership while issuance is stopped.

Managed delivery supplies each node's first signed snapshot until enrollment
exists. A shared full-view mesh requires participating organizations' explicit
agreement to mutual inventory visibility. Private inventories need separate
meshes with explicit peering. Peer snapshot transport and enrollment are not
implemented by these file commands.

## Format

The input to `trust init` and `trust sign` is a JSON object with a `nodes` list.
For example, this is a single canonical JSON line:

```text
{"nodes":[{"endpoints":[{"address":"192.0.2.1","family":"ip4","id":"0","port":13000}],"key":"MCowBQYDK2VwAyEAO2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik=","name":"example/gateway"}]}
```

The example key is a synthetic node key. An actual node's `auth.keys` must match
the public key in its entry. The commands require the input bytes in canonical
member order, with no extra spaces or trailing newline. They sign the document
into a binary COSE_Sign1 file, not another JSON file. `trust show` prints the
verified document as canonical JSON.

This synthetic vector is byte-for-byte the canonical render checked by
`trust.TestDocumentJSON`. The authored bytes are the single line inside the
block, without its fence or a trailing newline. The public key is a test value,
and these endpoints omit `id`, so they have no wire identity.

```text
{"nodes":[{"endpoints":[{"address":"gateway.example.org","family":"ip6","port":13000},{"address":"192.0.2.1","family":"ip4","port":13000}],"key":"MCowBQYDK2VwAyEAO2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik=","name":"example/gateway"},{"endpoints":[],"name":"example/my-laptop"}]}
```

### Node

| Field       | Meaning                                                    |
| ----------- | ---------------------------------------------------------- |
| `name`      | The canonical `organization/name` of the node              |
| `key`       | Its Ed25519 public key as padded base64 DER SPKI, optional |
| `keys`      | Additional typed public keys as padded base64 DER SPKI     |
| `endpoints` | The node's endpoints, including ones no peer can dial      |
| `addresses` | Its overlay addresses and ranges, any number, optional     |

The top-level object has `nodes`, present even when empty, and an optional
`overlay`, described under [host addresses](#host-addresses). Each node has a
present `endpoints` array. The optional `keys` member accepts Ed25519 and
ML-DSA-44, -65 and -87. Each algorithm occurs at most once across `key` and
`keys`, and no node key may equal an authority key. The CBOR node map uses key 4
for `addresses` and key 5 for `keys`.

Give each device its own key. For community peers that still authenticate
several nodes under one shared key, put equal `key` values in those nodes'
separate records. Keep the shared key only to maintain those community links,
and only while that peering continues. When it ends, give those nodes distinct
device keys. This is a wire-compatibility deviation, not an organization record
or a flag. A key cannot be shared across organizations. The responder refuses an
initiator claiming its own node even when the key is shared. The `ranet3 status`
output counts every node record that holds a key another record holds too, in
`key` or in `keys`. A node without any key cannot authenticate. A node's full
name follows [configuration](configuration.md#names).

The organization and common name each take 1 to 64 characters. An endpoint
serial takes 1 to 64 PrintableString characters. Values outside these bounds are
refused when the trust document loads.

### Endpoint

| Field     | Meaning                                         |
| --------- | ----------------------------------------------- |
| `id`      | The endpoint's serial within its node, optional |
| `family`  | `ip4` or `ip6`                                  |
| `address` | A literal address or hostname, optional         |
| `port`    | The UDP port peers dial                         |

An endpoint without an `id` has no wire identity. An endpoint with an `id` but
no address can authenticate an incoming connection, but no peer dials it.

An endpoint `id`, when present, has 1 to 64 characters of the PrintableString
set (ASCII letters, digits, space and `'()+,-./:=?`), without leading, trailing
or doubled spaces, unique in its node under ASCII case folding. An endpoint
without an `id` is left out of the dialer and responder's answers. The order of
nodes and endpoints is kept in the signed document. The whole document is
bounded by the [input limits](design/limits.md#configuration-bounds).

- A literal address of another family is refused.
- A hostname is resolved on every dial, filtered to the endpoint's family. On
  Linux and macOS Go's own resolver answers it. On macOS it reads `/etc/hosts`
  and then asks the nameservers `/etc/resolv.conf` lists, and on Linux the hosts
  line of `/etc/nsswitch.conf` sets
  [which of the two it reads and in what order](https://github.com/golang/go/blob/go1.27.4/src/net/conf.go#L351).
  It asks neither an NSS module on Linux nor mDNSResponder or a domain's own
  resolver on macOS, so a name only they answer, a `.local` name among them,
  does not resolve. Its queries are plain DNS on port 53 to the nameservers
  `/etc/resolv.conf` lists
  ([exchange](https://github.com/golang/go/blob/go1.27.4/src/net/dnsclient_unix.go#L169)),
  so an encrypted DNS profile does not apply to them. On macOS its query to a
  nameserver outside `overlay` leaves as
  [limits](design/limits.md#routes-that-carry-the-hosts-own-traffic) gives. On
  Linux its query to a nameserver outside `overlay`, one in a subnet another
  node announces included, carries the underlay's mark where the process may set
  it, so where `cap.table` is written it ends at row L1 or L2 of
  [where a lookup ends](routing.md#where-a-lookup-ends-on-linux) and never waits
  on a session that only the name can dial. A nameserver on the host itself,
  such as systemd-resolved's `127.0.0.53`, takes the query at row L1, and its
  own query upstream carries no mark, so it can wait on such a session. A query
  to a nameserver inside the overlay carries none, whatever zone follows its
  address, and where `cap.table` is written ends as rows L1 to L5 give. A
  link-local nameserver lies outside the overlay, since
  [`overlay`](configuration-reference.md#top-level) refuses a link-local prefix,
  so its query carries the mark where the process may set it.
  [Sharing a host](coexistence.md#the-underlays-mark) describes the mark.
- An endpoint with no address is never dialed. An empty address, or a name
  holding `:`, `/` or a space is refused. A node with no dialable endpoint can
  still dial out and be answered.
- Peers dial the `port` listed here. Keep it equal to the node's own
  `link.port`, which RANet3 does not check.

### Host addresses

The authority that signs membership also signs the optional `overlay` list and
each node's optional `addresses`. `overlay` lists 1 to 131,072 canonical masked
prefixes from which the mesh numbers its nodes, with no IPv4-mapped prefix and
none written twice. Prefixes may overlap, and an address inside any of them is
inside the overlay. A node's `addresses` lists any number of entries of either
family in any mix, up to the
[limit of the whole document](design/limits.md#configuration-bounds). An empty
`overlay` or `addresses` array is refused, so a document that signs none leaves
the member out. The order of both lists is kept in the signed document, as the
order of nodes and endpoints is, so two orderings of one allocation are two
snapshots with two digests.

| Field     | Meaning                                                                  |
| --------- | ------------------------------------------------------------------------ |
| `address` | An address, or a masked prefix for a range of them                       |
| `shared`  | `true` where other nodes may list the same entry, and left out otherwise |

This canonical JSON line signs one address of each family for a node:

```text
{"nodes":[{"addresses":[{"address":"192.0.2.10"},{"address":"2001:db8::10"}],"endpoints":[],"key":"MCowBQYDK2VwAyEAO2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik=","name":"example/gateway"},{"endpoints":[],"name":"example/my-laptop"}],"overlay":["192.0.2.0/24","2001:db8::/48"]}
```

In this one the gateway holds a range and the laptop one address inside it, with
the keys left out:

```text
{"nodes":[{"addresses":[{"address":"192.0.2.0/25"}],"endpoints":[],"name":"example/gateway"},{"addresses":[{"address":"192.0.2.10"}],"endpoints":[],"name":"example/my-laptop"}],"overlay":["192.0.2.0/24"]}
```

An address belongs to the node that lists the longest entry containing it, and
to each node that lists that entry where it is shared, so `192.0.2.10` is the
laptop's and the rest of `192.0.2.0/25` the gateway's. Here both nodes hold the
same address:

```text
{"nodes":[{"addresses":[{"address":"2001:db8::53","shared":true}],"endpoints":[],"name":"example/gateway"},{"addresses":[{"address":"2001:db8::53","shared":true}],"endpoints":[],"name":"example/my-laptop"}],"overlay":["2001:db8::/48"]}
```

An address must be a canonical IP literal with no zone, port or IPv4-mapped
form. A range must be a canonical masked prefix under the same rules, and one
address is written without a prefix length. Each entry must lie whole inside one
signed overlay prefix, and entries without an overlay are refused. Entries may
lie inside each other, on one node or on several. One node may not list an entry
twice. Two nodes may list the same entry, nodes of different organizations
included, only where every node that lists it marks it shared. A `shared`
written `false` is not canonical and is refused.

An offer that gives one entry to two nodes without that mark on each is refused
as a whole, keeping any held snapshot. The
[reason](#the-reason-of-a-refused-file) names the entry and both nodes. Where a
held snapshot goes on serving, the `trust.refused` event and the JSON of the
trust status also give the address family and both nodes as fields of their own.

An allocation attests an address only to an admitted keyed identity of a node
the address belongs to. The entry of a node with no key still takes its
addresses out of a range around it, so they are not attested to the range's
node. Routes, reachability and a successful exchange do not grant ownership.
Prefix admission remains separate work.

A daemon refuses a document that holds a member it does not know, as a whole,
and retains its held snapshot.

## What is refused

The authored document is refused when its JSON is not an object with a `nodes`
list, a member is unknown or duplicated, any JSON value is `null`, or a node or
endpoint violates the field rules above. Node names must be canonical and unique
under ASCII case folding. An endpoint's `id` must be a PrintableString and
unique within its node under ASCII case folding. Every key must be canonical
padded base64 DER SPKI for a valid Ed25519 point or one of the three ML-DSA
parameter sets. A `key` is Ed25519 only. Ports must be between 1 and 65535. A
literal address must be canonical and match its endpoint's family.

The running daemon also refuses to start without an eligible authority, a
verified snapshot or a local identity the selected snapshot admits. It refuses
an unreadable `trust.store`. A reload refuses a candidate it cannot verify or
apply where the trust order requires it, retaining the serving snapshot.
[Signed documents and running nodes](#signed-documents-and-running-nodes)
describes the stored selection.

A signer and daemons from before the
[input limits](design/limits.md#configuration-bounds) accept a document over one
of them, such as one of more than 524,288 endpoints, and a daemon with the
limits refuses a `trust.store` that holds such a snapshot. Upgrade a mesh whose
document is over a limit while its old signer and daemons still run:

1. Sign a successor within the limits with the old `trust sign --previous`.
2. Confirm on every node that the trust status shows the successor's height and
   digest and that the log has its `trust store written` line.
3. Then upgrade the signer and the daemons.

A node that starts with the limits on a store over one of them is stranded. Its
start is refused as unreadable (D14), under the NixOS module systemd starts it
again every 5 seconds with the same result, and it takes no reload until a start
succeeds. `trust reset` refuses the store as well, and `trust sign --previous`
cannot read the signed file of such a snapshot as its parent. Where a successor
within the limits exists, as for a node that missed it and restarted on the new
daemon, run the previous release on that node until its trust status and log
show that it applied and stored the successor, then start the new one again.
Removing `trust.store` by hand is the way out only where the old daemon cannot
be used to accept and store such a successor. That loses the held snapshot, the
mesh it pins, the height a later file must reach and the list of compromised
authority keys, apart from those `auth.revoked` repeats, so the node takes the
next verified file of any mesh as its first. A new mesh, signed with
`trust init` under a new admin state, then replaces the old one.

### The reason of a refused file

A signed file that does not verify is refused with one reason, the same in the
errors of `trust show`, `trust verify` and `trust reset`, in the error of a
refused start or reload, in the `trust.refused` event and in the trust status. A
file that cannot be read whole is `absent`, `over 64 MiB` or `unreadable`, an
unreadable one followed by the system's own text, as in
`unreadable: permission denied` or `unreadable: is a directory`. The daemon and
`trust reset` give it as `configured file absent` and the like, and the commands
after the file's path. Where no authority key verifies the signature, the reason
says so and repeats nothing the file holds. A file signed for an algorithm that
no eligible authority key has, one configured and not compromised, is named as
that, since a signer key of the wrong type is the likely mistake. Every other
file that is not a whole signed envelope is named
`trust: signed file is not a whole COSE_Sign1 envelope`, which tells neither
where it breaks nor how long any part of it is. After a good signature the
reason is the text of the check that failed, with the node and the entry it
names. A long one loses its [middle](design/limits.md#configuration-bounds).
Where two nodes hold one address or range and their names do not fit whole, each
name keeps its start and its end, and the reason gives the place of each node in
the document as `nodes[<number>]`, counted from 0.

A stored signer that is compromised (D24) or below `auth.floor` (D25) comes
first in the [trust order](#order-and-refusals), and the event and the status
then give that reason in place of the file's. At D24 the error of a refused
reload still gives the file's, and so does the warning of a start that goes on
with the held snapshot. At D25 the error names the floor alone. A refusal that
comes earlier still in that order, such as a configuration check that fails,
hides the file's reason until it is repaired.

A file that verifies can be refused for what the node holds or how it is
configured. These reasons are in the event and the status of a running daemon,
and in the error of a refused start or reload:

| Reason                         | What it says                                                                                                     |
| ------------------------------ | ---------------------------------------------------------------------------------------------------------------- |
| `file of another mesh`         | The file names another mesh than the stored snapshot (D12)                                                       |
| `conflict`                     | The file has the stored height and another digest (D5, D23)                                                      |
| `parent`                       | The file is one height above the stored snapshot and names another parent (D6, D23)                              |
| `older`                        | The file is below the stored height (D4, D22). The rest of the load applies, so no error gives it                |
| `stored signer compromised`    | The stored snapshot's signer is a compromised key (D24). The error adds `file of another mesh` where it holds    |
| `stored signer below floor`    | The stored snapshot's signer is below `auth.floor` (D25). The error names the family and the floor               |
| `signer below floor`           | The file's signer is below `auth.floor` (D26). The error names the file, the family and the floor                |
| `config error`, `reload error` | The configuration, or a check of it against the snapshot, failed. The error gives the check, no trust event does |

## Order and refusals

Every startup and reload uses the same ordered load. The configuration must
parse and name at least one authority key before store access or any tun
construction. A key in both `auth.authority` (K) and `auth.revoked` (E) is
refused before a store read. A present unreadable or unsupported-layout store
refuses a start byte for byte unchanged, before checking whether E would exceed
the stored list's 64-key cap. The store's held snapshot S verifies under its
recorded signer k, not under K. An S whose k is in none of K, L and E, as after
k left `auth.authority` without being declared compromised, keeps a held
snapshot's place in the order, which a write of `trust.store` alone can arrange
([R1.11](design/trust-residual-tradeoffs.md#r111-a-store-that-vouches-for-itself)).
A trust load whose outcome keeps such an S warns
`trust snapshot in force has a signer in neither auth.authority nor the compromised keys`
with `store`, `row`, `height`, `digest` and `signer`, judged under the
configuration that load read. A reload that takes a file and then fails at a
later step keeps the earlier S without this warning. The status
`stored_signer_status`, judged under the configuration in force, reads
`signer not listed` while such an S is held. The configured file F verifies
under K excluding the union of the stored compromised-key list L and proposed E.
A key of K equal to a record key in S or authenticated F refuses the
configuration. Only a signature-verified F has its payload decoded. Only a fully
verified F contributes offered height and digest to diagnostics.

The loader checks the rest of the configuration against the snapshot it would
serve. A failing local node, key, endpoint or other membership check refuses the
load, without publishing F. A valid older F leaves S serving while the rest of a
valid reload applies, with a refusal diagnostic. An equal F keeps S, including
its read time, and clears an earlier refusal. Where S's signer is in none of K,
L and E, an equal F takes its place instead: height and digest stay, the signer
and the read time are F's, and `trust.accepted` records it. Where that signer is
in L or E, the recovery below decides on an equal F too. A conflicting digest at
the same height, wrong previous digest or verified file of another mesh fails a
reload whole. A foreign-mesh file also refuses a start while leaving S on disk.
An absent or unverified F with a stored S can still allow a start on S, but
fails a reload. Such a start does not wait for F and serves S until a reload
reads F. It logs
`start serves the stored trust snapshot, since the trust file cannot be used` at
warn, with the `path` of F, the [reason](#the-reason-of-a-refused-file) and the
`height` and `digest` of S. A start refused by these rules has no running
status, debug view or trust event, so its error alone gives the reason.

For D5 (verified same-height conflict) or D6 (wrong-parent successor), the
daemon attempts to keep both signed snapshots and their verifying keys in
`trust.conflict` under its state directory. Other refusals, including D23, do
not write conflict evidence. This is one bounded evidence pair in total, at most
128 MiB plus 384 KiB and 16 bytes. A repeated refusal keeps the pair where both
snapshots have the digest and the signer of those in it. Any other D5 or D6
replaces it. Copy `trust.conflict` before another file is offered. The error of
the refused start or reload says whether the pair was written, was there
already, is not known durable or could not be kept, with the path. For a reload,
the `trust.evidence` event reports the path and offered height of a pair it
wrote, and `trust.evidence_failed` adds the persistence error as `reason`. A
reload that reads the same pair there records neither, unless syncing its
directory fails. A file that is missing or over the size limit is replaced. A
failed directory sync and any other failed read of the file record
`trust.evidence_failed`. Neither event changes the refusal or membership. The
file contains the full signed inventory and needs the same access restrictions
as `trust.store`.

The compromise list grows only at loads reaching its update step. Its keys are
excluded from F's authority selection even before its write becomes durable. A
compromised stored signer with a nonzero recorded floor can recover under a
verified file of the same mesh at or above the greater of that floor and its
configured height. Otherwise D24 retains S where allowed and reports its floor,
stored height, file-mesh and reset-readiness facts. The status gives them as
long as S serves, whatever row refuses a later load. It compares the stored
height with the signer's entry in the configuration in force, and a
`trust.refused` event with the one in the configuration its load read. A
verified foreign-mesh offer at D24 refuses a start and fails reload. An entry
expected to outlive a node's absence has no time-based expiry.

`auth.floor` names the least family of a snapshot's signer, `classical` by
default or `pq`. The family comes from the signer's public key: Ed25519, P-256
and P-384 are classical and ML-DSA is post-quantum. Under a `pq` floor a
verified F signed below it refuses a start and fails a reload whole (D26), which
also stops a recovery under such an F. A stored S signed below the floor refuses
a start, leaving S on disk, and fails a reload at every row that would keep S
rather than take F (D25). An equal F does not keep such an S, and a start whose
F cannot be stored does not fall back to it. A `pq` floor without a post-quantum
`auth.authority` key is a configuration error. The floor is read from the
configuration at each start and reload, and the store records none. A reload
raising it applies only in the same load as an F that meets it, and a reload
lowering it applies. A classical F still needs a configured authority key, its
signature, the mesh, the height, the previous digest and the compromised-key
list to pass. Replaying an older configuration with a lower floor is not
detected, as the
[residual tradeoffs](design/trust-residual-tradeoffs.md#r110-replaying-an-older-configuration)
describe.

A failed write, rename, directory sync or prepublication apply can leave
membership unchanged and a persistence or apply diagnostic. A failed directory
sync can leave a renamed image not known durable. A later `retable` or
`reborder` failure can leave a durable store image that was never published to
the running node. Neither case promises that the old image remains at the path.
The next start reads the image it finds and applies the ordered rules again. A
reload publishes its route and border changes before publishing a new serving
record, then fences session adoption and sweeps sessions the new document does
not admit. The remainder of [reloading](reloading.md) describes what else a
reload changes. The [residual tradeoffs](design/trust-residual-tradeoffs.md)
include restoration, first pin, persistence and memory limits.

## How a node uses it

At startup and on every reload, a node checks itself against the selected
document:

- The document must name `node` with a key.
- Every public half of `auth.keys` must match that node's `key` or its `keys`
  member under the same algorithm. Extra signed keys may be staged.
- Each `link.endpoints` entry must match an identified endpoint the document
  lists for that node, in the same family.
- Every node and endpoint `auth.aliases` names must be in the document. One it
  lacks refuses the start, and a reload logs it instead.

A configuration entry for `cost.extra`, `auth.aliases` or explicit `dial.to`
naming a keyless node is ignored with a log line at startup and reload. Other
missing peers and endpoints retain their distinct startup refusals and reload
diagnostics.

A reload closes every session whose peer the selected document drops or lists
under a different key, and an in-flight handshake cannot install a session
against the old membership. [Reloading](reloading.md) describes the rest.

`ranet3 status` reports the held snapshot's height and node, organization and
shared-key counts, with separate refusal and persistence facts. With
`auth.floor` set, it and `ranet3 debug trust` also name the signer's family and
the floor.

### IDs on the wire

On the wire, each side of a handshake names an endpoint in an ID payload. A
RANet3 node names itself by an X.501 distinguished name of O, CN and
serialNumber (`ID_DER_ASN1_DN`), unless `auth.aliases.local` gives it another ID
toward that peer, and a responder sends back the ID asked for, as below. The
other side reads the endpoint the ID names, looks it up in the document and
verifies the signature with that node's key (RFC 7427 with Ed25519, RFC 8420).
The ID only selects the endpoint, and the key always comes from the document. An
initiator that refuses the responder's ID or signature says so with
`AUTHENTICATION_FAILED` in the exchange that follows, and a RANet3 responder
then ends the session it had opened, or that IKE SA alone where the responder's
own rekey replaced it and kept it past its Delete, as
[Rekeying](design/protocol-deviations.md#rekeying) gives.

An ID names an endpoint when it is:

- a DN of O, CN and serialNumber
- an `ID_KEY_ID` whose octets spell the endpoint as `organization/name:serial`
- an `ID_IPV4_ADDR`, `ID_IPV6_ADDR`, `ID_FQDN`, `ID_RFC822_ADDR` or `ID_KEY_ID`
  that an entry of `auth.aliases.remote` matches, as the
  [configuration reference](configuration-reference.md#authaliases) describes

Any other ID is refused with `AUTHENTICATION_FAILED`: one no entry matches, an
address ID whose length is not that of its family, and an ID of another type. So
is an initiator whose ID names a node and no endpoint, such as a DN without
serialNumber. An address ID is never compared with the address the packet came
from.

An initiator asks for the endpoint it dials in IDr: by its DN where
`auth.aliases.remote` names it by no ID, by the 1 ID that names it, and not at
all where several do, since it cannot know which one the responder holds. It
accepts only an IDr that names the endpoint it dialed.

A responder answers as an endpoint the initiator asked for, or refuses with
`AUTHENTICATION_FAILED`. It never answers as another one.

- An IDr that names an endpoint, by its DN, by a key ID spelling it or through
  this node's own `auth.aliases.remote`, is answered as that endpoint when it is
  one of this node's endpoints of the family the request arrived in, and refused
  otherwise. This holds even where `auth.aliases.local` presents the same ID.
- With no IDr, or one that names no endpoint and holds an ID
  `auth.aliases.local` presents to some peer, the responder answers as its 1
  endpoint of the family the request arrived in.
- Any other IDr is refused.

The responder sends back the ID asked for, a DN in its own encoding. With no IDr
it sends the ID `auth.aliases.local` presents to the initiator, or else its DN.
Each end records which ID named its peer in an `ike.id.resolved` event, as
[debugging](development/debug.md#events) describes.

### Families

A local endpoint dials only remote endpoints of its own family, so a responder
takes a handshake only where the families agree. Once the initiator's signature
verifies, the responder refuses with `AUTHENTICATION_FAILED`:

- an initiator whose ID names an endpoint the document lists in the other family
  than the one the request arrived in
- an IDr naming one of this node's endpoints of the other family
- a request it would answer by family when this node's `link.endpoints` holds
  none or more than 1 entry of that family

A node with 1 IPv4 endpoint therefore refuses a request that reaches it over
IPv6, with or without an IDr. A request from an IPv4-mapped address counts as
IPv4. A node with 2 endpoints in 1 family still answers as either of them a peer
that asks for it in IDr, as a RANet3 peer does unless its `auth.aliases.remote`
names that endpoint by several IDs.

## Key files

`auth.keys` is a nonempty list of PKCS8 PEM private key files, one file for each
distinct algorithm. Ed25519 matches `key` or an entry of `keys`. An ML-DSA-44,
-65 or -87 seed-form key matches an entry of `keys` with the same algorithm.
Expanded-only and seed-plus-expanded ML-DSA files are refused. Each file has one
PEM `PRIVATE KEY` block and is bounded to 65536 bytes. IKE signs its AUTH
payload with the key
[the configured-order rule](configuration-reference.md#capcryptoike) of
`cap.crypto.ike.sig` selects, and verifies the peer's AUTH with the key of its
record of the algorithm that AUTH names. The list holds Ed25519 alone by
default, so an enrolled ML-DSA key authenticates IKE only where the list names
its set, and a node with ML-DSA keys alone completes IKE_AUTH only under such a
list. Enrolling a key says that the node holds it, not that its list takes the
algorithm. GOFIPS140=v1.0.0 refuses ML-DSA local keys and enrolled public keys
because that cryptographic module does not provide ML-DSA. GOFIPS140=v1.26.0
supports all three parameter sets.

`auth.authority` holds the public key of a signer of the COSE_Sign1 file, not
the node's private key. Its keys are canonical padded base64 DER
SubjectPublicKeyInfo of type Ed25519, P-256, P-384, ML-DSA-44, ML-DSA-65 or
ML-DSA-87, as the
[configuration reference](configuration-reference.md#authority-keys) describes.
[Signed trust commands](cli.md#signed-trust-commands) describes generating an
authority key and signing the initial document and its successor.

OpenSSL writes a node's key and its public half:

```sh
openssl genpkey -algorithm ed25519 -out key.pem
openssl pkey -in key.pem -pubout -outform DER > pub.der
openssl base64 -A -in pub.der
```

The last command prints the padded base64 value for the node's `key` field.

## A document for 2 nodes

The 2 nodes of [a site behind each node](sites.md), `example/alpha` and
`example/bravo`, read 1 signed snapshot that names both. Each host writes its
own key with the commands above. Keep `key.pem` at its `auth.keys` path. Replace
each placeholder below with the public key printed on that node's host. Each
endpoint holds that host's address on the network between the nodes and the
`link.port` of [the service example](service.md):

```text
{"nodes":[{"endpoints":[{"address":"192.0.2.1","family":"ip4","id":"0","port":13000}],"key":"<alpha public key>","name":"example/alpha"},{"endpoints":[{"address":"192.0.2.2","family":"ip4","id":"0","port":13000}],"key":"<bravo public key>","name":"example/bravo"}]}
```

Save that single line as `document.json`, without a trailing newline. On a
separate signing system, generate an authority key, distinct from both node
keys, as [signed trust commands](cli.md#signed-trust-commands) describes:

```sh
ranet3 key generate --type ed25519 --out authority.pem > authority.pub
```

Sign the authored document into a new mesh named `example` and verify the
resulting snapshot:

```sh
mkdir backup
ranet3 trust init document.json --mesh example --key authority.pem --backup backup --out trust.cose
ranet3 trust verify trust.cose --authority "$(cat authority.pub)"
```

`key generate` and `--out` refuse an existing file. `authority.pem` stays
outside the [admin state](#admin-state), which records only its public key.
`backup` here shares the signing system's disk, so put it on another device to
guard against losing that disk. Install the same `trust.cose` at both hosts'
`auth.trust` paths and replace the service example's sample `auth.authority`
with the public key in `authority.pub`. Keep the authority private key on the
signing system, not on either node. This initializes a new mesh, not a
replacement for an existing node's `trust.store`.
[Trust order](#order-and-refusals) governs later loads.

To change the membership, edit `document.json` and sign its successor against
the snapshot both hosts hold:

```sh
ranet3 trust sign document.json --mesh example --key authority.pem --previous trust.cose --out trust-2.cose
ranet3 trust verify trust-2.cose --authority "$(cat authority.pub)"
```

Enrollment alone does not rotate a running node's key material: a reload adding
or removing a local key is refused and needs a restart.

## Keep it private

Store both private keys with mode 0600 outside version control, and keep the
admin state, which can hold the signer, on the signing machine. The
[NixOS and nix-darwin modules](service.md) refuse a `settings.auth.keys` in the
Nix store. The signed file and `trust.store` contain no private key, but can
expose node names and addresses. The repository's `.gitignore` excludes
`trust.cose` and root-level `.pem` files, not arbitrary copies at other paths.
Do not commit a real signed document or state directory.

A power loss or a kill during a write can leave a staging file in the same
directory, which nothing reads or removes later. `.authority.key.*` in an admin
state and `.<name>.*` beside the `--out` file of `key generate` can hold the
whole private key, so delete them once `authority.key` or that file is in place.
Where init stopped before `authority.key` was in place, remove the admin state
as [Admin state](#admin-state) gives. If a key file already in use was lost,
keep its staging file: it can be the last copy. `trust.store.tmp.*` and
`trust.conflict.tmp.*` in the state directory hold no private key. Delete those
while the daemon is stopped.
