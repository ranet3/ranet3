---
# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: CC-BY-4.0
title: "Trust document residual tradeoffs"
description: "Security and availability limits of signed membership, recovery and the store."
created: 2026-11-28
updated: 2026-12-15
order: 15
---

A verified [trust snapshot](../trust.md) selects membership, but does not settle
availability, deployment authorization or the memory of every possible input.
These are the remaining tradeoffs. The historical input probe and the inferred
sizing figures below are not measurements of the signed daemon at its maximum
input. The named source files describe the implementation. A source assertion is
not evidence of a running node or of a durable machine-crash result.

## R1.1: memory before and after verification

A file up to 64 MiB can be read before its signature is known. A historical
probe of a different record layout measured 127.9 MiB in outer payload copies.
Its roughly 256 MiB pre-signature copying figure was inferred from the file,
outer copies and signature structure. Roughly 128 MiB for the file plus the
signature structure with slice-based outer decoding is another inference, not a
measured current-process peak. The probe also measured 473.6 MiB of decoded
records and 720.5 MiB taken from the system after verification on its own
8,384,000-endpoint input. Its 0.9 to 1.1 GiB two-snapshot sizing figure is an
estimate before index and runtime headroom, not a resident-memory bound. The
file cap and signature-before-payload order bound what an unauthenticated writer
can make the loader decode, but do not promise that a host or phone fits a
particular memory budget. After verification, the readers count the nodes,
endpoints and overlay addresses of the document and the keys of each node before
they decode one. That bounds how many entries a trusted signer can make the
loader hold, and the file cap bounds their text, but it is no bound on memory.
[Limits](limits.md#configuration-bounds) gives the peak RSS measured for a first
start and for a reload beside the held snapshot, at most 1,467 MiB for the
documents measured within the limits, and a document not measured may take more.
Two tests record a peak, with no bound asserted. `TestPeakMemory` records the
isolated peak RSS of a process that verifies and indexes a signed file at the
file and endpoint limits, and of the same process once it holds a second such
snapshot. `TestHostMapMaxEntries` records the isolated peak RSS of a process
that builds the `trust.Index` of 262,144 overlay addresses, the most a document
holds, for each of the three documents that page gives. Sources:
`pkgs/ranet3/trust/verify.go`, `pkgs/ranet3/trust/peak_memory_test.go`,
`pkgs/ranet3/internal/client/truststate.go`,
[limits](limits.md#configuration-bounds). Evidence: historical probe
measurements, design arithmetic, the measured loads and the two tests.

Contract: TD:101,361-367.

## R1.2: older or missing stored trust

The stored image records the accepted snapshot, its verifying signer, the mesh
pin and the list of compromised keys. Restoring an older image can lose later
entries of that list and a higher height. Losing the image altogether also loses
the pin, height and list, exposing a later start to a different first verified
mesh or older trust. Keeping each declared compromise in independently
authorized configuration across reinstall and rollback narrows that risk only at
loads that reach the list-update step. It cannot make an older image retain lost
history. Sources: `pkgs/ranet3/internal/client/truststate.go`,
[trust order](../trust.md#order-and-refusals). Evidence: ordered store rules and
isolated local store tests. Restoration in a deployment remains unverified.

Contract: TD:276,288-290,329,471-473,610-612.

## R1.3: recovery height selection

A compromised signer's recovery height set below the intended good snapshot can
admit an older snapshot a remaining key once signed, temporarily readmitting
nodes it removed. A height above available files can leave a node at D24 on its
stored snapshot. A recorded floor can rise but not fall. Later correct files do
not undo an earlier period with the wrong membership. Recovery needs a nonzero
recorded floor. The bound is the larger of the recorded floor and current entry
height, and recovery remains in the original mesh. Sources:
`pkgs/ranet3/trust/order.go`, [trust order](../trust.md#order-and-refusals).
Evidence: order rules and local synthetic decisions. No fleet convergence
result.

Contract: TD:200-201,319-329.

## R1.4: first mesh pin

Before authenticated enrollment tickets exist, the first snapshot verified by an
admitted authority pins the mesh. A first start on a valid but unintended mesh
therefore keeps that mesh for later loads. Another ordinary signed file does not
move it. Reset is not a general correction for an uncompromised stored signer.
The ticket that would supply the expected mesh belongs to later enrollment work.
Sources: `pkgs/ranet3/internal/client/truststate.go`,
[trust order](../trust.md#order-and-refusals). Evidence: specified first-pin
rule and isolated source assertions, not deployed enrollment.

Contract: TD:333-340,448,618.

## R1.5: the 65th compromise

The list accepts a 64th distinct compromised authority key, but a 65th is
refused before its key is recorded. An entry refused at this early step is not
retained. A real 65th compromise cannot be admitted while preserving the first
64. The cap bounds store state rather than resolving that availability and
security conflict. Sources: `pkgs/ranet3/trust/order.go`,
`pkgs/ranet3/internal/client/truststate.go`,
[trust order](../trust.md#order-and-refusals). Evidence: local cap and order
assertions, not a deployed compromise response.

Contract: TD:144-153,194,604.

## R1.6: a stored image not serving

A failure at directory sync after a rename can leave the replacement image at
the path without a durability guarantee. Separately, a successful durable
snapshot write can precede failed `retable` or `reborder` before publication,
leaving a durable image not applied to the running membership. A later start can
read the path image under its own order checks, rather than assume the prior
serving snapshot is still on disk. Write, file-sync and rename failures before
replacement leave the previous path image. Prepublication failure keeps the old
serving membership selected but does not guarantee that the client keeps running
after [a border readback failure](../reloading.md#prepublication-failures), or
that the store's path is unchanged. Sources:
`pkgs/ranet3/internal/client/truststate.go`,
`pkgs/ranet3/internal/client/reload.go`,
[trust order](../trust.md#order-and-refusals). Evidence: isolated writer-stage
assertions and source ordering, not crash durability or a complete running
consumer sequence.

Contract: TD:167-172,454,608-609.

## R1.7: a foreign-mesh file

A valid signed file naming another mesh fails a pinned node's reload whole.
Unlike a [failed border readback](../reloading.md#prepublication-failures), this
refusal precedes border application, so the running node keeps its former
membership and sessions. A start with that file refuses to run, although its
prior stored snapshot stays on disk. This avoids silently applying a different
mesh's policy but makes an incorrect file an availability failure. Sources:
`pkgs/ranet3/trust/order.go`, `pkgs/ranet3/internal/client/reload.go`,
[trust order](../trust.md#order-and-refusals). Evidence: specified refusal
semantics and local signed-input assertions. No live activation result.

Contract: TD:471,616.

## R1.8: unreadable store

An unreadable store refuses start and remains byte for byte unchanged. The
refusal preserves existing trust facts instead of silently starting fresh, but
the daemon cannot start from it. Losing the store separately loses its pin,
accepted height and compromised-key list. Sources:
`pkgs/ranet3/internal/client/truststate.go`,
[trust order](../trust.md#order-and-refusals). Evidence: D14 source contract and
isolated byte-preservation checks.

Contract: TD:473,610-611.

## R1.9: no expiry or prefix admission

A signed snapshot has no expiry: elapsed time alone does not stop its membership
from serving. A compromised-key declaration does not expire after a month
either, even if an offline node was expected back by then. The snapshot can
allocate
[overlay addresses and ranges to each node](../trust.md#host-addresses). It
grants no prefix admission. These choices preserve an offline node's chance to
recover only when the declaration still reaches it, and leave stale-but-valid
membership and prefix control as separate risks. Sources:
`pkgs/ranet3/trust/order.go`, [trust order](../trust.md#order-and-refusals),
[limits](limits.md#configuration-bounds). Evidence: protocol and source rules,
not a signed Nix, host-network or platform result.

Contract: TD:47,126,323-324,575,384.

## R1.10: replaying an older configuration

`auth.floor` and `auth.authority` are read from the local configuration at each
start and reload, and the store records no floor or family. A configuration
restored with a lower floor or an older authority list admits what that
configuration admits, including a classically signed successor once the floor is
lowered. Snapshot rollback stays covered by the height, previous digest, order
and compromised-key checks, so an older snapshot does not become current. The
local configuration is not signed, and no local check tells a replayed
configuration from an intended one. An authenticated monotonic configuration
source could address this for managed deployments, and none exists. Sources:
`pkgs/ranet3/internal/config/authority.go`,
`pkgs/ranet3/internal/client/truststate.go`,
[trust order](../trust.md#order-and-refusals). Evidence: local start, reload,
recovery and reset tests under each ML-DSA parameter set, not a deployment.

## R1.11: a store that vouches for itself

The store verifies its held snapshot under the signer it records, not under
`auth.authority`, and keeps a snapshot whose signer neither `auth.authority` nor
the compromised-key list names, as it must once an authority key is retired. A
process that can write the state directory can therefore install a snapshot
under its own key, with the mesh identifier of a valid file, which is not
secret, any membership, the local node's included, and a height above every
valid file. From the next start each valid file is refused as older, and the
snapshot outlasts a configuration deployed again from elsewhere, which does not
rewrite the state directory. That process can also read `auth.keys` and edit the
configuration, which makes this a limit of defense in depth rather than a path
open to a peer. A load that keeps such a snapshot warns, and the status reads
`stored_signer_status: signer not listed`
([trust order](../trust.md#order-and-refusals)). Listing that signer in
`auth.revoked` at the height of the current valid file declares it compromised,
and the file then recovers the store as for any compromised signer. Deleting the
store also ends it, at the cost R1.2 gives. Sources:
`pkgs/ranet3/trust/store.go`, `pkgs/ranet3/internal/client/truststate.go`,
`pkgs/ranet3/internal/client/trustsigner.go`. Evidence: local start, reload and
recovery tests on a store under a key no configuration names, not a deployment.

These eleven risks are not eleven completed qualification rows. Four isolated
membership/reset consumer tests passed on the signed Trust D source. Complete
public start/reload/reset, status/debug/events and command consumers, concurrent
publication and adoption, signed Nix inputs, native and platform confinement,
and peak-memory measurement remain separate. None of the historical probe
figures establishes a current peak or a small-device budget.
