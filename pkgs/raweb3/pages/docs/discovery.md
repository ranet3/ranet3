---
# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: CC-BY-4.0
title: "LAN discovery"
description: "Signed IPv4 link discovery, what it shows, and its limits."
created: 2026-11-30
updated: 2026-12-17
order: 42
---

LAN discovery finds only nodes in the local node's own organization in the
selected signed [trust document](trust.md) on the same IPv4 link. It is off
unless `link.discover = true`. It runs on Linux and macOS, not on other
platforms. It finds and displays peers, but does not dial them, open a session,
move an existing session, or carry their traffic. No handoff time follows from a
discovered entry. Configure `dial.to` or `dial.all` and the node's normal
endpoints to establish sessions.

Discovery runs only while the node is on the mesh. The `ranet3 down` command
stops it, as
[taking a node off the mesh](control-socket.md#taking-a-node-off-the-mesh)
describes. With `link.discover` on, `ranet3 debug discovery` then gives the
reason `this node is off the mesh`, and with it off the reason stays `off`.

## Links and sockets

The fixed discovery port is UDP **49472**. The host firewall must admit it in
both directions on the discovery links. With `networking.ranet3.openFirewall`,
the NixOS module opens it when `link.discover` is on. The node still sends IKE
and ESP on `link.port`. That port cannot be 49472. Discovery is IPv4 only.

An eligible link is up, outside the mesh, broadcast-capable, not loopback or
point-to-point, and has an IPv4 prefix of length 30 or less in the network
watch. The source of a send is the first address in that watch's sorted order
among the eligible prefixes on that link. Each send names that link and source,
uses TTL 255, and queries the limited broadcast address. An answer is unicast to
the source address and port of an accepted query on the link where it arrived. A
missing arrival TTL or interface and a packet that crossed a router are refused.
A link that isolates its clients, a host firewall that blocks UDP 49472, or a
link that drops broadcasts cannot carry this discovery.

## Schedule and entries

When discovery starts at daemon startup, after `ranet3 up`, or when a reload
turns it on, each eligible link begins a burst of 3 queries. After that, only a
newly eligible link or one whose name, interface index, source address or
ordered list of eligible IPv4 prefixes changes starts a new burst. Other links
keep their schedules. The first query is due in 20 to 120 ms, the second 1
second after the first attempt, and the third 2 seconds after the second
attempt.

Ordinary queries follow at intervals of 4 to 6 minutes. Each attempt counts even
if the send fails. On its sixth ordinary attempt without a fresh, accepted
message, the link turns sparse and asks every 8 to 12 minutes. A fresh, accepted
query or answer resets the count on that link and makes a sparse link ordinary
again, with its next query due in 4 to 6 minutes. Each link allows at most 3
reply attempts per source address in 10 seconds. A new burst resets that limit.

A fresh, accepted query or answer refreshes the peer's entry for 24 minutes.
That covers two of the longest sparse intervals, so the entry survives one lost
exchange. While the verification cache holds a datagram, an exact duplicate
neither refreshes the entry nor receives another answer. A change of trust
document replaces the cache, so the same datagram can verify again if it is
still timely and the peer remains eligible.

The `ranet3 debug discovery` command shows each link, its schedule, counters and
live entries. Each entry gives the time and age of the last datagram that
refreshed it. The LAN column of `ranet3 peers` shows the address beside a
configured peer, including a row `dial.all` generated. Neither output says the
address is a reachable IKE endpoint.

Every query and answer is exactly 128 octets and signed by the sending node's
Ed25519 device key, the one its record in the signed document enrolls. Discovery
takes no other algorithm, since an ML-DSA signature does not fit the datagram.
Verification binds the node, its tag, the reported source and port, the mesh ID,
and the time. The recipient checks the packet's actual source, arrival
interface, and TTL against its current link before accepting it. A datagram
whose TTL is not 255 crossed a router, and is refused as `wrong ttl` before
anything else. A link takes in at most 64 other datagrams a second, and 64 at
once, before the recipient reads that link's current state for them, and counts
the rest as `arrival rate exceeded` in `ranet3 debug discovery`. Any host on the
link can fill that limit and delay discovery there. A known tag, valid source
and valid time with an invalid signature is verified again on a repeat. Only a
verified exact datagram is cached. A sender with a heard tag can therefore send
forged-source invalid signatures to fill a link's verification bucket and delay
discovery there. A copy of a real message can pass for up to 120 seconds after
its timestamp, subject to the recipient's cache and rate limits. The tag framing
relies on the record's Ed25519 key format.

## Visibility and shared keys

The signature identifies its key to anyone who holds the record's public key,
across links and tag epochs. The tag hides nothing from a holder of a signed
snapshot, including a former member. A party without a key still sees a node's
presence, its discovery and transport ports, a tag, and a clock to the second.
Discovery is not anonymous or encrypted.

Only records that enroll an Ed25519 key take part, so a node whose record
enrolls ML-DSA keys alone is neither found nor answered. Records sharing one
Ed25519 key with another record do not take part either. If this node's key is
shared, discovery stays off and warns without stopping the daemon. Discovery
also stays off while `auth.keys` holds no Ed25519 key, while this node's record
enrolls none, or while
[`cap.crypto.ike.sig`](configuration-reference.md#capcryptoike) leaves out
`ed25519`, as it always does under `pq.sig = required`, since this node then
refuses Ed25519 authentication. Adding an Ed25519 key to `auth.keys` takes a
restart, as any change of `auth.keys` does. A signing key that does not match
the local record or a missing selected snapshot also keeps discovery off. On
macOS, enabled or unreadable IPv4 forwarding also closes discovery. The
forwarding check immediately before a send is not atomic with that send. A
concurrent change can affect that datagram. These platform refusals and socket
bind or read errors retry every 10 seconds. Other closed reasons, except a
missing Ed25519 key in `auth.keys` and a node off the mesh, retry after a
corrected configuration or trust document is reloaded. Its reason appears in
`ranet3 debug discovery`. Sharing a key still has the separate
[IKE-level limits](trust.md#node) of community peering.

Discovery follows a newly selected signed document, discards entries whose node
is no longer eligible, and forgets the old datagram cache. Turning it off closes
its socket and drops all entries. Neither change alters an established session.
No IPv6 discovery, isolated-client workaround, or roaming handoff is implemented
here.
