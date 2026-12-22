---
# SPDX-FileCopyrightText: 2026 Nick Cao
# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: MIT AND CC-BY-4.0
title: "Testing"
description: "The unit and property tests, the fuzz targets, the root-only tests, the Nix checks and CI, the VM tests and the benchmarks."
created: 2026-08-17
updated: 2026-12-23
order: 20
---

The `go test` commands run from `pkgs/ranet3`, where the Go module is, and
everything else from the root of the repository.

```sh
go test ./... -race
```

macOS has no mount namespace to bind a resolv.conf of a test's own in, so the
resolver tests of `internal/underlay` and `internal/client` there stop at a
query's socket rather than a whole lookup, and need no root.

## Tests on a fake clock

Most of `ike`'s tests open their hubs and sockets on `transport`'s network in
memory rather than on the host's loopback, and run in a
[`testing/synctest`](https://pkg.go.dev/testing/synctest) bubble, so a
retransmission timer, a lifetime or a read deadline costs no real time. A bubble
still running past a bound in real time fails its test by name, so a test that
never blocks ends there rather than at `go test`'s timeout. The network delivers
a datagram to what holds the port it is sent to, whole, copied and in order,
keeps it until it is read, and refuses a send to port 0 from an open hub or
socket with EINVAL, the answer Linux gives in
[`ipv4/udp.c`](https://github.com/torvalds/linux/blob/940de590b839f71d6dc846160534bf202401b8b7/net/ipv4/udp.c#L1296)
and
[`ipv6/udp.c`](https://github.com/torvalds/linux/blob/940de590b839f71d6dc846160534bf202401b8b7/net/ipv6/udp.c#L1562).
A mux on it reads a path MTU of 65535 for IPv4 and 65536 for IPv6 with DF set,
what a mux reads over Linux's
[loopback](https://github.com/torvalds/linux/blob/940de590b839f71d6dc846160534bf202401b8b7/drivers/net/loopback.c#L202)
once IPv4's is
[capped](https://github.com/torvalds/linux/blob/940de590b839f71d6dc846160534bf202401b8b7/include/net/ip.h#L500),
and no send is refused for its size. A hub on it reads into buffers of its pool,
consecutive datagrams of one source sharing one while they fit, refuses a
datagram past 64 KiB as truncated, and overwrites each buffer that goes back to
the pool, so a packet read past its batch's release reads changed bytes once its
buffer goes back or is read into again. A property test in `transport` runs
drawn scripts on the network and on loopback and compares what each hub and
socket received. GRO and GSO, ICMP errors, the path MTU of a real route, the
source an endpoint is pinned to, the socket mark and connected sockets stay with
`transport`'s tests over real sockets, the root tests below and the VM tests. A
test joins every goroutine it starts at cleanup. A test stays on the real clock
where a goroutine of its session waits for a lock another holds across a timer,
or where its subtests share their parent's hub, and on loopback where it reads
the host's path MTU or the source address the kernel picks. The daemon links
none of the network, which `go-lint` checks.

## Root tests on Linux

The unit tests need no privileges, except for the root tests, which skip unless
run as root. Most of them move a thread of their own into a network namespace
they unshare, and refuse to continue unless it is empty. The
[`netlink` check](#nix-checks) runs them.

`internal/client`'s `TestSetEgressReadyMovesTheMeshBeforeTheAnnouncement`,
`TestAdvertisedEgressWaitsOnReadyAndTheAnnouncement` and
`TestModeTwoEgressFollowsTheAnnouncementWithNoEgressSegment` build the mesh with
`netstack.NewOnDevice` over a device of the test's own, and judge what it
egresses by the packets that device received, so they need no root.
`TestTUNExitEgressesBothModesThroughItsOneTun`, the lab of both egress modes
through the exit's tun, makes a real tun and is a root test.

The `internal/client` tests the command below runs reach the kernel from
whatever thread a goroutine runs on. No single thread can be moved into a
namespace for them, so they take the namespace the test process started in. They
skip without root, and they fail in a namespace that holds a link that is up, an
address or a route. Run them in an empty namespace:

```sh
unshare -rn go test ./internal/client -run '^TestNode(GoingDown|RestartedWhileDown)|^TestSession(MovedUnderTheFloorHandsItsFragmentingOver|LowersItsBudgetAtTheRefusalOfItsOwnData)|^TestDialerTheHostHasNoRouteForDialsAtOnceWhenWoken$'
```

The `cmd/ranet3` tests whose names start with `TestDaemon` and that need root
start the daemon as `ranet3 daemon` does, so they take the namespace the same
way:

```sh
unshare -rn go test ./cmd/ranet3 -run '^TestDaemon'
```

`internal/underlay`'s `TestResolverQueryFollowsTheOverlayResolveRemoteIsHanded`
and `internal/client`'s `TestEndpointQueryFollowsTheOverlayInForceAcrossReloads`
look a name up through Go's resolver as the daemon does, and check the mark of
each query by the overlay the lookup is handed. Each starts a nameserver on lo
through `internal/dnstest` and binds a resolv.conf naming it over the
`/etc/resolv.conf` Go's resolver
[reads](https://github.com/golang/go/blob/go1.27.4/src/net/dnsclient_unix.go#L369),
in a mount namespace the whole process runs in. They skip without root and
refuse to start in init's network or mount namespace. Run them in namespaces of
their own:

```sh
unshare -rmn go test ./internal/underlay -run '^TestResolverQueryFollowsTheOverlayResolveRemoteIsHanded$'
unshare -rmn go test ./internal/client -run '^TestEndpointQueryFollowsTheOverlayInForceAcrossReloads$'
```

The signed-trust format, store, loader, public consumer, concurrent publication
and adoption checks own separate assertions. Isolated local membership and reset
tests are not running-daemon or signed Nix evidence. Peak-memory measurements
are separate from the design's sizing estimates. No root, native, Nix artifact
or platform test result follows from an offline unit test.

## The exit behavior suite

`internal/egress/egresstest` holds what every exit backend owes a leaf, whatever
platform carries it. It drives a backend through `egress.Exit` as the dataplane
does for a prefix `cap.egress` advertises: it hands the leaf's packets to
`Egress` while their family is ready and announced, reads what comes back toward
the leaf, and plays the server beyond the exit's uplink. A backend's tests run
it with an arm, which builds the backend, names the source classes it carries,
declares the NAT behaviors it lacks by its nature, each with its reason and the
row of [protocol deviations](../design/protocol-deviations.md) that records it,
and says whether it ends the leaf's TCP. An arm whose count of a source's flows
can leave a flow open and uncounted declares that too, with its reason and the
row of [limits](../design/limits.md) that records it. On such an arm the suite's
row for the share takes up to 2 more flows carried, each one the server read,
before the flow it expects the exit to refuse, and holds its later checks exact.
Each class runs on a network of its own, and each of the suite's rows in both
families. The `raweb3` check fails unless each row the kernel exit's arm
declares a limit under is the first cell of exactly 1 row of protocol
deviations, and the row it declares its count misses flows under is the first
cell of exactly 1 row of limits.

On Linux the suite builds 4 network namespaces, each new and empty and held by a
thread of its own:

- the leaf, behind a tun of its own whose packets the suite hands the exit, with
  a second address in each family, which no unbound socket takes as its source,
  for each source's share of the flows, for hairpinning, and in TCP for the
  other inside endpoint sending from the leaf's port, where the suite checks
  [port overloading and a changed mapping](../design/protocol-deviations.md#exit-translation)
- the exit, with the mesh's tun, a peer the mesh routes the leaf's addresses to,
  which writes what it carries into the leaf's tun, and an uplink with an MTU of
  1340 to the router
- the router, routing the exit's addresses, the leaf's overlay prefix back to
  the exit for `none`, and the server's addresses, and nothing else, with 2
  links to the server, one with an MTU of 1280
- the server, whose side drops each SYN without ACK to the simultaneous open's
  port

It skips without root. Run it in a namespace of its own:

```sh
unshare -rn go test ./internal/egress/kernel -run '^TestKernelExitPassesTheExitBehaviorSuite$'
unshare -rn go test ./internal/egress/egresstest
```

The userspace exit, the one macOS carries, runs the suite on Linux as well, with
the exit in the namespace the whole test process runs in, its mesh carrying only
what its nodes own, and every socket it opens checked against the `Prepare` it
was handed. A second process, whose bounding set holds no `CAP_NET_BIND_SERVICE`
and which opens no raw socket, runs it under Android's profile with the 2 limits
that profile declares beside Linux's. A carrier on loopback runs it against an
exit host in the same process, each packet of the exit's uplink carried whole in
a datagram of its own, as it runs against an exit on another host. `unshare` and
`setpriv` have to be on the path:

```sh
unshare -rn go test ./internal/egress/userspace -run '^TestUserspaceExit'
```

Against an exit on another host, whatever starts the two tests opens on each
host what the test there takes. On the suite's Linux host,
`TestUserspaceExitPassesTheSuiteOverTheCarrier` runs as root where
`RANET3_RIG_CARRIED` is set, and takes the carrier's datagram socket on
descriptor 3 and the wire's stream on descriptor 4. On the exit's host,
`TestUserspaceExitHostOverTheCarrier` runs as root where `RANET3_RIG_ETHERNET`
names the link to the suite's host, `RANET3_RIG_PEER` that host's IPv4 address,
and `RANET3_RIG_PORT` and `RANET3_RIG_CONTROL_PORT` the carrier's and the wire's
ports. On Linux it refuses a network namespace with a link up, an address or a
route at its start, as the runs above do, and on a Mac it runs only with
`RANET3_DARWIN_NETTEST` set too.

## Root tests on macOS

On macOS the root tests of `internal/kernel`, `internal/netstack`,
`internal/client`, `transport`, `control`, `internal/pf`,
`internal/egress/kernel` and `internal/egress/userspace/raw` run as root, and
only with `RANET3_DARWIN_NETTEST=1` set. They run against the real routing
socket, utuns, feth pairs, directories given a group only root may give, raw
sockets and pf, and the Mac that runs them may be on a live mesh. The pf tests
write only `com.apple/ranet3` and children of `com.apple` named `ranet3-` and a
suffix, skip where `com.apple/ranet3` holds anything already or the main ruleset
calls no child of `com.apple`, leave pf running as they found it, and fail one
that leaves the anchor holding anything or a reference of its own held. They
send datagrams up utuns of their own, from overlay and outside sources of the
documentation ranges to each utun's own address, and count each on the anchor's
rule that took it: a forged overlay source up an outside utun, an overlay source
up the mesh utun and through `lo0`, a carve-out and the gateway example of
[exemptions](../antispoof.md#a-gateways-site) through the daemon's own sets, a
pass of a later anchor, a reply to a flow from the outside utun's own address
that a later anchor's stateful `pass out` on the mesh utun lets in ahead of the
drop, and its drop where that state is if-bound, and an exemption under `utun*`
over a utun that comes after the first pass, whose exempt source is dropped
until a pass writes the exemption's rule for it. One sends the same reply to a
flow from the mesh utun's own address, which pf passes on the state and XNU's
check of the interface then drops, read in `netstat -s -p ip`. One sets pf's
skip flag on utuns of its own and clears it before it ends, and one loads filter
rules into the main ruleset and puts back the ones it found.

The kill switch's tests in `internal/kernel` write
[the rejects and the holds](../routing.md#the-kill-switch-on-macos) on `lo0` and
send at them, so for a few seconds the Mac's unbound traffic beyond its
connected networks is refused, which is why a run starts detached from the
session that started it. One test kills a helper, the test binary run again as
`TestDarwinSwitchCrashHelper`, with `SIGKILL`, and reads what the crash left.
The helper skips unless `RANET3_DARWIN_SWITCH_HELPER=1` is set, as the test sets
it. `TestDarwinBoundNameserverSocketLeavesByTheSelectedInterface` dials a socket
with the daemon's prepare toward a nameserver beyond the LAN, while the switch
passes, while it holds and after the crash, and toward one only a second utun
routes. That the resolver's own dial hands each query's socket toward a
nameserver outside the overlay that prepare is checked by `internal/underlay`'s
unit tests. Each test ends by deleting any reject an arm left at the switch's or
the overlay's keys, and checks that the host's table and defaults are as they
were.

A root test that needs an unscoped `::/0` adds one on a utun of its own only
where the host holds none, and the root tests delete a route or an address only
once they have shown it to be one they added. Where the host already holds, at a
key or an address a test reads before it writes, what that test would add or
delete, such as a reject on `lo0` at a key the kill switch writes, an unscoped
route out of another interface or an alias on `lo0`, the test skips with a
reason.

### The userspace exit's host ports

Two of the darwin tests of `internal/egress/userspace` below narrow the whole
Mac's automatic port range, from `net.inet.ip.portrange.first` to
`net.inet.ip.portrange.last`, to a window of 4 or 2048 ports, which they fill
with TCP sockets of their own on purpose. While it is narrowed, a socket of
either protocol that asks for no port range of its own, as a socket does by
default, takes its automatic port from that window. Once the window is full, the
first test reads an automatic TCP bind and an unbound TCP connect refused, and
the attack test reads an unbound TCP connect refused. Run them on a Mac nothing
else depends on while they run, and note what
`sysctl net.inet.ip.portrange.first net.inet.ip.portrange.last` prints before a
run. The range is not TCP's alone: XNU's bind of port 0 reads it with no test of
the protocol
([in_pcb.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/netinet/in_pcb.c#L1146-L1150)),
and so does the port namespace of the host's Skywalk flows
([netns.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/skywalk/namespace/netns.c#L291-L292)).

Each of the two writes the range with `/usr/sbin/sysctl -w`, reads back each
write, and writes back the values it read at its start, in these ways:

- **In its own process,** with each write read back: when it ends, when it
  fails, on `SIGINT`, `SIGTERM`, `SIGHUP` or `SIGQUIT`, and at a timer it arms
  just before narrowing, 60 seconds on in
  `TestTimeWaitRefusesItsPortsToAutomaticBindsAndUnboundConnects` and 120
  seconds on in
  `TestHostPortBoundPreservesUnboundConnectsUnderALeafFirstAttack`, which also
  restores the range through a watcher of its own within 85 seconds of starting
  to narrow it. The timer and a signal end the process after the restore. On
  `SIGQUIT` the test then resets its handler and sends itself the signal again,
  so Go's goroutine dump still follows. All of these act only while the process
  runs.
- **Outside its process:** before its first narrowing write, each starts
  `/bin/sh` in a session of its own, with an empty environment, `/` as its
  directory and the null device as its streams, which sleeps and then runs
  `/usr/sbin/sysctl -w` for each of the two values, 68 seconds after its start
  in the first test and 128 seconds after it in the attack test, past each
  test's own timer and its writes. The test checks right before its first
  narrowing write that this process still waits, and fails as setup where it
  does not. Once a restore in the process has read back both values, the test
  kills that process's group, reaps it, and logs a line that starts with
  `outside restore:` and says whether it found the process still waiting. Where
  a restore in the process fails, the outside one stays armed, and the message
  says when it writes.
- **The test binary's deadline:** before narrowing, each test fails as setup
  where `go test`'s `-timeout` leaves less than the test needs, 64 seconds in
  the first test and 122 seconds in the attack test, and prints
  `test deadline has N seconds left, need 64.000 seconds before narrowing`, or
  `122.000`, with the flag to pass. Pass `-timeout 0` to `go test`, or
  `-test.timeout 0` to its binary.
- **A range left narrowed:** each fails as setup on a range under 8192 ports,
  which may be an interrupted run's leftover, and refuses to narrow while the
  outside restore of an earlier narrowing test in the same binary has not been
  retired.

What nothing covers: the test checks that its outside process still waits right
before it narrows, and nothing watches that process afterwards. Where the
process dies during the narrowed stretch and the test binary dies too, nothing
of the tests writes the range back. A Mac that loses power starts again on XNU's
own range, from 49152 to 65535
([in_pcb.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/bsd/netinet/in_pcb.c#L183-L184)).
To restore the range by hand, run
`sysctl -w net.inet.ip.portrange.first=<first>` and
`sysctl -w net.inet.ip.portrange.last=<last>` as root with the values noted
before the run, or reboot. The attack test logs those values in its line
`attack: original range`, and the first test logs them nowhere.

Each test below runs only where its variable is set, except the three listed
last, which run with none. The package's test binary is built once into a
directory from `mktemp -d`, which only the developer can write, since a file in
the shared `/tmp` may belong to another account by the time `sudo` runs it, and
runs each as root with its variable, an anchored `-test.run` and the
`-test.timeout` given. Only a build that succeeds sets `bin`, so where it fails
each `sudo` line stops at `${bin:?}` and runs nothing:

```sh
bin=
dir=$(mktemp -d) && go test -c -o "$dir/userspace.test" ./internal/egress/userspace && bin=$dir/userspace.test
sudo env RANET3_TIMEWAIT_SERVER=192.0.2.10:9000 "${bin:?the build failed}" -test.run '^TestTimeWaitRefusesItsPortsToAutomaticBindsAndUnboundConnects$' -test.timeout 0
sudo env RANET3_TIMEWAIT_SERVER=192.0.2.10:9000 "${bin:?the build failed}" -test.run '^TestTimeWaitPortsBecomeAvailableAfterTheirSocketsEnd$' -test.timeout 10m
sudo env RANET3_TIMEWAIT_SERVER=192.0.2.10:9000 "${bin:?the build failed}" -test.run '^TestTimeWaitRegistrarReferencesDisappearAfterTheirSocketsEnd$' -test.timeout 10m
sudo env RANET3_TIMEWAIT_RATE=1 "${bin:?the build failed}" -test.run '^TestBenchLeafFirstConnectionRateWithAndWithoutHostPortBounds$' -test.timeout 15m
sudo env RANET3_TIMEWAIT_ATTACK=1 "${bin:?the build failed}" -test.run '^TestHostPortBoundPreservesUnboundConnectsUnderALeafFirstAttack$' -test.timeout 0
```

- `RANET3_TIMEWAIT_SERVER`, run as root, starts three tests, one of which
  narrows the whole Mac's range. Run as another user it starts the second alone.
  It names a server off the Mac by an IPv4 address and port, such as
  `192.0.2.10:9000`: an address that is global unicast and none of the Mac's
  own, a port other than 0, and a server there that reads to the client's FIN
  and then closes without sending anything. The tests print neither it nor
  `RANET3_TIMEWAIT_OTHER`, and print an error that may carry an address by its
  kind alone. Each connects to the server from sockets of its own and closes
  them first, so the Mac holds them in TIME_WAIT:
  - `TestTimeWaitRefusesItsPortsToAutomaticBindsAndUnboundConnects` runs as
    root, since it writes the range, and needs an MSL whose double outlasts its
    narrowed stretch's bound of 22 seconds. It binds each of the last 4 ports of
    the range once without connecting, to check they are free, narrows the range
    to those 4, and leaves each in TIME_WAIT. While it is narrowed, every socket
    of the Mac that asks for no port range of its own takes its automatic port
    from those 4, and the test reads its own automatic binds and unbound
    connects refused. It leaves the 4 sockets in TIME_WAIT under the restored
    range until macOS ends them.
  - `TestTimeWaitPortsBecomeAvailableAfterTheirSocketsEnd` needs no root, an MSL
    of at most 15 seconds, and writes no setting. Each of its 5 arms brings a
    socket into TIME_WAIT. The arm the test runs first then sets a linger of 0
    on its socket, which it did not ready as the exit does, fails unless macOS
    refuses it with `EINVAL`, and closes the socket plainly. Each of the other 4
    binds its socket's port without a reuse option, at most every 250
    milliseconds, closing each such bind at once, until one succeeds or the
    observation ends. Of those 4, 3 ready the socket as the exit does and close
    it with a linger of 0, one at once, one after holding it through its
    TIME_WAIT, and one once the kernel has closed it, and the remaining one
    closes it plainly. The arm that waits for the kernel's close fails as setup
    where the socket never leaves TIME_WAIT. A program that binds an arm's port
    meanwhile may find it taken. A close with a linger of 0 sends the server a
    reset where macOS still holds the TIME_WAIT, as
    [host ports](../exit-nodes.md#host-ports) says. The 2 arms that close
    plainly leave their sockets in TIME_WAIT until macOS ends them. The test's
    own bound is 257 seconds.
  - `TestTimeWaitRegistrarReferencesDisappearAfterTheirSocketsEnd` reads its
    variable first and then runs as root, which reading the port registrar
    through `kern.skywalk.stats.netns` needs, and skips where the kernel has no
    registrar to read there. It needs an MSL of at most 15 seconds and writes no
    setting. The registrar holds every program's addresses and ports, and the
    test logs only totals and the counts on its own arm's port. Its 3 arms end
    their sockets as the test above does, and the one that closes plainly leaves
    its socket in TIME_WAIT until macOS ends it. Its own bound is 240.5 seconds.
- `RANET3_TIMEWAIT_OTHER` names a second server off the Mac in the same form,
  such as `198.51.100.10:9000`, differing from `RANET3_TIMEWAIT_SERVER` in
  address or port. Only
  `TestTimeWaitRefusesItsPortsToAutomaticBindsAndUnboundConnects` reads it,
  making one more unbound connect toward it while the range is narrowed, which
  it wants refused with no port taken. Where it is unset, that connect is not
  made.
- `RANET3_TIMEWAIT_RATE`, set to any value, starts
  `TestBenchLeafFirstConnectionRateWithAndWithoutHostPortBounds`, which measures
  the exit's leaf-first connections a second with the bound on host ports and
  without it, in 4 pairs of runs against a loopback server of its own, so it
  needs nothing off the Mac. It skips unless `netstat` shows that server in the
  Mac's TCP table, so it runs as root on a Mac whose login user's `netstat`
  lists no TCP socket. It needs an automatic range of at least 16384 ports, an
  MSL of at most 15 seconds, and a block of 1024 ports below the range and none
  under 1024: the 1024 from 30000, or the 1024 just below the range where it
  starts under 31024. It skips where any socket in the table holds a port of
  that block, and prints the block and a count. It reads the range and writes no
  setting. Each run opens up to 1024 connections in turn through the exit, whose
  host socket for each takes the leaf's port in the block, and has the leaf
  close each first, so up to 1024 of the Mac's sockets toward the server stand
  in TIME_WAIT at once. After each run it waits until the table shows none of
  them left and for twice the MSL and 15 seconds more past the exit's close, so
  a run that passes leaves none behind, and one that fails leaves its sockets in
  TIME_WAIT until macOS ends them. Its own bound is 807 seconds, past
  `go test`'s default of 10 minutes.
- `RANET3_TIMEWAIT_ATTACK`, set to any value, starts
  `TestHostPortBoundPreservesUnboundConnectsUnderALeafFirstAttack`, which
  narrows the whole Mac's range and runs as root. It runs against 2 loopback
  servers of its own, so it needs nothing off the Mac. It needs an MSL of at
  most 15 seconds and a soft descriptor limit of at least 1536, and fails as
  setup where `netstat` does not show both its servers in the Mac's TCP table.
  It narrows the range to 2048 consecutive ports of it on which the table shows
  no socket, and skips where no such window is free. For 60 seconds a leaf opens
  connections through an exit with the bound and closes each first, as fast as
  the exit admits them, so the exit's host sockets take up to the 1024 its bound
  allows, while the test connects to its second server from an unbound socket
  every 250 milliseconds, and the Mac's other sockets that ask for no port range
  of their own take their automatic ports from the other 1024. Then, for at most
  8 seconds, a leaf runs once through the window on an exit without the bound,
  and the test fails unless at least 1 of the 5 unbound connects it then makes
  to its second server, apart from those every 250 milliseconds, is refused with
  `EADDRNOTAVAIL`. It leaves the sockets of the exit without the bound in
  TIME_WAIT under the restored range, up to 2048 of them, until macOS ends them.
- `RANET3_HOLD_SERVER` starts no test. It names a server off the Mac by an
  address and port, such as `192.0.2.10:9000`, which reads to the client's FIN
  and closes, and the subtests of
  `TestHostTimeWaitIsHeldAndAbortedOnTheExitsClock` other than
  `server first and reset`, and `TestBenchBytesPerHeldTimeWait` where
  `RANET3_EXIT_BENCH` is set, dial it in place of a loopback server of their
  own. A failing hold test prints that server and the table's lines toward it.
  The bench's host sockets take the leaf ports 43600 to 43605, and its run
  without the bound leaves its 6 sockets in TIME_WAIT toward the server until
  macOS ends them.
- **No variable:** `TestPreparedSocketTakesTheLingerOfZeroInTimeWait`,
  `TestHostTimeWaitIsHeldAndAbortedOnTheExitsClock` and
  `TestLastAckKeepsItsSlotUntilTheServerAcknowledges` run in every run of the
  package. The first two skip unless `netstat` shows a loopback listener of
  their own in the Mac's TCP table, so they run as root on a Mac whose login
  user's `netstat` lists no TCP socket. They write no setting. Each listens on
  `127.0.0.1` at ports the Mac assigns, and the exit's host sockets take the
  leaf ports the second and third name, from 43100 to 43502, and 43700
  and 43701. The exit closes the sockets it holds with a linger of 0 when the
  test closes it. The first leaves one socket in TIME_WAIT toward its own
  listener, the one macOS refuses the linger of 0 to, until macOS ends it.

## Property tests

Property tests sit beside the unit tests of their package and run with the rest
of `go test`, under Hegel for Go through `internal/pbt`, whose `Check` gives
every property the same terms: 200 cases, or 10 under `go test -short`, where
Hegel replaces the count `Check` sets, no example database, and a fresh sample
in every run, in CI too. `go test` can answer from its cache without a run, and
`-count=1` makes it run. A boundary the code branches on is drawn outright, with
`pbt.Spanning` or by name, rather than left to the sample. Hegel is a test
dependency only: `internal/notices` fails when a non-test file outside
`internal/pbt` imports it, or when a non-test file imports `internal/pbt`, so it
never reaches the binary or its notices.

A property can fail in one run and pass in the next, so a failure may come from
a fault older than the change under test. Its output ends with the option that
repeats the failing case, such as `hegel.WithReplay("AAIAAAAACgEAAAA=")`. To
repeat it, add that option to the ones `Check` passes to `hegel.Test` and run
that test alone, with the version of Hegel `go.mod` names. The option reaches
every property that runs, so where a subtest failed, run it alone, as in
`-run '^TestTrafficSelectorsRoundTrip$/^1$'`. Hegel then runs that one case, and
fails the test once the case passes, which is when the option goes again. A
check made after the whole run, such as that some case came up at all, prints no
option. No option repeats such a failure. Running `Check` again draws a fresh
sample, in which it may not come back.

To measure the share of generated configurations that `Validate` accepts,
`internal/config` uses `pbt.Sample` with a fixed seed so that the count repeats
across runs, including in CI, and skips that test under `go test -short`.

Hegel runs on a library of its own. The `go-test` check sets
`HEGEL_LIBHEGEL_PATH` to the library in the vendored Hegel module, and fails if
a test wrote Hegel's cache, `~/.cache/hegel-go` or `~/Library/Caches/hegel-go`,
under the check's home directory anyway.

Property tests build on Linux and macOS alone. `internal/pbt` and every test
file that imports it carry a build constraint or a file name that names one or
both of them, and a file that names one runs in that platform's `go test` alone.
The `go-lint` check vets the tree for FreeBSD and for OpenBSD, each of which
fails on a property test without the constraint.

## Fuzz targets

A fuzz target is a test whose name begins with `Fuzz`. `go test` runs it on its
seeds and on the inputs in its package's `testdata/fuzz`, and with `-fuzz` on
new inputs:

```sh
go test -run '^$' -fuzz '^FuzzDecodeMessage$' -fuzztime 15m ./ike
```

Every night `.github/workflows/fuzz.yaml` runs `checks/fuzz.nu` on the default
branch. The script finds each target of `pkgs/ranet3` in the tree and runs it
for 15 minutes. Anybody can read a run, and an input that fails may stop a node
that receives it, so the run publishes neither the input nor what `go test`
prints. For a target that passed, its log gives the time, the runs and the new
inputs, read from the numbers of go's last line on its progress. A target that
fails fails the run, and the summary names it with the commit in one of two
ways.

A target that failed on a new input comes with the SHA-256 of the file `go test`
wrote that input to. To reproduce such a failure, check out the commit and run
the target with `-fuzz` on a machine of your own, for longer than the 15 minutes
of the night. `go test` ends at the first input that fails and writes it to
`testdata/fuzz` in the target's package. Where its SHA-256 differs from the
summary's, it is another input than the night's, which may fail for the same
reason.

A target can also fail without a verified input digest. Then one of its seeds or
of the inputs in its `testdata/fuzz` failed, its run was killed before go wrote
an input, or go wrote an input whose digest the script could not read. Replay
the seeds first, which `go test` without `-fuzz` does at once:

```sh
go test -run '^FuzzDecodeMessage$' ./ike
```

If they pass, fuzz the target again at that commit as above.

## Nix checks

Every check builds from the root of the repository:

```sh
nix flake check -L
nix build .#checks.x86_64-linux.go-test -L
nix build .#checks.x86_64-linux.go-lint -L
nix build .#checks.x86_64-linux.tree -L
nix build .#checks.x86_64-linux.trust-commands -L
nix build .#checks.x86_64-linux.wireguard -L
nix build .#checks.x86_64-linux.netlink -L
nix build .#checks.x86_64-linux.userspace-exit -L
nix build .#checks.x86_64-linux.start-bound -L
nix build .#checks.x86_64-linux.start-bound-teardown -L
nix build .#checks.x86_64-linux.walkthrough -L
nix build .#checks.x86_64-linux.modules -L
nix build .#checks.x86_64-linux.rabench3 -L
```

The daemon a check builds carries no revision, so a result holds at every commit
that changes nothing the check builds. `nix flake check -L` builds every check
of the host's system. The VM tests below have commands of their own.

| Check                  | Systems | CI runs it on                    | What it runs                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| ---------------------- | ------- | -------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `go-test`              | all 3   | all 3                            | `go test -race ./...` on the vendored libhegel, then a check that no test wrote Hegel's cache                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `go-lint`              | all 3   | `x86_64-linux`, `aarch64-darwin` | `go vet ./...`, the same vet with `GOOS=freebsd` and with `GOOS=openbsd`, `staticcheck ./...`, a build of `cmd/ranet3` for Android with cgo off, builds of `internal/egress/userspace` and `internal/underlay` for Android and iOS with cgo off, and a build of `cmd/ranet3` that keeps its symbols, which fails where the daemon links `transport`'s network in memory, `internal/bubble` or `testing`, or a non-test file, outside the network's own files, that names `NewMemoryNetwork`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `tree`                 | all 3   | `x86_64-linux`                   | `gofmt -l`, `deno fmt --check`, `templ fmt -fail`, `nixfmt --check` on every Nix file, `taplo format --check`, `nu-check` on every Nushell file, a comparison of the module versions `pkgs/wireguard` and `pkgs/raweb3` require with those `pkgs/ranet3` requires, which leaves out `pkgs/rabench3`, since it requires none, a check of the `aarch64-linux` exclusions in `atelier.toml`, a check of the VM tests' absent and counted log lines, a check that each VM test's script begins with `checks/start-bound/start.py`, calls `start_machines()` and holds no `start_all(` after it, and `reuse lint`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `packet-rate`          | all 3   | all 3                            | Python tests of packet accounting, comparison and replay of the recorded trials                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `raweb3`               | all 3   | all 3                            | a check of the kernel exit's rows of protocol deviations and limits, as [the exit behavior suite](#the-exit-behavior-suite) says, then `go vet ./...` and `go test ./...` in `pkgs/raweb3`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `trust-commands`       | all 3   | all 3                            | every `sh` block of the pages that runs `ranet3 trust` or `ranet3 key`, in page order, in a directory and home of its own for each page, after the node keys the commands of [key files](../trust.md#key-files) print and the document the page authors. A block that no page run covers fails the check. Then two `trust sign` processes sign different documents against one parent in one admin state at once, and exactly one may succeed and deliver its snapshot                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `rabench3`             | all 3   | all 3                            | `go vet ./...`, `staticcheck ./...` and `go test -race ./...` in `pkgs/rabench3`, whose tests compile a module of their own at 2 commits and compare them with the pinned benchstat                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `modules`              | Linux   | `x86_64-linux`, `aarch64-linux`  | an evaluation of the NixOS module with networkd on, on with `ManageForeignRoutingPolicyRules` set by the host, and off, and of the `networkd.conf` it writes with networkd on, and of the nix-darwin module beside a stand-in for the nix-darwin options it reads and sets, which declares each `serviceConfig` key the module sets with nix-darwin's type: its job's command line and its `/etc` entry for a TOML and a YAML file, its `serviceConfig` rendered as a plist, its 2 assertions, its reload past a secrets step at `mkAfter` in 3 module orders, and its activation steps against stand-ins for `ranet3` and `launchctl` in 9 activations                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| `netlink`              | Linux   | `x86_64-linux`                   | the Linux root tests, as root in a VM                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `userspace-exit`       | Linux   | none                             | 51 selected root-only tests in a VM, with ICMP extension and jumbogram truncation marked `NOT COVERED` on the pinned guest, plus a separately run flow-cost test                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `start-bound`          | Linux   | `x86_64-linux`                   | a VM test with four machines, where `live` starts, `unbootable` fails its start at once, and the starts of `mute` and `stuck` never return, `stuck`'s process exiting and `mute`'s living without a QMP greeting. It asserts that the start fails 30 to 40 seconds in. It asserts a line that names `mute` and `stuck` as never ran, `live` as ran and `unbootable` as failed. It asserts a line for each of `mute` and `stuck` that says where its start is blocked. It asserts a line that says `unbootable` failed to start. It asserts that `mute`'s start process and the child `stuck`'s start left behind end. It asserts that `live`'s process still runs. It asserts that a process of another session in `stuck`'s state directory still runs. It asserts that a child `mute`'s start put in a session of its own still runs. It asserts that the bound armed the driver's end for a teardown past 60 seconds. It asserts that the script's disarm stopped it. It asserts that the bound's failure arms nothing in a driver marked interactive. It asserts that a driver marked interactive names `live` as started before the call and goes on. It asserts that a second `start_machines()` with `live` running fails at once with a line that names `live` |
| `start-bound-teardown` | Linux   | `x86_64-linux`                   | a VM test whose machine's start never returns, with a bound of 5 seconds, a driver's end after 2 seconds and a script that goes on past both. It asserts that the run fails with exit code 1. It asserts the line of the driver's end and a stack of its threads in the run's log. It asserts that the run never reaches the line after its wait                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `walkthrough`          | Linux   | `x86_64-linux`                   | a VM test of 2 mesh nodes, each with a host on a site behind it, built from the code blocks of [running it as a service](../service.md), [getting started](../getting-started.md#running), [a site behind each node](../sites.md) and [trust document and keys](../trust.md#a-document-for-2-nodes). It substitutes the values `sites.md` names, generated node public keys and a fixed synthetic signing authority in the service example. One site host signs and verifies the canonical document with the documented commands before distributing the COSE snapshot to both nodes. Missing blocks fail evaluation with the page's name. It checks startup, sessions, routes to each node's own address, site traffic and its reply, the host firewall and reverse path filtering, and the documented debug commands. The host flake uses the check's pinned inputs rather than building its own, and the authority uses the signing fixture rather than the generation command.                                                                                                                                                                                                                                                                                     |
| `integration-*`        | Linux   | `x86_64-linux`                   | the VM tests below                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |

The 3 systems are `x86_64-linux`, `aarch64-linux` and `aarch64-darwin`. CI
builds through atelier, and `atelier.toml` sets what it skips. It runs on a push
to any branch, and on a pull request from a fork, whose results stay out of the
binary cache. The `aarch64-linux` runner has no KVM, so CI runs the VM tests on
`x86_64-linux` alone. CI also builds every dev shell and the formatter on all 3
systems, and every package on all 3 but `ranet3-benchmarks`, which builds for
`x86_64-linux` alone. It never builds `legacyPackages.*.profile`.

The `tree` check fails when an `aarch64-linux` check whose derivation requires
the `kvm` system feature has no `checks.aarch64-linux.<name>` line in the
`exclude` list of `atelier.toml`, when such a line names a check that does not
exist, and when it finds no `aarch64-linux` check that requires `kvm` at all. It
also fails when a fixed string that a VM test's script greps RANet3's journal
for and expects absent, or counts through a command that must succeed, is no
longer in a string literal of a non-test Go file under `pkgs`, since a renamed
log line would leave that grep passing on nothing and that count at 0. A count
is a `grep` with `-c` among its flags or `--count`, or a pipe into `wc -l`. The
check reads every argument of such a call but a `timeout=`, past Python's
comments, as string literals, a name the file binds to one or to a journal, or a
call of a function of the file that returns one. It fails on an argument of any
other form, `command=` among them. A call that must succeed with such an
argument fails only where its string literals hold a count, and is otherwise
skipped whole, with the count of a bound name in it unread. A name bound to a
literal is read only as a whole argument, and a count built from one inside an
expression goes unread. It fails as well on a command a script expects to fail,
or one that must succeed and counts, that is neither RANet3's journal piped into
`grep -F` stages of quoted fixed strings, which a count may follow with
`|| true`, nor a command that reads no journal of RANet3's. It fails too where
the script of a member of `legacyPackages.aarch64-linux.profile`, or of an
`aarch64-linux` check that requires `kvm`, does not begin with
`checks/start-bound/start.py`, never calls `start_machines()` at the head of a
line after it, or holds `start_all(` after it.

The `netlink` check runs the test binaries it lists, whole, as root, in each
package's source directory. The `internal/egress/userspace` root tests run in
the optional `userspace-exit` check instead. The privileged `internal/underlay`
SO_MARK branch is not covered by either VM check. `go-test` exercises its
unprivileged no-mark branch.
[`checks/netlink/default.nix`](https://github.com/ranet3/ranet3/blob/master/checks/netlink/default.nix)
lists the binaries and the tests it names. `cmd/ranet3`'s binary runs under
`unshare -n`, and so do the `internal/client` tests above that take the
process's namespace. The resolver tests run under `unshare -mn`, and the rest of
each binary in the VM's own namespace. The check fails when a test skips and the
check does not name it, when a named test passed in a run or is not in its
binary's `-test.list`, when a subtest the check lists passed in no run, and when
a top-level test a binary's `-test.list` names passed in none of the binary's
runs and is not named. Each name carries the reason its test passes in no run.
It also checks that no rule, link or nftables table of theirs is left on the
host, and that the host's own tables and its `/etc/resolv.conf` are as they
were.

The optional `userspace-exit` check selects 51 root-only tests on
`x86_64-linux`. 48 of them, including the Android-profile child through its
parent, run in a fresh network namespace. The 3 echo-mapping tests that need
ICMP datagram sockets and do not allow them in their namespace run in a fresh
network namespace of their own, whose `ping_group_range` admits root's group. It
runs the flow-cost test separately. Its binary has no race detector, so none of
these tests runs under one. The guest helper runs inside the binary's namespace
fence, before loopback setup, and starts the tests there with the same checked
origin. It compares that namespace's final links, addresses, routes, rules and
nftables ruleset with an independent reference, and checks the guest's network
state after all runs, where a change of nftables counter values alone does not
fail it. The transcript accepts only the exact leading fence diagnostic.
`atelier.toml` excludes this check from CI.

This VM result is a partial pass when either selected test is `NOT COVERED`. The
check does not credit either test as passed. It prints `NOT COVERED` for
`TestEveryErrorOfADestinationReachesTheLeafsSocket/extension` when the guest
kernel lacks either ICMP extension sysctl.

An independent guest probe confirms whether a full valid IPv6 jumbogram reaches
a UDP socket but a short receive drops the same packet and counts a UDP checksum
error. Only on such a guest does the check accept the exact timeout failure
block from `TestJumbogramReplyIsDroppedAsTruncated` and print `NOT COVERED`. The
probe does not establish the cause of that test's timeout. Truncation coverage
needs a target where its assertion can run. Every other selected test must pass.
Any additional failure, error in that failure block, or unexpected skip fails
the check.

A real kernel takes the `nf_tables` encoding in the `netlink` check and in every
integration check that sets `cap.egress` or `overlay`. Elsewhere the encoding
meets only the decoder written beside it.
`internal/egress/kernel/testdata/messages.golden` holds the kind, flags and body
of every request in the transactions the translator and the antispoof filter
write, in the order each transaction sends them. It holds neither the dumps the
translator and the antispoof filter read with, nor the netlink header, sequence
numbers, batch markers and acknowledgment flag that sending adds.
`go test ./internal/egress/kernel -update` rewrites it on Linux.

`nix fmt` rewrites the tree in place from any shell, since it puts the Go
toolchain it runs first on PATH, where `staticcheck` and `templ fmt` find it. It
runs `deno fmt` on the Markdown except `internal/notices/third_party.md`, then
on the example JSON and the site, then `nixfmt-tree`, then `go fmt`, `go vet`,
`staticcheck`, `gomod2nix` and `go run ./internal/cmd/notices` in `pkgs/ranet3`,
then `gomod2nix` in `pkgs/wireguard`, then `go fmt`, `go vet` and `staticcheck`
in `pkgs/rabench3`, then `templ fmt`, `go fmt` and `gomod2nix` in `pkgs/raweb3`,
then `taplo format` on every TOML file. The notices command regenerates
`internal/notices/third_party.md`. `TestEveryDirectRequirementIsNoticed` fails
when a direct requirement in `go.mod` has no section there.

## VM tests

Protocol-level interoperability is covered by the NixOS VM tests in
`checks/integration`. Except `integration-reload`, each boots separate client
and gateway VMs. The client runs the packaged, user-facing `ranet3` binary with
a real TUN device, while the gateway runs `charon-systemd`/`swanctl`, BIRD, and
iperf3. Each builds on its own:

```sh
nix build .#checks.x86_64-linux.integration-initiator -L
nix build .#checks.x86_64-linux.integration-responder -L
nix build .#checks.x86_64-linux.integration-initiator-fqdn -L
nix build .#checks.x86_64-linux.integration-responder-fqdn -L
nix build .#checks.x86_64-linux.integration-kernel -L
nix build .#checks.x86_64-linux.integration-segments -L
nix build .#checks.x86_64-linux.integration-egress -L
nix build .#checks.x86_64-linux.integration-egress-segment -L
nix build .#checks.x86_64-linux.integration-egress-none -L
nix build .#checks.x86_64-linux.integration-suites-meet -L
nix build .#checks.x86_64-linux.integration-suites-meet-responder -L
nix build .#checks.x86_64-linux.integration-suites-apart -L
nix build .#checks.x86_64-linux.integration-suites-apart-responder -L
nix build .#checks.x86_64-linux.integration-mlkem-meet -L
nix build .#checks.x86_64-linux.integration-mlkem-meet-responder -L
nix build .#checks.x86_64-linux.integration-mlkem-apart -L
nix build .#checks.x86_64-linux.integration-mlkem-apart-responder -L
nix build .#checks.x86_64-linux.integration-mlkem-fallback -L
nix build .#checks.x86_64-linux.integration-mlkem-optional -L
nix build .#checks.x86_64-linux.integration-mlkem-none -L
nix build .#checks.x86_64-linux.integration-mlkem-fragment -L
nix build .#checks.x86_64-linux.integration-docker -L
nix build .#checks.x86_64-linux.integration-tailscale -L
nix build .#checks.x86_64-linux.integration-k3s -L
nix build .#checks.x86_64-linux.integration-reload -L
```

The checks give the Child SA a lifetime of 24 seconds and the IKE SA one of 34
seconds, with a margin of 22 seconds and no jitter, so each SA rekeys soon after
it is made. The 2 `mlkem-meet` checks give the Child SA 32 seconds. The
ML-KEM-768 Child SA of strongSwan's rekey thereby lasts until RANet3's own rekey
10 seconds after it is made, past the check of its key exchanges. The margin
covers the unanswered Delete of a replaced IKE SA, which holds the session's
next request, and then a rekey's 3 lost sends. The script of
`integration-initiator`, `integration-initiator-fqdn` and `integration-kernel`
also has the gateway drop the client's IKE for 5 seconds while iperf3 runs,
which outlasts a rekey's first send, and counts the IKE the client sends from
the moment the drop is in place to its end. When the drop took none of the
client's sends, the script fails if the client sent none in those 5 seconds. If
the client sent some, they were lost before the gateway, and the script holds
the drop up to 6 seconds longer until the drop takes one, and fails if the drop
takes none. The script also asserts that a Child SA rekey completed and that no
Child SA reached its lifetime. The scripts of the initiator, responder and
`suites-meet` checks, and of the `mlkem-*` checks except the 2 `mlkem-apart`
ones, fail whenever RANet3 logs that it stopped ESP on a Child SA past its
lifetime, whenever its scrape counts an ESP datagram a session dropped or one of
an SPI no session holds, and whenever strongSwan's journal shows an
`N(INVAL_SPI)`, an `INVALID_SPI` notify from RANet3, across the rekeys. They
read the first in every cause of `ranet3_esp_inbound_dropped_total` and the
second in `ranet3_receive_refused_total{cause="unknown_esp"}`, which
[metrics](../metrics.md#series), its
[dropped by a session](../metrics.md#dropped-by-a-session) and its
[refused datagrams](../metrics.md#refused-datagrams) define, and a script that
finds either above 0 prints the whole scrape. They read neither
`ranet3_receive_dropped_total` nor the other causes of
`ranet3_receive_refused_total`. The two they read start at 0 with each start of
the daemon, so a script that restarts it reads them before each restart.

Each VM test starts its machines through
[`checks/start-bound/start.py`](https://github.com/ranet3/ranet3/blob/master/checks/start-bound/start.py).
In each VM test but `start-bound` and `start-bound-teardown`, a machine whose
start has not returned after 120 seconds fails the test. The test then logs
`start bound:` lines that name each machine that never ran and each machine that
ran. It kills the processes of the machines that never ran that it finds in the
test driver's own process group. A test whose script has started a machine, and
not shut it down, when it calls `start_machines()` fails at that call, since
that start ran without the bound. The interactive driver logs that line and goes
on, so its user can run the script again over the machines the last run left.
The `start-bound` and `start-bound-teardown` checks run the same code with
bounds of 30 and 5 seconds. The start itself took at most 2.25 seconds in 301
healthy starts on CI. The bound of 120 seconds stands some fifty times above
that. The test driver alone waits for a start until the whole test's timeout,
3600 seconds unless the check sets its own.

The VM console, systemd, strongSwan, BIRD, RANet3, and iperf3 output is streamed
by the Nix test driver. The test also prints strongSwan SA state and BIRD
neighbors and routes on exit, including after a failed check.

## Profiles

`checks/integration/harness` also accepts `profile = true` when imported from
Nix to capture Go and kernel CPU profiles during longer throughput runs,
including simultaneous traffic in both directions:

```sh
nix build .#profile.integration --no-link -L
```

The kernel profiler runs as root inside the disposable VM. It does not require
host root or changes to the host's profiling permissions. Profiles are copied
into the test result.

`nix build .#profile.namespace --no-link -L` runs the namespace harness below
inside one six-core VM and captures a system-wide kernel profile. This keeps the
veth topology used by host measurements and avoids the virtual switch between
integration-test VMs. The guest's CPU and clock still affect results.

## Measurements in namespaces

For measurements without VM overhead, use the namespace harness:

```sh
nix develop .#ranet3 -c go build -C pkgs/ranet3 -o /tmp/ranet-bench ./cmd/ranet3
nix develop .#ranet3 -c unshare --user --map-root-user --mount --net \
  python3 checks/profile/namespace/performance.py --client /tmp/ranet-bench \
  --output /tmp/ranet-perf-6 --cores 6 --affinity 0-5 \
  --directions outbound,inbound,bidir
```

Run as an ordinary user with unprivileged user namespaces available. With the
default `--peer strongswan`, `performance.py` creates private client and gateway
network namespaces, a private `/run`, strongSwan, BIRD, and a real TUN and XFRM
tunnel using the synthetic test keys in `checks/fixtures`. `--peer ranet3`
answers with another RANet3 node. It records binary identity, CPU affinity,
iperf3 JSON, CPU profiles, socket drops, and key-free XFRM counters in a new
output directory. All processes and interfaces are removed when the run ends,
also when a signal kills `performance.py`, except for a process it was just
starting.

`--cores` sets GOMAXPROCS. `--affinity` restricts the client to actual CPUs. Use
`--cores 1 --affinity 0` for a pinned single-core comparison. Keep flow ports,
stream counts, affinity, MTU, and replay windows identical between versions.
`--replay-window` sets it for every instance in the run, on both sides, and
defaults to 4096 rather than strongSwan's own 32 so replay drops are
distinguishable from processing limits. `--protocol udp --rate 10` offers an
aggregate 10 Gbit/s per direction with UDP GSO/GRO and 4 MiB iperf socket
buffers. Inspect received throughput and loss, not just the offered rate. The
`.#ranet3` development shell uses the `iperf3-benchmark` package, which changes
[iperf 3.21's GRO receive call](https://github.com/esnet/iperf/blob/3.21/src/net.c#L521-L595)
to block instead of busy-polling. With the upstream receive loop, eight
bidirectional streams can occupy every CPU even when waiting for packets,
starving the tunnel on a shared host. The harness records the exact iperf
executable and version along with the client binary identity. TCP behavior is
unchanged.

`performance.py` takes these flags:

| Flag                 | Default                                 | What it sets                                                    |
| -------------------- | --------------------------------------- | --------------------------------------------------------------- |
| `--client`           | required                                | the `ranet3` binary under test                                  |
| `--output`           | required                                | the results directory, which must not exist yet                 |
| `--fixtures`         | `checks/fixtures`                       | the synthetic keys                                              |
| `--cores`            | 6                                       | GOMAXPROCS of the client                                        |
| `--affinity`         | none                                    | the CPUs the client runs on                                     |
| `--duration`         | 15                                      | seconds per iperf3 run, CPU profile or fixed packet point       |
| `--streams`          | 8                                       | the parallel iperf3 streams                                     |
| `--directions`       | `bidir`                                 | a comma-separated list of `outbound`, `inbound` and `bidir`     |
| `--protocol`         | `udp` with `--packets`, otherwise `tcp` | `tcp` or `udp`                                                  |
| `--rate`             | 10                                      | the aggregate UDP Gbit/s per direction                          |
| `--replay-window`    | 4096                                    | the anti-replay window of every instance                        |
| `--gro`              | unchanged                               | `on` or `off` for GRO on both ends of the veth pair             |
| `--delay`            | none                                    | a netem delay on both ends of the veth pair                     |
| `--peer`             | `strongswan`                            | `strongswan` or `ranet3`                                        |
| `--peer-cores`       | `--cores`                               | GOMAXPROCS of a RANet3 peer                                     |
| `--peer-affinity`    | none                                    | the CPUs a RANet3 peer runs on                                  |
| `--load-affinity`    | none                                    | the CPUs for the load generator and receiver                    |
| `--client-port`      | 20000                                   | the base of the iperf3 client ports                             |
| `--case`             | unset                                   | the comparison case with `--peer ranet3`                        |
| `--diagnostic`       | off                                     | mark a comparison fixture as diagnostic                         |
| `--packets`          | none                                    | the `internal/packetbench` executable for packet cases          |
| `--pps`              | 100000                                  | packets per second at fixed load and at the start of the search |
| `--overload`         | 2000000                                 | packets per second at the sweep's overload point                |
| `--congestion`       | unset                                   | `cubic` or `bbr` for TCP                                        |
| `--transit-affinity` | unset                                   | the transit CPUs in `forward`                                   |

Without a case or packet executable, `performance.py` runs the ordinary iperf3
profile. An explicit case needs `--peer ranet3` and eight streams. `tcp` uses
TCP without a packet executable. Each packet case requires `--packets` and uses
UDP. Supplying the executable alone selects `direct`. `forward` also requires an
explicit `--transit-affinity` with at least two CPUs.

### Comparing revisions

In `checks/profile/namespace`,
`compare.py OUTPUT --base BASE --candidate CANDIDATE` builds two local revisions
and runs them in private namespaces. Use a new output directory. Choose disjoint
CPU lists with `--affinity`, `--peer-affinity`, `--load-affinity` and, for
forwarding, `--transit-affinity`. The defaults use 0,2,4,6 for the client, 8-11
for the peer, 1,3,5,7 for the load and 12-15 for transit. The profiler refuses
unavailable CPUs before startup. Both revisions must accept the same
configuration. `compare.py --read OUTPUT` checks the recorded inputs and
recomputes the scores with the same scripts. Each trial needs its own identity
and a later start than the preceding trial across the entire run. The lab checks
the target network namespaces before starting any daemon, then checks the
running processes against the recorded layout before traffic. Replay checks the
layout and the daemon settings even for a failed arm. It accepts the failure of
a packet case only where the recorded trials end in that failure, or where such
a failure can stop a trial before it is recorded. These checks find mistakes and
damaged files, not a run that somebody edited together with its `complete`
files. In `forward`, the transit has a separate link to each end. The plain
control keeps the direct link.

The default `--case tcp` compares cubic throughput outbound, inbound and in both
directions. Each TCP arm reports the increase in `peer_send_dropped` at each
end. An increase in `peer_send_failed` or `tun_reads_truncated` fails the arm,
as does an ESP packet that a daemon drops on receipt, and a direction through
the tunnel that delivers nothing one way, that does not end in time or where
iperf3 finds no way to the server. So does a daemon that leaves a request for
its metrics or goroutines without an answer for 10 seconds, or one for a profile
for 10 seconds longer than the profile covers. The run is invalid when the
iperf3 client ends in any other way, when its server has exited and when the
plain direction fails or delivers nothing one way. The extra BBR pair reports
rates and any arm failures separately. A failed arm still reports its drops if
it came to its last counters, and in the BBR pair the rates it recorded before.
Only the cubic rotations decide the result. Make BBR available before starting.

For packet cases, build `./internal/packetbench` in the Go module and pass its
path with `--packets`. Use `--rate` in packets per second and `--duration` in
seconds. The defaults are 100000 and 10. The cases are `direct`, `ordered`,
`shuffled`, `updates`, `shuffled-updates`, `forward`, `exit`, `rekey` and
`sweep`. `ordered`, `shuffled`, `updates` and `shuffled-updates` use 64 address
pairs and need at least 1800 packets in a trial to reach each of them.

Give `--load-affinity` at least two CPUs for namespace packet cases. The sender
runs on the first half of the sorted list, the receiver on the rest. The harness
records both workers' `GOMAXPROCS`, which defaults to the sender's CPU count.
Each sender thread is bound to a CPU of its own. The harness refuses a larger
`GOMAXPROCS` before the start, and `packetbench` ends with an error when it may
use fewer CPUs than it has sender threads. The receiver is not bound. The
binding has a cost. In a comparison over loopback it took away stalls of two
scheduler ticks at 1 segment per write, but at 32 segments the sender's largest
lag rose. That is the generator on one shared machine and says nothing about
RANet3. The harness reads each daemon's process CPU clock in nanoseconds across
all threads. Two busy senders on two CPUs have little scheduling margin. A stall
can exceed the lag bound even at a low requested rate. A separate four-worker
run cannot establish that the two-worker layout holds the same rate.

Each packet case compares plain and tunneled traffic at 64 and 1400 bytes with 1
and 32 segments per write. Each write due in the window can start up to 10 ms
after its due time, even past the window's end. The offered rate counts
successful writes by packet over the agreed duration. The sender separately
records how many packets it started within the window, how many it left unsent
and its largest lag. Fixed points and plain controls require every scheduled
packet within the lag bound. A shortfall makes them inconclusive. Except in
`rekey`, a packet lost at a fixed point fails the arm, whoever dropped it. A
count of TUN frames that does not match the writes and pings of the point leaves
it open if nothing else fails it. The card and the load's sockets also count
packets of others, so their drops decide nothing there while every packet
arrives. The load asks for socket buffers of 8 MiB, which `net.core.rmem_max`
and `net.core.wmem_max` can cut without notice.

An arm fails when the tunnel delivers nothing although the sender kept to the
lag bound, at overload and in the search too. Only where drops outside the
daemons can explain the whole loss there, with up to 128 packets for each, it
stays open. Those of the client's card on sending count for that, those of the
peer's card on receipt and those of the receiving sockets, but no drop on the
way back. Both ends of a virtual link count the same drops, so the larger count
stands for both cards. On a physical pair it is their sum. An arm also fails
when no ping or fewer than two status requests are answered during a fixed
point, or when a daemon leaves a control request without an answer for 10
seconds. If the pings or status requests start with less than half a second of
the trial left, the run is invalid. It is invalid too when a write of the sender
fails, even where the daemon took its route or its device away, a fault that
fails a TCP arm.

At overload only, a partial schedule can qualify. A sender that falls behind
goes on without a pause until the window ends and leaves the rest unsent.
Waiting until a write is due is no lag. Lag counts from the due time, or from
the sender's last write if that came later, and at the end of the window always
from the last write. The report gives the rate delivered there as
`overload_delivered_pps`, and it gets no verdict. Nothing shows whether the
tunnel, the generator or the receiver set that rate, and it includes what
arrives in the drain after the window. More than 10 ms of lag leaves the point
without a value. The sweep goes on, and the comparison counts the arms without
one under `not_measured`.

A sweep steps down after a search or confirmation point with excessive lag or
unsent packets. It retains the loss and drop counts for that point. Only loss or
drops with all packets sent within the lag bound establish the upper end of a
capacity bracket. A loss that drops outside the daemons can explain, by the rule
above, does not, unless a daemon dropped packets there too. A bracket limited by
the generator or by such a loss ends in 3 and reports the last passing rate when
there was one. Repeated packets alone cannot establish capacity. No rate below
1000 is tried. A sweep that still has no rate with three passing confirmations
after ten steps down ends in 3. So does a tunnel that still delivers something
after the overload point but loses packets at every rate. Its reason is
`no passing rate`, and it can be a fault of the candidate.

A neighbor timeout, neighbor loss or ended session makes a packet trial or a TCP
arm disturbed and ends the measurement in 3, on a physical pair too. In the
namespaces the same holds for a plain link that does not come up. On a physical
pair a link that is down while the candidate is selected fails its arm.

Only a known fault of the candidate fails its arm. An error that the harness
does not know makes the run invalid, and a count that does not add up leaves it
open. Neither passes, so repeat the run. After a failure the harness looks at
the daemons once more, and at the end of each arm it asks whether both still
run. If that shows several causes, the first of these decides, in the run and in
its replay: a daemon that has exited or restarted (1), an invalid run (2), a
disturbance (3), a failure that nothing explains (1). On a physical pair a
snapshot that does not come makes the run invalid too, unless a daemon is gone
or left a control request unanswered. A machine that stalls for 10 seconds and
an iperf3 process that a signal stops until the time is over look like a fault
of the candidate and fail its arm. In `updates` and `shuffled-updates` a stall
of half a second is enough, in `rekey` one of half the trial.

In `updates` and `shuffled-updates` a route changes every half second. The arm
fails when a change is still missing half a second after the reload. A change
that is there but was seen only after its slot, because the harness wrote the
configuration or looked late, leaves the arm open.

Each role reports UDP receive and send buffer errors for diagnosis. Other
receive errors exclude receive buffer overflows already counted in `InErrors`.
These counters do not decide the result. A sender buffer error alongside a
shortfall can indicate back-pressure. The drop counts of a TCP arm that came to
its last counters and the available BBR results are reported even when a cubic
arm fails.

The receiver counts unique packets, including late arrivals during the drain,
and reports the in-window rate separately. A flow's longest gap includes silence
at both edges of the window. Only ping replies stamped within the window
contribute to loaded latency.

`pair.py` runs `direct` or `sweep` on a physical pair with synchronized clocks.
It takes the same comparison arguments and requires `--sender` and `--receiver`
launchers and a shared `--paths` file. Its module description gives their
interface. After each arm it asks both launchers to stop their daemons, also
when only one of them started. Pin each daemon's JSON configuration digest by
role in `configs`. The harness identifies the daemon through the control socket
and checks its selected configuration, explicit replay window, runtime CPU limit
and card GRO setting on each snapshot. If selection fails, a convergence failure
counts against an arm only when both requested daemons are running with the
requested settings. A daemon that leaves a control request unanswered then fails
its arm, unless the settings of the other one are wrong. Use `compare.py --read`
for these results too.

Before the comparison, two independent base runs measure the absolute percent
change of each proposed primary. A floor above 5% leaves that metric in the
report only. The selection in `set.json` stays fixed through all rotations. The
physical pair measures its own floors. Namespace floors do not predict them.
Floors apply only at the recorded rate and duration. The 5% comparison uses
exact ratios of CPU time to delivered packets before rounding for display.

`compare.py OUTPUT --base BASE --diagnostic` checks collection with two base
arms. It records the diagnostic intent in the workload. Collection and replay
report diagnostic floors without selecting primaries, running candidate arms or
issuing a comparison verdict. The rate alone never selects this mode.

- TCP starts with the three cubic directions.
- `sweep` starts with confirmed lossless rate and receiver CPU per delivered
  packet at fixed load.
- `rekey` starts with rekey time, longest flow gap and receiver CPU per
  delivered packet. It also reports loss and the change in each drop counter for
  each arm, even when revisions export different causes. A 0 says nothing about
  packets lost there.
- Other packet cases start with receiver CPU per delivered packet at both sizes
  and the median client status request time.

Packet primaries use 64 bytes and one segment unless stated otherwise. `--sets`
defaults to 6 and takes multiples of 3 from 6 up. Each set rotates base,
repeated base and candidate. For each primary the threshold is the larger of 5%
and the largest absolute change between paired bases. A regression requires more
deterioration than the threshold in at least 80% of pairs.

| Exit | Meaning                                                                                                                                                                      |
| ---- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 0    | All primaries resolve 5% and at most the remaining 20% of pairs deteriorate beyond the threshold for each.                                                                   |
| 1    | A primary regressed or only candidate arms failed. Even one lost packet at a lossless fixed point can fail an arm. Repeat an arm failure before treating it as a regression. |
| 2    | A base arm failed, evidence is invalid or the harness failed.                                                                                                                |
| 3    | The measurement is inconclusive, including when no primary remains.                                                                                                          |
| 4    | Diagnostic collection or replay completed without a comparison.                                                                                                              |

## Benchmarks

Raw ESP encryption and decryption have separate benchmarks:

```sh
nix develop .#ranet3 -c go test ./esp -run '^$' -bench 'BenchmarkESP' \
  -benchmem -cpu=1,2,4,8 -count=5
```

These include ESP framing, AEAD, sequence reservation or replay commits, and
reusable batch buffers. Decryption also includes copying the input ciphertext
into reusable buffers. They exclude UDP, TUN, and the client queues. Cipher
throughput cannot establish full-duplex tunnel throughput. Namespace
measurements share CPU resources with the Linux gateway and traffic generators
and do not establish performance on a physical NIC.

To compare routing and packet classification across CPU counts:

```sh
go test ./sadr ./internal/babel -run '^$' \
  -bench 'BenchmarkLookup|BenchmarkRouteChange|BenchmarkReceiveData' \
  -benchmem -cpu=1,2,4,8 -count=5
```

Compare runs on the same idle host. Lookup throughput, route-update cost, and
full-tunnel TCP bandwidth measure different work. VM throughput also includes
the gateway's kernel IPsec and virtual networking overhead.

Immutable snapshots favor packet lookups over route-write latency. Each changed
route allocates the copied trie path. This costs more than an in-place update,
but readers never contend with other readers or wait for a route writer.

The commands above do not name these benchmarks. The `sadr` ones other than
`BenchmarkFillOneDestination` still match the `-bench` pattern of the previous
command.

| Package             | Benchmarks                                                                                                                                                                                       | What they measure                                                                                                                                |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| `esp`               | `BenchmarkReplayCommitJumpDistances`                                                                                                                                                             | a replay window commit across growing jumps of the sequence number                                                                               |
| `sadr`              | `BenchmarkLookupBySourceCount`, `BenchmarkLookupByDistinctLengths`, `BenchmarkLookupDownADestinationChain`, `BenchmarkRouteChangeOnOneDestination`, `BenchmarkFillOneDestination`                | lookups and edits with many sources on one destination, or spread over many prefix lengths                                                       |
| `internal/babel`    | `BenchmarkRunLoopPass`, `BenchmarkRunLoopDeadline`, `BenchmarkEmitDump`, `BenchmarkReceiveHello`, `BenchmarkCoalesceOneTarget`                                                                   | the speaker's run loop, a full table dump, a hello against a full table or one neighbor's whole share of it, and send coalescing                 |
| `internal/netstack` | `BenchmarkPeerEnqueueSerialSinglePacket`, `BenchmarkPeerEnqueueSerialBatched`, `BenchmarkPeerEnqueueParallelSinglePacket`, `BenchmarkPeerEnqueueParallelBatched`, `BenchmarkPeerSenderRoundTrip` | a peer's send queue with 1 packet or batches of 128, and the round trip through its sender                                                       |
| `internal/netstack` | `BenchmarkResolve`, `BenchmarkDecide`, `BenchmarkDecideWithheld`, `BenchmarkOptionStage`                                                                                                         | the route lookup with its matched length, the forwarding decision per packet, the decision with every answer withheld, and the IPv4 option stage |
| `internal/packet`   | `BenchmarkMartianChecks`                                                                                                                                                                         | the checks of a source and a destination no router forwards                                                                                      |
| `transport`         | `BenchmarkUDPReceiveVector`                                                                                                                                                                      | batched UDP receive through the real syscalls, on Linux                                                                                          |

The userspace exit's bench, which
[the deviations](../design/protocol-deviations.md#the-userspace-exit) and
[limits](../design/limits.md#the-userspace-exit) cite, is the `TestBench` tests
of `internal/egress/userspace`, on Linux. Each sizes the exit from the host's
memory and descriptors, as the daemon does, and skips unless `RANET3_EXIT_BENCH`
is set. The 2 at full rate write their heap profiles and goroutine dumps into
the directory `RANET3_EXIT_BENCH_PROFILE` names, where set. They run in a
network namespace of their own:

```sh
RANET3_EXIT_BENCH=1 unshare -rn go test ./internal/egress/userspace -run '^TestBench' -timeout 0
```

In `transport`, `BenchmarkHubReceivesGRO` sends 64 datagrams per operation over
loopback. The sender waits if the next send would leave more than 4,096
datagrams outstanding. It resumes only when the drain has counted enough
datagrams to make room for the whole send. If 5 seconds pass without a batch
while the sender waits, the benchmark fails and reports the stall and the
numbers sent, received and dropped by the hub. Both `ns/op` and `MB/s` cover the
send loop, including its waits.

After the last send, the drain waits until its count reaches the number sent or
5 seconds pass without another batch. If a full window remains outstanding when
that wait expires, the benchmark fails with the same stall report. Receives can
overlap sends. The final drain wait falls outside `ns/op` and `MB/s`. The rate
in `datagrams/s` divides the number received by the elapsed time through the end
of the drain.

Even with less than a window outstanding, the benchmark fails if the hub records
a drop or the drain detects a stopped receiver. A zero batch count, including
one read from a closed channel, signals a stopped receiver. If the final drain
times out with a partial window outstanding and no recorded drop, the benchmark
reports the number still missing as `lost-datagrams` without failing.

### Comparison of two commits

`pkgs/ranet3-benchmarks` builds the test binary of each package of `pkgs/ranet3`
that declares a benchmark, with the sources of `pkgs/ranet3` and
`pkgs/wireguard` it was compiled from. The binaries carry no revision and no Go
build ID, so a package whose test binary is the same at two commits runs the
same code at both. `checks/benchmark/build.nu` builds the binaries of 2 commits
of a checkout that holds both, the base's from the head's
`pkgs/ranet3-benchmarks`, and the driver, `pkgs/rabench3`, which runs them. It
builds them all for x86_64 Linux, where the comparison then runs, and `-out`
names a directory that does not exist yet:

```sh
base=$(git rev-parse --verify '<base>^{commit}')
head=$(git rev-parse --verify '<head>^{commit}')
nix shell --inputs-from . nixpkgs#nushell --command nu checks/benchmark/build.nu "$base" "$head"
./driver/bin/rabench3 run -set small -base base -base-commit "$base" \
  -head head -head-commit "$head" -out results
```

`-set small` runs the per-packet cases `smallSet` names in
`pkgs/rabench3/sets.go`. `-set pr` runs them and every case of each package
whose directory the change touches, that imports such a package, or that has no
benchmark left at the head. `pkgs/wireguard` counts as one package here. A
change of a dependency or of the build alone runs the small set, and the summary
names each package whose test binary changed and of which no other case ran.
`-set full` runs every case. Neither `-set pr` nor `-set full` times the
benchmarks `rootOnly` names, which need root in a network namespace of their own
and time the kernel's path. A failure or a missing case in the initial run still
counts, even when the head skips a case that needs root as expected. A run of
the small set also runs the benchmarks above and below its cases. A failure
there that no failed case under it accounts for becomes a case of its own.

Each run of a binary is a process of its own, with GOMAXPROCS 1 for the small
and `pr` sets and the host's CPU count for the full set. The driver discovers
cases with one iteration per case at each commit. When the binary and the
package's `testdata` are identical, it runs only the base. A failure there warns
and names both revisions.

The driver groups cases by the paths it sees in each original discovery run. A
case under `x/` belongs to `x` if it follows the start of `x` and finishes
before `x` ends, starts again or a case outside the group starts or ends. A
narrower run cannot undo a break or supply a missing start. Without a break, the
driver cannot tell whether `x` ran `y` then `z`, or ran only `y` before a
sibling named `x/z` ran.

A failing child can account for a parent's failure, even when only failure lines
appear. The driver counts a separate failure of the parent only when the output
distinguishes it. A parent that also calls `Fail` without changing those lines
looks the same as one that only reports its child's failure.

For a group that failed independently at the base to match one that passed at
the head, both discovery runs must show the group's start and at least one
member in common. If the base failed or crashed in the group before any member
ran, the group's start and a member at the head are enough. A skip of the same
child in both counts when `rootOnly` names its top-level benchmark. A parent's
skip does not show that an unseen child ran. The driver never times a group that
needs root.

For a comparison the driver calibrates the base for 200 milliseconds. Its 10
samples of each commit then run at the iteration count that run reached, in
pairs that alternate which commit goes first. A new case, a case marked
`fixture changed` or a selected case that failed discovery at the base still
gets one run at the head for 200 milliseconds if it passed discovery there with
a result of its own and needs no root. A failure in that run fails the
comparison.

When a group failed independently at the base and the matching group at the head
needs no root and has no result of its own, the driver checks the group in one
extra run at the head. It runs together the cases that the original selection
measured in that group at the head, new ones included, for the calibration time
apiece. The whole run has 5 minutes. It adds no sample and leaves each case's
own checks and verdict in place.

A failure in the joint run, a nonzero exit or a timeout counts as failure at
both commits, even if every case passes alone. To warn of failure at the base
alone, the driver needs exactly one valid result per selected member, with
positive `ns/op` and an `allocs/op` value, and no other results. If membership
is unclear, the driver cannot select just those cases, a case skips unexpectedly
or the output is incomplete or unreadable, the comparison is `incomplete` unless
a failure takes precedence.

The fixture of a package's benchmarks is every test file of the package that the
build for `linux` on `amd64` takes, byte for byte and by name, its `testdata`,
the files its test files embed, and every package of the module whose own files
import `testing` that its test files import, or that such a package imports,
whole with the files it embeds. Files a benchmark reads as it runs from outside
its `testdata` and its embeds are not in the fixture.

The driver checks the fixture only for cases it would otherwise compare. It
leaves out cases that need root and skips the comparison when the binary and
`testdata` are identical. A comment edit in a test file can leave both unchanged
and pass. If the fixtures differ, the driver marks each remaining case of that
package `fixture changed` and compares neither time nor allocations. Even an
edit to a unit test that no benchmark runs can leave a code change in that
package unmeasured.

The verdict comes from the samples alone. The first matching row decides it.

| Verdict      | When                                                                                                                                                                                                                                                                                                                                      | Exit status |
| ------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------- |
| `fail`       | a sample of the head allocates where none of the base does, or a case fails at the head, even if it also fails at the base                                                                                                                                                                                                                | 1           |
| `incomplete` | the comparison holds no cases, a case or its sample is missing, a case cannot run alone, a case skips unexpectedly, or its time is too short to read                                                                                                                                                                                      | 2           |
| `warning`    | a case is marked `fixture changed`, a case fails only at the base or in the one run of an identical binary, its median time rises by at least 5% and benchstat finds the change significant at 0.05 divided by the cases compared, or the lower quartile of the head's allocations per operation exceeds the upper quartile of the base's | 0           |
| `pass`       | none of the above                                                                                                                                                                                                                                                                                                                         | 0           |

An identical binary with unchanged `testdata`, a case new at the head and a case
left out because it needs root carry no penalty by themselves. The driver checks
the base's source with the build settings of its binaries. A benchmark that the
base declares but never reports is missing, even if its package's binary is
absent. A subcase can be new when the base reported another case of the same
benchmark. A run of the small set asks for its own cases alone, so there a
subcase can be new when the base started its benchmark. A case marked
`fixture changed` gives at least a warning, even when no case was compared.

If the base fails during calibration, the driver runs the head for the same
duration. If the base fails first in a pair, the head still runs for that pair's
iteration count. A warning names the case and the base commit when the head
succeeds. The driver discards the unfinished pair and keeps every completed
pair. A new allocation in those pairs still fails the comparison. Only cases
with all 10 pairs enter the timing comparison. Unreadable output, a missing or
ambiguous result or a different iteration count leaves the sample missing. A run
of `x` alone also runs a benchmark named `x/y`. If both report a result, `x` is
marked `cannot run alone`. If only `x/y` does, `x` is `skipped` where it skipped
and `missing` otherwise.

The exit status is 3 where the run reaches no verdict. Where a discovery run
exits with a failure none of its benchmarks reports, even after the last result,
every case of the package fails. A process failure while timing one case fails
that case alone. An exit with status 1 counts as reported only if the output
ends in the line `FAIL`. The output of a run with status 0 is unreadable unless
its last line is `PASS`. A run whose output a process the binary left running
holds open 5 seconds past the binary's end ends in an error too, as does a run
that prints more than 16 MiB, of which the driver then reads no result and no
name. A run past its time limit or stopped by a signal is killed with its
process group, and what any other run left in its group is killed when the run
returns. A termination signal ends the comparison with status 3, and so does an
interrupt or a hangup that was not ignored when the driver started. Until the
verdict and its summary are written, such a signal or any other error leaves the
results directory empty. After a verdict the directory holds `samples.json`,
every sample with the commits, the toolchains and the host, `verdict.json` and
`summary.md`. A run of a binary that fails writes the last 12 lines of its
output to the driver's standard error.

A pass is no proof that nothing got slower:

- With the times of one case raised by 10% in samples of unchanged code, the
  comparison warned in 124 of 157 cases on a calm machine and in 117 of 279 on a
  loaded one.
- A warning leaves the check green, so somebody has to read the comment. One on
  a shared runner is measured again on a quiet machine before anybody acts on
  it.
- Where the base's discovery run ends early with an error or prints more than 16
  MiB, each case of the package that works at the head reads `failed at base`. A
  new allocation there ends in a warning, which says that it was not judged. A
  subcase not seen at the base may be lost at the head and not named.
- Go drops the fraction of the allocations per operation, so a path that
  allocates less than once an operation reads 0.
- Unchanged code can warn of more allocations, as 1 of 1481 compared cases did.

`.github/workflows/benchmark.yaml` runs the `pr` set for a pull request that
changes `pkgs/ranet3`, `pkgs/wireguard`, `pkgs/rabench3`,
`pkgs/ranet3-benchmarks`, `checks/benchmark`, `checks/common.nu`, `flake.nix`,
`flake.lock`, `lib`, `modules/flake` or the workflow, with the pull request's
head and the commit it branches from its base at. A newer push, or an edit that
moves the pull request to another base, runs it again and stops the older run.
Every night it runs the full set on the default branch, a sweep. A run by hand
runs the `full` or the `small` set, of the head and the base it is given. Its
head is otherwise that of the branch it is started on, and its base that head's
sweep. The sweep of a head is the head of the newest scheduled run, other than
the run itself, that the head descends from and that reached a verdict in any of
its attempts. Where there is none, it is the newest commit of the head's own
first-parent history from before 24 hours ago, whatever the default branch held
then. A head committed more than a day before is thus its own base, and the run
compares nothing. A history with no commit that old ends the run with an error.
The job that runs a pull request's code has a token that reads the repository
alone.

`.github/workflows/comment.yaml` runs on each finished run of a pull request
with the default branch's driver, one at a time for the runs of one head branch,
in the order GitHub queued them, which need not be the order the runs ended. Two
runs of the same head and base compare the same commits, so either one's comment
holds the pull request as it stands. It reads only `samples.json` from the
artifact of the attempt that ended, refuses an artifact over 8 MiB and samples
over 16 MiB or not in the form a run writes, judges the samples again, and
writes the summary as one comment on the pull request, updated in place, while
the pull request's head is still that of the run and the run has no later
attempt. A run that was canceled, ran past its time limit, failed and left no
samples, or left samples that cannot be judged gets a comment that says so, and
so does a run whose samples have another base than the pull request, where no
other open pull request has its head. Where one does, a run without a result
writes on none of them, since nothing tells whose it was, and a run with one
writes only on the pull request whose base its samples carry. A run that did not
succeed never reads as a pass. The publisher requires a target of 10 pairs and
names any missing case of the default branch's small set. A missing required
case makes the comment incomplete unless it already reports a failure. The
publisher cannot change the run's exit status. Either comment names the attempt
it comes from beside its link to the run, whose page shows the run's latest
attempt.

The table lists only compared cases. With none, the comment has no table. One
line counts the other cases by reason. The collapsed list holds only cases with
the same binary, cases new at the head, cases that need root and cases with a
changed fixture. The table, failures, base warnings, missing cases, cases that
cannot run alone, unexpected skips and cases without a time appear above it. If
the comment would be too long, the shorter form keeps the counts, names the
missing required cases first and failures before warnings, and once a list is
full counts the rest of it. The run's summary holds the names and rows left out.
Only a line with a list of names expands.

The samples come from a job that ran the pull request's code, so for a change
from outside they are a claim. A pull request that removes or renames the
workflow keeps the comment of an earlier head, so compare the head the comment
names with the pull request's.
