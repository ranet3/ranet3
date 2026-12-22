# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

# The Linux root tests need root and a network namespace to make a mess in, so
# they skip themselves under the go-test and wireguard checks, which build as an
# unprivileged user. These are the same test binaries, each run whole as root
# against a real kernel, and every test each lists passes in one of its runs or
# is named with the reason it passes in none.
{
  lib,
  iproute2,
  nftables,
  ranet3,
  testers,
  wireguard,
  writableTmpDirAsHomeHook,
}:

let
  netlinkTests = ranet3.overrideAttrs (prev: {
    pname = "ranet3-netlink-tests";
    nativeBuildInputs = prev.nativeBuildInputs ++ [ writableTmpDirAsHomeHook ];
    buildPhase = ''
      go test -c -o netlink-tests ./internal/kernel/
      go test -c -o egress-tests ./internal/egress/kernel/
      go test -c -o nftables-tests ./internal/nftables/
      go test -c -o suite-tests ./internal/egress/egresstest/
      go test -c -o netstack-tests ./internal/netstack/
      go test -c -o client-tests ./internal/client/
      go test -c -o transport-tests ./transport/
      go test -c -o underlay-tests ./internal/underlay/
      go test -c -o daemon-tests ./cmd/ranet3/
      go test -c -o netnstest-tests ./internal/netnstest/
      go test -c -o socket-tests ./internal/netlink/
    '';
    installPhase = ''
      install -Dm755 netlink-tests "$out/bin/netlink-tests"
      install -Dm755 egress-tests "$out/bin/egress-tests"
      install -Dm755 nftables-tests "$out/bin/nftables-tests"
      install -Dm755 suite-tests "$out/bin/suite-tests"
      install -Dm755 netstack-tests "$out/bin/netstack-tests"
      install -Dm755 client-tests "$out/bin/client-tests"
      install -Dm755 transport-tests "$out/bin/transport-tests"
      install -Dm755 underlay-tests "$out/bin/underlay-tests"
      install -Dm755 daemon-tests "$out/bin/daemon-tests"
      install -Dm755 netnstest-tests "$out/bin/netnstest-tests"
      install -Dm755 socket-tests "$out/bin/socket-tests"
    '';
  });
  wireguardTests = wireguard.overrideAttrs (prev: {
    pname = "wireguard-root-tests";
    nativeBuildInputs = prev.nativeBuildInputs ++ [ writableTmpDirAsHomeHook ];
    buildPhase = ''
      go test -c -o tun-tests ./tun/
    '';
    installPhase = ''
      install -Dm755 tun-tests "$out/bin/tun-tests"
    '';
  });
in
testers.runNixOSTest {
  name = "ranet3-netlink";

  meta.platforms = lib.platforms.linux;

  # The tests build their own namespaces, links, rules and tables, so the
  # machine needs nothing but a kernel, root, and iproute2 and nft to read the
  # result back with.
  nodes.machine.environment.systemPackages = [
    iproute2
    nftables
  ];

  nodes.machine.virtualisation.memorySize = 2048;
  # the binaries run whole, so their tests whose senders and readers run at once get several CPUs, as under the go-test
  # check, and veth's GRO coalesces only what a sender on another CPU queues while the near end polls
  nodes.machine.virtualisation.cores = 4;
  # no DHCP client, so nothing but the tests writes the machine's links and routes, and resolv.conf names no nameserver
  # the machine cannot reach, so a name a test looks up fails at once, as in the go-test check's sandbox
  nodes.machine.networking.useDHCP = false;

  # a root test that would load a module skips where it is not loaded, so each is loaded at boot: the kill switch's tunnel
  # lab's GRE and WireGuard tunnels, the inet flowtable, connlimit on a set element, and conntrack's netlink, over which
  # the kernel exit's frames across a stop end the leaf's flows
  nodes.machine.boot.kernelModules = [
    "ip_gre"
    "wireguard"
    "nf_flow_table_inet"
    "nft_connlimit"
    "nf_conntrack_netlink"
  ];
  # ip_gre would add its fallback devices gre0, gretap0 and erspan0 to every namespace, where the labs read each link
  nodes.machine.boot.kernel.sysctl."net.core.fb_tunnels_only_for_init_net" = 2;

  testScript = builtins.readFile ../start-bound/start.py + ''
    import json
    import re

    start_machines()
    machine.wait_for_unit("multi-user.target")

    def snapshot():
        machine.wait_until_succeeds('addresses=$(ip -6 -o address show tentative) && test -z "$addresses"', timeout=10)
        commands = {
            "links": "ip -j link show",
            "addresses": "ip -j address show",
            "routes4": "ip -j -4 route show table all",
            "routes6": "ip -j -6 route show table all",
            "rules4": "ip -j -4 rule show",
            "rules6": "ip -j -6 rule show",
            "tables": "nft -j list tables",
        }
        addresses = json.loads(machine.succeed(commands["addresses"]))
        state = {}
        for kind, command in commands.items():
            entries = addresses if kind == "addresses" else json.loads(machine.succeed(command))
            if kind == "tables":
                entries = [entry["table"] for entry in entries["nftables"] if "table" in entry]
            elif kind == "addresses":
                for link in entries:
                    for address in link.get("addr_info", []):
                        address.pop("valid_life_time", None)
                        address.pop("preferred_life_time", None)
                        if "flags" in address:
                            address["flags"] = [flag for flag in address["flags"] if flag not in ("tentative", "dadfailed", "optimistic", "deprecated")]
            elif kind == "routes6":
                for route in entries:
                    route.pop("expires", None)
            state[kind] = sorted(json.dumps(entry, sort_keys=True) for entry in entries)
        return state

    before = snapshot()

    machine.succeed("ip link add leak0 type dummy")
    try:
        assert snapshot()["links"] != before["links"], "an unlisted link escaped the post-check"
    finally:
        machine.succeed("ip link show leak0 >/dev/null && ip link del leak0")
    assert snapshot() == before, "the link probe changed the machine's network state"

    machine.succeed("ip address add 192.0.2.1/32 dev lo")
    try:
        assert snapshot()["addresses"] != before["addresses"], "an unlisted address escaped the post-check"
    finally:
        machine.succeed("ip address show dev lo to 192.0.2.1/32 | grep -F 192.0.2.1 && ip address del 192.0.2.1/32 dev lo")
    assert snapshot() == before, "the address probe changed the machine's network state"

    machine.succeed("ip -6 address add 2001:db8::1/128 dev lo")
    try:
        assert snapshot()["addresses"] != before["addresses"], "an unlisted IPv6 address escaped the post-check"
    finally:
        machine.succeed("ip -6 address show dev lo to 2001:db8::1/128 | grep -F 2001:db8::1 && ip -6 address del 2001:db8::1/128 dev lo")
    assert snapshot() == before, "the IPv6 address probe changed the machine's network state"

    machine.succeed("ip -6 route add unreachable 2001:db8::/32")
    try:
        assert snapshot()["routes6"] != before["routes6"], "an unlisted IPv6 route escaped the post-check"
    finally:
        machine.succeed("ip -6 route show type unreachable 2001:db8::/32 | grep -F 2001:db8::/32 && ip -6 route del unreachable 2001:db8::/32")
    assert snapshot() == before, "the IPv6 route probe changed the machine's network state"

    machine.succeed("ip -6 address add fe80::9/128 dev lo")
    try:
        assigned = snapshot()
        assert assigned["addresses"] != before["addresses"], "the assigned link-local IPv6 address escaped the post-check"
        machine.succeed("ip -6 route add local fe80::9/128 dev lo table local proto kernel metric 123")
        try:
            assert snapshot()["routes6"] != assigned["routes6"], "a changed route at an assigned link-local destination escaped the post-check"
        finally:
            machine.succeed("ip -6 route show table local exact fe80::9/128 | grep -F 'metric 123' && ip -6 route del local fe80::9/128 dev lo table local metric 123")
        assert snapshot() == assigned, "the assigned link-local route probe changed the machine's network state"
    finally:
        machine.succeed("ip -6 address show dev lo to fe80::9/128 | grep -F fe80::9 && ip -6 address del fe80::9/128 dev lo")
    assert snapshot() == before, "the link-local IPv6 route probe changed the machine's network state"

    # each test binary and its package's directory of the source it was built
    # from, where it runs, so its tests read their testdata as they do there
    binaries = {
        "netlink-tests": ("${netlinkTests}/bin/netlink-tests", "${ranet3.src}/internal/kernel"),
        "egress-tests": ("${netlinkTests}/bin/egress-tests", "${ranet3.src}/internal/egress/kernel"),
        "nftables-tests": ("${netlinkTests}/bin/nftables-tests", "${ranet3.src}/internal/nftables"),
        "suite-tests": ("${netlinkTests}/bin/suite-tests", "${ranet3.src}/internal/egress/egresstest"),
        "netstack-tests": ("${netlinkTests}/bin/netstack-tests", "${ranet3.src}/internal/netstack"),
        "client-tests": ("${netlinkTests}/bin/client-tests", "${ranet3.src}/internal/client"),
        "transport-tests": ("${netlinkTests}/bin/transport-tests", "${ranet3.src}/transport"),
        "underlay-tests": ("${netlinkTests}/bin/underlay-tests", "${ranet3.src}/internal/underlay"),
        "daemon-tests": ("${netlinkTests}/bin/daemon-tests", "${ranet3.src}/cmd/ranet3"),
        "netnstest-tests": ("${netlinkTests}/bin/netnstest-tests", "${ranet3.src}/internal/netnstest"),
        "socket-tests": ("${netlinkTests}/bin/socket-tests", "${ranet3.src}/internal/netlink"),
        "tun-tests": ("${wireguardTests}/bin/tun-tests", "${wireguard.src}/tun"),
    }
    # the tests that pass in no run here, each with the reason, by binary
    crash = "a lab's crash helper, which runs in the process its lab starts and kills, and skips anywhere else"
    named: dict[str, dict[str, str]] = {
        "egress-tests": {"TestBorderCrashHelper": crash},
        "client-tests": {
            "TestEntryLabCrashHelper": crash,
            "TestExitLabCrashHelper": crash,
            "TestKillSwitchLabCrashHelper": crash,
            "TestPQFloorRefusedUnderFIPSv1": "it runs only under GOFIPS140=v1.0.0, a build this check does not use, and the test skips",
            "TestRestartBeforeAPowerLossTakesNoSeqnoBack": "root reads a directory whatever its mode, so the sync the test needs refused succeeds, and the test skips",
            "TestSaveFailsWhereTheStateDirectoryWillNotSync": "root reads a directory whatever its mode, so the sync the test needs refused succeeds, and the test skips",
            "TestStartThatCannotSaveStaysAtTheLimitTheFileHolds": "root writes a directory whatever its mode, so the save the test needs refused succeeds, and the test skips",
            "TestUpDownViewDoesNotTreatAnUnreadableFlagAsAbsent": "root searches a directory whatever its mode, so the stat the test needs refused succeeds, and the test skips",
        },
    }
    # the tests and subtests that skip only on 6.1, which lacks the kernel feature each needs (persistent table flags,
    # receive steering's default mask, a set's size update, a connection limit in an interval set, a tun's UDP
    # segmentation offload), while every other kernel here must run and pass them, so the cover below passes over them
    # on 6.1 alone, and they stay out of named, which holds no test that passed, while the check after the runs holds
    # each to a skip there
    lacking: dict[str, list[str]] = {
        "netlink-tests": [
            "TestNetlinkFallbackKeepsTheFlaggedTablesDiagnosisBesideTheRewritesError/an_empty_orphaned_persistent_table",
            "TestNetlinkFallbackKeepsTheFlaggedTablesDiagnosisBesideTheRewritesError/an_orphaned_persistent_table_holding_the_switch",
            "TestNetlinkFallbackKeepsTheFlaggedTablesDiagnosisBesideTheRewritesError/a_persistent_table_a_live_socket_owns",
            "TestNetlinkFallbackTakenWriteKeepsAnOrphanedPersistentTableDormant",
            "TestNetlinkSourcedFilterKeepsTheFlaggedTablesDiagnosisBesideTheWritesError/an_empty_orphaned_persistent_table",
            "TestNetlinkSourcedFilterKeepsTheFlaggedTablesDiagnosisBesideTheWritesError/an_orphaned_persistent_table_holding_the_filter",
            "TestNetlinkSourcedFilterKeepsTheFlaggedTablesDiagnosisBesideTheWritesError/a_persistent_table_a_live_socket_owns",
            "TestNetlinkSourcedFilterReadsTheRefusalOfAnOrphanedPersistentTableWithinAPollOfTheClose",
        ],
        "egress-tests": [
            "TestBorderReadsTheTableTheCloseOfItsOwnersSocketLeftWithinAPoll/a_persistent_table_a_live_socket_owns",
            "TestBorderRoundTripKeepsTheFlaggedTablesDiagnosisBesideTheRewritesError/an_orphaned_persistent_table",
            "TestBorderRoundTripKeepsTheFlaggedTablesDiagnosisBesideTheRewritesError/a_persistent_table_a_live_socket_owns",
            "TestBorderTakenWriteKeepsAnOrphanedPersistentTableDormant",
            "TestKernelExitDownNamesTheFlagOfItsTableMadeAgain",
            "TestKernelExitKeepsItsLabelWhileAnotherWriterRacesItsTable",
            "TestKernelExitShutdownLeavesItsStoppedRulesWhereTheTunOutlivesTheMesh/persistent,_its_receive_steered",
            "TestNftablesKeepsTheSetsCountsAcrossARewrite",
        ],
        "nftables-tests": [
            "TestMonitorWakesChangedAtTheCloseThatReleasesAnOwnedTable/a_persistent_table_owned_before_the_monitor_opened",
            "TestNftablesElementsNoOwnerWritesReadBackUntilTheOwnerFillsAgain/a_limit_of_no_connections_on_a_start",
            "TestNftablesSetMadeAgainOtherwiseIsMadeAgainByItsOwner/a_limit_of_no_connections_as_its_expression",
            "TestNftablesPersistentTableIsNeverDeleted",
            "TestNftablesTableALiveSocketOwnsReadsAsThatSocketsOwn/an_owned_persistent_table",
        ],
        "netstack-tests": [
            "TestValidUDPGROCoalescesIntoOneTUNPacket/ipv4",
            "TestValidUDPGROCoalescesIntoOneTUNPacket/ipv6",
            "TestTUNLaneOutlivesARefusedFrame",
        ],
        "client-tests": [
            "TestLabNeighborStaysUpThroughAFloodItsHubRefuses",
        ],
    } if machine.succeed("uname -r").startswith("6.1.") else {}
    # the subtests that skip where the kernel refuses what they send, each with the refusal its skip prints, by binary
    # a kernel before 6.9 may refuse 128 datagrams in one UDP_SEGMENT send, or carry the larger limit of 6.9 as 6.1.192 does, so
    # there the subtest that sends them may skip with that refusal or pass, while a kernel from 6.9 must run and pass it
    refusable: dict[str, dict[str, str]] = {
        "transport-tests": {"TestCoalescedMessageGoesOutWholeInOneCall/128_datagrams": "the kernel refuses 128 datagrams in one UDP_SEGMENT send"},
    } if tuple(int(part) for part in machine.succeed("uname -r").split(".")[:2]) < (6, 9) else {}
    # the subtests a step of these binaries stands on, which the cover of top-level tests leaves out
    subtests = {
        "egress-tests": ["TestKernelExitPassesTheExitBehaviorSuite/a_share_the_capability_names"],
        # both arms of the coalesced message test on every kernel, the one of 128 passed or, where refusable holds it, skipped with its refusal
        "transport-tests": ["TestCoalescedMessageGoesOutWholeInOneCall/64_datagrams", "TestCoalescedMessageGoesOutWholeInOneCall/128_datagrams"],
        "client-tests": ["TestTUNKillSwitchHoldsInModeThree/the_antispoof_filter's_chains_the_stop_for_the_mesh's_failure_leaves"],
        "daemon-tests": [
            "TestDaemonStoppedWhileItBuildsStartsNothing/SIGTERM",
            "TestDaemonStoppedWhileItBuildsStartsNothing/SIGINT",
            "TestDaemonForcedOutOfItsBuildByASecondSignal/in_the_build",
            "TestDaemonForcedOutOfItsBuildByASecondSignal/in_the_undo",
            "TestDaemonEndedInItsBuildLeavesTheChainsItFound/refused_at_the_reconciler",
            "TestDaemonEndedInItsBuildLeavesTheChainsItFound/stopped_while_it_builds",
        ],
    }
    passed: dict[str, set[str]] = {binary: set() for binary in binaries}
    skipped: dict[str, set[str]] = {binary: set() for binary in binaries}

    # a test binary run by hand has no time limit, so a test that never ends would keep the machine until its own limit of an hour,
    # which names no test. At its limit here a binary prints the stack of each goroutine and fails. A limit counts from the start
    # of its run, so after runs that took much longer than they usually do that hour can still end first
    minutes = {"netlink-tests": 15, "egress-tests": 20, "client-tests": 35}

    def ran(command, limit=5):
        """runs command, a binary named as in binaries with its flags and maybe a namespace of its own, under -test.v in the binary's directory,
        for limit minutes at most, keeps each test and subtest it passed or skipped, and fails on a test it skipped that neither
        named nor lacking holds and refusable does not hold with the refusal it printed"""
        binary = next(name for name in binaries if re.search(rf"(^| ){name}( |$)", command))
        path, directory = binaries[binary]
        out = machine.succeed(f"cd {directory} && {command.replace(binary, f'{path} -test.v -test.timeout={limit}m', 1)} 2>&1")
        print(out)
        passed[binary].update(re.findall(r"^\s*--- PASS: (\S+)", out, re.M))
        for name in re.findall(r"^\s*--- SKIP: (\S+)", out, re.M):
            refusal = refusable.get(binary, {}).get(name)
            assert (
                name.split("/")[0] in named.get(binary, {}) or name in lacking.get(binary, []) or (refusal is not None and refusal in out)
            ), f"{binary} skipped {name} under root:\n{out}"
            skipped[binary].add(name)

    def pattern(command):
        """the -test.run pattern of command"""
        return re.findall(r"-test\.run '([^']*)'", command)[0]

    for binary in ["netlink-tests", "egress-tests", "nftables-tests", "suite-tests", "netstack-tests", "transport-tests", "netnstest-tests", "socket-tests"]:
        ran(binary, minutes.get(binary, 5))
    # tun-tests makes real tuns and cannot import ranet3's netnstest, so it runs in a network namespace unshare makes or
    # not at all, and the tuns it left are read there before the namespace goes with it
    ran("unshare -n sh -c ' tun-tests ; status=$? ; if ip -br link | grep wgt ; then echo a wireguard test tun outlived its test ; exit 1 ; fi ; exit $status'")

    # every goroutine of a node of these opens sockets and tuns, so the whole process runs in a namespace of its own
    claims = "unshare -n client-tests -test.run '^TestNode(GoingDown|RestartedWhileDown)|^TestSession(MovedUnderTheFloorHandsItsFragmentingOver|LowersItsBudgetAtTheRefusalOfItsOwnData)|^TestDialerTheHostHasNoRouteForDialsAtOnceWhenWoken$'"
    # Go's resolver reads /etc/resolv.conf from whatever thread looks a name up, so each resolver test binds its own over it
    # in a mount namespace the whole process runs in, beside a network namespace for its nameserver on lo, and refuses init's
    resolvers = ["unshare -mn underlay-tests -test.run '^TestResolver'", "unshare -mn client-tests -test.run '^TestEndpointQueryFollowsTheOverlayInForceAcrossReloads$'"]
    ran(f"client-tests -test.skip '{pattern(claims)}|{pattern(resolvers[1])}'", minutes["client-tests"])
    ran(claims)
    # the daemon claims the process's namespace too
    ran("unshare -n daemon-tests")
    resolv = machine.succeed("cat /etc/resolv.conf")
    ran(f"underlay-tests -test.skip '{pattern(resolvers[0])}'")
    for command in resolvers:
        ran(command)
    assert machine.succeed("cat /etc/resolv.conf") == resolv, "a resolver test's resolv.conf reached the host's mount namespace"

    # a test renamed out of every run above, or skipped by a pattern no run takes up, fails here rather than running nowhere
    # and a named test that passed in a run here has lost the reason it is named for
    for binary, (path, _) in binaries.items():
        listed = [name for name in machine.succeed(f"{path} -test.list '.'").split() if not name.startswith("Benchmark")]
        reasons = named.get(binary, {})
        unpassed = [name for name in listed if name not in passed[binary] and name not in reasons and name not in lacking.get(binary, [])]
        assert not unpassed, f"{binary} lists tests that passed in no run here: {unpassed}, and names {reasons}"
        stale = {name: reason for name, reason in reasons.items() if name not in listed or name in passed[binary]}
        assert not stale, f"{binary} names tests it does not list or that passed in a run here, against these reasons: {stale}"
        # each name lacking holds on 6.1 is of a test the binary lists, skipped in a run here and passed in none, so one
        # renamed, dropped from every run or passing there fails rather than standing as an allowance nothing takes up
        unused = [name for name in lacking.get(binary, []) if name.split("/")[0] not in listed or name not in skipped[binary] or name in passed[binary]]
        assert not unused, f"{binary} allows on 6.1 skips of tests it does not list, that skipped in no run here or that passed in one: {unused}"
        missing = [name for name in subtests.get(binary, []) if name not in passed[binary] and not (name in refusable.get(binary, {}) and name in skipped[binary])]
        assert not missing, f"{binary} neither passed these subtests nor skipped them with a refusal refusable holds: {missing}"

    after = snapshot()
    changed = {kind: {"before": sorted(set(before[kind]) - set(after[kind])), "after": sorted(set(after[kind]) - set(before[kind]))} for kind in before if before[kind] != after[kind]}
    assert not changed, f"tests changed the machine's initial network namespace: {changed}"
  '';
}
