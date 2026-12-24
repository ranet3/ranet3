# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

# What a node without cap.egress asks of its kernel, on Linux 6.1, the oldest kernel the pinned nixpkgs has: the root
# tests of the reconciler with its kill switch, the nftables encoding, the antispoof filter, the tun and the sockets.
# Such a node starts on Linux 4.20 or later. An exit does not start on 6.1, and checks/exit-minimum runs it on 6.6.
{
  iproute2,
  lib,
  linuxPackages_6_1,
  nftables,
  ranet3,
  testers,
  wireguard,
  writableTmpDirAsHomeHook,
}:

let
  nodeTests = ranet3.overrideAttrs (prev: {
    pname = "ranet3-node-tests";
    nativeBuildInputs = prev.nativeBuildInputs ++ [ writableTmpDirAsHomeHook ];
    buildPhase = ''
      go test -c -o kernel-tests ./internal/kernel/
      go test -c -o nftables-tests ./internal/nftables/
      go test -c -o filter-tests ./internal/egress/kernel/
      go test -c -o netstack-tests ./internal/netstack/
      go test -c -o transport-tests ./transport/
      go test -c -o underlay-tests ./internal/underlay/
      go test -c -o netlink-tests ./internal/netlink/
    '';
    installPhase = ''
      install -Dm755 -t "$out/bin" *-tests
    '';
  });
  tunTests = wireguard.overrideAttrs (prev: {
    pname = "wireguard-node-tests";
    nativeBuildInputs = prev.nativeBuildInputs ++ [ writableTmpDirAsHomeHook ];
    buildPhase = ''
      go test -c -o tun-tests ./tun/
    '';
    installPhase = ''
      install -Dm755 -t "$out/bin" tun-tests
    '';
  });
in
testers.runNixOSTest {
  name = "ranet3-node-minimum";

  meta.platforms = lib.platforms.linux;

  globalTimeout = 1800;

  nodes.machine = {
    boot.kernelPackages = linuxPackages_6_1;
    # an nftables test skips where the kernel has not loaded the module it needs. nft_connlimit is loaded so that the 2
    # skips over a connection limit are the kernel's refusal and not a missing module
    boot.kernelModules = [
      "nf_flow_table_inet"
      "nft_connlimit"
    ];
    environment.systemPackages = [
      iproute2
      nftables
    ];
    # nothing but the tests writes the machine's links and routes
    networking.useDHCP = false;
    # several CPUs for the tests whose senders and readers run at once, as in checks/netlink
    virtualisation.cores = 4;
    virtualisation.memorySize = 2048;
  };

  testScript = builtins.readFile ../start-bound/start.py + ''
    import re

    start_machines()
    machine.wait_for_unit("multi-user.target")
    release = machine.succeed("uname -r").strip()
    assert release.startswith("6.1."), f"the machine runs Linux {release}"

    # each command with the directory of its package and the tests it skips, since Linux 6.1 has no flag for a persistent
    # table, no connection limit in an interval set and no UDP segmentation offload on a tun
    runs: list[tuple[str, str, set[str]]] = [
        (
            "${nodeTests}/bin/kernel-tests",
            "${ranet3.src}/internal/kernel",
            {
                "TestNetlinkFallbackKeepsTheFlaggedTablesDiagnosisBesideTheRewritesError/a_persistent_table_a_live_socket_owns",
                "TestNetlinkFallbackKeepsTheFlaggedTablesDiagnosisBesideTheRewritesError/an_empty_orphaned_persistent_table",
                "TestNetlinkFallbackKeepsTheFlaggedTablesDiagnosisBesideTheRewritesError/an_orphaned_persistent_table_holding_the_switch",
                "TestNetlinkFallbackTakenWriteKeepsAnOrphanedPersistentTableDormant",
                "TestNetlinkSourcedFilterKeepsTheFlaggedTablesDiagnosisBesideTheWritesError/a_persistent_table_a_live_socket_owns",
                "TestNetlinkSourcedFilterKeepsTheFlaggedTablesDiagnosisBesideTheWritesError/an_empty_orphaned_persistent_table",
                "TestNetlinkSourcedFilterKeepsTheFlaggedTablesDiagnosisBesideTheWritesError/an_orphaned_persistent_table_holding_the_filter",
                "TestNetlinkSourcedFilterReadsTheRefusalOfAnOrphanedPersistentTableWithinAPollOfTheClose",
            },
        ),
        (
            "${nodeTests}/bin/nftables-tests",
            "${ranet3.src}/internal/nftables",
            {
                "TestMonitorWakesChangedAtTheCloseThatReleasesAnOwnedTable/a_persistent_table_owned_before_the_monitor_opened",
                "TestNftablesElementsNoOwnerWritesReadBackUntilTheOwnerFillsAgain/a_limit_of_no_connections_on_a_start",
                "TestNftablesPersistentTableIsNeverDeleted",
                "TestNftablesSetMadeAgainOtherwiseIsMadeAgainByItsOwner/a_limit_of_no_connections_as_its_expression",
                "TestNftablesTableALiveSocketOwnsReadsAsThatSocketsOwn/an_owned_persistent_table",
            },
        ),
        (
            # the antispoof filter alone, whose tests stand among the exit's, with a crash helper that skips outside the
            # process its test starts. The tests of startOwners cover it too and stay out, since they start a translator
            "${nodeTests}/bin/filter-tests -test.run '^Test(TUN)?(Border|Entry)'",
            "${ranet3.src}/internal/egress/kernel",
            {
                "TestBorderCrashHelper",
                "TestBorderReadsTheTableTheCloseOfItsOwnersSocketLeftWithinAPoll/a_persistent_table_a_live_socket_owns",
                "TestBorderRoundTripKeepsTheFlaggedTablesDiagnosisBesideTheRewritesError/a_persistent_table_a_live_socket_owns",
                "TestBorderRoundTripKeepsTheFlaggedTablesDiagnosisBesideTheRewritesError/an_orphaned_persistent_table",
                "TestBorderTakenWriteKeepsAnOrphanedPersistentTableDormant",
            },
        ),
        (
            "${nodeTests}/bin/netstack-tests",
            "${ranet3.src}/internal/netstack",
            {
                "TestTUNLaneOutlivesARefusedFrame",
                "TestValidUDPGROCoalescesIntoOneTUNPacket/ipv4",
                "TestValidUDPGROCoalescesIntoOneTUNPacket/ipv6",
            },
        ),
        ("${tunTests}/bin/tun-tests", "${wireguard.src}/tun", set()),
        ("${nodeTests}/bin/transport-tests", "${ranet3.src}/transport", set()),
        # a resolver test brings lo up and binds a resolv.conf over the machine's, which it refuses in init's namespaces
        ("unshare -mn ${nodeTests}/bin/underlay-tests", "${ranet3.src}/internal/underlay", set()),
        ("${nodeTests}/bin/netlink-tests", "${ranet3.src}/internal/netlink", set()),
    ]
    for command, directory, skips in runs:
        out = machine.succeed(f"cd {directory} && {command} -test.v 2>&1")
        print(out)
        assert re.search(r"^--- PASS: ", out, re.M), f"{command} passed no test"
        skipped = set(re.findall(r"^\s*--- SKIP: (\S+)", out, re.M))
        assert skipped == skips, f"{command} skipped beside those named: {skipped - skips}, named and not skipped: {skips - skipped}"
  '';
}
