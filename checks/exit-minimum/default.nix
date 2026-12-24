# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

# The kernel exit on Linux 6.6, the oldest it starts on, in the last release of 6.6 the pinned nixpkgs has: its
# package's tests as root, then a daemon with cap.egress that becomes ready and whose stop leaves only the rules of a
# stopped node.
{
  iproute2,
  jq,
  lib,
  linuxPackages_6_6,
  nftables,
  ranet3,
  testers,
  writableTmpDirAsHomeHook,
  writeShellScript,
}:

let
  exitTests = ranet3.overrideAttrs (prev: {
    pname = "ranet3-exit-tests";
    nativeBuildInputs = prev.nativeBuildInputs ++ [ writableTmpDirAsHomeHook ];
    buildPhase = ''
      go test -c -o exit-tests ./internal/egress/kernel/
    '';
    installPhase = ''
      install -Dm755 exit-tests "$out/bin/exit-tests"
    '';
  });
  # a mesh of this node alone, and the node's configuration with an exit
  mesh = writeShellScript "ranet3-exit-minimum-mesh" ''
    set -euo pipefail
    mkdir -p /root/mesh/backup
    cd /root/mesh
    node=$(ranet3 key generate --type ed25519 --out node.pem)
    authority=$(ranet3 key generate --type ed25519 --out authority.pem)
    printf '{"nodes":[{"endpoints":[{"address":"192.0.2.1","family":"ip4","id":"0","port":13000}],"key":"%s","name":"example/gateway"}]}' "$node" >document.json
    ranet3 trust init document.json --mesh example --key authority.pem --backup backup --out trust.cose
    cat >exit.toml <<EOF
    node = "example/gateway"
    overlay = ["203.0.113.0/24", "2001:db8::/48"]
    [auth]
    keys = ["/root/mesh/node.pem"]
    trust = "/root/mesh/trust.cose"
    authority = ["$authority"]
    [link]
    port = 13000
    endpoints = [{ serial = "0", family = "ip4" }]
    listen = true
    [cap.table]
    addresses = ["203.0.113.10/32", "2001:db8::10/128"]
    [cap.route]
    announce = ["203.0.113.10/32", "2001:db8::10/128"]
    [cap.egress]
    advertise = ["0.0.0.0/0", "::/0"]
    EOF
  '';
in
testers.runNixOSTest {
  name = "ranet3-exit-minimum";

  meta.platforms = lib.platforms.linux;

  globalTimeout = 1800;

  nodes.machine = {
    boot.kernelPackages = linuxPackages_6_6;
    # a root test skips where the kernel has not loaded a module it needs, so each is loaded at boot
    boot.kernelModules = [
      "nf_conntrack_netlink"
      "nft_chain_nat"
      "nft_connlimit"
      "nft_ct"
      "nft_masq"
      "nft_nat"
      "nft_reject_inet"
      "tun"
      "veth"
    ];
    environment.systemPackages = [
      iproute2
      jq
      nftables
      ranet3
    ];
    # nothing but the tests, the script and the daemon writes the machine's links, routes and tables
    networking.useDHCP = false;
    networking.firewall.enable = false;
    systemd.services.ranet3.serviceConfig.ExecStart =
      "${ranet3}/bin/ranet3 daemon --config /root/mesh/exit.toml --state-dir /root/mesh/state";
    # several CPUs for the tests whose senders and readers run at once, as in checks/netlink
    virtualisation.cores = 4;
    virtualisation.memorySize = 2048;
  };

  testScript = builtins.readFile ../start-bound/start.py + ''
    import re

    start_machines()
    machine.wait_for_unit("multi-user.target")
    release = machine.succeed("uname -r").strip()
    assert release.startswith("6.6."), f"the machine runs Linux {release}"

    # a crash helper skips outside the process its test starts, and Linux 6.6 has no flag for the persistent table each
    # of the others needs
    skips = {
        "TestBorderCrashHelper",
        "TestBorderReadsTheTableTheCloseOfItsOwnersSocketLeftWithinAPoll/a_persistent_table_a_live_socket_owns",
        "TestBorderRoundTripKeepsTheFlaggedTablesDiagnosisBesideTheRewritesError/a_persistent_table_a_live_socket_owns",
        "TestBorderRoundTripKeepsTheFlaggedTablesDiagnosisBesideTheRewritesError/an_orphaned_persistent_table",
        "TestBorderTakenWriteKeepsAnOrphanedPersistentTableDormant",
        "TestKernelExitDownNamesTheFlagOfItsTableMadeAgain",
        "TestKernelExitKeepsItsLabelWhileAnotherWriterRacesItsTable",
    }
    out = machine.succeed("cd ${ranet3.src}/internal/egress/kernel && ${exitTests}/bin/exit-tests -test.v 2>&1")
    print(out)
    skipped = set(re.findall(r"^\s*--- SKIP: (\S+)", out, re.M))
    assert skipped == skips, f"skipped beside those named: {skipped - skips}, named and not skipped: {skips - skipped}"

    def network():
        """each line of the machine's links, addresses, routes, rules and tables"""
        commands = ["ip -br link", "ip -br address", "ip -4 route show table all", "ip -6 route show table all", "ip -4 rule", "ip -6 rule", "nft list ruleset"]
        return [f"{command}: {' '.join(line.split())}" for command in commands for line in machine.succeed(command).splitlines()]

    # a family is ready here once the host forwards it and the exit's rules read back as written. In a mesh of one node
    # the daemon looks up no route for it, and no packet crosses its exit. The uplink and its default routes are the
    # host's own, which the stop has to leave as they were
    machine.succeed(
        "sysctl -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1",
        "ip link add up0 type dummy",
        "ip link set up0 up",
        "ip address add 198.51.100.2/24 dev up0",
        "ip address add 2001:db8:ffff::2/64 dev up0 nodad",
        "ip route add default via 198.51.100.1 dev up0",
        "ip -6 route add default via 2001:db8:ffff::1 dev up0",
        "${mesh}",
    )
    before = network()
    machine.succeed("systemctl start ranet3.service")
    machine.wait_until_succeeds("""ranet3 status --json | jq -e '.egress.ready == ["ipv4", "ipv6"]'""", timeout=60)
    assert network() != before, "the exit is ready and changed nothing the stop is compared by"
    machine.succeed("systemctl stop ranet3.service")
    assert machine.succeed("systemctl show -p Result --value ranet3.service").strip() == "success"
    after = network()
    # the rules that keep the overlay off the uplink while the daemon is stopped, all a stop leaves
    kept = [
        "ip -4 rule: 32764: from all to 203.0.113.0/24 lookup main suppress_prefixlength 23 proto 155",
        "ip -4 rule: 32765: from all to 203.0.113.0/24 unreachable proto 155",
        "ip -6 rule: 32764: from all to 2001:db8::/48 lookup main suppress_prefixlength 47 proto 155",
        "ip -6 rule: 32765: from all to 2001:db8::/48 unreachable proto 155",
    ]
    assert sorted(after) == sorted(before + kept), f"the stop is to leave {kept}, left {set(after) - set(before)} and took {set(before) - set(after)}"
  '';
}
