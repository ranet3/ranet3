# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

# The resolver serves processes on this host alone. Its root tests build their
# own namespaces, so they skip under the go-test check, which builds as an
# unprivileged user, and here the package's test binary runs whole as root
# against a real kernel. The machine then runs systemd-resolved, and this
# host's native resolver paths reach the listener the way split DNS sends the
# zone to it: glibc through nss-resolve and through its own stub, resolvectl
# and dig, over UDP and TCP in each family.
{
  lib,
  dnsutils,
  iproute2,
  python3,
  ranet3,
  testers,
  util-linux,
  writableTmpDirAsHomeHook,
}:

let
  dnsTests = ranet3.overrideAttrs (prev: {
    pname = "ranet3-dns-tests";
    nativeBuildInputs = prev.nativeBuildInputs ++ [ writableTmpDirAsHomeHook ];
    buildPhase = ''
      go test -c -o dns-tests ./internal/dns/
    '';
    installPhase = ''
      install -Dm755 dns-tests "$out/bin/dns-tests"
    '';
  });
in
testers.runNixOSTest {
  name = "ranet3-dns";

  meta.platforms = lib.platforms.linux;

  nodes.machine = {
    environment.systemPackages = [
      dnsutils
      iproute2
      util-linux
    ];
    services.resolved.enable = true;
    systemd.services.systemd-resolved = {
      unitConfig.ConditionPathExists = "/run/netns/dns";
      serviceConfig.NetworkNamespacePath = "/run/netns/dns";
    };
    # nothing but the tests writes the machine's links, and no server outside it answers
    networking.useDHCP = false;
    virtualisation.memorySize = 1024;
    virtualisation.cores = 2;
  };

  testScript = builtins.readFile ../start-bound/start.py + ''
    import re

    start_machines()
    machine.wait_for_unit("multi-user.target")

    binary = "${dnsTests}/bin/dns-tests"
    serve = "TestServeForNativePaths"

    # every test but the one the native paths drive, each root test in namespaces of its own
    out = machine.succeed(f"cd ${ranet3.src}/internal/dns && {binary} -test.v -test.skip '^{serve}$' 2>&1")
    print(out)
    passed = set(re.findall(r"^--- PASS: (\S+)", out, re.M))
    skipped = re.findall(r"^\s*--- SKIP: (\S+)", out, re.M)
    assert not skipped, f"skipped under root: {skipped}"
    listed = [name for name in machine.succeed(f"{binary} -test.list '.'").split() if name != serve]
    unpassed = [name for name in listed if name not in passed]
    assert not unpassed, f"listed and not passed: {unpassed}"

    def native(command):
        return machine.succeed(f"ip netns exec dns {command}")

    # the listener on each loopback address, beside a tun whose link carries the zone
    report = "/run/dns-serve.report"
    machine.succeed(f"systemd-run --unit=dns-serve ${python3}/bin/python3 ${./guest.py} {binary} {report}")
    machine.wait_until_succeeds(f"grep -qx listening {report}")
    fixture_pid = int(machine.succeed(f"grep '^pid ' {report}").split()[1])
    machine.succeed(f"ip netns attach dns {fixture_pid}")
    machine.succeed("systemctl start systemd-resolved.service")
    machine.wait_for_unit("systemd-resolved.service")
    native("resolvectl dns ranet3 127.0.0.153 ::1")
    native("resolvectl domain ranet3 '~mesh.example.test'")
    print(native("resolvectl status ranet3"))

    member = ["192.0.2.7", "2001:db8::7"]

    def answers(command, want):
        out = native(command)
        print(f"{command}:\n{out}")
        missing = [address for address in want if address not in out]
        assert not missing, f"{command} answered without {missing}"

    # the host's own queries over UDP: nss-resolve, glibc's own stub through nss-dns, resolvectl, and dig at each address
    answers("getent ahosts db.mesh.example.test", member)
    answers("getent -s hosts:dns ahosts db.mesh.example.test", member)
    answers("resolvectl query --cache=no db.mesh.example.test", member)
    for server in ["127.0.0.153", "::1"]:
        answers(f"dig @{server} +notcp +short +tries=1 db.mesh.example.test A", member[:1])
        answers(f"dig @{server} +notcp +short +tries=1 db.mesh.example.test AAAA", member[1:])

    # over TCP: resolved's retry on a truncated answer, glibc's stub with use-vc, and dig +tcp at each address
    answers("resolvectl query --cache=no tc.mesh.example.test", member)
    answers("env RES_OPTIONS=use-vc getent -s hosts:dns ahosts db.mesh.example.test", member)
    for server in ["127.0.0.153", "::1"]:
        answers(f"dig @{server} +tcp +short +tries=1 db.mesh.example.test A", member[:1])
        answers(f"dig @{server} +tcp +short +tries=1 db.mesh.example.test AAAA", member[1:])

    machine.succeed(f"touch {report}.stop")
    machine.wait_until_fails("systemctl is-active dns-serve")
    assert machine.succeed("systemctl show dns-serve --property=ExecMainStatus --value").strip() == "0", "native resolver fence or fixture failed"
    print(machine.succeed("journalctl -u dns-serve --no-pager"))
    result = machine.succeed(f"cat {report}")
    print(result)
    counts = {address: (int(udp), int(tcp)) for address, udp, tcp in re.findall(r"^answered (\S+) udp (\d+) tcp (\d+)$", result, re.M)}
    assert set(counts) == {"127.0.0.153", "::1"}, f"the report names {counts}"
    for address in counts:
        assert counts[address][0] >= 2 and counts[address][1] >= 2, f"{address} answered {counts[address]}, at least dig's two queries over each transport"
    assert sum(tcp for _, tcp in counts.values()) >= 5, f"resolved's retry over TCP reached no listener: {counts}"
    assert "refused offhost 0 unreported 0 busy 0" in result, f"the listener refused a query of this host: {result}"
    machine.succeed("systemctl stop systemd-resolved.service")
    assert "dns" in {row.split()[0] for row in machine.succeed("ip netns list").splitlines()}, "the native resolver namespace is missing"
    machine.succeed("ip netns delete dns")
  '';
}
