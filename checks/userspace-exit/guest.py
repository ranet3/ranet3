# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

import difflib
import json
import os
import re
import socket
import subprocess
import sys
from pathlib import Path

SYSCTLS = (
    "net/ipv4/ip_unprivileged_port_start",
    "net/ipv4/icmp_errors_extension_mask",
    "net/ipv6/icmp/errors_extension_mask",
    "net/ipv6/conf/default/accept_dad",
)
MODULES = (
    "tun",
    "veth",
    "nf_tables",
    "nft_reject_inet",
    "nf_reject_ipv4",
    "nf_reject_ipv6",
)
SERVERS = (
    "203.0.113.5/32",
    "2001:db8:3::5/128",
    "203.0.113.6/32",
    "203.0.113.7/32",
    "2001:db8:3::6/128",
    "2001:db8:3::7/128",
)
EXTRAS = (
    "198.51.100.1/25",
    "198.51.100.129/25",
    "203.0.113.40/32",
    "2001:db8:3::40/128",
)


def command(*args):
    return subprocess.check_output(args, text=True)


def canonical(text):
    return sorted(json.dumps(item, sort_keys=True) for item in json.loads(text))


def read_sysctl(name):
    try:
        return Path("/proc/sys", name).read_text()
    except FileNotFoundError:
        return None


def nft_snapshot():
    ruleset = json.loads(command("nft", "-j", "list", "ruleset"))
    counters = []

    def strip_counter_values(value):
        if isinstance(value, dict):
            result = {}
            for key, child in value.items():
                if key == "counter" and isinstance(child, dict):
                    counters.append({
                        name: child[name]
                        for name in ("packets", "bytes")
                        if name in child
                    })
                    result[key] = {
                        name: strip_counter_values(item)
                        for name, item in child.items()
                        if name not in ("packets", "bytes")
                    }
                else:
                    result[key] = strip_counter_values(child)
            return result
        if isinstance(value, list):
            return [strip_counter_values(item) for item in value]
        return value

    structure = strip_counter_values(ruleset)
    return (
        json.dumps(structure, sort_keys=True, indent=2),
        json.dumps(counters, sort_keys=True),
    )


# the run's own output is the test binary's alone, which test.py parses line by line, so diagnostics go to stderr
def print_nft_difference(mode, before, after):
    changes = list(difflib.unified_diff(
        before.splitlines(), after.splitlines(),
        fromfile=f"{mode} before nft structure", tofile=f"{mode} after nft structure", lineterm="",
    ))
    if not changes:
        return
    print("nft structural difference, counter values excluded, at most 32 lines, addresses masked:",
          file=sys.stderr, flush=True)
    for line in changes[:32]:
        line = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "<ip>", line)
        line = re.sub(r"\b[0-9a-f]{2}(?::[0-9a-f]{2}){5}\b", "<mac>", line, flags=re.I)
        line = re.sub(r"(?<![0-9a-f:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![0-9a-f:])",
                      "<ip6>", line, flags=re.I)
        print(line[:240], file=sys.stderr, flush=True)
    if len(changes) > 32:
        print(f"... {len(changes) - 32} additional structural diff lines omitted", file=sys.stderr, flush=True)


def state():
    links = json.loads(command("ip", "-j", "link", "show"))
    addresses = json.loads(command("ip", "-j", "addr", "show"))
    for entry in links + addresses:
        entry.pop("ifindex", None)
        entry.pop("link_index", None)
        entry.pop("link_netnsid", None)
    nft, nft_counters = nft_snapshot()
    return {
        "links": sorted(json.dumps(item, sort_keys=True) for item in links),
        "addresses": sorted(json.dumps(item, sort_keys=True) for item in addresses),
        "routes4": canonical(command("ip", "-j", "-4", "route", "show", "table", "all")),
        "routes6": canonical(command("ip", "-j", "-6", "route", "show", "table", "all")),
        "rules4": canonical(command("ip", "-j", "-4", "rule", "show")),
        "rules6": canonical(command("ip", "-j", "-6", "rule", "show")),
        "nft": nft,
        "nftCounters": nft_counters,
        "sysctls": {name: read_sysctl(name) for name in SYSCTLS},
        "resolv": Path("/etc/resolv.conf").read_text(),
    }


def settled():
    addresses = json.loads(command("ip", "-j", "addr", "show"))
    assert all(not info.get("tentative", False)
               for link in addresses for info in link["addr_info"]), "guest has a tentative address"


def preflight():
    assert os.geteuid() == 0, "root is required"
    caps = int(next(line.split()[1] for line in Path("/proc/self/status").read_text().splitlines() if line.startswith("CapEff:")), 16)
    for bit in (21, 12, 13, 10, 8):
        assert caps & (1 << bit), f"missing effective capability {bit}"
    for module in MODULES:
        assert Path("/sys/module", module).is_dir(), f"missing module {module}"
    command("ip", "tuntap", "add", "dev", "checktun", "mode", "tun")
    command("ip", "link", "delete", "checktun")
    for family, protocol in ((socket.AF_INET, socket.IPPROTO_ICMP), (socket.AF_INET6, socket.IPPROTO_ICMPV6)):
        with socket.socket(family, socket.SOCK_RAW, protocol):
            pass
    for name in SYSCTLS:
        value = read_sysctl(name)
        if value is not None:
            Path("/proc/sys", name).write_text(value)


# the state a mode's run leaves its namespace in, since the binary's TestMain brings a down loopback up as root and the
# main tests address their servers on it
def reference(mode):
    command("ip", "link", "set", "lo", "up")
    if mode == "main":
        for prefix in SERVERS + EXTRAS:
            args = ("nodad",) if ":" in prefix else ()
            command("ip", "address", "add", prefix, "dev", "lo", *args)
    print(json.dumps(state(), sort_keys=True))


# a new network namespace lets no group open an ICMP datagram socket, and the echo tests do not allow it themselves as
# the tests that call allowEchoSockets do
def allow_echo_sockets():
    group = str(os.getegid())
    path = Path("/proc/sys/net/ipv4/ping_group_range")
    path.write_text(f"{group} {group}\n")
    assert path.read_text().split() == [group, group], f"ping_group_range reads {path.read_text()!r}"


def jumbogram_receive():
    command("ip", "link", "set", "lo", "up")
    command("ip", "address", "add", SERVERS[1], "dev", "lo", "nodad")
    address = SERVERS[1].split("/")[0]
    ip = socket.inet_pton(socket.AF_INET6, address)
    with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as listener, \
         socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as receiver, \
         socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x86DD)) as sender:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        listener.bind((address, 0))
        receiver.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        receiver.setsockopt(socket.IPPROTO_IPV6, 25, 1)  # IPV6_RECVERR
        receiver.setsockopt(socket.IPPROTO_IPV6, 31, 1)  # IPV6_RECVERR_RFC4884
        port = listener.getsockname()[1]
        receiver.bind((address, port))
        source_port = 40000 if port != 40000 else 40001
        receiver.connect((address, source_port))
        receiver.settimeout(0.5)

        udp = bytearray(8 + 65575)
        udp[:4] = source_port.to_bytes(2, "big") + port.to_bytes(2, "big")
        udp[8:] = b"\x6a" * 65575
        pseudo = ip + ip + len(udp).to_bytes(4, "big") + bytes((0, 0, 0, socket.IPPROTO_UDP))
        words = pseudo + udp + b"\0"
        checksum = sum(int.from_bytes(words[i:i + 2], "big") for i in range(0, len(words), 2))
        checksum = (checksum & 0xffff) + (checksum >> 16)
        checksum = (checksum & 0xffff) + (checksum >> 16)
        udp[6:8] = ((~checksum & 0xffff) or 0xffff).to_bytes(2, "big")
        hop = bytes((socket.IPPROTO_UDP, 0, 0xc2, 4)) + (8 + len(udp)).to_bytes(4, "big")
        header = bytes((0x60, 0, 0, 0, 0, 0, 0, 64)) + ip + ip
        packet = header + hop + udp
        command("ip", "link", "set", "lo", "mtu", str(len(packet)))

        def checksum_errors():
            return int(next(line.split()[1] for line in Path("/proc/net/snmp6").read_text().splitlines()
                            if line.startswith("Udp6InCsumErrors ")))

        def receive(size):
            before = checksum_errors()
            sender.sendto(packet, ("lo", 0x86DD))
            try:
                received = len(receiver.recv(size))
            except TimeoutError:
                received = 0
            return received, checksum_errors() - before

        assert receive(131072) == (65575, 0), "guest cannot receive the full jumbogram"
        short = receive(65527)
        assert short in ((0, 1), (65527, 0)), f"unexpected guest short jumbogram receive: {short}"
        print(json.dumps({"short_receive": "checksum_error" if short == (0, 1) else "delivered"}))


NAMESPACE = ("links", "addresses", "routes4", "routes6", "rules4", "rules6", "nft")


def checked(mode, binary, directory, pattern, empty_path, reference_path, setup):
    environment = dict(os.environ)
    assert "USERSPACE_EXIT_VM" not in environment, "userspace VM command is already set"
    # the binary's fence fails a run that leaves the fence's namespace changed, as the tests change theirs, so they get
    # one of their own, whose end state run() compares
    environment["USERSPACE_EXIT_VM"] = json.dumps([
        "unshare", "-n", sys.executable, __file__, "run", mode, binary, directory, pattern, empty_path, reference_path, setup,
    ])
    return subprocess.run(
        [binary, "-test.run", pattern, "-test.count=1", "-test.v"],
        cwd=directory,
        env=environment,
    ).returncode


def run(mode, binary, directory, pattern, empty_path, reference_path, setup):
    initial = state()
    assert all(not row for row in (initial["routes4"], initial["routes6"])), "namespace has routes before the test"
    assert all("UP" not in json.loads(link)["flags"] for link in initial["links"]), "namespace has an up link before the test"
    empty = json.loads(Path(empty_path).read_text())
    for key in NAMESPACE:
        assert initial[key] == empty[key], f"{mode} namespace is not empty in {key}: {initial[key]} != {empty[key]}"
    if setup == "echo":
        allow_echo_sockets()
    else:
        assert setup == "empty", f"unknown namespace setup: {setup}"
    result = None
    try:
        result = subprocess.run(
            ["timeout", "-k", "15s", "12m" if mode == "main" else "4m", binary,
             "-test.run", pattern, "-test.count=1", "-test.v"],
            cwd=directory,
            env={key: value for key, value in os.environ.items() if key not in (
                "USERSPACE_FLOW_COST", "RANET3_RIG_CARRIED", "RANET3_EXIT_BENCH")},
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        print(result.stdout, flush=True)
    finally:
        try:
            after = state()
            expected = json.loads(Path(reference_path).read_text())
            if after["nft"] != expected["nft"]:
                print_nft_difference(mode, expected["nft"], after["nft"])
            for key in NAMESPACE:
                assert after[key] == expected[key], f"{mode} namespace changed {key}: {after[key]} != {expected[key]}"
        except Exception as error:
            print(f"{mode} namespace check failed: {error!r}", file=sys.stderr, flush=True)
            raise SystemExit(3) from error
    return result.returncode


if __name__ == "__main__":
    action, *args = sys.argv[1:]
    {"snapshot": lambda: print(json.dumps(state(), sort_keys=True)),
     "settled": settled,
     "preflight": preflight,
     "reference": lambda: reference(*args),
     "checked": lambda: sys.exit(checked(*args)),
     "run": lambda: sys.exit(run(*args)),
     "jumbogram_receive": jumbogram_receive}[action]()
