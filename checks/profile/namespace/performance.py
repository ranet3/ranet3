#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Nick Cao
# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: MIT AND FSL-1.1-ALv2

"""Run only inside unshare --user --map-root-user --mount --net.

The client and the peer communicate over a private veth pair. The peer owns a
second network namespace and is either a Linux/strongSwan gateway or, under
--peer ranet3, a second ranet3 instance answering as a responder. No
host interfaces or services are modified. Logs and profiles remain in --output
after processes exit.
"""

import argparse
import concurrent.futures
import hashlib
import itertools
import json
import os
import re
import shutil
import subprocess
import time
import urllib.request
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("--client", required=True, type=Path)
parser.add_argument("--output", required=True, type=Path)
parser.add_argument(
    "--fixtures", type=Path, default=Path(__file__).resolve().parents[2] / "fixtures"
)
parser.add_argument("--cores", type=int, default=6)
parser.add_argument("--duration", type=int, default=15)
parser.add_argument("--streams", type=int, default=8)
parser.add_argument("--directions", default="bidir")
parser.add_argument("--gro", choices=["on", "off"])
parser.add_argument("--delay", default=None)
parser.add_argument("--protocol", choices=["tcp", "udp"])
parser.add_argument(
    "--rate", type=float, default=10, help="aggregate UDP Gbit/s per direction"
)
parser.add_argument(
    "--replay-window",
    type=int,
    default=4096,
    help="anti-replay window for every instance in the run, strongSwan and "
    "ranet3 alike, so a value other than the default still compares the "
    "two arms at the same window rather than one against the other's default",
)
parser.add_argument("--affinity")
parser.add_argument(
    "--peer", choices=["strongswan", "ranet3"], default="strongswan"
)
parser.add_argument("--peer-affinity")
parser.add_argument("--peer-cores", type=int)
parser.add_argument(
    "--load-affinity",
    help="pin both iperf3 processes, which otherwise float over every cpu "
    "including the ones under test",
)
parser.add_argument("--client-port", type=int, default=20000)
parser.add_argument("--congestion", choices=("cubic", "bbr"))
parser.add_argument("--packets", type=Path, help="Packet generator and receiver binary")
parser.add_argument("--pps", type=int, default=100000)
parser.add_argument("--case")
parser.add_argument("--diagnostic", action="store_true")
parser.add_argument("--overload", type=int, default=2000000)
parser.add_argument("--transit-affinity")
args = parser.parse_args()
ranet_peer = args.peer == "ranet3"
work = None
if args.case is None and args.packets:
    args.case = "direct"
if args.protocol is None:
    args.protocol = "udp" if args.packets else "tcp"
if args.case is not None:
    import packets
    import results
    from lab import Lab, converge, namespaces, targets

    if args.case not in ("tcp", *results.CASES) or bool(args.packets) != (args.case in results.CASES):
        parser.error("unknown case or case inconsistent with --packets")
    if not ranet_peer or args.streams != 8:
        parser.error("comparison cases require --peer ranet3 and eight streams")
    if args.protocol != ("udp" if args.packets else "tcp") or (args.packets and args.congestion):
        parser.error("protocol or congestion setting inconsistent with the case")
if args.transit_affinity == "":
    parser.error("empty transit CPU list")
if args.transit_affinity is not None and args.case != "forward":
    parser.error("transit CPUs require the forward case")
if args.diagnostic and args.case is None:
    parser.error("diagnostic runs require a comparison case")


def cpu_list(spec):
    # taskset's own list syntax, parsed here so a typo fails before the run
    # rather than as a pinned process that exits during startup.
    selected = set()
    for part in spec.split(","):
        bounds = part.split("-")
        if len(bounds) > 2 or not all(bound.isdigit() for bound in bounds):
            parser.error(f"invalid cpu list {spec!r}")
        first, last = int(bounds[0]), int(bounds[-1])
        available = os.sched_getaffinity(0)
        if first > last or last > max(available):
            parser.error(f"unavailable cpu in {spec!r}")
        selected.update(range(first, last + 1))
    if not selected <= available:
        parser.error(f"unavailable cpu in {spec!r}")
    if not selected:
        parser.error(f"invalid cpu list {spec!r}")
    return selected


if args.cores < 1 or args.duration < 1 or args.streams < 1 or args.rate < 0:
    parser.error(
        "cores, duration, and streams must be positive; rate must be nonnegative"
    )
if not ranet_peer and (args.peer_affinity or args.peer_cores):
    parser.error("--peer-affinity and --peer-cores require --peer ranet3")
if args.peer_cores is not None and args.peer_cores < 1:
    parser.error("peer-cores must be positive")
specs = {
    "--affinity": args.affinity,
    "--peer-affinity": args.peer_affinity,
    "--load-affinity": args.load_affinity,
    "--transit-affinity": args.transit_affinity,
}
pinned = {name: cpu_list(spec) for name, spec in specs.items() if spec}
if args.case == "forward" and len(pinned.get("--transit-affinity", ())) < 2:
    parser.error("forward requires at least two transit CPUs")
for left, right in itertools.combinations(sorted(pinned), 2):
    # Two of these on one cpu measures how they contend, not the dataplane.
    # iperf3 matters as much as the instances here: at ten gigabits the two
    # iperf3 processes are a serious consumer, and unpinned they land on the
    # cpus under test.
    if overlap := pinned[left] & pinned[right]:
        parser.error(f"{left} and {right} share cpus {sorted(overlap)}")
if any(
    direction not in {"bidir", "outbound", "inbound"}
    for direction in args.directions.split(",")
):
    parser.error(
        "directions must be a comma-separated list of outbound, inbound, or bidir"
    )
if args.case is not None:
    if args.packets:
        args.packets = args.packets.resolve(strict=True)
    try:
        work = results.workload(args)
    except ValueError as error:
        parser.error(str(error))
    devices = Path("/proc/self/net/dev").read_text().splitlines()[2:]
    if [line.split(":")[0].strip() for line in devices] != ["lo"]:
        parser.error("comparisons require an empty network namespace")
uid_map = Path("/proc/self/uid_map").read_text().split()
if (
    os.geteuid() != 0
    or len(uid_map) != 3
    or uid_map[0] != "0"
    or uid_map[1] == "0"
    or uid_map[2] != "1"
):
    parser.error(
        "run with unshare --user --map-root-user --mount --net as an ordinary user"
    )
args.client, args.fixtures, args.output = (
    args.client.resolve(),
    args.fixtures.resolve(),
    args.output.resolve(),
)
if not args.client.is_file():
    parser.error(f"client binary does not exist: {args.client}")
commands = {}
for name in [
    "ip",
    "mount",
    "unshare",
    "setpriv",
    "nsenter",
    "sleep",
    "cat",
    "bird",
    "charon-systemd",
    "swanctl",
    "ping",
    "tc",
    "taskset",
    "iperf3",
    "ethtool",
    *(["sysctl"] if args.packets and args.case == "exit" else []),
]:
    executable = shutil.which(name)
    if executable is None:
        parser.error(f"required program {name!r} is missing, use nix develop .#ranet3")
    commands[name] = str(Path(executable).resolve())
for name in ["sleep", "cat"]:
    # Preserve argv[0] for coreutils' multicall binary.
    commands[name] = str(Path(commands[name]).parent / name)
# NixOS may expose mount through a security wrapper. Use the util-linux
# executable directly: privileges come only from the private user namespace.
mount = Path(commands["unshare"]).parent / "mount"
if mount.exists():
    commands["mount"] = str(mount)
args.output.mkdir(parents=True, exist_ok=False)
with args.client.open("rb") as binary:
    client_hash = hashlib.file_digest(binary, "sha256").hexdigest()
(args.output / "metadata.json").write_text(
    json.dumps(
        {
            "arguments": vars(args),
            "workload": work,
            "kernel": os.uname().release,
            "client_sha256": client_hash,
            "iperf3": {
                "executable": commands["iperf3"],
                "version": subprocess.run(
                    [commands["iperf3"], "--version"],
                    check=True,
                    capture_output=True,
                    text=True,
                ).stdout,
            },
            "cpu_model": next(
                (
                    line.split(":", 1)[1].strip()
                    for line in Path("/proc/cpuinfo").read_text().splitlines()
                    if line.startswith("model name")
                ),
                "unknown",
            ),
        },
        indent=2,
        default=str,
    )
    + "\n"
)
processes = []
daemons = {}
# Every instance serves pprof and metrics. The client answers on its own
# loopback. The peer answers over a management veth kept off the data path, so
# no scrape shares the link under measurement.
client_pprof, client_metrics = "127.0.0.1:6060", "127.0.0.1:9669"
peer_pprof, peer_metrics = "10.201.0.2:6061", "10.201.0.2:9670"
instances = [("client", client_pprof, client_metrics)]
if ranet_peer:
    instances.append(("peer", peer_pprof, peer_metrics))
states = {name: args.output / (name + "-state") for name, _, _ in instances}
for directory in states.values():
    directory.mkdir(mode=0o700)



def run(command, gateway=False, check=True, **kwargs):
    command = [commands.get(str(command[0]), str(command[0]))] + [
        str(v) for v in command[1:]
    ]
    if gateway:
        command = [commands["nsenter"], "-t", str(ns.pid), "-n"] + command
    return subprocess.run(
        command,
        check=check,
        text=True,
        stdout=subprocess.PIPE,
        stderr=None if check and commands["ip"] in command else subprocess.STDOUT,
        **kwargs,
    )


def bound(command):
    # The kernel kills it with this process, however that ends, and its namespaces go with it.
    return [commands["setpriv"], "--pdeathsig", "KILL", *command]


def start(command, name, gateway=False, env=None):
    command = [commands.get(str(command[0]), str(command[0]))] + [
        str(v) for v in command[1:]
    ]
    if name in ("client", "peer", "transit"):
        if work:
            results.require(not gateway, "daemon placement must use the checked namespace")
            pid = target_pids[name]
            if pid != os.getpid():
                command = [commands["nsenter"], "-t", str(pid), "-n", *command]
        # The ancestors of the output directory have unmapped owners in this user namespace.
        directory = args.output / (name + "-control")
        directory.mkdir(mode=0o700)
        os.unshare(os.CLONE_NEWNS)
        run(["mount", "--bind", directory, "/run/ranet3"])
    if gateway:
        command = [commands["nsenter"], "-t", str(ns.pid), "-n"] + command
    command = bound(command)
    with (args.output / (name + ".log")).open("w") as log:
        proc = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT, env=env)
    processes.append(proc)
    if name in ("client", "peer", "transit"):
        daemons[name] = proc
    return proc


def link_up(device, gateway=False):
    result = run(["ip", "-j", "link", "show", "dev", device], gateway=gateway, check=False)
    return result.returncode == 0 and "UP" in json.loads(result.stdout)[0]["flags"]


def wait_for(test, message, timeout=15, error=RuntimeError):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            if test():
                return
        except FileNotFoundError:
            pass
        for proc in processes:
            if proc.poll() is not None:
                raise RuntimeError(
                    f"process {proc.args} exited with {proc.returncode}; see {args.output}"
                )
        time.sleep(0.1)
    raise error(message)


# The client keeps the unsuffixed artifact names the strongSwan mode writes, so
# one output directory reads the same way in both modes.
def suffix(name):
    return "" if name == "client" else "-" + name


def fetch(url, seconds=0):
    try:
        with urllib.request.urlopen(url, timeout=seconds + 10) as response:
            return response.read()
    except OSError as error:
        # With a case a daemon that stays silent fails its arm, as on its control socket.
        if work and isinstance(getattr(error, "reason", error), TimeoutError):
            name = url.split("?")[0].rsplit("/", 1)[1]
            raise results.Failure(f"{name} request timed out") from error
        raise


def scrape(address):
    return fetch(f"http://{address}/metrics").decode()


def parse_xfrm_stat(text):
    # /proc/net/xfrm_stat is "Name value" per line. Every counter is an error
    # counter, inbound and outbound alike.
    counters = {}
    for line in text.splitlines():
        fields = line.split()
        if len(fields) == 2:
            counters[fields[0]] = int(fields[1])
    return counters


def sample(text, metric):
    # Sums every series of one metric, so a per-neighbor gauge reduces to the
    # count of live neighbors and a bare gauge returns itself. A metric the
    # exporter never wrote reads as None rather than as zero.
    total, found = 0.0, False
    for line in text.splitlines():
        series, _, value = line.rpartition(" ")
        if line.startswith("#") or not (
            series == metric or series.startswith(metric + "{")
        ):
            continue
        total, found = total + float(value), True
    return total if found else None


def babel_state(text):
    # The four numbers that separate a converged mesh from a degraded one.
    return {
        "sessions": sample(text, "ranet3_sessions"),
        "neighbors": sample(text, "ranet3_babel_neighbor_up"),
        "routes_selected": sample(text, "ranet3_babel_routes_selected"),
        "routes_originated": sample(text, "ranet3_babel_routes_originated"),
    }


def profile(direction, name, address):
    url = f"http://{address}/debug/pprof/profile?seconds={args.duration}"
    (args.output / (direction + suffix(name) + ".pprof")).write_bytes(
        fetch(url, args.duration)
    )


def sample_state(direction):
    time.sleep(args.duration / 2)
    for name, address, metrics in instances:
        (args.output / (direction + suffix(name) + "-goroutines.txt")).write_bytes(
            fetch(f"http://{address}/debug/pprof/goroutine?debug=2")
        )
        if ranet_peer:
            (args.output / (direction + suffix(name) + "-metrics.txt")).write_text(
                scrape(metrics)
            )
    (args.output / (direction + "-links.txt")).write_text(
        run(["ip", "-s", "link"]).stdout
    )
    (args.output / (direction + "-udp.txt")).write_text(
        run(["cat", "/proc/net/snmp"]).stdout
    )
    for side, gateway in [("client", False), ("gateway", True)]:
        (args.output / f"{direction}-{side}-packet-sockets.txt").write_text(
            run(["cat", "/proc/net/packet"], gateway=gateway).stdout
        )


def unfinished(label, end, output=""):
    """What an iperf3 client that did not finish means. The plain direction ran first, with the same server and the same
    client, so it is the tunnel that lets one hang or find no way to the server. Any other end says nothing about it."""
    error = re.search(r'"error":\s*"(.*)"', output)
    detail = error[1] if error else output
    lost = end == "did not end" or re.search("Network is unreachable|No route to host|Connection timed out", detail)
    if work and label != "plain-bidir" and server.poll() is None and lost:
        return results.Failure(f"{label} traffic {end}")
    return ValueError(f"{label} traffic {end}: {detail}")


def traffic(label, address, flags, collect_profile=False):
    print(
        f"Starting {label}: cores={args.cores}, streams={args.streams}, seconds={args.duration}",
        flush=True,
    )
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(instances) + 1) as pool:
        pending = []
        if collect_profile:
            pending = [
                pool.submit(profile, label, name, address)
                for name, address, _ in instances
            ]
            pending.append(pool.submit(sample_state, label))
        if args.protocol == "tcp" and args.congestion:
            flags = flags + ["--congestion", args.congestion]
        if args.protocol == "udp":
            flags = flags + [
                "--udp",
                "--gsro",
                "-w",
                "4M",
                "-l",
                "1300",
                "-b",
                str(int(args.rate * 1e9 / args.streams)),
            ]
        port = (
            args.client_port
            + {"plain-bidir": 0, "outbound": 100, "inbound": 200, "bidir": 300}[label]
        )
        flags = flags + ["--cport", str(port)]
        load = [commands["taskset"], "-c", args.load_affinity] if args.load_affinity else []
        try:
            result = run(
                bound(
                    load
                    + [commands["iperf3"], "-c", address, "-P", args.streams, "-t", args.duration, "--json"]
                    + flags
                ),
                check=False,
                timeout=args.duration + 15,
            )
        except subprocess.TimeoutExpired as error:
            raise unfinished(label, "did not end") from error
        (args.output / (label + ".json")).write_text(result.stdout)
        if result.returncode or '"error":' in result.stdout:
            # Stopped by a signal that it catches, it says so in its report and ends in 0.
            raise unfinished(label, "was killed" if result.returncode < 0 else "failed", result.stdout)
        data = json.loads(result.stdout)
        if work and label == "plain-bidir":
            results.require(all(results.tcp_rates(label, data)), "nothing delivered beside the tunnel")
        summary = {
            key: value
            for key, value in data.get("end", {}).items()
            if key.startswith("sum_")
        }
        print(json.dumps({"label": label, "end": summary}), flush=True)
        for future in pending:
            future.result()


tunnel = []


def check_tunnel():
    tunnel.append({name: packets.tunnel(args.output / (name + "-control") / "control.sock", proc.pid)[1]
                   for name, proc in daemons.items()})
    (args.output / "tunnel.json").write_text(json.dumps(tunnel))
    results.check_disturbed(*tunnel)


def gone():
    exited = [name for name, proc in daemons.items() if proc.poll() is not None]
    return " and ".join(exited) + " daemon exited" if exited else None


try:
    # Isolate daemon PID/socket files as well as networking. All executable
    # paths were resolved before hiding the host's /run/current-system link.
    run(["mount", "-t", "tmpfs", "tmpfs", "/run"])
    if not Path("/var/run").samefile("/run"):
        raise RuntimeError("the runtime directory must refer to the private mount")
    Path("/run/ranet3").mkdir(mode=0o700)
    ns = start(["unshare", "--net", commands["sleep"], "infinity"], "namespace")
    wait_for(
        lambda: (
            os.readlink(f"/proc/{ns.pid}/ns/net") != os.readlink("/proc/self/ns/net")
        ),
        "gateway namespace did not start",
    )
    client_links = [
        ["ip", "link", "set", "lo", "up"],
        ["ip", "link", "add", "client0", "type", "veth", "peer", "name", "gateway0"],
        ["ip", "link", "set", "gateway0", "netns", ns.pid],
        ["ip", "addr", "add", "10.200.0.1/30", "dev", "client0"],
        ["ip", "link", "set", "client0", "up"],
    ]
    gateway_links = [
        ["ip", "link", "set", "lo", "up"],
        ["ip", "addr", "add", "10.200.0.2/30", "dev", "gateway0"],
        ["ip", "link", "set", "gateway0", "up"],
    ]
    # A second veth pair carries pprof and metrics only, so scraping the peer
    # never shares the link the benchmark is measuring.
    manage_client = [
        ["ip", "link", "add", "manage0", "type", "veth", "peer", "name", "manage1"],
        ["ip", "link", "set", "manage1", "netns", ns.pid],
        ["ip", "addr", "add", "10.201.0.1/30", "dev", "manage0"],
        ["ip", "link", "set", "manage0", "up"],
    ]
    manage_gateway = [
        ["ip", "addr", "add", "10.201.0.2/30", "dev", "manage1"],
        ["ip", "link", "set", "manage1", "up"],
    ]
    # swan0 is strongSwan's half of the tunnel. A ranet3 peer terminates
    # ESP in userspace and creates its own TUN instead.
    swan_links = [
        ["ip", "link", "add", "swan0", "type", "xfrm", "dev", "gateway0", "if_id", "1"],
        ["ip", "link", "set", "swan0", "mtu", "1400", "multicast", "on", "up"],
        ["ip", "addr", "add", "fe80::1/64", "dev", "swan0", "nodad"],
        ["ip", "addr", "add", "fd00:99::1/64", "dev", "swan0", "nodad"],
    ]
    for command in client_links + (manage_client if ranet_peer else []):
        run(command)
    for command in gateway_links + (manage_gateway if ranet_peer else swan_links):
        run(command, gateway=True)
    for interface, gateway in [("client0", False), ("gateway0", True)]:
        if args.delay:
            run(
                [
                    "tc",
                    "qdisc",
                    "add",
                    "dev",
                    interface,
                    "root",
                    "netem",
                    "delay",
                    args.delay,
                    "limit",
                    "100000",
                ],
                gateway=gateway,
            )
        if args.gro:
            run(["ethtool", "-K", interface, "gro", args.gro], gateway=gateway)
        (args.output / (interface + "-offloads.txt")).write_text(
            run(["ethtool", "-k", interface], gateway=gateway).stdout
        )
    if not ranet_peer:
        swan_dir = args.output / "swanctl"
        for directory in [
            "x509",
            "x509ca",
            "x509ocsp",
            "x509aa",
            "x509ac",
            "x509crl",
            "rsa",
            "ecdsa",
            "pkcs8",
            "pkcs12",
        ]:
            (swan_dir / directory).mkdir(parents=True, exist_ok=True)
        for directory, fixture in [
            ("private", "org-key.pem"),
            ("pubkey", "org-pub.pem"),
        ]:
            (swan_dir / directory).mkdir(parents=True, exist_ok=True)
            shutil.copyfile(args.fixtures / fixture, swan_dir / directory / fixture)
        swan_conf = swan_dir / "swanctl.conf"
        swan_conf.write_text("""connections {
  ranet {
    version = 2
    local_addrs = 10.200.0.2
    remote_addrs = 10.200.0.1
    local_port = 13000
    remote_port = 14000
    encap = yes
    mobike = no
    if_id_in = 1
    if_id_out = 1
    local {
      auth = pubkey
      pubkeys = org-pub.pem
      id = "O=testorg, CN=server, serialNumber=1"
    }
    remote {
      auth = pubkey
      pubkeys = org-pub.pem
      id = "O=testorg, CN=client, serialNumber=2"
    }
    children {
      default {
        local_ts = 0.0.0.0/0, ::/0
        remote_ts = 0.0.0.0/0, ::/0
        mode = tunnel
      }
    }
  }
}
""")
        swan_conf.write_text(
            swan_conf.read_text().replace(
                "        mode = tunnel",
                f"        replay_window = {args.replay_window}\n        mode = tunnel",
            )
        )
        strong_conf = args.output / "strongswan.conf"
        strong_conf.write_text(
            """charon-systemd {
  port = 0
  port_nat_t = 13000
  install_routes = no
  plugins {
    vici { socket = unix:///run/charon.vici }
    kernel-netlink { install_routes = no }
  }
  journal { default = -1 }
  filelog {
    stdout { default = 1; flush_line = yes }
  }
}
""".replace("; flush_line", "\n      flush_line")
        )
        env = dict(
            os.environ, STRONGSWAN_CONF=str(strong_conf), SWANCTL_DIR=str(swan_dir)
        )
        start(["charon-systemd"], "strongswan", gateway=True, env=env)
        wait_for(
            lambda: Path("/run/charon.vici").exists(),
            "strongSwan did not create its private VICI socket",
        )
        print(
            run(
                [
                    "swanctl",
                    "--load-all",
                    "--file",
                    swan_conf,
                    "--uri",
                    "unix:///run/charon.vici",
                ],
                gateway=True,
                env=env,
            ).stdout,
            flush=True,
        )
        bird_conf = args.output / "bird.conf"
        bird_conf.write_text("""log stderr all;
router id 10.200.0.2;
ipv6 sadr table sadr6;
protocol device { scan time 1; }
protocol kernel { ipv6 sadr { export all; import none; }; }
protocol static { ipv6 sadr; route fd00:99::/64 from ::/0 unreachable; }
protocol babel {
  ipv6 sadr { export all; import all; };
  interface "swan0" {
    type tunnel;
    rxcost 96;
    hello interval 500 ms;
    update interval 1 s;
    rtt cost 1024;
    rtt max 1024 ms;
    rx buffer 1500;
  };
}
""")
        start(
            [
                "bird",
                "-f",
                "-c",
                bird_conf,
                "-s",
                "/run/bird.ctl",
                "-P",
                "/run/bird.pid",
            ],
            "bird",
            gateway=True,
        )
    server = start(
        (["taskset", "-c", args.load_affinity] if args.load_affinity else [])
        + [commands["iperf3"], "-s"],
        "iperf-server",
        gateway=True,
    )
    public = (args.fixtures / "org-pub.pem").read_text().splitlines()[1]
    authority = "MCowBQYDK2VwAyEAxoImN8fTEOxXYnvgC6JZ0lN0n0qvZERwz/vlOjX3MkI="
    document = args.output / "document.json"
    document.write_text(
        json.dumps(
            {
                "nodes": [
                    {
                        "name": "testorg/client",
                        "key": public,
                        "endpoints": [
                            {
                                "id": "2",
                                "family": "ip4",
                                "address": "10.200.0.1",
                                "port": 14000,
                            }
                        ],
                    },
                    {
                        "name": "testorg/server",
                        "key": public,
                        "endpoints": [
                            {
                                "id": "1",
                                "family": "ip4",
                                "address": "10.200.0.2",
                                "port": 13000,
                            }
                        ],
                    },
                ]
            },
            sort_keys=True,
            separators=(",", ":"),
        )
    )
    if args.packets:
        lab = Lab(args, run, start, wait_for, work, ns.pid, commands)
        lab.prepare(document)
    if work:
        target_pids = {"client": os.getpid(), "peer": ns.pid}
        if args.case == "forward":
            target_pids["transit"] = lab.transit_pid
        intended = targets(target_pids)
        (args.output / "targets.json").write_text(json.dumps(intended))
    trust = args.output / "trust.cose"
    backup = args.output / "trust-backup"
    backup.mkdir(exist_ok=True)
    run(
        [
            args.client,
            "trust",
            "init",
            "--admin-dir",
            args.output / "trust-admin",
            "--mesh",
            "profile",
            "--backup",
            backup,
            "--key",
            args.fixtures / "authority-key.pem",
            "--out",
            trust,
            document,
        ]
    )
    if ranet_peer:
        # The same trust document and organization key, a second identity, and
        # nothing to dial: this instance only answers. Its tunnel addresses are
        # swan0's, so both modes measure the same path between the same two
        # endpoints.
        peer_conf = args.output / "peer.json"
        peer_conf.write_text(
            json.dumps(
                {
                    "node": "testorg/server",
                    "auth": {
                        "keys": [str(args.fixtures / "org-key.pem")],
                        "trust": str(trust),
                        "authority": [authority],
                    },
                    "link": {
                        "mtu": 1400,
                        "port": 13000,
                        "endpoints": [{"serial": "1", "family": "ip4"}],
                        "tun": "ranet1",
                        "listen": True,
                    },
                    "cap": {
                        "route": {"announce": ["fd00:99::/64"]},
                        "babel": {"hello": "500ms", "update": "1s"},
                        "crypto": {
                            "replay": args.replay_window,
                            "rekey": {"child": 0, "ike": 0},
                        },
                    },
                },
                indent=2,
            )
        )
        peer_command = [
            str(args.client),
            "daemon",
            "--config",
            peer_conf,
            "--state-dir",
            states["peer"],
            "--pprof",
            peer_pprof,
            "--metrics",
            peer_metrics,
        ]
        if args.peer_affinity:
            peer_command = ["taskset", "-c", args.peer_affinity] + peer_command
        if args.packets:
            lab.configure_peer(peer_conf, peer_metrics, peer_pprof)
        peer_proc = start(
            peer_command,
            "peer",
            gateway=not work,
            env=dict(os.environ, GOMAXPROCS=str(args.peer_cores or args.cores)),
        )
        wait_for(lambda: link_up("ranet1", gateway=True), "peer did not bring up TUN",
                 error=results.Failure if work else RuntimeError)
        for command in [
            ["ip", "addr", "add", "fd00:99::1/64", "dev", "ranet1", "nodad"],
            ["ip", "route", "add", "fd00:88::2/128", "dev", "ranet1"],
        ]:
            run(command, gateway=True)
    client_conf = args.output / "client.json"
    client_conf.write_text(
        json.dumps(
            {
                "node": "testorg/client",
                "auth": {
                    "keys": [str(args.fixtures / "org-key.pem")],
                    "trust": str(trust),
                    "authority": [authority],
                },
                "link": {
                    "mtu": 1400,
                    "port": 14000,
                    "endpoints": [{"serial": "2", "family": "ip4"}],
                    "tun": "ranet0",
                },
                "dial": {"to": ["testorg/server:1"]},
                "cap": {
                    "route": {"announce": ["fd00:88::2/128"]},
                    "babel": {"hello": "500ms", "update": "1s"},
                    "crypto": {
                        "replay": args.replay_window,
                        "rekey": {"child": 0, "ike": 0},
                    },
                },
            },
            indent=2,
        )
    )
    client_command = [
        str(args.client),
        "daemon",
        "--config",
        client_conf,
        "--state-dir",
        states["client"],
        "--pprof",
        client_pprof,
    ]
    client_command += ["--metrics", client_metrics]
    if args.affinity:
        client_command = ["taskset", "-c", args.affinity] + client_command
    if args.packets:
        lab.configure_client(client_conf, client_metrics, peer_proc.pid)
    client_proc = start(client_command, "client", env=dict(os.environ, GOMAXPROCS=str(args.cores)))
    wait_for(lambda: link_up("ranet0"), "client did not bring up TUN",
             error=results.Failure if work else RuntimeError)
    run(["ip", "addr", "add", "fd00:88::2/128", "dev", "ranet0", "nodad"])
    run(["ip", "route", "add", "fd00:99::/64", "dev", "ranet0"])
    if work:
        netns = namespaces(daemons)
        results.require(netns == intended, "wrong daemon namespace")
    convergence = results.Failure if work else RuntimeError
    if ranet_peer:
        # Each instance reports its own IKE and babel state, so a half-open
        # mesh fails here naming the side that never came up rather than as a
        # ping that times out for no stated reason.
        live = {}

        def established():
            for name, _, metrics in instances:
                try:
                    text = scrape(metrics)
                except (OSError, convergence):
                    return False
                live[name] = {
                    metric: sample(text, metric)
                    for metric in [
                        "ranet3_sessions",
                        "ranet3_babel_neighbor_up",
                    ]
                }
            return all(
                all(value is not None and value >= 1 for value in state.values())
                for state in live.values()
            )

        try:
            if work:
                converge(wait_for, established, "IKE and babel did not converge")
            else:
                wait_for(established, "IKE and babel did not converge", timeout=30)
        except RuntimeError as error:
            raise RuntimeError(f"{error}: {json.dumps(live)}") from error
    wait_for(
        lambda: (
            run(["ping", "-c", "1", "-W", "1", "fd00:99::1"], check=False).returncode
            == 0
        ),
        "ESP/Babel did not converge",
        timeout=30,
        error=convergence,
    )
    saved = {}
    for name in states:
        path = states[name] / "babel.json"
        wait_for(path.is_file, f"{name} did not save its Babel state")
        saved[name] = json.loads(path.read_text())
        assert saved[name]["node"] == {
            "org": "testorg",
            "name": "client" if name == "client" else "server",
        }, f"{name} saved another node's state: {saved[name]}"
    if ranet_peer:
        assert saved["client"]["router_id"] != saved["peer"]["router_id"], (
            "the two roles share a Babel router id"
        )

    if work:
        active = {}
        for name, proc in daemons.items():
            config = json.loads((args.output / f"{name}.json").read_text())
            dev = config["link"]["tun"]
            if args.packets:
                prefix, card, _, _ = lab.ends[name]
            else:
                prefix = [] if name == "client" else [commands["nsenter"], "-t", str(ns.pid), "-n"]
                card = "client0" if name == "client" else "gateway0"

            def inspect(argv):
                return run([*prefix, commands[argv[0]], *argv[1:]]).stdout

            link = inspect(["ip", "-j", "link", "show", "dev", dev])
            socket = args.output / (name + "-control") / "control.sock"
            active[name] = packets.settings(inspect, card, socket, proc.pid)
            active[name].update(mtu=json.loads(link)[0]["mtu"], namespace=netns[name])
            results.verify_settings(active[name], name, work, client_hash)
            results.require(active[name]["config"] == results.digest(args.output / f"{name}.json"),
                            "wrong daemon configuration")
        (args.output / "active.json").write_text(json.dumps(active))
    if args.packets:
        lab.measure(client_proc.pid, gone)
        raise SystemExit(0)

    # The baselines the end-of-run checks subtract from. Taken for both arms,
    # since the client exports metrics either way. The gateway's counters are
    # cumulative since boot, so comparing the final read against zero would
    # fail a run over something that happened before it started.
    gateway_xfrm_before = {}
    if not ranet_peer:
        gateway_xfrm_before = parse_xfrm_stat(
            run(["cat", "/proc/net/xfrm_stat"], gateway=True).stdout
        )
    converged = {}
    for name, _, metrics in instances:
        converged[name] = scrape(metrics)
        (args.output / ("converged" + suffix(name) + "-metrics.txt")).write_text(
            converged[name]
        )
        print(
            json.dumps({"instance": name} | babel_state(converged[name])),
            flush=True,
        )
    if not ranet_peer:
        print(
            run(
                ["swanctl", "--list-sas", "--uri", "unix:///run/charon.vici"],
                gateway=True,
                env=env,
            ).stdout,
            flush=True,
        )
    if work:
        check_tunnel()
    traffic("plain-bidir", "10.200.0.2", ["--bidir"])
    for direction in args.directions.split(","):
        flags = {"bidir": ["--bidir"], "outbound": [], "inbound": ["--reverse"]}[
            direction
        ]
        traffic(direction, "fd00:99::1", flags, collect_profile=True)
    if not ranet_peer:
        xfrm_stat = run(["cat", "/proc/net/xfrm_stat"], gateway=True).stdout
        (args.output / "xfrm-state.txt").write_text(
            run(["ip", "-s", "xfrm", "state", "list", "nokeys"], gateway=True).stdout
        )
        (args.output / "xfrm-stat.txt").write_text(xfrm_stat)
        # A run the peer spent discarding packets is not a measurement of this
        # dataplane, and it looks exactly like a slow one. The read itself is
        # checked, since a missing counter file would pass as a clean gateway.
        discarded = {
            name: after - gateway_xfrm_before.get(name, 0)
            for name, after in parse_xfrm_stat(xfrm_stat).items()
            if after - gateway_xfrm_before.get(name, 0)
        }
        if discarded:
            raise RuntimeError(f"the gateway discarded ESP during the run: {discarded}")
    else:
        (args.output / "peer-links.txt").write_text(
            run(["ip", "-s", "link"], gateway=True).stdout
        )
    # Both arms, not only the two-instance one. The client exports metrics
    # either way, and a strongSwan run that ended with no session or with ESP
    # drops is exactly as unusable as a ranet3 one.
    degraded = []
    for name, _, metrics in instances:
        final = scrape(metrics)
        (args.output / ("final" + suffix(name) + "-metrics.txt")).write_text(final)
        report = {"instance": name} | babel_state(final)
        for counter in ["esp_inbound_packets", "esp_inbound_dropped"]:
            metric = "ranet3_" + counter + "_total"
            report[counter] = sample(final, metric) - sample(converged[name], metric)
        print(json.dumps(report), flush=True)
        # Each instance decrypts what the other sent, so a direction whose
        # Child SA failed with no error shows up as one side delivering nothing
        # rather than only as a smaller number.
        if (
            report["sessions"] != 1
            or report["neighbors"] != 1
            or report["esp_inbound_packets"] <= 0
            or report["esp_inbound_dropped"]
        ):
            degraded.append(report)
    if work:
        check_tunnel()
    if degraded:
        if work:
            raise results.Failure("degraded tunnel")
        raise RuntimeError(f"degraded run: {json.dumps(degraded)}")
    if work:
        # A daemon can exit after its last answer.
        results.require(not gone(), "daemon gone at the end")
except Exception as error:
    if work:
        # The trials of a packet case look at the daemons themselves.
        error = results.decide(error, check_tunnel if tunnel else None, gone)
        status = 2 if isinstance(error, ValueError) else results.record_failure(args.output, error)
        print(error, flush=True)
        raise SystemExit(status) from error
    raise
finally:
    for proc in reversed(processes):
        if proc.poll() is None:
            proc.terminate()
    for proc in reversed(processes):
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
