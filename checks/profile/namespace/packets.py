# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

"""Collect one-way IPv6 packet trials on an established path."""

import concurrent.futures
import contextlib
import hashlib
import http.client
import json
import math
import os
import re
import secrets
import select
import signal
import socket
import struct
import subprocess
import time
import urllib.parse
from pathlib import Path

from results import DROPS, EVENTS, Failure, check_disturbed, decide, digest, require, sources, suite


def peer_pid(conn):
    credentials = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    return struct.unpack("3i", credentials)[0]


def instance(pid):
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return [pid, int(fields[19])]


def control(path, name, body=None, pid=None):
    method = "GET" if body is None else "POST"
    payload = b"" if body is None else json.dumps(body).encode()
    request = (f"{method} /v0/{name} HTTP/1.1\r\nHost: control\r\nConnection: close\r\n"
               f"Content-Type: application/json\r\nContent-Length: {len(payload)}\r\n\r\n").encode()
    with socket.socket(socket.AF_UNIX) as conn:
        conn.settimeout(10)
        conn.connect(str(path))
        if pid is not None:
            require(peer_pid(conn) == pid, "control socket belongs to another process")
        start = time.monotonic_ns()
        try:
            conn.sendall(request + payload)
            with http.client.HTTPResponse(conn) as response:
                response.begin()
                data = response.read()
                elapsed = time.monotonic_ns() - start
                require(response.status == 200, f"control request {name} failed")
                kind = response.headers.get_content_type()
        except TimeoutError as error:
            raise Failure(f"{name.partition('?')[0]} request timed out") from error
    result = json.loads(data) if kind == "application/json" else data.decode()
    if body is not None and result.get("missed"):
        raise Failure(f"{name} did not complete")
    return result, elapsed


def time_left(end):
    left = end - time.time_ns()
    # Two status requests and some pings fit into it.
    require(left >= 500_000_000, "probe missed traffic")
    return left / 1e9


def status_samples(path, end):
    time_left(end)
    samples = []
    while time.time_ns() < end:
        _, elapsed = control(path, "status")
        if time.time_ns() < end:
            samples.append(elapsed)
        time.sleep(0.1)
    return samples


def metrics(text):
    counters = {}
    for line in text.splitlines():
        if not line.startswith("ranet3_"):
            continue
        key, value = line.rsplit(" ", 1)
        name = key.split("{")[0].removeprefix("ranet3_")
        if name == "transit_packets_total":
            if 'decision="dropped"' in key and "multicast" not in key:
                name = "transit_dropped_total"
            elif 'decision="forwarded"' in key:
                name = "forwarded_total"
            else:
                continue
        if name.endswith(("_total", "_count", "_sum")) and name.startswith(
            ("tun_", "peer_send_", "receive_dropped", "esp_inbound_", "transit_", "forwarded_", "egress_dropped")
        ):
            if 'cause="' in key or 'reason="' in key:
                label = key.split('cause="' if 'cause="' in key else 'reason="')[1].split('"')[0]
                counters[f"{name}.{label}"] = counters.get(f"{name}.{label}", 0) + int(value)
            counters[name] = counters.get(name, 0) + float(value)
    alone = not re.search(r"^ranet3_babel_neighbor_up\b", text, re.M)
    for name in DROPS + ("esp_inbound_packets",):
        # A session that ended took its neighbor and the series of its sender along.
        if alone and name.startswith("peer_send_") and f"# TYPE ranet3_{name}_total counter" in text:
            counters.setdefault(name + "_total", 0)
        require(name + "_total" in counters, f"missing {name}")
    return counters


def topology(text):
    counts = {}
    for key, name in (("sessions", "ranet3_sessions"), ("neighbors", "ranet3_babel_neighbor_up")):
        values = [int(line.rsplit(" ", 1)[1]) for line in text.splitlines()
                  if line.split("{")[0].split(" ")[0] == name]
        require(values or (key == "neighbors" and f"# TYPE {name} gauge" in text), f"missing {key}")
        counts[key] = sum(values)
    return counts


def events(text):
    kinds = [json.loads(line)["kind"] for line in text.splitlines()]
    return {kind: kinds.count(kind) for kind in EVENTS}


def tunnel(control_path, pid):
    text, _ = control(control_path, "metrics", pid=pid)
    query = urllib.parse.urlencode([("kind", kind) for kind in EVENTS])
    recorded, _ = control(control_path, "debug/events?" + query, pid=pid)
    return text, dict(topology(text), counters=events(recorded))


def settings(run, card, control_path, pid):
    runtime, _ = control(control_path, "debug/runtime", pid=pid)
    modes = set()
    for dev in card if isinstance(card, tuple) else (card,):
        features = run(["ethtool", "-k", dev])
        gro = re.search(r"^generic-receive-offload: (on|off)\b", features, re.M)
        require(gro, "missing card GRO setting")
        modes.add(gro[1])
    require(len(modes) == 1, "different card GRO settings")
    proc = Path(f"/proc/{pid}")
    command = (proc / "cmdline").read_bytes()
    if not command:
        # The kernel frees it at the exit, before the process is reaped.
        raise ProcessLookupError(f"daemon {pid} exited")
    argv = command.split(b"\0")
    require(argv.count(b"--config") == 1 and not any(a.startswith(b"--config=") for a in argv),
            "expected one daemon configuration")
    path = Path(os.fsdecode(argv[argv.index(b"--config") + 1]))
    require(path.is_absolute(), "expected an absolute daemon configuration path")
    raw = (proc / "root" / path.relative_to("/")).read_bytes()
    return dict(config=hashlib.sha256(raw).hexdigest(), replay=json.loads(raw)["cap"]["crypto"]["replay"],
                gro=modes.pop(), cores=runtime["gomaxprocs"], sha256=digest(proc / "exe"),
                placement=sorted(os.sched_getaffinity(pid)))


def cpu_ns(pid):
    # Linux MAKE_PROCESS_CPUCLOCK(pid, CPUCLOCK_SCHED) includes every thread, even those that exited.
    return time.clock_gettime_ns((~pid << 3) | 2)


def steady(read):
    # The kernel counts its own multicast packet when it sends it and the frame when the daemon reads it. Two readings that
    # agree hold both or neither, unless the daemon stands still.
    now = None
    for _ in range(10):
        last, now = now, read()
        if now == last:
            break
    return now


def snapshot(run, card, tun=None, control_path=None, pid=None):
    counters = {}
    data = {"counters": counters}
    cards = card if isinstance(card, tuple) else (card,)
    for kind, dev in [("card", name) for name in cards] + [("tun", tun)]:
        if not dev:
            continue
        show = ["ip", "-j", "-s", "-s", "link", "show", "dev", dev]
        if kind == "tun":
            text, sent = steady(lambda: (run(show), run(["cat", f"/proc/net/dev_snmp6/{tun}"])))
            ipv6 = dict(line.split() for line in sent.splitlines())
            counters["tun.multicast"] = int(ipv6["Ip6OutMcastPkts"])
            counters["tun.fragments"] = int(ipv6["Ip6FragCreates"])
        else:
            text = run(show)
        interface = json.loads(text)[0]
        link = interface["stats64"]
        if kind == "card":
            counters["card.rx.missed"] = counters.get("card.rx.missed", 0) + link["rx"]["missed_errors"]
        else:
            data["mtu"] = interface["mtu"]
        for direction in ("tx", "rx"):
            for field in ("packets", "dropped", "errors"):
                key = f"{kind}.{direction}.{field}"
                counters[key] = counters.get(key, 0) + link[direction][field]
        queues = json.loads(run(["tc", "-j", "-s", "qdisc", "show", "dev", dev]))
        # A multiqueue root counts the drops of its children again.
        roots = [q["drops"] for q in queues if q.get("root")]
        arriving = [q["drops"] for q in queues if q["kind"] in ("clsact", "ingress")]
        for key, drops in ((kind + ".queue.dropped", roots), (kind + ".ingress.dropped", arriving)):
            counters[key] = counters.get(key, 0) + sum(drops)
    snmp = [line.split()[1:] for line in run(["cat", "/proc/net/snmp"]).splitlines() if line.startswith("Udp:")]
    udp = dict(zip(*snmp, strict=True))
    udp6 = dict(line.split() for line in run(["cat", "/proc/net/snmp6"]).splitlines())
    for field in ("InDatagrams", "OutDatagrams", "RcvbufErrors", "SndbufErrors", "InErrors"):
        counters["udp." + field] = int(udp[field])
        counters["udp6." + field] = int(udp6["Udp6" + field])
    if tun:
        text, state = tunnel(control_path, pid)
        status, _ = control(control_path, "status", pid=pid)
        require(status["tun"] == tun and status["mtu"] == data["mtu"], "different tunnel settings")
        counters.update(metrics(text) | state.pop("counters"))
        data.update(state | settings(run, card, control_path, pid), instance=instance(pid))
        counters["daemon_cpu_ns"] = cpu_ns(pid)
    return data


def read_line(proc, timeout):
    if not select.select([proc.stdout], [], [], timeout)[0]:
        raise TimeoutError("packet process timed out")
    line = proc.stdout.readline()
    if not line:
        raise RuntimeError("packet process ended")
    return json.loads(line)


def write_line(proc, data):
    proc.stdin.write(json.dumps(data).encode() + b"\n")
    proc.stdin.flush()


@contextlib.contextmanager
def worker(command, load, expected, procs):
    env = dict(os.environ, GOMAXPROCS=str(procs))
    with subprocess.Popen(command, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0) as proc:
        try:
            write_line(proc, load)
            require(read_line(proc, 10) == expected, "packet executable changed")
            yield proc
            if proc.wait(timeout=5):
                raise RuntimeError("packet process failed")
        finally:
            if proc.poll() is None:
                proc.kill()


def latency(ping, target, start, end):
    left = time_left(end)
    # The deadline ends a probe that outlived this process.
    with subprocess.Popen([*ping, "-D", "-n", "-i", "0.1", "-w", str(math.ceil(left) + 1), str(target)],
                          stdout=subprocess.PIPE, text=True, env=dict(os.environ, LC_ALL="C")) as proc:
        try:
            text, _ = proc.communicate(timeout=max(0, (end - time.time_ns()) / 1e9))
        except subprocess.TimeoutExpired:
            proc.send_signal(signal.SIGINT)
            try:
                text, _ = proc.communicate(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                raise
        require(proc.returncode in (0, 1), "latency probe failed")
    times, samples = [], []
    for seconds, us, ms in re.findall(r"^\[(\d+)\.(\d{6})\].*time=([\d.]+) ms", text, re.M):
        stamp = int(seconds) * 10**9 + int(us) * 1000
        if start <= stamp < end:
            times.append(stamp)
            samples.append(int(float(ms) * 1e6))
    transmitted = int(re.search(r"(\d+) packets transmitted", text)[1])
    return dict(probe_sent=transmitted, replies=len(samples), reply_ns=times, rtt_ns=samples)


def exercise(work, point, pairs, send, receive, observe, loaded):
    point["run"] = secrets.randbits(32)
    load = {k: point[k] for k in ("packets", "seconds", "size", "segments", "run")}
    load.update(pairs=pairs, overload=point["kind"] == "overload")
    procs = work["gomaxprocs"]
    with worker(receive, load, work["receiver"], procs) as sink, worker(send, load, work["generator"], procs) as source:
        point["before"] = observe()
        check_disturbed(point["before"])
        start = time.time_ns() + 500_000_000
        point["start_ns"] = start
        write_line(sink, start)
        write_line(source, start)
        with concurrent.futures.ThreadPoolExecutor() as pool:
            time.sleep(max(0, (start - time.time_ns()) / 1e9))
            probe = pool.submit(loaded, start, point["seconds"])
            point["sender"] = read_line(source, point["seconds"] + 10)
            write_line(sink, point["sender"]["sent"])
            point["receiver"] = read_line(sink, 10)
            try:
                point["loaded"] = probe.result()
            except Exception as error:
                raise decide(error, lambda: check_disturbed(point["before"], observe()))
            point["after"] = observe()
    return point


def record(output, work, daemon, measure, gone):
    with (output / "points.jsonl").open("x") as f:
        def collect(expected):
            require(sources() == work["sources"], "harness changed")
            return measure(expected)

        def save(point):
            print(json.dumps(point, allow_nan=False, default=float), file=f, flush=True)

        rates = suite(work, daemon, collect, save)
    # A daemon can exit after its last answer.
    require(not gone(), "daemon gone at the end")
    (output / "rates.json").write_text(json.dumps(rates, allow_nan=False, default=float))
