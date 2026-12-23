# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

"""The same trial sequence drives collection and replay of the raw evidence."""

import hashlib
import json
import math
import os
import shutil
import statistics
from fractions import Fraction
from pathlib import Path

DIVERSE = ("ordered", "shuffled", "updates", "shuffled-updates")
CASES = ("sweep", "direct", *DIVERSE, "forward", "exit", "rekey")
DROPS = ("tun_reads_truncated", "tun_frames_refused", "tun_writes_failed",
         "peer_send_failed", "peer_send_dropped", "receive_dropped", "esp_inbound_dropped")
EVENTS = ("babel.neighbor.timeout", "babel.neighbor.down", "ike.session.ended")
MIN_RATE, MAX_RATE = 1000, 10_000_000
MAX_LAG_NS = 10_000_000  # One percent of the shortest window.
MIN_DIVERSE = 8 * (7 * 32 + 1)  # Each flow starts eight writes of 32 packets, each for another pair.
STEPS = 10
MTU = 1400
MAX_SEGMENTS = 128  # Linux takes no more in one segmented UDP write, so one drop takes no more packets along.


class Inconclusive(Exception):
    pass


class Failure(Exception):
    pass


def outcome(error):
    """The record of an arm that ends in this error. One that the harness does not know has none and is raised."""
    if not isinstance(error, (Failure, Inconclusive)):
        raise error
    return dict(status=1 if isinstance(error, Failure) else 3, reason=str(error))


def decide(error, look=None, gone=lambda: None):
    """The error that an arm ends in, for its run and its replay. A daemon that is gone comes first, then an invalid run or
    an error that the harness does not know, then a disturbance, and a failure only if the look finds none of them."""
    if look and isinstance(error, Failure):
        try:
            look()
        except Failure:
            pass
        except Exception as found:
            error = found
    # A daemon can exit during the look.
    reason = gone()
    return Failure(reason) if reason else error


def daemon_gone(failure):
    return failure["reason"].endswith((" daemon exited", " daemon restarted"))


def unrecorded(failure, path, first):
    """Whether this failure can end an arm on this path before the trial is recorded, the arm's first or a later one."""
    status, reason = failure["status"], failure["reason"]
    if reason.endswith((" did not bring up TUN", " did not converge")):
        return first and status == (3 if reason.startswith("plain ") else 1)
    if reason.startswith("disturbed"):
        return status == 3
    if reason.endswith(" request timed out"):
        return status == 1
    if path == "rekey":
        return status == 1 and reason in ("child did not change under load", "rekey did not complete")
    if path.endswith("updates"):
        if reason == "route change seen after its slot":
            return status == 3
        return status == 1 and reason in ("route change missed its slot", "reload did not complete")
    return False


def record_failure(path, error):
    record = outcome(error)
    (path / "failure.json").write_text(json.dumps(record))
    return record["status"]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    with Path(path).open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def fingerprint(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True, allow_nan=False).encode()).hexdigest()


def sources():
    return {name: digest(Path(__file__).with_name(name)) for name in
            ("compare.py", "performance.py", "packets.py", "pair.py", "results.py", "lab.py")}


def placement(spec, available=None):
    if spec is None:
        return sorted(os.sched_getaffinity(0))
    require(spec, "empty affinity")
    cpus = set()
    for part in spec.split(","):
        bounds = part.split("-")
        require(len(bounds) <= 2 and all(value.isdigit() for value in bounds), "invalid CPU list")
        first, last = int(bounds[0]), int(bounds[-1])
        require(first <= last, "invalid CPU range")
        if available is not None:
            require(last <= max(available), "unavailable CPU")
        cpus.update(range(first, last + 1))
    require(available is None or cpus <= available, "unavailable CPU")
    return sorted(cpus)


def verify_forward(cpus):
    require(len(set(cpus["transit"])) >= 2, "transit requires at least two CPUs")
    require(sum(map(len, cpus.values())) == len(set().union(*cpus.values())), "overlapping CPU lists")


def load_cpus(cpus):
    require(len(cpus) >= 2, "packet workers need at least two CPUs")
    split = len(cpus) // 2
    return cpus[:split], cpus[split:]


def verify_load(case, rate, seconds, overload):
    require(MIN_RATE <= rate <= MAX_RATE and 1 <= seconds <= 60, "invalid rate or duration")
    require(case != "sweep" or rate < overload <= MAX_RATE, "overload must exceed fixed rate")
    require(case not in DIVERSE or rate * seconds >= MIN_DIVERSE,
            f"fewer than {MIN_DIVERSE} packets cannot reach every address pair")


def workload(args, platform="namespace"):
    require(args.case in (*CASES, "tcp"), "unknown case")
    verify_load(args.case, args.pps, args.duration, args.overload)
    available = os.sched_getaffinity(0) if platform == "namespace" else None
    cpus = {"client": placement(args.affinity, available), "peer": placement(args.peer_affinity, available),
            "load": placement(args.load_affinity, available)}
    if args.case == "forward":
        require(args.transit_affinity, "empty transit CPU list")
        cpus["transit"] = placement(args.transit_affinity, available)
        verify_forward(cpus)
    binary = digest(shutil.which("iperf3") if args.case == "tcp" else args.packets)
    procs = None
    if args.case != "tcp":
        load = cpus["load"] if platform == "pair" else load_cpus(cpus["load"])[0]
        procs = int(os.environ.get("GOMAXPROCS", len(load)))
        require(0 < procs <= len(load), "GOMAXPROCS needs a sender CPU for each worker")
    return dict(case=args.case, platform=platform, diagnostic=args.diagnostic,
                placement=cpus, gomaxprocs=procs, mtu=MTU, rate=args.pps,
                seconds=args.duration, overload=args.overload, streams=args.streams, replay=args.replay_window,
                cores=[args.cores, args.peer_cores or args.cores], generator=binary, receiver=binary,
                sources=sources(), gro=args.gro, pairs=64 if args.case in DIVERSE else 1)


def tcp_rates(direction, report):
    """The rate of each way. The sum would hide a silent way behind a faster one."""
    ways = ("sum_received", "sum_received_bidir_reverse") if direction.endswith("bidir") else ("sum_received",)
    return [report["end"][way]["bits_per_second"] for way in ways]


def primary(case):
    if case == "tcp":
        return ["outbound", "inbound", "bidir"]
    if case == "sweep":
        return ["64/1/lossless_pps", "64/1/peer_ns"]
    if case == "rekey":
        return ["64/1/rekey_ns", "64/1/gap_ns", "64/1/peer_ns"]
    return ["64/1/peer_ns", "1400/1/peer_ns", "64/1/client_status_p50_ns"]


def outside_daemon(counter):
    return counter == "socket" or counter.startswith("card.")


def dropped_by_daemon(point):
    # The card and the load's sockets also count packets that are not the measurement's.
    return any(not outside_daemon(key) for row in point["drops"].values() for key in row)


def excused(lost, drops, platform):
    """Whether drops outside the daemons, on the way from the client to the peer, can account for the whole loss."""
    client, peer = drops["client"], drops["peer"]
    sent = sum(client.get("card." + key, 0) for key in ("tx.dropped", "tx.errors", "queue.dropped"))
    arrived = sum(peer.get("card." + key, 0) for key in ("rx.dropped", "rx.errors", "rx.missed", "ingress.dropped"))
    # The sending end of a veth pair counts what the receiving one drops too. Two machines drop different packets.
    link = max(sent, arrived) if platform == "namespace" else sent + arrived
    return lost <= MAX_SEGMENTS * (link + peer.get("socket", 0))


def upper_limit(point):
    """Why this failed point is no upper limit of the tunnel, or None if it is one."""
    if point["shortfall"]:
        return "generator-limited"
    if dropped_by_daemon(point) or not point["excused"]:
        return None
    return "loss outside the daemon" if point["total"]["lost"] else "repeated packets"


def search(measure, start):
    low = high = 0
    limit = None
    last = None
    rate = start
    while True:
        point = measure(rate, 5, "search")
        if point["passed"]:
            low = rate
            last = point["delivered_pps"]
        else:
            high = rate
            limit = upper_limit(point)
        if low and high and high <= low * 1.02:
            break
        if not low:
            if high == MIN_RATE:
                raise Inconclusive(f"{limit} with no passing rate" if limit else "no passing rate")
            rate = max(MIN_RATE, high // 2)
        elif not high:
            if low == MAX_RATE:
                raise Inconclusive("no failing rate")
            rate = min(MAX_RATE, low * 2)
        else:
            rate = (low + high) // 2
    for step in range(STEPS + 1):
        achieved = []
        for _ in range(3):
            point = measure(low, 60, "confirm")
            if not point["passed"]:
                high = low
                limit = upper_limit(point)
                break
            last = point["delivered_pps"]
            achieved.append(last)
        else:
            best = min(achieved)
            if limit:
                raise Inconclusive(f"{limit}, last passing probe {float(last):g} packets per second")
            if not best < high <= 1.02 * best:
                raise Inconclusive("achieved bracket exceeds two percent")
            return best, high
        if high == MIN_RATE:
            break
        # A step of 1/1.02 keeps the failed point within 2% of the lower one.
        low = max(MIN_RATE, math.ceil(high / 1.02))
    if limit:
        raise Inconclusive(f"{limit}, last passing probe {float(last):g} packets per second")
    raise Inconclusive("rate did not repeat after ten steps")


def delta(before, after):
    if after.get("ike.session.ended", 0) > before.get("ike.session.ended", 0):
        # A session takes the counters of its sender along.
        before, after = ({k: v for k, v in end.items() if not k.startswith("peer_send_")} for end in (before, after))
    require(before.keys() == after.keys(), "missing counter")
    for key, value in before.items():
        require(0 <= value <= after[key] and math.isfinite(after[key]), f"invalid counter {key}")
    return {k: after[k] - v for k, v in before.items()}


def verify_namespaces(roles):
    require(all(isinstance(value, str) and value for value in roles.values()), "missing namespace identity")
    require(len(set(roles.values())) == len(roles), "daemons share a network namespace")


def verify_settings(snap, role, work, daemon):
    require(snap["sha256"] == daemon and snap["mtu"] == MTU, "different daemon or MTU")
    require(snap["placement"] == work["placement"][role] and snap["cores"] == work["cores"][1 if role == "peer" else 0],
            "different CPU placement or limit")
    require(snap["replay"] == work["replay"], "different replay window")
    require(snap["gro"] in ("on", "off") and work["gro"] in (None, snap["gro"]), "different GRO setting")
    require(len(snap["config"]) == 64 and len(bytes.fromhex(snap["config"])) == 32, "invalid config digest")
    if work["platform"] == "pair":
        require(snap["config"] == work["configs"][role], "different daemon configuration")


def verify_inputs(snap, role, work, daemon):
    verify_settings(snap, role, work, daemon)
    if work["platform"] == "pair":
        require(snap["sources"] == work["sources"] and snap["paths"] == work["paths"] and
                snap["packets"] == work["generator"] and snap["load"] == work["placement"]["load"] and
                {k: snap[k] for k in ("card", "tun")} == work["devices"][role], "wrong pair settings")


def check_disturbed(*snapshots):
    lost = []
    for ends in snapshots:
        for role in sorted(ends.keys() - {"outside"}):
            expected = 2 if role == "transit" else 1
            counts = [ends[role][key] for key in ("sessions", "neighbors")]
            require(all(type(n) is int and 0 <= n <= expected for n in counts), "different topology")
            if min(counts) < expected:
                lost.append(role)
    before, after = snapshots[0], snapshots[-1]
    for role, snap in before.items():
        if any(after[role]["counters"].get(kind, 0) > snap["counters"].get(kind, 0) for kind in EVENTS):
            raise Inconclusive("disturbed by neighbor or session events")
    if lost:
        raise Inconclusive(f"disturbed, {lost[0]} lost a session or neighbor")


def drop_counter(name):
    counter = name.partition("_total.")[0].removesuffix("_total")
    return counter.endswith((".dropped", ".errors", ".missed", "_dropped", "_failed", "_truncated", "_refused"))


def udp_errors(changes):
    errors = {}
    for role, counters in changes.items():
        row = {}
        for family in ("udp", "udp6"):
            received = counters[family + ".RcvbufErrors"]
            row[family + ".RcvbufErrors"] = received
            row[family + ".SndbufErrors"] = counters[family + ".SndbufErrors"]
            # InErrors includes receive buffer overflows.
            row[family + ".other_receive"] = max(0, counters[family + ".InErrors"] - received)
        errors[role] = row
    return errors


def summarize(point, work, daemon):
    tx, rx = point["sender"], point["receiver"]
    path = point["path"]
    bare = path == "plain"
    seconds = point["seconds"]
    for name, end in (("generator", tx), ("receiver", rx)):
        require(end["start_ns"] == point["start_ns"] > 0, "different measurement windows")
        require(end["sha256"] == work[name], "different packet executable")
        require(end["gomaxprocs"] == work["gomaxprocs"], "different worker GOMAXPROCS")
        require(0 <= end["socket_before"] <= end["socket_after"] and end["cpu_ns"] >= 0,
                "invalid socket or CPU counters")
    flows = rx["flows"]
    require(len(flows) == 8 and tx["sent"] == [f["sent"] for f in flows], "different flow counts")
    coverage = 0
    for f in flows:
        require(all(type(v) is int and v >= 0 for v in f.values()), "invalid flow counter")
        require(f["unique"] + f["lost"] == f["sent"] and max(f["late"], f["reordered"]) <= f["unique"],
                "invalid delivery counts")
        coverage |= f["pairs"]
    total = {k: sum(f[k] for f in flows) for k in ("sent", "unique", "lost", "reordered", "late", "repeated", "foreign")}
    n = total["unique"]
    requested = point.get("packets", point["rate"] * seconds)
    require(tx["elapsed_ns"] >= seconds * 10**9 and 0 <= tx["sent_in_window"] <= total["sent"] <= requested and
            0 <= tx["max_lag_ns"] <= tx["elapsed_ns"], "invalid sender totals")
    shortfall = []
    # At overload the sender writes without a pause up to the window's end and leaves the rest unsent.
    if total["sent"] != requested and point["kind"] != "overload":
        shortfall.append("generator missed the requested rate")
    if tx["max_lag_ns"] > MAX_LAG_NS:
        shortfall.append("generator lag exceeded 10 ms")
    roles = {"client", "peer"}
    if path == "forward":
        roles.add("transit")
    if path == "exit":
        roles.add("outside")
    changes = {}
    for phase in ("before", "after"):
        require(point[phase].keys() == roles, "wrong topology")
        for role, snapshot in point[phase].items():
            counters = snapshot["counters"]
            required = {"card.rx.missed", "card.queue.dropped", "card.ingress.dropped", "card.tx.dropped", "card.rx.dropped"}
            required.update(f"{family}.{key}" for family in ("udp", "udp6")
                            for key in ("InDatagrams", "OutDatagrams", "RcvbufErrors", "SndbufErrors", "InErrors"))
            if not bare and role != "outside":
                required.update(name + "_total" for name in DROPS)
                required.update(EVENTS)
                required.update(("tun.tx.packets", "tun.rx.packets", "tun.tx.dropped", "tun.rx.dropped",
                                 "tun.queue.dropped", "esp_inbound_packets_total", "daemon_cpu_ns"))
            if work["platform"] == "pair":
                required.add("busy_ns")
            require(required <= counters.keys(), "missing drop or batch counters")
            if role != "outside":
                verify_inputs(snapshot, role, work, daemon)
                require(snapshot["instance"] == point["before"][role]["instance"], "daemon restarted")
                require(snapshot["config"] == point["before"][role]["config"], "configuration changed")
    for role in roles:
        changes[role] = delta(point["before"][role]["counters"], point["after"][role]["counters"])
    point["udp_errors"] = udp_errors(changes)
    if shortfall:
        for key, count in point["udp_errors"]["client"].items():
            if key.endswith(".SndbufErrors") and count:
                shortfall.append(f"client {key} increased by {count}, possible sender back-pressure")
    events = {role: {k: row[k] for k in EVENTS if row.get(k)} for role, row in changes.items()}
    drops = {role: {k: v for k, v in row.items() if v and drop_counter(k)} for role, row in changes.items()}
    for role, end in (("client", tx), ("peer", rx)):
        if count := end["socket_after"] - end["socket_before"]:
            drops[role]["socket"] = count
    cost = {name: Fraction(data["cpu_ns"], n) if n else None for name, data in (("generator", tx), ("sink", rx))}
    for role, row in changes.items():
        if "busy_ns" in row:
            busy = row["busy_ns"] - (tx if role == "client" else rx)["cpu_ns"]
            require(busy >= 0, "busy time below load process time")
            cost[role + "_busy"] = Fraction(busy, n) if n else None
        if "daemon_cpu_ns" in row:
            cost[role] = Fraction(row["daemon_cpu_ns"], n) if n else None
    point.update(total=total, unsent=requested - total["sent"], shortfall=shortfall,
                 offered_pps=Fraction(total["sent"], seconds), delivered_pps=Fraction(n, seconds), passed=False,
                 in_window_pps=Fraction(n - total["late"], seconds), drops=drops, events=events, cpu_ns_per_packet=cost,
                 excused=excused(total["lost"], drops, work["platform"]), longest_flow_gap_ns=max(f["gap_ns"] for f in flows))
    check_disturbed(point["before"], point["after"])
    if path == "forward":
        require(not n or changes["transit"]["forwarded_total"] > 0, "no forwarding observed")
    if path == "exit":
        require(not n or changes["outside"]["card.rx.packets"] > 0, "no exit traffic")
    if not bare:
        loaded = point["loaded"]
        left, right = changes["client"], changes["peer"]

        def mean(count, batches):
            return count / batches if batches else None

        point["estimated_batch_means"] = dict(
            tun_frame=mean(total["sent"], left["tun.tx.packets"]),
            seal=mean(total["sent"], left.get("peer_send_seal_seconds_count")),
            udp_send=mean(total["sent"], left["udp.OutDatagrams"]),
            udp_receive=mean(right["esp_inbound_packets_total"], right["udp.InDatagrams"]),
            tun_write=mean(n, right["tun.rx.packets"]))
        require(loaded["probe_sent"] >= max(1, loaded["replies"]) and
                loaded["replies"] == len(loaded["reply_ns"]) == len(loaded["rtt_ns"]), "incorrect probe count")
        start = point["start_ns"]
        require(all(start <= t < start + seconds * 10**9 for t in loaded["reply_ns"]), "probe outside traffic")
    point["passed"] = not (shortfall or total["repeated"] or total["lost"] or dropped_by_daemon(point))
    if shortfall and point["kind"] not in ("search", "confirm", "overload"):
        raise Inconclusive(", ".join(shortfall))
    if path in DIVERSE and coverage != (1 << 64) - 1:
        raise Failure("not every address pair delivered traffic")
    return changes


def scores(point, changes):
    loaded = point["loaded"]
    path = point["path"]
    values = {role + "_ns": value for role, value in point["cpu_ns_per_packet"].items()}
    values["delivered_pps"] = point["delivered_pps"]
    for role in changes.keys() - {"outside"}:
        samples = loaded[role + "_status_ns"]
        if len(samples) < 2:
            raise Failure("too few status answers under load")
        values[role + "_status_p50_ns"] = statistics.median(samples)
    if not loaded["replies"]:
        raise Failure("no latency probe replies under load")
    require(all(math.isfinite(x) and x > 0 for x in loaded["rtt_ns"]), "invalid latency samples")
    values["rtt_p50_ns"] = statistics.median_low(loaded["rtt_ns"])
    if path == "rekey":
        require(loaded["old_sa"] != loaded["new_sa"] and
                0 < loaded["rekey_ns"] <= loaded["changed_ns"] < point["seconds"] * 10**9, "unverified rekey")
        values.update(rekey_ns=loaded["rekey_ns"], gap_ns=point["longest_flow_gap_ns"], lost=point["total"]["lost"])
    if path.endswith("updates"):
        updates = loaded["updates"]
        require(len(updates) == 2 * point["seconds"], "missing updates")
        for index, event in enumerate(updates):
            require(event["present"] == (index % 2 == 0) and index * 500_000_000 <= event["observed_ns"] <
                    (index + 1) * 500_000_000, "unverified update")
        values["reload_p50_ns"] = statistics.median(e["answer_ns"] for e in updates)
    # A segmented write reaches the TUN as one frame. Each ping adds one more. The kernel counts a frame as sent only once
    # the daemon reads it, so a frame can fall outside the trial that wrote it.
    tun = changes["client"]
    frames = sum(math.ceil(v / point["segments"]) for v in point["sender"]["sent"])
    offered = tun["tun.tx.packets"] + tun["tun.tx.dropped"] + tun["tun.queue.dropped"]
    if offered - tun["tun.multicast"] - loaded["probe_sent"] != frames or tun["tun.fragments"]:
        raise Inconclusive("sender TUN frame count differs from writes and probes")
    return values


def suite(work, daemon, collect, save=None):
    case = work["case"]
    require(case in CASES, "unknown packet case")
    result = {}
    seen = set()
    for size in (64, MTU):
        for segments in (1, 32):
            path = "direct" if case == "sweep" else case
            prefix = f"{size}/{segments}/"

            def trial(rate, seconds, kind, route=path):
                expected = dict(path=route, kind=kind, size=size, segments=segments, rate=rate, seconds=seconds,
                                packets=rate * seconds)
                point = collect(expected.copy())
                require(expected.items() <= point.items(), "wrong trial or order")
                require(point["run"] not in seen and 0 <= point["run"] < 2**32, "reused run identity")
                seen.add(point["run"])
                try:
                    changes = summarize(point, work, daemon)
                finally:
                    if save:
                        save(point)
                if route == "plain" and not point["passed"]:
                    raise Inconclusive("plain path limited the measurement")
                if not point["total"]["unique"] and not point["shortfall"]:
                    if kind == "fixed" or not point["excused"]:
                        raise Failure("nothing delivered")
                    if kind == "overload":
                        raise Inconclusive("nothing delivered, loss outside the daemon")
                if kind == "fixed" and route != "rekey" and not point["passed"]:
                    raise Failure("loss or drops at fixed load")
                values = {}
                if kind == "overload":
                    # The probe can lose every reply here. Nothing shows whether the tunnel, the generator or the receiver
                    # sets this rate, so it decides nothing.
                    values = {"overload_delivered_pps": point["delivered_pps"],
                              "overload_peer_ns": point["cpu_ns_per_packet"]["peer"]}
                    if point["shortfall"]:
                        # A sender that paused measured nothing.
                        values = dict.fromkeys(values)
                if kind == "fixed":
                    values = scores(point, changes)
                result.update({prefix + key: value for key, value in values.items()})
                return point

            trial(work["rate"], work["seconds"], "plain", "plain")
            trial(work["rate"], work["seconds"], "fixed")
            if case == "sweep":
                trial(work["overload"], work["seconds"], "overload")
                low, high = search(trial, work["rate"])
                trial(high, 5, "capacity", "plain")
                result[prefix + "lossless_pps"] = low
    return result
