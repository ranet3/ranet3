# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

"""Compare local revisions in balanced sets, or replay a completed set with --read."""

import argparse
import json
import math
import re
import signal
import statistics
import subprocess
import sys
import time
from fractions import Fraction
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
if sys.flags.isolated:
    sys.path.insert(0, str(HERE))

from results import (CASES, DIVERSE, MTU, Failure, Inconclusive, check_disturbed, daemon_gone, decide, digest, fingerprint,
                     delta, drop_counter, outcome, placement, primary, require, sources, suite, tcp_rates, udp_errors,
                     unrecorded, verify_forward, verify_load, verify_namespaces, verify_settings, workload)

ARMS = ("base", "again", "candidate")
DIRECTIONS = ("outbound", "inbound", "bidir")
REGRESSION, INVALID, UNCLEAR, DIAGNOSTIC = 1, 2, 3, 4
HIGHER_IS_WORSE = {
    **dict.fromkeys((*DIRECTIONS, "plain-bidir", "lossless_pps", "delivered_pps", "overload_delivered_pps"), False),
    **dict.fromkeys(("generator_ns", "sink_ns", "client_ns", "peer_ns", "transit_ns", "client_busy_ns",
                     "peer_busy_ns", "overload_peer_ns", "client_status_p50_ns", "peer_status_p50_ns",
                     "transit_status_p50_ns", "rtt_p50_ns", "reload_p50_ns", "rekey_ns", "gap_ns", "lost"), True),
}


def order(index):
    n = index % len(ARMS)
    return ARMS[-n:] + ARMS[:-n]


def percent(base, value):
    a, b = Fraction(base), Fraction(value)
    return 100 * (b - a) / a


def judge(rows, cost=False):
    require(len(rows) >= 5, "need five complete sets")
    values = {arm: [row[arm] for row in rows] for arm in ARMS}
    require(all(math.isfinite(x) and x > 0 for v in values.values() for x in v), "invalid measurement")
    medians = {arm: statistics.median(v) for arm, v in values.items()}
    aa = [percent(r["base"], r["again"]) for r in rows]
    ab = [percent(r["base"], r["candidate"]) for r in rows]
    floor = max(map(abs, aa))
    threshold = max(5, floor)
    change = statistics.median(ab)
    needed = (4 * len(rows) + 4) // 5
    sign = -1 if cost else 1
    worse = sum(sign * x < -threshold for x in ab)
    better = sum(sign * x > threshold for x in ab)
    if worse >= needed:
        verdict = "regressed"
    elif floor > 5 or sign * change < -threshold or worse > len(rows) - needed:
        verdict = "inconclusive"
    elif better >= needed:
        verdict = "improved"
    else:
        verdict = "inside threshold"
    return dict(medians=medians, floor=floor, threshold=threshold, change=change,
                needed=needed, worse=worse, better=better, aa=aa, ab=ab, verdict=verdict)


def status(results):
    verdicts = {v["verdict"] for v in results.values()}
    if not verdicts:
        return INVALID
    if "regressed" in verdicts:
        return REGRESSION
    if "inconclusive" in verdicts:
        return UNCLEAR
    return 0


def freeze(work, base, again):
    exact = {}
    for key in primary(work["case"]):
        a, b = base[key], again[key]
        require(all(math.isfinite(v) and v > 0 for v in (a, b)), "invalid preflight measurement")
        exact[key] = abs(percent(a, b))
    floors = {key: float(change) for key, change in exact.items()}
    settings = dict(rate=work["rate"], seconds=work["seconds"])
    if work["diagnostic"]:
        return dict(**settings, diagnostic_floors=floors)
    return dict(**settings, floors=floors, primary=[k for k, floor in exact.items() if floor <= 5],
                reported={k: floors[k] for k, floor in exact.items() if floor > 5})


def decision(rows, case, frozen, *, bbr=None, trials=None):
    keys = rows[0]["base"].keys()
    require(all(row[arm].keys() == keys for row in rows for arm in ARMS), "different measurements")
    selected = frozen["primary"]
    report = {}
    for key in sorted(keys):
        name = key
        if case != "tcp":
            match = re.fullmatch(r"(?:64|1400)/(?:1|32)/([^/]+)", key)
            require(match, "unknown metric")
            name = match[1]
        require(name in HIGHER_IS_WORSE, f"unknown metric {key}")
        cost = HIGHER_IS_WORSE[name]
        samples = [{arm: row[arm][key] for arm in ARMS} for row in rows]
        if any(v is None for sample in samples for v in sample.values()):
            report[key] = {"not_measured": {arm: sum(sample[arm] is None for sample in samples) for arm in ARMS}}
        elif key not in selected and any(v == 0 for sample in samples for v in sample.values()):
            report[key] = {"absolute_changes": [s["candidate"] - s["base"] for s in samples]}
        else:
            report[key] = judge(samples, cost)
            if name.startswith("overload_"):
                # Nothing shows what set this rate.
                del report[key]["verdict"]
        report[key]["higher_is_worse"] = cost
    code = status({key: report[key] for key in selected}) if selected else UNCLEAR
    data = dict(**frozen, metrics=report, status=code,
                rule="Preflight floors above 5% exclude a primary. A paired floor above 5% cannot establish no regression.")
    return emit(data, bbr, trials)


def emit(data, bbr, trials):
    if trials:
        data["placement"] = trials.placement
        if trials.drops:
            data["drops"] = trials.drops
        if trials.udp:
            data["udp_errors"] = trials.udp
    if bbr:
        checkpoint = {"failures": {arm: row["failure"] for arm, row in bbr.items() if "failure" in row}}
        for key in (*DIRECTIONS, "plain-bidir"):
            rates = {arm: row[key] for arm, row in bbr.items() if key in row}
            if len(rates) == 2:
                rates["change"] = 100 * (rates["candidate"] - rates["base"]) / rates["base"]
            checkpoint[key] = rates
        data["bbr"] = checkpoint
    print(json.dumps(data, indent=2, allow_nan=False, default=float))
    return data["status"]


def load(path):
    return json.loads(path.read_text())


class Trials:
    def __init__(self, placement=None):
        self.placement = placement
        self.udp = {}
        self.seen = set()
        self.last = 0
        self.drops = {}

    def register(self, run, start):
        require(run not in self.seen, "reused run identity")
        require(type(start) is int and start > self.last, "trials out of order")
        self.seen.add(run)
        self.last = start


def tcp_files():
    reports = [f"{direction}.json" for direction in ("plain-bidir", *DIRECTIONS)]
    metrics = [f"{phase}{suffix}-metrics.txt" for suffix in ("", "-peer") for phase in ("converged", "final")]
    return [*reports, *metrics, "tunnel.json"]


def tcp(path, trials, checkpoint, failure=None):
    row = {}
    failures = [failure["reason"]] if failure else []
    for direction in ("plain-bidir", *DIRECTIONS):
        report = path / f"{direction}.json"
        # A report of a failed arm can be missing, empty or an error. The others still count.
        if failure and not (report.exists() and report.stat().st_size):
            continue
        data = load(report)
        # Without its plain direction a run is invalid, and only the exit of a daemon comes before that.
        excused = failure and (direction != "plain-bidir" or daemon_gone(failure))
        if excused and data.get("error"):
            continue
        require(not data.get("error"), "traffic failed")
        start = data["start"]
        require(start["cookie"], "missing TCP run identity")
        trials.register(start["cookie"], start["timestamp"]["timesecs"])
        rates = tcp_rates(direction, data)
        if 0 in rates and (excused or direction != "plain-bidir"):
            if not failure:
                failures.append(f"nothing delivered {direction}")
            continue
        require(all(rate > 0 and math.isfinite(rate) for rate in rates), "invalid TCP rate")
        row[direction] = sum(rates)
    for suffix in ("", "-peer"):
        files = [path / f"{phase}{suffix}-metrics.txt" for phase in ("converged", "final")]
        if failure and not all(file.exists() for file in files):
            continue
        for name in ("tun_reads_truncated", "peer_send_failed", "peer_send_dropped"):
            values = [re.findall(rf"^ranet3_{name}_total(?:\{{.*\}})? (\d+)$", file.read_text(), re.M) for file in files]
            samples = [sum(map(int, found)) for found in values]
            if not all(values) or samples[0] > samples[1]:
                # A session that ended took the counters of its sender along.
                require(failure and name != "tun_reads_truncated", f"missing or restarted {name}")
                continue
            role = "peer" if suffix else "client"
            change = samples[1] - samples[0]
            if name == "peer_send_dropped":
                trials.drops.setdefault(path.name, {})[role] = change
            elif change:
                failures.append(f"{role} {name} increased by {change}")
    if failures:
        message = ", ".join(failures)
        if not checkpoint:
            raise (Inconclusive if failure and failure["status"] == UNCLEAR else Failure)(message)
        row["failure"] = message
    return row


def receipt(path, spec):
    files = ["metadata.json"]
    if spec["workload"]["platform"] == "namespace":
        files.append("targets.json")
    evidence = ["active.json", *(tcp_files() if spec["workload"]["case"] == "tcp" else ("points.jsonl", "rates.json"))]
    if (path / "failure.json").exists():
        files.append("failure.json")
        evidence = [name for name in evidence if (path / name).exists()]
    files.extend(evidence)
    return fingerprint([spec, path.name, {name: digest(path / name) for name in files}])


def replay(path, spec, arm, group, trials):
    require((path / "complete").read_text() == receipt(path, spec), "changed or incomplete evidence")
    work = spec["workload"]
    binary = spec["builds"][arm]["sha256"]
    meta = load(path / "metadata.json")
    require(meta["client_sha256"] == binary and meta["workload"] == work, "different binary or workload")
    roles = {"client", "peer", "transit"} if work["case"] == "forward" else {"client", "peer"}
    active = load(path / "active.json") if (path / "active.json").exists() else None
    if work["platform"] == "namespace":
        intended = load(path / "targets.json")
        require(intended.keys() == roles, "missing namespace target")
        verify_namespaces(intended)
        if work["case"] == "forward":
            verify_forward(work["placement"])
        if active is not None:
            require({name: snap["namespace"] for name, snap in active.items()} == intended, "wrong daemon namespace")
        args = meta["arguments"]
        require(args["diagnostic"] == work["diagnostic"] and args["case"] == work["case"] and args["duration"] == work["seconds"] and
                args["pps"] == work["rate"] and args["streams"] == work["streams"] and
                args["gro"] == work["gro"] and args["replay_window"] == work["replay"] and
                args["peer"] == "ranet3" and args["overload"] == work["overload"] and
                [args["cores"], args["peer_cores"]] == work["cores"], "different profiler arguments")
        for role, key in (("client", "affinity"), ("peer", "peer_affinity"),
                          ("load", "load_affinity"), ("transit", "transit_affinity")):
            if role in work["placement"]:
                expected = work["placement"][role]
                require(args[key] and placement(args[key], set(expected)) == expected, "CPU settings changed")
        if work["case"] == "tcp":
            require(args["congestion"] == ("bbr" if group == "bbr" else "cubic"), "different TCP setting")
    failure = load(path / "failure.json") if (path / "failure.json").exists() else None
    if failure:
        require(failure["status"] in (1, 3) and failure["reason"], "invalid failure record")
    if active is not None:
        require(active.keys() == roles, "different active daemons")
        for role, snap in active.items():
            verify_settings(snap, role, work, binary)
    require(failure or active is not None, "missing active daemons")

    def gone():
        return failure["reason"] if failure and daemon_gone(failure) else None

    if work["case"] == "tcp":
        looks = load(path / "tunnel.json") if (path / "tunnel.json").exists() else []
        # A single one compares with itself.
        require(failure or len(looks) > 1, "tunnel not seen at the end")
        ended = decide(Failure(failure["reason"] if failure else None), lambda: looks and check_disturbed(*looks), gone)
        require(failure == outcome(ended) if failure else isinstance(ended, Failure), "failure differs from the tunnel")
        try:
            return 0, tcp(path, trials, group == "bbr", failure)
        except Inconclusive as error:
            return UNCLEAR, str(error)
    points = []
    if (path / "points.jsonl").exists():
        for line in (path / "points.jsonl").read_text().splitlines():
            point = json.loads(line)
            trials.register(point["run"], point["start_ns"])
            points.append(point)
            if "udp_errors" not in point:
                # The trial failed an earlier check. Only the exit of a daemon comes before that.
                require(gone(), "missing UDP errors")
                continue
            changes = {role: delta(snap["counters"], point["after"][role]["counters"])
                       for role, snap in point["before"].items()}
            errors = udp_errors(changes)
            require(errors == point["udp_errors"], "different UDP errors")
            if any(any(row.values()) for row in errors.values()):
                trials.udp.setdefault(path.name, {})[point["run"]] = errors
    require(active is not None or not points, "missing active daemons")
    raw = iter(points)

    def collect(expected):
        point = next(raw, None)
        if point is None:
            require(failure and unrecorded(failure, expected["path"], not points), "missing trials")
            raise (Failure if failure["status"] == 1 else Inconclusive)(failure["reason"])
        for role, snap in point["before"].items():
            if role != "outside":
                require(snap["config"] == active[role]["config"], "different active configuration")
        return point

    def report(point):
        if point["path"] == "rekey" and "drops" in point:
            label = f"{point['size']}/{point['segments']}"
            changes = {}
            for role, snap in point["before"].items():
                counts = dict.fromkeys((k for k in snap["counters"] if drop_counter(k)), 0)
                changes[role] = counts | {"socket": 0} | point["drops"][role]
            trials.drops.setdefault(path.name, {})[label] = changes

    try:
        calculated = suite(work, binary, collect, report)
        require(not gone(), "daemon gone at the end")
    except (Failure, Inconclusive, ValueError) as error:
        same = failure == outcome(decide(error, gone=gone))
        require(same and next(raw, None) is None and not (path / "rates.json").exists(), "failure differs from trials")
        return failure["status"], failure["reason"]
    displayed = {key: float(value) if isinstance(value, Fraction) else value for key, value in calculated.items()}
    require(not failure and next(raw, None) is None and load(path / "rates.json") == displayed,
            "scores differ from trials")
    return 0, calculated


def groups(spec):
    for i in range(spec["sets"]):
        yield str(i), order(i)
    if spec["workload"]["case"] == "tcp":
        yield "bbr", ("base", "candidate")


def preflight(output, spec, trials, measure=None):
    base = {}
    for arm in ("base", "again"):
        if measure:
            measure("preflight", (arm,))
        path = output / f"preflight-{arm}"
        try:
            code, result = replay(path, spec, arm, "preflight", trials)
        except Failure as error:
            code, result = INVALID, str(error)
        if code:
            return dict(status=UNCLEAR if code == UNCLEAR else INVALID, failures={path.name: result})
        base[arm] = result
    return freeze(spec["workload"], **base)


def read(output):
    spec = load(output / "set.json")
    work, builds = spec["workload"], spec["builds"]
    case = work["case"]
    diagnostic = work["diagnostic"]
    require(type(diagnostic) is bool and case in ("tcp", *CASES), "unknown workload")
    require(spec["sets"] == 0 if diagnostic else spec["sets"] >= 6 and spec["sets"] % 3 == 0, "unknown set")
    arms = ARMS[:2] if diagnostic else ARMS
    require(builds["again"] == builds["base"] and builds.keys() == set(arms), "missing common base")
    require(work["platform"] in ("namespace", "pair") and work["mtu"] == MTU and work["streams"] == 8,
            "invalid workload")
    require(work["sources"] == sources(), "read with the recorded harness")
    verify_load(case, work["rate"], work["seconds"], work["overload"])
    require(work["pairs"] == (64 if case in DIVERSE else 1) and
            work["receiver"] == work["generator"] and re.fullmatch("[0-9a-f]{64}", work["receiver"]),
            "invalid load settings")
    if case != "tcp":
        require(type(work["gomaxprocs"]) is int and work["gomaxprocs"] > 0, "invalid worker GOMAXPROCS")
    for build in builds.values():
        require(re.fullmatch("[0-9a-f]{40}", build["commit"]) and re.fullmatch("[0-9a-f]{64}", build["sha256"]),
                "invalid revision identity")
    trials = Trials(work["placement"])
    initial = {k: spec[k] for k in ("sets", "workload", "builds")}
    frozen = preflight(output, initial, trials)
    require(frozen == spec["analysis"], "different preflight or primary metrics")
    if "failures" in frozen:
        return emit(frozen, None, trials)
    if diagnostic:
        return emit(dict(**frozen, status=DIAGNOSTIC), None, trials)
    rows, failures = [], []
    bbr = None
    for group, arms in groups(spec):
        row = {}
        for arm in arms:
            path = output / f"{group}-{arm}"
            try:
                code, result = replay(path, spec, arm, group, trials)
            except Failure as error:
                code, result = REGRESSION, str(error)
            if code and group == "bbr":
                row[arm] = {"failure": result}
            elif code:
                failures.append((arm, code, result, path.name))
            else:
                row[arm] = result
        if group == "bbr":
            bbr = row
        else:
            rows.append(row)
    if failures:
        for arm, _, message, name in failures:
            print(f"{builds[arm]['commit']} {name}: {message}", file=sys.stderr)
        if any(arm != "candidate" and code == REGRESSION for arm, code, *_ in failures):
            code = INVALID
        elif any(arm != "candidate" for arm, *_ in failures):
            code = UNCLEAR
        elif any(code == REGRESSION for _, code, *_ in failures):
            print("Candidate arm failed, repeat the run before treating it as a regression.", file=sys.stderr)
            code = REGRESSION
        else:
            code = UNCLEAR
        return emit(dict(**frozen, status=code, failures=failures), bbr, trials)
    return decision(rows, case, frozen, bbr=bbr, trials=trials)


def build(revision):
    commit = subprocess.check_output(
        ["git", "-c", "core.fsmonitor=false", "-C", ROOT, "rev-parse", "--verify",
         "--end-of-options", revision + "^{commit}"], text=True).strip()
    store = subprocess.check_output(
        ["nix", "build", "--offline", "--no-link", "--print-out-paths",
         f"git+{ROOT.as_uri()}?rev={commit}#default"], text=True).strip()
    binary = Path(store) / "bin/ranet3"
    return dict(commit=commit, binary=str(binary), sha256=digest(binary))


def namespace(args, path, build, group, work):
    command = ["unshare", "--user", "--map-root-user", "--mount", "--net",
               sys.executable, "-B", HERE / "performance.py", "--peer", "ranet3",
               "--client", build["binary"], "--output", path, "--gro", args.gro,
               "--duration", str(args.duration), "--directions", ",".join(DIRECTIONS),
               "--cores", str(args.cores), "--peer-cores", str(args.peer_cores), "--affinity", args.affinity,
               "--peer-affinity", args.peer_affinity, "--load-affinity", args.load_affinity,
               "--case", args.case, "--pps", str(args.pps), "--overload", str(args.overload)]
    if args.diagnostic:
        command.append("--diagnostic")
    if args.case == "tcp":
        command.extend(["--congestion", "bbr" if group == "bbr" else "cubic"])
    else:
        command.extend(["--packets", args.packets])
    if args.case == "forward":
        command.extend(["--transit-affinity", args.transit_affinity])
    with path.with_suffix(".log").open("x") as log:
        result = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT)
    if result.returncode:
        require((path / "failure.json").is_file() and load(path / "failure.json")["status"] == result.returncode,
                f"tool failed at {path.name}")


def run(args, describe=workload, execute=namespace):
    work = describe(args)
    require(args.base and (work["diagnostic"] or (args.candidate and args.sets >= 6 and args.sets % 3 == 0)),
            "supply a base and, for comparisons, a candidate and at least six sets in multiples of three")
    builds = {"base": build(args.base)}
    if not work["diagnostic"]:
        builds["candidate"] = build(args.candidate)
    builds["again"] = builds["base"]
    args.output.mkdir(parents=True)
    spec = dict(sets=0 if work["diagnostic"] else args.sets, workload=work, builds=builds)

    def measure(group, arms):
        for arm in arms:
            path = args.output / f"{group}-{arm}"
            time.sleep(20)
            require(describe(args) == work and digest(builds[arm]["binary"]) == builds[arm]["sha256"],
                    "changed comparison input")
            execute(args, path, builds[arm], group, work)
            require(describe(args) == work, "changed comparison input")
            if group != "preflight":
                require(load(args.output / "set.json") == spec, "changed analysis")
            (path / "complete").write_text(receipt(path, spec))

    spec["analysis"] = preflight(args.output, spec, Trials(), measure)
    (args.output / "set.json").write_text(json.dumps(spec, indent=2))
    if not work["diagnostic"] and "failures" not in spec["analysis"]:
        for group, arms in groups(spec):
            measure(group, arms)


def arguments(parser):
    parser.add_argument("output", type=Path)
    parser.add_argument("--base")
    parser.add_argument("--candidate")
    parser.add_argument("--sets", type=int, default=6)
    parser.add_argument("--packets", type=Path)
    parser.add_argument("--rate", dest="pps", type=int, default=100000)
    parser.add_argument("--overload", type=int, default=2000000)
    parser.add_argument("--duration", type=int, default=10)
    parser.add_argument("--affinity", default="0,2,4,6")
    parser.add_argument("--load-affinity", default="1,3,5,7")
    parser.add_argument("--peer-affinity", default="8-11")
    parser.add_argument("--transit-affinity", default="12-15")
    parser.add_argument("--diagnostic", action="store_true")
    parser.set_defaults(streams=8, cores=4, peer_cores=4, gro="off", replay_window=4096)


def stop_on_signals():
    # A signal ends the run through its cleanup.
    for number in (signal.SIGTERM, signal.SIGHUP):
        if signal.getsignal(number) != signal.SIG_IGN:
            signal.signal(number, lambda number, _: sys.exit(128 + number))


def main():
    stop_on_signals()
    parser = argparse.ArgumentParser(description=__doc__)
    arguments(parser)
    parser.add_argument("--read", action="store_true")
    parser.add_argument("--case", choices=("tcp", *CASES), default="tcp")
    args = parser.parse_args()
    try:
        require(not (args.read and args.diagnostic), "replay takes diagnostic intent from the workload")
        if not args.read:
            run(args)
        return read(args.output)
    except Exception as error:
        print(f"invalid measurement: {error}", file=sys.stderr)
        return INVALID


if __name__ == "__main__":
    sys.exit(main())
