# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

"""Compare a physical pair through two standard I/O launchers.

Each executable receives COMMIT ACTION [ARGS]. For select it must start the
requested daemon and wait for convergence. For release it must stop the
daemon it started and succeed where none runs. Other actions execute python3
pair.py end SETTINGS ACTION [ARGS] at that end. SETTINGS is local JSON with
packets, control, card, tun and paths. Pin each launcher to the load CPUs
and synchronize both clocks. The common paths file contains plain and direct
lists of one IPv6 pair (from, to) and devices by role (client and peer), each
with card and tun. Its configs map pins the SHA-256 of each daemon JSON file.
Use one absolute --config path per daemon and keep that file fixed throughout the run.
Use the same pinned binaries and scripts at both ends and where this command runs.
"""

import argparse
import concurrent.futures
import json
import os
import socket
import subprocess
import sys
from pathlib import Path

if sys.flags.isolated:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import compare
import packets
from results import Failure, decide, digest, record_failure, require, sources, verify_inputs, workload


def endpoint(settings, action, *args):
    if action in ("send", "receive"):
        os.execl(settings["packets"], settings["packets"], action)
    if action == "latency":
        target = compare.load(Path(settings["paths"]))["direct"][0]["to"]
        return packets.latency(["ping"], target, int(args[0]), int(args[1]))
    if action == "status":
        return packets.status_samples(settings["control"], int(args[0]))
    require(action in ("snapshot", "instance", "selection"), "unknown action")
    try:
        with socket.socket(socket.AF_UNIX) as conn:
            conn.settimeout(5)
            conn.connect(settings["control"])
            pid = packets.peer_pid(conn)
            if action == "instance":
                return {"instance": packets.instance(pid)}
    except (FileNotFoundError, ConnectionRefusedError, ProcessLookupError):
        return {"exited": True}

    def run(command):
        return subprocess.check_output(command, text=True, timeout=5)

    if action == "selection":
        data = packets.settings(run, settings["card"], settings["control"], pid)
        state, _ = packets.control(settings["control"], "status", pid=pid)
        require(state["tun"] == settings["tun"], "different tunnel")
        text, _ = packets.control(settings["control"], "metrics", pid=pid)
        data.update(packets.topology(text), mtu=state["mtu"], instance=packets.instance(pid))
    else:
        data = packets.snapshot(run, settings["card"], settings["tun"], settings["control"], pid)
        times = Path("/proc/stat").read_text().splitlines()[0].split()[1:]
        busy = sum(int(times[i]) for i in (0, 1, 2, 5, 6))
        data["counters"]["busy_ns"] = busy * 10**9 // os.sysconf("SC_CLK_TCK")
    data.update(sources=sources(), packets=digest(settings["packets"]), paths=digest(settings["paths"]),
                load=sorted(os.sched_getaffinity(0)), card=settings["card"], tun=settings["tun"])
    return data


def describe(args):
    work = workload(args, "pair")
    paths = compare.load(args.paths)
    require(paths.keys() == {"plain", "direct", "devices", "configs"} and len(paths["plain"]) == len(paths["direct"]) == 1
            and paths["plain"] != paths["direct"], "invalid paths")
    return dict(work, paths=digest(args.paths), devices=paths["devices"], configs=paths["configs"],
                launchers=[digest(args.sender), digest(args.receiver)])


def check_answer(role, answer):
    if "failure" in answer:
        raise Failure(f"{role} {answer['failure']}")


def execute(args, path, build, group, work):
    path.mkdir()
    paths = compare.load(args.paths)
    ends = {"client": [args.sender, build["commit"]], "peer": [args.receiver, build["commit"]]}
    metadata = dict(workload=work, client_sha256=build["sha256"])
    (path / "metadata.json").write_text(json.dumps(metadata))

    def collect(action, *extra):
        with concurrent.futures.ThreadPoolExecutor() as pool:
            jobs = {k: pool.submit(subprocess.check_output, [*launcher, action, *extra], timeout=75)
                    for k, launcher in ends.items()}
            return {k: job.result() for k, job in jobs.items()}

    def check_ends(data):
        for role, snap in data.items():
            if "failure" in snap:
                continue
            require(not snap.get("exited"), f"{role} daemon did not start")
            verify_inputs(snap, role, work, build["sha256"])
            require(snap["sessions"] in (0, 1) and snap["neighbors"] in (0, 1), "different topology")
        for role, snap in data.items():
            check_answer(role, snap)
        if not all(snap["sessions"] and snap["neighbors"] for snap in data.values()):
            raise Failure("pair did not converge")

    def observe():
        data = {role: json.loads(raw) for role, raw in collect("snapshot").items()}
        for role, snap in data.items():
            if not snap.keys() & {"exited", "failure"}:
                verify_inputs(snap, role, work, build["sha256"])
        for role, snap in data.items():
            check_answer(role, snap)
            if snap.get("exited"):
                raise Failure(f"{role} daemon exited")
            if instances[role] != snap["instance"]:
                raise Failure(f"{role} daemon restarted")
        return data

    def point(data):
        def loaded(start, seconds):
            if data["path"] == "plain":
                return {}
            with concurrent.futures.ThreadPoolExecutor() as pool:
                end = str(start + seconds * 10**9)
                probe = pool.submit(subprocess.check_output, [*ends["client"], "latency", str(start), end], timeout=75)
                samples = {role: json.loads(raw) for role, raw in collect("status", end).items()}
                for role, answer in samples.items():
                    check_answer(role, answer)
                return {k + "_status_ns": answer for k, answer in samples.items()} | json.loads(probe.result())

        require(describe(args) == work, "launcher or paths changed")
        return packets.exercise(work, data, paths[data["path"]], [*ends["client"], "send"],
                                [*ends["peer"], "receive"], observe, loaded)

    selection_error = None
    try:
        try:
            collect("select")
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
            selection_error = error
        state = {role: json.loads(raw) for role, raw in collect("selection").items()}
        try:
            check_ends(state)
        except Failure as error:
            record_failure(path, error)
            return
        if selection_error:
            raise selection_error
        instances = {role: snap["instance"] for role, snap in state.items()}
        keys = ("sha256", "mtu", "placement", "config", "replay", "cores", "gro")
        active = {role: {k: snap[k] for k in keys} for role, snap in state.items()}
        (path / "active.json").write_text(json.dumps(active))

        def gone():
            fault = None
            for role, launcher in ends.items():
                try:
                    current = json.loads(subprocess.check_output([*launcher, "instance"], timeout=75))
                    if current.get("exited"):
                        return f"{role} daemon exited"
                    if instances[role] != current["instance"]:
                        return f"{role} daemon restarted"
                except Exception as error:
                    # The other end can still show an exit, and that comes first.
                    fault = error
            if fault:
                raise fault

        try:
            packets.record(path, work, build["sha256"], point, gone)
        except Exception as error:
            record_failure(path, decide(error, gone=gone))
    finally:
        # Selection can fail after one end has started its daemon.
        collect("release")


def main():
    if sys.argv[1:2] == ["end"]:
        try:
            answer = endpoint(compare.load(Path(sys.argv[2])), *sys.argv[3:])
        except Failure as error:
            answer = {"failure": str(error)}
        print(json.dumps(answer))
        return 0
    compare.stop_on_signals()
    parser = argparse.ArgumentParser(description=__doc__)
    compare.arguments(parser)
    for key in ("sender", "receiver", "paths"):
        # The digest is that of the file here. A name without its directory would start one from PATH.
        parser.add_argument("--" + key, required=True, type=lambda path: Path(path).absolute())
    parser.add_argument("--case", choices=("direct", "sweep"), default="direct")
    args = parser.parse_args()
    compare.run(args, describe, execute)
    return compare.read(args.output)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        print(f"invalid measurement: {error}", file=sys.stderr)
        sys.exit(compare.INVALID)
