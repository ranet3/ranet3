#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

# repeat.py jobs TABLE: prints the jobs of TABLE as the matrix of repeat.yaml
# repeat.py run TABLE JOB OUT: builds the tests of the tree it stands in, starts them in the processes of JOB, and judges their logs in OUT
# repeat.py judge TABLE RESULTS: judges the logs of every job, each in the directory of RESULTS with the job's name
#
# A process is green only where it exited with 0 and its log holds PASS as a line, each line of its arm as often as TABLE says,
# and nothing of REFUSED.
# The jobs count only together: one without a result, or with a process that left no log or no status, leaves all of them
# incomplete, whatever the other logs hold. A failure its logs hold still stands.
# An arm is red by a single process that is not green, unless it names a known failure. Such an arm is the control: a process of
# it counts as failed only where its log holds that text, and any other failure is told apart. With fewer than least of them the
# green processes of the other arms show less, since this machine hardly brings the failure about.
# The lines that TABLE's told matches are repeated from every log, green or not, and change no verdict. A wait of a test that runs
# out its time fails that test and is red like any other failure.
import json
import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REFUSED = ("--- FAIL", "--- SKIP", "panic:", "WARNING: DATA RACE", "no tests to run")
MODULE = Path("pkgs/ranet3")


def is_green(arm, status, log):
    lines = log.splitlines()
    return (
        status == 0
        and "PASS" in lines
        and not any(word in log for word in REFUSED)
        and all(sum(re.search(pattern, line) is not None for line in lines) == times for pattern, times in arm["lines"].items())
    )


def judge_job(table, job, directory):
    """what the logs of job show: why they are not whole, or nothing, and the numbers of its processes by how they ended"""
    arm, wanted = table["arms"][job["arm"]], set(range(1, job["processes"] + 1))
    logs = {int(file.stem): file.read_text(errors="replace") for file in directory.glob("*.log")}
    failed = {"green": [], "known": [], "other": sorted(number for number, log in logs.items() if any(word in log for word in REFUSED))}
    try:
        result = json.loads((directory / "result.json").read_text())
    except FileNotFoundError:
        return f"no result, and {len(logs)} logs", failed, None
    statuses = {int(number): status for number, status in result["statuses"].items()}
    if result["tree"] != arm["tree"]:
        return f"ran the tree {result['tree']}, not {arm['tree']}", failed, result
    if not wanted == set(logs) == set(statuses):
        return f"{len(statuses)} processes started and {len(logs)} logs judged, not {len(wanted)} of each", failed, result
    ends = {"green": [], "known": [], "other": []}
    for number in sorted(wanted):
        if is_green(arm, statuses[number], logs[number]):
            ends["green"].append(number)
        elif "known" in arm and arm["known"] in logs[number]:
            ends["known"].append(number)
        else:
            ends["other"].append(number)
    return "", ends, result


def tell_job(job, gap, ends, result, directory, told):
    print(f"{job['name']}: {json.dumps(result['machine']) if result else 'no machine'}")
    if gap:
        print(f"  incomplete: {gap}")
    else:
        print(f"  {job['processes']} processes started, {job['at_once']} at once, {sum(map(len, ends.values()))} logs judged: " + ", ".join(f"{len(numbers)} {end}" for end, numbers in ends.items()))
    for end in ("known", "other"):
        for number in ends[end]:
            log = (directory / f"{number}.log").read_text(errors="replace")
            said = [line.strip() for line in log.splitlines() if any(word in line for word in REFUSED) or re.search(r"_test\.go:\d+: ", line)]
            print(f"  {end}: {number}.log, exit {result['statuses'].get(str(number)) if result else 'unknown'}: " + " | ".join(said[:4]))
    for file in sorted(directory.glob("*.log"), key=lambda file: int(file.stem)):
        lines = [line.strip() for line in file.read_text(errors="replace").splitlines() if re.search(told, line)]
        if lines:
            print(f"  told: {file.name}: " + " | ".join(lines))


def run(table, job, out):
    arm = table["arms"][job["arm"]]
    tree = subprocess.run(["git", "rev-parse", "HEAD^{tree}"], check=True, capture_output=True, text=True).stdout.strip()
    if tree != arm["tree"]:
        sys.exit(f"this is the tree {tree}, and {job['arm']} is {arm['tree']}")
    out.mkdir(parents=True)
    binary = out.parent.resolve() / f"{job['name']}.test"
    subprocess.run(["go", "test", *(["-race"] if arm["race"] else []), "-c", "-o", binary, f"./{table['package']}"], check=True, cwd=MODULE)
    root = ["sudo", "env", f"PATH={os.environ['PATH']}"] if table["root"] else []
    command = [*root, binary, "-test.v", "-test.count=1", "-test.timeout=10m", f"-test.run=^({'|'.join(table['tests'])})$"]

    def start(number):
        with open(out / f"{number}.log", "wb") as log:
            status = subprocess.run(command, cwd=MODULE / table["package"], stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT).returncode
        print(f"{number}: exit {status}", flush=True)
        return status

    numbers = range(1, job["processes"] + 1)
    with ThreadPoolExecutor(job["at_once"]) as pool:
        statuses = dict(zip(numbers, pool.map(start, numbers)))
    machine = {
        "kernel": os.uname().release,
        "cpus": os.cpu_count(),
        "memory_mib": os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") // 2**20,
        "root": table["root"],
        "race": arm["race"],
    }
    (out / "result.json").write_text(json.dumps({"tree": tree, "machine": machine, "statuses": statuses}, indent=1))
    gap, ends, result = judge_job(table, job, out)
    tell_job(job, gap, ends, result, out, table["told"])
    # failures of a control leave its job green, since judge counts them over all of its jobs
    return not gap and ("known" in arm or len(ends["green"]) == job["processes"])


def judge(table, results):
    whole, totals = True, {name: {"green": 0, "known": 0, "other": 0} for name in table["arms"]}
    for job in table["jobs"]:
        gap, ends, result = judge_job(table, job, results / job["name"])
        tell_job(job, gap, ends, result, results / job["name"], table["told"])
        whole = whole and not gap
        for end, numbers in ends.items():
            totals[job["arm"]][end] += len(numbers)
    for name, ends in totals.items():
        print(f"{name}: " + ", ".join(f"{count} {end}" for end, count in ends.items()))
    red = [name for name, arm in table["arms"].items() if "known" not in arm and totals[name]["other"]]
    short = [name for name, arm in table["arms"].items() if "known" in arm and totals[name]["known"] < arm["least"]]
    # a red process stays one beside a gap, and a gap leaves nothing to say of a control
    verdict = [f"red in {name}" for name in red] + ([] if whole else ["incomplete"])
    verdict = verdict or [f"less, {name} failed too seldom" for name in short] or ["green"]
    print("verdict: " + ", ".join(verdict))
    return verdict == ["green"]


def main():
    command, table_path, *rest = sys.argv[1:]
    table = json.loads(Path(table_path).read_text())
    if command == "jobs":
        print(json.dumps([{"name": job["name"], "commit": table["arms"][job["arm"]]["commit"], "root": table["root"]} for job in table["jobs"]]))
        return True
    if command == "judge":
        return judge(table, Path(rest[0]))
    if command == "run":
        name, out = rest
        return run(table, next(job for job in table["jobs"] if job["name"] == name), Path(out))
    sys.exit(f"no command {command}")


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
