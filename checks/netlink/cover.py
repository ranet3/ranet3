# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

# cover.py TABLE OUT: the runs TABLE gives the machines take every test its binaries list exactly once, or it fails.
# A binary itself says which tests it lists and which of them a pattern matches, by Go's -test.list, so a pattern takes
# here what it takes in a run. OUT is TABLE with the flags and the tests of each run, which every machine reads its runs
# from.
import collections
import json
import subprocess
import sys


def listed(path, pattern):
    """the tests, examples and fuzz tests the binary at path lists whose names the pattern matches, its benchmarks left out"""
    out = subprocess.run([path, "-test.list", pattern], check=True, capture_output=True, text=True).stdout
    return [name for name in out.split() if not name.startswith("Benchmark")]


def main(table_path, out_path):
    with open(table_path) as file:
        table = json.load(file)
    binaries = table.pop("binaries")
    errors = [f"part {part} has no run" for part, runs in table["parts"].items() if not runs]
    runs = [run for part in table["parts"].values() for run in part]
    errors += [f"a run names {run['binary']}, which is no binary" for run in runs if run["binary"] not in binaries]

    lists = {}
    for binary, where in binaries.items():
        lists[binary] = whole = listed(where["path"], ".")
        own = [run for run in runs if run["binary"] == binary]
        patterns = [run["tests"] for run in own if run["tests"]]
        taken = {name for pattern in patterns for name in listed(where["path"], pattern)}
        times = collections.Counter()
        for run in own:
            if run["tests"]:
                run["flags"] = ["-test.run", run["tests"]]
                run["tests"] = listed(where["path"], run["tests"])
            else:
                run["flags"] = ["-test.skip", "|".join(patterns)] if patterns else []
                run["tests"] = [name for name in whole if name not in taken]
            run.update(where)
            times.update(run["tests"])
            if not run["tests"]:
                errors.append(f"a run of {binary} with the flags {run['flags']} takes no test")
            # Go reads 0 as no limit
            if run["minutes"] < 1:
                errors.append(f"a run of {binary} has no time limit")
        if none := [name for name in whole if not times[name]]:
            errors.append(f"{binary} lists tests no run takes: {none}")
        if twice := [name for name in whole if times[name] > 1]:
            errors.append(f"{binary} lists tests more than one run takes: {twice}")

    # a name of a test its binary does not list allows or asks for nothing. No binary lists its subtests, so a subtest is
    # held to the test it is under
    for kind in ("named", "lacking", "refusable", "subtests"):
        for binary, names in table[kind].items():
            if stale := [name for name in names if name.split("/")[0] not in lists.get(binary, [])]:
                errors.append(f"{kind} names tests {binary} does not list: {stale}")

    if errors:
        sys.exit("\n".join(errors))
    with open(out_path, "w") as file:
        json.dump(table, file, indent=1, sort_keys=True)
    for part, part_runs in table["parts"].items():
        print(f"{part}: " + ", ".join(f"{run['binary']} {len(run['tests'])}" for run in part_runs))


main(*sys.argv[1:])
