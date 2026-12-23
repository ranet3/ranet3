# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

# cover.py TABLE OUT: the runs of the netlink check's parts, as TABLE gives them, take every test each binary lists in
# exactly one run, or it fails. The binaries say which tests they list and which a pattern matches, with Go's own
# -test.list, so a pattern selects here what it selects in a run. OUT is TABLE with the flags, the tests and the time
# limit of each run, which every part reads its runs from.
import collections
import json
import subprocess
import sys

# what a run in TABLE may say
FIELDS = {"binary", "tests", "unshare", "links", "minutes"}


def listed(path, pattern):
    """the tests, examples and fuzz tests of the binary at path whose names the pattern matches, without its benchmarks"""
    out = subprocess.run([path, "-test.list", pattern], check=True, capture_output=True, text=True).stdout
    return [name for name in out.split() if not name.startswith("Benchmark")]


def main(table_path, out_path):
    with open(table_path) as file:
        table = json.load(file)
    binaries = table["binaries"]
    errors = []
    runs = [(part, run) for part, part_runs in table["parts"].items() for run in part_runs]
    errors += [f"part {part} has no run" for part, part_runs in table["parts"].items() if not part_runs]
    errors += [f"part {part} has a run with fields no run has: {sorted(run.keys() - FIELDS)}" for part, run in runs if run.keys() - FIELDS]
    errors += [f"part {part} runs {run['binary']}, which no binary is" for part, run in runs if run["binary"] not in binaries]

    covered = {}
    for binary, where in binaries.items():
        own = [run for _, run in runs if run["binary"] == binary]
        whole = listed(where["path"], ".")
        patterns = [run["tests"] for run in own if "tests" in run]
        rest = [run for run in own if "tests" not in run]
        if not own:
            errors.append(f"{binary} lists {len(whole)} tests, and no part runs it")
        if len(rest) > 1:
            errors.append(f"{binary} has {len(rest)} runs without a pattern, which each take the tests no pattern does")
        count = collections.Counter()
        for run in own:
            if "tests" in run:
                run["flags"] = ["-test.run", run["tests"]]
                run["tests"] = listed(where["path"], run["tests"])
            else:
                taken = {name for pattern in patterns for name in listed(where["path"], pattern)}
                run["flags"] = ["-test.skip", "|".join(patterns)] if patterns else []
                run["tests"] = [name for name in whole if name not in taken]
            if not run["tests"]:
                errors.append(f"a run of {binary} with flags {run['flags']} takes no test it lists")
            count.update(run["tests"])
            run.update(where)
            run.setdefault("unshare", "")
            run.setdefault("links", "")
            run.setdefault("minutes", 5)
            # Go takes 0 for no limit, and the machine ends at an hour
            if not 0 < run["minutes"] < 60:
                errors.append(f"a run of {binary} has a time limit of {run['minutes']} minutes, which is none or not below the machine's hour")
        none = [name for name in whole if count[name] == 0]
        twice = sorted(name for name, n in count.items() if n > 1)
        if none and own:
            errors.append(f"{binary} lists tests in no run: {none}")
        if twice:
            errors.append(f"{binary} lists tests in more than one run: {twice}")
        covered[binary] = set(whole)

    # a name of a test its binary does not list stands for nothing, whatever the kernel a part runs on. named holds
    # whole tests, and the others subtests too, which no binary lists, so theirs are held to the test they are under
    for kind in ("named", "lacking", "refusable", "subtests"):
        for binary, names in table[kind].items():
            tests = {name: name if kind == "named" else name.split("/")[0] for name in names}
            stale = sorted(name for name, test in tests.items() if test not in covered.get(binary, set()))
            if stale:
                errors.append(f"{kind} holds names of {binary} it does not list: {stale}")

    if errors:
        print("\n".join(errors), file=sys.stderr)
        sys.exit(1)
    del table["binaries"]
    with open(out_path, "w") as file:
        json.dump(table, file, indent=1, sort_keys=True)
    for part, part_runs in table["parts"].items():
        print(f"{part}: " + ", ".join(f"{run['binary']} {len(run['tests'])}" for run in part_runs))


main(*sys.argv[1:])
