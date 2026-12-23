# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

import json
import shlex

with open(plan) as file:
    every = list(json.load(file)["suites"])
# a build sets none of these, and a start of the driver may
suites = os.environ.get("RACE_SUITE", "").split() or every
flags = ["--count", os.environ.get("RACE_COUNT") or "1"]
if os.environ.get("RACE_ONLY"):
    flags += ["--only", os.environ["RACE_ONLY"]]
if os.environ.get("RACE_SHUFFLE"):
    flags += ["--shuffle"]

# the copy at the end refuses a directory that is there, hours later
assert not (machine.out_dir / "race").exists(), f"{machine.out_dir}/race holds the results of an earlier start"

start_machines()
machine.wait_for_unit("multi-user.target")
# starts outside of a build share this directory, and a copy onto what an earlier one left there would land inside it
machine.succeed("rm -rf /tmp/shared/race")
# a suite that failed keeps no later one from its run, and the driver logs what a command writes to stderr as it comes
failed = []
for suite in suites:
    command = shlex.join(["python3", run, "run", plan, suite, "/tmp/race", *flags])
    status, _ = machine.execute(f"{command} >&2", timeout=None)
    if status:
        failed.append(suite)
machine.copy_from_machine("/tmp/race")
assert not failed, f"these suites failed: {failed}"
