# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

# run.py plan TABLE WORKFLOW OUT: gives each run in TABLE the tests it takes, and fails unless every test a binary lists
# is in exactly one run of one suite, every package with root tests has a binary or a reason in TABLE, and WORKFLOW, which
# is race.yaml, runs the suites of TABLE and no other.
#
# run.py run PLAN SUITE DIRECTORY [--count N] [--only PATTERN] [--shuffle]: as root, checks what the tests need of the
# machine and fails where it is missing, then runs the suite N times. Each pass starts every binary anew, so nothing of
# an earlier pass or build answers for it. A pass holds only where the events of test2json show each wanted test
# passed, or skipped and named in the table. DIRECTORY keeps the events of each run, each report of the race detector,
# result.json and summary.md.
import argparse
import atexit
import collections
import fnmatch
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

# what a run in TABLE may say
FIELDS = {"binary", "files", "tests", "unshare"}
# the capabilities the tests use, by their bit in CapEff
CAPABILITIES = {
    "CAP_DAC_OVERRIDE": 1,
    "CAP_NET_BIND_SERVICE": 10,
    "CAP_NET_ADMIN": 12,
    "CAP_NET_RAW": 13,
    "CAP_SYS_ADMIN": 21,
}
# what the kill switch, the exit and the filter load: a hook, conntrack, a set the packets fill and connlimit
RULESET = """
table inet race {
  set seen { type ipv4_addr; size 16; flags dynamic; }
  chain input {
    type filter hook input priority 0; policy accept;
    ct state established accept
    ct count over 4 drop
    add @seen { ip saddr }
  }
}
"""
# each in namespaces of its own, which take what it made with them
PROBES = {
    "a tun": (["unshare", "-n", "ip", "tuntap", "add", "dev", "race0", "mode", "tun"], None),
    "a veth pair": (["unshare", "-n", "ip", "link", "add", "race0", "type", "veth", "peer", "name", "race1"], None),
    "a WireGuard link": (["unshare", "-n", "ip", "link", "add", "race0", "type", "wireguard"], None),
    "a GRE link": (["unshare", "-n", "ip", "link", "add", "race0", "type", "gre", "local", "192.0.2.1", "remote", "192.0.2.2"], None),
    "an nftables ruleset": (["unshare", "-n", "nft", "-f", "-"], RULESET),
    "a mount namespace": (["unshare", "-mn", "mount", "--bind", "/dev/null", "/etc/resolv.conf"], None),
}
# the events of test2json that start a test and that end one
START = "run"
ENDS = ("pass", "fail", "skip")
# what a file with a root test holds: an import of the helpers that run one, a look at this process's capabilities, or a
# skip without root
ROOTED = re.compile(r'"ranet3\.com/pkgs/ranet3/internal/(?:dnstest|egress/egresstest|kubetest|netnstest)"|\bCapEff\b|\bGete?uid\(\) != 0 \{\s*\w+\.Skip')
# where race.yaml chooses its suites: the list of the night comes last, and only a list for a push may stand before the
# suite picked by hand, since any other would run at night too
CHOICE = re.compile(r"fromJSON\((?:github\.event_name == 'push' && '\[[^']*\]'\s+\|\|\s+)?inputs\.suite && [^|]*\|\| '(\[[^']*\])'\)")


def listed(path, pattern="."):
    """the tests, examples and fuzz tests of the binary at path whose names the pattern matches, without its benchmarks"""
    out = subprocess.run([path, "-test.list", pattern], check=True, capture_output=True, text=True).stdout
    return [name for name in out.split() if not name.startswith("Benchmark")]


def defined(directory):
    """the test file of directory that defines each test"""
    return {
        name: file.name
        for file in Path(directory).glob("*_test.go")
        for name in re.findall(r"^func ((?:Test|Fuzz|Example)\w*)\(", file.read_text(), re.M)
    }


def rooted(source):
    """the packages of the module at source with root tests that Linux builds, by their directory in it"""
    return {
        str(file.parent.relative_to(source))
        for file in Path(source).rglob("*_test.go")
        if not file.name.endswith("_darwin_test.go") and ROOTED.search(file.read_text())
    }


def started(workflow):
    """the suites race.yaml runs at night and those it offers by hand, each as the one list it should be"""
    text = Path(workflow).read_text()
    return {
        "runs at night": [sorted(json.loads(names)) for names in CHOICE.findall(text)],
        "offers by hand": [sorted(names.split(", ")) for names in re.findall(r"options: \[all, (.*)\]", text)],
    }


def plan(table_path, workflow, out_path):
    table = json.loads(Path(table_path).read_text())
    binaries, excepted = table["binaries"], table["excepted"]
    runs = [(suite, run) for suite, suite_runs in table["suites"].items() for run in suite_runs]
    errors = [f"suite {suite} has a run with fields no run has: {sorted(run.keys() - FIELDS)}" for suite, run in runs if run.keys() - FIELDS]
    errors += [f"suite {suite} runs {run['binary']}, which no binary is" for suite, run in runs if run["binary"] not in binaries]
    built = {where["directory"] for where in binaries.values()}
    left = {package for source in table["sources"] for package in rooted(source) if f"{source}/{package}" not in built}
    errors += [f"{package} has root tests, and neither a binary nor a reason in excepted" for package in sorted(left - excepted.keys())]
    errors += [f"excepted holds {package}, which has a binary or no root test" for package in sorted(excepted.keys() - left)]
    suites = sorted(table["suites"])
    errors += [f"race.yaml {what} {lists}, and the suites are {suites}" for what, lists in started(workflow).items() if lists != [suites]]
    for binary, where in binaries.items():
        own = [run for _, run in runs if run["binary"] == binary]
        whole = listed(where["path"])
        files = defined(where["directory"])
        # the tests of a pattern first, then those of a file, then the rest, so a file's run leaves out what needs a
        # namespace of its own
        patterned = {name for run in own if "tests" in run for name in listed(where["path"], run["tests"])}
        filed = {name for run in own if "files" in run for name in whole if any(fnmatch.fnmatch(files.get(name, ""), glob) for glob in run["files"])}
        for run in own:
            if "tests" in run:
                run["wanted"] = listed(where["path"], run["tests"])
            elif "files" in run:
                run["wanted"] = [name for name in whole if name not in patterned and any(fnmatch.fnmatch(files.get(name, ""), glob) for glob in run["files"])]
            else:
                run["wanted"] = [name for name in whole if name not in patterned | filed]
            if not run["wanted"]:
                errors.append(f"a run of {binary} takes no test it lists: {run}")
            run.update(where)
        count = collections.Counter(name for run in own for name in run["wanted"])
        for problem, names in {
            "no run": [name for name in whole if count[name] == 0],
            "more than one run": sorted(name for name, n in count.items() if n > 1),
        }.items():
            if names:
                errors.append(f"{binary} lists tests in {problem}: {names}")
        stale = sorted(table["named"].get(binary, {}).keys() - set(whole))
        if stale:
            errors.append(f"named holds tests {binary} does not list: {stale}")
    if errors:
        sys.exit("\n".join(errors))
    Path(out_path).write_text(json.dumps(table, indent=1, sort_keys=True))
    for suite, suite_runs in table["suites"].items():
        print(f"{suite}: " + ", ".join(f"{run['binary']} {len(run['wanted'])}" for run in suite_runs))
    for package, reason in excepted.items():
        print(f"{package} is in none: {reason}")


def loaded(module, builtin):
    return Path("/sys/module", module).is_dir() or f"/{module}.ko" in builtin


def preflight(modules):
    """what the tests need of the machine, each thing missing by name, and what the machine is"""
    status = dict(line.split(":\t", 1) for line in Path("/proc/self/status").read_text().splitlines() if ":\t" in line)
    held = int(status["CapEff"], 16)
    missing = [] if os.geteuid() == 0 else [f"root, this is uid {os.geteuid()}"]
    missing += [name for name, bit in CAPABILITIES.items() if not held >> bit & 1]
    if Path("/proc/self/uid_map").read_text().split() != ["0", "0", "4294967295"]:
        missing.append("the initial user namespace")
    if not Path("/dev/net/tun").is_char_device():
        missing.append("/dev/net/tun")
    kernel = os.uname().release
    lists = [Path(root, kernel, "modules.builtin") for root in ("/lib/modules", "/run/booted-system/kernel-modules/lib/modules")]
    builtin = "\n".join(file.read_text().replace("-", "_") for file in lists if file.is_file())
    missing += [f"the module {module}" for module in modules if not loaded(module, builtin)]
    # ip_gre adds its fallback devices to every namespace otherwise, where the labs read each link
    fallback = Path("/proc/sys/net/core/fb_tunnels_only_for_init_net")
    # and only the first network namespace has the file
    if not fallback.is_file() or fallback.read_text().strip() != "2":
        missing.append(f"{fallback} at 2")
    for what, (command, text) in PROBES.items():
        try:
            done = subprocess.run(command, input=text, capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.TimeoutExpired) as error:
            missing.append(f"{what}: {error}")
            continue
        if done.returncode:
            missing.append(f"{what}: {done.stderr.strip()}")
    memory = re.search(r"MemTotal:\s+(\d+)", Path("/proc/meminfo").read_text())
    return missing, {
        "uid": os.geteuid(),
        "capabilities": status["CapEff"],
        "kernel": kernel,
        "cpus": os.cpu_count(),
        "memory_mib": int(memory[1]) // 1024,
        # kvm-clock is among them in a guest KVM runs, and in none QEMU emulates
        "clocks": Path("/sys/devices/system/clocksource/clocksource0/available_clocksource").read_text().split(),
    }


def network():
    """the links and rules of this namespace and the names of its nftables tables, which no test may change"""
    commands = (["ip", "-o", "link"], ["ip", "-4", "rule"], ["ip", "-6", "rule"], ["nft", "list", "tables"])
    return {" ".join(command): subprocess.run(command, check=True, capture_output=True, text=True).stdout.splitlines() for command in commands}


def report_directory():
    """a directory for the reports of the race detector, until this process ends. A process without any rights can write to
    it too, and since it is append-only the kernel lets none remove or rename a report or the directory, not even root's"""
    directory = Path(tempfile.mkdtemp(prefix="ranet3-race-", dir="/tmp"))
    atexit.register(shutil.rmtree, directory)
    directory.chmod(0o1777)
    kept = subprocess.run(["chattr", "+a", directory], capture_output=True, text=True)
    if kept.returncode:
        sys.exit(f"this machine lacks append-only directories in /tmp, without which a report can go unseen: {kept.stderr.strip()}")
    atexit.register(subprocess.run, ["chattr", "-a", directory], check=True)
    return directory


def collect(reports, out):
    """copies the reports of the race detector to out and prints all that is new in them, so the log has it where the machine
    or the suite ends before out is handed over. An empty report counts as one too"""
    for report in sorted(reports.glob("race.*")):
        copy = out / report.name
        text, before = report.read_text(), copy.read_text() if copy.exists() else ""
        if text != before or not copy.exists():
            copy.write_text(text)
            print(f"{report.name}:\n{text.removeprefix(before) or 'an empty report'}", flush=True)


def execute(run, environment, events_path, shuffle, timeout):
    """runs the wanted tests of run once in a new process, writes their events to events_path, and returns its exit
    status, the last event of each test and subtest that ends one or its start where none does, the output of each, and
    the MiB the largest process of the run held at once"""
    command = ["unshare", *run["unshare"]] if run.get("unshare") else []
    command += ["test2json", "-t", "-p", run["package"], run["path"], "-test.v=test2json", f"-test.timeout={timeout}m"]
    command += ["-test.shuffle=on"] if shuffle else []
    command += ["-test.run", "^(" + "|".join(run["wanted"]) + ")$"]
    ends, output = {}, collections.defaultdict(list)
    ended, said, event = 0, time.monotonic(), {}
    with open(events_path, "w") as events:
        with subprocess.Popen(command, cwd=run["directory"], env=environment, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace") as process:
            for line in process.stdout:
                events.write(line)
                try:
                    event = json.loads(line)
                except ValueError:
                    event = {"Action": "output", "Output": line}
                name = event.get("Test", "")
                if event["Action"] == "output":
                    output[name].append(event["Output"])
                elif event["Action"] in (START, *ENDS) and name:
                    ends[name] = event["Action"]
                    ended += event["Action"] != START and "/" not in name
                if time.monotonic() - said > 60:
                    said = time.monotonic()
                    print(f"  {run['binary']}: {ended} of {len(run['wanted'])} tests ended", flush=True)
            # what it waited for counts too, so this is the test binary's and not test2json's
            _, status, usage = os.wait4(process.pid, 0)
            process.returncode = os.waitstatus_to_exitcode(status)
    # the last event is the run's own and names no test, unless the binary ended inside one. It then says of that test what
    # it says of the run, a pass where the binary exited with 0
    if event.get("Test"):
        ends[event["Test"]] = START
    return process.returncode, ends, output, usage.ru_maxrss // 1024


def judge(run, status, ends, named):
    """what keeps the pass from holding: each entry names a test, or the run where none is to blame"""
    wanted = set(run["wanted"])
    problems = [(name, "failed") for name, end in ends.items() if end == "fail"]
    problems += [(name, "skipped, and no name in the table allows it") for name, end in ends.items() if end == "skip" and name.split("/")[0] not in named]
    problems += [(name, "started, and never ended") for name, end in ends.items() if end == START]
    problems += [(name, "ran, and this run does not want it") for name in ends if name.split("/")[0] not in wanted]
    problems += [(name, f"passed, though the table says it cannot: {named[name]}") for name, end in ends.items() if end == "pass" and name in named]
    absent = [name for name in run["wanted"] if name not in ends]
    if absent:
        problems.append((run["binary"], f"{len(absent)} wanted tests never started: {' '.join(absent)}"))
    if status and not problems:
        problems.append((run["binary"], f"exit status {status} with no failed test"))
    return problems


def tail(lines):
    text = "".join(lines).splitlines()
    return text if len(text) <= 80 else [f"... {len(text) - 80} lines before", *text[-80:]]


def suite(arguments):
    table = json.loads(Path(arguments.plan).read_text())
    if arguments.count < 1:
        sys.exit(f"{arguments.count} passes run no test")
    if arguments.suite not in table["suites"]:
        sys.exit(f"no suite {arguments.suite}, only {', '.join(table['suites'])}")
    runs = table["suites"][arguments.suite]
    out = Path(arguments.directory, arguments.suite)
    out.mkdir(parents=True)
    if arguments.only:
        for run in runs:
            run["wanted"] = [name for name in run["wanted"] if re.search(arguments.only, name)]
        runs = [run for run in runs if run["wanted"]]
        if not runs:
            sys.exit(f"no test of the suite {arguments.suite} matches {arguments.only}")
    missing, machine = preflight(table["modules"])
    print(f"machine: {json.dumps(machine)}", flush=True)
    if missing:
        sys.exit("this machine lacks " + ", ".join(missing))
    reports = report_directory()
    environment = dict(os.environ) | table["environment"] | {"GORACE": f"log_path={reports}/race"}
    environment["PATH"] = f"{table['tools']}:{environment['PATH']}"
    before = network()

    failed, skipped, seconds, passed, largest = collections.defaultdict(list), {}, [], 0, 0
    for number in range(1, arguments.count + 1):
        began = time.monotonic()
        for index, run in enumerate(runs):
            start = time.monotonic()
            status, ends, output, held = execute(run, environment, out / f"pass-{number}-{index}-{run['binary']}.json", arguments.shuffle, table["timeout"])
            collect(reports, out)
            named = table["named"].get(run["binary"], {})
            problems = judge(run, status, ends, named)
            skipped |= {name: named[name.split("/")[0]] for name, end in ends.items() if end == "skip" and name.split("/")[0] in named}
            top = collections.Counter(end for name, end in ends.items() if "/" not in name)
            passed += top["pass"]
            largest = max(largest, held)
            print(f"pass {number} of {arguments.count}, {run['binary']}: {top['pass']} passed, {top['skip']} skipped, {top['fail']} failed of {len(run['wanted'])} in {time.monotonic() - start:.0f} s with {held} MiB", flush=True)
            for name, problem in problems:
                failed[name].append(f"pass {number}: {problem}")
                print("\n".join([f"{run['binary']} {name}: {problem}", *tail(output.get(name, []))]), flush=True)
            if problems and status:
                print("\n".join(["the run's own output:", *tail(output.get("", []))]), flush=True)
        seconds.append(round(time.monotonic() - began))
    after = network()
    for what in before:
        if before[what] != after[what]:
            failed["the machine"].append(f"{what} was {before[what]} and is {after[what]}")
    # a process a test starts reports its race here too, where the test itself may not look, and may have outlived the run
    collect(reports, out)
    races = sorted(out.glob("race.*"))

    tests = sum(len(run["wanted"]) for run in runs)
    result = {
        "suite": arguments.suite,
        "only": arguments.only,
        "passes": arguments.count,
        "tests": tests,
        "passed": passed,
        "skipped": skipped,
        "failed": failed,
        "races": [report.name for report in races],
        "seconds": seconds,
        "largest_mib": largest,
        "machine": machine,
    }
    (out / "result.json").write_text(json.dumps(result, indent=1))
    lines = [
        "| suite | result | passes | tests a pass | passed in all | skipped by name | tests that failed | race reports | seconds a pass | largest process | kernel | clocks |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        f"| {'part of ' if arguments.only else ''}{arguments.suite} | {'failed' if failed or races else 'passed'} | {arguments.count} | {tests} | {passed} | {len(skipped)} | {len(failed)} | {len(races)}"
        f" | {', '.join(map(str, seconds))} | {largest} of {machine['memory_mib']} MiB | {machine['kernel']} | {', '.join(machine['clocks'])} |",
        "",
    ]
    lines += [f"- the part: the tests that match `{arguments.only}`"] if arguments.only else []
    lines += [f"- skipped {name}: {reason}" for name, reason in sorted(skipped.items())]
    lines += [f"- {name}: {len(problems)} of {arguments.count} passes, {problems[0]}" for name, problems in sorted(failed.items())]
    (out / "summary.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines), flush=True)
    if failed or races:
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    planned = commands.add_parser("plan")
    planned.add_argument("table")
    planned.add_argument("workflow")
    planned.add_argument("out")
    running = commands.add_parser("run")
    running.add_argument("plan")
    running.add_argument("suite")
    running.add_argument("directory")
    running.add_argument("--count", type=int, default=1)
    running.add_argument("--only", default="")
    running.add_argument("--shuffle", action="store_true")
    arguments = parser.parse_args()
    if arguments.command == "plan":
        plan(arguments.table, arguments.workflow, arguments.out)
    else:
        suite(arguments)


main()
