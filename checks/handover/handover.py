#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

# handover.py run NEWER COMMIT OLDER COMMIT OUT: starts and stops two builds of ranet3 in turn on this Mac, as root, and compares
# what stands. Each build has to be of the commit named behind it.
# handover.py selftest: holds the readers and the comparison over samples, on any system and without root
#
# Each case starts NEWER, has it save direct egress as its exit, stops it, starts OLDER, ends it, and starts and stops NEWER
# again. The second state of NEWER has to equal its first one, what it leaves behind its second stop what it left behind its
# first, and the saved choice has to hold the same bytes behind OLDER as ahead of it. Every difference is named by the kind of
# record it stands in. Each build stays up past a further pass of its reconciler and of its filter, which find and mend a leftover.
#   restarted  OLDER does not run, so NEWER takes over from itself
#   stopped    OLDER ends on SIGTERM
#   killed     OLDER ends on SIGKILL, which has to leave its rejects, its anchor and its reference on pf, or the case shows nothing
#   written    as stopped, with the cap.exit block in OLDER's config too. OLDER has to say here that its kernel runs an exit mode,
#              and in no other case
#   planted    as stopped, with a reject, an address and a pf rule nobody owns put in ahead of NEWER's second start. This case has
#              to name all three and nothing else
# A record holds the routes, the rejects on lo0, what pf holds, the addresses, the names in the node's directory with the bytes of
# its saved choice, the warnings a daemon has logged by then, and of a running one what its status says. It leaves out what changes
# by itself: ages, counters, neighbors, scopes. OUT keeps each record, each log and the text of every program the records were read
# from.
#
# The node is made up. Its addresses are from the documentation ranges, its keys are made here, and it dials nobody. NEWER's
# config writes a cap.exit block that names the uplink as its fallback and nothing else. OLDER's leaves the block out, since the
# block alone has that build take the exit its mesh selects. No mesh gives this node a default route, so this Mac's own traffic
# keeps its way in every case, and written shows the mode and no traffic that follows it.
#
# Exits 0 where every case ends as it has to, 1 on a difference, and 2 where a case shows nothing or the script itself fails.
import contextlib
import ipaddress
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import traceback
from pathlib import Path

TUN = "utun77"
ANCHOR = "com.apple/ranet3"
PORT = 13000
ADDRESSES = ("203.0.113.10/32", "3fff:a::10/128")
OVERLAY = ("203.0.113.0/24", "3fff:a::/36")
CASES = ("restarted", "stopped", "killed", "written", "planted")
# the seconds a start has, a stop, as many as launchd gives one, the Mac to come to rest, a program to end, and the whole run, which
# has to end ahead of its step in handover.yaml
STARTED, STOPPED, SETTLED, CALLED, RUN = 90, 30, 60, 30, 20 * 60
# how long a build stays up once it is ready, past the filter's pass every 5 s and the reconciler's every 30 s
HELD = 35

PLANTED = {"reject": "198.51.100.0/24", "address": "192.0.2.77", "rule": "com.apple/planted"}
# the refusing routes of the overlay, the only rejects a node without a kill switch puts in
REFUSED = tuple(f"rejects: new: {'inet6' if ':' in prefix else 'inet'} {prefix} " for prefix in OVERLAY)
# what the first start has to put in place, and what a kill has to leave of it
STANDS = (
    *REFUSED,
    f"pf: new: {ANCHOR} rules: ",
    *(f"pf: new: {ANCHOR} table overlay holds {prefix}" for prefix in OVERLAY),
    " references of ",
    "status: new: kernel.enabled = true",
    "status: new: antispoof.ready = true",
    f"addresses: new: {TUN} inet 203.0.113.10 ",
    f"addresses: new: {TUN} inet6 3fff:a::10 ",
    'status: new: exit.requested.kind = "none"',
    'status: new: exit.applied.kind = "none"',
    'status: new: exit.by = "choice"',
    'status: new: exit.switch = "deleted"',
    "status: new: exit.verified = true",
    'status: new: exit.traffic = "uplink"',
    "state: new: exit holds ",
)
LEFT = (*STANDS[:6], "state: new: pf.json records 1 references")
# how an entry of a status begins that tells of a fault or of a step still due, none of which the first start may have
FAULTS = ("kernel.err", "kernel.switch_waiting", "antispoof.err", "antispoof.unready", "exit.fault", "exit.pending", "exit.held", "exit.record")


class Run:
    """what every call and every wait of one run shares"""

    deadline = float("inf")
    # the open file that keeps what each program printed
    raw = None


class Nothing(Exception):
    """a case that shows nothing, for the reason it holds"""


def call(*args, text=None, check=True):
    said = " ".join(map(str, args))
    try:
        done = subprocess.run(args, input=text, capture_output=True, text=True, timeout=CALLED)
    except subprocess.TimeoutExpired:
        if Run.raw:
            print(f"== {time.monotonic():.1f} {said}: no end within {CALLED} s", file=Run.raw, flush=True)
        raise RuntimeError(f"{said}: no end within {CALLED} s") from None
    if Run.raw:
        print(f"== {time.monotonic():.1f} {said}: exit {done.returncode}\n{done.stdout}{done.stderr}", file=Run.raw, flush=True)
    if check and done.returncode:
        raise RuntimeError(f"{said}: exit {done.returncode}: {done.stderr.strip()}")
    return done.stdout


def in_time():
    if time.monotonic() > Run.deadline:
        raise Nothing(f"the run passed its own limit of {RUN} s")


# readers, each over the text a program prints


def whole(destination):
    """a destination as netstat shortens it, written out: 128.0/1, 64/2, 10, 169.254, 192.0.2.1, 8000::/1 or default"""
    address, _, length = destination.partition("/")
    address = address.partition("%")[0]
    if ":" in address or not re.fullmatch(r"[0-9.]+", address):
        return destination
    octets = address.split(".")
    return f"{'.'.join(octets + ['0'] * (4 - len(octets)))}/{length or len(octets) * 8}"


def any_link_local(address):
    """address, or where it is the tun's link-local one, which the kernel draws anew for each tun, what every tun has"""
    return re.sub(rf"fe80::[0-9a-f:]*[0-9a-f]%{TUN}\b", f"fe80::%{TUN}", address)


def read_routes(text):
    """the routes and the rejects on lo0 of netstat -rn, without what the kernel clones for neighbors and connections"""
    routes, rejects = set(), set()
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 4 or fields[0] == "Destination" or not re.fullmatch(r"[A-Za-z0-9]+", fields[2]):
            continue
        destination, gateway, flags, link = fields[:4]
        if "W" in flags or "L" in flags:
            continue
        # i says that the route holds a reference on its interface, which comes and goes
        flags, gateway = flags.replace("i", ""), re.sub(r"^link#[0-9]+$", "its link", any_link_local(gateway))
        if link == "lo0" and "R" in flags and "G" in flags:
            rejects.add(f"{whole(destination)} {flags}")
        else:
            routes.add(f"{whole(any_link_local(destination))} via {gateway} on {link} {flags}")
    return routes, rejects


def read_addresses(text):
    """the interfaces of ifconfig with their flags, mtu and addresses"""
    found, link = set(), ""
    for line in text.splitlines():
        if header := re.match(r"(\S+): flags=\S+<(\S*)>.*? mtu (\d+)", line):
            link = header[1]
            found.add(f"{link} mtu {header[3]} <{header[2]}>")
        elif re.match(r"\s+inet6? ", line):
            found.add(f"{link} {any_link_local(re.sub(r' scopeid 0x[0-9a-f]+', '', ' '.join(line.split())))}")
    return found


def read_references(text):
    """the names of the processes that keep pf enabled, one for each reference"""
    return sorted(re.sub(r"\s+\d+\s+\d+ days \S+$", "", line).split(None, 1)[1] for line in text.splitlines() if re.search(r"\d+ days \S+$", line))


def read_warnings(text):
    """the warnings and errors of a daemon's log, by their message alone"""
    return {f"{level} {message}" for level, message in re.findall(r'level=(WARN|ERROR)\S* msg=("(?:[^"\\]|\\.)*"|\S+)', text)}


def entries(name, value):
    """value as an entry for each scalar and each member of a list in it, so a list that grew differs by what it gained alone. An
    object with nothing in it is an entry too."""
    if value is None:
        return set()
    if isinstance(value, dict) and value:
        return {entry for key, inner in value.items() for entry in entries(f"{name}.{key}", inner)}
    if isinstance(value, list):
        return {f"{name} holds {json.dumps(inner, sort_keys=True)}" for inner in value}
    return {f"{name} = {json.dumps(value)}"}


def read_status(status):
    """what a running daemon says of its reconciler, its exit and its filter, without counters and the times of its passes"""
    kernel, border = status["kernel"], status.get("antispoof") or {}
    said = {f"kernel.{key}": kernel.get(key) for key in ("enabled", "disabled", "starting", "installed", "skipped", "held", "owed", "hold_pieces", "cover", "taken", "exit", "exit_path", "switch_waiting", "err")}
    said |= {f"antispoof.{key}": border.get(key) for key in ("where", "inside", "overlay", "carved", "ready", "unready", "installed", "err")}
    # an older build says nothing of an exit beside its kernel
    said["tun"], said["mtu"], said["exit"] = status["tun"], status["mtu"], status.get("exit")
    return {entry for key, value in said.items() for entry in entries(key, value)}


def exit_mode(said):
    """what read_status gave of the exit mode a kernel runs, nothing where it runs none"""
    return sorted(entry for entry in said if entry.startswith("kernel.exit"))


def read_passes(status):
    """when the reconciler and the filter last ran a pass"""
    return [(status.get(part) or {}).get("pass_at") for part in ("kernel", "antispoof")]


def moved(before, now):
    return all(at and at != was for was, at in zip(before, now))


def differences(first, second):
    """each entry one of two records holds and the other does not, by the kind it stands in"""
    out = []
    for kind in sorted(first.keys() | second.keys()):
        before, after = set(first.get(kind, ())), set(second.get(kind, ()))
        out += [f"{kind}: gone: {entry}" for entry in sorted(before - after)] + [f"{kind}: new: {entry}" for entry in sorted(after - before)]
    return out


def unnamed(found):
    """the planted leftovers no difference names, and the differences that name none of them"""
    return [name for name, mark in PLANTED.items() if not any(mark in line for line in found)], [line for line in found if not any(mark in line for mark in PLANTED.values())]


def lacking(marks, found):
    """the marks no difference carries"""
    return [mark for mark in marks if not any(mark in line for line in found)]


def judge(name, found, nothing):
    """the verdict of a case that found differences, or ended early and says why in nothing, or both"""
    if nothing and (name == "planted" or not found):
        return f"shows nothing: {nothing}"
    if name == "planted":
        missed, others = unnamed(found)
        return "green, red as it has to be" if not missed and not others else f"red, planted and not named: {missed}, named and not planted: {others}"
    if found:
        return f"red, {len(found)} differences" + (f", and ended early: {nothing}" if nothing else "")
    return "green"


# this Mac


def read_pf():
    # pfctl answers for an anchor that is not there as for an empty one, so a call that fails for the filter's own is no answer. What
    # it cannot say of another program's anchor stands in the raw text alone.
    held = {" ".join(call("/sbin/pfctl", "-s", "info").split()[:2])}
    names = read_references(call("/sbin/pfctl", "-s", "References"))
    held |= {f"{names.count(name)} references of {name}" for name in names}
    anchors = {line.strip() for line in call("/sbin/pfctl", "-s", "Anchors", "-v", check=False).splitlines() if line.strip()}
    for anchor in sorted({"", ANCHOR, PLANTED["rule"]} | anchors):
        at, own = ["-a", anchor] if anchor else [], anchor in (ANCHOR, PLANTED["rule"])
        for what in ("rules", "nat"):
            held |= {f"{anchor or 'main'} {what}: {' '.join(line.split())}" for line in call("/sbin/pfctl", *at, "-s", what, check=own).splitlines() if line.strip()}
        for table in call("/sbin/pfctl", *at, "-s", "Tables", check=own).split():
            members = call("/sbin/pfctl", *at, "-t", table, "-T", "show", check=own).split()
            held |= {f"{anchor or 'main'} table {table}"} | {f"{anchor or 'main'} table {table} holds {member}" for member in members}
    return held


def saved_choice(root):
    """the bytes of the exit choice a node has saved, none where it has saved none"""
    path = root / "state" / "exit"
    return path.read_bytes() if path.exists() else b""


def read_state(root):
    """the names under a node's directory, its control socket's among them, its saved choice, and how many references its state records"""
    names = {str(path.relative_to(root)) for path in root.rglob("*")}
    if choice := saved_choice(root):
        names.add(f"exit holds {choice!r}")
    record = root / "state" / "pf.json"
    if record.exists():
        names.add(f"pf.json records {len(json.loads(record.read_text() or '{}').get('held') or [])} references")
    return names


def read_table():
    """the routes and the rejects of both families"""
    routes, rejects = set(), set()
    for family in ("inet", "inet6"):
        some, refused = read_routes(call("/usr/sbin/netstat", "-rn", "-f", family))
        routes |= {f"{family} {route}" for route in some}
        rejects |= {f"{family} {reject}" for reject in refused}
    return routes, rejects


def read_mac(root):
    routes, rejects = read_table()
    return {"routes": routes, "rejects": rejects, "pf": read_pf(), "addresses": read_addresses(call("/sbin/ifconfig", "-a")), "state": read_state(root)}


def settled(read, what):
    """what read answers once two answers in a row are the same"""
    until, last = time.monotonic() + SETTLED, None
    while True:
        try:
            now = read()
            moving = differences(last, now) if last is not None else ["one read alone"]
        except (RuntimeError, ValueError, OSError) as failure:
            now, moving = None, [f"a read that failed: {failure}"]
        if not moving:
            return now
        in_time()
        if time.monotonic() >= until:
            raise Nothing(f"{what} did not come to rest within {SETTLED} s, at last by {'; '.join(moving)}")
        last = now
        time.sleep(3)


class Node:
    """a made-up node of one address in each family, with its keys, its signed document and its state"""

    def __init__(self, root, binary):
        self.root, self.state, self.control, self.daemon = root, root / "state", root / "c.sock", None
        root.mkdir(mode=0o700)
        (root / "backup").mkdir()

        def ranet3(*args):
            done = subprocess.run([binary, *args], cwd=root, env={**os.environ, "HOME": str(root), "XDG_STATE_HOME": str(root / "admin")}, capture_output=True, text=True, timeout=CALLED)
            if done.returncode:
                raise RuntimeError(f"ranet3 {' '.join(args)}: exit {done.returncode}: {done.stderr.strip()}")
            return done.stdout.strip()

        public = {name: ranet3("key", "generate", "--type", "ed25519", "--out", f"{name}.pem") for name in ("authority", "laptop", "gateway")}
        nodes = [{"endpoints": [{"address": address, "family": "ip4", "id": "0", "port": PORT}], "key": public[name], "name": f"example/{name}"} for name, address in (("gateway", "192.0.2.1"), ("laptop", "192.0.2.2"))]
        (root / "document.json").write_text(json.dumps({"nodes": nodes}, separators=(",", ":"), sort_keys=True))
        ranet3("trust", "init", "document.json", "--mesh", "example", "--key", "authority.pem", "--backup", "backup", "--out", "trust.cose")
        config = f"""node = "example/laptop"
overlay = {json.dumps(OVERLAY)}

[auth]
keys = ["{root}/laptop.pem"]
trust = "{root}/trust.cose"
authority = ["{public["authority"]}"]

[link]
port = {PORT}
tun = "{TUN}"
listen = true
endpoints = [{{ serial = "0", family = "ip4" }}]

[cap.table]
addresses = {json.dumps(ADDRESSES)}
"""
        (root / "plain.toml").write_text(config)
        (root / "exit.toml").write_text(config + '\n[cap.exit]\nfallback = "uplink"\n')

    def start(self, binary, config, log, choose=False):
        """the record of the daemon, which self.daemon is from here on, and the seconds it took to say that its reconciler, its exit and
        its filter are in place. With choose it saves direct egress then. It stays up for HELD before the record, and past a further
        pass of both."""
        begun = time.monotonic()
        with open(log, "wb") as out:
            self.daemon = subprocess.Popen(
                [binary, "daemon", "--config", self.root / config, "--state-dir", self.state, "--control", self.control, "--log-level", "info"],
                stdin=subprocess.DEVNULL,
                stdout=out,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )

        def wait(done, otherwise):
            until, status = time.monotonic() + STARTED, {}
            while not done(status):
                self.lives(log)
                in_time()
                if time.monotonic() > until:
                    raise Refused(f"{log.stem} {otherwise} within {STARTED} s, its status said {json.dumps(status)[:2000]}")
                time.sleep(1)
                status = self.ask(binary)
            return status

        passes = read_passes(wait(ready, "was not ready"))
        up = time.monotonic()
        if choose:
            self.clear_exit(binary)
            passes = read_passes(wait(ready, "was not ready with its choice"))
        since = time.monotonic()
        wait(lambda now: time.monotonic() >= since + HELD and moved(passes, read_passes(now)), "ran no further pass of both its reconciler and its filter")
        record = settled(lambda: read_mac(self.root) | {"status": read_status(self.ask(binary)), "warnings": read_warnings(log.read_text(errors="replace"))}, "the running daemon")
        self.lives(log)
        return record, up - begun

    def clear_exit(self, binary):
        """has the running daemon take direct egress, which it has to call applied and saved"""
        said = call(binary, "exit", "clear", "--json", "--control", str(self.control), check=False)
        with contextlib.suppress(json.JSONDecodeError):
            if json.loads(said).get("exit") == {"state": "applied", "record": "saved"}:
                return
        raise Nothing(f"the newer build did not save direct egress, exit clear answered {said.strip()!r}")

    def lives(self, log):
        if self.daemon.poll() is not None:
            raise Refused(f"{log.stem} ended by itself with {self.daemon.returncode}")

    def ask(self, binary):
        try:
            return json.loads(call(binary, "status", "--json", "--control", str(self.control), check=False))
        except (RuntimeError, json.JSONDecodeError):
            return {"kernel": {}, "tun": "", "mtu": 0}


class Refused(Exception):
    """a start that did not come up, which a case tells as a difference"""


def ready(status):
    kernel, border = status.get("kernel") or {}, status.get("antispoof") or {}
    # a build that says nothing of an exit beside its kernel has none to wait for
    in_place = (status.get("exit") or {"verified": True}).get("verified") is True
    return bool(kernel.get("pass_at")) and not kernel.get("starting") and not kernel.get("err") and border.get("ready") is True and in_place


def end(daemon, by):
    if daemon.poll() is None:
        daemon.send_signal(by)
    try:
        return daemon.wait(STOPPED)
    except subprocess.TimeoutExpired:
        daemon.kill()
        daemon.wait()
        return f"no end within {STOPPED} s"


def plant():
    call("/sbin/route", "-n", "add", "-net", PLANTED["reject"], "127.0.0.1", "-reject")
    call("/sbin/ifconfig", "lo0", "alias", f"{PLANTED['address']}/32")
    call("/sbin/pfctl", "-a", PLANTED["rule"], "-f", "-", text="block drop in quick on lo0 inet from 198.51.100.7 to any\n")


def clear(before, state, records):
    """takes off this Mac what a case left on it, so the next one starts as the first did and the results can be uploaded. Each step
    fails for itself, so a program that hangs keeps none of the others back."""

    def drop(*args):
        with contextlib.suppress(RuntimeError, OSError):
            call(*args, check=False)

    # the rejects go first, since a kill switch's would keep the results on this Mac, and those the records saw where the table cannot be read
    rejects = set().union(*(record["rejects"] for record in records.values()))
    with contextlib.suppress(RuntimeError, OSError):
        rejects |= read_table()[1]
    for entry in sorted(rejects - before["rejects"]):
        family, destination = entry.split()[:2]
        drop("/sbin/route", "-n", "delete", f"-{family}", "-net", destination)
    drop("/sbin/ifconfig", "lo0", "-alias", PLANTED["address"])
    for anchor in (PLANTED["rule"], ANCHOR):
        drop("/sbin/pfctl", "-a", anchor, "-F", "all")
    # there is no record ahead of the first pass, and one that was cut short names no reference
    with contextlib.suppress(OSError, ValueError):
        for held in json.loads((state / "pf.json").read_text() or "{}").get("held") or []:
            drop("/sbin/pfctl", "-X", str(held["token"]))


def play(name, newer, older, root, out, found, told):
    """plays the case name, and adds the differences it finds to found and the lines it tells beside them to told"""
    node = Node(root, newer)
    before = settled(lambda: read_mac(root), "this Mac ahead of the case")
    records = {"0-before": before}

    def turn(step, binary, config, by, choose=False):
        log = out / f"{step}.log"
        running, took = node.start(binary, config, log, choose)
        records[f"{step}-running"] = running
        asked = time.monotonic()
        code = end(node.daemon, by)
        told.append(f"{step}: ready after {took:.0f} s, ended with {code} after {time.monotonic() - asked:.0f} s")
        if by == signal.SIGTERM and code != 0:
            found.append(f"end: {step} answered SIGTERM with {code}")
        records[f"{step}-ended"] = left = settled(lambda: read_mac(root), "this Mac behind the end") | {"warnings": read_warnings(log.read_text(errors="replace"))}
        return running, left, code

    try:
        first, first_left, _ = turn("1-newer", newer, "exit.toml", signal.SIGTERM, choose=True)
        put = differences(before, first)
        missing = lacking(STANDS, put)
        beside = [line for line in put if line.startswith("rejects: new: ") and not any(mark in line for mark in REFUSED)] + exit_mode(first["status"])
        beside += sorted(entry for entry in first["status"] if entry.startswith(FAULTS))
        if missing or beside or "Status: Enabled" not in first["pf"]:
            raise Nothing(f"the first start did not put in place what the case compares, none of {missing}, and beside it {beside}")
        told.append(f"the newer build said {'; '.join(sorted(entry for entry in first['status'] if entry.startswith('exit.')))}")
        saved = saved_choice(root)
        if f"exit holds {saved!r}" not in first["state"]:
            raise Nothing(f"the newer build's first stop left {saved!r} of the choice it had saved")
        left = differences(before, first_left)
        told += [f"the newer build left {line}" for line in left]
        if kept := [line for line in left if not line.startswith(("state: ", "warnings: "))]:
            raise Nothing(f"the newer build's first stop left this Mac changed, so nothing behind it starts on a clean one: {'; '.join(kept)}")
        if name != "restarted":
            old, old_left, code = turn("2-older", older, "exit.toml" if name == "written" else "plain.toml", signal.SIGKILL if name == "killed" else signal.SIGTERM)
            told += [f"beside the newer build the older one ran with {line}" for line in differences(first, old)]
            left = differences(first_left, old_left)
            told += [f"the older build left {line}" for line in left]
            # a status that could not be read says nothing of a mode either
            if "kernel.enabled = true" not in old["status"]:
                raise Nothing("the older build's status said nothing of its reconciler")
            mode = exit_mode(old["status"])
            told.append(f"the older build {'with' if name == 'written' else 'without'} the block said of an exit mode: {'; '.join(mode) or 'nothing'}")
            if bool(mode) != (name == "written"):
                found.append(f"exit mode: the older build said {mode}")
            if (behind := saved_choice(root)) != saved:
                found.append(f"saved choice: {saved!r} ahead of the older build and {behind!r} behind it")
            else:
                told.append(f"the saved choice is the same {len(saved)} bytes behind the older build, {saved!r}")
            if name == "killed":
                if code != -signal.SIGKILL:
                    raise Nothing(f"the older build ended with {code}, not by the kill")
                if missing := lacking(LEFT, left):
                    raise Nothing(f"the kill left none of {missing}, so less stood in the way of the start behind it than a kill leaves")
        if name == "planted":
            plant()
        try:
            second, second_left, _ = turn("3-newer", newer, "exit.toml", signal.SIGTERM)
        except Refused as refused:
            found.append(f"start: the second start of the newer build failed: {refused}")
        else:
            found += [f"running: {line}" for line in differences(first, second)] + [f"behind the stop: {line}" for line in differences(first_left, second_left)]
        # whole, since a record holds a warning by its message alone
        told += [f"3-newer said {line}" for line in (out / "3-newer.log").read_text(errors="replace").splitlines() if re.search(r"level=(WARN|ERROR)", line)]
    except Refused as refused:
        raise Nothing(f"a start ahead of the one the case judges failed: {refused}") from refused
    finally:
        if node.daemon and node.daemon.poll() is None:
            end(node.daemon, signal.SIGKILL)
        (out / "records.json").write_text(json.dumps(records, indent=1, default=sorted))
        clear(before, node.state, records)
    # the node's directory goes with the case
    remains = [line for line in differences(before, settled(lambda: read_mac(root), "this Mac behind the case")) if not line.startswith("state: ")]
    told += [f"the case left this Mac changed: {line}" for line in remains]
    # it matters to the case behind this one alone, which does not run once this one found a difference
    if remains and not found:
        raise Nothing(f"the case left this Mac changed: {'; '.join(remains)}")


def run(newer, newer_commit, older, older_commit, out):
    if sys.platform != "darwin" or os.geteuid() != 0:
        print("shows nothing: this runs on macOS as root")
        return 2
    Run.deadline = time.monotonic() + RUN
    out.mkdir(parents=True)
    print(f"macOS {call('/usr/bin/sw_vers', '-productVersion').strip()}")
    for name, binary, commit in (("newer", newer, newer_commit), ("older", older, older_commit)):
        version = call(binary, "version").strip()
        print(f"{name} {version}")
        # a version ends in the first digits of the commit it was built from
        if commit[:7] not in version.partition("+")[2]:
            print(f"shows nothing: the {name} build is not of {commit}")
            return 2
    verdicts = {}
    # root's own home, since a control socket goes under directories root alone may write
    base = Path(tempfile.mkdtemp(dir="/private/var/root"))
    try:
        for name in CASES:
            print(f"== {name}", flush=True)
            directory = out / name
            directory.mkdir()
            found, told, nothing = [], [], ""
            with open(directory / "raw.txt", "w") as Run.raw:
                try:
                    play(name, newer, older, base / name, directory, found, told)
                except Nothing as reason:
                    nothing = str(reason)
                except Exception as failure:
                    traceback.print_exc()
                    nothing = f"the script failed: {failure!r}"
            Run.raw = None
            for line in told:
                print(f"   {line}")
            for line in found:
                print(f"   DIFFERENCE {line}")
            verdicts[name] = judge(name, found, nothing)
            print(f"   {verdicts[name]}", flush=True)
            if not verdicts[name].startswith("green"):
                # a Mac that a case may have changed says nothing of the next one
                break
    finally:
        shutil.rmtree(base, ignore_errors=True)
    for name in CASES:
        print(f"{name}: {verdicts.get(name, 'did not run')}")
    if any(verdict.startswith("red") for verdict in verdicts.values()):
        return 1
    return 0 if len(verdicts) == len(CASES) and all(verdict.startswith("green") for verdict in verdicts.values()) else 2


def selftest():
    for short, written in (("128.0/1", "128.0.0.0/1"), ("64/2", "64.0.0.0/2"), ("1", "1.0.0.0/8"), ("169.254", "169.254.0.0/16"), ("192.0.2.1", "192.0.2.1/32"), ("203.0.113.10/32", "203.0.113.10/32"), ("8000::/1", "8000::/1"), ("default", "default")):
        assert whole(short) == written, f"{short} reads as {whole(short)}, not {written}"
        assert written == "default" or ipaddress.ip_network(written)
    routes, rejects = read_routes(
        """Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            192.0.2.254        UGScg                 en0
1                  127.0.0.1          UGRSc                 lo0
128.0/1            127.0.0.1          UGRSc                 lo0
192.0.2            link#4             UCS                   en0      !
192.0.2.254        2:0:0:0:0:1        UHLWIir               en0   1178
203.0.113.10       203.0.113.10       UHi                utun77

Internet6:
Destination                             Gateway                         Flags               Netif Expire
8000::/1                                ::1                             UGRSc                 lo0
fe80::12:34%utun77                      link#23                         UHLI                  lo0
ff02::%utun77/32                        fe80::12:34%utun77              UmCI               utun77
"""
    )
    assert rejects == {"1.0.0.0/8 UGRSc", "128.0.0.0/1 UGRSc", "8000::/1 UGRSc"}, rejects
    assert routes == {
        "default via 192.0.2.254 on en0 UGScg",
        "192.0.2.0/24 via its link on en0 UCS",
        "203.0.113.10/32 via 203.0.113.10 on utun77 UH",
        "ff02::%utun77/32 via fe80::%utun77 on utun77 UmCI",
    }, routes
    sample = """lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
	options=1203<RXCSUM,TXCSUM,TXSTATUS,SW_TIMESTAMP>
	inet 127.0.0.1 netmask 0xff000000
utun77: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1400
	inet 203.0.113.10 --> 203.0.113.10 netmask 0xffffffff
	inet6 fe80::1234:5678:9abc:def0%utun77 prefixlen 64 scopeid 0x17
"""
    again = sample.replace("1234:5678", "8765:4321").replace("0x17", "0x19")
    assert read_addresses(sample) == read_addresses(again) and len(read_addresses(sample)) == 5, read_addresses(sample)
    assert read_references("TOKENS:\nPID      Process Name                 TOKEN                    TIMESTAMP\n77       ranet3                       9223372036854775809      0 days 00:00:01\n") == ["ranet3"]
    assert read_references("No pf starter references held\n") == []
    log = 'time=x level=INFO msg="up"\ntime=x level=WARN msg="a \\"b\\" c" err=d\ntime=x level=ERROR msg=short\n'
    assert read_warnings(log) == {'WARN "a \\"b\\" c"', "ERROR short"}, read_warnings(log)
    # a list that grew differs by the member it gained and not by the whole of it
    status = {"kernel": {"enabled": True, "exit": {"fallback": {"state": "holding"}}}, "antispoof": {"overlay": ["203.0.113.0/24"]}, "tun": TUN, "mtu": 1400}
    alone = read_status(status)
    status["kernel"]["exit"]["fallback"]["public"] = ["192.0.2.77/32"]
    assert differences({"status": alone}, {"status": read_status(status)}) == ['status: new: kernel.exit.fallback.public holds "192.0.2.77/32"'], alone
    assert 'antispoof.overlay holds "203.0.113.0/24"' in alone and len(alone) == 5, alone
    # a mode with nothing to tell of is an empty object, and still a mode
    assert exit_mode(alone) == ['kernel.exit.fallback.state = "holding"'], alone
    status["kernel"], status["exit"] = {"exit": {}, "exit_path": {"state": "up"}}, {"requested": {"kind": "none"}, "verified": True}
    assert exit_mode(read_status(status)) == ["kernel.exit = {}", 'kernel.exit_path.state = "up"'], read_status(status)
    assert {'exit.requested.kind = "none"', "exit.verified = true"} <= read_status(status), read_status(status)
    status["kernel"] = {"enabled": True}
    assert exit_mode(read_status(status)) == [], read_status(status)
    first = {"rejects": {"a"}, "pf": {"b"}, "addresses": set()}
    assert differences(first, {"rejects": {"a"}, "pf": {"b"}, "addresses": set()}) == []
    assert differences(first, {"rejects": {"a", "c"}, "pf": set(), "addresses": set()}) == ["pf: gone: b", "rejects: new: c"]
    planted = ["running: rejects: new: inet 198.51.100.0/24 UGRSc", "running: addresses: new: lo0 inet 192.0.2.77 netmask 0xffffffff", "running: pf: new: com.apple/planted rules: block"]
    assert unnamed(planted) == ([], [])
    assert unnamed(planted[1:]) == (["reject"], [])
    assert unnamed([*planted, "running: routes: gone: x"]) == ([], ["running: routes: gone: x"])
    up = {"kernel": {"pass_at": "x"}, "antispoof": {"ready": True}}
    assert ready(up) and not ready({}) and not ready(up | {"antispoof": {}}) and not ready(up | {"kernel": up["kernel"] | {"err": "x"}})
    assert ready(up | {"exit": {"verified": True}}) and not ready(up | {"exit": {"verified": False}}) and not ready(up | {"exit": {"by": "choice"}})
    assert moved(["a", "b"], ["c", "d"]) and not moved(["a", "b"], ["c", "b"]) and not moved([None, None], read_passes({})), "passes"
    assert lacking(("a: new: ", "x"), ["a: new: b", "c: gone: d"]) == ["x"]
    assert judge("killed", [], "") == "green" and judge("planted", planted, "") == "green, red as it has to be"
    assert judge("killed", [], "x") == "shows nothing: x" and judge("planted", planted, "x") == "shows nothing: x"
    assert judge("stopped", ["a"], "x") == "red, 1 differences, and ended early: x" and judge("planted", planted[1:], "").startswith("red")
    print("the readers and the comparison hold")


def main():
    arguments = sys.argv[1:]
    if arguments == ["selftest"]:
        selftest()
    elif len(arguments) == 6 and arguments[0] == "run":
        try:
            code = run(*arguments[1:5], Path(arguments[5]))
        except Exception:
            traceback.print_exc()
            code = 2
        sys.exit(code)
    else:
        sys.exit("handover.py run NEWER COMMIT OLDER COMMIT OUT, or handover.py selftest")


if __name__ == "__main__":
    main()
