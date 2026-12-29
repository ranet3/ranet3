#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

# handover.py run NEWER OLDER OUT: starts and stops two builds of ranet3 in turn on this Mac, as root, and compares what stands
# handover.py selftest: holds the readers and the comparison over samples, on any system and without root
#
# Each case starts NEWER, stops it, starts OLDER, ends it, and starts and stops NEWER again. The second state of NEWER has to
# equal its first one, and what it leaves behind its second stop what it left behind its first. Every difference is named by the
# kind of record it stands in.
#   stopped  OLDER ends on SIGTERM
#   killed   OLDER ends on SIGKILL, which has to leave something, or the case shows nothing
#   planted  as stopped, with a reject, an address and a pf rule nobody owns put in ahead of NEWER's second start. This case has
#            to name all three and nothing else
# A record holds the routes, the rejects on lo0, what pf holds, the addresses, the names in the state directory, and of a
# running daemon what its status says and its warnings. It leaves out what changes by itself: ages, counters, neighbors, scopes.
#
# The node is made up. Its addresses are from the documentation ranges, its keys are made here, and it dials nobody. Its
# fallback is none, so while it runs this Mac's own traffic beyond its connected networks is refused.
#
# Exits 0 where every case ends as it has to, 1 on a difference, and 2 where a case shows nothing or the script itself fails.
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
# the zero-free cover's keys, 8 of IPv4 and 10 of IPv6
REJECTS = 18
STARTED, STOPPED, SETTLED = 90, 60, 60

PLANTED = {"reject": "198.51.100.0/24", "address": "192.0.2.77", "rule": "com.apple/planted"}


class Nothing(Exception):
    """a case that shows nothing, for the reason it holds"""


def call(*args, text=None, check=True):
    done = subprocess.run(args, input=text, capture_output=True, text=True)
    if check and done.returncode:
        raise RuntimeError(f"{' '.join(args)}: exit {done.returncode}: {done.stderr.strip()}")
    return done.stdout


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
    """value as an entry for each scalar and each member of a list in it, so a list that grew differs by what it gained alone"""
    if value is None:
        return set()
    if isinstance(value, dict):
        return {entry for key, inner in value.items() for entry in entries(f"{name}.{key}", inner)}
    if isinstance(value, list):
        return {f"{name} holds {json.dumps(inner, sort_keys=True)}" for inner in value}
    return {f"{name} = {json.dumps(value)}"}


def read_status(status):
    """what a running daemon says of its reconciler, its kill switch and its filter, without times and counters"""
    kernel, border = status["kernel"], status.get("antispoof") or {}
    said = {f"kernel.{key}": kernel.get(key) for key in ("enabled", "disabled", "starting", "installed", "skipped", "held", "owed", "hold_pieces", "cover", "taken", "exit", "err")}
    said |= {f"antispoof.{key}": border.get(key) for key in ("where", "inside", "overlay", "carved", "ready", "unready", "installed", "err")}
    said["tun"], said["mtu"] = status["tun"], status["mtu"]
    return {entry for key, value in said.items() for entry in entries(key, value)}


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


# this Mac


def read_pf():
    held = {" ".join(call("/sbin/pfctl", "-s", "info").split()[:2])}
    names = read_references(call("/sbin/pfctl", "-s", "References", check=False))
    held |= {f"{names.count(name)} references of {name}" for name in names}
    anchors = {line.strip() for line in call("/sbin/pfctl", "-s", "Anchors", "-v", check=False).splitlines() if line.strip()}
    for anchor in sorted({"", ANCHOR, PLANTED["rule"]} | anchors):
        at = ["-a", anchor] if anchor else []
        for what in ("rules", "nat"):
            held |= {f"{anchor or 'main'} {what}: {' '.join(line.split())}" for line in call("/sbin/pfctl", *at, "-s", what, check=False).splitlines() if line.strip()}
        for table in call("/sbin/pfctl", *at, "-s", "Tables", check=False).split():
            members = call("/sbin/pfctl", *at, "-t", table, "-T", "show", check=False).split()
            held |= {f"{anchor or 'main'} table {table}"} | {f"{anchor or 'main'} table {table} holds {member}" for member in members}
    return held


def read_state(directory):
    if not directory.exists():
        return set()
    names = {str(path.relative_to(directory)) for path in directory.rglob("*")}
    record = directory / "pf.json"
    if record.exists():
        names.add(f"pf.json records {len(json.loads(record.read_text() or '{}').get('held') or [])} references")
    return names


def read_mac(state):
    routes, rejects = set(), set()
    for family in ("inet", "inet6"):
        some, refused = read_routes(call("/usr/sbin/netstat", "-rn", "-f", family))
        routes |= {f"{family} {route}" for route in some}
        rejects |= {f"{family} {reject}" for reject in refused}
    return {"routes": routes, "rejects": rejects, "pf": read_pf(), "addresses": read_addresses(call("/sbin/ifconfig", "-a")), "state": read_state(state)}


def settled(read, what):
    """what read answers once two answers in a row are the same"""
    last, until, moving = read(), time.monotonic() + SETTLED, []
    while time.monotonic() < until:
        time.sleep(3)
        now = read()
        moving = differences(last, now)
        if not moving:
            return now
        last = now
    raise Nothing(f"{what} did not come to rest within {SETTLED} s, at last by {'; '.join(moving)}")


class Node:
    """a made-up node of one address in each family, with its keys, its signed document and its state"""

    def __init__(self, root, binary):
        self.root, self.state, self.control = root, root / "state", root / "c.sock"
        root.mkdir(mode=0o700)
        (root / "backup").mkdir()

        def ranet3(*args):
            done = subprocess.run([binary, *args], cwd=root, env={**os.environ, "HOME": str(root), "XDG_STATE_HOME": str(root / "admin")}, capture_output=True, text=True)
            if done.returncode:
                raise RuntimeError(f"ranet3 {' '.join(args)}: exit {done.returncode}: {done.stderr.strip()}")
            return done.stdout.strip()

        public = {name: ranet3("key", "generate", "--type", "ed25519", "--out", f"{name}.pem") for name in ("authority", "laptop", "gateway")}
        nodes = [{"endpoints": [{"address": address, "family": "ip4", "id": "0", "port": PORT}], "key": public[name], "name": f"example/{name}"} for name, address in (("gateway", "192.0.2.1"), ("laptop", "192.0.2.2"))]
        (root / "document.json").write_text(json.dumps({"nodes": nodes}, separators=(",", ":"), sort_keys=True))
        ranet3("trust", "init", "document.json", "--mesh", "example", "--key", "authority.pem", "--backup", "backup", "--out", "trust.cose")
        (root / "config.toml").write_text(
            f"""node = "example/laptop"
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

[cap.exit]
fallback = "none"
"""
        )

    def start(self, binary, log):
        """the running daemon and its record, once it says that its reconciler, its kill switch and its filter are in place"""
        with open(log, "wb") as out:
            daemon = subprocess.Popen(
                [binary, "daemon", "--config", self.root / "config.toml", "--state-dir", self.state, "--control", self.control, "--log-level", "info"],
                stdin=subprocess.DEVNULL,
                stdout=out,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
        try:
            until, status = time.monotonic() + STARTED, {}
            while not ready(status):
                if daemon.poll() is not None:
                    raise Refused(f"the start ended with {daemon.returncode}")
                if time.monotonic() > until:
                    raise Refused(f"the start was not ready within {STARTED} s, its status said {json.dumps(status)[:2000]}")
                time.sleep(1)
                status = self.ask(binary)
            return daemon, settled(lambda: read_mac(self.state) | {"status": read_status(self.ask(binary)), "warnings": read_warnings(Path(log).read_text(errors="replace"))}, "the running daemon")
        except BaseException:
            end(daemon, signal.SIGKILL)
            raise

    def ask(self, binary):
        answer = call(binary, "status", "--json", "--control", str(self.control), check=False)
        try:
            return json.loads(answer)
        except json.JSONDecodeError:
            return {"kernel": {}, "tun": "", "mtu": 0}


class Refused(Exception):
    """a start that did not come up, which a case tells as a difference"""


def ready(status):
    kernel, border = status.get("kernel") or {}, status.get("antispoof") or {}
    fallback = ((kernel.get("exit") or {}).get("fallback") or {}).get("state")
    return bool(kernel.get("pass_at")) and not kernel.get("starting") and not kernel.get("err") and border.get("ready") is True and fallback == "holding"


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


def clear(before, state):
    """takes off this Mac what a case left on it, so the next one starts as the first did and the results can be uploaded"""
    call("/sbin/ifconfig", "lo0", "-alias", PLANTED["address"], check=False)
    for anchor in (PLANTED["rule"], ANCHOR):
        call("/sbin/pfctl", "-a", anchor, "-F", "all", check=False)
    record = state / "pf.json"
    if record.exists():
        for held in json.loads(record.read_text() or "{}").get("held") or []:
            call("/sbin/pfctl", "-X", str(held["token"]), check=False)
    for entry in read_mac(state)["rejects"] - before["rejects"]:
        family, destination = entry.split()[:2]
        call("/sbin/route", "-n", "delete", f"-{family}", "-net", destination, check=False)


def play(name, newer, older, root, out):
    """the differences the case name found, and the lines it tells beside them"""
    found, told = [], []
    node = Node(root, newer)
    before = settled(lambda: read_mac(node.state), "this Mac ahead of the case")
    records = {"0-before": before}

    def turn(step, binary, by):
        daemon, running = node.start(binary, out / f"{step}.log")
        records[f"{step}-running"] = running
        code = end(daemon, by)
        records[f"{step}-ended"] = left = settled(lambda: read_mac(node.state), "this Mac behind the end")
        told.append(f"{step}: ended with {code}")
        if by == signal.SIGTERM and code != 0:
            found.append(f"end: {step} answered SIGTERM with {code}")
        return running, left

    try:
        first, first_left = turn("1-newer", newer, signal.SIGTERM)
        if len(first["rejects"] - before["rejects"]) < REJECTS or "Status: Enabled" not in first["pf"] or not all(any(address.split("/")[0] in line for line in first["addresses"]) for address in ADDRESSES):
            raise Nothing("the first start did not put in place what the case compares")
        told += [f"the newer build left {line}" for line in differences(before, first_left)]
        old, old_left = turn("2-older", older, signal.SIGKILL if name == "killed" else signal.SIGTERM)
        told += [f"beside the newer build the older one ran with {line}" for line in differences(first, old)]
        remains = differences(first_left, old_left)
        told += [f"the older build left {line}" for line in remains]
        if name == "killed" and not any(line.startswith("rejects: new: ") for line in remains):
            raise Nothing("the kill left no reject, so nothing stood in the way of the start behind it")
        if name == "planted":
            plant()
        try:
            second, second_left = turn("3-newer", newer, signal.SIGTERM)
        except Refused as refused:
            found.append(f"start: the second start of the newer build failed: {refused}")
        else:
            found += [f"running: {line}" for line in differences(first, second)] + [f"behind the stop: {line}" for line in differences(first_left, second_left)]
    except Refused as refused:
        raise Nothing(f"a start ahead of the one the case judges failed: {refused}") from refused
    finally:
        clear(before, node.state)
        (out / "records.json").write_text(json.dumps(records, indent=1, default=sorted))
    # the state directory goes with the case
    remains = [line for line in differences(before, settled(lambda: read_mac(node.state), "this Mac behind the case")) if not line.startswith("state: ")]
    # it matters to the case behind this one alone, which does not run once this one found a difference
    if remains and not found:
        raise Nothing(f"the case left this Mac changed: {'; '.join(remains)}")
    return found, told + [f"the case left this Mac changed: {line}" for line in remains]


def run(newer, older, out):
    if sys.platform != "darwin" or os.geteuid() != 0:
        print("shows nothing: this runs on macOS as root")
        return 2
    out.mkdir(parents=True)
    versions = [call(binary, "version").strip() for binary in (newer, older)]
    print(f"macOS {call('/usr/bin/sw_vers', '-productVersion').strip()}, newer {versions[0]}, older {versions[1]}")
    if versions[0] == versions[1]:
        print("shows nothing: both builds are of one version")
        return 2
    verdicts = {}
    # root's own home, since a control socket goes under directories root alone may write
    base = Path(tempfile.mkdtemp(dir="/private/var/root"))
    try:
        for name in ("stopped", "killed", "planted"):
            print(f"== {name}", flush=True)
            directory = out / name
            directory.mkdir()
            try:
                found, told = play(name, newer, older, base / name, directory)
            except Nothing as nothing:
                verdicts[name] = f"shows nothing: {nothing}"
            else:
                for line in told:
                    print(f"   {line}")
                for line in found:
                    print(f"   DIFFERENCE {line}")
                if name != "planted":
                    verdicts[name] = f"red, {len(found)} differences" if found else "green"
                else:
                    missed, others = unnamed(found)
                    verdicts[name] = "green, red as it has to be" if not missed and not others else f"red, planted and not named: {missed}, named and not planted: {others}"
            print(f"   {verdicts[name]}", flush=True)
            if not verdicts[name].startswith("green"):
                # a Mac that a case may have changed says nothing of the next one
                break
    finally:
        shutil.rmtree(base, ignore_errors=True)
    for name in ("stopped", "killed", "planted"):
        print(f"{name}: {verdicts.get(name, 'did not run')}")
    if any(verdict.startswith("red") for verdict in verdicts.values()):
        return 1
    return 0 if len(verdicts) == 3 and all(verdict.startswith("green") for verdict in verdicts.values()) else 2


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
    # an address on lo0 outside the private ranges joins the networks the status lists as public
    status = {"kernel": {"enabled": True, "exit": {"fallback": {"state": "holding"}}}, "antispoof": {"overlay": ["203.0.113.0/24"]}, "tun": TUN, "mtu": 1400}
    alone = read_status(status)
    status["kernel"]["exit"]["fallback"]["public"] = ["192.0.2.77/32"]
    assert differences({"status": alone}, {"status": read_status(status)}) == ['status: new: kernel.exit.fallback.public holds "192.0.2.77/32"'], alone
    assert 'antispoof.overlay holds "203.0.113.0/24"' in alone and len(alone) == 5, alone
    first = {"rejects": {"a"}, "pf": {"b"}, "addresses": set()}
    assert differences(first, {"rejects": {"a"}, "pf": {"b"}, "addresses": set()}) == []
    assert differences(first, {"rejects": {"a", "c"}, "pf": set(), "addresses": set()}) == ["pf: gone: b", "rejects: new: c"]
    planted = ["running: rejects: new: inet 198.51.100.0/24 UGRSc", "running: addresses: new: lo0 inet 192.0.2.77 netmask 0xffffffff", "running: pf: new: com.apple/planted rules: block"]
    assert unnamed(planted) == ([], [])
    assert unnamed(planted[1:]) == (["reject"], [])
    assert unnamed([*planted, "running: routes: gone: x"]) == ([], ["running: routes: gone: x"])
    assert not ready({}) and not ready({"kernel": {"pass_at": "x"}, "antispoof": {"ready": True}})
    up = {"kernel": {"pass_at": "x", "exit": {"fallback": {"state": "holding"}}}, "antispoof": {"ready": True}}
    assert ready(up) and not ready(up | {"kernel": up["kernel"] | {"err": "x"}})
    print("the readers and the comparison hold")


def main():
    arguments = sys.argv[1:]
    if arguments == ["selftest"]:
        selftest()
    elif len(arguments) == 4 and arguments[0] == "run":
        try:
            code = run(*arguments[1:3], Path(arguments[3]))
        except Exception:
            traceback.print_exc()
            code = 2
        sys.exit(code)
    else:
        sys.exit("handover.py run NEWER OLDER OUT, or handover.py selftest")


if __name__ == "__main__":
    main()
