# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

import argparse
import contextlib
import io
import itertools
import json
import math
import os
import runpy
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
import traceback
import unittest
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import compare
import lab
import packets
import pair
import results
from results import Failure, Inconclusive, search, summarize


def rows(bases, values):
    return [dict(base=a, again=a * 1.01, candidate=b) for a, b in zip(bases, values, strict=True)]


class Comparison(unittest.TestCase):
    def test_paired(self):
        for bases, candidates in (([80, 90, 100, 110, 120], [97, 81, 90, 99, 108]),
                                  ([100, 100, 101, 104, 105], [101, 94, 94.94, 97.76, 98.7])):
            record = compare.judge(rows(bases, candidates))
            self.assertLess(record["change"], -5)
            self.assertEqual(compare.status({"m": record}), 1)

    def test_boundaries(self):
        for changes, noise, code in (([100] * 5, 1, 0), ([95] * 5, 5, 0), ([120] * 5, 10, 3),
                                     ([60, 60, 97, 97, 97], 1, 3), ([90] * 4 + [103, 103], 1, 3),
                                     ([81] * 5, 18, 1), ([82] * 5, 18, 3)):
            sample = [dict(base=100, again=100 + noise, candidate=x) for x in changes]
            self.assertEqual(compare.status({"m": compare.judge(sample)}), code)
        self.assertEqual(compare.judge(rows([100] * 5, [120] * 5), True)["verdict"], "regressed")
        for values in ([1] * 4, [float("nan")] * 5, [0] * 5):
            with self.assertRaises(ValueError):
                compare.judge(rows([100] * len(values), values))

    def test_primary(self):
        for case in (*results.CASES, "tcp"):
            keys = results.primary(case)
            self.assertTrue(1 <= len(keys) <= 3)
            row = {arm: dict.fromkeys(keys, 100) for arm in compare.ARMS}
            extra = "plain-bidir" if case == "tcp" else "64/1/rtt_p50_ns"
            for arm in compare.ARMS:
                row[arm][extra] = 100
            row["candidate"][extra] = 50 if case == "tcp" else 200
            frozen = compare.freeze(dict(WORK, case=case), row["base"], row["again"])
            with contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(compare.decision([row] * 6, case, frozen), 0)
            self.assertEqual(json.loads(output.getvalue())["metrics"][extra]["verdict"], "regressed")

    def test_costs(self):
        keys = results.primary("rekey")
        row = {arm: dict.fromkeys(keys, 100) for arm in compare.ARMS}
        for arm in compare.ARMS:
            row[arm]["64/1/lost"] = 2 if arm == "candidate" else 1
        row["candidate"]["64/1/gap_ns"] = 500_000_000
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(compare.decision([row] * 6, "rekey", compare.freeze(dict(WORK, case="rekey"), row["base"], row["again"])), 1)
        metrics = json.loads(output.getvalue())["metrics"]
        for key in ("64/1/gap_ns", "64/1/lost"):
            self.assertEqual(metrics[key]["verdict"], "regressed")
        for arm in compare.ARMS:
            row[arm]["64/1/unknown_ns"] = 0
        with self.assertRaisesRegex(ValueError, "unknown metric"), patch("builtins.print"):
            compare.decision([row] * 6, "rekey", compare.freeze(dict(WORK, case="rekey"), row["base"], row["again"]))

    def test_sweep_primary(self):
        self.assertEqual(results.primary("sweep"), ["64/1/lossless_pps", "64/1/peer_ns", "64/1/overload_pps"])

    def test_rekey_floor(self):
        keys = results.primary("rekey")
        base = dict.fromkeys(keys, 10000)
        again = dict(zip(keys, [12129, 12087, 10000], strict=True))
        frozen = compare.freeze(dict(WORK, case="rekey"), base, again)
        self.assertEqual(frozen["primary"], keys[2:])
        self.assertEqual(frozen["reported"], {keys[0]: 21.29, keys[1]: 20.87})

    def test_floor(self):
        keys = results.primary("direct")
        base = dict.fromkeys(keys, 100)
        again = dict(zip(keys, [95, 106, 90], strict=True))
        frozen = compare.freeze(WORK, base, again)
        self.assertEqual(frozen["primary"], keys[:1])
        self.assertEqual(frozen["floors"], dict(zip(keys, [5, 6, 10], strict=True)))
        row = {arm: base.copy() for arm in compare.ARMS}
        row["candidate"][keys[-1]] = 200
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(compare.decision([row] * 6, "direct", frozen), 0)
        self.assertEqual(json.loads(output.getvalue())["metrics"][keys[-1]]["verdict"], "regressed")
        noisy = compare.freeze(WORK, base, dict.fromkeys(keys, 90))
        with patch("builtins.print"):
            self.assertEqual(compare.decision([row] * 6, "direct", noisy), 3)

    def test_rotation(self):
        for i in range(3):
            for arm in compare.ARMS:
                self.assertEqual(sum(compare.order(j)[i] == arm for j in range(6)), 2)


BINARY = "a" * 64
WORK = dict(platform="namespace", diagnostic=False, case="direct", gomaxprocs=2, rate=1024, seconds=2, overload=2048, streams=8,
            generator="b" * 64, receiver="b" * 64, placement={"client": [0], "peer": [1], "load": [2, 3]},
            pairs=1, mtu=1400, gro="off", replay=4096, cores=[1, 1], sources=results.sources())


def snapshot():
    data = {"card.rx.missed": 0, "card.queue.dropped": 0, "tun.queue.dropped": 0,
            "daemon_cpu_ns": 0, "esp_inbound_packets_total": 0, "tun.fragments": 0, "tun.multicast": 0}
    for key in results.DROPS:
        data[key + "_total"] = 0
    data.update(dict.fromkeys(results.EVENTS, 0))
    for kind, direction, key in itertools.product(("tun", "card"), ("tx", "rx"), ("packets", "errors", "dropped")):
        data[f"{kind}.{direction}.{key}"] = 0
    for family in ("udp", "udp6"):
        for key in ("InDatagrams", "OutDatagrams", "RcvbufErrors", "SndbufErrors", "InErrors"):
            data[family + "." + key] = 0
    return {role: dict(counters=data.copy(), instance=[1, 2], mtu=1400, sha256=BINARY,
                       sessions=1, neighbors=1, gro="off", replay=4096, cores=1, config="c" * 64,
                       placement=WORK["placement"][role]) for role in ("client", "peer")}


def trial(expected=None, run=1):
    values = expected or dict(kind="fixed", path="direct", seconds=2, size=64, rate=1024, segments=1)
    total = values.get("packets", values["rate"] * values["seconds"])
    counts = [(total + 7 - i) // 8 for i in range(8)]
    flow = dict(lost=0, repeated=0, late=2, reordered=1, foreign=0, pairs=1, gap_ns=10)
    start = (run + 1) * 10**9
    side = dict(start_ns=start, gomaxprocs=2, cpu_ns=100, socket_before=1, socket_after=1, sha256=WORK["generator"])
    p = dict(values, start_ns=start, run=run, before=snapshot(), after=snapshot(),
             sender=dict(side, sent=counts, sent_in_window=total, max_lag_ns=0, elapsed_ns=values["seconds"] * 10**9),
             receiver=dict(side, flows=[dict(flow, sent=n, unique=n) for n in counts]),
             loaded=dict(probe_sent=2, replies=2, reply_ns=[start, start + 1], rtt_ns=[5, 6], client_status_ns=[3, 4], peer_status_ns=[4, 5]))
    p["after"]["client"]["counters"]["tun.tx.packets"] = sum(math.ceil(n / values["segments"]) for n in counts) + 2
    for end in p["after"].values():
        end["counters"]["daemon_cpu_ns"] = 4096
    return p


class Arguments(unittest.TestCase):
    def refused(self, message, *extra):
        path = Path(__file__).with_name("performance.py")
        argv = [str(path), "--client", "daemon", "--output", "unused", *extra]
        with patch("sys.argv", argv), contextlib.redirect_stderr(io.StringIO()) as err, \
                patch.object(Path, "read_text", side_effect=AssertionError("reached namespace startup")), \
                patch.object(os, "sched_getaffinity", return_value=set(range(16)), create=True):
            with self.assertRaises(SystemExit) as raised:
                runpy.run_path(str(path))
        self.assertEqual(raised.exception.code, 2)
        self.assertIn(message, err.getvalue().split("error: ")[-1])

    def test_explicit_case(self):
        for case in (*results.CASES, "unknown"):
            with self.subTest(case=case):
                self.refused("case", "--peer", "ranet3", "--case", case)

    def test_protocol(self):
        self.refused("protocol", "--peer", "ranet3", "--case", "tcp", "--protocol", "udp")
        self.refused("protocol", "--peer", "ranet3", "--case", "direct", "--packets", "worker", "--protocol", "tcp")
        self.refused("--peer ranet3", "--case", "forward", "--packets", "worker")
        self.refused("case", "--peer", "ranet3", "--case", "tcp", "--packets", "worker")

    def test_unavailable_cpu(self):
        self.refused("unavailable", "--affinity", "16")
        self.refused("empty", "--transit-affinity", "")
        self.refused("transit", "--peer", "ranet3", "--case", "forward", "--packets", "worker",
                     "--transit-affinity", "15")

    def test_forward_placement(self):
        parser = argparse.ArgumentParser()
        compare.arguments(parser)
        args = parser.parse_args(["unused", "--packets", __file__])
        args.case = "forward"
        with patch.object(os, "sched_getaffinity", return_value=set(range(16)), create=True):
            cpus = results.workload(args)["placement"]
            self.assertGreaterEqual(len(cpus["transit"]), 2)
            self.assertEqual(set().union(*cpus.values()), set(range(16)))
            self.assertEqual(sum(map(len, cpus.values())), 16)
            for bad in ("", "15", "16-19", args.affinity):
                args.transit_affinity = bad
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    results.workload(args)

    def test_sender_cpus(self):
        parser = argparse.ArgumentParser()
        compare.arguments(parser)
        args = parser.parse_args(["unused", "--packets", __file__])
        args.case = "direct"
        with patch.object(os, "sched_getaffinity", return_value=set(range(16)), create=True):
            for platform, cpus in (("namespace", 2), ("pair", 4)):
                for procs in (1, cpus):
                    with patch.dict(os.environ, GOMAXPROCS=str(procs)):
                        self.assertEqual(results.workload(args, platform)["gomaxprocs"], procs)
                for procs in (0, cpus + 1):
                    with self.subTest(platform=platform, procs=procs), patch.dict(os.environ, GOMAXPROCS=str(procs)), \
                            self.assertRaisesRegex(ValueError, "GOMAXPROCS"):
                        results.workload(args, platform)

    def test_pair_coverage(self):
        def covered(total, segments):
            return len({(seq // segments * 8 + flow) % 64 for flow in range(8)
                        for seq in range((total + 7 - flow) // 8)}) == 64

        self.assertEqual([covered(total, 32) for total in (1799, 1800)], [False, True])
        parser = argparse.ArgumentParser()
        compare.arguments(parser)
        with patch.object(os, "sched_getaffinity", return_value=set(range(16)), create=True):
            for case, rate, seconds, valid in (("ordered", 1799, 1, False), ("ordered", 1800, 1, True),
                                               ("updates", 1000, 1, False), ("updates", 1000, 2, True),
                                               ("direct", 1000, 1, True)):
                args = parser.parse_args(["unused", "--packets", __file__, "--rate", str(rate), "--duration", str(seconds)])
                args.case = case
                with self.subTest(case=case, rate=rate):
                    if valid:
                        self.assertEqual(results.workload(args)["rate"], rate)
                    else:
                        with self.assertRaisesRegex(ValueError, "every address pair"):
                            results.workload(args)


class Namespace(unittest.TestCase):
    def test_target_before_start(self):
        with patch.object(os, "readlink", side_effect=["one", "two", "two"]):
            with self.assertRaisesRegex(ValueError, "share a network namespace"):
                lab.targets({"client": 1, "peer": 2, "transit": 3})

    def test_cpu_time(self):
        with patch.object(packets.time, "clock_gettime_ns", return_value=12345678) as clock:
            self.assertEqual(packets.cpu_ns(5), 12345678)
            clock.assert_called_once_with(-46)

    def test_placement(self):
        send, receive = results.load_cpus([1, 3, 5, 7])
        self.assertFalse(set(send) & set(receive))
        self.assertEqual(sorted(send + receive), [1, 3, 5, 7])
        with self.assertRaises(ValueError):
            results.load_cpus([0])

    def test_wait(self):
        def timeout(test, message, **kwargs):
            raise kwargs["error"](message)
        with self.assertRaisesRegex(Failure, "did not converge"):
            lab.converge(timeout, lambda: False, "did not converge")

    def test_forward_start(self):
        def start(command, name, gateway=False, **kwargs):
            self.assertFalse(gateway, "transit started in peer namespace")
            self.assertEqual(command[0], "taskset")
            return SimpleNamespace(pid=3)

        args = SimpleNamespace(case="forward", output=Path("fixture"), client="daemon", cores=1)
        work = dict(placement={"transit": [1]})
        fixture = lab.Lab(args, None, start, None, work, 2, {"nsenter": "nsenter", "taskset": "taskset"})
        fixture.relay, fixture.port, fixture.relay_ip = "transit", 1, "link"
        fixture.hop = ["nsenter", "-t", "4", "-n"]
        route = dict(announce=[str(lab.ipaddress.ip_network((0, 30)))])
        config = json.dumps(dict(node="peer", link=dict(tun="tun"), cap=dict(route=route)))
        with patch.object(Path, "read_text", return_value=config), patch.object(Path, "write_text"), patch.object(Path, "mkdir"):
            fixture.configure_peer(args.output / "peer.json", "metrics", "profile")
        self.assertEqual(fixture.ends["transit"][0], fixture.hop)

    def test_parent_death(self):
        root = Path(tempfile.mkdtemp(prefix="packet-rate-"))
        script = Path(__file__).with_name("performance.py")
        argv = [str(script), "--client", str(script), "--output", str(root / "output")]
        mkdir = Path.mkdir

        def make(path, *args, **kwargs):
            if str(path) != "/run/ranet3":
                mkdir(path, *args, **kwargs)

        def text(path):
            return "0 1000 1" if str(path) == "/proc/self/uid_map" else ""

        with patch("sys.argv", argv), patch.object(os, "geteuid", return_value=0), \
                patch.object(shutil, "which", side_effect=lambda name: "/tools/" + name), \
                patch.object(Path, "read_text", text), patch.object(Path, "mkdir", make), \
                patch.object(Path, "samefile", return_value=True), \
                patch.object(subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout="")), \
                patch.object(subprocess, "Popen", side_effect=InterruptedError) as launch:
            with self.assertRaises(InterruptedError):
                runpy.run_path(str(script))
        command = launch.call_args.args[0]
        self.assertEqual(command[:3], ["/tools/setpriv", "--pdeathsig", "KILL"])
        self.assertEqual(command[3:], ["/tools/unshare", "--net", "/tools/sleep", "infinity"])

    def test_worker_parent_death(self):
        commands = {name: "/tools/" + name for name in ("nsenter", "taskset", "setpriv", "ping")}
        fixture = lab.Lab(SimpleNamespace(case="direct", output=Path("unused"), client=__file__, packets="packetbench"),
                          lambda *args, **kwargs: SimpleNamespace(returncode=0), None, lambda *args, **kwargs: None, WORK, 1, commands)
        fixture.pids, fixture.receiver, fixture.plain = {}, fixture.gateway, range(3)
        fixture.source, fixture.destination = 5, 9
        started = []

        def exercise(work, data, pairs, send, receive, observe, loaded):
            started.extend((send, receive))

        def probe(ping, *args):
            started.append(ping)
            return {}

        def record(output, work, daemon, point):
            for path in ("plain", "direct"):
                point(dict(path=path))

        with patch.object(lab, "record", record), patch.object(lab, "exercise", exercise), patch.object(lab, "latency", probe):
            fixture.measure(1)
            fixture.loaded("direct", 0, 1)
        self.assertEqual(len(started), 5)
        for command in started:
            self.assertEqual(command[:3], ["/tools/setpriv", "--pdeathsig", "KILL"])
        self.assertEqual([command[-1] for command in started], ["send", "receive"] * 2 + ["/tools/ping"])

    def test_termination(self):
        code = textwrap.dedent("""
            import os, signal, sys
            import compare, pair

            def run(*args):
                os.kill(os.getpid(), signal.Signals[number])
                print("went on")

            name, number, ignored = sys.argv.pop(1), sys.argv.pop(1), sys.argv.pop(1)
            if ignored == "True":
                signal.signal(signal.Signals[number], signal.SIG_IGN)
            compare.run, compare.read = run, lambda output: 0
            try:
                sys.exit(dict(compare=compare, pair=pair)[name].main())
            finally:
                print("cleaned")
        """)
        pairing = ["--sender", "a", "--receiver", "b", "--paths", "c"]
        for name, (number, ignored, expected) in itertools.product(("compare", "pair"), (
                ("SIGTERM", False, (143, "cleaned\n")), ("SIGHUP", False, (129, "cleaned\n")),
                ("SIGHUP", True, (0, "went on\ncleaned\n")))):
            command = [sys.executable, "-B", "-c", code, name, number, str(ignored), "unused", *(pairing if name == "pair" else [])]
            with self.subTest(name=name, number=number, ignored=ignored):
                done = subprocess.run(command, cwd=Path(__file__).parent, text=True, capture_output=True)
                self.assertEqual((done.returncode, done.stdout), expected, done.stderr)

    def test_distinct_roles(self):
        roles = {role: SimpleNamespace(pid=i) for i, role in enumerate(("client", "peer", "transit"))}
        with patch.object(lab.os, "readlink", side_effect=["one", "two", "two"]):
            with self.assertRaisesRegex(ValueError, "share a network namespace"):
                lab.namespaces(roles)


class Profiler(unittest.TestCase):
    script = Path(__file__).with_name("performance.py")

    def ended(self, error, peer=None, case="direct"):
        """Run the profiler until the start of its client raises error, with the status its peer has exited with by then."""
        children = [MagicMock(pid=2**31 + i) for i in range(3)]
        for child, status in zip(children, (None, None, peer), strict=True):
            child.poll.return_value = status
        ran = SimpleNamespace(returncode=0, stdout='[{"flags": ["UP"]}]')
        return self.profiled([*children, error], lambda command, **kwargs: ran, case)

    def arm(self, looks, plain=0, traffic=0, answer='{"end": {}}', broken=(), dropped=0, case="tcp"):
        """Run a whole TCP arm. Each look at the tunnel takes the next of looks, an error or the state of both daemons.
        plain and traffic are the exit codes or errors of iperf3 beside and through the tunnel, and answer is what it
        prints there. The children named in broken have exited by then."""
        children = {name: MagicMock(pid=2**31 + i, command=None) for i, name in enumerate(("namespace", "server", "peer", "client"))}
        for child in children.values():
            child.poll.return_value = None
        looked, received, output = [], itertools.count(1), None

        def launch(command, **kwargs):
            nonlocal output
            name = next(name for name, child in children.items() if not child.command)
            children[name].command = command
            if name in ("peer", "client"):
                output = Path(command[command.index("--config") + 1]).parent
                node = dict(org="testorg", name="client" if name == "client" else "server")
                (output / f"{name}-state" / "babel.json").write_text(json.dumps(dict(node=node, router_id=name)))
            return children[name]

        def run(command, **kwargs):
            if not any(part.endswith("/iperf3") for part in command) or "--version" in command:
                return SimpleNamespace(returncode=0, stdout='[{"flags": ["UP"], "mtu": 1400}]')
            code, text = plain, '{"end": {}}'
            if "fd00:99::1" in command:
                code, text = traffic, answer
                for name in broken:
                    children[name].poll.return_value = 9
            if isinstance(code, Exception):
                raise code
            return SimpleNamespace(returncode=code, stdout=text)

        def look(path, pid):
            if path.parent.name == "peer-control":
                looked.append(looks[len(looked)] if len(looked) < len(looks) else AssertionError("one look too many"))
            if isinstance(looked[-1], Exception):
                raise looked[-1]
            return "", looked[-1][path.parent.name.removesuffix("-control")]

        def scrape(url, timeout):
            response = MagicMock()
            count = next(received)
            text = (f"ranet3_sessions 1\nranet3_babel_neighbor_up 1\nranet3_esp_inbound_packets_total {count}\n"
                    f"ranet3_esp_inbound_dropped_total {dropped * count}\n")
            response.__enter__.return_value.read.return_value = text.encode()
            return response

        def settings(inspect, card, path, pid):
            return dict(config=results.digest(path.parent.parent / (path.parent.name.removesuffix("-control") + ".json")))

        with patch.object(packets, "tunnel", look), patch.object(packets, "settings", settings), patch.object(results, "verify_settings"), \
                patch.object(lab, "namespaces", lambda daemons: lab.targets(dict(client=os.getpid(), peer=children["namespace"].pid))), \
                patch.object(urllib.request, "urlopen", scrape), patch.object(time, "sleep"):
            raised, _, _ = self.profiled(launch, run, case)
        self.assertEqual(looked, looks)
        states, record = (json.loads((output / name).read_text()) if (output / name).exists() else None
                          for name in ("tunnel.json", "failure.json"))
        return raised, states, record

    def profiled(self, launches, answer, case):
        """Run the profiler with these launches and answers of its commands."""
        root = Path(tempfile.mkdtemp(prefix="packet-rate-"))
        (root / "iperf3").write_text("")
        (root / "org-pub.pem").write_text("\nkey\n")
        argv = [str(self.script), "--client", str(self.script), "--fixtures", str(root), "--output", str(root / "output"), "--peer", "ranet3",
                "--peer-affinity", "1", "--load-affinity", "2,3"]
        if case:
            argv += ["--case", case]
        if case not in ("tcp", None):
            argv += ["--packets", str(self.script)]
        mkdir, read_text, follow = Path.mkdir, Path.read_text, os.readlink

        def make(path, *args, **kwargs):
            if str(path) != "/run/ranet3":
                mkdir(path, *args, **kwargs)

        def text(path, *args):
            files = {"/proc/self/uid_map": "0 1000 1", "/proc/self/net/dev": "\n\nlo: 0", "/proc/cpuinfo": ""}
            return files[str(path)] if str(path) in files else read_text(path, *args)

        def readlink(path, *args, **kwargs):
            return path if str(path).startswith("/proc/") else follow(path, *args, **kwargs)

        with patch("sys.argv", argv), patch.object(os, "geteuid", return_value=0), patch.object(os, "readlink", readlink), \
                patch.object(os, "sched_getaffinity", return_value=set(range(16)), create=True), \
                patch.object(os, "unshare", create=True), patch.object(os, "CLONE_NEWNS", 0, create=True), \
                patch.object(shutil, "which", side_effect=lambda name: str(root / name)), \
                patch.object(Path, "read_text", text), patch.object(Path, "mkdir", make), patch.object(Path, "samefile", return_value=True), \
                patch.object(subprocess, "run", side_effect=answer), \
                patch.object(subprocess, "Popen", side_effect=launches) as launch, contextlib.redirect_stdout(io.StringIO()) as self.printed:
            try:
                raised, variables = None, runpy.run_path(str(self.script))
            except BaseException as ending:
                raised = ending
                variables = next(frame.f_globals for frame, _ in traceback.walk_tb(raised.__traceback__)
                                 if frame.f_code.co_filename == str(self.script))
        return raised, variables, [call.args[0] for call in launch.call_args_list]

    def test_exit_code(self):
        for error, peer, code, reason in (
                (Failure("late"), None, 1, "late"), (Failure("late"), 9, 1, "late"),
                (ValueError("changed"), None, 2, None), (ValueError("changed"), 9, 2, None),
                (Inconclusive("disturbed"), None, 3, "disturbed"), (Inconclusive("disturbed"), 9, 1, "peer daemon exited"),
                (ProcessLookupError("gone"), 9, 1, "peer daemon exited")):
            with self.subTest(error=error, peer=peer):
                raised, variables, _ = self.ended(error, peer)
                self.assertEqual(raised.code, code)
                self.assertEqual(self.printed.getvalue().splitlines()[-1], reason or str(error))
                record = variables["args"].output / "failure.json"
                self.assertEqual(json.loads(record.read_text()) if record.exists() else None,
                                 dict(status=code, reason=reason) if reason else None)
        raised, variables, _ = self.ended(ProcessLookupError("gone"))
        self.assertIsInstance(raised, ProcessLookupError)
        self.assertFalse((variables["args"].output / "failure.json").exists())

    def test_programs(self):
        # The profiler hides /run, where the search path may lead.
        _, variables, launched = self.ended(OSError())
        for command in launched:
            for name in ("taskset", "iperf3", "nsenter"):
                self.assertNotIn(name, command)
        self.assertIn(variables["commands"]["taskset"], launched[2])

    def test_direction(self):
        _, variables, _ = self.ended(OSError(), case="tcp")
        answer = SimpleNamespace(returncode=0, stdout='{"end": {}}')
        with patch.object(subprocess, "run", return_value=answer) as run, contextlib.redirect_stdout(io.StringIO()):
            variables["traffic"]("outbound", "address", [])
        command = run.call_args.args[0]
        self.assertEqual(command[:4], [variables["commands"]["setpriv"], "--pdeathsig", "KILL", variables["commands"]["taskset"]])
        self.assertEqual(command[6], variables["commands"]["iperf3"])
        with patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired("iperf3", 1)), contextlib.redirect_stdout(io.StringIO()):
            for label, error in (("inbound", Failure), ("plain-bidir", subprocess.TimeoutExpired)):
                with self.subTest(label=label), self.assertRaises(error):
                    variables["traffic"](label, "address", [])

    def test_tunnel(self):
        _, variables, _ = self.ended(OSError(), case="tcp")
        output = variables["args"].output
        self.assertEqual(variables["daemons"].keys(), {"peer"})
        good, counted = (("", dict(sessions=1, neighbors=1, counters={"babel.neighbor.down": count})) for count in (0, 1))
        with patch.object(packets, "tunnel", side_effect=[good, good, counted]):
            variables["check_tunnel"]()
            variables["check_tunnel"]()
            with self.assertRaisesRegex(Inconclusive, "disturbed"):
                variables["check_tunnel"]()
        self.assertEqual(json.loads((output / "tunnel.json").read_text()), [{"peer": state[1]} for state in (good, good, counted)])

    def test_whole_arm(self):
        def state(count=0):
            return {name: dict(sessions=1, neighbors=1, counters={"ike.session.ended": count}) for name in ("peer", "client")}

        lost = state() | {"client": dict(state()["client"], neighbors=0)}
        hung, late = subprocess.TimeoutExpired("iperf3", 1), Failure("metrics request timed out")
        ended, gone = "disturbed by neighbor or session events", "disturbed, client lost a session or neighbor"
        failed, silent = "bidir traffic failed", "bidir traffic did not end"
        for looks, status, reason, change in (
                ([state(), state()], None, None, {}),
                ([lost], 3, gone, {}),
                ([state(), state(1)], 3, ended, {}),
                ([state(), late, state()], 1, str(late), {}),
                ([state(), late, state(1)], 3, ended, {}),
                ([state(), state(), state()], 1, "degraded tunnel", dict(dropped=1)),
                ([state(), state(1)], 3, ended, dict(dropped=1)),
                ([state(), state()], 1, failed, dict(traffic=1)),
                ([state(), state(1)], 3, ended, dict(traffic=1)),
                ([state(), late], 1, str(late), dict(traffic=1)),
                ([state(), ValueError("answer")], 1, failed, dict(traffic=1)),
                ([state(), ConnectionRefusedError()], 1, failed, dict(traffic=1)),
                ([state(), ConnectionRefusedError()], 1, "client daemon exited", dict(traffic=1, broken=["client"])),
                ([state(), ValueError("answer")], 1, "client daemon exited", dict(traffic=1, broken=["client"])),
                ([state(), state(1)], 1, "client daemon exited", dict(traffic=1, broken=["client"])),
                ([state(), state()], 1, silent, dict(traffic=hung)),
                ([state(), state(1)], 3, ended, dict(traffic=hung)),
                ([state(), state()], RuntimeError, None, dict(traffic=1, broken=["server"])),
                ([state(), state()], subprocess.TimeoutExpired, None, dict(traffic=hung, broken=["server"])),
                ([state()], 2, None, dict(answer="nonsense")),
                ([], None, None, dict(case=None)),
                ([], RuntimeError, None, dict(case=None, traffic=1)),
                ([state(), state()], RuntimeError, None, dict(plain=1)),
                ([state(), state()], subprocess.TimeoutExpired, None, dict(plain=hung)),
                ([state(), state(1)], 3, ended, dict(plain=1))):
            with self.subTest(looks=looks, change=change):
                raised, states, record = self.arm(looks, **change)
                self.assertEqual(states or [], [look for look in looks if type(look) is dict])
                self.assertEqual(record, dict(status=status, reason=reason) if reason else None)
                if type(status) is type:
                    self.assertIsInstance(raised, status)
                else:
                    self.assertEqual(raised and raised.code, status)

    def test_child_exit(self):
        root = Path(tempfile.mkdtemp(prefix="packet-rate-"))
        parser = argparse.ArgumentParser()
        compare.arguments(parser)
        args = parser.parse_args(["unused"])
        args.case = "tcp"
        for index, (code, recorded, good) in enumerate(((0, None, True), (1, 1, True), (3, 3, True), (3, 1, False), (1, None, False), (2, None, False))):
            path = root / str(index)
            path.mkdir()
            if recorded:
                (path / "failure.json").write_text(json.dumps(dict(status=recorded, reason="late")))
            with self.subTest(code=code, recorded=recorded), patch.object(subprocess, "run", return_value=SimpleNamespace(returncode=code)):
                with contextlib.nullcontext() if good else self.assertRaisesRegex(ValueError, "tool failed"):
                    compare.namespace(args, path, dict(binary="daemon"), "0", WORK)


def probe(passed, rate):
    return dict(passed=passed, delivered_pps=rate, total=dict(lost=int(not passed)), drops={}, shortfall=[])


class Sweep(unittest.TestCase):
    def test_event_only(self):
        for event in ("babel.neighbor.timeout", "babel.neighbor.down", "ike.session.ended"):
            def measure(rate, seconds, kind):
                point = trial(dict(kind=kind, path="direct", rate=rate, seconds=seconds, size=64, segments=1))
                point["before"]["peer"]["counters"][event] = 0
                point["after"]["peer"]["counters"][event] = int(rate > 100000)
                summarize(point, WORK, BINARY)
                return point

            with self.subTest(event=event), self.assertRaisesRegex(Inconclusive, "disturbed"):
                search(measure, 100000)

    def test_lost_session(self):
        for phase, role, key in itertools.product(("before", "after"), ("client", "peer"), ("sessions", "neighbors")):
            for count, error, message in ((0, Inconclusive, "disturbed"), (2, ValueError, "different topology"),
                                          (None, ValueError, "different topology")):
                p = trial()
                p[phase][role][key] = count
                with self.subTest(phase=phase, role=role, key=key, count=count), self.assertRaisesRegex(error, message):
                    summarize(p, WORK, BINARY)
        p = trial()
        p["after"]["peer"].update(sessions=0, neighbors=0)
        p["after"]["peer"]["counters"]["ike.session.ended"] = 1
        p["sender"]["max_lag_ns"] = 10_000_001
        with self.assertRaisesRegex(Inconclusive, "disturbed"):
            summarize(p, WORK, BINARY)
        self.assertEqual(p["events"]["peer"], {"ike.session.ended": 1})
        del p["after"]["peer"]["counters"]["ike.session.ended"], p["before"]["peer"]["counters"]["ike.session.ended"]
        with self.assertRaisesRegex(ValueError, "missing"):
            summarize(p, WORK, BINARY)

    def test_disturbed_reason(self):
        code = textwrap.dedent("""
            import results
            ends = {role: dict(counters={}, sessions=1, neighbors=0) for role in ("peer", "client", "transit")}
            try:
                results.check_disturbed(ends, ends)
            except results.Inconclusive as error:
                print(error)
        """)
        reasons = {subprocess.run([sys.executable, "-B", "-c", code], cwd=Path(__file__).parent, text=True, check=True,
                                  capture_output=True, env=dict(os.environ, PYTHONHASHSEED=str(seed))).stdout for seed in range(8)}
        self.assertEqual(reasons, {"disturbed, client lost a session or neighbor\n"})

    def test_disturbed_probe(self):
        @contextlib.contextmanager
        def worker(*args):
            yield None

        for event, error in ((None, Failure), ("ike.session.ended", Inconclusive), ("lost", Inconclusive)):
            before, after = snapshot(), snapshot()
            if event == "lost":
                after["peer"]["neighbors"] = 0
            elif event:
                after["peer"]["counters"][event] = 1
            observed = iter((before, after))

            def loaded(start, seconds):
                raise Failure("route change missed its slot")

            with self.subTest(event=event), patch.object(packets, "worker", worker), patch.object(packets, "write_line"), \
                    patch.object(packets, "read_line", return_value={"sent": []}), patch.object(packets.time, "sleep"):
                with self.assertRaises(error):
                    packets.exercise(WORK, dict(trial(), packets=2048), [], [], [], lambda: next(observed), loaded)

    def test_overload_request(self):
        asked = []

        def worker(command, load, *args):
            asked.append(load["overload"])
            return contextlib.nullcontext()

        for kind in ("overload", "overload-control", "search", "fixed"):
            with patch.object(packets, "worker", worker), self.assertRaises(StopIteration):
                packets.exercise(WORK, dict(trial(), kind=kind, packets=2048), [], [], [], lambda: next(iter(())), None)
        self.assertEqual(asked, [True] * 2 + [False] * 6)

    def test_control_answer(self):
        for kind, body, expected in (("application/json", b'{"mtu": 1400}', {"mtu": 1400}),
                                     ("application/x-ndjson", b'{"kind": "a"}\n{"kind": "b"}\n', '{"kind": "a"}\n{"kind": "b"}\n'),
                                     ("text/plain; version=0.0.4; charset=utf-8", b"ranet3_sessions 1\n", "ranet3_sessions 1\n")):
            conn = MagicMock()
            conn.__enter__.return_value = conn
            conn.makefile.return_value = io.BytesIO(
                f"HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body)
            with self.subTest(kind=kind), patch.object(packets.socket, "socket", return_value=conn):
                self.assertEqual(packets.control("control.sock", "status")[0], expected)

    def test_control_timeout(self):
        conn = MagicMock()
        conn.__enter__.return_value = conn
        conn.makefile.return_value.readline.side_effect = TimeoutError
        with patch.object(packets.socket, "socket", return_value=conn):
            with self.assertRaisesRegex(Failure, "^debug/events request timed out$"):
                packets.control("control.sock", "debug/events?kind=a")

    def test_dying_daemon(self):
        # An exited process that nobody has waited for yet has an empty command line.
        def command(argv):
            return "generic-receive-offload: off\n"

        with patch.object(packets, "control", return_value=(dict(gomaxprocs=1), 0)), patch.object(Path, "read_bytes", return_value=b""):
            with self.assertRaises(ProcessLookupError):
                packets.settings(command, "card", "socket", 1)

    def test_start_without_session(self):
        lost = snapshot()
        lost["client"]["sessions"] = 0
        with patch.object(packets, "worker", side_effect=lambda *args: contextlib.nullcontext()), \
                patch.object(packets, "write_line", side_effect=AssertionError("sent traffic")):
            with self.assertRaisesRegex(Inconclusive, "disturbed"):
                packets.exercise(WORK, dict(trial(), packets=2048), [], [], [], lambda: lost, None)

    def test_event_counts(self):
        run = {"ip": json.dumps([dict(mtu=1400, stats64={way: dict(packets=1, dropped=0, errors=0, missed_errors=0)
                                                       for way in ("rx", "tx")})]), "tc": "[]"}
        names = ("InDatagrams", "OutDatagrams", "RcvbufErrors", "SndbufErrors", "InErrors")
        files = {"/proc/net/snmp": "Udp: " + " ".join(names) + "\nUdp: 0 0 0 0 0\n",
                 "/proc/net/snmp6": "".join(f"Udp6{name} 0\n" for name in names),
                 "/proc/net/dev_snmp6/tun": "Ip6OutMcastPkts 0\nIp6FragCreates 0\n"}
        metrics = "".join(f"ranet3_{name}_total 0\n" for name in (*results.DROPS, "esp_inbound_packets"))
        metrics += "ranet3_sessions 1\nranet3_babel_neighbor_up 1\n"
        kinds = ("ike.session.ended", "babel.neighbor.down", "ike.session.ended")

        def control(path, name, body=None, pid=None):
            if name == "metrics":
                return metrics, 0
            if name == "status":
                return dict(tun="tun", mtu=1400), 0
            self.assertTrue(name.startswith("debug/events?"), name)
            for kind in results.EVENTS:
                self.assertIn("kind=" + kind, name)
            return "".join(json.dumps(dict(kind=kind)) + "\n" for kind in kinds), 0

        def command(argv):
            return files[argv[1]] if argv[0] == "cat" else run[argv[0]]

        with patch.object(packets, "control", control), patch.object(packets, "settings", return_value={}), \
                patch.object(packets, "instance", return_value=[1, 2]), patch.object(packets, "cpu_ns", return_value=0):
            counters = packets.snapshot(command, "card", "tun", "socket", 1)["counters"]
        self.assertEqual({kind: counters.get(kind) for kind in results.EVENTS},
                         {"babel.neighbor.timeout": 0, "babel.neighbor.down": 1, "ike.session.ended": 2})

    def test_repeat_only(self):
        def measure(rate, seconds, kind):
            point = probe(rate <= 100000, rate)
            point["total"] = dict(lost=0, repeated=int(rate > 100000))
            point["drops"] = dict(peer={"card.rx.dropped": 1})
            return point

        with self.assertRaisesRegex(Inconclusive, "repeated packets"):
            search(measure, 100000)

    def test_udp_diagnosis(self):
        p = trial()
        p["after"]["peer"]["counters"].update({"udp.RcvbufErrors": 4, "udp.InErrors": 6})
        p["after"]["client"]["counters"]["udp6.SndbufErrors"] = 3
        summarize(p, WORK, BINARY)
        self.assertTrue(p["passed"])
        self.assertEqual(p["udp_errors"]["peer"]["udp.RcvbufErrors"], 4)
        self.assertEqual(p["udp_errors"]["peer"]["udp.other_receive"], 2)
        self.assertEqual(p["udp_errors"]["client"]["udp6.SndbufErrors"], 3)
        p["sender"]["max_lag_ns"] = 10_000_001
        with self.assertRaisesRegex(Inconclusive, "SndbufErrors.*3"):
            summarize(p, WORK, BINARY)

    def test_overload_control(self):
        for fault in (None, "socket", "control", "no loss", "unattributed", "pause"):
            ids = itertools.count()
            controls = []

            def collect(expected):
                p = trial(expected, next(ids))
                if expected["kind"] == "overload":
                    p["sender"].update(sent_in_window=4095, max_lag_ns=10_000_000 + (fault == "pause"))
                    p["sender"]["sent"][-1] -= 1
                    p["receiver"]["flows"][-1].update(sent=511, unique=511)
                    if fault != "no loss":
                        p["receiver"]["flows"][0].update(unique=510, lost=2)
                    if fault == "socket":
                        p["receiver"]["socket_after"] += 2
                    if fault != "unattributed":
                        p["after"]["client"]["counters"]["tun.tx.dropped"] = 2
                elif expected["kind"] == "overload-control":
                    controls.append((expected["rate"], expected["seconds"], expected["packets"]))
                    p["after"]["peer"]["counters"]["card.rx.dropped"] = 1
                    if fault == "control":
                        p["receiver"]["flows"][0].update(unique=511, lost=1)
                elif expected["kind"] == "search" and expected["rate"] > 1024:
                    p["after"]["client"]["counters"]["tun.tx.dropped"] = 1
                return p

            with self.subTest(fault=fault):
                if fault:
                    with self.assertRaises(Inconclusive):
                        results.suite(dict(WORK, case="sweep"), BINARY, collect)
                else:
                    rates = results.suite(dict(WORK, case="sweep"), BINARY, collect)
                    self.assertEqual(controls, [(2046.5, 2, 4093)] * 4)
                    self.assertEqual(rates["64/1/overload_pps"], 2046.5)

    def test_plain_bottleneck(self):
        # The sender writes 4096 packets into the tunnel in two seconds, and 3072 of them arrive.
        for carried, limit, message in ((3072, None, None), (3071, "receiver", "plain path limited"),
                                        (3071, "generator", "generator missed the requested rate")):
            ids, saved = itertools.count(), []

            def collect(expected):
                p = trial(expected, next(ids))
                flows = p["receiver"]["flows"]
                excess = max(0, expected["packets"] - carried * expected["seconds"] // 2)
                if expected["kind"] == "overload":
                    for flow in flows:
                        flow.update(unique=384, lost=128)
                    p["after"]["client"]["counters"]["tun.tx.dropped"] = 1024
                elif expected["kind"] == "search" and expected["rate"] > 1024:
                    flows[0].update(unique=flows[0]["sent"] - 1, lost=1)
                    p["after"]["client"]["counters"]["tun.tx.dropped"] = 1
                elif expected["path"] == "plain":
                    for i, flow in enumerate(flows):
                        missing = (excess + 7 - i) // 8
                        flow["unique"] -= missing
                        if limit == "generator":
                            flow["sent"] -= missing
                            p["sender"]["sent"][i] -= missing
                            p["sender"]["sent_in_window"] -= missing
                        else:
                            flow["lost"] = missing
                            p["receiver"]["socket_after"] += missing
                return p

            with self.subTest(carried=carried, limit=limit):
                if message:
                    with self.assertRaisesRegex(Inconclusive, message):
                        results.suite(dict(WORK, case="sweep"), BINARY, collect, saved.append)
                    self.assertEqual(saved[-1]["kind"], "overload-control")
                else:
                    rates = results.suite(dict(WORK, case="sweep"), BINARY, collect, saved.append)
                    self.assertEqual([rates[f"{size}/{n}/overload_pps"] for size in (64, 1400) for n in (1, 32)], [1536] * 4)

    def test_exact_cost(self):
        def cost(cpu):
            p = trial(dict(kind="fixed", path="direct", rate=500000, seconds=2, size=64, segments=1))
            p["after"]["peer"]["counters"]["daemon_cpu_ns"] = cpu
            return results.scores(p, summarize(p, WORK, BINARY))["peer_ns"]

        base = cost(4_002_000_000)
        edge = cost(4_202_100_000)
        above = cost(4_202_100_001)
        keys = results.primary("direct")
        frozen = compare.freeze(WORK, dict.fromkeys(keys, base), dict.fromkeys(keys, edge))
        self.assertEqual(frozen["primary"], keys)
        for value, expected in ((edge, 0), (above, 1)):
            row = dict(base=base, again=base, candidate=value)
            self.assertEqual(compare.status({"cpu": compare.judge([row] * 6, True)}), expected)

    def test_search_lag(self):
        for fault in ("lag", "unsent"):
            ids = itertools.count()
            failed = []

            def collect(expected):
                point = trial(expected, next(ids))
                if expected["kind"] == "overload":
                    point["receiver"]["flows"][0].update(unique=511, lost=1)
                    point["after"]["client"]["counters"]["tun.tx.dropped"] = 1
                if expected["kind"] in ("search", "confirm") and expected["rate"] > 1024:
                    flow = point["receiver"]["flows"][0]
                    flow.update(unique=flow["sent"] - 1, lost=1)
                    point["after"]["client"]["counters"]["tun.tx.dropped"] = 1
                    if fault == "lag":
                        point["sender"]["max_lag_ns"] = 10_000_001
                    else:
                        point["sender"]["sent_in_window"] -= 1
                        point["sender"]["sent"][-1] -= 1
                        flow = point["receiver"]["flows"][-1]
                        flow.update(sent=flow["sent"] - 1, unique=flow["unique"] - 1)
                return point

            def save(point):
                if point["kind"] == "search" and point.get("passed") is False:
                    self.assertEqual(point["total"]["lost"], 1)
                    self.assertEqual(point["drops"]["client"]["tun.tx.dropped"], 1)
                    self.assertTrue(point["shortfall"])
                    failed.append(point["rate"])

            with self.assertRaisesRegex(Inconclusive, "generator-limited.*1024"):
                results.suite(dict(WORK, case="sweep"), BINARY, collect, save)
            self.assertGreater(failed[0], failed[1])

    def test_search_recovery(self):
        def measure(rate, seconds, kind):
            good = rate <= 1100
            return dict(passed=good, delivered_pps=rate, total=dict(lost=int(not good)), drops={},
                        shortfall=["late"] if rate > 1300 else [])
        low, high = search(measure, 1024)
        self.assertLessEqual(low, 1100)
        self.assertGreater(high, 1100)

    def test_worker_count(self):
        for end in ("sender", "receiver"):
            p = trial()
            p[end]["gomaxprocs"] = 3
            with self.assertRaisesRegex(ValueError, "GOMAXPROCS"):
                summarize(p, WORK, BINARY)

    def test_late_start(self):
        p = trial()
        p["sender"].update(sent_in_window=2047, max_lag_ns=10_000_000, elapsed_ns=2_010_000_000)
        summarize(p, WORK, BINARY)
        self.assertTrue(p["passed"])
        self.assertEqual(p["offered_pps"], 1024)
        p["sender"]["sent_in_window"] = 2049
        with self.assertRaises(ValueError):
            summarize(p, WORK, BINARY)

    def test_count_binding(self):
        def collect(expected):
            p = trial(expected)
            p["packets"] = p["rate"] * p["seconds"] - 1
            p["sender"]["sent"][-1] -= 1
            p["sender"]["sent_in_window"] -= 1
            p["receiver"]["flows"][-1].update(sent=255, unique=255)
            return p

        with self.assertRaisesRegex(ValueError, "wrong trial"):
            results.suite(WORK, BINARY, collect)

    def test_shortfall_before_coverage(self):
        p = trial()
        p["path"] = "ordered"
        p["sender"]["sent"][0] = 0
        p["sender"].update(sent_in_window=1792, max_lag_ns=10_000_001)
        p["receiver"]["flows"][0].update(sent=0, unique=0, late=0, reordered=0, pairs=0)
        with self.assertRaises(Inconclusive):
            summarize(p, WORK, BINARY)
        self.assertEqual(p["unsent"], 256)
        self.assertFalse(p["passed"])

    def test_shortfall(self):
        p = trial()
        p["sender"]["sent_in_window"] -= 1
        p["sender"]["sent"][-1] -= 1
        p["receiver"]["flows"][-1].update(sent=255, unique=255)
        with self.assertRaises(Inconclusive):
            summarize(p, WORK, BINARY)
        self.assertEqual(p["offered_pps"], 1023.5)
        self.assertEqual(p["unsent"], 1)
        self.assertFalse(p["passed"])

    def test_confirmations(self):
        calls = []

        def measure(rate, seconds, kind):
            calls.append((rate, seconds, kind))
            return probe(rate <= 110000, rate)

        low, high = search(measure, 1000)
        self.assertLessEqual(low, 110000)
        self.assertGreater(high, 110000)
        self.assertLessEqual(high / low, 1.02)
        self.assertEqual(calls[-3:], [(low, 60, "confirm")] * 3)

    def test_minimum_rate(self):
        for lowest in (1000, 999):
            confirms = []

            def measure(rate, seconds, kind):
                if kind == "confirm":
                    confirms.append(rate)
                return probe(rate <= (lowest if kind == "confirm" else 1015), rate)

            with self.subTest(lowest=lowest):
                if lowest == 1000:
                    self.assertEqual(search(measure, 2000), (1000, 1015))
                    self.assertEqual(confirms, [1015, 1000, 1000, 1000])
                else:
                    with self.assertRaises(Inconclusive):
                        search(measure, 2000)
                    self.assertEqual(confirms, [1015, 1000])

    def test_achieved(self):
        def measure(rate, seconds, kind):
            return probe(rate <= 100000, 99100)

        with self.assertRaises(Inconclusive):
            search(measure, 100000)
        rates = iter((99950, 99800, 99900))
        low, _ = search(lambda rate, seconds, kind: probe(rate <= 100000,
                        next(rates) if seconds == 60 else rate), 100000)
        self.assertEqual(low, 99800)

    def test_step_down(self):
        confirms = []

        def measure(rate, seconds, kind):
            if seconds == 60:
                confirms.append(rate)
            return probe(rate <= 100000 and (seconds != 60 or len(confirms) > 1), rate)

        low, high = search(measure, 100000)
        self.assertEqual(confirms, [100000, low, low, low])
        self.assertLessEqual(high / low, 1.02)
        with self.assertRaises(Inconclusive):
            search(lambda rate, seconds, kind: probe(seconds < 60 and rate < 100000, rate), 10000)

    def test_last_write(self):
        p = trial()
        p["sender"]["elapsed_ns"] += 1000
        summarize(p, WORK, BINARY)
        self.assertEqual(p["offered_pps"], 1024)
        self.assertEqual(p["delivered_pps"], 1024)
        p["sender"]["sent_in_window"] -= 1
        p["sender"]["sent"][-1] -= 1
        p["receiver"]["flows"][-1].update(sent=255, unique=255)
        with self.assertRaises(Inconclusive):
            summarize(p, WORK, BINARY)

    def test_lag(self):
        p = trial()
        p["sender"]["max_lag_ns"] = 10_000_000
        summarize(p, WORK, BINARY)
        p["sender"]["max_lag_ns"] += 1
        with self.assertRaises(Inconclusive):
            summarize(p, WORK, BINARY)

    def test_probe(self):
        text = "".join(f"[{ts}] reply time={ms} ms\n" for ms, ts in enumerate(
            ("1.999999", "2.000000", "3.999999", "4.000000"), 1)) + "4 packets transmitted"
        with patch.object(packets.time, "time_ns", return_value=3 * 10**9), patch.object(
                subprocess, "Popen") as launch:
            child = launch.return_value.__enter__.return_value
            child.returncode = 0
            child.communicate.return_value = (text, "")
            data = packets.latency(["bound", "ping"], "target", 2 * 10**9, 4 * 10**9)
            self.assertEqual(launch.call_args.args[0][:3], ["bound", "ping", "-D"])
            self.assertEqual(launch.call_args.args[0][-3:], ["-w", "2", "target"])
            self.assertLessEqual(child.communicate.call_args.kwargs["timeout"], 1)
            child.communicate.return_value = ("4 packets transmitted", "")
            silent = packets.latency(["ping"], "target", 2 * 10**9, 4 * 10**9)
        self.assertEqual(data, dict(probe_sent=4, replies=2, rtt_ns=[2000000, 3000000],
                                    reply_ns=[2000000000, 3999999000]))
        self.assertEqual(silent, dict(probe_sent=4, replies=0, rtt_ns=[], reply_ns=[]))
        p = trial()
        p["loaded"]["reply_ns"][-1] += 2 * 10**9
        with self.assertRaises(ValueError):
            summarize(p, WORK, BINARY)

    def test_probe_median(self):
        for samples, middle in (([5], 5), ([6, 5], 5), ([7, 5, 6], 6), ([0], None), ([5, math.nan], None)):
            p = trial()
            start = p["start_ns"]
            p["loaded"].update(probe_sent=3, replies=len(samples), rtt_ns=samples, reply_ns=[start + i for i in range(len(samples))])
            p["after"]["client"]["counters"]["tun.tx.packets"] += 1
            with self.subTest(samples=samples), contextlib.nullcontext() if middle else self.assertRaisesRegex(ValueError, "invalid latency"):
                self.assertEqual(results.scores(p, summarize(p, WORK, BINARY))["rtt_p50_ns"], middle)

    def test_settings(self):
        for role, snap in snapshot().items():
            devices = {role: dict(card="card", tun="tun")}
            work = dict(WORK, platform="pair", devices=devices, configs={role: snap["config"]}, paths="d" * 64)
            snap.update(sources=work["sources"], paths=work["paths"], packets=work["generator"],
                        load=work["placement"]["load"], **devices[role])
            results.verify_inputs(snap, role, work, BINARY)
            for key, value in (("cores", 2), ("replay", 128), ("gro", "on"), ("config", "e" * 64)):
                with self.subTest(role=role, key=key), self.assertRaises(ValueError):
                    results.verify_inputs(snap | {key: value}, role, work, BINARY)

    def test_rekey_drops(self):
        p = trial()
        p["path"] = "rekey"
        p["loaded"].update(old_sa=[1, 2], new_sa=[3, 4], rekey_ns=10, changed_ns=10**9)
        causes = ("tun_reads_truncated_total", "tun_frames_refused_total", "peer_send_failed_total",
                  "receive_dropped_total", "receive_dropped_total.queue")
        for name in causes:
            p["before"]["peer"]["counters"][name] = 4
            p["after"]["peer"]["counters"][name] = 6
        p["receiver"]["socket_after"] += 1
        values = results.scores(p, summarize(p, WORK, BINARY))
        self.assertIn("lost", values)
        self.assertFalse(any("/" in k for k in values))
        self.assertEqual(p["drops"]["peer"], dict.fromkeys(causes, 2) | {"socket": 1})

    def test_rekey_queue(self):
        for frames, error in ((7, None), (6, Failure), (8, Failure)):
            p = trial()
            p["path"] = "rekey"
            p["loaded"].update(old_sa=[1, 2], new_sa=[3, 4], rekey_ns=10, changed_ns=10**9)
            p["receiver"]["flows"][0].update(unique=249, lost=7)
            counters = p["after"]["client"]["counters"]
            counters["tun.tx.packets"] -= frames
            counters.update({"tun.tx.dropped": 5, "tun.queue.dropped": 2})
            with self.subTest(frames=frames), self.assertRaises(error) if error else contextlib.nullcontext():
                self.assertEqual(results.scores(p, summarize(p, WORK, BINARY))["lost"], 7)
                self.assertEqual(p["drops"]["client"], {"tun.tx.dropped": 5, "tun.queue.dropped": 2})

    def test_drops(self):
        p = trial()
        p["after"]["peer"]["counters"]["udp6.RcvbufErrors"] = 5
        summarize(p, WORK, BINARY)
        self.assertTrue(p["passed"])
        self.assertEqual(p["cpu_ns_per_packet"]["client"], 2)
        self.assertEqual(p["in_window_pps"], 1016)
        for key in ("tun.tx.dropped", "tun.queue.dropped"):
            p = trial()
            p["after"]["client"]["counters"][key] = 1
            p["after"]["client"]["counters"]["tun.tx.packets"] -= 1
            summarize(p, WORK, BINARY)
            self.assertFalse(p["passed"])

    def test_drops_outside_the_daemon(self):
        for role, key in (("client", "card.rx.missed"), ("peer", "card.rx.dropped"), ("client", "card.queue.dropped"),
                          ("client", "socket"), ("peer", "socket")):
            for lost in (0, 1):
                p = trial()
                if key == "socket":
                    p["sender" if role == "client" else "receiver"]["socket_after"] += 1
                else:
                    p["after"][role]["counters"][key] = 1
                p["receiver"]["flows"][0].update(unique=256 - lost, lost=lost)
                with self.subTest(role=role, key=key, lost=lost):
                    summarize(p, WORK, BINARY)
                    self.assertEqual(p["passed"], not lost)
                    self.assertEqual(p["drops"][role], {key: 1})

    def test_overload(self):
        ids = itertools.count()

        def collect(expected):
            p = trial(expected, next(ids))
            if expected["kind"] == "overload" or (expected["kind"] == "search" and expected["rate"] > 1024):
                p["after"]["client"]["counters"]["tun.tx.dropped"] = 1
                p["loaded"].update(replies=0, reply_ns=[], rtt_ns=[])
                for flow in p["receiver"]["flows"]:
                    flow["lost"] = flow["sent"] // 2
                    flow["unique"] -= flow["lost"]
            return p

        rates = results.suite(dict(WORK, case="sweep"), BINARY, collect)
        self.assertEqual(rates["64/1/overload_pps"], 1024)
        self.assertEqual(rates["64/1/overload_peer_ns"], 2)
        self.assertEqual(rates["64/1/lossless_pps"], 1024)

    def test_nothing_delivered(self):
        for kind in ("fixed", "overload"):
            ids, saved = itertools.count(), []

            def collect(expected):
                p = trial(expected, next(ids))
                if expected["kind"] == kind:
                    p["loaded"].update(replies=0, reply_ns=[], rtt_ns=[])
                    for flow in p["receiver"]["flows"]:
                        flow.update(unique=0, lost=flow["sent"], late=0, reordered=0, pairs=0)
                return p

            with self.subTest(kind=kind), self.assertRaises(Failure):
                results.suite(dict(WORK, case="sweep"), BINARY, collect, saved.append)
            self.assertEqual((saved[-1]["kind"], saved[-1]["total"]["unique"]), (kind, 0))

    def test_nothing_after_overload(self):
        # The overload point still delivers, and the tunnel never recovers from it. The last case also drops on the card.
        for shortfall, card, kinds in ((0, 0, ["search"]), (1, 0, ["search", "search"]), (0, 1, ["search"])):
            ids, saved = itertools.count(), []

            def collect(expected):
                p = trial(expected, next(ids))
                flows = p["receiver"]["flows"]
                if expected["kind"] == "overload":
                    flows[0].update(unique=511, lost=1)
                    p["after"]["client"]["counters"]["tun.tx.dropped"] = 1
                elif expected["kind"] == "search":
                    for flow in flows:
                        flow.update(unique=0, lost=flow["sent"], late=0, reordered=0, pairs=0)
                    p["sender"]["max_lag_ns"] = 10_000_001 if len(saved) < 4 + shortfall else 0
                    p["after"]["peer"]["counters"]["card.rx.dropped"] = card
                return p

            with self.subTest(shortfall=shortfall, card=card), self.assertRaisesRegex(Failure, "^nothing delivered$"):
                results.suite(dict(WORK, case="sweep"), BINARY, collect, saved.append)
            self.assertEqual([point["kind"] for point in saved[4:]], kinds)

    def test_explained_loss(self):
        # A dropped buffer holds at most 128 packets, so 32 of them can explain why none of 4096 arrived.
        # Drops of the daemon explain nothing, and nothing excuses a fixed point.
        for kind, place, count in itertools.product(("overload", "search", "fixed"), ("card", "socket", "daemon"), (31, 32)):
            explained = kind != "fixed" and place != "daemon" and count == 32
            ids = itertools.count()

            def collect(expected):
                p = trial(expected, next(ids))
                if expected["kind"] == "overload":
                    flow = p["receiver"]["flows"][0]
                    flow.update(unique=flow["sent"] - 1, lost=1)
                    p["after"]["client"]["counters"]["tun.tx.dropped"] = 1
                if expected["kind"] == kind:
                    for flow in p["receiver"]["flows"]:
                        flow.update(unique=0, lost=flow["sent"], late=0, reordered=0, pairs=0)
                    drops = math.ceil(count * expected["packets"] / 4096)
                    if place == "socket":
                        p["receiver"]["socket_after"] += drops
                    else:
                        p["after"]["peer"]["counters"]["card.rx.dropped" if place == "card" else "receive_dropped_total"] = drops
                return p

            work = dict(WORK, case="rekey" if kind == "fixed" else "sweep", rate=4096, overload=8192)
            with self.subTest(kind=kind, place=place, count=count), \
                    self.assertRaisesRegex(*(Inconclusive, "overload|passing") if explained else (Failure, "^nothing delivered$")):
                results.suite(work, BINARY, collect)

    def test_late_probe(self):
        # A launcher can take most of a short window to start.
        with patch.object(packets.time, "time_ns", return_value=10**9), patch.object(packets.subprocess, "Popen", side_effect=AssertionError), \
                patch.object(packets, "control", side_effect=AssertionError):
            for request in (lambda: packets.latency(["ping"], "target", 0, 10**9 + 499_999_999),
                            lambda: packets.status_samples("control.sock", 10**9 + 499_999_999)):
                with self.assertRaisesRegex(ValueError, "missed traffic"):
                    request()

    def test_queue_drops(self):
        # tc lists the children of a multiqueue root too, and the root counts their drops again.
        tree = [dict(kind="mq", root=True, drops=5), dict(kind="fq_codel", parent=":1", drops=2), dict(kind="fq_codel", parent=":2", drops=3)]
        link = dict(mtu=1400, stats64={way: dict(packets=1, dropped=0, errors=0, missed_errors=0) for way in ("rx", "tx")})
        snmp = "Udp: InDatagrams OutDatagrams RcvbufErrors SndbufErrors InErrors\nUdp: 0 0 0 0 0\n"
        snmp6 = "".join(f"Udp6{name} 0\n" for name in ("InDatagrams", "OutDatagrams", "RcvbufErrors", "SndbufErrors", "InErrors"))
        for queues, expected in ((tree, 5), ([dict(kind="noqueue", root=True, drops=0), dict(kind="clsact", parent="ffff:fff1", drops=4)], 4)):
            def command(argv):
                if argv[0] == "cat":
                    return snmp if argv[1].endswith("snmp") else snmp6
                return json.dumps([link] if argv[0] == "ip" else queues)

            with self.subTest(queues=queues):
                self.assertEqual(packets.snapshot(command, "card")["counters"]["card.queue.dropped"], expected)

    def test_no_answers(self):
        for change, message in ((dict(replies=0, reply_ns=[], rtt_ns=[]), "no latency probe replies"),
                                (dict(client_status_ns=[3]), "too few status answers")):
            ids = itertools.count()

            def collect(expected):
                p = trial(expected, next(ids))
                p["loaded"].update(change)
                return p

            with self.subTest(message=message), self.assertRaisesRegex(Failure, message):
                results.suite(WORK, BINARY, collect)

    def test_wrong_way(self):
        work = dict(WORK, placement=WORK["placement"] | {"transit": [1]})
        for path, role, counter in (("forward", "transit", "forwarded_total"), ("exit", "outside", "card.rx.packets")):
            for unique, passing in ((256, 0), (256, 1), (0, 0)):
                p = trial()
                p["path"] = path
                for phase in ("before", "after"):
                    p[phase][role] = dict(snapshot()["peer"], sessions=2, neighbors=2)
                    p[phase][role]["counters"][counter] = 0 if phase == "before" else passing
                for flow in p["receiver"]["flows"]:
                    flow.update(unique=unique, lost=256 - unique, late=0, reordered=0)
                with self.subTest(path=path, unique=unique, passing=passing):
                    if unique and not passing:
                        with self.assertRaisesRegex(ValueError, "no forwarding|no exit"):
                            summarize(p, work, BINARY)
                    else:
                        summarize(p, work, BINARY)
                        self.assertEqual(p["passed"], bool(unique))

    def test_ended_session(self):
        for event, seals in itertools.product((0, 1), (None, 3)):
            p = trial()
            before, after = (p[phase]["client"]["counters"] for phase in ("before", "after"))
            before.update({"peer_send_seal_seconds_count": 9, "peer_send_dropped_total": 4})
            after["ike.session.ended"] = event
            if seals:
                after["peer_send_seal_seconds_count"] = seals
            with self.subTest(event=event, seals=seals), self.assertRaisesRegex(
                    Inconclusive if event else ValueError, "disturbed" if event else "missing counter|invalid counter"):
                summarize(p, WORK, BINARY)

    def test_tun_count(self):
        p = trial()
        p["after"]["client"]["counters"]["tun.tx.packets"] += 1
        with self.assertRaises(Failure):
            summarize(p, WORK, BINARY)
        p["after"]["client"]["counters"]["tun.multicast"] = 1
        summarize(p, WORK, BINARY)
        p["after"]["client"]["counters"]["tun.fragments"] = 1
        with self.assertRaises(Failure):
            summarize(p, WORK, BINARY)

    def test_identity(self):
        for key in ("sha256", "placement", "mtu", "sessions", "neighbors", "instance"):
            p = trial()
            p["after"]["client"][key] = None
            with self.assertRaises(ValueError):
                summarize(p, WORK, BINARY)
        p = trial()
        p["before"]["client"]["gro"] = "on"
        with self.assertRaisesRegex(ValueError, "GRO"):
            summarize(p, WORK, BINARY)
        p = trial()
        p["receiver"]["sha256"] = BINARY
        with self.assertRaises(ValueError):
            summarize(p, WORK, BINARY)
        p = trial()
        p["rate"] += 1
        with self.assertRaises(Inconclusive):
            summarize(p, WORK, BINARY)

    def test_daemon_counters(self):
        # The plain path has no daemon, nor has the host behind an exit.
        for path, role, needed in (("direct", "peer", True), ("plain", "peer", False), ("exit", "outside", False)):
            p = trial()
            p["path"] = path
            for phase, count in (("before", 0), ("after", 1)):
                p[phase].setdefault(role, snapshot()["peer"])["counters"]["card.rx.packets"] = count
                for kind in results.EVENTS:
                    del p[phase][role]["counters"][kind]
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "missing drop") if needed else contextlib.nullcontext():
                summarize(p, WORK, BINARY)

    def test_route_updates(self):
        bed = object.__new__(lab.Lab)
        bed.peer, bed.peer_config, bed.route, bed.socket = dict(cap=dict(route=dict(announce=[]))), "{}", "fd00::/64", str
        bed.peer_path = Path(tempfile.mkdtemp(prefix="packet-rate-")) / "peer.json"
        asked = []

        def control(path, name, body=None):
            asked.append(name)
            if name == "reload":
                return {}, 5
            # The route follows its announcement only at the second request.
            announced = "fd00::/64" in bed.peer_path.read_text()
            return [dict(destination="fd00::/64", metric=96 if announced == (asked[-2] == "routes") else 65535)], 1

        clock = itertools.count(0, 1_000_000)
        with patch.object(lab, "control", control), patch.object(time, "time_ns", lambda: next(clock)), patch.object(time, "sleep"):
            updates = bed.updates(0, 1)
        self.assertEqual([(update["present"], update["answer_ns"]) for update in updates], [(True, 5), (False, 5)])
        self.assertEqual(asked, ["reload", "routes", "routes"] * 2)

    def test_changes(self):
        p = trial()
        p["path"] = "rekey"
        p["loaded"].update(old_sa=[1, 2], new_sa=[1, 2], rekey_ns=10, changed_ns=10**9)
        f = p["receiver"]["flows"][0]
        f.update(unique=255, lost=1)
        counters = summarize(p, WORK, BINARY)
        with self.assertRaises(ValueError):
            results.scores(p, counters)
        p["loaded"]["new_sa"] = [3, 4]
        self.assertEqual(results.scores(p, counters)["lost"], 1)
        p["path"] = "updates"
        with self.assertRaises(Failure):
            summarize(p, WORK, BINARY)
        p["loaded"]["updates"] = []
        with self.assertRaises(ValueError):
            results.scores(p, counters)


class Fixture(unittest.TestCase):
    work = WORK

    def point(self, expected, run, arm):
        return trial(expected, run)

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="packet-rate-"))
        builds = {arm: dict(commit=("b" if arm == "candidate" else "a") * 40, sha256=BINARY) for arm in compare.ARMS}
        self.spec = dict(sets=6, builds=builds, workload=self.work)
        ids = itertools.count()

        def collect(expected):
            p = self.point(expected, next(ids), arm)
            points.append(p)
            return p

        for group, arms in [("preflight", ("base", "again")), *compare.groups(self.spec)]:
            if group == "0":
                self.spec["analysis"] = compare.freeze(self.work, rates, rates)
                (self.root / "set.json").write_text(json.dumps(self.spec))
            for arm in arms:
                points = []
                rates = results.suite(self.work, BINARY, collect)
                path = self.root / f"{group}-{arm}"
                path.mkdir()
                args = dict(case=self.work["case"], diagnostic=self.work["diagnostic"], duration=2, pps=1024, streams=8, gro="off", replay_window=4096,
                            peer="ranet3", overload=2048, cores=1, peer_cores=1,
                            affinity="0", peer_affinity="1", load_affinity="2,3")
                meta = dict(client_sha256=BINARY, workload=self.work, arguments=args)
                active = {role: {k: v for k, v in snap.items() if k not in ("counters", "instance", "sessions", "neighbors")}
                          for role, snap in snapshot().items()}
                if self.work["platform"] == "namespace":
                    (path / "targets.json").write_text(json.dumps({role: role for role in active}))
                    for role in active:
                        active[role]["namespace"] = role
                (path / "metadata.json").write_text(json.dumps(meta))
                (path / "active.json").write_text(json.dumps(active))
                (path / "rates.json").write_text(json.dumps(rates, default=float))
                (path / "points.jsonl").write_text("".join(json.dumps(p, default=float) + "\n" for p in points))
                self.seal(path)

    def seal(self, path):
        (path / "complete").write_text(compare.receipt(path, self.spec))

    def end_early(self, path, reason="peer daemon exited", status=1, trials=0):
        rows = (path / "points.jsonl").read_text().splitlines(keepends=True)
        (path / "points.jsonl").write_text("".join(rows[:trials]))
        if (path / "rates.json").exists():
            (path / "rates.json").rename(path / "rates.json.unwritten")
        (path / "failure.json").write_text(json.dumps(dict(status=status, reason=reason)))
        self.seal(path)

    def code(self):
        with patch("sys.argv", ["compare.py", "--read", str(self.root)]), patch("builtins.print"):
            return compare.main()


class Rekey(Fixture):
    work = dict(WORK, case="rekey")

    def point(self, expected, run, arm):
        p = trial(expected, run)
        if p["path"] == "rekey":
            p["loaded"].update(old_sa=[1, 2], new_sa=[3, 4], rekey_ns=10, changed_ns=10**9)
            if arm == "candidate":
                p["before"]["peer"]["counters"]["receive_dropped_total.queue"] = 1
                p["after"]["peer"]["counters"]["receive_dropped_total.queue"] = 3
                p["after"]["peer"]["counters"]["receive_dropped_total"] = 2
                p["receiver"]["flows"][0].update(unique=128, lost=128, gap_ns=10**9)
        return p

    def test_interruption(self):
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(compare.read(self.root), 1)
        data = json.loads(output.getvalue())
        self.assertEqual(data["metrics"]["64/1/gap_ns"]["verdict"], "regressed")
        self.assertEqual(data["drops"]["0-candidate"]["64/1"]["peer"]["receive_dropped_total.queue"], 2)
        self.assertNotIn("receive_dropped_total.queue", data["drops"]["0-base"]["64/1"]["peer"])


class Evidence(Fixture):
    def test_failed_udp_report(self):
        path = self.root / "0-candidate"
        points = [json.loads(line) for line in (path / "points.jsonl").read_text().splitlines()]
        point = points[-1]
        point["after"]["peer"]["counters"].update({"udp.RcvbufErrors": 4, "udp.InErrors": 4})
        point["receiver"]["flows"][0].update(unique=252, lost=4)
        summarize(point, WORK, BINARY)
        (path / "points.jsonl").write_text("\n".join(json.dumps(p, default=float) for p in points))
        self.end_early(path, "loss or drops at fixed load", trials=len(points))
        with contextlib.redirect_stdout(io.StringIO()) as output, contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(compare.read(self.root), 1)
        report = json.loads(output.getvalue())
        self.assertEqual(report["placement"], WORK["placement"])
        role = report["udp_errors"][path.name][str(point["run"])]["peer"]
        self.assertEqual(role["udp.RcvbufErrors"], 4)
        self.assertEqual(role["udp.other_receive"], 0)

    def test_early_exit(self):
        path = self.root / "failed-start"
        path.mkdir()
        meta = compare.load(self.root / "0-base" / "metadata.json")
        work = dict(WORK, case="forward", placement=WORK["placement"] | {"transit": [4, 5]})
        spec = dict(self.spec, workload=work)
        meta["workload"] = work
        meta["arguments"].update(case="forward", transit_affinity="4,5")
        (path / "metadata.json").write_text(json.dumps(meta))
        (path / "failure.json").write_text(json.dumps(dict(status=1, reason="daemon exited")))
        (path / "targets.json").write_text(json.dumps(dict(client="one", peer="two", transit="two")))
        (path / "complete").write_text(compare.receipt(path, spec))
        with self.assertRaisesRegex(ValueError, "share a network namespace"):
            compare.replay(path, spec, "candidate", "0", compare.Trials())

    def test_transit_receipt(self):
        path = self.root / "failed-transit"
        path.mkdir()
        meta = compare.load(self.root / "0-base" / "metadata.json")
        work = dict(WORK, case="forward", placement=WORK["placement"] | {"transit": [4]})
        spec = dict(self.spec, workload=work)
        meta["workload"] = work
        meta["arguments"].update(case="forward", transit_affinity="4")
        (path / "metadata.json").write_text(json.dumps(meta))
        (path / "failure.json").write_text(json.dumps(dict(status=1, reason="daemon exited")))
        (path / "targets.json").write_text(json.dumps(dict(client="one", peer="two", transit="three")))
        (path / "complete").write_text(compare.receipt(path, spec))
        with self.assertRaisesRegex(ValueError, "two CPUs"):
            compare.replay(path, spec, "candidate", "0", compare.Trials())

    def test_failed_layout(self):
        path = self.root / "0-candidate"
        active = compare.load(path / "active.json")
        (path / "targets.json").write_text(json.dumps(dict(client="same", peer="same")))
        self.end_early(path)
        self.assertEqual(self.code(), 2)
        (path / "targets.json").write_text(json.dumps(dict(client="client", peer="peer")))
        active["peer"]["namespace"] = "client"
        (path / "active.json").write_text(json.dumps(active))
        self.seal(path)
        self.assertEqual(self.code(), 2)

    def test_failed_base_report(self):
        def failed(path, spec, arm, group, trials):
            trials.drops[path.name] = {"peer": 19}
            raise Failure("peer_send_failed")

        work = dict(WORK, case="tcp")
        spec = dict(self.spec, workload=work)
        spec.pop("analysis")
        with patch.object(compare, "replay", failed):
            spec["analysis"] = compare.preflight(self.root, spec, compare.Trials())
            (self.root / "set.json").write_text(json.dumps(spec))
            with contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(compare.read(self.root), 2)
        self.assertTrue(output.getvalue(), "failed base suppressed the drop report")
        data = json.loads(output.getvalue())
        self.assertEqual(data["drops"]["preflight-base"], {"peer": 19})

    def test_failure_report(self):
        row = dict.fromkeys((*compare.DIRECTIONS, "plain-bidir"), 100)
        tcp = dict(WORK, case="tcp")
        self.spec.update(workload=tcp, analysis=compare.freeze(tcp, row, row))
        (self.root / "set.json").write_text(json.dumps(self.spec))

        def replay(path, spec, arm, group, trials):
            trials.drops[path.name] = {"client": 17}
            if group in ("0", "bbr") and arm == "candidate":
                raise Failure("peer_send_failed")
            return 0, row

        with patch.object(compare, "replay", replay), contextlib.redirect_stdout(io.StringIO()) as output, \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(compare.read(self.root), 1)
        self.assertTrue(output.getvalue(), "failed cubic arm suppressed the report")
        report = json.loads(output.getvalue())
        self.assertEqual(report["drops"]["0-candidate"]["client"], 17)
        self.assertEqual(report["bbr"]["failures"]["candidate"], "peer_send_failed")
        self.assertEqual(report["bbr"]["outbound"], {"base": 100})

    def test_diagnostic(self):
        work = dict(WORK, diagnostic=True)
        args = SimpleNamespace(case="direct", output=self.root / "diagnostic", base="base", candidate="candidate",
                               sets=6, diagnostic=True)
        samples = dict.fromkeys(results.primary("direct"), 100)
        groups = []

        def execute(args, path, build, group, work):
            groups.append(group)
            path.mkdir()

        with patch.object(compare, "build", return_value=dict(self.spec["builds"]["base"], binary="daemon")), \
                patch.object(compare, "digest", return_value=BINARY), patch.object(compare, "receipt", return_value="ok"), \
                patch.object(compare.time, "sleep"), patch.object(compare, "replay", return_value=(0, samples)):
            compare.run(args, lambda _: work, execute)
            self.assertEqual(groups, ["preflight", "preflight"])
            with contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(compare.read(args.output), 4)
            report = json.loads(output.getvalue())
            self.assertIn("diagnostic_floors", report)
            self.assertNotIn("primary", report)
            self.assertNotIn("metrics", report)

    def test_diagnostic_replay(self):
        work = dict(WORK, diagnostic=True)
        self.spec.update(workload=work, sets=0, builds={arm: self.spec["builds"][arm] for arm in ("base", "again")})
        self.spec.pop("analysis")
        for arm in ("base", "again"):
            path = self.root / ("preflight-" + arm)
            meta = compare.load(path / "metadata.json")
            meta["workload"] = work
            meta["arguments"]["diagnostic"] = True
            (path / "metadata.json").write_text(json.dumps(meta))
            self.seal(path)
        self.spec["analysis"] = compare.preflight(self.root, self.spec, compare.Trials())
        (self.root / "set.json").write_text(json.dumps(self.spec))
        self.assertEqual(self.code(), 4)
        self.spec["analysis"]["primary"] = results.primary("direct")
        (self.root / "set.json").write_text(json.dumps(self.spec))
        self.assertEqual(self.code(), 2)

    def test_floor_binding(self):
        samples = dict.fromkeys(results.primary("direct"), 100)
        for key in ("rate", "seconds"):
            with self.subTest(key=key), patch.object(compare, "replay", return_value=(0, samples)):
                self.spec["workload"] = WORK | {key: WORK[key] + 1}
                (self.root / "set.json").write_text(json.dumps(self.spec))
                self.assertEqual(self.code(), 2)

    def test_uncovered_pairs(self):
        self.spec["workload"] = dict(WORK, case="ordered", pairs=64, rate=1000, seconds=1)
        (self.root / "set.json").write_text(json.dumps(self.spec))
        with self.assertRaisesRegex(ValueError, "every address pair"):
            compare.read(self.root)

    def test_shared_namespace(self):
        path = self.root / "0-candidate"
        active = compare.load(path / "active.json")
        for snap in active.values():
            snap["namespace"] = "same"
        (path / "active.json").write_text(json.dumps(active))
        self.seal(path)
        self.assertEqual(self.code(), 2)

    def test_copy(self):
        path = self.root / "1-candidate"
        (path / "points.jsonl").write_bytes((self.root / "0-base" / "points.jsonl").read_bytes())
        self.seal(path)
        self.assertEqual(self.code(), 2)

    def test_trial_order(self):
        path = self.root / "0-again"
        raw = (path / "points.jsonl").read_text().splitlines()
        for key in ("start_ns", "run"):
            first = json.loads(raw[0])
            if key == "start_ns":
                first[key] = first["receiver"][key] = first["sender"][key] = 1
            else:
                first[key] = 1
            (path / "points.jsonl").write_text("\n".join([json.dumps(first), *raw[1:]]))
            self.seal(path)
            with self.subTest(key=key):
                self.assertEqual(self.code(), 2)

    def test_frozen_analysis(self):
        self.spec["analysis"]["primary"].pop()
        (self.root / "set.json").write_text(json.dumps(self.spec))
        for path in self.root.glob("[0-9]-*"):
            self.seal(path)
        self.assertEqual(self.code(), 2)

    def test_failed_message(self):
        self.end_early(self.root / "1-candidate", trials=1)
        with contextlib.redirect_stderr(io.StringIO()) as output, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(compare.read(self.root), 1)
        self.assertIn("repeat", output.getvalue())

    def test_contradicted_failure(self):
        path = self.root / "1-candidate"
        rows = (path / "points.jsonl").read_text().splitlines()
        self.end_early(path, "loss or drops at fixed load", trials=len(rows))
        self.assertEqual(self.code(), 2)
        (path / "rates.json.unwritten").rename(path / "rates.json")
        self.seal(path)
        self.assertEqual(self.code(), 2)
        lossy = json.loads(rows[1])
        lossy["receiver"]["flows"][0].update(unique=255, lost=1)
        for points, status, reason, code in ((rows[:1] + [json.dumps(lossy)], 1, "loss or drops at fixed load", 1),
                                             (rows[:1] + [json.dumps(lossy)], 1, "another reason", 2),
                                             (rows[:1] + [json.dumps(lossy)], 3, "loss or drops at fixed load", 2),
                                             (rows[:1] + [json.dumps(lossy), rows[2]], 1, "loss or drops at fixed load", 2)):
            with self.subTest(status=status, reason=reason, points=len(points)):
                (path / "points.jsonl").write_text("\n".join(points))
                self.end_early(path, reason, status, len(points))
                self.assertEqual(self.code(), code)

    def test_failure_without_trial(self):
        path = self.root / "1-candidate"
        whole = (path / "points.jsonl").read_text()
        for status, reason, trials, code in (
                (1, "loss or drops at fixed load", 2, 2), (3, "plain path limited the measurement", 2, 2),
                (1, "peer daemon exited", 0, 1), (1, "peer daemon exited", 2, 1), (3, "peer daemon exited", 2, 2),
                (3, "disturbed by neighbor or session events", 2, 3), (1, "disturbed by neighbor or session events", 2, 2),
                (1, "tunnel path did not converge", 0, 1), (1, "tunnel path did not converge", 2, 2),
                (3, "plain path did not converge", 0, 3), (1, "plain path did not converge", 0, 2),
                (1, "metrics request timed out", 2, 1), (3, "metrics request timed out", 2, 2),
                (1, "rekey did not complete", 1, 2), (1, "reload did not complete", 1, 2)):
            with self.subTest(status=status, reason=reason, trials=trials):
                (path / "points.jsonl").write_text(whole)
                self.end_early(path, reason, status, trials)
                self.assertEqual(self.code(), code)
        self.end_early(path)
        (path / "rates.json.unwritten").rename(path / "rates.json")
        self.seal(path)
        self.assertEqual(self.code(), 2)

    def test_failure_of_path(self):
        for path, reason in (("rekey", "child did not change under load"), ("rekey", "rekey did not complete"),
                             ("updates", "reload did not complete"), ("shuffled-updates", "route change missed its slot")):
            for other in ("plain", "direct", "rekey", "updates", "shuffled-updates"):
                with self.subTest(reason=reason, other=other):
                    expected = other == path or other.endswith("updates") and path.endswith("updates")
                    self.assertEqual(results.unrecorded(dict(status=1, reason=reason), other, False), expected)

    def test_exit_outranks_disturbance(self):
        path = self.root / "1-candidate"
        rows = (path / "points.jsonl").read_text().splitlines()
        disturbed = json.loads(rows[0])
        disturbed["after"]["peer"]["neighbors"] = 0
        lossy = json.loads(rows[1])
        lossy["receiver"]["flows"][0].update(unique=255, lost=1)
        reason = "disturbed, peer lost a session or neighbor"
        for points, status, reason, code in (([disturbed], 3, reason, 3), ([disturbed], 1, "peer daemon exited", 1),
                                             ([disturbed], 1, "another reason", 2), ([disturbed], 3, "peer daemon exited", 2),
                                             ([json.loads(rows[0]), lossy], 1, "peer daemon exited", 2)):
            with self.subTest(status=status, reason=reason, points=len(points)):
                (path / "points.jsonl").write_text("".join(json.dumps(p) + "\n" for p in points))
                self.end_early(path, reason, status, len(points))
                self.assertEqual(self.code(), code)

    def test_failed_settings(self):
        path = self.root / "1-candidate"
        self.end_early(path, trials=1)
        active = compare.load(path / "active.json")
        for change in ({"cores": 9}, {"replay": 128}, {"sha256": "e" * 64}):
            (path / "active.json").write_text(json.dumps(active | {"peer": active["peer"] | change}))
            self.seal(path)
            with self.subTest(change=change):
                self.assertEqual(self.code(), 2)

    def test_unrecorded_failure(self):
        path = self.root / "1-candidate"
        rows = [json.loads(line) for line in (path / "points.jsonl").read_text().splitlines()]
        rows[-1]["receiver"]["flows"][0].update(unique=255, lost=1)
        (path / "points.jsonl").write_text("\n".join(map(json.dumps, rows)))
        self.seal(path)
        self.assertEqual(self.code(), 2)

    def test_bbr(self):
        row = dict.fromkeys((*compare.DIRECTIONS, "plain-bidir"), 100)

        def replay(path, spec, arm, group, *args):
            return 0, dict(row, outbound=50) if (group, arm) == ("bbr", "candidate") else row

        tcp = dict(WORK, case="tcp")
        self.spec.update(workload=tcp, analysis=compare.freeze(tcp, row, row))
        (self.root / "set.json").write_text(json.dumps(self.spec))
        with patch.object(compare, "replay", replay), contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(compare.read(self.root), 0)
        rates = json.loads(output.getvalue())["bbr"]["outbound"]
        self.assertEqual(rates, dict(base=100, candidate=50, change=-50))

    def test_bbr_failed_arm(self):
        row = dict.fromkeys((*compare.DIRECTIONS, "plain-bidir"), 100)
        tcp = dict(WORK, case="tcp")
        self.spec.update(workload=tcp, analysis=compare.freeze(tcp, row, row))
        (self.root / "set.json").write_text(json.dumps(self.spec))

        def replay(path, spec, arm, group, *args):
            if group == "bbr" and arm == "base":
                return 1, "daemon exited"
            return 0, row

        with patch.object(compare, "replay", replay), contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(compare.read(self.root), 0)
        checkpoint = json.loads(output.getvalue())["bbr"]
        self.assertEqual(checkpoint["failures"], {"base": "daemon exited"})
        self.assertEqual(checkpoint["outbound"], {"candidate": 100})

    def tcp_arm(self, name, ids, congestion, failed=0):
        path = self.root / name
        path.mkdir(exist_ok=True)
        meta = compare.load(self.root / "0-base" / "metadata.json")
        meta["workload"] = self.spec["workload"]
        meta["arguments"].update(case="tcp", congestion=congestion)
        (path / "metadata.json").write_text(json.dumps(meta))
        for file in ("targets.json", "active.json"):
            (path / file).write_bytes((self.root / "0-base" / file).read_bytes())
        for key in ("plain-bidir", *compare.DIRECTIONS):
            seq = next(ids)
            start = dict(cookie=str(seq), timestamp=dict(timesecs=seq))
            end = dict(sum_received=dict(bits_per_second=100), sum_received_bidir_reverse=dict(bits_per_second=100))
            (path / f"{key}.json").write_text(json.dumps(dict(start=start, end=end)))
        for phase, suffix in itertools.product(("converged", "final"), ("", "-peer")):
            dropped = failed if phase == "final" and not suffix else 0
            text = (f"ranet3_tun_reads_truncated_total 0\nranet3_peer_send_failed_total {dropped}\n"
                    f"ranet3_peer_send_dropped_total {dropped}\n")
            (path / f"{phase}{suffix}-metrics.txt").write_text(text)
        (path / "tunnel.json").write_text(json.dumps([self.tunnel(), self.tunnel()]))
        return path

    def tunnel(self, **changes):
        return {role: dict(sessions=1, neighbors=1, counters=dict.fromkeys(results.EVENTS, 0)) | changes for role in ("client", "peer")}

    def test_tcp_disturbed(self):
        spec = dict(self.spec, workload=dict(WORK, case="tcp", gomaxprocs=None))
        self.spec = spec
        path = self.tcp_arm("0-candidate", itertools.count(1), "cubic")
        event, lost = "disturbed by neighbor or session events", "disturbed, client lost a session or neighbor"
        ended, down, clean = self.tunnel(counters=dict.fromkeys(results.EVENTS, 1)), self.tunnel(neighbors=0), self.tunnel()
        for after, status, reason, expected in (
                (clean, None, None, 0), (ended, None, None, ValueError), (down, None, None, ValueError), (None, None, None, FileNotFoundError),
                (ended, 3, event, 3), (down, 3, lost, 3), (ended, 1, "peer daemon exited", 1), (None, 1, "peer did not bring up TUN", 1),
                (clean, 3, event, ValueError), (None, 3, event, ValueError), (ended, 1, "degraded tunnel", ValueError),
                (clean, 1, "degraded tunnel", 1)):
            for name in ("tunnel.json", "failure.json"):
                if (path / name).exists():
                    (path / name).rename(path / (name + ".unwritten"))
            if after:
                (path / "tunnel.json").write_text(json.dumps([clean, after]))
            if status:
                (path / "failure.json").write_text(json.dumps(dict(status=status, reason=reason)))
            with self.subTest(after=after, status=status, reason=reason):
                if type(expected) is type:
                    with self.assertRaises(expected):
                        self.seal(path)
                        compare.replay(path, spec, "candidate", "0", compare.Trials())
                    continue
                self.seal(path)
                if expected == 1:
                    with self.assertRaisesRegex(Failure, reason):
                        compare.replay(path, spec, "candidate", "0", compare.Trials())
                    continue
                code, result = compare.replay(path, spec, "candidate", "0", compare.Trials())
                self.assertEqual((code, result if code else len(result)), (expected, reason if expected else 4))

    def test_tcp_single_look(self):
        # One look compares with itself, so only an arm that ended early may have no other.
        spec = self.spec = dict(self.spec, workload=dict(WORK, case="tcp", gomaxprocs=None))
        path = self.tcp_arm("0-candidate", itertools.count(1), "cubic")
        (path / "tunnel.json").write_text(json.dumps([self.tunnel()]))
        self.seal(path)
        with self.assertRaisesRegex(ValueError, "tunnel"):
            compare.replay(path, spec, "candidate", "0", compare.Trials())
        lost = "disturbed, client lost a session or neighbor"
        (path / "tunnel.json").write_text(json.dumps([self.tunnel(neighbors=0)]))
        (path / "failure.json").write_text(json.dumps(dict(status=3, reason=lost)))
        self.seal(path)
        self.assertEqual(compare.replay(path, spec, "candidate", "0", compare.Trials()), (3, lost))

    def test_tcp_ended_counters(self):
        self.spec = dict(self.spec, workload=dict(WORK, case="tcp", gomaxprocs=None))
        path = self.tcp_arm("0-candidate", itertools.count(1), "cubic", failed=7)
        (path / "converged-metrics.txt").rename(path / "converged-metrics.txt.unwritten")
        (path / "converged-metrics.txt").write_text((path / "final-metrics.txt").read_text())
        final = "ranet3_tun_reads_truncated_total 0\n"
        for left in ("", "ranet3_peer_send_failed_total 0\nranet3_peer_send_dropped_total 0\n"):
            (path / "final-metrics.txt").write_text(final + left)
            with self.subTest(left=left):
                with self.assertRaisesRegex(ValueError, "missing or restarted peer_send_failed"):
                    compare.tcp(path, compare.Trials(), False)
                trials = compare.Trials()
                with self.assertRaisesRegex(Inconclusive, "^disturbed$"):
                    compare.tcp(path, trials, False, dict(status=3, reason="disturbed"))
                self.assertEqual(trials.drops, {path.name: {"peer": 0}})
        (path / "final-metrics.txt").write_text(left)
        with self.assertRaisesRegex(ValueError, "missing or restarted tun_reads_truncated"):
            compare.tcp(path, compare.Trials(), False, dict(status=3, reason="disturbed"))

    def test_silent_direction(self):
        self.spec = dict(self.spec, workload=dict(WORK, case="tcp", gomaxprocs=None))
        for direction, error in (("inbound", Failure), ("plain-bidir", ValueError)):
            path = self.tcp_arm("0-candidate", itertools.count(1), "cubic")
            silent = compare.load(path / f"{direction}.json")
            for total in silent["end"].values():
                total["bits_per_second"] = 0
            (path / f"{direction}.json").write_text(json.dumps(silent))
            with self.subTest(direction=direction), self.assertRaises(error):
                compare.tcp(path, compare.Trials(), False)

    def test_failed_tcp_reports(self):
        row = dict.fromkeys((*compare.DIRECTIONS, "plain-bidir"), 100)
        tcp = dict(WORK, case="tcp", gomaxprocs=None)
        self.spec.update(workload=tcp, analysis=compare.freeze(tcp, row, row))
        (self.root / "set.json").write_text(json.dumps(self.spec))
        ids = itertools.count(1)
        cubic = self.tcp_arm("0-candidate", ids, "cubic", failed=7)
        bbr = self.tcp_arm("bbr-candidate", ids, "bbr", failed=5)
        for path in (cubic, bbr):
            (path / "failure.json").write_text(json.dumps(dict(status=1, reason="degraded tunnel")))
            self.seal(path)
        real = compare.replay

        def replay(path, *args):
            return real(path, *args) if path in (cubic, bbr) else (0, row)

        def report():
            with patch.object(compare, "replay", replay), contextlib.redirect_stdout(io.StringIO()) as output, \
                    contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(compare.read(self.root), 1)
            return json.loads(output.getvalue())

        data = report()
        self.assertIn("degraded tunnel", data["failures"][0][2])
        self.assertEqual(data["drops"], {"0-candidate": {"client": 7, "peer": 0}, "bbr-candidate": {"client": 5, "peer": 0}})
        self.assertIn("degraded tunnel", data["bbr"]["failures"]["candidate"])
        self.assertEqual(data["bbr"]["outbound"]["candidate"], 100)

        silent = compare.load(bbr / "bidir.json")
        for total in silent["end"].values():
            total["bits_per_second"] = 0
        (bbr / "bidir.json").write_text(json.dumps(silent))
        with patch.object(compare, "replay", replay), self.assertRaisesRegex(ValueError, "changed or incomplete evidence"):
            compare.read(self.root)
        self.seal(bbr)
        self.assertEqual(report()["bbr"]["bidir"], {"base": 100})

        # The daemon exited during the second direction, before the last counters.
        for name in ("inbound.json", "bidir.json", "final-metrics.txt"):
            (cubic / name).rename(cubic / (name + ".unwritten"))
        for left in ("", json.dumps(dict(error="unable to connect"))):
            (cubic / "outbound.json").write_text(left)
            self.seal(cubic)
            with self.subTest(left=left):
                self.assertEqual(report()["drops"]["0-candidate"], {"peer": 0})

        # A gap, an error or a silent direction hides none of the reports after it.
        silent = compare.load(bbr / "outbound.json")
        silent["end"]["sum_received"]["bits_per_second"] = 0
        (bbr / "outbound.json").rename(bbr / "outbound.json.unwritten")
        for left in (None, dict(error="unable to connect"), silent):
            if left:
                (bbr / "outbound.json").write_text(json.dumps(left))
            self.seal(bbr)
            with self.subTest(left=left):
                data = report()["bbr"]
                self.assertEqual(data["inbound"]["candidate"], 100)
                self.assertEqual(data["outbound"], {"base": 100})

        # Reused reports are refused in a failed arm too.
        for name in ("inbound.json", "plain-bidir.json"):
            kept = (bbr / name).read_bytes()
            (bbr / name).write_bytes((cubic / "plain-bidir.json").read_bytes())
            self.seal(bbr)
            with self.subTest(name=name), patch.object(compare, "replay", replay), contextlib.redirect_stderr(io.StringIO()), \
                    self.assertRaisesRegex(ValueError, "reused run identity"):
                compare.read(self.root)
            (bbr / name).write_bytes(kept)

    def test_bbr_drop(self):
        row = dict.fromkeys((*compare.DIRECTIONS, "plain-bidir"), 100)
        tcp = dict(WORK, case="tcp")
        self.spec.update(workload=tcp, analysis=compare.freeze(tcp, row, row))
        (self.root / "set.json").write_text(json.dumps(self.spec))
        ids = itertools.count(1)
        for arm in ("base", "candidate"):
            path = self.tcp_arm("bbr-" + arm, ids, "bbr", failed=int(arm == "candidate"))
            self.seal(path)

        real = compare.replay

        def replay(path, spec, arm, group, *args):
            if group == "bbr":
                return real(path, spec, arm, group, *args)
            return 0, row

        with patch.object(compare, "replay", replay), contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(compare.read(self.root), 0)
        checkpoint = json.loads(output.getvalue())["bbr"]
        self.assertIn("peer_send_failed", checkpoint["failures"]["candidate"])
        self.assertEqual(checkpoint["outbound"]["candidate"], 100)

    def test_tcp_drops(self):
        path = self.root / "tcp"
        path.mkdir()
        for seq, key in enumerate(("plain-bidir", *compare.DIRECTIONS), 1):
            start = dict(cookie=str(seq), timestamp=dict(timesecs=seq))
            end = dict(sum_received=dict(bits_per_second=100), sum_received_bidir_reverse=dict(bits_per_second=100))
            (path / f"{key}.json").write_text(json.dumps(dict(start=start, end=end)))
        for phase, suffix in itertools.product(("converged", "final"), ("", "-peer")):
            count = 4 if phase == "final" else 1
            text = ("ranet3_tun_reads_truncated_total 0\nranet3_peer_send_failed_total 0\n"
                    f"ranet3_peer_send_dropped_total {count}\n")
            (path / f"{phase}{suffix}-metrics.txt").write_text(text)
        trials = compare.Trials()
        compare.tcp(path, trials, False)
        self.assertEqual(trials.drops["tcp"], {"client": 3, "peer": 3})
        final = path / "final-metrics.txt"
        original = final.read_text()
        for counter in ("peer_send_failed", "tun_reads_truncated"):
            final.write_text(original.replace(counter + "_total 0", counter + "_total 1"))
            with self.assertRaisesRegex(Failure, counter):
                compare.tcp(path, compare.Trials(), False)

    def test_convergence(self):
        for broken, error, code in ((2, Inconclusive, 3), (9, Failure, 1)):
            def run(command, **kwargs):
                return SimpleNamespace(returncode=int(command[-1] == broken))

            def wait(test, message, error=RuntimeError):
                if not test():
                    raise error(message)

            fixture = lab.Lab(SimpleNamespace(case="direct"), run, None, wait, WORK, 1, {"nsenter": "nsenter"})
            fixture.pids = {}
            fixture.plain = range(3)
            fixture.destination = 9
            path = self.root / "0-candidate"
            with self.subTest(broken=broken):
                with self.assertRaises((Failure, Inconclusive)) as raised:
                    fixture.measure(1)
                self.assertIs(type(raised.exception), error)
                self.end_early(path, str(raised.exception), results.record_failure(path, raised.exception))
                self.assertEqual(self.code(), code)

    def test_missing_trials(self):
        self.assertEqual(self.code(), 0)
        path = self.root / "0-candidate"
        (path / "points.jsonl").write_text("")
        self.seal(path)
        self.assertEqual(self.code(), 2)

    def test_invalid_shapes(self):
        path = self.root / "0-again"
        for value in ([], {"unknown": 1}):
            (path / "rates.json").write_text(json.dumps(value))
            self.seal(path)
            self.assertEqual(self.code(), 2)
        self.spec["workload"] = dict(WORK, case="unknown")
        (self.root / "set.json").write_text(json.dumps(self.spec))
        self.assertEqual(self.code(), 2)

    def test_mutated_trial(self):
        path = self.root / "0-again"
        rows = (path / "points.jsonl").read_text().splitlines()
        rows[0], rows[1] = rows[1], rows[0]
        (path / "points.jsonl").write_text("\n".join(rows))
        self.assertEqual(self.code(), 2)
        self.seal(path)
        self.assertEqual(self.code(), 2)

    def test_partial_scores(self):
        for path in self.root.glob("*-*"):
            if path.is_dir():
                (path / "rates.json").write_text(json.dumps({"64/1/client_ns": 100}))
                self.seal(path)
        self.assertEqual(self.code(), 2)

    def test_failed_arm(self):
        for arm, expected in (("candidate", 1), ("again", 2)):
            self.end_early(self.root / f"1-{arm}")
            self.assertEqual(self.code(), expected)
        with patch.object(compare, "read", side_effect=RuntimeError()):
            self.assertEqual(self.code(), 2)

    def test_changed_workload(self):
        path = self.root / "0-candidate"
        meta = compare.load(path / "metadata.json")
        meta["workload"]["receiver"] = BINARY
        (path / "metadata.json").write_text(json.dumps(meta))
        self.seal(path)
        self.assertEqual(self.code(), 2)


class Pair(Fixture):
    work = dict(WORK, platform="pair", configs=dict.fromkeys(("client", "peer"), "c" * 64), paths="d" * 64,
                devices={role: dict(card="card", tun="tun") for role in ("client", "peer")})
    names = itertools.count()

    def snapshot(self):
        ends = snapshot()
        for role, snap in ends.items():
            snap.update(sources=self.work["sources"], paths=self.work["paths"], packets=self.work["generator"],
                        load=self.work["placement"]["load"], **self.work["devices"][role])
            snap["counters"]["busy_ns"] = 0
        return ends

    def point(self, expected, run, arm):
        p = trial(expected, run)
        for phase in ("before", "after"):
            for role, snap in self.snapshot().items():
                snap["counters"].update(p[phase][role]["counters"])
                snap["counters"]["busy_ns"] = 0 if phase == "before" else 1000
                p[phase][role] = snap
        return p

    def failed_run(self, arm, current, error=None):
        paths = self.root / "paths.json"
        paths.write_text("{}")
        args = SimpleNamespace(paths=paths, sender="client", receiver="peer")

        def launcher(command, **kwargs):
            role, _, action = command
            if action in ("select", "release"):
                return b""
            if action in ("selection", "snapshot"):
                return json.dumps(self.snapshot()[role])
            if action == "instance":
                return json.dumps(current if role == "peer" else {"instance": [1, 2]})
            raise subprocess.CalledProcessError(1, command)

        def fail(*args):
            if error:
                raise error
            launcher(["peer", "", "status"])

        dest = self.root / f"failure-{next(self.names)}"
        with patch.object(subprocess, "check_output", launcher), patch.object(packets, "record", fail):
            pair.execute(args, dest, self.spec["builds"][arm], "0", self.work)
        record = compare.load(dest / "failure.json")
        self.end_early(self.root / f"0-{arm}", record["reason"], record["status"])
        return self.code()

    def test_release(self):
        paths = self.root / "paths.json"
        paths.write_text("{}")
        args = SimpleNamespace(paths=paths, sender="client", receiver="peer")
        names = itertools.count()
        for fault, error in ((None, None), ("select", subprocess.CalledProcessError), ("record", SystemExit),
                             ("trial", None), ("release", subprocess.CalledProcessError)):
            running, released = set(), []

            def launcher(command, **kwargs):
                role, _, action = command
                if action == "release":
                    released.append(role)
                    running.discard(role)
                if (action, role) in ((fault, "peer"), ("select", "peer" if fault == "select" else None)):
                    raise subprocess.CalledProcessError(1, command)
                if action == "select":
                    running.add(role)
                if action == "selection":
                    return json.dumps(self.snapshot()[role] if role in running else {"exited": True})
                return b""

            def record(*args):
                self.assertEqual(running, {"client", "peer"})
                if fault == "record":
                    sys.exit(143)
                if fault == "trial":
                    raise Failure("loss or drops at fixed load")

            with self.subTest(fault=fault), patch.object(subprocess, "check_output", launcher), \
                    patch.object(packets, "record", record):
                context = self.assertRaises(error) if error else contextlib.nullcontext()
                with context:
                    try:
                        pair.execute(args, self.root / f"release-{next(names)}", self.spec["builds"]["base"], "0", self.work)
                    except ValueError as raised:
                        self.assertEqual((fault, str(raised)), ("select", "peer daemon did not start"))
                        raise subprocess.CalledProcessError(1, "select") from raised
                self.assertEqual(sorted(released), ["client", "peer"])
                self.assertEqual(running, set())

    def test_pair_disturbed(self):
        paths = self.root / "paths.json"
        paths.write_text(json.dumps(dict(plain=[], direct=[])))
        args = SimpleNamespace(paths=paths, sender="client", receiver="peer")

        def launcher(command, **kwargs):
            role, _, action = command
            if action in ("select", "release"):
                return b""
            snap = self.snapshot()[role]
            snap["counters"].update(busy_ns=1000, daemon_cpu_ns=1000)
            if action == "snapshot" and role == "peer":
                snap.update(sessions=0, neighbors=0)
            return json.dumps(snap)

        def exercise(work, data, pairs, send, receive, observe, loaded):
            return dict(trial(data), before=self.snapshot(), after=observe())

        def record(path, work, daemon, measure):
            results.suite(work, daemon, measure)

        dest = self.root / "disturbed"
        with patch.object(subprocess, "check_output", launcher), patch.object(packets, "record", record), \
                patch.object(packets, "exercise", exercise), patch.object(pair, "describe", return_value=self.work):
            pair.execute(args, dest, self.spec["builds"]["candidate"], "0", self.work)
        record = compare.load(dest / "failure.json")
        self.assertEqual(record["status"], 3)
        self.assertIn("disturbed", record["reason"])

    def test_pair_exit(self):
        self.assertEqual(self.code(), 0)
        self.assertEqual(self.failed_run("candidate", {"exited": True}), 1)
        self.assertEqual(self.failed_run("base", {"exited": True}), 2)

    def test_pair_restart(self):
        self.assertEqual(self.failed_run("candidate", {"instance": [1, 3]}), 1)

    def test_pair_exit_outranks_disturbance(self):
        disturbed = Inconclusive("disturbed by neighbor or session events")
        for current, code in (({"instance": [1, 2]}, 3), ({"exited": True}, 1), ({"instance": [1, 3]}, 1)):
            with self.subTest(current=current):
                self.assertEqual(self.failed_run("candidate", current, disturbed), code)

    def test_pair_exit_ends_sender(self):
        with subprocess.Popen(["true"], stdout=subprocess.PIPE, bufsize=0) as sender:
            with self.assertRaises(Exception) as ended:
                packets.read_line(sender, 10)
        self.assertEqual(self.failed_run("candidate", {"exited": True}, ended.exception), 1)
        with self.assertRaisesRegex(RuntimeError, "packet process ended"):
            self.failed_run("candidate", {"instance": [1, 2]}, ended.exception)

    def test_pair_changed_settings(self):
        paths = self.root / "paths.json"
        paths.write_text(json.dumps(dict(plain=[], direct=[])))
        args = SimpleNamespace(paths=paths, sender="client", receiver="peer")
        for change, message in (({}, None), ({"gro": "on"}, "GRO"), ({"paths": "e" * 64}, "pair settings")):
            dest = self.root / f"changed-{next(self.names)}"

            def launcher(command, **kwargs):
                role, _, action = command
                if action in ("select", "release"):
                    return b""
                snap = self.snapshot()[role]
                if action == "snapshot" and role == "peer":
                    snap.update(change, neighbors=0)
                return json.dumps(snap)

            def record(path, work, daemon, measure):
                measure(dict(trial(), packets=2048))

            with self.subTest(change=change), patch.object(subprocess, "check_output", launcher), \
                    patch.object(packets, "record", record), patch.object(pair, "describe", return_value=self.work), \
                    patch.object(packets, "worker", side_effect=lambda *args: contextlib.nullcontext()):
                with self.assertRaisesRegex(ValueError, message) if message else contextlib.nullcontext():
                    pair.execute(args, dest, self.spec["builds"]["candidate"], "0", self.work)
                if not message:
                    self.assertEqual(compare.load(dest / "failure.json")["status"], 3)

    def test_pair_changed_settings_outrank_exit(self):
        paths = self.root / "paths.json"
        paths.write_text(json.dumps(dict(plain=[], direct=[])))
        args = SimpleNamespace(paths=paths, sender="client", receiver="peer")
        gone, again = {"exited": True}, {"instance": [1, 3]}
        for seen, current in ((gone, gone), (again, again), ({}, gone), ({}, again)):
            def launcher(command, **kwargs):
                role, _, action = command
                if action in ("select", "release"):
                    return b""
                if action == "instance":
                    return json.dumps(current if role == "client" else {"instance": [1, 2]})
                snap = self.snapshot()[role]
                if action == "snapshot":
                    snap.update(seen if role == "client" else {"gro": "on"})
                return json.dumps(snap)

            def record(path, work, daemon, measure):
                measure(dict(trial(), packets=2048))

            with self.subTest(seen=seen, current=current), patch.object(subprocess, "check_output", launcher), \
                    patch.object(packets, "record", record), patch.object(pair, "describe", return_value=self.work), \
                    patch.object(packets, "worker", side_effect=lambda *args: contextlib.nullcontext()):
                self.assertEqual(self.judged(args, self.root / f"both-{next(self.names)}"), 2)

    def test_pair_stalled_daemon(self):
        paths = self.root / "paths.json"
        paths.write_text(json.dumps(dict(plain=[], direct=[])))
        args = SimpleNamespace(paths=paths, sender="client", receiver="peer")
        stalled = {"failure": "status request timed out"}
        for action, change, code in (("selection", {}, 1), ("selection", {"gro": "on"}, 2),
                                     ("snapshot", {}, 1), ("snapshot", {"gro": "on"}, 2), ("status", {}, 1)):
            def launcher(command, **kwargs):
                role, _, asked, *_ = command
                if asked in ("select", "release"):
                    return b""
                if asked == "latency":
                    return json.dumps(dict(probe_sent=1, replies=1))
                if asked == action and role == "client":
                    return json.dumps(stalled)
                snap = self.snapshot()[role]
                return json.dumps([1, 2] if asked == "status" else snap | (change if asked == action else {}))

            def exercise(work, data, pairs, send, receive, observe, loaded):
                observe()
                loaded(0, 1)

            def record(path, work, daemon, measure):
                measure(dict(trial(), packets=2048))

            with self.subTest(action=action, change=change), patch.object(subprocess, "check_output", launcher), \
                    patch.object(packets, "record", record), patch.object(packets, "exercise", exercise), \
                    patch.object(pair, "describe", return_value=self.work):
                self.assertEqual(self.judged(args, self.root / f"stalled-{next(self.names)}"), code)
        with patch.object(pair, "endpoint", side_effect=Failure("status request timed out")), patch.object(compare, "load"), \
                patch("sys.argv", ["pair.py", "end", "settings", "status", "1"]), contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(pair.main(), 0)
        self.assertEqual(json.loads(output.getvalue()), stalled)

    def test_launcher_fault(self):
        with self.assertRaises(subprocess.CalledProcessError):
            self.failed_run("candidate", {"instance": [1, 2]})

    def judged(self, args, dest):
        try:
            pair.execute(args, dest, self.spec["builds"]["candidate"], "0", self.work)
        except (subprocess.CalledProcessError, ValueError):
            self.assertFalse((dest / "failure.json").exists())
            return 2
        record = compare.load(dest / "failure.json")
        self.end_early(self.root / "0-candidate", record["reason"], record["status"])
        return self.code()

    def select_error(self, state):
        paths = self.root / "paths.json"
        paths.write_text("{}")
        args = SimpleNamespace(paths=paths, sender="client", receiver="peer")
        dest = self.root / "select"

        def launcher(command, **kwargs):
            role, _, action = command
            if action == "release":
                return b""
            if action == "select":
                if state == "empty":
                    return b""
                raise subprocess.CalledProcessError(1, command)
            if state in ("absent", "empty"):
                return json.dumps({"exited": True})
            snap = self.snapshot()[role]
            snap["neighbors"] = 0
            if state == "wrong" and role == "peer":
                snap["cores"] += 1
            return json.dumps(snap)

        with patch.object(subprocess, "check_output", launcher):
            return self.judged(args, dest)

    def test_empty_selection(self):
        self.assertEqual(self.select_error("empty"), 2)

    def test_no_neighbors(self):
        text = "ranet3_sessions 0\n# TYPE ranet3_babel_neighbor_up gauge\n"
        self.assertEqual(packets.topology(text), dict(sessions=0, neighbors=0))
        for text in ("ranet3_sessions 0\n", "# TYPE ranet3_sessions gauge\nranet3_babel_neighbor_up 1\n"):
            with self.assertRaises(ValueError):
                packets.topology(text)
        own = ("peer_send_failed", "peer_send_dropped")
        text = "".join(f"# TYPE ranet3_{name}_total counter\n" + ("" if name in own else f"ranet3_{name}_total 3\n")
                       for name in (*results.DROPS, "esp_inbound_packets"))
        counters = packets.metrics(text)
        self.assertEqual([counters[name + "_total"] for name in (*own, "receive_dropped")], [0, 0, 3])
        for name in (*own, "receive_dropped"):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, name):
                packets.metrics("\n".join(line for line in text.splitlines() if name not in line or
                                          name == "receive_dropped" and line.startswith("#")))

    def test_select_unstarted(self):
        self.assertEqual(self.select_error("absent"), 2)

    def test_select_unconverged(self):
        self.assertEqual(self.select_error("live"), 1)

    def test_select_settings(self):
        self.assertEqual(self.select_error("wrong"), 2)

    def test_local_launcher(self):
        for name in ("here", "elsewhere"):
            path = self.root / name / "launcher"
            path.parent.mkdir()
            path.write_text(f"#!{sys.executable}\nprint({name!r})\n")
            path.chmod(0o755)
        started = []

        def run(args, describe, execute):
            started.extend(subprocess.check_output([launcher], text=True).strip() for launcher in (args.sender, args.receiver))

        argv = ["pair.py", "unused", "--sender", "./launcher", "--receiver", "launcher", "--paths", "paths.json"]
        with contextlib.chdir(self.root / "here"), patch.dict(os.environ, PATH=str(self.root / "elsewhere")), patch("sys.argv", argv), \
                patch.object(compare, "stop_on_signals"), patch.object(compare, "run", run), patch.object(compare, "read", return_value=0):
            self.assertEqual(pair.main(), 0)
        self.assertEqual(started, ["here", "here"])

    def test_control_pid(self):
        with patch.object(pair.socket, "socket"), patch.object(packets, "peer_pid", return_value=7), patch.object(
                packets, "instance", return_value=[7, 9]) as lookup:
            self.assertEqual(pair.endpoint({"control": "control.sock"}, "instance"), {"instance": [7, 9]})
            lookup.assert_called_once_with(7)

    def test_endpoint(self):
        settings = dict(control="control.sock", card="card", tun="tun", packets=__file__, paths=__file__)
        answers = dict(status=dict(tun="tun", mtu=1400), metrics="ranet3_sessions 1\nranet3_babel_neighbor_up 0\n")
        with patch.object(pair.socket, "socket"), patch.object(packets, "peer_pid", return_value=7), \
                patch.object(packets, "instance", return_value=[7, 9]), patch.object(packets, "settings", return_value=dict(gro="off")), \
                patch.object(packets, "control", side_effect=lambda path, name, pid: (answers[name], 0)), \
                patch.object(packets, "snapshot", return_value=dict(counters={})), patch.object(os, "sysconf", return_value=100), \
                patch.object(Path, "read_text", return_value="cpu 1 2 3 4 5 6 7 8\n"), \
                patch.object(os, "sched_getaffinity", return_value={3, 2}, create=True):
            selected, seen = (pair.endpoint(settings, action) for action in ("selection", "snapshot"))
            self.assertEqual({key: selected[key] for key in ("gro", "sessions", "neighbors", "mtu", "instance", "load")},
                             dict(gro="off", sessions=1, neighbors=0, mtu=1400, instance=[7, 9], load=[2, 3]))
            self.assertEqual((seen["counters"], seen["load"], "gro" in seen), ({"busy_ns": 19 * 10**7}, [2, 3], False))
            answers["status"]["tun"] = "other"
            with self.assertRaisesRegex(ValueError, "different tunnel"):
                pair.endpoint(settings, "selection")


if __name__ == "__main__":
    unittest.main()
