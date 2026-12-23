# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

import concurrent.futures
import ipaddress
import json
import os
import random
import time

from packets import control, exercise, latency, record, snapshot, status_samples
from results import DIVERSE, Failure, Inconclusive, digest, load_cpus, require, verify_namespaces


def converge(wait_for, test, message):
    wait_for(test, message, timeout=30, error=Failure)


def targets(pids):
    roles = {name: os.readlink(f"/proc/{pid}/ns/net") for name, pid in pids.items()}
    verify_namespaces(roles)
    return roles


def namespaces(daemons):
    return targets({name: proc.pid for name, proc in daemons.items()})


class Lab:
    def __init__(self, args, run, start, wait_for, work, peer_pid, commands):
        self.args = args
        self.run = run
        self.start = start
        self.wait_for = wait_for
        self.work = work
        self.commands = commands
        self.peer_pid = peer_pid
        self.gateway = [commands["nsenter"], "-t", str(peer_pid), "-n"]
        self.ends = {}

    def bound(self, *command):
        # Like the daemons, it ends with this process, also in the middle of traffic.
        return [self.commands["setpriv"], "--pdeathsig", "KILL", *command]

    def prepare(self, document):
        if self.args.case != "forward":
            return
        data = json.loads(document.read_text())
        peer = data["nodes"][1]
        endpoint = peer["endpoints"][0]
        self.relay = peer["name"].rsplit("/", 1)[0] + "/transit"
        self.port = endpoint["port"] + 1
        # Keep the original veth pair for the plain control.
        subnet = ipaddress.ip_network((endpoint["address"], 30), strict=False)
        self.relay_ip = subnet.broadcast_address + 2
        self.add_transit(data["nodes"])
        transit = dict(endpoint, id="3", port=self.port, address=str(self.relay_ip))
        data["nodes"].append(dict(peer, name=self.relay, endpoints=[transit]))
        document.write_text(json.dumps(data, sort_keys=True, separators=(",", ":")))

    def namespace(self, name):
        ns = self.start(["unshare", "--net", self.commands["sleep"], "infinity"], name)
        self.wait_for(lambda: os.readlink(f"/proc/{ns.pid}/ns/net") != os.readlink("/proc/self/ns/net"),
                      f"{name} namespace did not start")
        prefix = [self.commands["nsenter"], "-t", str(ns.pid), "-n"]
        self.run([*prefix, self.commands["ip"], "link", "set", "lo", "up"])
        return ns.pid, prefix

    def add_transit(self, nodes):
        pid, self.hop = self.namespace("middle")
        self.transit_pid = pid
        links = (([], "uplink", "left"), (self.gateway, "downlink", "right"))
        for index, (prefix, outer, inner) in enumerate(links):
            addr = self.relay_ip + index + 1
            nodes[index]["endpoints"][0]["address"] = str(addr)
            self.run(["ip", "link", "add", outer, "type", "veth", "peer", "name", inner])
            self.run(["ip", "link", "set", inner, "netns", pid])
            if prefix:
                self.run(["ip", "link", "set", outer, "netns", self.peer_pid])
            for ns, dev, local, remote in ((prefix, outer, addr, self.relay_ip), (self.hop, inner, self.relay_ip, addr)):
                self.run([*ns, self.commands["ip"], "addr", "add", local, "peer", f"{remote}/32", "dev", dev])
                self.run([*ns, self.commands["ip"], "link", "set", dev, "up"])
                if self.args.gro:
                    self.run([*ns, self.commands["ethtool"], "-K", dev, "gro", self.args.gro])

    def configure_peer(self, path, metrics_url, profile_url):
        peer = json.loads(path.read_text())
        network = ipaddress.ip_network(peer["cap"]["route"]["announce"][0])
        self.destination = network[1]
        self.plain = ipaddress.ip_network((int(network[0]) + network.num_addresses, network.prefixlen))
        self.route = ipaddress.ip_network((int(self.plain[0]) + network.num_addresses, network.prefixlen))
        self.receiver = self.gateway
        self.peer_path = path
        self.peer = peer
        self.peer_config = path.read_text()
        self.ends["peer"] = (self.gateway, "gateway0", peer["link"]["tun"], metrics_url)
        if self.args.case == "exit":
            self.add_exit()
            peer["cap"]["egress"] = {"advertise": [str(self.route)]}
            path.write_text(json.dumps(peer))
        if self.args.case != "forward":
            return
        relay = json.loads(path.read_text())
        relay["node"] = self.relay
        relay["link"].update(port=self.port, endpoints=[{"serial": "3", "family": "ip4"}], tun="ranet2")
        relay["dial"] = {"to": [peer["node"] + ":1"]}
        relay["cap"].pop("route")
        relay["cap"]["transit"] = {}
        config = self.args.output / "transit.json"
        config.write_text(json.dumps(relay))
        state = self.args.output / "transit-state"
        state.mkdir(mode=0o700)
        url = f"{self.relay_ip}:9671"
        command = [self.args.client, "daemon", "--config", config, "--state-dir", state,
                   "--metrics", url]
        cpus = ",".join(map(str, self.work["placement"]["transit"]))
        command = [self.commands["taskset"], "-c", cpus, *command]
        self.transit = self.start(command, "transit", env=dict(os.environ, GOMAXPROCS=str(self.args.cores)))
        self.ends["transit"] = (self.hop, ("left", "right"), relay["link"]["tun"], url)
        self.ends["peer"] = (self.gateway, "downlink", peer["link"]["tun"], metrics_url)

    def add_exit(self):
        self.run(["sysctl", "-qw", "net.ipv6.conf.all.forwarding=1"], gateway=True)
        pid, self.receiver = self.namespace("outside")
        self.run(["ip", "link", "add", "outside", "type", "veth", "peer", "name", "sink"], gateway=True)
        self.run(["ip", "link", "set", "sink", "netns", pid], gateway=True)
        for prefix, dev, ip in ((self.gateway, "outside", self.route[1]), (self.receiver, "sink", self.route[2])):
            self.run(prefix + [self.commands["ip"], "link", "set", dev, "up"])
            self.run(prefix + [self.commands["ip"], "addr", "add", f"{ip}/64", "dev", dev, "nodad"])
        self.run(self.receiver + [self.commands["ip"], "-6", "route", "add", "default", "via", self.route[1]])

    def configure_client(self, path, metrics_url, pid):
        client = json.loads(path.read_text())
        self.source = ipaddress.ip_interface(client["cap"]["route"]["announce"][0]).ip
        card = "uplink" if self.args.case == "forward" else "client0"
        self.ends["client"] = ([], card, client["link"]["tun"], metrics_url)
        self.pids = {"peer": pid}
        if self.args.case == "forward":
            self.pids["transit"] = self.transit.pid
            client["dial"]["to"] = [self.relay + ":3"]
        if self.args.case in DIVERSE:
            client["cap"]["route"]["announce"] = [str(ipaddress.ip_network((self.source, 64), strict=False))]
        path.write_text(json.dumps(client))

    def socket(self, role):
        return self.args.output / (role + "-control") / "control.sock"

    def loaded(self, path, start, seconds):
        if path == "plain":
            return {}
        end = start + seconds * 10**9
        with concurrent.futures.ThreadPoolExecutor() as pool:
            probe = pool.submit(latency, self.bound(self.commands["ping"]), self.destination, start, end)
            status = {role: pool.submit(status_samples, self.socket(role), end) for role in self.ends}
            data = {}
            for role in self.ends:
                runtime, _ = control(self.socket(role), "debug/runtime")
                state, _ = control(self.socket(role), "status")
                data[role] = dict(heap_alloc=runtime["heap_alloc"], goroutines=runtime["goroutines"],
                                  queues=state["queues"])
            if path == "rekey":
                def active():
                    sessions, _ = control(self.socket("client"), "sessions")
                    current = [[s["local_spi"], s["remote_spi"]] for s in sessions if s["active"]]
                    require(len(current) < 2, "different topology")
                    if not current:
                        raise Failure("rekey did not complete")
                    return current[0]

                old = active()
                time.sleep(max(0, (start + seconds * 500_000_000 - time.time_ns()) / 1e9))
                _, elapsed = control(self.socket("client"), "rekey", {"all": True})
                new = active()
                if old == new or time.time_ns() >= end:
                    raise Failure("child did not change under load")
                data.update(old_sa=old, new_sa=new, rekey_ns=elapsed, changed_ns=time.time_ns() - start)
            if path.endswith("updates"):
                data["updates"] = self.updates(start, seconds)
            for role, samples in status.items():
                data[role + "_status_ns"] = samples.result()
            return data | probe.result()

    def updates(self, start, seconds):
        events = []
        for index in range(2 * seconds):
            due = start + index * 500_000_000
            time.sleep(max(0, (due - time.time_ns()) / 1e9))
            present = index % 2 == 0
            peer = json.loads(json.dumps(self.peer))
            if present:
                peer["cap"]["route"]["announce"].append(str(self.route))
            self.peer_path.write_text(json.dumps(peer) if present else self.peer_config)
            asked = time.time_ns()
            _, elapsed = control(self.socket("peer"), "reload", {})
            while True:
                routes, _ = control(self.socket("client"), "routes")
                seen = any(r["destination"] == str(self.route) and r["metric"] < 65535 for r in routes)
                now = time.time_ns()
                if seen == present:
                    break
                # The daemons have the whole half second, also when the file was written late.
                if now >= asked + 500_000_000:
                    raise Failure("route change missed its slot")
                time.sleep(0.01)
            if now >= due + 500_000_000:
                raise Inconclusive("route change seen after its slot")
            events.append(dict(present=seen, answer_ns=elapsed, observed_ns=now - start))
        return events

    def observe(self, plain):
        data = {}
        for role, (prefix, card, tun, url) in self.ends.items():
            if plain and role == "transit":
                continue

            def command(argv):
                return self.run(prefix + [self.commands[argv[0]], *argv[1:]], timeout=5).stdout

            if plain:
                card = "client0" if role == "client" else "gateway0"
            data[role] = snapshot(command, card, tun, self.socket(role), self.pids[role])
        if not plain and self.args.case == "exit":
            def outside(argv):
                return self.run(self.receiver + [self.commands[argv[0]], *argv[1:]], timeout=5).stdout
            data["outside"] = snapshot(outside, "sink")
        return data

    def measure(self, pid, gone):
        self.pids["client"] = pid
        for i, card in enumerate(("client0", "gateway0")):
            self.run(["ip", "addr", "add", f"{self.plain[i+1]}/64", "dev", card, "nodad"], gateway=bool(i))
        count = 64 if self.args.case in DIVERSE else 1
        for index in range(1, count):
            for role, base in (("client", self.source), ("peer", self.destination)):
                self.run(["ip", "addr", "add", f"{base+index}/128", "dev", self.ends[role][2], "nodad"],
                         gateway=role == "peer")
        if count > 1:
            network = ipaddress.ip_network((self.source, 64), strict=False)
            self.run(["ip", "route", "add", network, "dev", self.ends["peer"][2]], gateway=True)
        if self.args.case == "exit":
            self.destination = self.route[2]
            self.run(["ip", "route", "add", self.route, "dev", self.ends["client"][2]])
        for name, target, error in (("plain", self.plain[2], Inconclusive), ("tunnel", self.destination, Failure)):
            self.wait_for(lambda: self.run(["ping", "-c", "1", "-W", "1", target], check=False).returncode == 0,
                          f"{name} path did not converge", error=error)
        pairs = [{"from": str(self.source+i), "to": str(self.destination+i)} for i in range(count)]
        if self.args.case.startswith("shuffled"):
            random.Random(0).shuffle(pairs)
        plain = [{"from": str(self.plain[1]), "to": str(self.plain[2])}]
        sender, receiver = load_cpus(self.work["placement"]["load"])

        def pin(cpus):
            return [self.commands["taskset"], "-c", ",".join(map(str, cpus))]

        def point(data):
            bare = data["path"] == "plain"
            send = self.bound(*pin(sender), self.args.packets, "send")
            receive = self.bound(*(self.gateway if bare else self.receiver), *pin(receiver), self.args.packets, "receive")
            return exercise(self.work, data, plain if bare else pairs, send, receive, lambda: self.observe(bare),
                            lambda start, seconds: self.loaded(data["path"], start, seconds))

        record(self.args.output, self.work, digest(self.args.client), point, gone)
