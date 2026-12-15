# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

# the script of the check, which default.nix puts after start.py, STREAM, the command of stream.py, and HELLO, each node's Babel
# Hello interval in seconds
# the two ends run on kernels of their own, so no time of one is ever taken from a time of the other, only a difference of two
# readings of one clock

import json
from datetime import datetime
from typing import Callable

LEAD = 100
SECOND = 1_000_000_000
WAIT = dt.timedelta(seconds=90)
# POLL is how long a wait sleeps between two reads of the machines, short beside the Hello interval a route change follows
POLL = 0.05
# FLAP is how long a short flap holds the link down, the design's short flap
FLAP = 2
# FLAP_MOST is the longest a short flap may hold before it fails, short of the earliest an end can time a silent neighbor out,
# 3.5 Hello intervals after a Hello it sent up to 15/16 of an interval before the flap
FLAP_MOST = 5 * HELLO / 2
# QUEUED bounds how long before a route change a datagram the change dropped was sent, far past any wait in a sender's queue,
# which its delay control holds near its target, and short of the time a fault holds between its two changes
QUEUED = SECOND
# STRAY bounds what crosses the transit node in a run besides each of the run's datagrams once: the few of the run before still
# on their way, and the errors a closed socket sends back for them and for this run's last, where a loop repeats each datagram
# it holds until its TTL runs out
STRAY = LEAD


class End(NamedTuple):
    machine: QemuMachine
    node: str
    overlay: str
    lan: str


class Fault(NamedTuple):
    name: str
    # each runs at the end at_other names, the faulted one or the other
    apply: str
    undo: str
    at_other: bool
    # the faulted end's side of the link while the fault holds, as its kernel reads it
    up: bool
    addressed: bool
    # the key of network.changed the faulted end's watch records the fault by, with the link as its value, none where nothing signals it
    removed: str | None
    # whether the faulted end also loses what the other sends it
    deaf: bool
    # whether the fault is undone FLAP after it was made, whatever either end did meanwhile, where any other holds until both
    # ends send through the transit node
    flap: bool


class Loss(NamedTuple):
    first: int
    last: int
    # sender runs from the first lost send to the last, on the sender's clock
    sender: tuple[int, int]
    # receiver runs on the receiver's clock from when the run's first datagram was due to the arrival of the datagram after it
    # it was due as long after the read its silence began at as it was sent after that read's datagram, and never past the
    # span's end
    receiver: tuple[int, int]
    # gap is the time between the sends of the two datagrams around the run, on the sender's clock
    gap: int
    # silence is the longest the receiver read nothing between its reads of the two datagrams around the run, on its clock and in
    # the order it read them, none where the later was read first
    silence: int


class Reading(NamedTuple):
    sent: int
    lost: int
    duplicated: int
    reordered: int
    # losses leaves out what a stream lost before its first arrival or after its last, which lost counts
    losses: list[Loss]


class Drops:
    """the packets one node itself dropped ahead of a send, by neighbor, from when it was made to its last sample
    what was queued to a neighbor as a route turned from it is among them, and so is what its delay control shed, which the
    control socket does not tell apart"""

    def __init__(self, machine: QemuMachine) -> None:
        self.machine = machine
        self.last = self.read()
        self.counted: dict[str, int] = {}

    def read(self) -> dict[str, int]:
        drops: dict[str, int] = {}
        for neighbor in json.loads(self.machine.succeed("ranet3 neighbors --json")):
            drops[neighbor["peer"]] = drops.get(neighbor["peer"], 0) + neighbor["dropped"]
        return drops

    def sample(self) -> dict[str, int]:
        now = self.read()
        for peer, count in now.items():
            was = self.last.get(peer)
            # a neighbor new since the read before, or made anew below its count there, counts from zero
            self.counted[peer] = self.counted.get(peer, 0) + (count - was if was is not None and count >= was else count)
        self.last = now
        return self.counted


ends = [
    End(node1, "org-a/node-1", "192.0.2.1", "198.51.100.1"),
    End(node2, "org-b/node-2", "192.0.2.2", "198.51.100.2"),
]
TRANSIT = "org-d/node-4"

# what a kernel drops on its way in reads as lost on the way, where a drop on the way out would fail the sender's write
# each command is formatted with the faulted end's address, so its braces are doubled
SILENCE = "nft 'table netdev silent {{ chain loss {{ type filter hook ingress device \"lan0\" priority 0; policy accept; meta protocol ip drop; }}; }}'"
LINK_DOWN, LINK_UP = "ip link set lan0 down", "ip link set lan0 up"
faults = [
    Fault("silent loss", SILENCE, "nft delete table netdev silent", at_other=True, up=True, addressed=True, removed=None, deaf=False, flap=False),
    Fault("link down", LINK_DOWN, LINK_UP, at_other=False, up=False, addressed=True, removed="ipv4_links_removed", deaf=True, flap=False),
    Fault(
        "address removed", "ip address del {lan}/25 dev lan0", "ip address add {lan}/25 dev lan0",
        at_other=False, up=True, addressed=False, removed="ipv4_links_changed", deaf=True, flap=False,
    ),
    Fault("short flap", LINK_DOWN, LINK_UP, at_other=False, up=False, addressed=True, removed="ipv4_links_removed", deaf=True, flap=True),
]


def until(what: str, done: Callable[[], bool]) -> None:
    deadline = time.monotonic() + WAIT.total_seconds()
    while not done():
        assert time.monotonic() < deadline, f"timed out waiting for {what}"
        time.sleep(POLL)


def now(end: End) -> tuple[int, int]:
    """the monotonic and the wall clock of the end"""
    mono, wall = end.machine.succeed(f"{STREAM} now").split()
    return int(mono), int(wall)


def via(end: End, other: End) -> str:
    """the node end sends other's traffic to"""
    for route in json.loads(end.machine.succeed("ranet3 routes --json")):
        if route["destination"] == f"{other.overlay}/32" and "from" not in route:
            return route.get("via", "").split(":")[0]
    return ""


def direct() -> bool:
    return via(ends[0], ends[1]) == ends[1].node and via(ends[1], ends[0]) == ends[0].node


def through_transit() -> bool:
    return via(ends[0], ends[1]) == TRANSIT and via(ends[1], ends[0]) == TRANSIT


def events(end: End, kind: str) -> list[dict]:
    return [json.loads(line) for line in end.machine.succeed(f"ranet3 debug events --json --kind {kind}").splitlines()]


def forwarded() -> int:
    return json.loads(node4.succeed("ranet3 status --json"))["transit"]["forwarded"]


def held_as(end: End, link: dict) -> tuple[bool, bool]:
    """whether link, end's side of the link as `ip -j address` reads it, is up, and whether it holds end's address"""
    return "UP" in link["flags"], any(address.get("local") == end.lan for address in link.get("addr_info", []))


def link_state(end: End) -> tuple[bool, bool]:
    [link] = json.loads(end.machine.succeed("ip -j address show dev lan0"))
    return held_as(end, link)


def carried(run: str, what: str) -> None:
    """waits until each end read a datagram the other sent LEAD after now"""
    targets = [int(end.machine.succeed(f"wc -l < /tmp/{run}/sent")) + LEAD for end in ends]
    for end, target in zip(ends, reversed(targets)):
        until(f"{end.node} to read the other end's datagram {target} at {what}", lambda: int((end.machine.succeed(f"tail -n 1 /tmp/{run}/arrived") or "-1").split()[0]) >= target)


def read(run: str, sender: End, receiver: End, last: int) -> Reading:
    """what became of the first last datagrams sender sent, read in the order receiver read them"""
    sent = [int(line) for line in sender.machine.succeed(f"cat /tmp/{run}/sent").splitlines()[:last]]
    arrivals = [(seq, at) for seq, at in (map(int, line.split()) for line in receiver.machine.succeed(f"cat /tmp/{run}/arrived").splitlines()) if seq < last]
    # where each datagram's first copy stands among the arrivals
    index: dict[int, int] = {}
    duplicated = reordered = 0
    highest = -1
    for i, (seq, _) in enumerate(arrivals):
        if seq in index:
            duplicated += 1
            continue
        index[seq] = i
        reordered += seq < highest
        highest = max(highest, seq)
    losses = []
    before = -1
    for seq in range(last):
        if seq not in index:
            continue
        first = before + 1
        if before >= 0 and first < seq:
            arrived = arrivals[index[seq]][1]
            silence, due = 0, arrived
            for (heard, since), (_, at) in zip(arrivals[index[before] : index[seq]], arrivals[index[before] + 1 : index[seq] + 1]):
                if at - since > silence:
                    silence, due = at - since, min(since + sent[first] - sent[heard], arrived) if heard < first else since
            losses.append(Loss(first, seq - 1, (sent[first], sent[seq - 1]), (due, arrived), sent[seq] - sent[before], silence))
        before = seq
    return Reading(last, sum(seq not in index for seq in range(last)), duplicated, reordered, losses)


def during(losses: list[Loss], fault: tuple[int, int], clock: Callable[[Loss], tuple[int, int]]) -> Loss | None:
    """the longest loss that overlaps the fault on the clock, so a stray loss ahead of a fault never stands for it"""
    across = [loss for loss in losses if clock(loss)[0] <= fault[1] and clock(loss)[1] >= fault[0]]
    return max(across, key=lambda loss: loss.last - loss.first, default=None)


def unaccounted(reading: Reading, switches: list[tuple[int, str]], dropped: dict[str, int]) -> int:
    """how many datagrams no route change of their sender accounts for, as handoffReading.unaccounted reads them in the Go lab
    a change drops what was queued to the neighbor it left, all of it sent before the change, so a run of loss a change made lies
    ahead of it and starts less than QUEUED ahead of it, and the runs at the changes away from one neighbor take no more than the
    packets the sender dropped there"""
    left = dict(dropped)
    count = reading.lost
    for loss in reading.losses:
        for at, neighbor in switches:
            if at <= loss.sender[1] or at - loss.sender[0] >= QUEUED:
                continue
            taken = min(loss.last - loss.first + 1, left.get(neighbor, 0))
            left[neighbor] = left.get(neighbor, 0) - taken
            count -= taken
            break
    return count


def turns(end: End, other: End, since: int, clocks: tuple[int, int]) -> list[tuple[int, dict]]:
    """each route change end made toward other from since on, on end's clock, with its event"""
    found = []
    for event in events(end, "babel.route.selected"):
        # an event carries the wall clock, which the pair of readings places on the monotonic one
        at = clocks[0] + round((datetime.fromisoformat(event["at"]).timestamp() - clocks[1] / SECOND) * SECOND)
        if at >= since and event["attrs"]["route"] == f"{other.overlay}/32":
            found.append((at, event))
    return found


def left(end: End, other: End, since: int, clocks: tuple[int, int]) -> int | None:
    """when, from since on and on end's clock, it first sent other's traffic through the transit node"""
    return next((at for at, event in turns(end, other, since, clocks) if event["peer"].startswith(f"{TRANSIT}:")), None)


def switches(end: End, other: End, since: int, clocks: tuple[int, int]) -> list[tuple[int, str]]:
    """each route change end made toward other from since on, with the neighbor it left
    the daemon sets the route before it records the change, so each is timed after the datagrams it dropped were sent"""
    return [(at, event["attrs"].get("from", "")) for at, event in turns(end, other, since, clocks)]


def measure(number: int, fault: Fault | None, place: int) -> None:
    faulted, other = ends[place], ends[1 - place]
    run = f"run-{number}"
    name = f"{fault.name} at {faulted.node}" if fault else "no fault"
    with subtest(name):
        until("each end to send to the other over the link", direct)
        before = [len(events(end, "network.changed")) for end in ends]
        through = forwarded()
        began = [now(end)[0] for end in ends]
        drops = [Drops(end.machine) for end in ends]
        for end, peer in zip(ends, reversed(ends)):
            end.machine.succeed(f"mkdir /tmp/{run} && systemd-run --unit={run} --working-directory=/tmp/{run} {STREAM} run {end.overlay} {peer.overlay} {number}")
        # each end sends once both hold their sockets
        for end in ends:
            end.machine.wait_until_succeeds(f"test -e /tmp/{run}/arrived", timeout=WAIT)
        for end in ends:
            end.machine.succeed(f"touch /tmp/{run}/go")
        for end in ends:
            end.machine.wait_until_succeeds(f"test -s /tmp/{run}/sent && test -s /tmp/{run}/arrived", timeout=WAIT)
        carried(run, "the start")
        # an end can turn from the link after the run before ended, by the Hellos a flap cost it, and a fault is read from the path
        # the ends have with none
        until("each end to send to the other over the link as the fault is made", direct)

        start = [now(end)[0] for end in ends]
        held = None
        # each end's clock right before the undo of a fault held until both ends left the link, the latest a route change counts
        # as made under it
        undoing: list[int] = []
        if fault is None:
            carried(run, "no fault")
        else:
            at = other if fault.at_other else faulted
            apply, undo = fault.apply.format(lan=faulted.lan), fault.undo.format(lan=faulted.lan)
            if fault.flap:
                # one command of the faulted end's holds the link down for FLAP and times it there, whatever the test's own reads take
                output = at.machine.succeed(f"cat /proc/uptime; {apply}; ip -j address show dev lan0; sleep {FLAP}; {undo}; cat /proc/uptime").splitlines()
                held = float(output[-1].split()[0]) - float(output[0].split()[0])
                assert held <= FLAP_MOST, f"the flap held the link down {held:.2f} s, past the {FLAP_MOST} s a short flap may"
                under = {place: held_as(faulted, json.loads(output[1])[0])}
            else:
                at.machine.succeed(apply)
                under = {i: link_state(end) for i, end in enumerate(ends)}
            for i, state in under.items():
                want = (fault.up, fault.addressed) if i == place else (True, True)
                assert state == want, f"under the fault {ends[i].node}'s kernel holds the link up and addressed {state}, want {want}"
            if not fault.flap:
                if fault.removed:
                    until(f"{faulted.node}'s watch to record the fault", lambda: len(events(faulted, "network.changed")) > before[place])
                until("each end to send through the transit node", through_transit)
                carried(run, "the fault")
                for counter in drops:
                    counter.sample()
                undoing = [now(end)[0] for end in ends]
                at.machine.succeed(undo)
            if fault.removed:
                def back() -> bool:
                    changes = events(faulted, "network.changed")[before[place]:]
                    return bool(changes) and changes[-1]["attrs"].get("ipv4_added") == faulted.lan

                until(f"{faulted.node}'s watch to record the address back", back)
        end_ = [now(end)[0] for end in ends]
        until("each end to send to the other over the link again", direct)
        carried(run, "the end of the fault")
        counts = [int(end.machine.succeed(f"wc -l < /tmp/{run}/sent")) for end in ends]
        carried(run, "the end of the traffic")
        for end in ends:
            end.machine.succeed(f"systemctl stop {run}")

        total = sum(int(end.machine.succeed(f"wc -l < /tmp/{run}/sent")) for end in ends)
        sent = read(run, faulted, other, counts[place])
        heard = read(run, other, faulted, counts[1 - place])
        changes = [events(end, "network.changed")[was:] for end, was in zip(ends, before)]
        through = forwarded() - through
        dropped = [counter.sample() for counter in drops]
        clocks = [now(end) for end in ends]
        assert not changes[1 - place], f"{other.node}'s watch recorded the other end's fault: {changes[1 - place]}"
        assert through <= total + STRAY, f"{TRANSIT} carried {through} datagrams, past the {total} the ends sent and {STRAY} more"
        assert sent.duplicated + heard.duplicated == 0, f"{sent.duplicated} and {heard.duplicated} datagrams arrived again"
        if fault is None:
            assert (sent.lost, heard.lost, changes[place], through) == (0, 0, [], 0), f"a run without a fault lost {sent} and {heard}, recorded {changes[place]} and went through {TRANSIT} {through} times"
            print(f"{name}: {counts} datagrams, none lost, {sent.reordered} and {heard.reordered} out of order")
            return
        if fault.removed:
            first, last = changes[place][0]["attrs"], changes[place][-1]["attrs"]
            assert (first.get(fault.removed), first.get("ipv4_removed"), last.get("ipv4_added")) == ("lan0", faulted.lan, faulted.lan), (
                f"{faulted.node}'s watch recorded {changes[place]}, want first {fault.removed} lan0 with its address removed and last the address back"
            )
        else:
            assert not changes[place], f"{faulted.node}'s watch recorded a fault nothing signals: {changes[place]}"
        loss = during(sent.losses, (start[place], end_[place]), lambda loss: loss.sender)
        deaf = during(heard.losses, (start[place], end_[place]), lambda loss: loss.receiver)
        assert loss is not None, f"what {faulted.node} sent was lost nowhere across its fault: {sent}"
        assert deaf is not None or not fault.deaf, f"what {other.node} sent was lost nowhere across the fault: {heard}"
        # a node drops what it had queued to a neighbor as its route turns from it, and nothing else is lost where the fault
        # leaves the traffic alone
        if not fault.deaf:
            turned = switches(other, faulted, began[1 - place], clocks[1 - place])
            missing = unaccounted(heard, turned, dropped[1 - place])
            assert missing == 0, f"{missing} datagrams {other.node} sent were lost at no route change of its own, which were {turned} with the drops {dropped[1 - place]}: {heard}"

        # each figure is a difference of two readings of one clock, so none can be longer than the run
        took = clocks[place][0] - began[place]
        figures = {f"nothing from {faulted.node} for": loss.silence}
        if fault.deaf and deaf is not None:
            figures[f"nothing from {other.node} for"] = deaf.silence
        # each end leaves the link while the fault holds, on its own clock, but where it is a flap
        for i, since in ((place, start[place]), (1 - place, loss.receiver[0])):
            moved = left(ends[i], ends[1 - i], start[i], clocks[i])
            assert fault.flap or (moved is not None and moved <= undoing[i]), (
                f"{ends[i].node} sent none of {ends[1 - i].node}'s traffic through {TRANSIT} while the fault held, which was undone at {undoing[i]} on its clock: it first did at {moved}"
            )
            if moved is not None:
                figures[f"{ends[i].node} left the link after"] = moved - since
        for what, figure in figures.items():
            assert 0 <= figure <= took, f"{what} {figure / SECOND:.3f} s of a run of {took / SECOND:.3f} s"
        print(
            f"{name}: " + ", ".join(f"{what} {figure / SECOND:.3f} s" for what, figure in figures.items())
            + (f", held {held:.2f} s" if held is not None else "")
            + f", {sent.lost} of {sent.sent} and {heard.lost} of {heard.sent} lost, {sent.reordered} and {heard.reordered} out of order,"
            + f" {through} of {total} through {TRANSIT}, {dropped[place]} and {dropped[1 - place]} dropped by the ends"
        )


began = time.monotonic()
start_machines()
for machine in machines:
    machine.wait_for_unit("ranet3.service")
booted = time.monotonic()
clocks = [now(end)[0] for end in ends]
print(f"the two ends' clocks read {clocks[0] / SECOND:.3f} s and {clocks[1] / SECOND:.3f} s")
measure(0, None, 0)
for i, fault in enumerate(faults):
    for place in range(len(ends)):
        measure(1 + 2 * i + place, fault, place)
print(f"{booted - began:.0f} s to boot and {time.monotonic() - booted:.0f} s of runs")
for machine in machines:
    print(machine.name, machine.succeed("free -m").splitlines()[1])
