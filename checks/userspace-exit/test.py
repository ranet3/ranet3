# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

import difflib
import json
import re
import shlex
from sys import argv

MAIN = (
    "TestUserspaceExitPassesTheExitBehaviorSuite",
    "TestUserspaceExitPassesTheSuiteOverALoopbackCarrier",
    "TestEchoRequestTheHostRefusesIsCounted",
    "TestEchoRequestTheHostFindsNoWayForIsAnswered",
    "TestEchoMappingLastsFromTheRequestThatLeft",
    "TestEchoMappingKeepsTheTimeOfARequestThatLeftPastARefusal",
    "TestEchoMappingTimeMovesOnlyOn",
    "TestEchoMappingOutlivesAPassAsItsRequestLeaves",
    "TestEchoMappingEndsAMinuteAfterItsLastEcho",
    "TestEchoReplyTooLargeForItsBufferIsDropped",
    "TestIdleEchoMappingsHoldNoBuffer",
    "TestEchoReplyKeepsAMappingNoRequestLeftFrom",
    "TestFragmentedEchoWithATCPFlowOpenReachesTheRelayOnce",
    "TestServersErrorReachesTheLeafsSocket",
    "TestEveryErrorOfADestinationReachesTheLeafsSocket",
    "TestLeafErrorReachesTheServerThroughRaw",
    "TestUserspaceExitUnderAndroidsProfileFailsOnlyItsLimits",
    "TestICMPv6ErrorOfUnknownTypeReachesTheLeaf",
    "TestExtensionIsPayloadWhereTheKernelLacksTheOption",
    "TestLeafConnectionIsRelayedBothWaysThroughPrepare",
    "TestWithdrawalResetsEachRelayedConnection",
    "TestMappingUnderAutoIsKeptForEachRoutesSource",
    "TestServersCloseReachesTheLeafPastASoftError",
    "TestErrorBeforeTheDialsQueueClosesEndsNothing",
    "TestResetBeforeTheDialsQueueClosesIsWhatTheCloseReturns",
    "TestResetAfterASoftErrorIsWhatTheCloseReturns",
    "TestResetAfterBytesAndFINBeforeTheDialsQueueClosesIsWhatTheCloseReturns",
    "TestResetAfterTheCloseTookALiveErrnoIsWhatItReturns",
    "TestEndedConnectionWhoseCloseReturnsAPortTakenErrnoIsNotDialedAgain",
    "TestAbortedTimeWaitResetIsDroppedByTheLeafInSynSent",
    "TestReconnectInTimeWaitCompletesBeforeItsSynTimesOut",
    "TestLeafDatagramsAreRelayedThroughPrepare",
    "TestDatagramWithDFIsAnsweredTooBigPastThePath",
    "TestIPv6DatagramIsFragmentedOnlyWhereItsLeafFragmentedIt",
    "TestDestinationReadsOnPastEveryReceiveError",
    "TestDatagramLeavesPastAPendingError",
    "TestDatagramTheHostRefusesIsWrittenTwice",
    "TestDatagramTheHostsFirewallRejectsIsWrittenOnce",
    "TestRefusedDatagramsErrorQuotesItsOwnLength",
    "TestJumbogramReplyIsDroppedAsTruncated",
    "TestWithdrawalEndsEveryMapping",
    "TestMappingKeepsALowPortLowWithinItsSearch",
    "TestHairpinComesFromTheSendersOwnAddress",
    "TestMappingUnderAutoLeavesEachLinkFromItsOwnAddress",
    "TestMappingWhoseAddressTheHostGaveUpEndsAtItsNextSendAlone",
    "TestMappingWhoseAddressTheHostHoldsLivesPastARefusedSend",
    "TestMappingOnAClassAddressTheHostGaveUpEndsByItsTimer",
    "TestMappingsAreTheModelsAcrossTwoRoutesAddresses",
    "TestDatagramPastThePathIsWrittenOnce",
    "TestDatagramIsWrittenNoMoreThanFourTimes",
    "TestReaderWaitingPastAReceiveErrorHoldsNoBuffer",
)
PHONE = "TestUserspaceExitPassesTheSuiteUnderAndroidsProfile"
FLOW = "TestFlowHoldsAtMostItsBoundsAtRestAndRelayed"
EXTENSION = "TestEveryErrorOfADestinationReachesTheLeafsSocket/extension"
# selected tests that open ICMP datagram sockets without letting the namespace allow them, so they run in a namespace of
# their own that allows root's group, and the main namespace stays as the other tests need it
ECHO = (
    "TestEchoMappingEndsAMinuteAfterItsLastEcho",
    "TestEchoReplyTooLargeForItsBufferIsDropped",
    "TestIdleEchoMappingsHoldNoBuffer",
)
EXTENSION_SYSCTLS = (
    "/proc/sys/net/ipv4/icmp_errors_extension_mask",
    "/proc/sys/net/ipv6/icmp/errors_extension_mask",
)
EXCLUDED = {
    "TestUserspaceExitPassesTheSuiteOverTheCarrier": "requires the two-host rig's carrier and control descriptors",
    "TestUserspaceExitHostOverTheCarrier": "requires the rig's link and peer variables",
    **{name: "requires RANET3_EXIT_BENCH and a root TUN rig" for name in (
        "TestBenchOneFlowAtTheWindow",
        "TestBenchBytesPerConnection",
        "TestBenchBytesPerUDPFlow",
        "TestBenchBytesPerTimeWait",
        "TestBenchResidentAtFullRate",
        "TestBenchCopiesWhileDialing",
        "TestBenchTrickleIntoClosedWindow",
        "TestBenchConnectionRate",
    )},
}
OPTIONAL_SKIPS = {
    "TestEchoRequestWhoseMappingClosedIsRefusedAsWithdrawn": "non-root may lack ICMP datagram sockets",
    "TestEchoIdentifiersAreTheModels": "non-root may lack ICMP datagram sockets",
    "TestFlowsLineFiguresAreWhatAdmissionHolds": "non-root may lack ICMP datagram sockets",
}



def guest_command(*args):
    return "python3 " + shlex.quote(guest) + " " + " ".join(shlex.quote(arg) for arg in args)


FLOW_COST_LINE = (r"(ipv[46]): a flow carrying a mapping holds at rest \d+ bytes of heap and \d+ of stack, "
                  r"\d+ in all, and once its readers relayed \d+ and \d+, \d+ in all")
TIME = r"\d+(?:\.\d+)?(?:ns|\u00b5s|ms|s)"
# the leaf's kernel drops the exit's reset in SYN-SENT and sends its SYN again 2 jiffies later unless the exit has answered
# the first. It does so once, and a third SYN waits for the initial timeout of 1 second, past the 900ms the test allows.
SYNS = r"[12] SYNs"
# an exit that never answers the first SYN completes each reconnect on the second, so in each family at least half of the
# RECONNECTS that each of these tests makes have to take one SYN. The tests number them from 0, and each has to be recorded
# once.
RECONNECTING = (
    "TestAbortedTimeWaitResetIsDroppedByTheLeafInSynSent",
    "TestReconnectInTimeWaitCompletesBeforeItsSynTimesOut",
)
RECONNECTS = 20
# the only tests that may log a reconnect or the summary of theirs
RECONNECTED = tuple(f"{name}/{family}" for name in RECONNECTING for family in ("ipv4", "ipv6"))
GO_MESSAGES = {
    "carrier_linux_test.go": r"rig: carrier echo after " + TIME,
    "limit.go": (r"the spare address opened its \d+ flows 128 at a time in " + TIME
                 + r", its longest batch in " + TIME + r" of the 5s a batch may take"),
    "mappings.go": (r"declared in RFC 5382 section 4\.3 \(REQ-3\), RFC 5382 section 7\.2 \(REQ-8\), "
                    r"RFC 5382 section 4\.2 \(REQ-2a\): the exit ends the leaf's TCP and opens its own toward "
                    r"the server, so no connection from outside reaches a leaf"),
    "nat.go": (r"(?:declared in RFC 5382 section 4\.3 \(REQ-4\), RFC 5382 section 4\.2 \(REQ-2a\): "
               r"a SYN from outside meets the host's own TCP, which resets a port no socket holds"
               r"|declared in RFC 4787 section 4\.2\.1 \(REQ-3\): an app may bind no port below 1024, "
               r"so a mapping takes one the host gives)"),
    "phone_linux_test.go": r"the phone arm's process:",
    "rows.go": (r"(?:declared in RFC 6888 section 3 \(REQ-1\), RFC 5508 section 6 \(REQ-8\), "
                r"RFC 4443 section 3\.1: the exit carries TCP, UDP and echo through its own sockets "
                r"and answers every other protocol with code 13"
                r"|declared in RFC 5508 section 4\.2\.2 \(REQ-5\): an app opens no raw socket, "
                r"so the exit cannot send a leaf's error from the mapping's address)"),
    "timers.go": r"[\d.hms]+ left, (?:no phase|established|closing)",
    "timewait_linux_test.go": (
        r"(?:reconnect \d+ port \d+: (?:"
        r"endpoint TIME-WAIT " + TIME + r" after the close, leaf FIN seq \d+ \(seen true\), "
        r"new SYN seq \d+ after it true, endpoint at the SYN TIME-WAIT aborted true, "
        r"reset toward the leaf 1 with ack \d+ \(FIN plus one true\), "
        r"|TIME_WAIT " + TIME + r" after the close, )second connection <nil> in " + TIME + r" with " + SYNS +
        r"|summary: 20 of 20 second connections completed within 900ms, "
        r"(?:20|1\d) on one SYN, 20 drew a reset acking the FIN plus one)"
    ),
    "udp_read_linux_test.go": FLOW_COST_LINE,
}
EGRESS_LOG = re.compile(
    r"\s*\d{4}/\d\d/\d\d \d\d:\d\d:\d\d (?:"
    r"INFO egress (?:userspace exit started (?:steered=false advertise=\d+ lanes=\d+ window=\d+ flows=\d+|again)"
    r"|ready family=ipv[46]|not ready family=ipv[46] detail=\"the exit is (?:stopping|stopped)\""
    r"|advertisement changed prefixes=\d+ was=\d+ detail=\"a family is advertised only while it is ready, as ranet3 status says\")"
    r"|WARN egress advertisement changed prefixes=\d+ was=\d+ "
    r"detail=\"a family is advertised only while it is ready, as ranet3 status says\")"
)


def accept_result(mode, names, missing, status, out):
    lines = out.splitlines()
    while lines and lines[-1] == "":
        lines.pop()
    started = set()
    latest = None
    syns = {}
    results = {}
    summary = None
    reason = 0
    phone_summary = False
    allowed = set(names) | ({PHONE} if mode == "main" else set())
    for number, line in enumerate(lines, 1):
        fence = re.fullmatch(
            r"netnstest: the tests run in net:\[([1-9]\d*)\], a new network namespace, "
            r"and the run started in net:\[([1-9]\d*)\]", line
        )
        if fence:
            assert number == 1 and fence[1] != fence[2], "unexpected namespace fence diagnostic"
            continue
        if summary is not None:
            raise AssertionError(f"unexpected trailer at line {number}")
        if line == "        PASS":
            assert mode == "main" and results.get(PHONE) == "PASS" \
                and started - results.keys() and not phone_summary, "unexpected phone summary"
            phone_summary = True
            continue
        if line in ("PASS", "FAIL"):
            summary = line
            continue
        match = re.fullmatch(r"\s*=== RUN   (\S+)", line)
        if match:
            name = match[1]
            assert name.split("/", 1)[0] in allowed and name not in started, f"unexpected test start at line {number}"
            started.add(name)
            latest = name
            continue
        match = re.fullmatch(r"\s*--- (PASS|SKIP|FAIL): (\S+) \(\d+(?:\.\d+)?s\)", line)
        if match:
            kind, name = match[1], match[2]
            assert name in started and name not in results, f"unexpected test result at line {number}"
            assert kind == "PASS" or (kind == "SKIP" and mode == "main" and missing
                                      and name == EXTENSION and reason == 1), \
                f"unexpected {kind} at line {number}"
            results[name] = kind
            continue
        match = re.fullmatch(r"\s+([a-z0-9_]+\.go):\d+: (.+)", line)
        if match:
            source, message = match[1], match[2]
            if source == "errors_linux_test.go":
                assert mode == "main" and missing and latest == EXTENSION and EXTENSION not in results, \
                    "unexpected extension diagnostic"
                path = missing[0]
                assert message == f"set {path}: open {path}: no such file or directory" and reason == 0, \
                    "unexpected extension diagnostic"
                reason = 1
            else:
                assert started - results.keys() and source in GO_MESSAGES \
                    and re.fullmatch(GO_MESSAGES[source], message), f"unexpected test log at line {number}"
                assert source != "timewait_linux_test.go" or latest in RECONNECTED, f"reconnects are logged under {latest}"
                reconnect = re.fullmatch(r"reconnect (\d+) port .* with (\d+) SYNs", message)
                if reconnect:
                    taken, tried = syns.setdefault(latest, {}), int(reconnect[1])
                    assert tried not in taken, f"{latest}: reconnect {tried} is recorded twice"
                    taken[tried] = int(reconnect[2])
            continue
        assert started - results.keys() and EGRESS_LOG.fullmatch(line), f"unexpected test output at line {number}"
    assert summary is not None and results.keys() == started, "incomplete test run"
    assert phone_summary == (PHONE in results), "missing phone summary"
    if EXTENSION.split("/", 1)[0] in names:
        extension, want = results.get(EXTENSION, "absent"), "SKIP" if missing else "PASS"
        assert extension == want, f"{EXTENSION} is {extension}, want {want}"
    assert {name for name in names if results.get(name) == "PASS"} == set(names), f"{mode} did not pass all selected tests"
    assert summary == "PASS" and status == 0, f"{mode} invocation exited with {status}"
    for name in (name for name in RECONNECTED if name.split("/", 1)[0] in names):
        taken = syns.get(name, {})
        wrong = sorted(taken.keys() ^ set(range(RECONNECTS)))
        assert not wrong, f"{name}: reconnects {wrong} are missing or unexpected"
        once = list(taken.values()).count(1)
        assert 2 * once >= RECONNECTS, f"{name}: {once} of {RECONNECTS} reconnects took one SYN, want at least half"


def check_inventory(listed, skipped):
    covered = set(MAIN) | {PHONE, FLOW}
    assert covered | EXCLUDED.keys() <= listed, f"missing userspace tests: {(covered | EXCLUDED.keys()) - listed}"
    unclaimed = skipped - covered - EXCLUDED.keys() - OPTIONAL_SKIPS.keys()
    assert not unclaimed, f"unclaimed userspace test skips: {sorted(unclaimed)}"
    stale = {name: reason for name, reason in EXCLUDED.items() if name not in skipped}
    assert not stale, f"excluded userspace tests no longer skip: {stale}"


def refusal(*run):
    """why accept_result refuses the run, or None where it takes it"""
    try:
        accept_result(*run)
    except AssertionError as error:
        return str(error)
    return None


def self_test_acceptance():
    sooner = "=== RUN   TestSooner\n--- PASS: TestSooner (0.01s)\n"
    later = "=== RUN   TestLater\n--- PASS: TestLater (0.01s)\n"
    accept_result("main", ("TestSooner",), [], 0, sooner + "PASS\n\n")
    accept_result("main", ("TestSooner", "TestLater"), [], 0, sooner + later + "PASS\n")
    listed = set(MAIN) | {PHONE, FLOW} | EXCLUDED.keys()
    check_inventory(listed, set(EXCLUDED))
    try:
        check_inventory(listed | {"TestNewRoot"}, set(EXCLUDED) | {"TestNewRoot"})
    except AssertionError:
        pass
    else:
        raise AssertionError("accepted an unclaimed root test skip")
    echo = "".join(f"=== RUN   {name}\n--- PASS: {name} (0.01s)\n" for name in ECHO) + "PASS\n"
    accept_result("echo", ECHO, [], 0, echo)
    fence = ("netnstest: the tests run in net:[123], a new network namespace, "
             "and the run started in net:[122]\n")
    accept_result("echo", ECHO, [], 0, fence + echo)
    for output in (
        fence.replace("net:[122]", "net:[123]") + echo,
        fence.replace("net:[123]", "net:[invalid]") + echo,
        fence + fence + echo,
        fence.rstrip("\n") + " unexpected\n" + echo,
        echo + fence,
    ):
        try:
            accept_result("echo", ECHO, [], 0, output)
        except AssertionError:
            continue
        raise AssertionError("accepted an invalid namespace fence diagnostic")
    refused = echo.replace(f"--- PASS: {ECHO[0]} (0.01s)",
                           f"    echo_linux_test.go:585: no echo socket for this process: permission denied\n"
                           f"--- SKIP: {ECHO[0]} (0.00s)")
    for output, status in ((refused, 0), (echo, 1), (echo, 3), (f"=== RUN   {PHONE}\n--- PASS: {PHONE} (0.01s)\n" + echo, 0)):
        try:
            accept_result("echo", ECHO, [], status, output)
        except AssertionError:
            continue
        raise AssertionError("accepted an echo run with a skip, a fence or namespace comparison failure or an unselected test")
    kept = "TIME_WAIT 39\u00b5s after the close, second connection {result} in 9.34ms with {syns} SYNs"
    aborted = ("endpoint TIME-WAIT 14.761ms after the close, leaf FIN seq 7 (seen true), new SYN seq 9 after it true, "
               "endpoint at the SYN TIME-WAIT aborted true, reset toward the leaf {resets} with ack 8 (FIN plus one true), "
               "second connection {result} in 9.34ms with {syns} SYNs")
    usual = {"result": "<nil>", "syns": 1, "resets": 1, "completed": 20, "first": 20}
    every = tuple(range(RECONNECTS))

    def record(number, form=kept, **changed):
        return f"    timewait_linux_test.go:211: reconnect {number} port {43000 + number}: {form.format(**usual | changed)}\n"

    def summary(**changed):
        return ("    timewait_linux_test.go:165: summary: {completed} of 20 second connections completed within 900ms, "
                "{first} on one SYN, 20 drew a reset acking the FIN plus one\n").format(**usual | changed)

    def reconnecting(name, **logged):
        """a passed run of name, each family of which logs what logged has for it, or every reconnect on one SYN"""
        output = f"=== RUN   {name}\n"
        for family in ("ipv4", "ipv6"):
            output += f"=== RUN   {name}/{family}\n" + logged.get(family, "".join(map(record, every)))
        return output + "".join(f"--- PASS: {test} (0.01s)\n" for test in (name, f"{name}/ipv4", f"{name}/ipv6")) + "PASS\n"

    for changed, accepted in (
        ({}, True), ({"syns": 2}, True), ({"first": 17}, True), ({"first": 10}, True), ({"first": 9}, False),
        ({"first": 0}, False), ({"syns": 0}, False), ({"syns": 3}, False), ({"syns": 12}, False), ({"resets": 2}, False),
        ({"result": "i/o timeout"}, False), ({"completed": 19}, False), ({"first": 21}, False),
    ):
        logged = record(0, **changed) + record(1, aborted, **changed) + "".join(map(record, every[2:])) + summary(**changed)
        got = refusal("main", RECONNECTING[:1], [], 0, reconnecting(RECONNECTING[0], ipv4=logged))
        want = None if accepted else "unexpected test log at line"
        assert (got and got.rsplit(" ", 1)[0]) == want, f"a reconnect with {changed}: refused by {got!r}, want {want!r}"
    # one reconnect or summary too many, logged under a test that makes none beside a complete run of one that does
    for name in RECONNECTING:
        for line in (record(7), summary()):
            for latest, output in (
                ("TestSooner", sooner.replace("\n", "\n" + line, 1) + reconnecting(name)),
                (name, sooner + reconnecting(name).replace("\n", "\n" + line, 1)),
            ):
                got, want = refusal("main", ("TestSooner", name), [], 0, output), f"reconnects are logged under {latest}"
                assert got == want, f"{line!r} under {latest}: refused by {got!r}, want {want!r}"
    # the numbers of a family's records in their order, how many of them from the first on took one SYN where the rest took
    # two, and why the run is refused
    for numbers, once, reason in (
        (every, 20, None), (every, 19, None), (every, 10, None),
        (every, 9, "9 of 20 reconnects took one SYN, want at least half"),
        (every, 0, "0 of 20 reconnects took one SYN, want at least half"),
        (every[:19], 19, "reconnects [19] are missing or unexpected"),
        (every[1:] + (20,), 20, "reconnects [0, 20] are missing or unexpected"),
        (every[:19] + (18,), 20, "reconnect 18 is recorded twice"),
        (every + (7,), 21, "reconnect 7 is recorded twice"),
    ):
        for name, family in ((name, family) for name in RECONNECTING for family in ("ipv4", "ipv6")):
            logged = "".join(record(number, syns=1 if at < once else 2) for at, number in enumerate(numbers))
            got = refusal("main", (name,), [], 0, reconnecting(name, **{family: logged}))
            want = reason and f"{name}/{family}: {reason}"
            assert got == want, \
                f"{name}/{family} with reconnects {numbers}, {once} on one SYN: refused by {got!r}, want {want!r}"
    parent = EXTENSION.split("/", 1)[0]
    lacks = [f"    errors_linux_test.go:292: set {path}: open {path}: no such file or directory\n" for path in EXTENSION_SYSCTLS]
    # what a sibling logs that starts once the extension subtest has
    sibling = f"=== RUN   {parent}/plain\n{lacks[0]}--- PASS: {parent}/plain (0.01s)\n"
    # the sysctls the guest lacks, what is logged behind the start of the extension subtest, its result or None where it did
    # not run, and why the run is refused
    for missing, logged, kind, reason in (
        ((), "", "PASS", None),
        ((), "", None, f"{EXTENSION} is absent, want PASS"),
        ((), "", "SKIP", "unexpected SKIP at line 4"),
        (EXTENSION_SYSCTLS, lacks[0], "SKIP", None),
        (EXTENSION_SYSCTLS[1:], lacks[1], "SKIP", None),
        (EXTENSION_SYSCTLS, "", "SKIP", "unexpected SKIP at line 4"),
        (EXTENSION_SYSCTLS, lacks[1], "SKIP", "unexpected extension diagnostic"),
        (EXTENSION_SYSCTLS, sibling, "SKIP", "unexpected extension diagnostic"),
        (EXTENSION_SYSCTLS, "", None, f"{EXTENSION} is absent, want SKIP"),
        (EXTENSION_SYSCTLS, "", "PASS", f"{EXTENSION} is PASS, want SKIP"),
    ):
        output = f"=== RUN   {parent}\n"
        if kind:
            output += f"=== RUN   {EXTENSION}\n{logged}"
        output += f"--- PASS: {parent} (0.01s)\n"
        if kind:
            output += f"    --- {kind}: {EXTENSION} (0.00s)\n"
        got = refusal("main", (parent,), missing, 0, output + "PASS\n")
        assert got == reason, f"extension {kind} with {missing} missing and {logged!r}: refused by {got!r}, want {reason!r}"
    failed = later.replace("PASS", "FAIL")
    rejected = (
        (sooner + later + "PASS\n", 1),
        (sooner + later + "PASS\n", 3),
        (sooner + failed + "FAIL\n", 1),
        (sooner + failed + "PASS\n", 0),
        (sooner + later.replace("PASS", "SKIP") + "PASS\n", 0),
        (sooner + later.replace("\n---", "\n    tcp_test.go:259: close: broken pipe\n---") + "PASS\n", 0),
        (sooner + "unexpected error\n" + later + "PASS\n", 0),
        (sooner + "PASS\n", 0),
        ("unexpected error\n" + sooner + later + "PASS\n", 0),
        (sooner + later + "PASS\nunexpected error\n", 0),
        (sooner + later, 0),
    )
    for output, status in rejected:
        try:
            accept_result("main", ("TestSooner", "TestLater"), [], status, output)
        except AssertionError:
            continue
        raise AssertionError(f"accepted a run that exited with {status} and wrote {output!r}")


def run_batch(mode, names, missing, setup):
    assert names, f"{mode} selects no test"
    pattern = "^(?:" + "|".join(re.escape(name) for name in names) + ")$"
    cmd = "unshare -n " + guest_command(
        "checked", mode, binary, source, pattern, "/tmp/userspace-empty.json", f"/tmp/userspace-{mode}.json", setup
    )
    status, out = machine.execute(cmd)
    print(out)
    accept_result(mode, names, missing, status, out)
    return out


def checked(mode, names, missing):
    listed = machine.succeed(f"{shlex.quote(binary)} -test.list '.'").splitlines()
    assert PHONE in listed and FLOW in listed, "phone child or flow test is not listed"
    assert len(names) == len(set(names)), f"{mode} has duplicate selected names"
    assert set(names) <= set(listed), f"{mode} names not listed: {set(names) - set(listed)}"
    if mode == "main":
        output = machine.succeed(
            f"cd {shlex.quote(source)} && "
            "unshare -n sh -c 'ip link set lo up && exec \"$@\"' sh "
            f"timeout -k 15s 4m setpriv --reuid=65534 --regid=65534 --clear-groups "
            f"{shlex.quote(binary)} -test.v -test.count=1"
        )
        skipped = set(re.findall(r"^--- SKIP: (\S+) \(", output, re.M))
        check_inventory(set(listed), skipped)
        out = run_batch(mode, tuple(name for name in names if name not in ECHO), missing, "empty")
        assert len(re.findall(r"^\s*--- PASS: " + PHONE + r" \(", out, re.M)) == 1, \
            "phone child did not pass exactly once"
        if missing:
            print(f"NOT COVERED: {EXTENSION} (guest kernel lacks {', '.join(missing)})")
        run_batch("echo", tuple(name for name in names if name in ECHO), missing, "echo")
    else:
        out = run_batch(mode, names, missing, "empty")
        measured = re.findall(FLOW_COST_LINE, out)
        assert sorted(measured) == ["ipv4", "ipv6"], f"flow cost did not measure both families: {measured}"


self_test_acceptance()
if argv[1:] == ["selftest"]:
    raise SystemExit(0)


start_machines()
machine.wait_for_unit("multi-user.target")
machine.wait_until_succeeds(guest_command("settled"), timeout=30)
assert len(MAIN) == 51 and set(ECHO) | set(RECONNECTING) <= set(MAIN)
before = json.loads(machine.succeed(guest_command("snapshot")))
try:
    machine.succeed("unshare -Urn true")
    machine.succeed("unshare -n " + guest_command("preflight"))
    missing = []
    for path in EXTENSION_SYSCTLS:
        status, _ = machine.execute(f"test -e {path}")
        assert status in (0, 1), f"check {path} exited with {status}"
        if status:
            missing.append(path)
    empty = machine.succeed("unshare -n " + guest_command("snapshot"))
    machine.succeed(f"printf %s {shlex.quote(empty)} > /tmp/userspace-empty.json")
    for mode in ("main", "flow", "echo"):
        reference = machine.succeed("unshare -n " + guest_command("reference", mode))
        machine.succeed(f"printf %s {shlex.quote(reference)} > /tmp/userspace-{mode}.json")
    failures = []
    for mode, names in (("main", MAIN), ("flow", (FLOW,))):
        try:
            checked(mode, names, missing)
        except AssertionError as error:
            failures.append(str(error))
    assert not failures, "userspace-exit mode failures:\n" + "\n".join(failures)
finally:
    after = json.loads(machine.succeed(guest_command("snapshot")))
    if after["nft"] != before["nft"]:
        changes = list(difflib.unified_diff(
            before["nft"].splitlines(), after["nft"].splitlines(),
            fromfile="before nft structure", tofile="after nft structure", lineterm="",
        ))
        print("nft structural difference, counter values excluded, at most 32 lines, addresses masked:",
              flush=True)
        for line in changes[:32]:
            line = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "<ip>", line)
            line = re.sub(r"\b[0-9a-f]{2}(?::[0-9a-f]{2}){5}\b", "<mac>", line, flags=re.I)
            line = re.sub(r"(?<![0-9a-f:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![0-9a-f:])",
                          "<ip6>", line, flags=re.I)
            print(line[:240], flush=True)
        if len(changes) > 32:
            print(f"... {len(changes) - 32} additional structural diff lines omitted", flush=True)
    if after["nftCounters"] != before["nftCounters"]:
        print("nft counter values changed, a change that is not structural and does not fail the check", flush=True)
    changed = [key for key in before
               if key != "nftCounters" and after[key] != before[key]]
    assert not changed, f"guest changed: {changed}"
