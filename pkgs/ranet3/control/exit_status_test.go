// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package control

import (
	"bytes"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

var (
	exitEast   = ExitChoice{Kind: ExitKindPath, Name: "east", SIDs: []netip.Addr{netip.MustParseAddr("2001:db8:b:206::3")}}
	exitWest   = ExitChoice{Kind: ExitKindPath, Name: "west", SIDs: []netip.Addr{netip.MustParseAddr("2001:db8:b:106::2"), netip.MustParseAddr("2001:db8:b:306::3")}}
	exitListed = ExitChoice{Kind: ExitKindList, SIDs: []netip.Addr{netip.MustParseAddr("2001:db8:b:406::4")}}
	exitAt     = time.Date(2026, 12, 14, 23, 32, 0, 0, time.UTC)
)

// exitFixtures is a node at each place its exit can stand, on a file that names east and west and east as the default
func exitFixtures() map[string]ExitStatus {
	east := ExitStatus{Requested: exitEast, Applied: exitEast, Traffic: ExitTrafficExit, Verified: true, By: ExitByDefault, Default: "east",
		Fallback: "none", Switch: "passing", Paths: 2, Defaults: 1}
	of := func(change func(*ExitStatus)) ExitStatus {
		exit := east
		change(&exit)
		return exit
	}
	choose := func(e *ExitStatus, choice ExitChoice) {
		e.Requested, e.Applied, e.By, e.At = choice, choice, ExitByChoice, exitAt
	}
	// without is a node whose tun steers to no exit
	without := func(e *ExitStatus, traffic, killSwitch string) {
		e.Applied, e.Traffic, e.Switch = ExitChoice{Kind: ExitKindNone}, traffic, killSwitch
	}
	dead := func(e *ExitStatus, traffic, killSwitch string) {
		e.Traffic, e.Switch, e.Uncarried = traffic, killSwitch, "2001:db8:b:206::3, no route"
	}
	waits := func(e *ExitStatus, step, cause string) {
		e.Verified, e.Pending = false, &ExitPending{Step: step, Error: cause}
	}
	stops := func(e *ExitStatus, stopped string) {
		without(e, ExitTrafficUplink, "not attempted")
		e.Verified, e.Stopped = false, stopped
	}
	none, off, north := ExitChoice{Kind: ExitKindNone}, ExitChoice{Kind: ExitKindOff}, ExitChoice{Kind: ExitKindPath, Name: "north"}
	// both is a mesh that selects one exit for both families, and neither one that selects none
	both := []ExitMesh{{"ipv4", "0123456789abcdef", "example/exit@0"}, {"ipv6", "0123456789abcdef", "example/exit@0"}}
	neither := []ExitMesh{{Family: "ipv4"}, {Family: "ipv6"}}
	const taken, busy = "another route holds the key 0.0.0.0/1", "device or resource busy"
	const unread = "chain output does not read back as written"
	const refused = "the host's traffic is refused where no rule ahead takes it, by priority 5450 iif lo family ipv4 unreachable protocol 156"
	const unlisted = "the policy rules could not be read, so one may still refuse the host's traffic: no buffer space available"
	return map[string]ExitStatus{
		"off":                    {Requested: off, Applied: off, Traffic: ExitTrafficUplink, Defaults: 1},
		"default":                east,
		"path":                   of(func(e *ExitStatus) { choose(e, exitWest) }),
		"path the default names": of(func(e *ExitStatus) { choose(e, exitEast) }),
		"path without a default": of(func(e *ExitStatus) { choose(e, exitWest); e.Default = "" }),
		"list":                   of(func(e *ExitStatus) { choose(e, exitListed) }),
		"auto":                   of(func(e *ExitStatus) { choose(e, ExitChoice{Kind: ExitKindAuto}) }),
		"clear": of(func(e *ExitStatus) {
			choose(e, none)
			without(e, ExitTrafficUplink, "deleted")
			e.Mesh = both
		}),
		"clear without a default": of(func(e *ExitStatus) {
			choose(e, none)
			without(e, ExitTrafficUplink, "deleted")
			e.Default, e.Mesh = "", both
		}),
		"clear beside the uplink and more defaults": of(func(e *ExitStatus) {
			choose(e, none)
			without(e, ExitTrafficUplink, "deleted")
			e.Default, e.Fallback, e.Defaults, e.Mesh = "", "uplink", 10, both
		}),
		"clear on a mesh without an exit": of(func(e *ExitStatus) {
			choose(e, none)
			without(e, ExitTrafficUplink, "deleted")
			e.Mesh = neither
		}),
		"clear under a sourced key": of(func(e *ExitStatus) {
			choose(e, none)
			without(e, ExitTrafficUplink, "deleted")
			e.Sourced, e.Mesh = true, both
		}),
		"clear beside a kill switch of another run": of(func(e *ExitStatus) {
			choose(e, none)
			without(e, "", "deletion failed")
			waits(e, "kill switch", refused)
		}),
		"uplink":                    of(func(e *ExitStatus) { choose(e, exitWest); e.Fallback, e.Switch = "uplink", "deleted" }),
		"default beside the uplink": of(func(e *ExitStatus) { e.Fallback, e.Switch = "uplink", "deleted" }),
		"unchosen": of(func(e *ExitStatus) {
			e.Requested, e.By, e.Default = none, "", ""
			without(e, ExitTrafficUplink, "deleted")
			e.Mesh = both
		}),
		"unchosen with an exit for each family": of(func(e *ExitStatus) {
			e.Requested, e.By, e.Default = none, "", ""
			without(e, ExitTrafficUplink, "deleted")
			e.Mesh = []ExitMesh{both[0], {"ipv6", "fedcba9876543210", "example/other@0"}}
		}),
		"unchosen with an exit for one family": of(func(e *ExitStatus) {
			e.Requested, e.By, e.Default = none, "", ""
			without(e, ExitTrafficUplink, "deleted")
			e.Mesh = []ExitMesh{neither[0], both[1]}
		}),
		"unchosen under a sourced key": of(func(e *ExitStatus) {
			e.Requested, e.By, e.Default, e.Sourced = none, "", "", true
			without(e, ExitTrafficUplink, "deleted")
			e.Mesh = both
		}),
		"unchosen beside the uplink": of(func(e *ExitStatus) {
			e.Requested, e.By, e.Default, e.Fallback = none, "", "", "uplink"
			without(e, ExitTrafficUplink, "deleted")
			e.Mesh = both
		}),
		"held": of(func(e *ExitStatus) {
			choose(e, north)
			without(e, ExitTrafficRefused, "holding")
			e.Held = "path no longer defined"
		}),
		"held beside the uplink": of(func(e *ExitStatus) {
			choose(e, north)
			without(e, ExitTrafficUplink, "deleted")
			e.Held, e.Fallback = "path no longer defined", "uplink"
		}),
		"held list": of(func(e *ExitStatus) {
			choose(e, exitListed)
			without(e, ExitTrafficRefused, "holding")
			e.Held = "path no longer valid"
		}),
		"held under a sourced key": of(func(e *ExitStatus) {
			choose(e, north)
			without(e, ExitTrafficRefused, "holding")
			e.Held, e.Sourced = "path no longer defined", true
		}),
		"held unread": of(func(e *ExitStatus) {
			choose(e, ExitChoice{Kind: ExitKindUnknown})
			without(e, ExitTrafficRefused, "holding")
			e.At, e.Held = time.Time{}, "unreadable choice"
		}),
		"pending": of(func(e *ExitStatus) {
			choose(e, exitWest)
			without(e, ExitTrafficRefused, "passing")
			waits(e, "reconciler's next pass", "")
		}),
		"pending on an error": of(func(e *ExitStatus) {
			choose(e, exitWest)
			without(e, ExitTrafficRefused, "passing")
			waits(e, "routes", "netlink: operation not permitted")
		}),
		"pending default":                  of(func(e *ExitStatus) { without(e, ExitTrafficRefused, "passing"); waits(e, "routes", taken) }),
		"pending on a reload":              of(func(e *ExitStatus) { without(e, ExitTrafficRefused, "passing"); waits(e, "reload", "") }),
		"pending clear":                    of(func(e *ExitStatus) { choose(e, none); e.Applied = exitWest; waits(e, "routes", taken) }),
		"pending clear on the kill switch": of(func(e *ExitStatus) { choose(e, none); without(e, "", "deletion failed"); waits(e, "kill switch", busy) }),
		"pending clear on the rules": of(func(e *ExitStatus) {
			choose(e, none)
			without(e, "", "deleted")
			waits(e, "rules", busy)
		}),
		"pending on rules not read": of(func(e *ExitStatus) { e.Traffic = ""; waits(e, "rules", busy) }),
		"pending on the rule to the tun": of(func(e *ExitStatus) {
			dead(e, ExitTrafficRefused, "passing")
			e.Uncarried = "no rule leads the host's traffic to its default route"
			waits(e, "rules", busy)
		}),
		"pending from direct egress beside another route": of(func(e *ExitStatus) {
			choose(e, exitWest)
			without(e, "", "deleted")
			e.Fallback = "uplink"
			waits(e, "routes", taken)
		}),
		"pending from direct egress": of(func(e *ExitStatus) {
			choose(e, exitWest)
			without(e, ExitTrafficUplink, "deleted")
			waits(e, "reconciler's next pass", "")
		}),
		"pending before any pass": of(func(e *ExitStatus) {
			choose(e, exitWest)
			without(e, "", "")
			waits(e, "reconciler's next pass", "")
		}),
		"pending clear behind a dead exit": of(func(e *ExitStatus) {
			choose(e, none)
			e.Applied = exitEast
			dead(e, ExitTrafficRefused, "passing")
			waits(e, "routes", taken)
		}),
		"pending on a dead exit": of(func(e *ExitStatus) { dead(e, ExitTrafficRefused, "holding"); waits(e, "routes", busy) }),
		"pending hold": of(func(e *ExitStatus) {
			choose(e, north)
			e.Applied, e.Held = exitWest, "path no longer defined"
			e.Fallback, e.Switch = "uplink", "deleted"
			waits(e, "routes", taken)
		}),
		"pending without a default": of(func(e *ExitStatus) {
			e.Requested, e.Applied, e.By, e.Default = none, exitWest, "", ""
			waits(e, "routes", taken)
		}),
		"pending without the block":                    {Requested: off, Applied: exitListed, Traffic: ExitTrafficExit, Pending: &ExitPending{Step: "routes", Error: taken}},
		"pending without the block on the kill switch": {Requested: off, Applied: off, Switch: "deletion failed", Pending: &ExitPending{Step: "kill switch", Error: busy}},
		"pending on the kill switch": of(func(e *ExitStatus) {
			choose(e, exitWest)
			without(e, ExitTrafficRefused, "not holding")
			waits(e, "kill switch", unread)
		}),
		"pending auto on the kill switch": of(func(e *ExitStatus) {
			choose(e, ExitChoice{Kind: ExitKindAuto})
			without(e, ExitTrafficRefused, "not holding")
			waits(e, "kill switch", unread)
		}),
		"pending on the kill switch ahead of the routes": of(func(e *ExitStatus) {
			choose(e, exitWest)
			without(e, "", "not holding")
			waits(e, "kill switch", unread)
		}),
		"a kill switch that is gone": of(func(e *ExitStatus) {
			choose(e, exitWest)
			e.Switch = "not holding"
			waits(e, "kill switch", unread)
		}),
		"a kill switch that is gone behind a dead exit": of(func(e *ExitStatus) { dead(e, "", "not holding"); waits(e, "kill switch", unread) }),
		"a kill switch that is gone and rules not read": of(func(e *ExitStatus) { e.Traffic, e.Switch = "", "not holding"; waits(e, "kill switch", unread) }),
		"a kill switch no pass came to":                 of(func(e *ExitStatus) { e.Switch = "not attempted"; waits(e, "reconciler's next pass", busy) }),
		"down":                                          of(func(e *ExitStatus) { choose(e, exitWest); stops(e, ExitStoppedDown) }),
		// no turn has told of the traffic or of the switch, so that the node is stopped is all there is
		"down ahead of its first report": of(func(e *ExitStatus) {
			stops(e, ExitStoppedDown)
			e.Traffic, e.Switch = "", ""
			waits(e, "withdrawal", "")
		}),
		"down withdrawing": of(func(e *ExitStatus) {
			stops(e, ExitStoppedDown)
			e.Traffic, e.Switch = ExitTrafficRefused, "passing"
			waits(e, "withdrawal", "")
		}),
		"down with a failed withdrawal": of(func(e *ExitStatus) { stops(e, ExitStoppedDown); e.Traffic = ""; waits(e, "withdrawal", busy) }),
		"disabled with a failed withdrawal": of(func(e *ExitStatus) {
			choose(e, exitWest)
			stops(e, ExitStoppedDisabled)
			e.Traffic = ExitTrafficRefused
			waits(e, "withdrawal", busy)
		}),
		"disabled":                    of(func(e *ExitStatus) { choose(e, none); stops(e, ExitStoppedDisabled) }),
		"uncarried":                   of(func(e *ExitStatus) { dead(e, ExitTrafficRefused, "holding") }),
		"uncarried beside the uplink": of(func(e *ExitStatus) { dead(e, ExitTrafficUplink, "deleted"); e.Fallback = "uplink" }),
		"one family": of(func(e *ExitStatus) {
			e.LeftOut = &ExitLeftOut{"ipv4", ExitTrafficRefused, "the tun holds no IPv4 overlay address"}
		}),
		"pending clear beside the uplink": of(func(e *ExitStatus) {
			choose(e, none)
			e.Applied, e.Fallback, e.Switch = exitWest, "uplink", "deleted"
			waits(e, "routes", taken)
		}),
		"uplink beside a switch that stays": of(func(e *ExitStatus) {
			e.Fallback, e.Switch = "uplink", "deletion failed"
			waits(e, "kill switch", busy)
		}),
		"one family beside the uplink": of(func(e *ExitStatus) {
			choose(e, exitWest)
			e.Fallback, e.Switch = "uplink", "deleted"
			e.LeftOut = &ExitLeftOut{"ipv4", ExitTrafficUplink, "the tun holds no IPv4 overlay address"}
		}),
		"one family while the other waits": of(func(e *ExitStatus) {
			e.Fallback, e.Switch = "uplink", "deleted"
			e.LeftOut = &ExitLeftOut{"ipv6", "", "no IPv6 default route into the tun is installed"}
			waits(e, "routes", taken)
		}),
		"unsynced": of(func(e *ExitStatus) {
			choose(e, exitWest)
			e.Record, e.RecordCause = "saved, durability unknown", "sync /var/lib/ranet3: input/output error"
		}),
		"unsynced removal": of(func(e *ExitStatus) {
			e.Record, e.RecordCause = "removed, durability unknown", "sync /var/lib/ranet3: input/output error"
		}),
		"left over": {Requested: off, Applied: off, Traffic: ExitTrafficUplink, Record: "not removed", RecordCause: "remove /var/lib/ranet3/exit: read-only file system"},
		"path beside another fault": of(func(e *ExitStatus) {
			choose(e, exitWest)
			e.Fault = "kernel: lookup of 192.0.2.0 is taken by table 300\nkernel: lookup of 2001:db8:: is taken by table 300"
		}),
		"clear beside another fault": of(func(e *ExitStatus) {
			choose(e, none)
			without(e, ExitTrafficUplink, "deleted")
			e.Fault, e.Mesh = "kernel: lookup of 192.0.2.0 is taken by table 300", both
		}),
		"held on a node that is down": of(func(e *ExitStatus) { choose(e, north); stops(e, ExitStoppedDown); e.Held = "path no longer defined" }),
		"held beside the uplink on a disabled node": of(func(e *ExitStatus) {
			choose(e, north)
			stops(e, ExitStoppedDisabled)
			e.Held, e.Fallback = "path no longer defined", "uplink"
		}),
		"down beside a rule of another run": of(func(e *ExitStatus) {
			choose(e, exitWest)
			stops(e, ExitStoppedDown)
			e.Traffic, e.Switch = "", "deletion failed"
			waits(e, "kill switch", refused)
		}),
		"held on a node that is down with its rules unread": of(func(e *ExitStatus) {
			choose(e, north)
			stops(e, ExitStoppedDown)
			e.Held = "path no longer defined"
			e.Traffic, e.Switch = "", "deletion failed"
			waits(e, "kill switch", unlisted)
		}),
		"down without the block": {Requested: off, Applied: none, Traffic: ExitTrafficUplink, Stopped: ExitStoppedDown, Switch: "not attempted"},
		"down without the block and with an exit left": {Requested: off, Applied: none, Stopped: ExitStoppedDown, Switch: "not attempted",
			Pending: &ExitPending{Step: "withdrawal", Error: "delete route 0.0.0.0/1: " + busy + "\ndelete route 128.0.0.0/1: " + busy}},
		"down without the block and with a kill switch left": {Requested: off, Applied: off, Stopped: ExitStoppedDown, Switch: "deletion failed",
			Pending: &ExitPending{Step: "kill switch", Error: busy}},
	}
}

func exitListOf(exit ExitStatus) ExitList {
	list := ExitList{Exit: exit, Paths: []ExitPath{}, Defaults: []Route{{
		Destination: netip.MustParsePrefix("::/0"), From: netip.MustParsePrefix("2001:db8::/32"),
		Via: "example/exit@0", Metric: 300, RouterID: "0123456789abcdef", Candidates: 2,
	}}}
	if !exit.off() {
		for _, path := range []ExitChoice{exitEast, exitWest} {
			list.Paths = append(list.Paths, ExitPath{Name: path.Name, SIDs: path.SIDs})
		}
	}
	return list
}

func TestExitListRendersAsTheGoldenFiles(t *testing.T) {
	var out bytes.Buffer
	fixtures := exitFixtures()
	for _, name := range slices.Sorted(maps.Keys(fixtures)) {
		fmt.Fprintf(&out, "== %s\n", name)
		RenderExitList(&out, exitListOf(fixtures[name]))
	}
	golden(t, "exit-list.txt", out.Bytes())
	goldenJSON(t, "exit-list.json", exitListOf(fixtures["pending on an error"]))
	goldenJSON(t, "exit-mesh.json", fixtures["unchosen with an exit for one family"])
}

// An exit is named as taken alone only where it carries, and not at all while the kill switch it needs is not confirmed. Direct egress is
// named only where the uplink takes the traffic.
func TestExitTextsNameNoExitThatCarriesNothing(t *testing.T) {
	for name, exit := range exitFixtures() {
		lines, notes := ExitText(exit), exitNotes(exit)
		for _, text := range []string{strings.Join(lines, " "), strings.Join(notes, " ")} {
			for _, choice := range []ExitChoice{exit.Requested, exit.Applied} {
				carries := exit.Traffic == ExitTrafficExit && choice.equal(exit.Applied)
				taken := "takes " + choice.text()
				doubted := strings.Contains(text, taken+", which carries nothing") || strings.Contains(text, taken+", and the last pass could not tell whether it carries")
				if choice.exits() && !carries && strings.Contains(text, taken) && !doubted {
					t.Errorf("%s: %q names %s as in use", name, text, choice.text())
				}
				if needs := exit.Requested.exits() && exit.Fallback != "uplink"; needs && exit.Switch != "holding" && exit.Switch != "passing" && strings.Contains(text, taken) {
					t.Errorf("%s: %q names %s as in use beside a kill switch that is %q", name, text, choice.text(), exit.Switch)
				}
			}
			if direct := strings.Contains(text, "sends its internet traffic by its own uplink") || strings.Contains(text, "host traffic leaves by"); direct && exit.Traffic != ExitTrafficUplink {
				t.Errorf("%s: %q tells of direct egress", name, text)
			}
			if open := exit.Traffic == ExitTrafficExit && exit.Fallback == "uplink" && exit.Switch == "deleted"; open != strings.Contains(strings.ToLower(text), "no kill switch, since the fallback is the uplink") {
				t.Errorf("%s: %q, with an exit in use and no kill switch under fallback uplink %t", name, text, open)
			}
			if exit.Pending != nil && !strings.Contains(text, strings.ReplaceAll(exit.Pending.Error, "\n", " ")) {
				t.Errorf("%s: %q does not say what the change waits for", name, text)
			}
			if strings.Contains(text, "\n") {
				t.Errorf("%s: %q breaks its line", name, text)
			}
		}
	}
}

// With no exit chosen the list, the answer of exit clear and the status name the exit the mesh selects for what the host sends from an overlay
// address, or say that it selects none. A change under way and a kill switch that is left take the place of that.
func TestExitTextsNameTheMeshsExitWhereNoneIsChosen(t *testing.T) {
	const from = "from an overlay address can leave by the exit the mesh selects, "
	const one = from + "now router ID 0123456789abcdef via example/exit@0"
	for name, want := range map[string]string{
		"clear":                                     one,
		"clear without a default":                   one,
		"clear on a mesh without an exit":           from + "which is none now",
		"unchosen":                                  one,
		"unchosen under a sourced key":              one,
		"unchosen beside the uplink":                one,
		"unchosen with an exit for each family":     from + "now router ID 0123456789abcdef via example/exit@0 for IPv4 and router ID fedcba9876543210 via example/other@0 for IPv6",
		"unchosen with an exit for one family":      from + "now none for IPv4 and router ID 0123456789abcdef via example/exit@0 for IPv6",
		"clear beside a kill switch of another run": "",
		"pending clear":                             "",
		"off":                                       "",
		"default":                                   "",
		"held":                                      "",
	} {
		exit := exitFixtures()[name]
		for _, text := range []string{strings.Join(ExitText(exit), " "), strings.Join(exitNotes(exit), " ")} {
			if named := strings.Contains(text, from); named != (want != "") || !strings.Contains(text, want) {
				t.Errorf("%s: %q, want %q in it", name, text, want)
			}
		}
	}
	// a default is named already there, and no command follows it
	kept := strings.Join(ExitText(exitFixtures()["clear under a sourced key"]), " ")
	if !strings.Contains(kept, "A reload of a file without cap.exit ends the choice") || strings.Contains(kept, "until cap.exit default names") || strings.Contains(kept, "exit use") {
		t.Errorf("under a sourced key the list reads %q behind a saved clear, want the way that ends the choice alone", kept)
	}
	left := exitFixtures()["clear beside a kill switch of another run"]
	if text := strings.Join(ExitText(left), " "); !strings.Contains(text, "a kill switch may still refuse its internet traffic") || !strings.Contains(text, left.Pending.Error) {
		t.Errorf("beside a kill switch of another run the list reads %q, want it named", text)
	}
}

// A node that is an exit itself says which part of its traffic the exit it takes carries, and only while that carries, and its list offers
// no exit the mesh selects
func TestExitTextsTellWhatAnExitsOwnPathCarries(t *testing.T) {
	const (
		part   = "that exit carries only TCP and UDP the host sends on its own account from ports 32768-60999, and the rest of its internet traffic, ping's and what it forwards among it, leaves by its uplink. "
		longer = "Its main table held 3 IPv4 and 2 IPv6 routes longer than /0 when last read, which go ahead of that exit"
		strict = "The rp_filter in force on its tun is 1"
	)
	for _, c := range []struct {
		fixture     string
		strict      bool
		says, warns bool
	}{
		{"uplink", false, true, false},
		{"uplink", true, true, true},
		{"uncarried beside the uplink", true, false, false},
		{"clear beside the uplink and more defaults", true, false, false},
	} {
		exit := exitFixtures()[c.fixture]
		exit.Own, exit.Mesh = &ExitOwn{Ports: "32768-60999", Longer: ExitLonger{IPv4: 3, IPv6: 2}, Strict: c.strict}, nil
		for _, text := range []string{strings.Join(ExitText(exit), " "), strings.Join(exitNotes(exit), " ")} {
			if says := strings.Contains(text, part+longer); says != c.says || strings.Contains(text, strict) != c.warns {
				t.Errorf("%s with a strict check %t reads %q, want what the path carries %t and the check %t", c.fixture, c.strict, text, c.says, c.warns)
			}
		}
		var list bytes.Buffer
		RenderExitList(&list, exitListOf(exit))
		if strings.Contains(list.String(), "the exit the mesh selects") {
			t.Errorf("%s: the list of an exit offers auto:\n%s", c.fixture, list.String())
		}
	}
}

// The row has one shape in every state, and what wants a look stands in a note under the table, a saved choice with where it comes from among
// that.
func TestStatusExitRowRendersAsTheGoldenFile(t *testing.T) {
	var out bytes.Buffer
	fixtures := exitFixtures()
	for _, name := range slices.Sorted(maps.Keys(fixtures)) {
		var text strings.Builder
		RenderStatus(&text, Status{Exit: fixtures[name]})
		fmt.Fprintf(&out, "== %s\n", name)
		rows := 0
		for line := range strings.Lines(text.String()) {
			if strings.HasPrefix(line, "Exit ") {
				rows++
				if got := strings.Count(line, ","); got != 4 {
					t.Errorf("%s: the row %q has %d counts, want 4", name, line, got)
				}
			}
			if strings.HasPrefix(line, "Exit") {
				out.WriteString(line)
			}
		}
		if rows != 1 {
			t.Errorf("%s: the status has %d exit rows", name, rows)
		}
	}
	golden(t, "status-exit.txt", out.Bytes())
}

// exitSource serves the exit view
type exitSource struct{ fakeSource }

func (exitSource) DebugExit() ExitDebug { return exitDebugFixture() }

func exitDebugFixture() ExitDebug {
	exit := exitFixtures()["pending on an error"]
	return ExitDebug{
		Exit: exit, Paths: exitListOf(exit).Paths, Change: 7, Applied: 6, Owed: true, MTU: 1320, Waiting: &MTUWaiting{MTU: 1336},
		Report: &ExitReport{Change: 7, Judged: true, Asked: true, Switch: "passing", Leads: ExitLeads{IPv4: "no overlay address", IPv6: leadTUN}, RouteError: exit.Pending.Error},
	}
}

func TestExitDebugRendersAsTheGoldenFiles(t *testing.T) {
	var out bytes.Buffer
	info := exitDebugFixture()
	RenderExitDebug(&out, info)
	goldenJSON(t, "exit.json", info)

	exits := exitFixtures()
	info = ExitDebug{Exit: exits["held unread"], RecordError: "version must be the integer 1", Change: 3, Applied: 2, MTU: 1400,
		Report: &ExitReport{Change: 2, Judged: true, Switch: "not holding", SwitchError: "no chain", RoutePending: "no gateway yet",
			Leads:     ExitLeads{IPv4: leadUnread, IPv6: leadUnread},
			RuleError: "no rule", OtherError: "no address", Doubt: true, Left: "no claim on an address", Blocked: 3, AdoptionError: "the table is held back"}}
	out.WriteString("==\n")
	RenderExitDebug(&out, info)
	out.WriteString("==\n")
	exit := exits["path beside another fault"]
	RenderExitDebug(&out, ExitDebug{Exit: exit, Change: 4, Applied: 4, MTU: 1320, Report: &ExitReport{Change: 4, Judged: true, Asked: true, Switch: "passing",
		Leads: ExitLeads{IPv4: leadTUN, IPv6: leadTUN}, OtherError: exit.Fault}})
	out.WriteString("==\n")
	RenderExitDebug(&out, ExitDebug{Exit: exits["down"], Change: 4, Applied: 3, MTU: 1320, Report: &ExitReport{Change: 4, Stopped: true, Switch: "not attempted"}})
	out.WriteString("==\n")
	RenderExitDebug(&out, ExitDebug{Exit: exits["down ahead of its first report"], Change: 4, MTU: 1320, Report: &ExitReport{Outdated: true}})
	out.WriteString("==\n")
	RenderExitDebug(&out, ExitDebug{Exit: exits["down withdrawing"], Change: 4, Applied: 4, Owed: true, MTU: 1320, Report: &ExitReport{Change: 4, Outdated: true, Judged: true, Asked: true, Switch: "passing", Leads: ExitLeads{IPv4: leadTUN, IPv6: leadTUN}}})
	out.WriteString("==\n")
	RenderExitDebug(&out, ExitDebug{Exit: exits["off"], MTU: 1400})
	for _, left := range []string{"pending without the block on the kill switch", "down without the block and with a kill switch left"} {
		out.WriteString("==\n")
		RenderExitDebug(&out, ExitDebug{Exit: exits[left], MTU: 1400})
	}
	golden(t, "exit.txt", out.Bytes())
}

func TestStatusNotesTheMTUThatWaits(t *testing.T) {
	for _, tc := range []struct {
		waiting *MTUWaiting
		want    string
	}{
		{nil, ""},
		{&MTUWaiting{MTU: 1436}, "TUN: MTU 1436 waits until the reconciler has applied the requested exit\n"},
		{&MTUWaiting{MTU: 1436, Error: "device busy"}, "TUN: MTU 1436 waits for the device, which refused it and is asked again at the next pass: device busy\n"},
	} {
		var out strings.Builder
		RenderStatus(&out, Status{MTUWaiting: tc.waiting})
		_, note, _ := strings.Cut(out.String(), "TUN: ")
		if note != "" {
			note = "TUN: " + note
		}
		if note != tc.want {
			t.Errorf("an MTU waiting as %+v reads %q, want %q", tc.waiting, note, tc.want)
		}
	}
}

func TestClientReadsTheExits(t *testing.T) {
	path := socketPath(t)
	listener, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go Serve(listener, fakeSource{})
	list, err := Dial(path).Exits()
	if want := (fakeSource{}).Exits(); err != nil || !reflect.DeepEqual(list, want) {
		t.Errorf("the client read %+v, %v, want %+v", list, err, want)
	}
}
