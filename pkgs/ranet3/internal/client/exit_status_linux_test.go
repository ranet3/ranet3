// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package client

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/babel"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/logtest"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

// ledBoth is an exit that gets the host's traffic in both families
var ledBoth = kernel.ExitLeads{IPv4: kernel.ExitLeadTUN, IPv6: kernel.ExitLeadTUN}

// statusExit renders exit as ranet3 status does
func statusExit(exit control.ExitStatus) string {
	var out strings.Builder
	control.RenderStatus(&out, control.Status{Exit: exit})
	return out.String()
}

// The status is read off the saved choice, the file, the tun's steering, the reconciler's report and the mesh's defaults.
func TestExitStatusFollowsTheChoiceTheTunAndTheReport(t *testing.T) {
	first, last := schema.MustAddr("3fff:b:0:306::3").Addr, schema.MustAddr("3fff:b:0:206::1").Addr
	near := control.ExitChoice{Kind: control.ExitKindPath, Name: "near", SIDs: []netip.Addr{first}}
	far := control.ExitChoice{Kind: control.ExitKindPath, Name: "far", SIDs: []netip.Addr{first, last}}
	none, auto := control.ExitChoice{Kind: control.ExitKindNone}, control.ExitChoice{Kind: control.ExitKindAuto}
	at := time.Date(2026, 12, 14, 23, 32, 0, 0, time.UTC)
	offered := []control.Route{
		{Destination: netip.MustParsePrefix("::/0"), Via: "example/gateway:0@0"},
		{Destination: netip.MustParsePrefix("0.0.0.0/0")},
	}
	passing := func(r *kernel.ExitReport) { r.Switch, r.Leads = kernel.ExitSwitchPassing, ledBoth }
	deleted := func(r *kernel.ExitReport) { r.Asked, r.Switch = false, kernel.ExitSwitchDeleted }
	status := func(requested, applied control.ExitChoice, by string, change func(*control.ExitStatus)) control.ExitStatus {
		out := control.ExitStatus{Requested: requested, Applied: applied, Verified: true, By: by, Default: "near",
			Traffic: control.ExitTrafficRefused, Fallback: "none", Switch: "holding", Paths: 2}
		if applied.Kind != control.ExitKindNone {
			out.Traffic, out.Switch = control.ExitTrafficExit, "passing"
		}
		if by == control.ExitByChoice {
			out.At = at
		}
		if change != nil {
			change(&out)
		}
		return out
	}
	for _, tc := range []struct {
		name    string
		saved   *exitchoice.Choice
		readErr error
		report  func(*kernel.ExitReport)
		lost    []netip.Addr
		routes  []control.Route
		want    control.ExitStatus
	}{
		{"the default", nil, nil, passing, nil, nil, status(near, near, control.ExitByDefault, nil)},
		{"a saved path", &exitchoice.Choice{Kind: "path", Name: "far"}, nil, passing, nil, nil, status(far, far, control.ExitByChoice, nil)},
		{"a path that is down", &exitchoice.Choice{Kind: "path", Name: "far"}, nil, nil, []netip.Addr{last}, nil,
			status(far, far, control.ExitByChoice, func(e *control.ExitStatus) {
				e.Traffic, e.Switch, e.Uncarried = control.ExitTrafficRefused, "holding", "3fff:b:0:206::1, no route"
			})},
		{"auto", &exitchoice.Choice{Kind: "auto"}, nil, passing, nil, offered,
			status(auto, auto, control.ExitByChoice, func(e *control.ExitStatus) { e.Defaults = 1 })},
		{"auto beside no default", &exitchoice.Choice{Kind: "auto"}, nil, nil, nil, offered[1:],
			status(auto, auto, control.ExitByChoice, func(e *control.ExitStatus) {
				e.Traffic, e.Switch, e.Uncarried = control.ExitTrafficRefused, "holding", "the mesh gives this node no default route"
			})},
		{"auto beside a route that counts as a default", &exitchoice.Choice{Kind: "auto"}, nil, passing, nil,
			[]control.Route{{Destination: netip.MustParsePrefix("2000::/3"), Via: "example/gateway:0@0"}},
			status(auto, auto, control.ExitByChoice, nil)},
		{"direct egress", &exitchoice.Choice{Kind: "clear"}, nil, deleted, nil, nil,
			status(none, none, control.ExitByChoice, func(e *control.ExitStatus) {
				e.Traffic, e.Switch = control.ExitTrafficUplink, "deleted"
				e.Mesh = []control.ExitMesh{{Family: "ipv4"}, {Family: "ipv6"}}
			})},
		{"direct egress beside an exit of the mesh", &exitchoice.Choice{Kind: "clear"}, nil, deleted, nil, offered,
			status(none, none, control.ExitByChoice, func(e *control.ExitStatus) {
				e.Traffic, e.Switch, e.Defaults = control.ExitTrafficUplink, "deleted", 1
				e.Mesh = []control.ExitMesh{{Family: "ipv4"}, {Family: "ipv6", Via: "example/gateway:0@0"}}
			})},
		{"direct egress beside a kill switch that stays", &exitchoice.Choice{Kind: "clear"}, nil, func(r *kernel.ExitReport) {
			r.Asked, r.Switch, r.SwitchError = false, kernel.ExitSwitchDeletionFailed, "the table is busy"
		}, nil, offered,
			status(none, none, control.ExitByChoice, func(e *control.ExitStatus) {
				e.Traffic, e.Switch, e.Defaults, e.Verified = "", "deletion failed", 1, false
				e.Pending = &control.ExitPending{Step: "kill switch", Error: "the table is busy"}
			})},
		{"a path the file dropped", &exitchoice.Choice{Kind: "path", Name: "west"}, nil, nil, nil, nil,
			status(control.ExitChoice{Kind: control.ExitKindPath, Name: "west"}, none, control.ExitByChoice,
				func(e *control.ExitStatus) { e.Held = "path no longer defined" })},
		{"an unreadable choice", nil, errors.New("version must be the integer 1"), nil, nil, nil,
			status(control.ExitChoice{Kind: control.ExitKindUnknown}, none, control.ExitByChoice,
				func(e *control.ExitStatus) { e.At, e.Held = time.Time{}, "unreadable choice" })},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := publishOf(t, publishExitOf("near", "none", "near", "far"))
			p.resolves(t, tc.lost...)
			record := exitRecord{saved: tc.saved, readErr: tc.readErr}
			if tc.saved != nil {
				record.at = at
			}
			selected := p.asks(t, record, 2)
			p.steers(selected.steering, selected.resolution.State)
			p.settle(2, tc.report)
			if got := p.c.requestedExit(tc.routes); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("the status reads\n%+v, want\n%+v", got, tc.want)
			}
			list, debug := p.c.Exits(), p.c.DebugExit()
			if want := []control.ExitPath{{Name: "far", SIDs: far.SIDs}, {Name: "near", SIDs: near.SIDs}}; !reflect.DeepEqual(list.Paths, want) || !reflect.DeepEqual(debug.Paths, want) {
				t.Errorf("the list names %+v and the debug view %+v, want %+v", list.Paths, debug.Paths, want)
			}
			if debug.Change != 2 || debug.Applied != 2 || debug.Report == nil || (debug.RecordError != "") != (tc.readErr != nil) {
				t.Errorf("the debug view reads %+v", debug)
			}
		})
	}
}

// On a node that is an exit itself the status tells which ports its path carries and how many routes of main go ahead of it, and
// under direct egress it names no exit of the mesh, which such a node takes from no address. The same node without the announcement
// names one and tells of no ports.
func TestExitStatusTellsWhatAnExitsPathCarries(t *testing.T) {
	offered := []control.Route{{Destination: netip.MustParsePrefix("::/0"), Via: "example/gateway:0@0"}}
	for _, tc := range []struct {
		name    string
		exit    bool
		saved   *exitchoice.Choice
		report  func(*kernel.ExitReport)
		traffic string
		ports   string
	}{
		{"a path", true, exitAsked("far"), func(r *kernel.ExitReport) { r.Leads, r.Ports = ledBoth, kernel.Ports{First: 32768, Last: 60999} }, control.ExitTrafficExit, "32768-60999"},
		{"direct egress", true, &exitchoice.Choice{Kind: "clear"}, func(*kernel.ExitReport) {}, control.ExitTrafficUplink, ""},
		{"direct egress of a node that is no exit", false, &exitchoice.Choice{Kind: "clear"}, func(*kernel.ExitReport) {}, control.ExitTrafficUplink, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := publishOf(t, publishExitOf("near", "uplink", "near", "far"))
			p.resolves(t)
			p.c.network = &fakeNetwork{current: kernel.NetworkState{IPv4: kernel.NetworkFamily{Longer: 3}, IPv6: kernel.NetworkFamily{Longer: 2}}}
			if tc.exit {
				view := *p.c.serving.Load()
				cfg := *view.cfg
				cfg.Cap.Route = &babel.Routes{Announce: announce("0.0.0.0/0", "::/0")}
				view.cfg = &cfg
				p.c.serving.Store(&view)
			}
			selected := p.asks(t, exitRecord{saved: tc.saved}, 2)
			p.steers(selected.steering, selected.resolution.State)
			p.settle(2, func(r *kernel.ExitReport) {
				r.Asked, r.Switch = false, kernel.ExitSwitchDeleted
				tc.report(r)
			})
			got := p.c.requestedExit(offered)
			if !got.Verified || got.Traffic != tc.traffic || (got.Own != nil) != tc.exit || got.Own != nil && got.Own.Ports != tc.ports || (got.Mesh != nil) == tc.exit {
				t.Errorf("the status reads %+v, with %+v of its own", got, got.Own)
			}
			if got.Own != nil && (got.Own.Longer.IPv4 != 3 || got.Own.Longer.IPv6 != 2) {
				t.Errorf("the status counts %d IPv4 and %d IPv6 routes of main ahead of the path, want 3 and 2", got.Own.Longer.IPv4, got.Own.Longer.IPv6)
			}
		})
	}
}

// The larger rp_filter of all and of the tun is in force, and only 1 is the strict check
func TestOwnExitReadsTheFilterInForce(t *testing.T) {
	c := &Client{Mesh: netstack.NewRoutesOnly()}
	c.Mesh.Name = "ranet7"
	for _, tc := range []struct {
		all, tun string
		want     bool
	}{
		{"0", "0", false}, {"0", "1", true}, {"1", "0", true}, {"1", "1", true},
		{"0", "2", false}, {"2", "0", false}, {"1", "2", false}, {"2", "1", false}, {"", "", false},
	} {
		read := map[string]string{"net/ipv4/conf/all/rp_filter": tc.all, "net/ipv4/conf/ranet7/rp_filter": tc.tun}
		if got := c.ownExit(kernel.ExitReport{}, func(path string) string { return read[path] }).Strict; got != tc.want {
			t.Errorf("all %q beside the tun's %q reads as strict %t, want %t", tc.all, tc.tun, got, tc.want)
		}
	}
}

// The reconciler reads the ports of an exit's new flows from the host the client runs on
func TestKernelRuntimeReadsTheHostsPorts(t *testing.T) {
	text, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range")
	if err != nil {
		t.Skip(err)
	}
	want, err := kernel.ParsePorts(string(text))
	if err != nil {
		t.Skip(err)
	}
	p := publishOf(t, publishExitOf("near", "uplink", "near"))
	read := p.c.KernelRuntime().LocalPorts
	if read == nil {
		t.Fatal("the reconciler gets nothing that reads the ports")
	}
	if got, err := read(); err != nil || got != want {
		t.Errorf("the reconciler reads the ports %v, %v, want %v", got, err, want)
	}
}

// resolves gives the node a route to each segment of near and far but those lost
func (p *publishCase) resolves(t *testing.T, lost ...netip.Addr) {
	t.Helper()
	exit := sinkPeer(t, "example/exit:0@0")
	for _, sid := range publishExitOf("far", "none", "far").Paths["far"] {
		prefix := netip.PrefixFrom(sid.Addr, sid.Addr.BitLen())
		if slices.Contains(lost, sid.Addr) {
			p.c.Mesh.Routes.Remove(netip.Prefix{}, prefix)
		} else {
			p.c.Mesh.Routes.Set(netip.Prefix{}, prefix, exit)
		}
	}
}

// asks requests what record or else the file says under the number change, and leaves the tun as it is
func (p *publishCase) asks(t *testing.T, record exitRecord, change uint64) exitSelection {
	t.Helper()
	p.c.reloadMu.Lock()
	defer p.c.reloadMu.Unlock()
	selected, err := prepareExit(p.c.config(), record.saved, record.readErr, change)
	if err != nil {
		t.Fatal(err)
	}
	p.c.requested, p.c.record = selected, record
	p.c.noteExit()
	return selected
}

// steers has the tun follow steering, that of an exit in state
func (p *publishCase) steers(steering *srv6.SteerTable, state string) {
	p.c.reloadMu.Lock()
	defer p.c.reloadMu.Unlock()
	p.c.Mesh.SetSteering(steering)
	p.c.carries = state
	p.c.noteExit()
}

// The answer opens with where the host's internet traffic goes, which the tun, the mesh's routes and the reconciler's
// report show, and which is the same whatever the node was asked for and however far that has come.
func TestExitTextOpensWithWhatTheReportShows(t *testing.T) {
	const (
		change   = 2
		lost     = "3fff:b:0:306::3, no route"
		noExit   = "the mesh gives this node no default route"
		doubted  = ", and the last pass could not tell whether it carries"
		refused  = ", and its internet traffic is refused"
		uplink   = ", and its internet traffic leaves by its own uplink"
		stands   = ", and a kill switch may still refuse its internet traffic"
		released = ", and its kill switch does not hold"
		// nowhere is the part of the traffic that another program's route or a rule that stayed can take, or the family that the tun
		// refuses while the other leaves
		nowhere = ", and part of its internet traffic can go nowhere"
	)
	near := schema.MustAddr("3fff:b:0:306::3").Addr
	offered := []control.Route{{Destination: netip.MustParsePrefix("::/0"), Via: "example/gateway:0@0"}}
	// what keeps the traffic of a family out of the tun, with %s for the family's name where the other's stands otherwise
	const led, unread = kernel.ExitLeadTUN, kernel.ExitLeadUnread
	missing := map[kernel.ExitLead]string{
		"":                       "no %sdefault route into the tun is installed",
		kernel.ExitLeadNoRule:    "no rule leads the host's %straffic to its default route",
		kernel.ExitLeadNoAddress: "the tun holds no %soverlay address",
	}
	pairs := []kernel.ExitLeads{ledBoth, {IPv4: unread, IPv6: unread}, {IPv4: unread}, {IPv6: unread}}
	for one := range missing {
		pairs = append(pairs, kernel.ExitLeads{IPv4: led, IPv6: one}, kernel.ExitLeads{IPv4: one, IPv6: led})
		for other := range missing {
			pairs = append(pairs, kernel.ExitLeads{IPv4: one, IPv6: other})
		}
	}
	// where the family that an exit does not carry goes, by what the other traffic of the node meets
	leaves := map[string]string{refused: ", which is refused", uplink: ", which leaves by this node's own uplink"}
	type killSwitch struct {
		word kernel.ExitSwitch
		// before says that an earlier turn deleted it and this one did not try
		before bool
	}
	// what becomes of the traffic that nothing leads into the tun, where no route or rule is left undone
	switches := map[killSwitch]string{
		{kernel.ExitSwitchHolding, false}: refused, {kernel.ExitSwitchPassing, false}: refused,
		{kernel.ExitSwitchDeleted, false}: uplink, {kernel.ExitSwitchNotAttempted, true}: uplink,
		{kernel.ExitSwitchNotHolding, false}:     released,
		{kernel.ExitSwitchDeletionFailed, false}: stands, {kernel.ExitSwitchKeptForNewerTable, false}: stands,
		{kernel.ExitSwitchNotAttempted, false}: stands, {"", false}: "",
	}
	// what a pass can leave undone, which can lead the traffic elsewhere than the switch says
	undone := map[string]func(*kernel.ExitReport){
		"nothing": func(*kernel.ExitReport) {},
		"a route": func(r *kernel.ExitReport) { r.RoutesJudged, r.RoutePending = false, "another route holds the key ::/0" },
		"a rule":  func(r *kernel.ExitReport) { r.RulesJudged, r.RuleError = false, "device or resource busy" },
		// a pass that could not list the tun's addresses writes no rule
		"the rules": func(r *kernel.ExitReport) { r.RulesJudged = false },
	}
	tuns := []struct {
		name  string
		alive bool
		// the tun of mesh follows the mesh for a node that has not asked for auto
	}{{"near", true}, {"near", false}, {"auto", true}, {"auto", false}, {"mesh", true}, {"mesh", false}, {"none", true}}
	at := time.Date(2026, 12, 14, 23, 32, 0, 0, time.UTC)
	requests := []struct {
		name   string
		file   *exitchoice.File
		record exitRecord
		// direct opens the answer of a node that was asked for none and whose uplink takes the traffic
		direct string
		// needs says that the choice needs the kill switch, and exits that a start of the reconciler takes an exit for it
		needs, exits bool
	}{
		{"near", publishExitOf("near", "none", "near", "far"), exitRecord{}, "", true, true},
		{"far", publishExitOf("near", "none", "near", "far"), exitRecord{saved: exitAsked("far"), at: at}, "", true, true},
		{"auto", publishExitOf("near", "none", "near", "far"), exitRecord{saved: exitAsked("auto"), at: at}, "", true, true},
		{"far beside the uplink", publishExitOf("near", "uplink", "near", "far"), exitRecord{saved: exitAsked("far"), at: at}, "", false, true},
		{"auto beside the uplink", publishExitOf("near", "uplink", "near", "far"), exitRecord{saved: exitAsked("auto"), at: at}, "", false, true},
		{"direct egress", publishExitOf("near", "none", "near", "far"), exitRecord{saved: &exitchoice.Choice{Kind: "clear"}, at: at},
			"This node sends its internet traffic by its own uplink, chosen with ranet3 exit clear at ", false, false},
		{"nothing", &exitchoice.File{Paths: publishExitOf("near", "none", "near").Paths}, exitRecord{},
			"This node sends its internet traffic by its own uplink, since ", false, false},
		{"a path the file dropped", publishExitOf("near", "none", "near", "far"), exitRecord{saved: exitAsked("west"), at: at}, "", true, false},
		{"no block", nil, exitRecord{}, "This node writes no cap.exit, so it chooses no exit. Its host traffic leaves by its uplink. ", false, false},
	}
	for _, request := range requests {
		auto := strings.HasPrefix(request.name, "auto")
		for _, stop := range []string{"", control.ExitStoppedDown, control.ExitStoppedDisabled} {
			t.Run(strings.TrimSpace(request.name+" "+stop), func(t *testing.T) {
				p := publishOf(t, request.file)
				entries := p.asks(t, request.record, change).entries
				switch stop {
				case control.ExitStoppedDown:
					p.c.downSince.Store(&at)
				case control.ExitStoppedDisabled:
					if _, err := p.c.SetSubsystem(context.Background(), control.SubsystemReconciler, false); err != nil {
						t.Fatal(err)
					}
				}
				check := func(what, want, leftOut string, routes []control.Route, edit func(*kernel.ExitReport)) {
					t.Helper()
					p.settle(change, edit)
					exit := p.c.requestedExit(routes)
					text := strings.Join(control.ExitText(exit), " ")
					if !strings.HasPrefix(want, "This node ") {
						text = strings.Replace(text, "This node still ", "This node ", 1)
						want = "This node " + want
					}
					if !strings.HasPrefix(text, want) {
						t.Errorf("%s: the answer is %q, want it to open with %q, of %+v", what, text, want, exit)
					}
					if (leftOut != "") != strings.Contains(text, " does not carry ") || !strings.Contains(text, leftOut) {
						t.Errorf("%s: the answer is %q, want it to say %q of the family left out, of %+v", what, text, leftOut, exit)
					}
				}
				for _, tun := range tuns {
					routes, steering := offered, entries
					p.resolves(t)
					switch {
					case tun.name == "none":
						steering = entries.WithRefusal()
					case tun.name == "near":
						var err error
						if steering, err = entries.WithDefault(p.c.config().ExitSource(), []netip.Addr{near}); err != nil {
							t.Fatal(err)
						}
						if !tun.alive {
							p.resolves(t, near)
						}
					case !tun.alive:
						routes = nil
					}
					p.steers(steering, map[string]string{"near": "path", "auto": "auto", "mesh": "off", "none": "none"}[tun.name])
					// opens is the first sentence without its full stop, where the traffic that no exit carries ends as in ends and the kill
					// switch reads word
					opens := func(leads kernel.ExitLeads, ends string, word kernel.ExitSwitch) string {
						name, dead := "near", lost
						if request.file == nil {
							name = "the segments " + near.String()
						}
						if tun.name == "auto" || tun.name == "mesh" {
							name, dead = "auto, the exit the mesh selects", noExit
						}
						// the mesh's own exit is taken by no one's choice where the traffic is led into the tun, and may be where auto is
						// asked for and the rules were not read
						taken := leads.Any(led) || leads.Any(unread) && auto
						if tun.name == "none" || tun.name == "mesh" && !taken {
							return "takes no exit" + ends
						}
						// an exit whose kill switch no report confirms is not told of as taken
						alone := request.needs && word != kernel.ExitSwitchHolding && word != kernel.ExitSwitchPassing
						takes := "takes " + name
						if alone {
							takes = "steers to " + name
						}
						switch {
						case !tun.alive:
							return takes + ", which carries nothing" + ends + ": " + dead
						case leads.Any(led) && alone:
							return "sends its internet traffic by " + name + ", and its kill switch is not confirmed"
						case leads.Any(led):
							return takes
						case leads.Any(unread):
							return takes + doubted
						case leads.IPv4 == leads.IPv6:
							return takes + ", which carries nothing" + ends + ": " + fmt.Sprintf(missing[leads.IPv4], "")
						}
						return takes + ", which carries nothing" + ends + ": " + fmt.Sprintf(missing[leads.IPv4], "IPv4 ") + ", and " + fmt.Sprintf(missing[leads.IPv6], "IPv6 ")
					}
					for _, leads := range pairs {
						one := leads.Any(led) && leads != ledBoth
						for state, ends := range switches {
							for left, edit := range undone {
								if leads.Any(unread) && left != "a rule" && left != "the rules" {
									continue
								}
								ends, direct, leftOut := ends, "", ""
								if one && tun.alive && tun.name != "none" {
									family, lead := "IPv4", leads.IPv4
									if lead == led {
										family, lead = "IPv6", leads.IPv6
									}
									where := leaves[ends]
									if ends == uplink && left != "nothing" {
										where = ", which can go nowhere"
									}
									leftOut = "The exit does not carry " + family + where + ": " + fmt.Sprintf(missing[lead], family+" ") + "."
								}
								// without cap.exit no route leads to an exit. Here no report has shown all of one gone, so a rule that
								// failed can be one of an earlier run that still refuses the traffic
								free := request.file == nil && tun.name == "mesh" && !leads.Any(led)
								switch {
								case leads == ledBoth:
									ends = refused
								case free && ends == uplink && left != "a rule":
									direct = request.direct
								case ends == uplink && (left != "nothing" || one):
									ends = nowhere
								case stop != "" && state.word == "":
									ends = stands
								case tun.name == "mesh" && !auto && leads.Any(unread) && ends == refused && !free:
									// the rules may lead the traffic to the mesh's own exit
									ends = stands
								case stop == "" && ends == uplink && request.file != nil:
									direct = request.direct
								}
								word := state.word
								if state.before {
									word = kernel.ExitSwitchDeleted
								}
								want := cmp.Or(direct, opens(leads, ends, word))
								for _, judged := range []bool{true, false} {
									want := want
									if judged && stop == "" && request.file == nil && tun.name == "auto" && ends == uplink && left == "nothing" {
										// a report that has the file without cap.exit in place ends the auto that went on
										want = request.direct
									}
									what := fmt.Sprintf("the tun on %s, alive %t, leads %q, the switch %q, deleted before %t, undone %s, judged %t",
										tun.name, tun.alive, leads, state.word, state.before, left, judged)
									check(what, want, leftOut, routes, func(r *kernel.ExitReport) {
										edit(r)
										r.Judged, r.Leads, r.Switch, r.StillDeleted = judged, leads, state.word, state.before
										r.Asked = ends != uplink
									})
								}
							}
						}
					}
					if stop == "" {
						continue
					}
					state, ends := "it is down", "ranet3 up"
					if stop == control.ExitStoppedDisabled {
						state, ends = "its reconciler is disabled", "ranet3 enable reconciler"
					}
					withdrawn := "takes no exit" + uplink + ". It "
					switch {
					case request.exits:
						withdrawn = "takes no exit until " + ends + ", since " + state + uplink + "."
					case request.needs:
						withdrawn = "takes no exit" + uplink + " until " + ends + " has it refused again. It holds west, "
					case request.file == nil && tun.name == "mesh":
						withdrawn = request.direct
					}
					const unwritten = kernel.ExitSwitchNotAttempted
					check("withdrawn", withdrawn, "", routes, func(r *kernel.ExitReport) {
						*r = kernel.ExitReport{Change: change, Stopped: true, Switch: unwritten}
					})
					exit := p.c.requestedExit(routes)
					for _, text := range []string{strings.Join(control.ExitText(exit), " "), statusExit(exit)} {
						if tells := strings.Contains(strings.ToLower(text), state); tells != (request.file != nil) {
							t.Errorf("withdrawn, the answer or the status says %q, want it to say that %s %t", text, state, request.file != nil)
						}
					}
					noRule := kernel.ExitLeads{IPv4: kernel.ExitLeadNoRule, IPv6: kernel.ExitLeadNoRule}
					for leads, ends := range map[kernel.ExitLeads]string{{}: stands, noRule: stands, ledBoth: refused} {
						what := fmt.Sprintf("the tun on %s, alive %t, leads %q after a withdrawal that failed", tun.name, tun.alive, leads)
						check(what, opens(leads, ends, unwritten), "", routes, func(r *kernel.ExitReport) {
							*r = kernel.ExitReport{Change: change, Stopped: true, Switch: unwritten, OtherError: "device or resource busy", Leads: leads}
						})
					}
				}
			})
		}
	}
}

// What a stopped node without cap.exit could not take out is told of as an exit's only where one can be left, by a request or by an earlier
// process, with no pass since that found none.
func TestExitStatusOfAStoppedNodeWithoutTheBlock(t *testing.T) {
	const (
		busy = "delete route 192.0.2.0/24: device or resource busy"
		none = "This node writes no cap.exit, so it chooses no exit. Its host traffic leaves by its uplink. " +
			"Traffic from its own prefixes takes the mesh's default where the mesh has one and this node is no exit itself."
		stands = "This node takes no exit, and a kill switch may still refuse its internet traffic. It writes no cap.exit now. " +
			"It is down and could not finish withdrawing the exit: " + busy + "."
	)
	for _, tc := range []struct {
		name string
		// before says that the node had an exit, behind a pass that found none
		before bool
		// pass is the last pass on the file without cap.exit, nil where none came
		pass func(*kernel.ExitReport)
		// emptied says that the stop took all out before it failed at what came back
		emptied bool
		want    string
	}{
		{"with no exit since the start", false, aheadOff, false, none},
		{"whose exit a pass took out", true, aheadOff, false, none},
		{"whose exit the stop took out", true, nil, true, none},
		{"whose exit no pass took out", true, nil, false, stands},
		{"whose kill switch no pass could delete", true, aheadBeside, false, stands},
		{"that found a kill switch it could not delete", false, aheadBeside, false, stands},
		{"ahead of its first pass", false, nil, false, stands},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := aheadFrom(t, nil)
			pass := func(edit func(*kernel.ExitReport)) {
				p.settle(p.stamp(), edit)
				p.publish()
			}
			if tc.before {
				pass(aheadOff)
				p.reload(t, publishNear)
				pass(nil)
				p.reload(t, func(next *config.Config) { next.Cap.Exit = nil })
			}
			if tc.pass != nil {
				pass(tc.pass)
			}
			if _, err := p.c.Down(context.Background()); err != nil {
				t.Fatal(err)
			}
			if tc.emptied {
				pass(stopped)
			}
			pass(func(r *kernel.ExitReport) {
				*r = kernel.ExitReport{Change: r.Change, Stopped: true, Switch: kernel.ExitSwitchNotAttempted, OtherError: busy}
			})
			exit := p.c.requestedExit(nil)
			if got := strings.Join(control.ExitText(exit), " "); got != tc.want {
				t.Errorf("the answer is %q, want %q", got, tc.want)
			}
			var waits *control.ExitPending
			if tc.want == stands {
				waits = &control.ExitPending{Step: "withdrawal", Error: busy}
			}
			if !reflect.DeepEqual(exit.Pending, waits) {
				t.Errorf("the status waits for %+v, want %+v", exit.Pending, waits)
			}
			if text := statusExit(exit); strings.Contains(text, "kill switch") != (tc.want == stands) {
				t.Errorf("the status says %q", text)
			}
		})
	}
}

// A rule of another run can go on refusing the host's traffic beside a stopped node, or the rules could not be read. The list and the status name
// that, or what the withdrawal failed at, and never tell of the uplink or of a kernel that holds no kill switch.
func TestExitStatusOfAStoppedNodeBesideARuleOfAnotherRun(t *testing.T) {
	const busy = "a route is busy"
	for _, left := range []string{"the host's traffic is refused where no rule ahead takes it, by a rule", "the policy rules could not be read"} {
		for _, tc := range []struct {
			name string
			exit *exitchoice.File
			pass func(*kernel.ExitReport)
		}{
			{"with cap.exit", publishExitOf("near", "none", "near", "far"), nil},
			{"without cap.exit", nil, aheadOff},
		} {
			t.Run(tc.name+" and "+left, func(t *testing.T) {
				p := aheadFrom(t, tc.exit)
				p.settle(p.stamp(), tc.pass)
				p.publish()
				if _, err := p.c.Down(context.Background()); err != nil {
					t.Fatal(err)
				}
				for _, failed := range []string{"", busy} {
					p.settle(p.stamp(), func(r *kernel.ExitReport) {
						*r = kernel.ExitReport{Change: r.Change, Stopped: true, Switch: kernel.ExitSwitchDeletionFailed, SwitchError: left, OtherError: failed}
					})
					p.publish()
					waits := control.ExitPending{Step: "kill switch", Error: left}
					if failed != "" {
						waits = control.ExitPending{Step: "withdrawal", Error: failed}
					}
					status := p.c.requestedExit(nil)
					if status.Traffic != "" || !reflect.DeepEqual(status.Pending, &waits) {
						t.Errorf("with the withdrawal failed at %q the traffic reads %q and the status waits for %+v, want no word on the traffic and %+v",
							failed, status.Traffic, status.Pending, waits)
					}
					for _, text := range []string{strings.Join(control.ExitText(status), " "), statusExit(status)} {
						for says, want := range map[string]bool{waits.Error: true, ", and a kill switch may still refuse its internet traffic": true, "own uplink": false, "holds no exit": false} {
							if strings.Contains(text, says) != want {
								t.Errorf("with the withdrawal failed at %q the answer or the status says %q, want %q in it %t", failed, text, says, want)
							}
						}
					}
				}
			})
		}
	}
}

// The tun follows a file without cap.exit ahead of the kill switch's end, and the later turn that deletes the switch is read as well, so
// that a stop behind it tells of no exit.
func TestExitCountsAsLeftUntilItsSwitchIsGone(t *testing.T) {
	const none = "This node writes no cap.exit, so it chooses no exit. Its host traffic leaves by its uplink. " +
		"Traffic from its own prefixes takes the mesh's default where the mesh has one and this node is no exit itself."
	for name, first := range map[string]func(*kernel.ExitReport){
		"a deletion that failed once": func(r *kernel.ExitReport) {
			aheadOff(r)
			r.Switch, r.SwitchError = kernel.ExitSwitchDeletionFailed, "the table is busy"
		},
		"a switch that a reservation keeps": func(r *kernel.ExitReport) { aheadOff(r); r.Switch = kernel.ExitSwitchNotAttempted },
	} {
		t.Run(name, func(t *testing.T) {
			p := aheadFrom(t, publishExitOf("near", "none", "near", "far"))
			p.settle(1, nil)
			p.publish()
			p.follow(t)
			p.reload(t, func(next *config.Config) { next.Cap.Exit = nil })
			view := func(what string, shown func(*exitView) bool) {
				t.Helper()
				waitFor(t, 5*time.Second, what, func() bool { return shown(p.c.exitView()) })
			}
			p.settle(p.stamp(), first)
			view("the tun to follow the file", func(v *exitView) bool { return !v.owed })
			if !p.c.exitView().exitLeft {
				t.Fatal("no exit counts as left beside its switch")
			}
			p.settle(p.stamp(), aheadOff)
			view("no exit to count as left", func(v *exitView) bool { return !v.exitLeft })
			if _, err := p.c.Down(context.Background()); err != nil {
				t.Fatal(err)
			}
			p.settle(p.stamp(), func(r *kernel.ExitReport) {
				*r = kernel.ExitReport{Change: r.Change, Stopped: true, Switch: kernel.ExitSwitchNotAttempted, OtherError: "a route is busy"}
			})
			if got := strings.Join(control.ExitText(p.c.requestedExit(nil)), " "); got != none {
				t.Errorf("behind the stop the answer is %q, want %q", got, none)
			}
		})
	}
}

// A reload stores its configuration and takes up the exit it asks for before it waits for the sessions it ends. Inside those waits a reader is
// told of that exit, with the file's half of the answer from that same file.
func TestExitReadsAsOneStateInsideAReload(t *testing.T) {
	type fileHalf struct {
		Requested         control.ExitChoice
		By                string
		At                time.Time
		Default, Fallback string
		Count             int
		Paths             []control.ExitPath
	}
	half := func(exit control.ExitStatus, paths []control.ExitPath) fileHalf {
		return fileHalf{exit.Requested, exit.By, exit.At, exit.Default, exit.Fallback, exit.Paths, paths}
	}
	file := publishExitOf("near", "none", "near", "far")
	for name, tc := range map[string]struct{ before, after *exitchoice.File }{
		"the block goes":                      {file, nil},
		"the block comes":                     {nil, file},
		"another fallback and one path fewer": {file, publishExitOf("near", "uplink", "near")},
		"another default with the same paths": {file, publishExitOf("far", "none", "near", "far")},
	} {
		t.Run(name, func(t *testing.T) {
			p := aheadFrom(t, tc.before)
			if tc.before == nil {
				p.settle(1, aheadOff)
			}
			p.publish()
			list := p.c.Exits()
			before := half(list.Exit, list.Paths)

			var inside, debug fileHalf
			var served *exitchoice.File
			ended := make(chan struct{})
			p.c.dialersMu.Lock()
			p.c.dialers = map[string]*dialer{"example/gone": {done: ended, cancel: func() {
				go func() {
					defer close(ended)
					served = p.c.config().Cap.Exit
					list, view := p.c.Exits(), p.c.DebugExit()
					inside, debug = half(list.Exit, list.Paths), half(view.Exit, view.Paths)
				}()
			}}}
			p.c.dialersMu.Unlock()
			p.reload(t, func(next *config.Config) { next.Cap.Exit = tc.after })

			select {
			case <-ended:
			default:
				t.Fatal("the reload waited for no session")
			}
			if !reflect.DeepEqual(served, p.c.config().Cap.Exit) || reflect.DeepEqual(served, tc.before) {
				t.Fatalf("the read came before the reload stored its configuration, with cap.exit %+v", served)
			}
			list = p.c.Exits()
			after := half(list.Exit, list.Paths)
			if reflect.DeepEqual(after, before) || len(after.Paths) != after.Count {
				t.Errorf("behind the reload the list tells of %+v", after)
			}
			if !reflect.DeepEqual(inside, after) {
				t.Errorf("inside the reload the list tells of %+v, want the exit it asks for, %+v", inside, after)
			}
			if !reflect.DeepEqual(debug, after) {
				t.Errorf("inside the reload the debug view tells of %+v, want the exit it asks for, %+v", debug, after)
			}
		})
	}
}

// startedUnder is a node as it starts on a file with table and without cap.exit
func startedUnder(t *testing.T, table *kernel.Table) *Client {
	t.Helper()
	cfg, privateKey, reg := runtimeFixture(t)
	cfg.Cap.Table = table
	requested, err := prepareExit(cfg, nil, nil, initialExitChange(cfg))
	if err != nil {
		t.Fatal(err)
	}
	c, err := newClient(cfg, requested, testSigner(privateKey), trust(t, reg), netstack.NewRoutesOnly(), nil, events.New())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if err := c.SetStateDir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	return c
}

// Without cap.table no pass tells of the kill switch an earlier instance left. Where the node could not delete it, the exit's views name it
// with the last error in place of the uplink, and they read as on any other start once it is gone.
func TestExitTellsOfASwitchLeftWithNoReconciler(t *testing.T) {
	const busy = "device or resource busy"
	const spent = "table inet ranet3 could not be read, so a kill switch may still stand: nftables: dump tables: no buffer space available"
	const holds = "This node takes no exit, and a kill switch may still refuse its internet traffic. It writes no cap.exit now. "
	for _, tc := range []struct{ state, ends string }{
		{"up", "The change is not in place yet, waiting for the kill switch: "},
		{"down", "It is down, waiting for the kill switch: "},
	} {
		t.Run(tc.state, func(t *testing.T) {
			c := startedUnder(t, nil)
			if tc.state == "down" {
				if _, err := c.Down(context.Background()); err != nil {
					t.Fatal(err)
				}
			}
			read := func() control.ExitStatus {
				t.Helper()
				exit, debug := c.Exits().Exit, c.DebugExit()
				if !reflect.DeepEqual(exit, debug.Exit) || debug.Report != nil {
					t.Errorf("the list tells of %+v and the debug view of %+v with the report %+v, want one exit and no report", exit, debug.Exit, debug.Report)
				}
				return exit
			}
			plain := read()
			if plain.Traffic != control.ExitTrafficUplink || plain.Pending != nil || plain.Switch != "" {
				t.Fatalf("with no switch left the exit reads %+v", plain)
			}
			for _, cause := range []string{busy, spent, spent} {
				c.SwitchLeft(errors.New(cause))
				want := plain
				want.Traffic, want.Switch, want.Pending = "", "deletion failed", &control.ExitPending{Step: "kill switch", Error: cause}
				exit := read()
				if !reflect.DeepEqual(exit, want) {
					t.Errorf("with a switch left the exit reads %+v, want %+v", exit, want)
				}
				if got := strings.Join(control.ExitText(exit), " "); got != holds+tc.ends+cause+"." {
					t.Errorf("with a switch left the answer is %q, want %q", got, holds+tc.ends+cause+".")
				}
				if text := statusExit(exit); strings.Contains(text, "uplink") || !strings.Contains(text, cause) {
					t.Errorf("with a switch left the status says %q", text)
				}
			}
			c.SwitchLeft(nil)
			if exit := read(); !reflect.DeepEqual(exit, plain) {
				t.Errorf("once the switch is gone the exit reads %+v, want %+v", exit, plain)
			}
			var states []map[string]string
			for _, event := range c.events.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "kernel.fallback" }, 0) {
				states = append(states, event.Attrs)
			}
			if want := []map[string]string{{"state": "deletion failed", "was": "off", "err": busy}, {"state": "off", "was": "deletion failed"}}; !reflect.DeepEqual(states, want) {
				t.Errorf("the switch's events are %v, want %v", states, want)
			}
		})
	}
}

// A kernel that refuses the listing leaves open whether an earlier instance left a switch, and here none did. No view and no line says that
// one is there, each says that one may still stand, and they read as on any other start once a later try has read the table.
func TestExitTellsOfASwitchTableItCouldNotRead(t *testing.T) {
	netnstest.RunIsolated(t, func(t *testing.T) {
		const (
			unread = "table inet ranet3 could not be read, so a kill switch may still stand: nftables: dump chains: operation not permitted"
			answer = "This node takes no exit, and a kill switch may still refuse its internet traffic. It writes no cap.exit now. " +
				"The change is not in place yet, waiting for the kill switch: " + unread + "."
			warned = `level=WARN msg="kernel could not delete a kill switch an earlier instance may have left, ` +
				`and one that is there can go on refusing the host's traffic until it is deleted" where="nftables table inet ranet3 chains fallback, output and routed" err="` + unread + `" fix=`
			ended = `level=INFO msg="kernel no longer holds a kill switch an earlier instance may have left"`
		)
		var written syncBuffer
		logtest.SetDefault(t, slog.New(slog.NewTextHandler(&written, nil)))
		c := startedUnder(t, nil)
		plain := c.Exits().Exit
		// opened ahead of the drop, since the kernel asks a socket's opener for the capability as well
		owner := kernel.OpenSwitch()
		t.Cleanup(func() { _ = owner.Close() })
		giveBack, err := withoutCapabilities(1 << unix.CAP_NET_ADMIN)
		if err != nil {
			t.Fatal(err)
		}
		tells := func(when string) {
			t.Helper()
			want := plain
			want.Traffic, want.Switch, want.Pending = "", "deletion failed", &control.ExitPending{Step: "kill switch", Error: unread}
			exit := c.Exits().Exit
			if !reflect.DeepEqual(exit, want) {
				t.Errorf("%s the exit reads %+v, want %+v", when, exit, want)
			}
			raw, err := json.Marshal(exit)
			if text := string(raw); err != nil || !strings.Contains(text, `"switch":"deletion failed"`) || strings.Contains(text, `"traffic"`) {
				t.Errorf("%s the JSON is %s (%v), want the deletion that failed and no word on the traffic", when, text, err)
			}
			if got := strings.Join(control.ExitText(exit), " "); got != answer {
				t.Errorf("%s the answer is %q, want %q", when, got, answer)
			}
			if got := statusExit(exit); !strings.Contains(got, "\nExit: takes no exit, and a kill switch may still refuse its internet traffic, writes no cap.exit now\n"+
				"Exit: waiting for the kill switch: "+unread+"\n") {
				t.Errorf("%s the status says %q", when, got)
			}
		}
		left := kernel.DeleteFallback(owner, kernel.DefaultProtocol, nil)
		if left == nil || left.Error() != unread {
			t.Fatalf("the start's deletion answered %v, want %q", left, unread)
		}
		c.SwitchLeft(left)
		tells("after the start")
		tries := 0
		kernel.RetryFallback(t.Context(), owner, kernel.DefaultProtocol, nil, left, func(err error) {
			c.SwitchLeft(err)
			if tries++; tries != 1 {
				return
			}
			tells("after a try that could not read the table either")
			if err := giveBack(); err != nil {
				t.Fatal(err)
			}
		})
		if exit := c.Exits().Exit; tries != 2 || !reflect.DeepEqual(exit, plain) {
			t.Errorf("after %d tries, the last with the table read, the exit reads %+v, want %+v after 2", tries, exit, plain)
		}
		if n, ends, all := written.count(warned), written.count(ended), written.lines("kill switch"); n != 1 || ends != 1 || len(all) != 2 {
			t.Errorf("the log gives %q, want the warning %q and the end %q once each", all, warned, ended)
		}
	})
}

// A start knows nothing of what an earlier process left, so an exit counts as left until a pass has found none. Without cap.table no pass
// writes or withdraws one, and a node that is down has none to tell of.
func TestStartCountsAnExitAsLeft(t *testing.T) {
	for _, table := range []*kernel.Table{{}, nil} {
		c := startedUnder(t, table)
		if got := c.exitView().exitLeft; got != (table != nil) {
			t.Errorf("a start on a file without cap.exit counts an exit as left %t, with cap.table %t", got, table != nil)
		}
		if table != nil {
			continue
		}
		if _, err := c.Down(context.Background()); err != nil {
			t.Fatal(err)
		}
		exit := c.requestedExit(nil)
		if text := control.ExitText(exit); len(text) != 1 || !strings.HasPrefix(text[0], "This node writes no cap.exit, so it chooses no exit. ") {
			t.Errorf("down without cap.table the answer is %q", text)
		}
		if text := statusExit(exit); strings.Contains(text, "Exit:") {
			t.Errorf("down without cap.table the status says %q", text)
		}
	}
}

// A reload from mode off that is refused behind its table leaves the tun refusing a default until the table before is back.
// The status waits for that table's own stamp, and does not tell of the mesh's default meanwhile.
func TestExitStatusFollowsAReloadRefusedFromModeOff(t *testing.T) {
	p := aheadOf(t)
	p.dev.set = func(int) error { return errors.New("the device refused the mtu") }
	p.fails(t, publishNear)
	p.dev.set = nil
	if got, want := p.c.exitView().change(), p.stamp(); got != want {
		t.Fatalf("the status asks for the change %d, want %d", got, want)
	}
	read := func() string { return strings.Join(control.ExitText(p.c.requestedExit(p.c.Routes())), " ") }
	for _, carries := range []bool{false, true} {
		p.settle(1, func(r *kernel.ExitReport) {
			aheadOff(r)
			if carries {
				r.Leads = ledBoth
			}
		})
		p.publish()
		want := "This node takes no exit, and its internet traffic leaves by its own uplink. It writes no cap.exit now. " +
			"The change is not in place yet, waiting for the reconciler's next pass."
		if carries {
			want = strings.Replace(want, "leaves by its own uplink", "is refused", 1)
		}
		if got := read(); got != want {
			t.Errorf("with the refused table's default in the tun %t the answer is %q, want %q", carries, got, want)
		}
	}
	p.settle(p.stamp(), aheadOff)
	p.publish()
	if got := read(); !strings.HasPrefix(got, "This node writes no cap.exit, so it chooses no exit. ") || strings.Contains(got, "waiting") {
		t.Errorf("with the table before in force the answer is %q", got)
	}
}

// A change to a file without cap.exit waits for what the tun still holds. The status names the tun from the start, and the log's reason once
// that lasts, also where a step failed that this change does not wait for. What keeps the kernel from telling what the tun holds is in that reason.
func TestExitStatusNamesTheDrainAChangeWaitsFor(t *testing.T) {
	const chosen = "This node writes no cap.exit, so it chooses no exit. "
	for _, tc := range []struct {
		name  string
		pass  func(*kernel.ExitReport)
		fault error
		opens string
	}{
		{"alone", aheadOff, nil, chosen},
		{"beside other faults", aheadBeside, nil, "This node takes no exit, and a kill switch may still refuse its internet traffic. "},
		{"with a count that cannot be read", aheadOff, errors.New("operation not supported"), chosen},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := nearSettled(t)
			drains := slowDrains(p.publishCase)
			slow := p.c.drainTUN
			p.c.drainTUN = func() (<-chan struct{}, func() error) {
				over, _ := slow()
				return over, func() error { return tc.fault }
			}
			p.follow(t)
			p.reload(t, func(next *config.Config) { next.Cap.Exit = nil })
			p.decided(t, p.settle(p.stamp(), tc.pass))
			over := drainAsked(t, drains)
			read := func() string { return strings.Join(control.ExitText(p.c.requestedExit(p.c.Routes())), " ") }
			const waits = " It writes no cap.exit now. The change is not in place yet, waiting for the tun"
			if got := read(); !strings.HasSuffix(got, waits+".") {
				t.Errorf("as the drain begins the answer is %q, want it to end with %q", got, waits+".")
			}
			waitFor(t, 5*time.Second, "the drain to be named", func() bool { return p.c.exitWaits.Load() != nil })
			reason := p.c.exitWaits.Load().cause
			if got, want := read(), waits+": "+reason+"."; !strings.HasSuffix(got, want) {
				t.Errorf("past the drain's patience the answer is %q, want it to end with %q", got, want)
			}
			if tc.fault != nil && !strings.Contains(reason, tc.fault.Error()) {
				t.Errorf("the reason is %q, want it to name %q", reason, tc.fault)
			}
			close(over)
			waitFor(t, 5*time.Second, "the drain to end", func() bool { return !p.c.exitView().owed })
			if got := read(); !strings.HasPrefix(got, tc.opens) || strings.Contains(got, "waiting for the tun") {
				t.Errorf("once the tun is drained the answer is %q, want it to open with %q", got, tc.opens)
			}
		})
	}
}

// While the kill switch that a choice needs is not confirmed the status says that the traffic is refused and names the switch, and it names
// the exit as taken only behind a report of both. A choice that needs no switch waits for none. Each waits while a refused table left something.
func TestExitStatusRefusesUntilTheKillSwitchStands(t *testing.T) {
	offered := []control.Route{{Destination: netip.MustParsePrefix("::/0"), Via: "example/gateway:0@0"}, {Destination: netip.MustParsePrefix("0.0.0.0/0"), Via: "example/gateway:0@0"}}
	list := schema.MustAddr("3fff:b:0:206::1").Addr
	for name, choice := range map[string]*exitchoice.Choice{"far": exitAsked("far"), "auto, the exit the mesh selects": exitAsked("auto"), "the segments " + list.String(): exitAsked("", list)} {
		for fallback, needs := range map[string]bool{"none": true, "uplink": false} {
			t.Run(name+" under "+fallback, func(t *testing.T) {
				v := verbOf(t, publishExitOf("near", fallback, "near", "far"))
				if _, err := v.c.handExit(context.Background(), choice, time.Now().Add(control.ExitWait)); err != nil {
					t.Fatal(err)
				}
				table := v.taken(t)
				says := func(when, opens, ends string) {
					t.Helper()
					exit := v.c.requestedExit(offered)
					for what, text := range map[string]string{"answer": strings.Join(control.ExitText(exit), " "), "status": statusExit(exit)} {
						if what == "answer" && (!strings.HasPrefix(text, "This node "+opens) || !strings.HasSuffix(text, ends)) {
							t.Errorf("%s the answer is %q, want it to open with %q and to end with %q", when, text, opens, ends)
						}
						if took := strings.Contains(text, "takes "+name); took && exit.Applied.Kind == control.ExitKindNone {
							t.Errorf("%s the %s says %q while the tun refuses", when, what, text)
						}
					}
				}
				const refused = "takes no exit, and its internet traffic is refused. It was asked for "
				in := func(r *kernel.ExitReport) { verifies(table)(r) }
				taken := "takes " + name + ", chosen with ranet3 exit use"
				const left = "an address of the refused table is still on the tun"
				v.settle(table.ExitChange(), func(r *kernel.ExitReport) { in(r); r.Left = left })
				v.publish()
				says("beside what a refused table left", refused+name+", ", "The change is not in place yet, waiting for the reconciler's next pass: "+left+".")
				if report := v.c.DebugExit().Report; report == nil || report.Left != left {
					t.Errorf("the debug view gives a report beside what a refused table left as %+v", report)
				}
				if !needs {
					v.settle(table.ExitChange(), in)
					v.publish()
					says("with the routes and rules in", taken, "No kill switch, since the fallback is the uplink.")
					if text := statusExit(v.c.requestedExit(offered)); !strings.Contains(text, "Exit: no kill switch, since the fallback is the uplink\n") {
						t.Errorf("with the routes and rules in the status is %q, want it to say that there is no kill switch", text)
					}
					return
				}
				const cause = "chain output does not read back as written"
				broken := func(r *kernel.ExitReport) { in(r); r.Switch, r.SwitchError = kernel.ExitSwitchNotHolding, cause }
				for range 2 {
					v.settle(table.ExitChange(), broken)
					v.publish()
					says("without the switch", refused+name+", ", "The change is not in place yet, waiting for the kill switch: "+cause+".")
				}
				v.settle(table.ExitChange(), func(r *kernel.ExitReport) {
					broken(r)
					r.RouteError = "kernel: leave routes unchanged until exit refusal is installed"
				})
				v.publish()
				says("with the routes held back for the switch", refused+name+", ", "waiting for the kill switch: "+cause+".")
				v.settle(table.ExitChange(), func(r *kernel.ExitReport) { in(r); r.Switch = kernel.ExitSwitchNotAttempted })
				v.publish()
				says("with a switch no pass came to", refused+name+", ", "waiting for the kill switch: no pass has read it back.")
				v.settle(table.ExitChange(), in)
				v.publish()
				says("with the switch in", taken, " Kill switch passing.")

				// the exit carries on without its switch, and the status says so
				v.settle(table.ExitChange(), broken)
				v.publish()
				says("once the switch is gone", "still sends its internet traffic by "+name+", and its kill switch is not confirmed. It was asked for "+name+", ",
					"The change is not in place yet, waiting for the kill switch: "+cause+".")
				if exit := v.c.requestedExit(offered); exit.Verified || exit.Traffic != control.ExitTrafficExit {
					t.Errorf("once the switch is gone the status is %+v", exit)
				}
				v.settle(table.ExitChange(), in)
				v.publish()
				says("with the switch back", taken, " Kill switch passing.")
			})
		}
	}
}

// A reload has the tun refuse an exit that is in, and one that is refused behind its table can cost a change its own. The status names the
// reload in both, and a command's own table ends the second.
func TestExitStatusNamesTheReloadTheChangeWaitsFor(t *testing.T) {
	v := verbOf(t, publishExitOf("near", "none", "near", "far"))
	answer := publishPending(t, v.publishCase, publishFar)
	const refused = "This node takes no exit, and its internet traffic is refused. "
	before := v.stamp()
	for _, change := range []uint64{before + 1, before} {
		v.settle(change, func(r *kernel.ExitReport) { r.Leads = ledBoth })
		if text, want := v.text(), refused+"It was asked for near, the file's default. The change is not in place yet, waiting for the reload."; text != want {
			t.Errorf("while the reload is pending and change %d reported the status says %q, want %q", change, text, want)
		}
	}
	answerReload(t, v.c, answer, nil)
	// what is still owed waits for a reload of the same exit as well
	answer = publishPending(t, v.publishCase, publishTable)
	v.settle(v.stamp(), func(r *kernel.ExitReport) { r.Leads = ledBoth })
	if text := v.text(); !strings.HasPrefix(text, refused) || !strings.HasSuffix(text, " waiting for the reload.") {
		t.Errorf("while the next reload is pending the status says %q", text)
	}
	answerReload(t, v.c, answer, errors.New("the trial fails"))
	before = loseTable(t, v.publishCase, publishTable, false, errors.New("the trial fails"))
	v.settle(before, func(r *kernel.ExitReport) { r.Leads = ledBoth })
	v.publish()
	want := refused + "It was asked for far, the file's default. The change is not in place yet, waiting for the next reload: the refused reload of " + v.path +
		" took the place of its cap.table, which the next reload hands over again."
	if text := v.text(); text != want {
		t.Errorf("behind the refused reload the status says %q, want %q", text, want)
	}

	next := v.use("far")
	table := v.taken(t)
	v.settle(before, func(r *kernel.ExitReport) { r.Leads = ledBoth })
	v.publish()
	if text := v.text(); !strings.HasSuffix(text, " The change is not in place yet, waiting for the reconciler's next pass.") {
		t.Errorf("with a command's table handed over the status says %q", text)
	}
	v.settle(table.ExitChange(), verifies(table))
	v.publish()
	v.answered(t, next, control.ExitApplied, "saved")
}

// A node in mode off that a reload takes to an exit has the tun refuse as well, and its status says what for.
func TestExitStatusOfModeOffNamesTheReloadThatRefuses(t *testing.T) {
	p := aheadOf(t)
	answer := publishPending(t, p.publishCase, publishNear)
	want := "This node takes no exit, and its internet traffic leaves by its own uplink. It writes no cap.exit now. The change is not in place yet, waiting for the reload."
	if text := strings.Join(control.ExitText(p.c.requestedExit(nil)), " "); text != want {
		t.Errorf("while the reload is pending the status says %q, want %q", text, want)
	}
	answerReload(t, p.c, answer, errors.New("refused"))
	p.settle(p.stamp(), aheadOff)
	p.publish()
	if exit := p.c.requestedExit(nil); exit.Pending != nil || exit.Applied.Kind != control.ExitKindOff {
		t.Errorf("once the reload is refused the status is %+v, waiting for %+v", exit, exit.Pending)
	}
}

// A report from before a stop, a start or a refused table tells of neither what is in now nor what is out.
func TestExitStatusTakesNoOutdatedReportAsTheLastWord(t *testing.T) {
	v := verbOf(t, publishExitOf("near", "none", "near", "far"))
	v.outdate()
	if exit := v.c.requestedExit(nil); exit.Verified || exit.Pending == nil || *exit.Pending != (control.ExitPending{Step: "reconciler's next pass"}) {
		t.Errorf("behind an outdated report the status is %+v, waiting for %+v", exit, exit.Pending)
	}
	if report := v.c.DebugExit().Report; report == nil || !report.Outdated {
		t.Errorf("the debug view gives an outdated report as %+v", report)
	}
	verb := func(ask func(context.Context) (control.Result, error)) {
		t.Helper()
		if _, err := ask(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	verb(v.c.Down)
	if !v.c.DebugExit().Owed {
		t.Error("ahead of the withdrawal the debug view has nothing owed")
	}
	v.settle(v.stamp(), stopped)
	v.publish()
	if text := v.text(); !strings.HasSuffix(text, " The kernel holds no exit and no kill switch.") || v.c.DebugExit().Owed {
		t.Errorf("once the reconciler has withdrawn the status says %q", text)
	}
	verb(v.c.Up)
	verb(v.c.Down)
	if text := v.text(); !strings.HasSuffix(text, " It is down and has yet to withdraw the exit and its kill switch.") {
		t.Errorf("behind the report of an earlier stop the status says %q", text)
	}
	answer := v.use("far")
	table := v.taken(t)
	v.settle(table.ExitChange(), func(r *kernel.ExitReport) { stopped(r); r.OtherError, r.Outdated = "a route stayed", true })
	select {
	case got := <-answer:
		t.Fatalf("the command answered %+v behind an outdated report", got)
	case <-time.After(publishQuiet):
	}
	v.settle(table.ExitChange(), stopped)
	v.publish()
	v.answered(t, answer, control.ExitSaved, "saved")
}

// exitNamed is exitAsked as the control socket gives it to the client
func exitNamed(name string, sids ...netip.Addr) *control.ExitChoice {
	return (*control.ExitChoice)(exitAsked(name, sids...))
}

// exitAsked is the choice exit use sends for a name or for segments
func exitAsked(name string, sids ...netip.Addr) *exitchoice.Choice {
	switch {
	case sids != nil:
		return &exitchoice.Choice{Kind: "list", SIDs: sids}
	case name == "default":
		return nil
	case name == "auto":
		return &exitchoice.Choice{Kind: "auto"}
	}
	return &exitchoice.Choice{Kind: "path", Name: name}
}
