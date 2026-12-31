// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package client

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/babel"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/logtest"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

// verbCase is a node whose reconciler checks and takes each table a command
// hands it, and reports only what the test settles.
type verbCase struct {
	*publishCase
	dir    string
	tables chan kernel.Table
	// unfit is the check's answer to a table, and ended the hand over's
	unfit, ended error
	// saved is the choice on disk as the reconciler was handed the table, and refused what the tun did with a default
	saved   *exitchoice.Choice
	refused bool
	// done takes the place of the reconciler's end
	done   chan struct{}
	kernel control.KernelStatus
}

type verbAnswer struct {
	result control.Result
	err    error
	took   time.Duration
}

func verbOf(t *testing.T, exit *exitchoice.File) *verbCase {
	t.Helper()
	v := &verbCase{publishCase: publishOf(t, exit), dir: t.TempDir(), tables: make(chan kernel.Table, 8), done: make(chan struct{})}
	v.resolves(t)
	adapter := v.c.reconcilerNow()
	adapter.PrepareFinal = func(table kernel.Table, _ []schema.Prefix, _ []netip.Prefix) (func() (<-chan error, error), error) {
		if v.unfit != nil {
			return nil, v.unfit
		}
		return func() (<-chan error, error) {
			if v.ended != nil {
				return nil, v.ended
			}
			var err error
			if v.saved, _, err = exitchoice.Load(v.dir); err != nil {
				return nil, err
			}
			v.refused = v.c.Mesh.Steering().RefusesDefault()
			v.tables <- table
			return nil, nil
		}, nil
	}
	reports := adapter.Reports
	adapter.Reports = func() (kernel.ExitReport, uint64, <-chan struct{}, <-chan struct{}) {
		report, last, changed, _ := reports()
		return report, last, changed, v.done
	}
	adapter.Status = func() control.KernelStatus { return v.kernel }
	v.c.SetReconciler(adapter)
	v.c.reloadMu.Lock()
	v.c.record.dir = v.dir
	v.c.noteExit()
	table := *v.c.requested.table
	v.c.reloadMu.Unlock()
	v.settle(table.ExitChange(), verifies(table))
	return v
}

func (v *verbCase) ask(run func() (control.Result, error)) <-chan verbAnswer {
	answer := make(chan verbAnswer, 1)
	go func() {
		asked := time.Now()
		result, err := run()
		answer <- verbAnswer{result, err, time.Since(asked)}
	}()
	return answer
}

func (v *verbCase) use(name string, sids ...netip.Addr) <-chan verbAnswer {
	return v.ask(func() (control.Result, error) { return v.c.UseExit(context.Background(), exitNamed(name, sids...)) })
}

func (v *verbCase) clear() <-chan verbAnswer {
	return v.ask(func() (control.Result, error) { return v.c.ClearExit(context.Background()) })
}

// taken waits until a command has handed its table over and let go of the node
func (v *verbCase) taken(t *testing.T) kernel.Table {
	t.Helper()
	table := awaited(t, "the reconciler to be handed the table", v.tables)
	v.c.reloadMu.Lock()
	defer v.c.reloadMu.Unlock()
	return table
}

// verifies edits a report into that of a pass that found table in place
func verifies(table kernel.Table) func(*kernel.ExitReport) {
	return func(r *kernel.ExitReport) {
		mode := table.Mode()
		if mode != nil {
			r.Leads = ledBoth
		}
		if r.Asked = mode != nil && mode.Refuses(); r.Asked {
			r.Switch = kernel.ExitSwitchPassing
		} else {
			r.Switch = kernel.ExitSwitchDeleted
		}
	}
}

// answered wants state from the command as soon as it holds. At its end the command reads once more, which would hide a change it was not woken for.
func (v *verbCase) answered(t *testing.T, answer <-chan verbAnswer, state, record string) string {
	t.Helper()
	got := awaited(t, "the command's answer", answer)
	if got.err != nil {
		t.Fatalf("the command was refused: %v", got.err)
	}
	if state != control.ExitWaits && got.took >= control.ExitWait {
		t.Errorf("the command answered %s after %v, at the end of its wait", state, got.took)
	}
	if want := (control.ExitResult{State: state, Record: record}); got.result.Exit == nil || *got.result.Exit != want {
		t.Fatalf("the command answered %+v with %q, want %+v", got.result.Exit, got.result.Detail, want)
	}
	return got.result.Detail
}

func (v *verbCase) until(t *testing.T, what string, shown func(control.ExitStatus) bool) {
	t.Helper()
	for deadline := time.Now().Add(convergeBudget); !shown(v.c.requestedExit(nil)); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s, and the status shows %+v", what, v.c.requestedExit(nil))
		}
	}
}

func (v *verbCase) text() string { return strings.Join(control.ExitText(v.c.requestedExit(nil)), " ") }

func (v *verbCase) stored(t *testing.T) *exitchoice.Choice {
	t.Helper()
	choice, _, err := exitchoice.Load(v.dir)
	if err != nil {
		t.Fatal(err)
	}
	return choice
}

func (v *verbCase) lastVerb(t *testing.T) map[string]string {
	t.Helper()
	verbs := v.c.events.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "control.verb" }, 0)
	if len(verbs) == 0 {
		t.Fatal("no command was recorded")
	}
	return verbs[len(verbs)-1].Attrs
}

var (
	verbNear = schema.MustAddr("3fff:b:0:306::3").Addr
	verbFar  = schema.MustAddr("3fff:b:0:206::1").Addr
)

// The tun refuses a default until a pass has put the new table in with its kill switch, on the smaller MTU of the two, and the choice is on disk before the reconciler has the table.
func TestUseExitMovesTheNodeOnceAPassAppliedTheTable(t *testing.T) {
	v := verbOf(t, publishExitOf("near", "none", "near", "far"))
	v.follow(t)
	before := v.stamp()
	answer := v.use("far")
	table := v.taken(t)
	if table.ExitChange() <= before {
		t.Fatalf("the table is stamped %d after %d", table.ExitChange(), before)
	}
	if got := v.saved; got == nil || got.Kind != "path" || got.Name != "far" {
		t.Fatalf("the reconciler has the table and the saved choice is %+v", got)
	}
	waits := publishWant{sids: publishRefuses, mtu: 1320, owed: true}
	v.want(t, "before any pass", waits)
	// the command reads reports beside the loop, so a report read is not yet one the tun was judged by, and publish judges it here
	v.settle(before, nil)
	v.publish()
	v.want(t, "after a pass on the older table", waits)
	v.settle(table.ExitChange(), func(r *kernel.ExitReport) { r.Switch = kernel.ExitSwitchNotHolding })
	v.publish()
	v.want(t, "after a pass that left out the kill switch", waits)
	select {
	case got := <-answer:
		t.Fatalf("the command answered %+v before the pass", got)
	default:
	}
	v.settle(table.ExitChange(), verifies(table))
	detail := v.answered(t, answer, control.ExitApplied, "saved")
	v.want(t, "once the command answered", publishWant{sids: 2, mtu: 1320})
	if !strings.HasPrefix(detail, "This node takes far, chosen with ranet3 exit use at ") ||
		!strings.HasSuffix(detail, " UTC, over the file's default near. Kill switch passing.") {
		t.Errorf("the command says %q", detail)
	}
	if got := v.lastVerb(t); got["verb"] != "exit use" || got["exit"] != "far" || got["state"] != "applied" || got["record"] != "saved" || got["err"] != "" {
		t.Errorf("the command was recorded as %v", got)
	}
}

// The pass alone does not end the wait, since the tun still refuses.
func TestUseExitWaitsForTheTunPastThePass(t *testing.T) {
	v := verbOf(t, publishExitOf("near", "none", "near", "far"))
	answer := v.use("far")
	table := v.taken(t)
	v.settle(table.ExitChange(), verifies(table))
	v.until(t, "the status to show the tun's step", func(exit control.ExitStatus) bool {
		return exit.Pending != nil && exit.Pending.Step == "tun"
	})
	select {
	case got := <-answer:
		t.Fatalf("the command answered %+v before the tun took the exit", got)
	case <-time.After(publishQuiet):
	}
	v.publish()
	v.answered(t, answer, control.ExitApplied, "saved")
}

// A refused reload whose table stays in costs the node the one it had asked for. A command hands that over again with its own exit, and the
// next reload does where it is refused behind the table. The status then keeps the refusal alone, through that reload too.
func TestLostTableHandedOverAgainLeavesTheRefusal(t *testing.T) {
	busy := errors.New("the device is busy")
	for name, again := range map[string]func(*testing.T, *verbCase, func(string)){
		"by a command": func(t *testing.T, v *verbCase, names func(string)) {
			answer := v.use("near")
			table := v.taken(t)
			names("with the table handed over")
			v.settle(table.ExitChange(), verifies(table))
			v.publish()
			v.answered(t, answer, control.ExitApplied, "saved")
		},
		"by a reload the device refuses": func(t *testing.T, v *verbCase, _ func(string)) {
			v.dev.set = func(int) error { return busy }
			next, tables := *v.c.config(), len(v.leaf.tables)
			next.Link.MTU = 1390
			writeConfig(t, v.path, &next)
			if err := v.c.ReloadFrom(v.path); !errors.Is(err, busy) || len(v.leaf.tables) != tables+2 {
				t.Fatalf("the reload ended with %v and %d tables, want the device's refusal behind a table and the one before", err, len(v.leaf.tables)-tables)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			v := verbOf(t, publishExitOf("near", "none", "near", "far"))
			v.reload(t, publishFar)
			stays := loseTable(t, v.publishCase, publishTable, false, errors.New("the trial fails"))
			refused := *v.c.lateReload.Load()
			v.settle(stays, nil)
			v.publish()
			if late := v.c.lateReload.Load(); late == nil || late.Error != refused.Error+", and the cap.table asked for before it is not in, which the next reload hands over again" {
				t.Fatalf("behind the refusal the status keeps %+v, want the table it cost", late)
			}
			names := func(when string) {
				t.Helper()
				if late := v.c.lateReload.Load(); late == nil || late.State != control.ReloadRefused || late.Path != v.path || late.Error != refused.Error {
					t.Errorf("%s the status keeps %+v, want the refusal alone", when, late)
				}
			}
			again(t, v, names)
			names("at the end")
		})
	}
}

// A refused choice moves the device back. Where the device refuses that, each pass asks it again, and what is planned before then starts from
// the MTU it runs.
func TestRefusedChoiceAsksTheDeviceAgain(t *testing.T) {
	busy := errors.New("the device is busy")
	for _, tc := range []struct {
		fallback string
		// half says that the device answers the smaller MTU with an error and takes it all the same
		half bool
		sids int
		says string
	}{
		{"none", false, publishRefuses, "the choice is not saved"},
		{"uplink", false, 1, "the choice is not saved"},
		{"none", true, publishRefuses, "the exit was not changed"},
		{"uplink", true, 1, "the exit was not changed"},
	} {
		t.Run(fmt.Sprintf("%s, half %t", tc.fallback, tc.half), func(t *testing.T) {
			v := verbOf(t, publishExitOf("near", tc.fallback, "near", "far"))
			if err := os.Mkdir(filepath.Join(v.dir, "exit"), 0o700); err != nil {
				t.Fatal(err)
			}
			v.dev.set = busyDevice(v, busy, tc.half)
			_, err := v.c.UseExit(context.Background(), exitNamed("far"))
			if !errors.Is(err, busy) || !strings.Contains(err.Error(), tc.says) {
				t.Fatalf("the command was refused with %v, want %q and the device", err, tc.says)
			}
			// a command prints the first line of its refusal alone
			if text := err.Error(); strings.Contains(text, "\n") || !strings.Contains(text, "the tun's mtu did not come back: ") {
				t.Errorf("the command was refused with %q, want the device's mtu in the same line", text)
			}
			v.want(t, "after the refusal", publishWant{sids: tc.sids, mtu: 1320, waiting: 1336, owed: true})
			for range 2 {
				v.publish()
				v.want(t, "with the device still busy", publishWant{sids: 1, mtu: 1320, waiting: 1336, owed: true})
			}
			v.dev.set = nil
			v.publish()
			v.want(t, "once the device takes it", publishWant{sids: 1, mtu: 1336})
		})
	}
}

// A stop can come between the save of a choice and its table. Where the device refuses the way back as well, the command still says both in the
// one line it prints.
func TestChoiceAheadOfAStopNamesTheDeviceInItsOneLine(t *testing.T) {
	busy := errors.New("the device is busy")
	v := verbOf(t, publishExitOf("near", "none", "near", "far"))
	v.dev.set, v.ended = busyDevice(v, busy, false), kernel.ErrStopping
	_, err := v.c.UseExit(context.Background(), exitNamed("far"))
	if !errors.Is(err, kernel.ErrStopping) || !errors.Is(err, busy) {
		t.Fatalf("the command was refused with %v, want the stop and the device", err)
	}
	text := err.Error()
	for _, says := range []string{"the reconciler did not take the exit: ", "the choice is saved, and the next start takes it", "the tun's mtu did not come back: "} {
		if !strings.Contains(text, says) {
			t.Errorf("the command was refused with %q, want %q in it", text, says)
		}
	}
	if strings.Contains(text, "\n") {
		t.Errorf("the command was refused with %q, want one line", text)
	}
	if got := v.stored(t); got == nil || got.Name != "far" {
		t.Errorf("the saved choice is %+v, want far", got)
	}
}

// busyDevice refuses every larger MTU, and with half each smaller one that it takes.
func busyDevice(v *verbCase, busy error, half bool) func(int) error {
	return func(mtu int) error {
		if mtu > v.dev.size {
			return busy
		}
		v.dev.size = mtu
		if half {
			return busy
		}
		return nil
	}
}

// The MTU the tun was already waiting for stays the one it waits for.
func TestRefusedChoiceKeepsTheMTUTheTunWaitsFor(t *testing.T) {
	busy := errors.New("the device is busy")
	v := verbOf(t, publishExitOf("far", "uplink", "near", "far"))
	v.dev.set = busyDevice(v, busy, false)
	v.reload(t, func(next *config.Config) { next.Cap.Exit = publishExitOf("near", "uplink", "near", "far") })
	v.settle(v.stamp(), aheadOff)
	v.publish()
	v.want(t, "behind the reload", publishWant{sids: 1, mtu: 1320, waiting: 1336, owed: true})
	if err := os.Mkdir(filepath.Join(v.dir, "exit"), 0o700); err != nil {
		t.Fatal(err)
	}
	far := v.c.config().Cap.Exit.Paths["far"]
	longer := exitNamed("", append([]netip.Addr{netip.MustParseAddr("3fff:9::77")}, far[0].Addr, far[1].Addr)...)
	if _, err := v.c.UseExit(context.Background(), longer); !errors.Is(err, busy) || !strings.Contains(err.Error(), "the choice is not saved") {
		t.Fatalf("the command was refused with %v, want the choice and the device", err)
	}
	v.want(t, "after the refusal", publishWant{sids: 1, mtu: 1304, waiting: 1336, owed: true})
	v.dev.set = nil
	v.publish()
	v.want(t, "once the device takes it", publishWant{sids: 1, mtu: 1336})
}

func TestExitCommandsAskForWhatTheyName(t *testing.T) {
	for _, tc := range []struct {
		name, fallback string
		saved          *exitchoice.Choice
		ask            func(*verbCase) <-chan verbAnswer
		record         string
		want           *exitchoice.Choice
		sids           int
		switched       bool
		says           string
	}{
		{"auto", "none", nil, func(v *verbCase) <-chan verbAnswer { return v.use("auto") }, "saved",
			&exitchoice.Choice{Kind: "auto"}, 0, true, "This node takes auto, the exit the mesh selects, which carries nothing, and its internet traffic is refused: the mesh gives this node no default route. It was asked for auto, "},
		{"a list", "none", nil, func(v *verbCase) <-chan verbAnswer { return v.use("", verbFar) }, "saved",
			&exitchoice.Choice{Kind: "list", SIDs: []netip.Addr{verbFar}}, 1, true, "This node takes the segments 3fff:b:0:206::1, chosen with ranet3 exit use --sids at "},
		{"clear", "none", nil, (*verbCase).clear, "saved",
			&exitchoice.Choice{Kind: "clear"}, 0, false, "over the file's default near. What it sends from an overlay address can leave by the exit the mesh selects, which is none now. The fallback holds nothing until ranet3 exit use chooses an exit."},
		{"default", "none", &exitchoice.Choice{Kind: "clear"}, func(v *verbCase) <-chan verbAnswer { return v.use("default") }, "ended",
			nil, 1, true, "This node takes near, the file's default. Kill switch passing."},
		{"default with none saved", "none", nil, func(v *verbCase) <-chan verbAnswer { return v.use("default") }, "ended",
			nil, 1, true, "This node takes near, the file's default."},
		{"the path in force", "none", nil, func(v *verbCase) <-chan verbAnswer { return v.use("near") }, "saved",
			&exitchoice.Choice{Kind: "path", Name: "near"}, 1, true, "This node takes near, chosen with ranet3 exit use at "},
		{"a path beside the uplink", "uplink", nil, func(v *verbCase) <-chan verbAnswer { return v.use("far") }, "saved",
			&exitchoice.Choice{Kind: "path", Name: "far"}, 2, false, "No kill switch, since the fallback is the uplink."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := verbOf(t, publishExitOf("near", tc.fallback, "near", "far"))
			if tc.saved != nil {
				if _, err := exitchoice.Save(v.dir, *tc.saved, time.Now()); err != nil {
					t.Fatal(err)
				}
				v.c.reloadMu.Lock()
				v.c.record.saved = tc.saved
				v.c.reloadMu.Unlock()
			}
			v.follow(t)
			answer := tc.ask(v)
			table := v.taken(t)
			if mode := table.Mode(); (mode != nil && mode.Refuses()) != tc.switched {
				t.Errorf("the table's mode is %+v, want the kill switch asked for = %t", mode, tc.switched)
			}
			v.settle(table.ExitChange(), verifies(table))
			if detail := v.answered(t, answer, control.ExitApplied, tc.record); !strings.Contains(detail, tc.says) {
				t.Errorf("the command says %q, want %q", detail, tc.says)
			}
			if got := v.stored(t); (got == nil) != (tc.want == nil) || got != nil && (got.Kind != tc.want.Kind || got.Name != tc.want.Name || !slices.Equal(got.SIDs, tc.want.SIDs)) {
				t.Errorf("the saved choice is %+v, want %+v", got, tc.want)
			}
			if got := v.steersTo(); got != tc.sids {
				t.Errorf("the tun takes a default of %d segments, want %d", got, tc.sids)
			}
		})
	}
}

// The pass on a new table puts the host's defaults into the tun ahead of the tun's own move, so a command that changes the exit has the tun
// refuse them before its table goes out. A choice of what is in force changes nothing there, and an exit left for direct egress carries on.
func TestExitCommandsRefuseADefaultBeforeTheHandOver(t *testing.T) {
	for _, tc := range []struct {
		name    string
		ask     func(*verbCase) <-chan verbAnswer
		refuses bool
		// sids counts the segments the tun steers to once the change is in
		sids int
	}{
		{"another path", func(v *verbCase) <-chan verbAnswer { return v.use("far") }, true, 2},
		{"a list", func(v *verbCase) <-chan verbAnswer { return v.use("", verbFar) }, true, 1},
		{"auto", func(v *verbCase) <-chan verbAnswer { return v.use("auto") }, true, 0},
		{"the path in force", func(v *verbCase) <-chan verbAnswer { return v.use("near") }, false, 1},
		{"the default in force", func(v *verbCase) <-chan verbAnswer { return v.use("default") }, false, 1},
		{"the segments of the path in force", func(v *verbCase) <-chan verbAnswer { return v.use("", verbNear) }, false, 1},
		{"direct egress", (*verbCase).clear, false, 0},
	} {
		for _, fallback := range []string{"none", "uplink"} {
			t.Run(tc.name+" under "+fallback, func(t *testing.T) {
				v := verbOf(t, publishExitOf("near", fallback, "near", "far"))
				answer := tc.ask(v)
				table := v.taken(t)
				if v.refused != tc.refuses {
					t.Errorf("the tun refused a default %t as the table was handed over, want %t", v.refused, tc.refuses)
				}
				carries := 1
				if tc.refuses {
					carries = publishRefuses
				}
				if got := v.steersTo(); got != carries {
					t.Errorf("until the change is in the tun takes a default of %d segments, want %d", got, carries)
				}
				v.settle(table.ExitChange(), verifies(table))
				v.publish()
				v.answered(t, answer, control.ExitApplied, map[bool]string{false: "saved", true: "ended"}[tc.name == "the default in force"])
				if got := v.steersTo(); got != tc.sids {
					t.Errorf("once the change is in the tun takes a default of %d segments, want %d", got, tc.sids)
				}
			})
		}
	}
}

// The segments of the exit in force ask for no other one, by a list or by a name, so the tun goes on through the command and through a pass that
// fails behind it. The saved choice, the answer and the status show the form asked for last.
func TestExitCommandByTheSegmentsInForceInterruptsNothing(t *testing.T) {
	v := verbOf(t, publishExitOf("near", "none", "near", "far"))
	v.follow(t)
	for _, step := range []struct {
		name string
		sids []netip.Addr
		kind string
		says string
	}{
		{"", []netip.Addr{verbNear}, control.ExitKindList, "This node takes the segments 3fff:b:0:306::3, chosen with ranet3 exit use --sids at "},
		{"near", nil, control.ExitKindPath, "This node takes near, chosen with ranet3 exit use at "},
	} {
		answer := v.use(step.name, step.sids...)
		table := v.taken(t)
		if v.refused || v.steersTo() != 1 {
			t.Errorf("%s: as the table goes out the tun refuses a default %t and steers to %d segments, want it to go on", step.kind, v.refused, v.steersTo())
		}
		v.settle(table.ExitChange(), func(r *kernel.ExitReport) { r.RouteError = "the write failed" })
		v.publish()
		if got := v.steersTo(); got != 1 {
			t.Errorf("%s: behind a failed pass the tun steers to %d segments, want 1", step.kind, got)
		}
		v.settle(table.ExitChange(), verifies(table))
		if detail := v.answered(t, answer, control.ExitApplied, "saved"); !strings.HasPrefix(detail, step.says) {
			t.Errorf("the command says %q, want it to open with %q", detail, step.says)
		}
		if got := v.stored(t); got == nil || got.Kind != step.kind {
			t.Errorf("the saved choice is %+v, want a %s", got, step.kind)
		}
		if exit := v.c.Exits().Exit; exit.Requested.Kind != step.kind || exit.Applied.Kind != step.kind || !exit.Verified {
			t.Errorf("the list shows %+v as asked for and %+v as applied, want a %s", exit.Requested, exit.Applied, step.kind)
		}
	}
}

// steersTo is the length of the path the tun gives a default, 0 where it follows the mesh, or publishRefuses
func (v *verbCase) steersTo() int {
	steering := v.c.Mesh.Steering()
	if path := steering.Default(); path != nil {
		return len(path.Path)
	}
	if steering.RefusesDefault() {
		return publishRefuses
	}
	return 0
}

// A refused command leaves the record, the request, the tun and the reconciler as they were. An exit that needs the kill switch is back once a
// report has it in, and one that does not in the same call.
func TestExitCommandsRefuseAndChangeNothing(t *testing.T) {
	near := func(names ...string) *exitchoice.File { return publishExitOf("near", "none", append(names, "near")...) }
	var long []netip.Addr
	for i := range srv6.MaxSegments + 1 {
		long = append(long, netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: byte(i + 1)}))
	}
	use := func(name string, sids ...netip.Addr) func(*verbCase) (control.Result, error) {
		return func(v *verbCase) (control.Result, error) {
			return v.c.UseExit(context.Background(), exitNamed(name, sids...))
		}
	}
	direct := func(v *verbCase) (control.Result, error) { return v.c.ClearExit(context.Background()) }
	serve := func(change func(*config.Config)) func(*testing.T, *verbCase) {
		return func(_ *testing.T, v *verbCase) {
			view := *v.c.serving.Load()
			cfg := *view.cfg
			change(&cfg)
			view.cfg = &cfg
			v.c.serving.Store(&view)
		}
	}
	// reserving is set once a command asks for the reservation, which one with little time left can miss on a loaded machine.
	var reserving bool
	for _, tc := range []struct {
		name  string
		file  *exitchoice.File
		setup func(*testing.T, *verbCase)
		ask   func(*verbCase) (control.Result, error)
		want  string
	}{
		{"no block", near(), serve(func(cfg *config.Config) { cfg.Cap.Exit = nil }), use("near"), "writes no cap.exit"},
		{"clear without the block", near(), serve(func(cfg *config.Config) { cfg.Cap.Exit = nil }), direct, "writes no cap.exit"},
		{"an exit node without the block", near(), serve(func(cfg *config.Config) {
			cfg.Cap.Exit = nil
			cfg.Cap.Route = &babel.Routes{Announce: announce("0.0.0.0/0")}
		}), use("near"), "this node is an exit itself and writes no cap.exit"},
		{"auto on an exit node", publishExitOf("near", "uplink", "near"), serve(func(cfg *config.Config) {
			cfg.Cap.Route = &babel.Routes{Announce: announce("0.0.0.0/0")}
		}), use("auto"), "and auto was asked for: an exit takes cap.exit only"},
		{"a sourced key", near(), serve(func(cfg *config.Config) {
			table := *cfg.Cap.Table
			table.Sourced = &kernel.Sourced{}
			cfg.Cap.Table = &table
		}), use("near"), "under which no command changes the exit: write cap.exit default and run ranet3 reload"},
		{"a sourced key over a saved choice", near(), func(t *testing.T, v *verbCase) {
			v.kernel.Sourced, v.c.record.saved = &control.KernelSourced{}, exitAsked("near")
		}, use("near"), "the saved choice outranks cap.exit default, so take cap.exit out of the file"},
		{"a sourced key over a choice that cannot be read", near(), func(t *testing.T, v *verbCase) {
			v.kernel.Sourced, v.c.record.readErr = &control.KernelSourced{}, errors.New("bad record")
		}, direct, "the saved choice outranks cap.exit default, so take cap.exit out of the file"},
		{"a sourced table in force", near(), func(_ *testing.T, v *verbCase) { v.kernel.Sourced = &control.KernelSourced{} }, direct, "cap.table.sourced"},
		{"no state directory", near(), func(_ *testing.T, v *verbCase) { v.c.record.dir = "" }, use("near"), "keeps no state directory"},
		{"an undefined path", near("far"), nil, use("west"), `path "west": undefined path, cap.exit paths names far, near`},
		{"a reserved name", near(), nil, use("none"), "reserved name"},
		{"no default", &exitchoice.File{Paths: map[string][]schema.Addr{"near": {{Addr: verbNear}}}}, nil, use("default"), "no exit default configured"},
		{"a list past the limit", near(), nil, use("", long...), "sids must contain 1 to 16 addresses"},
		{"a list past link.mtu", near(), nil, use("", long[:srv6.MaxSegments]...), "mtu"},
		{"a segment twice", near(), nil, use("", verbFar, verbFar), "duplicates"},
		{"an IPv4 segment", near(), nil, use("", netip.MustParseAddr("192.0.2.1")), "not a usable IPv6 segment address"},
		{"a table the reconciler refuses", near("far"), func(_ *testing.T, v *verbCase) { v.unfit = errors.New("the table is refused") }, use("far"), "the table is refused"},
		{"an MTU the tun refuses", near("far"), func(_ *testing.T, v *verbCase) {
			v.dev.set = func(int) error { return errors.New("the device refused the mtu") }
		}, use("far"), "the device refused the mtu"},
		{"a choice that cannot be saved", near("far"), func(t *testing.T, v *verbCase) {
			if err := os.Mkdir(filepath.Join(v.dir, "exit"), 0o700); err != nil {
				t.Fatal(err)
			}
		}, use("far"), "the choice is not saved"},
		{"a choice that cannot be removed", near(), func(t *testing.T, v *verbCase) {
			if err := os.Mkdir(filepath.Join(v.dir, "exit"), 0o700); err != nil {
				t.Fatal(err)
			}
		}, use("default"), "the saved choice is not removed"},
		{"a stopping node", near(), func(_ *testing.T, v *verbCase) { v.c.MarkStopping() }, use("near"), "this node is stopping, so it cannot change its exit"},
		{"a command asked too long ago", near(), nil, func(v *verbCase) (control.Result, error) {
			return v.c.chooseExit(context.Background(), "exit use", exitAsked("auto"), time.Now().Add(-control.ExitWait))
		}, "so it started nothing"},
		{"a reconciler that still deletes the kill switch", near(), func(_ *testing.T, v *verbCase) {
			adapter := v.c.reconcilerNow()
			reserving = false
			adapter.Reserve = func() (func(), <-chan struct{}, error) {
				reserving = true
				return nil, make(chan struct{}), nil
			}
			v.c.SetReconciler(adapter)
		}, func(v *verbCase) (control.Result, error) {
			for left := publishQuiet; ; left *= 2 {
				result, err := v.c.chooseExit(context.Background(), "exit use", exitAsked("auto"), time.Now().Add(left-control.ExitWait))
				if reserving || left > control.ExitWait {
					return result, err
				}
			}
		}, "the exit was not changed: the reconciler was still deleting the kill switch"},
		{"a caller that left", near(), nil, func(v *verbCase) (control.Result, error) {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			return v.c.UseExit(ctx, exitNamed("near"))
		}, "context canceled"},
		{"a down that came first", near(), func(_ *testing.T, v *verbCase) { v.c.yields = 1 }, use("near"), "came first"},
	} {
		for _, fallback := range []string{"none", "uplink"} {
			// the block of an exit node takes uplink alone
			if written := tc.file.Fallback; fallback == "none" && written != nil && *written == "uplink" {
				continue
			}
			t.Run(tc.name+" under "+fallback, func(t *testing.T) {
				file := *tc.file
				if file.Fallback = &fallback; file.Default == nil && fallback == "none" {
					// unwritten it is "none" too, and written it needs a default
					file.Fallback = nil
				}
				v := verbOf(t, &file)
				if tc.setup != nil {
					tc.setup(t, v)
				}
				requested, record, size, steering := v.c.requested, v.c.record, v.dev.size, v.c.Mesh.Steering()
				result, err := tc.ask(v)
				if err == nil {
					t.Fatalf("the command answered %+v, want a refusal", result)
				}
				if !strings.HasPrefix(err.Error(), "control: ") || !strings.Contains(err.Error(), tc.want) {
					t.Errorf("the refusal reads %q, want it to carry %q", err, tc.want)
				}
				if len(v.tables) != 0 {
					t.Error("the reconciler was handed a table")
				}
				if fallback == "none" {
					v.publish()
				}
				if v.c.requested.table != requested.table || v.c.steeringPending || v.c.tunWaits.Load() != nil {
					t.Error("the refused exit is requested")
				}
				if v.c.record != record {
					t.Errorf("the record went from %+v to %+v", record, v.c.record)
				}
				if v.dev.size != size || !sameSteeringDefault(v.c.Mesh.Steering(), steering) {
					t.Errorf("the tun runs %d bytes and %+v, want the %d and %+v it ran", v.dev.size, v.c.Mesh.Steering().Default(), size, steering.Default())
				}
				if got := v.lastVerb(t); got["err"] == "" || got["exit"] == "" || got["state"] != "" {
					t.Errorf("the refusal was recorded as %v", got)
				}
				if !v.c.reloadMu.TryLock() {
					t.Fatal("the refused command kept the lock")
				}
				v.c.reloadMu.Unlock()
				if v.leaf.released != len(v.leaf.writes) {
					t.Error("the refused command kept the table reservation")
				}
			})
		}
	}
}

// Under cap.table.sourced no command changes the exit, and a saved choice outranks the file's default. What the refusal and the status name instead
// brings the node to another exit, from a choice in force and from one that is held.
func TestSourcedNodeChangesItsExitByTwoReloads(t *testing.T) {
	const way = "take cap.exit out of the file and run ranet3 reload, which ends that choice, then write the block with the default to take and run it again"
	const held = " Under cap.table.sourced no command changes that. A reload of a file without cap.exit ends the choice, and the next one can write the block again."
	for _, hold := range []bool{false, true} {
		t.Run(fmt.Sprintf("held %t", hold), func(t *testing.T) {
			v := verbOf(t, publishExitOf("near", "none", "near", "far"))
			v.follow(t)
			answer := v.use("far")
			table := v.taken(t)
			v.settle(table.ExitChange(), verifies(table))
			v.answered(t, answer, control.ExitApplied, "saved")
			asked := func() string { return v.c.requestedExit(nil).Requested.Name }

			v.reload(t, func(next *config.Config) {
				table := *next.Cap.Table
				table.Sourced = &kernel.Sourced{To: []schema.Prefix{schema.MustPrefix("2001:db8:99::/96")}}
				next.Cap.Table = &table
				if hold {
					next.Cap.Exit = publishExitOf("near", "none", "near")
				}
			})
			for _, ask := range []func() (control.Result, error){
				func() (control.Result, error) { return v.c.UseExit(context.Background(), exitNamed("near")) },
				func() (control.Result, error) { return v.c.UseExit(context.Background(), nil) },
				func() (control.Result, error) { return v.c.ClearExit(context.Background()) },
			} {
				if _, err := ask(); err == nil || !strings.HasSuffix(err.Error(), way) {
					t.Errorf("a command was answered %v, want a refusal that ends with %q", err, way)
				}
			}
			if exit := v.c.requestedExit(nil); (exit.Held != "") != hold || !exit.Sourced || strings.Contains(v.text(), held) != hold {
				t.Errorf("the status is %+v and reads %q", exit, v.text())
			}
			v.reload(t, func(next *config.Config) { next.Cap.Exit = publishExitOf("near", "none", "near", "far") })
			if got := asked(); got != "far" {
				t.Fatalf("a reload that writes the default alone has the node ask for %q, want the saved far", got)
			}

			v.reload(t, func(next *config.Config) { next.Cap.Exit = nil })
			if got := v.stored(t); got != nil {
				t.Fatalf("behind a file without cap.exit the choice %+v is still saved", got)
			}
			v.reload(t, func(next *config.Config) { next.Cap.Exit = publishExitOf("near", "none", "near", "far") })
			if exit := v.c.requestedExit(nil); asked() != "near" || exit.By != control.ExitByDefault || exit.Held != "" {
				t.Errorf("behind the second reload the node asks for %+v, want the default near", exit)
			}
		})
	}
}

// An exit left for direct egress carries on past a second command for that, a refused one too.
func TestRefusedExitClearLeavesTheExitThatCarries(t *testing.T) {
	v := verbOf(t, publishExitOf("near", "none", "near", "far"))
	ctx, leave := context.WithCancel(context.Background())
	defer leave()
	answer := v.ask(func() (control.Result, error) { return v.c.ClearExit(ctx) })
	table := v.taken(t)
	carries := publishWant{sids: 1, mtu: 1336, waiting: 1400, owed: true}
	v.want(t, "ahead of the pass", carries)
	v.unfit = errors.New("the table is refused")
	if _, err := v.c.ClearExit(context.Background()); !errors.Is(err, v.unfit) {
		t.Fatalf("the second command was answered %v, want %v", err, v.unfit)
	}
	v.want(t, "after a command refused ahead of the tun's move", carries)
	v.unfit, v.ended = nil, errors.New("the reconciler took no table")
	if _, err := v.c.ClearExit(context.Background()); !errors.Is(err, v.ended) {
		t.Fatalf("the third command was answered %v, want %v", err, v.ended)
	}
	v.want(t, "after a command refused behind it", carries)
	if text := v.text(); !strings.HasPrefix(text, "This node still takes near. It was asked for direct egress, ") {
		t.Errorf("the status says %q", text)
	}
	v.settle(table.ExitChange(), verifies(table))
	v.publish()
	v.answered(t, answer, control.ExitApplied, "saved")
}

// A reload that waits for the reconciler refuses each command, the one that names the exit in force too, and the choice stays.
func TestExitCommandsAreRefusedWhileAReloadIsPending(t *testing.T) {
	v := verbOf(t, publishExitOf("near", "none", "near", "far"))
	answer := publishPending(t, v.publishCase, publishFar)
	for name, ask := range map[string]func() <-chan verbAnswer{
		"another exit":      func() <-chan verbAnswer { return v.use("far") },
		"the exit in force": func() <-chan verbAnswer { return v.use("near") },
		"the default":       func() <-chan verbAnswer { return v.use("default") },
		"clear":             v.clear,
	} {
		got := awaited(t, "the refusal", ask())
		if got.err == nil || !strings.Contains(got.err.Error(), "this node cannot change its exit until ranet3 status --long shows how that reload ended") {
			t.Errorf("%s was answered %+v, %v", name, got.result, got.err)
		}
	}
	if len(v.tables) != 0 || v.stored(t) != nil {
		t.Error("a refused command reached the reconciler or the record")
	}
	answerReload(t, v.c, answer, nil)
	next := v.use("near")
	table := v.taken(t)
	v.follow(t)
	v.settle(table.ExitChange(), verifies(table))
	v.answered(t, next, control.ExitApplied, "saved")
}

// A reload waiting inside its lock past the command's end leaves it nothing to start.
func TestExitCommandBehindALongReloadStartsNothing(t *testing.T) {
	v := verbOf(t, publishExitOf("near", "none", "near", "far"))
	v.c.reloadMu.Lock()
	const left = 50 * time.Millisecond
	asked := time.Now().Add(left - control.ExitWait)
	answer := v.ask(func() (control.Result, error) {
		return v.c.chooseExit(context.Background(), "exit use", exitAsked("far"), asked)
	})
	time.Sleep(2 * left)
	v.c.reloadMu.Unlock()
	if got := awaited(t, "the refusal", answer); got.err == nil || !strings.Contains(got.err.Error(), "held the node for 5 seconds") {
		t.Errorf("the command was answered %+v, %v", got.result, got.err)
	}
	if len(v.tables) != 0 || v.stored(t) != nil {
		t.Error("the late command reached the reconciler or the record")
	}
}

// The end of the wait alone has a command answer that its change is not in place yet, with a caller that stays and no pass on its table.
func TestExitCommandAnswersAtTheEndOfItsWait(t *testing.T) {
	v := verbOf(t, publishExitOf("near", "none", "near", "far"))
	v.follow(t)
	asked := time.Now()
	answer := v.ask(func() (control.Result, error) {
		return v.c.chooseExit(context.Background(), "exit use", exitAsked("far"), asked)
	})
	table := v.taken(t)
	if detail := v.answered(t, answer, control.ExitWaits, "saved"); !strings.Contains(detail, "The change is not in place yet, ") {
		t.Errorf("the command says %q, want it to say that the change is not in place yet", detail)
	}
	if early := time.Until(asked.Add(control.ExitWait)); early > 0 {
		t.Errorf("the command answered %v ahead of the end of its wait", early)
	}
	// the change goes on past the answer
	v.settle(table.ExitChange(), verifies(table))
	v.until(t, "the change to take place", func(exit control.ExitStatus) bool { return exit.Verified })
}

// A turn that a reload keeps from the kill switch finds one gone that an earlier turn deleted, so a change that asks for none is in place.
func TestExitCommandTakesASwitchDeletedBeforeAsDeleted(t *testing.T) {
	for name, tc := range map[string]struct {
		fallback string
		ask      func(*verbCase) <-chan verbAnswer
		opens    string
	}{
		"direct egress":            {"none", (*verbCase).clear, "This node sends its internet traffic by its own uplink, chosen with ranet3 exit clear at "},
		"a path beside the uplink": {"uplink", func(v *verbCase) <-chan verbAnswer { return v.use("far") }, "This node takes far, chosen with ranet3 exit use at "},
	} {
		t.Run(name, func(t *testing.T) {
			v := verbOf(t, publishExitOf("near", tc.fallback, "near", "far"))
			v.follow(t)
			answer := tc.ask(v)
			table := v.taken(t)
			v.settle(table.ExitChange(), func(r *kernel.ExitReport) {
				verifies(table)(r)
				r.Switch, r.StillDeleted = kernel.ExitSwitchNotAttempted, true
			})
			if detail := v.answered(t, answer, control.ExitApplied, "saved"); !strings.HasPrefix(detail, tc.opens) || strings.Contains(detail, "waiting") {
				t.Errorf("the command says %q, want it to open with %q", detail, tc.opens)
			}
			if report := v.c.DebugExit().Report; report == nil || report.Switch != string(kernel.ExitSwitchNotAttempted) || !report.StillDeleted {
				t.Errorf("the debug view gives the turn's own word as %+v", report)
			}
		})
	}
}

// No pass takes the exit of a stopped reconciler, so the tun follows once that has withdrawn, and the answer says what the exit waits for.
func TestExitCommandOnAStoppedReconcilerSavesTheChoice(t *testing.T) {
	stops := map[string]struct {
		stop         func(*Client) error
		says, direct string
	}{
		"down": {func(c *Client) error { _, err := c.Down(context.Background()); return err }, "This node takes no exit until ranet3 up, since it is down, and its internet traffic leaves by its own uplink. ", "It is down"},
		"disable": {func(c *Client) error {
			_, err := c.SetSubsystem(context.Background(), control.SubsystemReconciler, false)
			return err
		}, "This node takes no exit until ranet3 enable reconciler, since its reconciler is disabled, and its internet traffic leaves by its own uplink. ", "Its reconciler is disabled"},
	}
	for name, tc := range stops {
		t.Run(name+" before", func(t *testing.T) {
			v := verbOf(t, publishExitOf("near", "none", "near", "far"))
			if err := tc.stop(v.c); err != nil {
				t.Fatal(err)
			}
			v.settle(v.stamp(), stopped)
			answer := v.use("far")
			table := v.taken(t)
			v.want(t, "with the table handed over", publishWant{sids: publishRefuses, mtu: 1320, owed: true})
			v.settle(table.ExitChange(), stopped)
			v.publish()
			if detail := v.answered(t, answer, control.ExitSaved, "saved"); !strings.HasPrefix(detail, tc.says+"It was asked for far, chosen with ranet3 exit use at ") ||
				!strings.HasSuffix(detail, " The kernel holds no exit and no kill switch.") {
				t.Errorf("the command says %q, want it to open with %q", detail, tc.says)
			}
			v.want(t, "once the reconciler has withdrawn", publishWant{sids: 2, mtu: 1320})

			// a start of the reconciler brings direct egress no exit
			answer = v.clear()
			v.settle(v.taken(t).ExitChange(), stopped)
			v.publish()
			if detail := v.answered(t, answer, control.ExitSaved, "saved"); !strings.HasPrefix(detail, "This node takes no exit, and its internet traffic leaves by its own uplink. It was asked for direct egress, ") ||
				!strings.HasSuffix(detail, ". "+tc.direct+", and the kernel holds no exit and no kill switch.") {
				t.Errorf("for direct egress the command says %q", detail)
			}
		})
		t.Run(name+" with a withdrawal that failed", func(t *testing.T) {
			v := verbOf(t, publishExitOf("near", "none", "near", "far"))
			if err := tc.stop(v.c); err != nil {
				t.Fatal(err)
			}
			if text := v.text(); !strings.Contains(text, " has yet to withdraw the exit and its kill switch.") {
				t.Errorf("before the withdrawal the status says %q", text)
			}
			failed := func(r *kernel.ExitReport) {
				*r = kernel.ExitReport{Change: r.Change, Stopped: true, OtherError: "device or resource busy"}
			}
			v.settle(v.stamp(), failed)
			answer := v.use("far")
			v.settle(v.taken(t).ExitChange(), failed)
			detail := v.answered(t, answer, control.ExitSaved, "saved")
			if !strings.Contains(detail, " could not finish withdrawing the exit: device or resource busy.") || strings.Contains(detail, "holds no") {
				t.Errorf("the command says %q", detail)
			}
		})
		t.Run(name+" during the wait", func(t *testing.T) {
			v := verbOf(t, publishExitOf("near", "none", "near", "far"))
			v.follow(t)
			answer := v.use("far")
			table := v.taken(t)
			if err := tc.stop(v.c); err != nil {
				t.Fatal(err)
			}
			v.settle(table.ExitChange(), stopped)
			v.answered(t, answer, control.ExitSaved, "saved")
			v.want(t, "once the command answered", publishWant{sids: 2, mtu: 1320})
		})
	}
}

func TestExitCommandNamesWhatAPendingChangeWaitsFor(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*kernel.ExitReport)
		says string
		// moved is set where the tun follows and only a later step is missing
		moved bool
	}{
		{"no pass", func(r *kernel.ExitReport) { r.Change-- }, "waiting for the reconciler's next pass.", false},
		{"a table not adopted", func(r *kernel.ExitReport) {
			r.Change--
			r.Blocked, r.AdoptionError = r.Change+1, "the table is held back"
		}, "waiting for the table: the table is held back.", false},
		{"a refused route", func(r *kernel.ExitReport) { r.RouteError = "no route" }, "waiting for the routes: no route.", false},
		{"another writer's key", func(r *kernel.ExitReport) { r.RoutePending = "another route holds the key 0.0.0.0/1" }, "waiting for the routes: another route holds the key 0.0.0.0/1.", false},
		{"a route not judged", func(r *kernel.ExitReport) { r.RoutePending = "no gateway yet" }, "waiting for the routes: no gateway yet", false},
		{"a refused rule", func(r *kernel.ExitReport) { r.RuleError = "no rule" }, "waiting for the rules: no rule", false},
		{"a tun that cannot be listed", func(r *kernel.ExitReport) { r.Judged, r.OtherError = false, "no listing" }, "waiting for the reconciler's next pass: no listing.", false},
		{"rules not judged", func(r *kernel.ExitReport) { r.RulesJudged = false }, "waiting for the reconciler's next pass: the last pass did not settle every route and rule.", false},
		{"a switch that does not hold", func(r *kernel.ExitReport) { r.Switch, r.SwitchError = kernel.ExitSwitchNotHolding, "no chain" }, "waiting for the kill switch: no chain.", false},
		{"a switch no pass read back", func(r *kernel.ExitReport) { r.Switch = kernel.ExitSwitchNotAttempted }, "waiting for the kill switch: no pass has read it back.", false},
		{"routes held back for the switch", func(r *kernel.ExitReport) {
			r.Switch, r.SwitchError, r.RouteError = kernel.ExitSwitchNotHolding, "no chain", "routes left unchanged"
		}, "waiting for the kill switch: no chain.", false},
		{"an address that did not go in, so that the pass took the exit for one family alone", func(r *kernel.ExitReport) { r.OtherError, r.Doubt = "no address", true },
			"waiting for the reconciler: no address.", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := verbOf(t, publishExitOf("near", "none", "near", "far"))
			v.follow(t)
			// the caller leaves in place of the end of the wait
			ctx, leave := context.WithCancel(context.Background())
			defer leave()
			answer := v.ask(func() (control.Result, error) { return v.c.UseExit(ctx, exitNamed("far")) })
			table := v.taken(t)
			v.settle(table.ExitChange(), func(r *kernel.ExitReport) {
				r.Switch, r.Leads = kernel.ExitSwitchPassing, ledBoth
				tc.edit(r)
			})
			v.until(t, "the status to show the step, and before the tun moves the cause the log and the path's verdict give", func(exit control.ExitStatus) bool {
				cause := ""
				if waits := v.c.exitWaits.Load(); waits != nil {
					cause = strings.TrimPrefix(waits.cause, switchUnstood)
				}
				return strings.Contains(strings.Join(control.ExitText(exit), " "), tc.says) && (exit.Applied.Name == "far") == tc.moved &&
					(tc.moved || exit.Pending.Error == cause)
			})
			leave()
			opens := "This node takes no exit, and its internet traffic is refused. It was asked for far, chosen with ranet3 exit use at "
			if tc.moved {
				opens = "This node takes far, chosen with ranet3 exit use at "
			}
			if detail := v.answered(t, answer, control.ExitWaits, "saved"); !strings.HasPrefix(detail, opens) || !strings.Contains(detail, "The change is not in place yet, "+tc.says) {
				t.Errorf("the command says %q, want it to open with %q and to say %q", detail, opens, tc.says)
			}
			// the change goes on past the answer
			v.settle(table.ExitChange(), verifies(table))
			v.until(t, "the change to take place", func(exit control.ExitStatus) bool { return exit.Verified })
		})
	}
}

// A lookup that another program takes fails each pass and touches neither the routes, the rules nor the switch, so the change is in place and
// the fault is a note, in the answer and in the status until a pass is through without it.
func TestExitCommandsAreAppliedBesideAFaultTheChangeDoesNotWaitFor(t *testing.T) {
	const fault = "kernel: lookup of 3fff:b:: is taken by table 300\nkernel: lookup of 192.0.2.0 is taken by table 300"
	const note = "The reconciler's last pass failed at something else: kernel: lookup of 3fff:b:: is taken by table 300 kernel: lookup of 192.0.2.0 is taken by table 300."
	for _, tc := range []struct {
		name, fallback, record, says string
		ask                          func(*verbCase) <-chan verbAnswer
	}{
		{"use", "none", "saved", "This node takes far, chosen with ranet3 exit use at ", func(v *verbCase) <-chan verbAnswer { return v.use("far") }},
		{"use beside the uplink", "uplink", "saved", "This node takes far, chosen with ranet3 exit use at ", func(v *verbCase) <-chan verbAnswer { return v.use("far") }},
		{"default", "none", "ended", "This node takes near, the file's default. ", func(v *verbCase) <-chan verbAnswer { return v.use("default") }},
		{"clear", "none", "saved", "This node sends its internet traffic by its own uplink, chosen with ranet3 exit clear at ", (*verbCase).clear},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := verbOf(t, publishExitOf("near", tc.fallback, "near", "far"))
			v.follow(t)
			answer := tc.ask(v)
			table := v.taken(t)
			v.settle(table.ExitChange(), func(r *kernel.ExitReport) { verifies(table)(r); r.OtherError = fault })
			if detail := v.answered(t, answer, control.ExitApplied, tc.record); !strings.HasPrefix(detail, tc.says) || !strings.HasSuffix(detail, " "+note) {
				t.Errorf("the command says %q, want it to open with %q and to end with %q", detail, tc.says, note)
			}
			if exit := v.c.requestedExit(nil); !exit.Verified || exit.Pending != nil || exit.Fault != fault || !strings.Contains(statusExit(exit), "Exit: "+strings.ToLower(note[:1])+strings.TrimSuffix(note[1:], ".")+"\n") {
				t.Errorf("beside the fault the status is %+v and reads\n%s", exit, statusExit(exit))
			}
			v.settle(table.ExitChange(), verifies(table))
			if exit := v.c.requestedExit(nil); !exit.Verified || exit.Fault != "" {
				t.Errorf("behind a pass without the fault the status is %+v", exit)
			}
		})
	}
}

// The tun keeps its smaller MTU for the device alone, so what the exit waits for beside it is the step the report leaves in doubt.
func TestExitStatusNamesTheStepInDoubtBesideARefusedMTU(t *testing.T) {
	v := verbOf(t, publishExitOf("far", "none", "near", "far"))
	v.follow(t)
	v.dev.set = func(int) error { return errors.New("the device refused the mtu") }
	ctx, leave := context.WithCancel(context.Background())
	defer leave()
	answer := v.ask(func() (control.Result, error) { return v.c.UseExit(ctx, exitNamed("near")) })
	table := v.taken(t)
	v.settle(table.ExitChange(), func(r *kernel.ExitReport) { verifies(table)(r); r.OtherError, r.Doubt = "no address", true })
	v.until(t, "the device's refusal, and the status to name the step in doubt", func(exit control.ExitStatus) bool {
		waiting := v.c.waitingMTU()
		return waiting != nil && waiting.Error != "" && exit.Pending != nil && *exit.Pending == control.ExitPending{Step: "reconciler", Error: "no address"}
	})
	leave()
	v.answered(t, answer, control.ExitWaits, "saved")
}

// What the reconciler reports once a command has read that its change is in does not change the answer.
func TestExitCommandTellsOfTheReadingItAnswersBy(t *testing.T) {
	v := verbOf(t, publishExitOf("near", "none", "near", "far"))
	adapter := v.c.reconcilerNow()
	reports := adapter.Reports
	var after atomic.Bool
	adapter.Reports = func() (kernel.ExitReport, uint64, <-chan struct{}, <-chan struct{}) {
		report, last, changed, finished := reports()
		if v.steersTo() == 2 && after.Swap(true) {
			report.Switch, report.SwitchError = kernel.ExitSwitchNotHolding, "no chain"
		}
		return report, last, changed, finished
	}
	v.c.SetReconciler(adapter)
	v.follow(t)
	answer := v.use("far")
	table := v.taken(t)
	v.settle(table.ExitChange(), verifies(table))
	if detail := v.answered(t, answer, control.ExitApplied, "saved"); !strings.HasPrefix(detail, "This node takes far, ") {
		t.Errorf("the command is applied and says %q", detail)
	}
	v.until(t, "the status to tell of the later report", func(exit control.ExitStatus) bool { return exit.Pending != nil && exit.Pending.Error == "no chain" })
}

// A switch that could not be deleted may still refuse the traffic, so the answer does not call it direct egress.
func TestExitClearNamesTheSwitchThatStands(t *testing.T) {
	v := verbOf(t, publishExitOf("near", "none", "near", "far"))
	v.follow(t)
	ctx, leave := context.WithCancel(context.Background())
	defer leave()
	answer := v.ask(func() (control.Result, error) { return v.c.ClearExit(ctx) })
	table := v.taken(t)
	v.settle(table.ExitChange(), func(r *kernel.ExitReport) {
		r.Asked, r.Switch, r.SwitchError = false, kernel.ExitSwitchDeletionFailed, "device or resource busy"
	})
	v.until(t, "the switch's step", func(exit control.ExitStatus) bool {
		return exit.Pending != nil && exit.Pending.Step == "kill switch" && exit.Applied.Kind == control.ExitKindNone
	})
	leave()
	detail := v.answered(t, answer, control.ExitWaits, "saved")
	if !strings.HasPrefix(detail, "This node takes no exit, and a kill switch may still refuse its internet traffic. It was asked for direct egress, chosen with ranet3 exit clear at ") ||
		!strings.HasSuffix(detail, " The change is not in place yet, waiting for the kill switch: device or resource busy.") {
		t.Errorf("the command says %q", detail)
	}
}

// Two paths of the file can have the same segments. While exit clear waits for its pass, the status names the one the node took.
func TestExitClearNamesTheExitThatGoesOn(t *testing.T) {
	file := publishExitOf("near", "none", "near", "far")
	file.Paths["alike"] = file.Paths["near"]
	v := verbOf(t, file)
	answer := v.clear()
	table := v.taken(t)
	if got := v.c.requestedExit(nil).Applied; got.Kind != control.ExitKindPath || got.Name != "near" {
		t.Errorf("while the change waits the tun is said to steer to %+v, want near", got)
	}
	v.settle(table.ExitChange(), verifies(table))
	v.publish()
	v.answered(t, answer, control.ExitApplied, "saved")
}

// Auto steers the tun as a request for no exit does, so nothing but the report tells the two apart until the client has read it. From that report on
// the status names auto no more, and the client's own step behind it changes nothing in the status.
func TestStatusNamesAutoNoMoreFromTheReportOfNoExitOn(t *testing.T) {
	routes := []control.Route{
		{Destination: netip.MustParsePrefix("0.0.0.0/0"), Via: "example/gateway:0@0"}, {Destination: netip.MustParsePrefix("::/0"), Via: "example/gateway:0@0"},
	}
	auto := publishExitOf("auto", "none", "near", "far")
	goesOn := func(t *testing.T, p *publishCase) {
		t.Helper()
		if got := p.c.requestedExit(routes); got.Applied.Kind != control.ExitKindAuto || got.Verified {
			t.Fatalf("ahead of the report the status is %+v, want auto to go on, so this proves nothing", got)
		}
	}
	ended := func(t *testing.T, p *publishCase, kind string) {
		t.Helper()
		ahead := p.c.requestedExit(routes)
		if ahead.Applied.Kind != kind || !ahead.Verified || ahead.Uncarried != "" || ahead.Traffic != control.ExitTrafficUplink {
			t.Errorf("behind the report the status is %+v, want %s applied and verified, with the traffic on the uplink", ahead, kind)
		}
		p.publish()
		if behind := p.c.requestedExit(routes); !reflect.DeepEqual(ahead, behind) {
			t.Errorf("the client's step takes the status from\n%+v to\n%+v", ahead, behind)
		}
	}
	t.Run("a clear", func(t *testing.T) {
		v := verbOf(t, auto)
		answer := v.clear()
		table := v.taken(t)
		goesOn(t, v.publishCase)
		v.settle(table.ExitChange(), verifies(table))
		// the command answers by the report, ahead of the client's step as well
		detail := v.answered(t, answer, control.ExitApplied, "saved")
		if want := "This node sends its internet traffic by its own uplink, chosen with ranet3 exit clear at "; !strings.HasPrefix(detail, want) || strings.Contains(detail, "carries nothing") {
			t.Errorf("the command says %q, want it to open with %q", detail, want)
		}
		ended(t, v.publishCase, control.ExitKindNone)
	})
	for _, reload := range []struct {
		name, kind string
		change     func(*config.Config)
	}{
		{"a file with no exit chosen", control.ExitKindNone, publishNone},
		{"a file without cap.exit", control.ExitKindOff, func(next *config.Config) { next.Cap.Exit = nil }},
	} {
		t.Run(reload.name, func(t *testing.T) {
			p := aheadFrom(t, auto)
			p.reload(t, reload.change)
			goesOn(t, p.publishCase)
			p.settle(p.stamp(), aheadOff)
			ended(t, p.publishCase, reload.kind)
		})
	}
}

// A reload that removes cap.exit leaves the switch to delete, and until it is gone the status does not tell of the uplink.
func TestExitStatusWaitsForTheSwitchOfARemovedBlock(t *testing.T) {
	v := verbOf(t, publishExitOf("near", "none", "near", "far"))
	v.follow(t)
	v.reload(t, func(next *config.Config) { next.Cap.Exit = nil })
	released := func(state kernel.ExitSwitch, err string) func(*kernel.ExitReport) {
		return func(r *kernel.ExitReport) { r.Asked, r.Switch, r.SwitchError = false, state, err }
	}
	v.settle(v.stamp(), released(kernel.ExitSwitchDeletionFailed, "device or resource busy"))
	v.until(t, "the tun to follow", func(exit control.ExitStatus) bool {
		return exit.Applied.Kind == control.ExitKindOff && !v.c.exitView().owed
	})
	if text, want := v.text(), "This node takes no exit, and a kill switch may still refuse its internet traffic. It writes no cap.exit now. "+
		"The change is not in place yet, waiting for the kill switch: device or resource busy."; text != want {
		t.Errorf("beside the switch the status says %q, want %q", text, want)
	}
	v.settle(v.stamp(), released(kernel.ExitSwitchDeleted, ""))
	if exit := v.c.requestedExit(nil); exit.Pending != nil || !strings.HasPrefix(v.text(), "This node writes no cap.exit, so it chooses no exit. ") {
		t.Errorf("without the switch the status says %q of %+v", v.text(), exit)
	}
}

// A reload that keeps the choice hands over a table of its own, and the command waits for that one.
func TestExitCommandWaitsOnThroughAReloadThatKeepsItsChoice(t *testing.T) {
	for name, tc := range map[string]struct {
		asks, record, says string
		change             func(*config.Config)
	}{
		"another fallback": {"far", "saved", "This node takes far, ", func(next *config.Config) {
			next.Cap.Exit = publishExitOf("near", "uplink", "near", "far")
		}},
		"another cap.table":             {"far", "saved", "This node takes far, ", publishEqual},
		"another default under default": {"default", "ended", "This node takes far, the file's default. ", publishFar},
	} {
		t.Run(name, func(t *testing.T) {
			v := verbOf(t, publishExitOf("near", "none", "near", "far"))
			v.follow(t)
			answer := v.use(tc.asks)
			first := v.taken(t)
			v.reload(t, tc.change)
			if v.stamp() == first.ExitChange() {
				t.Fatal("the reload handed over no table of its own")
			}
			select {
			case got := <-answer:
				t.Fatalf("the command answered %+v at the reload", got)
			case <-time.After(publishQuiet):
			}
			v.c.reloadMu.Lock()
			table := *v.c.requested.table
			v.c.reloadMu.Unlock()
			v.settle(table.ExitChange(), verifies(table))
			if detail := v.answered(t, answer, control.ExitApplied, tc.record); !strings.HasPrefix(detail, tc.says) {
				t.Errorf("the command says %q, want it to open with %q", detail, tc.says)
			}
		})
	}
}

// The record is on disk before the reconciler has the table, so a start after a kill between the two takes the choice.
func TestExitChoiceOutlastsAKillAheadOfItsTable(t *testing.T) {
	for name, tc := range map[string]struct {
		ask         func(*verbCase) <-chan verbAnswer
		record      string
		state, path string
		refuses     bool
	}{
		"use":     {func(v *verbCase) <-chan verbAnswer { return v.use("far") }, "saved", "path", "far", true},
		"clear":   {(*verbCase).clear, "saved", "none", "", false},
		"default": {func(v *verbCase) <-chan verbAnswer { return v.use("default") }, "ended", "path", "near", true},
	} {
		t.Run(name, func(t *testing.T) {
			v := verbOf(t, publishExitOf("near", "none", "near", "far"))
			if _, err := exitchoice.Save(v.dir, exitchoice.Choice{Kind: "auto"}, time.Now()); err != nil {
				t.Fatal(err)
			}
			v.c.reloadMu.Lock()
			v.c.record.saved = &exitchoice.Choice{Kind: "auto"}
			v.c.reloadMu.Unlock()
			// the state directory as a kill right ahead of the hand over leaves it
			killed := t.TempDir()
			adapter := v.c.reconcilerNow()
			prepare := adapter.PrepareFinal
			adapter.PrepareFinal = func(table kernel.Table, overlay []schema.Prefix, announced []netip.Prefix) (func() (<-chan error, error), error) {
				offer, err := prepare(table, overlay, announced)
				return func() (<-chan error, error) {
					if err := os.CopyFS(killed, os.DirFS(v.dir)); err != nil {
						return nil, err
					}
					return offer()
				}, err
			}
			v.c.SetReconciler(adapter)
			v.follow(t)
			answer := tc.ask(v)
			table := v.taken(t)
			v.settle(table.ExitChange(), verifies(table))
			v.answered(t, answer, control.ExitApplied, tc.record)

			selected, _, err := prepareStartup(v.c.config(), killed)
			if err != nil {
				t.Fatal(err)
			}
			if got := selected.resolution; got.State != tc.state || got.Name != tc.path {
				t.Errorf("the start takes %s %q, want %s %q", got.State, got.Name, tc.state, tc.path)
			}
			if mode := selected.table.Mode(); (mode != nil && mode.Refuses()) != tc.refuses {
				t.Errorf("the start's table has the mode %+v, want the kill switch asked for = %t", mode, tc.refuses)
			}
		})
	}
}

func TestExitCommandIsReplacedByALaterChange(t *testing.T) {
	for name, replace := range map[string]func(*testing.T, *verbCase){
		"a command": func(t *testing.T, v *verbCase) {
			later := v.clear()
			table := v.taken(t)
			v.settle(table.ExitChange(), verifies(table))
			v.publish()
			v.answered(t, later, control.ExitApplied, "saved")
		},
		"a reload that ends the choice": func(t *testing.T, v *verbCase) {
			v.reload(t, func(next *config.Config) { next.Cap.Exit = nil })
		},
		"a reload that holds the choice": func(t *testing.T, v *verbCase) {
			v.reload(t, func(next *config.Config) { next.Cap.Exit = publishExitOf("near", "none", "near") })
		},
	} {
		t.Run(name, func(t *testing.T) {
			v := verbOf(t, publishExitOf("near", "none", "near", "far"))
			answer := v.use("far")
			v.taken(t)
			replace(t, v)
			if detail := v.answered(t, answer, control.ExitReplaced, "saved"); !strings.HasPrefix(detail, "A later change replaced this one. ") {
				t.Errorf("the command says %q", detail)
			}
		})
	}
}

func TestExitCommandOnAStoppingNodeSaysTheChoiceIsSaved(t *testing.T) {
	t.Run("before the hand over", func(t *testing.T) {
		v := verbOf(t, publishExitOf("near", "none", "near", "far"))
		v.ended = kernel.ErrStopping
		got := awaited(t, "the answer", v.use("far"))
		if !errors.Is(got.err, kernel.ErrStopping) || !strings.Contains(got.err.Error(), "the choice is saved, and the next start takes it") {
			t.Errorf("the command was answered %+v, %v", got.result, got.err)
		}
		v.want(t, "after the answer", publishWant{sids: publishRefuses, mtu: 1336, owed: true})
		v.publish()
		v.want(t, "once a report has the exit before in", publishWant{sids: 1, mtu: 1336})
		if choice := v.stored(t); choice == nil || choice.Name != "far" {
			t.Errorf("the saved choice is %+v", choice)
		}
	})
	t.Run("during the wait", func(t *testing.T) {
		v := verbOf(t, publishExitOf("near", "none", "near", "far"))
		answer := v.use("far")
		v.taken(t)
		close(v.done)
		if got := awaited(t, "the answer", answer); got.err == nil || !strings.Contains(got.err.Error(), "the choice is saved, and the next start takes it") {
			t.Errorf("the command was answered %+v, %v", got.result, got.err)
		}
	})
	t.Run("during the wait for the default", func(t *testing.T) {
		v := verbOf(t, publishExitOf("near", "none", "near", "far"))
		answer := v.use("default")
		v.taken(t)
		close(v.done)
		if got := awaited(t, "the answer", answer); got.err == nil || !strings.Contains(got.err.Error(), "the saved choice is removed, and the next start takes the file's default") {
			t.Errorf("the command was answered %+v, %v", got.result, got.err)
		}
	})
}

// A stop between the write of a choice and the hand over leaves the node on the exit it ran. Until the socket closes each view
// names that exit with what chose it, and the file has the choice for the next start.
func TestExitCommandLostToAStopLeavesTheExitThatRunsInTheStatus(t *testing.T) {
	far, at := exitAsked("far"), time.Unix(5, 0).UTC()
	for _, tc := range []struct {
		name, use string
		file      *exitchoice.File
		saved     *exitchoice.Choice
		want      control.ExitStatus
		stored    *exitchoice.Choice
	}{
		{"the default, then a path", "far", publishExitOf("near", "none", "near", "far"), nil,
			control.ExitStatus{Requested: *exitNamed("near"), By: control.ExitByDefault}, far},
		{"no exit, then a path", "far", &exitchoice.File{Paths: publishExitOf("near", "none", "near", "far").Paths}, nil,
			control.ExitStatus{Requested: control.ExitChoice{Kind: control.ExitKindNone}}, far},
		{"a held choice, then the default", "default", publishExitOf("near", "none", "near"), far,
			control.ExitStatus{Requested: *exitNamed("far"), By: control.ExitByChoice, At: at}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := verbOf(t, tc.file)
			record := exitRecord{dir: v.dir, saved: tc.saved}
			if tc.saved != nil {
				record.at = at
				if _, err := exitchoice.Save(v.dir, *tc.saved, at); err != nil {
					t.Fatal(err)
				}
			}
			v.asks(t, record, v.stamp())
			views := func() []control.ExitStatus {
				return []control.ExitStatus{v.c.Status().Exit, v.c.Exits().Exit, v.c.DebugExit().Exit}
			}
			for _, got := range views() {
				if got.Requested.Kind != tc.want.Requested.Kind || got.Requested.Name != tc.want.Requested.Name || got.By != tc.want.By || !got.At.Equal(tc.want.At) || (got.Held != "") != (tc.saved != nil) {
					t.Fatalf("ahead of the command the status reads %+v, want %+v", got, tc.want)
				}
			}
			before := views()
			v.ended = kernel.ErrStopping
			if got := awaited(t, "the answer", v.use(tc.use)); !errors.Is(got.err, kernel.ErrStopping) {
				t.Fatalf("the command was answered %+v, %v", got.result, got.err)
			}
			for i, got := range views() {
				if was := before[i]; !reflect.DeepEqual(got.Requested, was.Requested) || got.Held != was.Held || got.By != was.By || !got.At.Equal(was.At) || got.Record != was.Record {
					t.Errorf("after the stop view %d reads %+v, want the exit of %+v", i, got, was)
				}
			}
			if got := v.stored(t); !reflect.DeepEqual(got, tc.stored) {
				t.Errorf("the saved choice is %+v, want %+v", got, tc.stored)
			}
		})
	}
}

// withoutCapabilities takes capabilities from the thread of the goroutine that calls it, until that goroutine calls giveBack. One that
// ends before that takes the thread with it, so nothing else runs on a thread that stayed without them.
func withoutCapabilities(capabilities uint32) (giveBack func() error, err error) {
	runtime.LockOSThread()
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var held [2]unix.CapUserData
	if err := unix.Capget(&header, &held[0]); err != nil {
		runtime.UnlockOSThread()
		return nil, err
	}
	lowered := held
	lowered[0].Effective &^= capabilities
	if err := unix.Capset(&header, &lowered[0]); err != nil {
		runtime.UnlockOSThread()
		return nil, err
	}
	return func() error {
		if err := unix.Capset(&header, &held[0]); err != nil {
			return fmt.Errorf("the thread did not get its capabilities back: %w", err)
		}
		runtime.UnlockOSThread()
		return nil
	}, nil
}

// heldToFileModes runs ask on a thread without the two capabilities that let root pass over a file's mode
func heldToFileModes(t *testing.T, ask func() (control.Result, error)) (control.Result, error) {
	giveBack, err := withoutCapabilities(1<<unix.CAP_DAC_OVERRIDE | 1<<unix.CAP_DAC_READ_SEARCH)
	if err != nil {
		return control.Result{}, err
	}
	defer func() {
		if err := giveBack(); err != nil {
			t.Error(err)
		}
	}()
	return ask()
}

// A choice whose directory did not sync may not survive a crash. The log says why once, also where a stop comes before the hand over
// and the status goes on without that choice.
func TestExitCommandLogsWhyItsChoiceMayNotHold(t *testing.T) {
	for _, tc := range []struct{ use, outcome string }{{"far", savedUnknown}, {"default", durabilityUnknown}} {
		for _, ended := range []error{nil, kernel.ErrStopping} {
			t.Run(fmt.Sprintf("%s, stopped %t", tc.use, ended != nil), func(t *testing.T) {
				v := verbOf(t, publishExitOf("near", "none", "near", "far"))
				var written syncBuffer
				logtest.SetDefault(t, slog.New(slog.NewTextHandler(&written, nil)))
				if err := os.Chmod(v.dir, 0o300); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(v.dir, 0o700) })
				v.ended = ended
				answer := v.ask(func() (control.Result, error) {
					return heldToFileModes(t, func() (control.Result, error) {
						return v.c.UseExit(context.Background(), exitNamed(tc.use))
					})
				})
				if ended == nil {
					table := v.taken(t)
					v.settle(table.ExitChange(), verifies(table))
					v.publish()
					v.answered(t, answer, control.ExitApplied, tc.outcome)
				} else if got := awaited(t, "the answer", answer); !errors.Is(got.err, ended) || !strings.Contains(got.err.Error(), tc.outcome) {
					t.Fatalf("the command was answered %+v, %v", got.result, got.err)
				}
				lines := written.lines(`level=WARN msg="control: the exit choice is ` + tc.outcome + `"`)
				if len(lines) != 1 || !strings.Contains(lines[0], "permission denied") {
					t.Errorf("the log gives %q, want one line with why the directory did not sync", lines)
				}
			})
		}
	}
}

// A reload ends the saved choice as cap.exit goes, and one that brings the block back ends a choice whose end is still owed. Each says so
// once, for a choice that cannot be read as well, and a reload that finds no choice says nothing.
func TestReloadLogsTheEndOfTheSavedChoice(t *testing.T) {
	v := verbOf(t, publishExitOf("near", "none", "near", "far"))
	written := capturedLog(t)
	logged := func(when string, want int) {
		t.Helper()
		if got := written.count("a reload ended the saved exit choice"); got != want {
			t.Errorf("%s the log tells of %d ended choices, want %d", when, got, want)
		}
	}
	without := func(next *config.Config) { next.Cap.Exit = nil }
	answer := v.use("far")
	table := v.taken(t)
	v.settle(table.ExitChange(), verifies(table))
	v.publish()
	v.answered(t, answer, control.ExitApplied, "saved")
	logged("ahead of any reload", 0)
	v.reload(t, without)
	logged("as the block goes", 1)
	v.reload(t, publishNear)
	v.reload(t, without)
	logged("with the choice gone", 1)

	owed, at := exitchoice.Choice{Kind: "path", Name: "far"}, time.Now().UTC()
	if ok, err := exitchoice.Save(v.dir, owed, at); !ok || err != nil {
		t.Fatalf("Save = %t, %v", ok, err)
	}
	v.c.reloadMu.Lock()
	v.c.record = exitRecord{dir: v.dir, saved: &owed, at: at}
	v.c.reloadMu.Unlock()
	v.reload(t, publishNear)
	logged("as the block comes back", 2)
	if got := v.stored(t); got != nil {
		t.Errorf("behind the reload the choice %+v is still saved", got)
	}

	v.reload(t, without)
	if err := os.WriteFile(filepath.Join(v.dir, "exit"), []byte("no choice"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, unread := exitchoice.Load(v.dir)
	if unread == nil {
		t.Fatal("setup: the damaged choice was read")
	}
	v.c.reloadMu.Lock()
	v.c.record = exitRecord{dir: v.dir, readErr: unread}
	v.c.reloadMu.Unlock()
	v.reload(t, publishNear)
	logged("as the block comes back over a choice that cannot be read", 3)
	if got := v.stored(t); got != nil {
		t.Errorf("behind that reload the choice %+v is saved", got)
	}
}

// A device that refuses the larger MTU does not keep the exit from being in force, and the status names what waits.
func TestExitCommandIsAppliedWhileTheTunKeepsItsSmallerMTU(t *testing.T) {
	v := verbOf(t, publishExitOf("far", "none", "near", "far"))
	v.follow(t)
	v.dev.set = func(int) error { return errors.New("the device refused the mtu") }
	answer := v.use("near")
	table := v.taken(t)
	if waiting := v.c.Status().MTUWaiting; waiting == nil || *waiting != (control.MTUWaiting{MTU: 1336}) {
		t.Errorf("before the pass the status shows %+v", waiting)
	}
	v.settle(table.ExitChange(), verifies(table))
	v.answered(t, answer, control.ExitApplied, "saved")
	v.until(t, "the device's refusal", func(control.ExitStatus) bool {
		waiting := v.c.waitingMTU()
		return waiting != nil && waiting.MTU == 1336 && strings.Contains(waiting.Error, "the device refused the mtu")
	})
}

// A choice whose directory did not sync is in force and may not outlive a crash. The log, the answer and the status say why.
func TestChooseLeavesTheRecordOnARefusalAndNamesUnknownDurability(t *testing.T) {
	saved, next, at, sync := &exitchoice.Choice{Kind: "auto"}, &exitchoice.Choice{Kind: "clear"}, time.Unix(5, 0).UTC(), errors.New("no sync")
	for _, tc := range []struct {
		name   string
		choice *exitchoice.Choice
		landed bool
		err    error
		want   string
		record exitRecord
	}{
		{"saved", next, true, nil, "saved", exitRecord{dir: "d", saved: next, at: at}},
		{"saved unsynced", next, true, sync, "saved, durability unknown", exitRecord{dir: "d", saved: next, at: at, outcome: "saved, durability unknown", cause: "no sync"}},
		{"not saved", next, false, sync, "", exitRecord{dir: "d", saved: saved}},
		{"ended", nil, true, nil, "ended", exitRecord{dir: "d"}},
		{"removed unsynced", nil, true, sync, "removed, durability unknown", exitRecord{dir: "d", outcome: "removed, durability unknown", cause: "no sync"}},
		{"not removed", nil, false, sync, "", exitRecord{dir: "d", saved: saved}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			record := exitRecord{dir: "d", saved: saved}
			got, err := record.choose(tc.choice, at,
				func(string, exitchoice.Choice, time.Time) (bool, error) { return tc.landed, tc.err },
				func(string) (bool, error) { return tc.landed, tc.err })
			if got != tc.want || (err != nil) == tc.landed || err != nil && !errors.Is(err, sync) {
				t.Errorf("choose answered %q, %v, want %q", got, err, tc.want)
			}
			if record != tc.record {
				t.Errorf("the record is %+v, want %+v", record, tc.record)
			}
			if err != nil {
				return
			}
			var written syncBuffer
			logtest.SetDefault(t, slog.New(slog.NewTextHandler(&written, nil)))
			record.note(got, tc.choice)
			want := `level=INFO msg="control: the exit choice is ` + tc.want + `" exit=`
			if tc.err != nil {
				want = `level=WARN msg="control: the exit choice is ` + tc.want + `" exit=`
			}
			if line := strings.Join(written.lines("level="), "\n"); !strings.Contains(line, want) || strings.Contains(line, `err="no sync"`) != (tc.err != nil) {
				t.Errorf("the log reads %q, want %q with the cause where there is one", line, want)
			}
			p := publishOf(t, publishExitOf("near", "none", "near", "far"))
			p.asks(t, record, 2)
			exit := p.c.requestedExit(nil)
			text := strings.Join(control.ExitText(exit), " ")
			if exit.Record != tc.record.outcome || exit.RecordCause != tc.record.cause || strings.HasSuffix(text, ": no sync.") != (tc.err != nil) {
				t.Errorf("the status gives %q for %q and says %q", exit.Record, exit.RecordCause, text)
			}
		})
	}
}
