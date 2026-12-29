// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package client

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/transport"
)

// publishCase is a node whose reconciler reports only what the test settles.
type publishCase struct {
	c    *Client
	path string
	leaf *exitLeafRecorder
	dev  *restoreTun

	mu      sync.Mutex
	report  kernel.ExitReport
	last    uint64
	changed chan struct{}
	read    chan struct{}
}

func publishExitOf(selected, fallback string, names ...string) *exitchoice.File {
	a, b := schema.MustAddr("3fff:b:0:306::3"), schema.MustAddr("3fff:b:0:206::1")
	all := map[string][]schema.Addr{"near": {a}, "far": {a, b}}
	file := &exitchoice.File{Default: &selected, Fallback: &fallback, Paths: map[string][]schema.Addr{}}
	for _, name := range names {
		file.Paths[name] = all[name]
	}
	return file
}

// The near path costs 64 bytes and the far one 80, so a link.mtu of 1400
// leaves the tun 1336 and 1320.
func publishOf(t *testing.T, exit *exitchoice.File) *publishCase {
	t.Helper()
	p := publishStarted(t, exit)
	p.settle(1, nil)
	p.publish()
	return p
}

// publishStarted is publishOf ahead of the first pass.
func publishStarted(t *testing.T, exit *exitchoice.File) *publishCase {
	t.Helper()
	return publishStartedOver(t, exit, func() ([]kernel.DumpedRule, error) { return nil, nil })
}

// publishStartedOver is publishStarted on a host whose rules read as rules gives.
func publishStartedOver(t *testing.T, exit *exitchoice.File, rules func() ([]kernel.DumpedRule, error)) *publishCase {
	t.Helper()
	return publishStartedFrom(t, exit, nil, rules)
}

// publishStartedFrom is publishStartedOver with a saved choice.
func publishStartedFrom(t *testing.T, exit *exitchoice.File, saved *exitchoice.Choice, rules func() ([]kernel.DumpedRule, error)) *publishCase {
	t.Helper()
	c, path, leaf, _ := exitLeafReload(t, func(old *config.Config) {
		exitLeafStart(old)
		old.Cap.Table.Addresses = []schema.Prefix{schema.MustPrefix("192.0.2.2/24"), schema.MustPrefix("3fff::2/20")}
		old.Cap.Exit = exit
	})
	selected, err := prepareExit(c.config(), saved, nil, initialExitChange(c.config()))
	if err != nil {
		t.Fatal(err)
	}
	c.requested, c.record.saved = selected, saved
	size, err := steeredMTU(c.config().Link.SessionMTU(), selected.steering)
	if err != nil {
		t.Fatal(err)
	}
	device, dev := restoreClient(t, selected.steering, size)
	device.Mesh.SetSegments(selected.local)
	c.Mesh, c.tunBudget = device.Mesh, size
	// The fixture built its sessions on a mesh without steering.
	c.sessions.steering = selected.steering
	if err := c.SetStateDir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	p := &publishCase{c: c, path: path, leaf: leaf, dev: dev, changed: make(chan struct{})}
	adapter := c.reconcilerNow()
	adapter.Reports = p.reports
	adapter.Enable = func(context.Context, bool) error { p.outdate(); return nil }
	adapter.Outdate = p.outdate
	adapter.DropHold = func() {}
	c.SetReconciler(adapter)
	c.ruleDump = rules
	c.startExit(c.config())
	return p
}

// outdate has the last report be of a turn from before now.
func (p *publishCase) outdate() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.report.Outdated = true
}

func (p *publishCase) reports() (kernel.ExitReport, uint64, <-chan struct{}, <-chan struct{}) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.read != nil {
		close(p.read)
		p.read = nil
	}
	return p.report, p.last, p.changed, p.leaf.finished
}

// settle publishes one turn on the table of change, applied unless edit says
// otherwise, and returns a channel closed when the client has read it.
func (p *publishCase) settle(change uint64, edit func(*kernel.ExitReport)) <-chan struct{} {
	report := kernel.ExitReport{
		Change: change, Judged: true, RoutesJudged: true, RulesJudged: true,
		AskedKnown: true, Asked: true, Switch: kernel.ExitSwitchHolding,
	}
	if edit != nil {
		edit(&report)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.report = report
	if report.Applied(change) {
		p.last = change
	}
	read := make(chan struct{})
	p.read = read
	close(p.changed)
	p.changed = make(chan struct{})
	return read
}

// stopped makes a turn that of a stopped reconciler, which took out all it wrote.
func stopped(r *kernel.ExitReport) { *r = kernel.ExitReport{Change: r.Change, Stopped: true} }

func (p *publishCase) reload(t *testing.T, change func(*config.Config)) map[string]string {
	t.Helper()
	next := *p.c.config()
	change(&next)
	writeConfig(t, p.path, &next)
	if err := p.c.ReloadFrom(p.path); err != nil {
		t.Fatalf("the reload was refused: %v", err)
	}
	return lastReload(t, p.c.events)
}

func (p *publishCase) stamp() uint64 {
	p.c.reloadMu.Lock()
	defer p.c.reloadMu.Unlock()
	return p.c.requested.table.ExitChange()
}

func (p *publishCase) publish() {
	p.c.reloadMu.Lock()
	defer p.c.reloadMu.Unlock()
	p.c.publishExit(p.c.readExit())
}

// follow runs the client's own loop until the test ends.
func (p *publishCase) follow(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		p.c.followExit(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		awaited(t, "the publisher to end", done)
	})
}

// decided waits until the loop has read a turn and decided on it, for a test
// without a waiting command, which reads turns too and decides on none.
func (p *publishCase) decided(t *testing.T, read <-chan struct{}) {
	t.Helper()
	awaited(t, "the publisher to read the report", read)
	// The loop reads and decides under one hold of the lock.
	p.c.reloadMu.Lock()
	defer p.c.reloadMu.Unlock()
}

const (
	publishRefuses = -1
	// publishQuiet outlasts the loop's read of a turn that woke it
	publishQuiet = 100 * time.Millisecond
)

type publishWant struct {
	// sids is the length of the installed default path, or publishRefuses
	sids         int
	mtu, waiting int
	owed         bool
}

func (p *publishCase) want(t *testing.T, when string, want publishWant) {
	t.Helper()
	p.c.reloadMu.Lock()
	defer p.c.reloadMu.Unlock()
	got := publishWant{mtu: p.dev.size, owed: p.c.steeringPending}
	steering := p.c.Mesh.Steering()
	if path := steering.Default(); path != nil {
		got.sids = len(path.Path)
	} else if steering.RefusesDefault() {
		got.sids = publishRefuses
	}
	if growth := p.c.tunWaits.Load(); growth != nil {
		got.waiting = growth.mtu
	}
	if got != want {
		t.Fatalf("%s the node runs %+v, want %+v", when, got, want)
	}
	// A session's search takes the path's overhead alone, and a refusal has none.
	if !sameExitPath(p.c.sessions.steering, steering) {
		t.Fatalf("%s a session would search under another exit than the tun steers to", when)
	}
	if p.c.tunBudget != p.dev.size {
		t.Fatalf("%s the next reload would plan from %d bytes on a tun of %d", when, p.c.tunBudget, p.dev.size)
	}
}

func (p *publishCase) published() []map[string]string {
	var out []map[string]string
	for _, event := range p.c.events.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "exit.published" }, 0) {
		out = append(out, event.Attrs)
	}
	return out
}

func publishFar(next *config.Config) { next.Cap.Exit = publishExitOf("far", "none", "near", "far") }
func publishFarUnderUplink(next *config.Config) {
	next.Cap.Exit = publishExitOf("far", "uplink", "near", "far")
}
func publishNear(next *config.Config) {
	next.Cap.Exit = publishExitOf("near", "none", "near", "far")
}
func publishLarger(next *config.Config) { next.Link.MTU = 1500 }

func publishEqual(next *config.Config) {
	table := *next.Cap.Table
	table.Reconcile = schema.Duration(time.Minute)
	next.Cap.Table = &table
}

func TestPublishExitWaitsForTheExactChange(t *testing.T) {
	p := publishOf(t, publishExitOf("near", "none", "near", "far"))
	first := p.stamp()
	if applied := p.reload(t, publishFar)["applied"]; applied != "cap.exit" {
		t.Fatalf("the reload was recorded as applying %q, want cap.exit", applied)
	}
	second := p.stamp()
	waits := publishWant{sids: publishRefuses, mtu: 1320, owed: true}
	p.want(t, "before any pass", waits)
	for name, settle := range map[string]func(){
		"the previous table": func() { p.settle(first, nil) },
		"an unstamped table": func() { p.settle(0, nil) },
		"routes not judged":  func() { p.settle(second, func(r *kernel.ExitReport) { r.RoutesJudged = false }) },
		"a refused route":    func() { p.settle(second, func(r *kernel.ExitReport) { r.RouteError = "refused" }) },
		"a table not adopted": func() {
			p.settle(first, func(r *kernel.ExitReport) { r.Blocked = second; r.AdoptionError = "refused" })
		},
		"a stopped pass of it": func() {
			p.settle(second, func(r *kernel.ExitReport) { r.Stopped, r.OtherError = true, "a route stayed" })
		},
		"it before a stop": func() { p.settle(second, func(r *kernel.ExitReport) { r.Outdated = true }) },
		"the next change":  func() { p.settle(second+1, nil) },
	} {
		settle()
		p.publish()
		p.want(t, "after a pass on "+name, waits)
	}
	if got := p.published(); len(got) != 0 {
		t.Fatalf("nothing was published and the node recorded %v", got)
	}

	p.settle(second, nil)
	p.publish()
	p.want(t, "once the change is applied", publishWant{sids: 2, mtu: 1320})
	if got := p.published(); len(got) != 1 || got[0]["state"] != "path" || got[0]["mtu"] != "1320" || got[0]["err"] != "" {
		t.Errorf("the publication was recorded as %v", got)
	}
}

// Where the request needs the kill switch, a pass that has its routes and rules
// in settles nothing until it has read the whole switch back, and what the
// change waits for is named. An error of any other step holds nothing back.
func TestPublishExitWaitsForTheKillSwitch(t *testing.T) {
	const chains = "its chains are missing"
	for _, tc := range []struct {
		name  string
		edit  func(*kernel.ExitReport)
		cause string
	}{
		{"it could not be written", func(r *kernel.ExitReport) { r.Switch, r.SwitchError = kernel.ExitSwitchNotHolding, chains }, chains},
		{"the pass left its routes alone for it", func(r *kernel.ExitReport) {
			r.Switch, r.SwitchError, r.RoutesJudged, r.RouteError = kernel.ExitSwitchNotHolding, chains, false, "leave routes unchanged"
		}, chains},
		{"it reads back wrong", func(r *kernel.ExitReport) { r.Switch = kernel.ExitSwitchNotHolding }, "no pass has read it back"},
		{"the pass ended ahead of it", func(r *kernel.ExitReport) {
			r.Switch, r.OtherError = kernel.ExitSwitchNotAttempted, "the listing failed"
		}, "the listing failed"},
		{"its writes went in beside an error", func(r *kernel.ExitReport) { r.SwitchError = chains }, chains},
		{"the pass did not ask for it", func(r *kernel.ExitReport) { r.Asked = false }, "no pass has read it back"},
		{"the pass did not tell whether it asked", func(r *kernel.ExitReport) { r.AskedKnown = false }, "no pass has read it back"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, fallback := range []string{"none", "uplink"} {
				p := publishOf(t, publishExitOf("near", "none", "near", "far"))
				p.reload(t, func(next *config.Config) { next.Cap.Exit = publishExitOf("far", fallback, "near", "far") })
				waits := publishWant{sids: publishRefuses, mtu: 1320, owed: true}
				p.settle(p.stamp(), tc.edit)
				p.publish()
				if applied := p.report.Applied(p.stamp()); fallback == "uplink" && applied {
					p.want(t, "with no switch asked for", publishWant{sids: 2, mtu: 1320})
					continue
				}
				p.want(t, "without the switch", waits)
				if fallback == "uplink" {
					continue
				}
				want := "the kill switch does not stand: " + tc.cause
				if waits := p.c.exitWaits.Load(); waits == nil || waits.cause != want {
					t.Errorf("the change waits for %+v, want %q", waits, want)
				}
				p.settle(p.stamp(), func(r *kernel.ExitReport) {
					r.Switch, r.OtherError = kernel.ExitSwitchPassing, "an address was refused"
				})
				p.publish()
				p.want(t, "once the switch stands", publishWant{sids: 2, mtu: 1320})
			}
		})
	}
}

// A settled exit whose kill switch a later pass does not find is not known to be
// in any more. The tun keeps to it, and a change to direct egress refuses.
func TestLostKillSwitchUnsettlesTheExit(t *testing.T) {
	for _, lost := range []bool{false, true} {
		p := publishOf(t, publishExitOf("near", "none", "near", "far"))
		if lost {
			p.settle(p.stamp(), func(r *kernel.ExitReport) { r.Switch = kernel.ExitSwitchNotHolding })
			p.publish()
		}
		p.want(t, "before the change", publishWant{sids: 1, mtu: 1336})
		p.reload(t, func(next *config.Config) {
			next.Cap.Exit = publishExitOf("near", "uplink", "near", "far")
			next.Cap.Exit.Default = nil
		})
		want := publishWant{sids: 1, mtu: 1336, waiting: 1400, owed: true}
		if lost {
			want.sids = publishRefuses
		}
		p.want(t, fmt.Sprintf("with the change asked for and the switch lost %t", lost), want)
	}
}

// A pass that failed after the change was applied and put back proves nothing
// of the kernel now, though the change stays the last one applied.
func TestPublishExitNeedsTheLatestReport(t *testing.T) {
	p := publishOf(t, publishExitOf("near", "none", "near", "far"))
	p.reload(t, publishFar)
	change := p.stamp()
	p.settle(change, nil)
	p.settle(change+1, nil)
	p.settle(change, nil)
	p.settle(change, func(r *kernel.ExitReport) { r.RouteError = "refused" })
	p.c.reloadMu.Lock()
	read := p.c.readExit()
	p.c.publishExit(read)
	p.c.reloadMu.Unlock()
	if !read.applied {
		t.Fatal("the change is not the last one applied, so this shows nothing")
	}
	p.want(t, "after a failed retry", publishWant{sids: publishRefuses, mtu: 1320, owed: true})
	p.settle(change, nil)
	p.publish()
	p.want(t, "after the retry passes", publishWant{sids: 2, mtu: 1320})
}

// An equal reload still owes its publication, so a larger link behind it waits
// for the same pass and is not reported applied before.
func TestPublishExitHoldsGrowthBehindAnEqualChange(t *testing.T) {
	for _, observed := range []bool{false, true} {
		t.Run(strconv.FormatBool(observed), func(t *testing.T) {
			p := publishOf(t, publishExitOf("near", "none", "near", "far"))
			p.reload(t, publishEqual)
			change := p.stamp()
			p.want(t, "after the equal reload", publishWant{sids: 1, mtu: 1336, owed: true})
			if observed {
				p.settle(change, nil)
				p.publish()
				p.want(t, "after its pass", publishWant{sids: 1, mtu: 1336})
			}
			applied := p.reload(t, publishLarger)["applied"]
			if got := p.stamp(); got != change {
				t.Fatalf("link.mtu alone moved the change from %d to %d", change, got)
			}
			if observed {
				if applied != "link.mtu" {
					t.Errorf("the reload was recorded as applying %q, want link.mtu", applied)
				}
				p.want(t, "after the larger link", publishWant{sids: 1, mtu: 1436})
				return
			}
			if applied != "" {
				t.Errorf("the reload was recorded as applying %q while its mtu waits", applied)
			}
			p.want(t, "after the larger link", publishWant{sids: 1, mtu: 1336, waiting: 1436, owed: true})
			p.settle(change, nil)
			p.publish()
			p.want(t, "after the pass", publishWant{sids: 1, mtu: 1436})
			if got := p.published(); len(got) != 1 || got[0]["mtu"] != "1436" {
				t.Errorf("the growth was recorded as %v", got)
			}
		})
	}
}

func TestPublishExitIgnoresAReplacedChange(t *testing.T) {
	p := publishOf(t, publishExitOf("near", "none", "near", "far"))
	p.reload(t, publishFar)
	replaced := p.stamp()
	p.reload(t, func(next *config.Config) { publishNear(next); publishLarger(next) })
	current := p.stamp()
	waits := publishWant{sids: publishRefuses, mtu: 1320, waiting: 1436, owed: true}
	p.want(t, "before any pass", waits)
	p.follow(t)
	p.decided(t, p.settle(replaced, nil))
	p.want(t, "after the replaced change is applied", waits)
	p.decided(t, p.settle(current, nil))
	p.want(t, "after the current change is applied", publishWant{sids: 1, mtu: 1436})
}

// What a refused table left beside the applied one holds the change back until
// it is gone. A table apart from the file does not, and no fault of another step.
func TestPublishExitWaitsForWhatARefusedTableLeft(t *testing.T) {
	p := publishOf(t, publishExitOf("near", "none", "near", "far"))
	p.reload(t, publishFar)
	p.c.reloadMu.Lock()
	p.c.tableApart = true
	p.c.reloadMu.Unlock()
	p.settle(p.stamp(), func(r *kernel.ExitReport) { r.Left = "an address stayed" })
	p.publish()
	p.want(t, "with an address left", publishWant{sids: publishRefuses, mtu: 1320, owed: true})
	p.settle(p.stamp(), func(r *kernel.ExitReport) { r.OtherError = "a lookup is taken by another table" })
	p.publish()
	p.want(t, "once it is gone", publishWant{sids: 2, mtu: 1320})
}

func TestPublishExitKeepsTheSmallerMTU(t *testing.T) {
	refused := errors.New("the device refused the mtu")
	for _, tc := range []struct {
		name, from string
		change     func(*config.Config)
		small, mtu int
		sids       int
		moves      bool
	}{
		{"a shorter path", "far", publishNear, 1320, 1336, 1, false},
		{"a longer path", "near", func(next *config.Config) { publishFar(next); publishLarger(next) }, 1336, 1420, 2, false},
		{"a device that moved", "far", publishNear, 1320, 1336, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := publishOf(t, publishExitOf(tc.from, "none", "near", "far"))
			p.reload(t, tc.change)
			waits := publishWant{sids: publishRefuses, mtu: tc.small, waiting: tc.mtu, owed: true}
			p.want(t, "before any pass", waits)
			owes := func(when string, exit bool) {
				t.Helper()
				if debug := p.c.DebugExit(); debug.Owed != exit || debug.Waiting == nil || debug.Waiting.MTU != tc.mtu {
					t.Errorf("%s the debug view has the exit owed %t and %+v waiting, want %t and an MTU of %d", when, debug.Owed, debug.Waiting, exit, tc.mtu)
				}
			}
			owes("before any pass", true)
			p.dev.writes = nil
			writes := []int{tc.mtu}
			if tc.moves {
				writes = append(writes, tc.small)
			}
			p.dev.set = func(mtu int) error {
				if mtu == tc.small || tc.moves {
					p.dev.size = mtu
				}
				if mtu == tc.small {
					return nil
				}
				return refused
			}
			// The new exit takes effect even though the device stays small.
			waits.sids = tc.sids
			for range 3 {
				p.settle(p.stamp(), nil)
				p.publish()
				p.want(t, "after a refused growth", waits)
			}
			if want := slices.Repeat(writes, 3); !slices.Equal(p.dev.writes, want) {
				t.Errorf("the device was asked for %v, want %v", p.dev.writes, want)
			}
			if growth := p.c.tunWaits.Load(); !strings.Contains(growth.refusal, refused.Error()) {
				t.Errorf("the waiting mtu gives %q as why", growth.refusal)
			}
			small, mtu := strconv.Itoa(tc.small), strconv.Itoa(tc.mtu)
			if got := p.published(); len(got) != 1 || got[0]["mtu"] != small || got[0]["waiting"] != mtu || !strings.Contains(got[0]["err"], refused.Error()) {
				t.Errorf("three equal refusals were recorded as %v, want one", got)
			}
			// The exit is in, so a pass that fails behind it has the tun wait for nothing.
			owes("after a refused growth", false)
			written := capturedLog(t)
			p.settle(p.stamp(), func(r *kernel.ExitReport) { r.RouteError = "the write failed" })
			p.publish()
			p.want(t, "after a failed pass", waits)
			owes("after a failed pass", false)
			if waiting, lines := p.c.exitWaits.Load(), written.count("the tun waits for the reconciler"); waiting != nil || lines != 0 {
				t.Errorf("after a failed pass the exit in force waits for %+v, with %d lines in the log", waiting, lines)
			}
			p.dev.set = nil
			p.settle(p.stamp(), nil)
			p.publish()
			p.want(t, "once the device takes it", publishWant{sids: tc.sids, mtu: tc.mtu})
			if got := p.published(); len(got) != 2 || got[1]["err"] != "" || got[1]["mtu"] != mtu {
				t.Errorf("the growth was recorded as %v", got)
			}
		})
	}
}

// A choice that is held has the tun refuse a default, and so does a stop. After a start, the tun waits for that request again although it refuses
// as before, and an owed growth does not hide what the passes fail at.
func TestPublishExitTellsOfAFailedPassBehindAStartBesideAnOwedGrowth(t *testing.T) {
	const line, failed = "the tun waits for the reconciler to apply the exit asked for", "the write failed"
	refuse := func(int) error { return errors.New("the device refused the mtu") }
	fail := func(p *publishCase) {
		p.settle(p.stamp(), func(r *kernel.ExitReport) { aheadOff(r); r.RouteError = failed })
		p.publish()
	}
	// under uplink no pass owes the kill switch
	gone, file := &exitchoice.Choice{Kind: "path", Name: "gone"}, publishExitOf("near", "uplink", "near", "far")
	lacksGrowth := func(p *publishCase) bool {
		p.c.reloadMu.Lock()
		defer p.c.reloadMu.Unlock()
		return p.c.owesGrowth()
	}
	for name, tc := range map[string]struct {
		begins func(*testing.T) *publishCase
		ends   publishWant
	}{
		"of the reconciler": {func(t *testing.T) *publishCase {
			p := publishOf(t, publishExitOf("near", "none", "near", "far"))
			p.dev.set = refuse
			p.c.reloadMu.Lock()
			p.c.record.saved = gone
			p.c.reloadMu.Unlock()
			p.reload(t, func(next *config.Config) { next.Cap.Exit = file })
			p.settle(p.stamp(), aheadOff)
			p.publish()
			fail(p)
			if waits := p.c.exitWaits.Load(); waits != nil || !lacksGrowth(p) {
				t.Errorf("behind a failed pass the tun waits for %+v, want its larger mtu alone", waits)
			}
			for _, on := range []bool{false, true} {
				if _, err := p.c.SetSubsystem(context.Background(), control.SubsystemReconciler, on); err != nil {
					t.Fatal(err)
				}
			}
			return p
		}, publishWant{sids: publishRefuses, mtu: 1336, waiting: 1400, owed: true}},
		"of the daemon": {func(t *testing.T) *publishCase {
			p := publishStartedFrom(t, file, gone, func() ([]kernel.DumpedRule, error) { return nil, nil })
			p.dev.set = refuse
			p.reload(t, publishLarger)
			return p
		}, publishWant{sids: publishRefuses, mtu: 1400, waiting: 1500, owed: true}},
	} {
		t.Run(name, func(t *testing.T) {
			written := capturedLog(t)
			p := tc.begins(t)
			says := func(when string, lines int, waiting bool) {
				t.Helper()
				if got := written.lines(line); len(got) != lines || lines != 0 && !strings.Contains(got[0], failed) {
					t.Errorf("%s the log tells of the wait in %q, want %d lines with %q", when, got, lines, failed)
				}
				if waits, alone := p.c.exitWaits.Load(), lacksGrowth(p); (waits != nil) != waiting || alone == waiting {
					t.Errorf("%s the tun waits for %+v and lacks its larger mtu alone %t, want a wait %t", when, waits, alone, waiting)
				}
				if owed := p.c.DebugExit().Owed; owed != waiting {
					t.Errorf("%s the debug view has the tun owe the exit asked for %t, want %t", when, owed, waiting)
				}
			}
			p.want(t, "behind the start", tc.ends)
			fail(p)
			fail(p)
			says("behind the failed passes", 1, true)
			p.settle(p.stamp(), aheadOff)
			p.publish()
			says("with the request in", 1, false)
			p.want(t, "with the request in", tc.ends)
		})
	}
}

// A growth the device refuses stays owed on a node that dropped its exit too. No later reload asks the device for it ahead of its own change, and
// none is refused for it.
func TestPublishExitKeepsAnOwedGrowthOutOfLaterReloads(t *testing.T) {
	p := publishOf(t, publishExitOf("near", "none", "near", "far"))
	p.reload(t, func(next *config.Config) { next.Cap.Exit = nil })
	p.dev.set = func(int) error { return errors.New("the device refused the mtu") }
	p.settle(p.stamp(), aheadOff)
	p.publish()
	waits := publishWant{mtu: 1336, waiting: 1400, owed: true}
	p.want(t, "with the growth refused", waits)
	if applied := p.reload(t, publishEqual)["applied"]; applied != "cap.table" {
		t.Errorf("the reload was recorded as applying %q, want cap.table", applied)
	}
	p.want(t, "after a reload of cap.table", waits)
	p.reload(t, func(*config.Config) {})
	p.want(t, "after a reload that changes nothing", waits)
	if applied := p.reload(t, publishLarger)["applied"]; applied != "" {
		t.Errorf("the reload was recorded as applying %q while its mtu waits", applied)
	}
	p.want(t, "after the larger link", publishWant{mtu: 1336, waiting: 1500, owed: true})
	p.settle(p.stamp(), aheadOff)
	p.publish()
	p.want(t, "with that growth refused", publishWant{mtu: 1336, waiting: 1500, owed: true})
	p.dev.set = nil
	p.settle(p.stamp(), aheadOff)
	p.publish()
	p.want(t, "once the device takes it", publishWant{mtu: 1500})
}

// A reload of link.mtu alone hands no table over. Where the device moves and then refuses both that and the way back, the debug view tells of the
// MTU it runs at once.
func TestRefusedReloadWithoutATableShowsTheMTUTheTunRuns(t *testing.T) {
	p := publishOf(t, publishExitOf("near", "none", "near", "far"))
	busy := errors.New("the device is busy")
	p.dev.set = func(mtu int) error {
		p.dev.size = min(p.dev.size, mtu)
		return busy
	}
	next := *p.c.config()
	next.Link.MTU = 1390
	writeConfig(t, p.path, &next)
	if err := p.c.ReloadFrom(p.path); !errors.Is(err, busy) {
		t.Fatalf("the reload ended with %v, want the device's refusal", err)
	}
	p.want(t, "behind the refusal", publishWant{sids: 1, mtu: 1326, waiting: 1336, owed: true})
	if debug := p.c.DebugExit(); debug.MTU != 1326 || debug.Waiting == nil || debug.Waiting.MTU != 1336 {
		t.Errorf("the debug view tells of an mtu of %d with %+v waiting, want 1326 with 1336", debug.MTU, debug.Waiting)
	}
}

// What the device refused ahead of a stop or a start is not told of behind it, since the tun asks the device again only with the exit back in.
func TestStartOfTheReconcilerForgetsTheRefusalOfTheLargerMTU(t *testing.T) {
	for name, turn := range map[string]func(c *Client, on bool) error{
		"disable and enable": func(c *Client, on bool) error {
			_, err := c.SetSubsystem(context.Background(), control.SubsystemReconciler, on)
			return err
		},
		"down and up": func(c *Client, on bool) error {
			move := c.Down
			if on {
				move = c.Up
			}
			_, err := move(context.Background())
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := publishOf(t, publishExitOf("far", "none", "near", "far"))
			p.reload(t, publishNear)
			p.dev.set = func(int) error { return errors.New("the device refused the mtu") }
			refused := func(when string, want bool) {
				t.Helper()
				if waiting := p.c.waitingMTU(); waiting == nil || waiting.MTU != 1336 || (waiting.Error != "") != want {
					t.Fatalf("%s the status has %+v waiting, want an mtu of 1336 that the device refused %t", when, waiting, want)
				}
			}
			p.settle(p.stamp(), nil)
			p.publish()
			refused("with the exit in", true)
			for _, on := range []bool{false, true} {
				if err := turn(p.c, on); err != nil {
					t.Fatal(err)
				}
				refused(fmt.Sprintf("with the reconciler on %t", on), false)
			}
			p.settle(p.stamp(), nil)
			p.publish()
			refused("with the exit back in", true)
		})
	}
}

// A node that is taken off its reconciler while a publication waits gets the
// rest once that has withdrawn, whatever pass came last.
func TestPublishExitIsDirectWithoutTheReconciler(t *testing.T) {
	for name, stop := range map[string]func(*Client) error{
		"down": func(c *Client) error { _, err := c.Down(context.Background()); return err },
		"disable": func(c *Client) error {
			_, err := c.SetSubsystem(context.Background(), control.SubsystemReconciler, false)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := publishOf(t, publishExitOf("near", "none", "near", "far"))
			p.reload(t, func(next *config.Config) { publishFar(next); publishLarger(next) })
			waits := publishWant{sids: publishRefuses, mtu: 1336, waiting: 1420, owed: true}
			p.follow(t)
			p.decided(t, p.settle(p.stamp(), func(r *kernel.ExitReport) { r.RouteError = "refused" }))
			p.want(t, "while the reconciler fails", waits)
			if err := stop(p.c); err != nil {
				t.Fatal(err)
			}
			p.decided(t, p.settle(p.stamp(), stopped))
			p.want(t, "after the stop's own pass", publishWant{sids: 2, mtu: 1420})
		})
	}
}

// A choice held for a lost path refuses the default once nothing waits for the
// reconciler, and never returns to the path before it.
func TestPublishExitRefusesForAHeldChoice(t *testing.T) {
	p := publishOf(t, publishExitOf("near", "uplink", "near", "far"))
	p.c.reloadMu.Lock()
	p.c.record.saved = &exitchoice.Choice{Kind: "path", Name: "far"}
	p.c.reloadMu.Unlock()
	p.reload(t, func(next *config.Config) { next.Cap.Exit = publishExitOf("near", "uplink", "near") })
	p.want(t, "while the reconciler runs", publishWant{sids: 1, mtu: 1336, waiting: 1400, owed: true})
	if _, err := p.c.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	p.settle(p.stamp(), stopped)
	p.publish()
	p.want(t, "once the node is down", publishWant{sids: publishRefuses, mtu: 1400})
	if got := p.published(); len(got) != 1 || got[0]["state"] != "held" {
		t.Errorf("the refusal was recorded as %v", got)
	}
}

// A stop withdraws after down has returned, and may fail to. Until it has, the
// kernel can still send the host's traffic into the tun, so the tun refuses it.
func TestPublishExitWaitsForTheStopToWithdraw(t *testing.T) {
	off := func(next *config.Config) { next.Cap.Exit = nil }
	for name, tc := range map[string]struct {
		change func(*config.Config)
		ends   publishWant
	}{
		"to mode off": {off, publishWant{mtu: 1400}},
		"to a path":   {publishFar, publishWant{sids: 2, mtu: 1320}},
	} {
		t.Run(name, func(t *testing.T) {
			p := publishOf(t, publishExitOf("near", "none", "near", "far"))
			if _, err := p.c.Down(context.Background()); err != nil {
				t.Fatal(err)
			}
			p.reload(t, tc.change)
			waits := publishWant{sids: publishRefuses, mtu: min(1336, tc.ends.mtu), owed: true}
			if tc.ends.mtu > 1336 {
				waits.waiting = tc.ends.mtu
			}
			p.want(t, "ahead of the stop's turn", waits)
			p.follow(t)
			p.decided(t, p.settle(1, func(r *kernel.ExitReport) { stopped(r); r.OtherError = "a route stayed" }))
			p.want(t, "with a route left", waits)
			p.decided(t, p.settle(1, stopped))
			p.want(t, "with the table before taken out", waits)
			p.decided(t, p.settle(p.stamp(), stopped))
			p.want(t, "after the stop's turn on the new table", tc.ends)
		})
	}
}

func TestPublishExitWritesNothingOnceTheStopBegan(t *testing.T) {
	p := publishOf(t, publishExitOf("near", "none", "near", "far"))
	p.reload(t, func(next *config.Config) { publishFar(next); publishLarger(next) })
	waits := publishWant{sids: publishRefuses, mtu: 1336, waiting: 1420, owed: true}
	p.dev.writes = nil
	within(t, "the stop", p.c.BeginStop)
	p.settle(p.stamp(), nil)
	p.publish()
	p.want(t, "with the change applied after the stop", waits)
	if _, err := p.c.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	p.publish()
	p.want(t, "with the node down after the stop", waits)
	if len(p.dev.writes) != 0 {
		t.Errorf("the stopping node wrote the mtu %v", p.dev.writes)
	}
}

// A filter request the host did not read back closes the client with no stop of the daemon's before it.
func TestPublishExitWritesNothingOnceTheClientClosed(t *testing.T) {
	p := publishOf(t, publishExitOf("near", "none", "near", "far"))
	p.reload(t, func(next *config.Config) { publishFar(next); publishLarger(next) })
	p.dev.writes = nil
	p.c.cancel()
	p.settle(p.stamp(), nil)
	p.publish()
	p.want(t, "with the change applied after the close", publishWant{sids: publishRefuses, mtu: 1336, waiting: 1420, owed: true})
	if len(p.dev.writes) != 0 {
		t.Errorf("the closed client wrote the mtu %v", p.dev.writes)
	}
}

// A stop hurries the sessions where it finds reloadMu taken, so the loop leaves the lock alone while nothing is owed.
func TestPublishExitReadsNoTurnWhileNothingIsOwed(t *testing.T) {
	p := publishOf(t, publishExitOf("near", "none", "near", "far"))
	first := p.settle(p.stamp(), nil)
	p.follow(t)
	p.decided(t, first)
	select {
	case <-p.settle(p.stamp(), nil):
		t.Error("the publisher took the lock for a turn with nothing owed")
	case <-time.After(publishQuiet):
	}
	p.reload(t, publishFar)
	p.decided(t, p.settle(p.stamp(), nil))
	p.want(t, "after the next change", publishWant{sids: 2, mtu: 1320})
}

func TestPublishExitLeavesANodeWithoutAnExitAlone(t *testing.T) {
	written := capturedLog(t)
	const says = "the tun follows the requested exit"
	p := publishOf(t, nil)
	p.reload(t, publishEqual)
	p.want(t, "after a table change", publishWant{mtu: 1400})
	if applied := p.reload(t, publishLarger)["applied"]; applied != "link.mtu" {
		t.Errorf("the reload was recorded as applying %q, want link.mtu", applied)
	}
	p.want(t, "after the larger link", publishWant{mtu: 1500})

	// A stop and a start leave the tun on the mesh's own default, on a table later than that of the daemon's start.
	if _, err := p.c.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	p.settle(p.stamp(), stopped)
	p.publish()
	if _, err := p.c.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	p.want(t, "after the start", publishWant{mtu: 1500, owed: true})
	p.settle(p.stamp(), aheadOff)
	p.publish()
	p.want(t, "once a pass is through", publishWant{mtu: 1500})
	if got := p.published(); len(got) != 0 || written.count(says) != 0 {
		t.Errorf("a node without cap.exit recorded %v and logged %d lines on an exit it follows", got, written.count(says))
	}

	// The node that dropped its exit follows the mesh anew, whatever table came behind that change.
	p = publishOf(t, publishExitOf("near", "none", "near", "far"))
	p.reload(t, func(next *config.Config) { next.Cap.Exit = nil })
	p.reload(t, publishEqual)
	p.settle(p.stamp(), aheadOff)
	p.publish()
	if got := p.published(); len(got) != 1 || got[0]["state"] != "off" || written.count(says) != 1 {
		t.Errorf("a node that dropped its exit recorded %v and logged %d lines, want one of each", got, written.count(says))
	}
}

// A node without cap.exit waits for no exit, also where the first pass of a start fails or the exit it had is not out yet. The pass logs its own
// error, and the status names it while the tun does not follow the request.
func TestPublishExitHasANodeWithoutAnExitWaitForNone(t *testing.T) {
	const failed = "the write failed"
	for name, tc := range map[string]struct {
		exit   *exitchoice.File
		starts func(*testing.T, *publishCase)
		// tells counts the lines that the tun follows the request, one where the node had an exit
		tells int
	}{
		"a start of the daemon": {nil, func(_ *testing.T, p *publishCase) {
			p.c.reloadMu.Lock()
			defer p.c.reloadMu.Unlock()
			p.c.startExit(p.c.config())
			p.c.noteExit()
		}, 0},
		"up": {nil, func(t *testing.T, p *publishCase) {
			for _, ask := range []func(context.Context) (control.Result, error){p.c.Down, p.c.Up} {
				if _, err := ask(context.Background()); err != nil {
					t.Fatal(err)
				}
			}
		}, 0},
		"enable reconciler": {nil, func(t *testing.T, p *publishCase) {
			for _, on := range []bool{false, true} {
				if _, err := p.c.SetSubsystem(context.Background(), control.SubsystemReconciler, on); err != nil {
					t.Fatal(err)
				}
			}
		}, 0},
		"a file that drops the exit": {publishExitOf("near", "none", "near", "far"), func(t *testing.T, p *publishCase) {
			p.reload(t, func(next *config.Config) { next.Cap.Exit = nil })
		}, 1},
	} {
		t.Run(name, func(t *testing.T) {
			p := publishOf(t, tc.exit)
			before := len(p.published())
			written := capturedLog(t)
			tc.starts(t, p)
			fails := func(what string, owed bool, pass func(*kernel.ExitReport)) {
				t.Helper()
				p.settle(p.stamp(), func(r *kernel.ExitReport) { aheadOff(r); pass(r) })
				p.publish()
				if waits := p.c.exitWaits.Load(); waits != nil || p.c.exitView().owed != owed {
					t.Errorf("behind %s that failed the node waits for %+v and owes the tun its request %t, want no exit and %t", what, waits, p.c.exitView().owed, owed)
				}
				if pending := p.c.requestedExit(nil).Pending; (pending != nil) != owed || owed && pending.Error != failed {
					t.Errorf("behind %s that failed the status waits for %+v, want the pass's error %t", what, pending, owed)
				}
			}
			for range 2 {
				fails("a rule", true, func(r *kernel.ExitReport) { r.RulesJudged, r.RuleError = false, failed })
			}
			// The tun follows the request with the rules in, and a route then has nothing wait.
			fails("a route", false, func(r *kernel.ExitReport) { r.RoutesJudged, r.RouteError = false, failed })
			p.settle(p.stamp(), aheadOff)
			p.publish()
			p.want(t, "once a pass is through", publishWant{mtu: 1400})
			if waits := written.count("the tun waits for the reconciler"); waits != 0 {
				t.Errorf("the log has %d lines on an exit the node waits for", waits)
			}
			if got, lines := len(p.published())-before, written.count("the tun follows the requested exit"); got != tc.tells || lines != tc.tells {
				t.Errorf("the node recorded %d times and logged %d lines that the tun follows its request, want %d", got, lines, tc.tells)
			}
		})
	}
}

// On a file without cap.exit the tun can wait for a pass that failed at nothing. The log then has its cause once, in words that name no exit.
// A pass that failed logs its own error. The first pass of a start that puts its rules in by steps names no cause, and neither does the drain
// behind all of them before its time.
func TestPublishExitLogsWhatALaterTableWaitsForWithoutAnExit(t *testing.T) {
	const line, unlisted, left = "the reconciler is not done with the cap.table asked for", "tun addresses were not listed", "an address stayed"
	p := publishOf(t, nil)
	p.settle(p.stamp(), aheadOff)
	p.publish()
	written := capturedLog(t)
	p.follow(t)
	for table := range 2 {
		p.reload(t, publishTable)
		for _, step := range []struct {
			name, cause string
			edit        func(*kernel.ExitReport)
			lines       int
		}{
			{"a pass without a listing", unlisted, func(r *kernel.ExitReport) { r.RoutesJudged, r.RoutePending = false, unlisted }, 1},
			{"a second one", unlisted, func(r *kernel.ExitReport) { r.RoutesJudged, r.RoutePending = false, unlisted }, 1},
			{"a pass that left something of a refused table", left, func(r *kernel.ExitReport) { r.Left = left }, 2},
			{"a pass that put the table in", left, func(*kernel.ExitReport) {}, 2},
		} {
			p.decided(t, p.settle(p.stamp(), func(r *kernel.ExitReport) { aheadOff(r); step.edit(r) }))
			if lines := written.lines(line); len(lines) != 2*table+step.lines || !strings.Contains(lines[len(lines)-1], step.cause) {
				t.Fatalf("behind %s of table %d the log has %q, want %d lines and %q last", step.name, table+2, lines, 2*table+step.lines, step.cause)
			}
		}
	}
	if waits, lines := p.c.exitWaits.Load(), written.count("the tun waits for the reconciler"); waits != nil || lines != 0 {
		t.Errorf("the node waits for %+v with %d lines on it, want no exit", waits, lines)
	}
}

// publishWithoutAnExit is a node on a file without cap.exit whose table is in. Where owed, a reload took an exit out and the device refused the
// larger mtu behind that. ends is the state of its tun.
func publishWithoutAnExit(t *testing.T, owed bool) (p *publishCase, ends publishWant) {
	t.Helper()
	if owed {
		p, ends = publishOf(t, publishExitOf("near", "none", "near", "far")), publishWant{mtu: 1336, waiting: 1400, owed: true}
		p.dev.set = func(int) error { return errors.New("the device refused the mtu") }
		p.reload(t, func(next *config.Config) { next.Cap.Exit = nil })
	} else {
		p, ends = publishOf(t, nil), publishWant{mtu: 1400}
	}
	p.settle(p.stamp(), aheadOff)
	p.publish()
	return p, ends
}

// A later pass that is not done with a table that was in is told of as it ends where the tun still waits for a larger mtu. Where the node
// waits for nothing the loop reads no such pass, and the next reload tells of it.
func TestPublishExitLogsWhatATableThatWasInWaitsForWithoutAnExit(t *testing.T) {
	const line, unlisted = "the reconciler is not done with the cap.table asked for", "tun addresses were not listed"
	for _, owed := range []bool{false, true} {
		t.Run(fmt.Sprintf("a larger mtu owed %t", owed), func(t *testing.T) {
			p, ends := publishWithoutAnExit(t, owed)
			p.want(t, "with the table in", ends)
			written := capturedLog(t)
			read := p.settle(p.stamp(), aheadOff)
			p.follow(t)
			p.decided(t, read)
			for range 2 {
				read = p.settle(p.stamp(), func(r *kernel.ExitReport) { aheadOff(r); r.RoutesJudged, r.RoutePending = false, unlisted })
				if owed {
					p.decided(t, read)
					continue
				}
				select {
				case <-read:
					t.Fatal("the loop read a pass that the node does not wait for")
				case <-time.After(publishQuiet):
				}
				p.publish()
			}
			if lines := written.lines(line); len(lines) != 1 || !strings.Contains(lines[0], unlisted) {
				t.Errorf("the log tells of the table in %q, want one line with %q", lines, unlisted)
			}
			if waits, lines := p.c.exitWaits.Load(), written.count("the tun waits for the reconciler"); waits != nil || lines != 0 {
				t.Errorf("the node waits for %+v with %d lines on it, want no exit", waits, lines)
			}
			p.want(t, "behind the later passes", ends)
		})
	}
}

func TestPublishExitLogsWhatATableWaitsForWithoutAnExit(t *testing.T) {
	const line, unlisted, left = "the reconciler is not done with the cap.table asked for", "tun addresses were not listed", "an address stayed"
	written := capturedLog(t)
	p := publishOf(t, publishExitOf("near", "none", "near", "far"))
	drains := slowDrains(p)
	p.reload(t, func(next *config.Config) { next.Cap.Exit = nil })
	// with its rules judged too such a pass has the tun follow the file
	pending := func(r *kernel.ExitReport) { r.RoutesJudged, r.RulesJudged, r.RoutePending = false, false, unlisted }
	for _, step := range []struct {
		name  string
		edit  func(*kernel.ExitReport)
		lines int
	}{
		{"a first pass whose rules go in by steps", func(r *kernel.ExitReport) { r.RulesJudged = false }, 0},
		{"a pass that failed", func(r *kernel.ExitReport) { pending(r); r.RouteError = "the write failed" }, 0},
		{"a pass from before a stop", func(r *kernel.ExitReport) { pending(r); r.Outdated = true }, 0},
		{"a pass on another table", func(r *kernel.ExitReport) { pending(r); r.Change++ }, 0},
		{"a pass without a listing", pending, 1},
		{"a second one", pending, 1},
		{"a pass that failed again", func(r *kernel.ExitReport) { pending(r); r.RouteError = "the write failed" }, 1},
		{"a third without a listing", pending, 1},
		{"a pass that left something of a refused table", func(r *kernel.ExitReport) { r.Left = left }, 2},
	} {
		p.settle(p.stamp(), func(r *kernel.ExitReport) { aheadOff(r); step.edit(r) })
		p.publish()
		if lines := written.count(line); lines != step.lines {
			t.Fatalf("behind %s the log has %d lines, want %d", step.name, lines, step.lines)
		}
		if waits := p.c.exitWaits.Load(); waits != nil || len(drains) != 0 {
			t.Fatalf("behind %s the node waits for %+v with %d drains, want no exit and no drain", step.name, waits, len(drains))
		}
	}
	if lines := written.lines(line); !strings.Contains(lines[0], unlisted) || !strings.Contains(lines[1], left) {
		t.Errorf("the log names the causes in %q", lines)
	}
	const drained = "the tun does not follow the exit asked for yet"
	p.settle(p.stamp(), aheadOff)
	p.publish()
	over := drainAsked(t, drains)
	if waits := p.c.exitWaits.Load(); waits != nil || written.count(drained) != 0 {
		t.Errorf("as the drain begins the node waits for %+v with %d lines on it, want neither", waits, written.count(drained))
	}
	p.c.drain.late = time.Now()
	p.publish()
	if waits := p.c.exitWaits.Load(); waits == nil || !waits.drain || written.count(drained) != 1 {
		t.Errorf("past the drain's patience the node waits for %+v with %d lines on it, want the drain in one", waits, written.count(drained))
	}
	close(over)
	p.publish()
	p.want(t, "once it is drained", publishWant{mtu: 1400})
	if lines := written.count("the tun waits for the reconciler"); lines != 0 {
		t.Errorf("the log has %d lines on an exit the node waits for", lines)
	}
}

// publishPending leaves a reload pending on the second table after the start.
func publishPending(t *testing.T, p *publishCase, change func(*config.Config)) (answer chan error) {
	t.Helper()
	answer = make(chan error, 1)
	p.leaf.mu.Lock()
	p.leaf.answers = append(make([]chan error, len(p.leaf.tables)), answer)
	p.leaf.mu.Unlock()
	spentWait(p.c)
	if state := p.reload(t, change)["state"]; state != control.ReloadPending {
		t.Fatalf("the reload was recorded in state %q, want pending", state)
	}
	return answer
}

// The path in the status is that of the last pass, which can have run for another request than the one the tun waits for. What that one waits for
// tells nothing of this path.
func TestStatusGivesNoPathTheCauseOfAnotherRequest(t *testing.T) {
	near, far := []string{"3fff:b:0:306::3"}, []string{"3fff:b:0:306::3", "3fff:b:0:206::1"}
	const held = "another route holds the key ::/0"
	for name, order := range map[string]func(t *testing.T, p *publishCase, says func(when string, path []string, cause string)){
		"the path before a request whose table is lost": func(t *testing.T, p *publishCase, says func(string, []string, string)) {
			p.reload(t, publishFar)
			p.settle(loseTable(t, p, publishNear, false, errors.New("the trial fails")), nil)
			p.publish()
			says("with the refused table in force", near, "")
			says("on the path asked for", far, tableLost+p.path+" took the place of its cap.table, which the next reload hands over again")
		},
		"the path of a reload that is pending": func(t *testing.T, p *publishCase, says func(string, []string, string)) {
			p.reload(t, publishFar)
			p.settle(p.stamp(), func(r *kernel.ExitReport) { r.RoutesJudged, r.RoutePending = false, held })
			p.publish()
			says("before the next reload", far, held)
			answer := publishPending(t, p, publishNear)
			says("behind the pass of the pending reload", near, "")
			answerReload(t, p.c, answer, nil)
			says("with the reload in", near, "")
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := publishOf(t, publishExitOf("near", "none", "near", "far"))
			var path []string
			adapter := p.c.reconcilerNow()
			adapter.Status = func() control.KernelStatus {
				return control.KernelStatus{Enabled: true, ExitPath: &control.KernelExitPath{SIDs: path, Source: p.c.config().ExitSource().String(), State: "up"}}
			}
			p.c.SetReconciler(adapter)
			order(t, p, func(when string, shown []string, cause string) {
				t.Helper()
				path = shown
				if got := p.c.kernel().ExitPath; got.State != "waiting" || got.Verdict != cause {
					t.Errorf("%s the status has the path %s with %q, want it waiting with %q", when, got.State, got.Verdict, cause)
				}
			})
		})
	}
}

// The pending reload planned its move from the committed mtu, so an earlier
// publication waits for its end, and then for the turn behind the refusal.
func TestPublishExitWaitsForAPendingReload(t *testing.T) {
	p := publishOf(t, publishExitOf("near", "none", "near", "far"))
	p.reload(t, publishFar)
	waits := publishWant{sids: publishRefuses, mtu: 1320, owed: true}
	answer := publishPending(t, p, func(next *config.Config) { publishNear(next); publishLarger(next) })
	p.follow(t)
	p.decided(t, p.settle(p.stamp(), nil))
	p.want(t, "while the later reload is pending", waits)
	answerReload(t, p.c, answer, errors.New("the reconciler refused the table"))
	p.want(t, "after the later reload is refused", waits)
	p.decided(t, p.settle(p.stamp(), nil))
	p.want(t, "once a turn behind it has reported", publishWant{sids: 2, mtu: 1320})
}

// A node taken down during the wait publishes with the reload's own end.
func TestPublishExitFollowsAPendingReloadOnADownNode(t *testing.T) {
	p := publishOf(t, publishExitOf("near", "none", "near", "far"))
	answer := publishPending(t, p, func(next *config.Config) { publishFar(next); publishLarger(next) })
	if _, err := p.c.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	p.want(t, "while the reload is pending", publishWant{sids: publishRefuses, mtu: 1336, owed: true})
	answerReload(t, p.c, answer, nil)
	p.want(t, "after the reload is applied", publishWant{sids: publishRefuses, mtu: 1336, waiting: 1420, owed: true})
	if applied := lastReload(t, p.c.events)["applied"]; applied != "cap.exit" {
		t.Errorf("the reload was recorded as applying %q while its mtu waits, want cap.exit", applied)
	}
	p.settle(p.stamp(), stopped)
	p.publish()
	p.want(t, "once the reconciler has withdrawn", publishWant{sids: 2, mtu: 1420})
}

// The client's own run carries the publication, with no loop beside it, and
// still ends with its context while one waits.
func TestPublishExitRunsWithTheClient(t *testing.T) {
	p := publishOf(t, publishExitOf("near", "none", "near", "far"))
	_, following := p.c.events.Subscribe(func(kind, _ string, _ []slog.Attr) bool { return kind == "exit.published" }, 0)
	t.Cleanup(following.Close)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ended := make(chan error, 1)
	go func() { ended <- p.c.Run(ctx) }()
	p.reload(t, publishFar)
	p.settle(p.stamp(), nil)
	// following passes no other kind, so only a closed stream gives one
	if published := awaited(t, "the publication", following.C()); published.Event.Kind != "exit.published" {
		t.Fatal("the event stream closed ahead of the publication")
	}
	p.want(t, "after the pass", publishWant{sids: 2, mtu: 1320})
	p.reload(t, publishNear)
	p.want(t, "before the next pass", publishWant{sids: publishRefuses, mtu: 1320, waiting: 1336, owed: true})
	cancel()
	if err := awaited(t, "the client to end", ended); err != nil {
		t.Errorf("the client ended with %v", err)
	}
}

// A reload that stopped the node still holds the lock while it records its end.
// The client's run ends without waiting for that, at its first dial as in its
// loop, and leaves the lock free for the next caller.
func TestRunEndsWhileAReloadHoldsTheLock(t *testing.T) {
	for _, looping := range []bool{false, true} {
		t.Run(fmt.Sprintf("looping %t", looping), func(t *testing.T) {
			p := publishOf(t, publishExitOf("near", "none", "near", "far"))
			ended := make(chan error, 1)
			run := func() { ended <- p.c.Run(t.Context()) }
			if looping {
				read := p.settle(p.stamp(), nil)
				go run()
				p.decided(t, read)
			}
			p.c.reloadMu.Lock()
			release := sync.OnceFunc(p.c.reloadMu.Unlock)
			defer release()
			if looping {
				p.c.reread()
			} else {
				go run()
			}
			settle(t) // the run waits for the lock
			if err := p.c.stopUnread(errUnread); !errors.Is(err, errUnread) {
				t.Fatalf("the reload that stops the node answered %v", err)
			}
			if err := awaited(t, "the run to end beside the reload that stopped it", ended); !errors.Is(err, errUnread) {
				t.Errorf("the run ended with %v, want the unread request", err)
			}
			release()
			settle(t) // what the run left waiting has had the lock
			within(t, "the lock behind the run", p.c.reloadMu.Lock)
			defer p.c.reloadMu.Unlock()
		})
	}
}

// A turn of the loop can still write to the tun, so the run closes the node only behind it.
func TestRunClosesTheNodeBehindTheTurnItsLoopIsIn(t *testing.T) {
	p := publishOf(t, publishExitOf("near", "none", "near", "far"))
	began, finish := make(chan struct{}), make(chan struct{})
	resume := sync.OnceFunc(func() { close(finish) })
	defer resume()
	var armed, over atomic.Bool
	hold := sync.OnceFunc(func() {
		close(began)
		<-finish
		over.Store(true)
	})
	adapter := p.c.reconcilerNow()
	adapter.Reports = func() (kernel.ExitReport, uint64, <-chan struct{}, <-chan struct{}) {
		if armed.Load() {
			hold()
		}
		return p.reports()
	}
	p.c.SetReconciler(adapter)
	closeHub := p.c.closeHub
	p.c.closeHub = func(hub *transport.Hub) error {
		if !over.Load() {
			t.Error("the run closed the node while a turn of its loop was under way")
		}
		return closeHub(hub)
	}
	armed.Store(true)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ended := make(chan error, 1)
	go func() { ended <- p.c.Run(ctx) }()
	awaited(t, "a turn of the loop", began)
	cancel()
	select {
	case err := <-ended:
		t.Fatalf("the run ended with %v while a turn of its loop was under way", err)
	case <-time.After(publishQuiet):
	}
	resume()
	if err := awaited(t, "the run to end behind the turn", ended); err != nil {
		t.Errorf("the run ended with %v", err)
	}
}

// A change the reconciler cannot finish has the tun refuse for as long as the
// cause lasts, so the log names each cause once and the status shows the last.
func TestPublishExitSaysWhatItWaitsFor(t *testing.T) {
	p := publishOf(t, publishExitOf("near", "none", "near", "far"))
	adapter := p.c.reconcilerNow()
	adapter.Status = func() control.KernelStatus {
		path := p.c.config().Cap.Exit.Paths[*p.c.config().Cap.Exit.Default]
		out := &control.KernelExitPath{Source: "3fff::2", State: "up"}
		for _, sid := range path {
			out.SIDs = append(out.SIDs, sid.String())
		}
		return control.KernelStatus{Enabled: true, ExitPath: out}
	}
	p.c.SetReconciler(adapter)
	written := capturedLog(t)
	const says = "the tun waits for the reconciler to apply the exit asked for"
	check := func(when, state, verdict string, lines int) {
		t.Helper()
		if path := p.c.kernel().ExitPath; path.State != state || path.Verdict != verdict {
			t.Errorf("%s the status gives the path as %s with %q, want %s with %q", when, path.State, path.Verdict, state, verdict)
		}
		if got := written.count(says); got != lines {
			t.Errorf("%s the log has %d lines on what the change waits for, want %d", when, got, lines)
		}
		if verdict != "" && written.count(verdict) != 1 {
			t.Errorf("%s the log names %q %d times, want once", when, verdict, written.count(verdict))
		}
	}
	turn := func(edit func(*kernel.ExitReport)) {
		p.settle(p.stamp(), edit)
		p.publish()
	}
	check("at the start", "up", "", 0)
	p.reload(t, publishFar)
	check("before any pass", "waiting", "", 0)
	p.settle(p.stamp()-1, nil)
	p.publish()
	check("after a pass on the table before it", "waiting", "", 0)
	const key = "another route holds the key ::/0"
	for range 3 {
		turn(func(r *kernel.ExitReport) { r.RoutesJudged, r.RoutePending = false, key })
		check("while another route holds the default", "waiting", key, 1)
	}
	turn(func(r *kernel.ExitReport) { r.RouteError, r.RoutePending = "the write failed", key })
	check("after a failed write", "waiting", "the write failed", 2)
	p.settle(p.stamp()-1, func(r *kernel.ExitReport) { r.Blocked, r.AdoptionError = p.stamp(), "the filter refused the overlay" })
	p.publish()
	check("with the table not adopted", "waiting", "the filter refused the overlay", 3)
	turn(func(r *kernel.ExitReport) { r.RulesJudged = false })
	check("with a rule unsettled", "waiting", "the last pass did not settle every route and rule", 4)
	turn(nil)
	check("once the change is applied", "up", "", 4)

	p.reload(t, publishNear)
	check("before any pass on the next change", "waiting", "", 4)
	turn(func(r *kernel.ExitReport) { r.RoutesJudged, r.RoutePending = false, key })
	if got := written.count(says); got != 5 {
		t.Errorf("the next change's own cause left the log at %d lines, want 5", got)
	}
	if _, err := p.c.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	turn(func(r *kernel.ExitReport) { stopped(r); r.OtherError = "a route stayed" })
	check("with a route the stop could not delete", "waiting", "a route stayed", 6)
	turn(stopped)
	if p.c.exitWaits.Load() != nil {
		t.Error("a change that is published still waits")
	}
}

// What a refused table left keeps the change waiting behind its own routes, so
// the log names it, and no fault that holds nothing back.
func TestPublishExitNamesWhatARefusedTableLeft(t *testing.T) {
	p := publishOf(t, publishExitOf("near", "none", "near", "far"))
	p.reload(t, publishFar)
	written := capturedLog(t)
	for range 2 {
		p.settle(p.stamp(), func(r *kernel.ExitReport) {
			r.Left, r.OtherError = "an address stayed", "a lookup is taken by another table"
		})
		p.publish()
	}
	if got := written.lines("an address stayed"); len(got) != 1 || strings.Contains(got[0], "a lookup") {
		t.Errorf("the log names what the change waits for in %q, want the address in one line", got)
	}
}

// A step ahead of the routes can fail with none of them judged. The log then
// names that step also for a change that needs no kill switch.
func TestPublishExitNamesTheStepAheadOfTheRoutes(t *testing.T) {
	for _, change := range []func(*config.Config){publishFar, publishFarUnderUplink} {
		p := publishOf(t, publishExitOf("near", "none", "near", "far"))
		p.reload(t, change)
		p.settle(p.stamp(), func(r *kernel.ExitReport) {
			r.RoutesJudged, r.RulesJudged, r.OtherError = false, false, "the key's admission stayed"
		})
		p.publish()
		if held := p.c.exitWaits.Load(); held == nil || held.cause != "the key's admission stayed" {
			t.Errorf("the change waits for %+v, want the step that failed", held)
		}
	}
}

// The file or the saved choice can leave the host without the exit it names at
// a reload as at the start, and the same lines say so.
func TestReloadWarnsWhereNoExitCarriesTheHost(t *testing.T) {
	const none, held = "no exit is chosen", `exit choice held reason="path no longer defined"`
	without := func(fallback *string) func(*config.Config) {
		return func(next *config.Config) {
			file := *publishExitOf("near", "none", "near", "far")
			file.Default, file.Fallback = nil, fallback
			next.Cap.Exit = &file
		}
	}
	p := publishOf(t, publishExitOf("near", "none", "near", "far"))
	written := capturedLog(t)
	nones, helds := 0, 0
	reload := func(when string, change func(*config.Config), noExit, holds bool) {
		t.Helper()
		if noExit {
			nones++
		}
		if holds {
			helds++
		}
		p.reload(t, change)
		if got := written.count(none); got != nones {
			t.Fatalf("%s the log says %d times that no exit is chosen, want %d", when, got, nones)
		}
		if got := written.count(held); got != helds {
			t.Fatalf("%s the log has %d warnings of a held choice, want %d", when, got, helds)
		}
	}
	reload("with an exit", publishFar, false, false)
	reload("without a default", without(nil), true, false)
	reload("without one again", without(nil), true, false)
	reload("with the uplink written", without(new("uplink")), true, false)
	if got := written.count("fallback holds nothing"); got != 2 {
		t.Errorf("the log says %d times that fallback holds nothing, want it of the 2 reloads without a written uplink alone", got)
	}
	reload("with an exit again", publishFar, false, false)
	p.c.reloadMu.Lock()
	p.c.record.saved = &exitchoice.Choice{Kind: "path", Name: "far"}
	p.c.reloadMu.Unlock()
	reload("without the chosen path", func(next *config.Config) { next.Cap.Exit = publishExitOf("near", "none", "near") }, false, true)
	reload("without it again", func(*config.Config) {}, false, true)
	reload("with the chosen path", publishNear, false, false)
	reload("without cap.exit", func(next *config.Config) { next.Cap.Exit = nil }, false, false)
}
