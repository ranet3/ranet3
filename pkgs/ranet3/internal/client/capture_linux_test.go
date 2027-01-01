// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package client

import (
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

const (
	captureVia   = "3fff:b:0:206::1"
	captureOther = "3fff:b:0:406::1"
	captureA     = "198.51.100.0/24"
	captureB     = "2001:db8:c::/48"
)

// captureTo writes a captured entry to each of destinations by way of via, and no other
func captureTo(via string, destinations ...string) func(*config.Config) {
	return func(next *config.Config) {
		segments := &srv6.Segments{Source: schema.MustAddr("3fff::2")}
		for _, to := range destinations {
			segments.Steer = append(segments.Steer, srv6.Steer{To: schema.MustPrefix(to), Via: []schema.Addr{schema.MustAddr(via)}, Capture: true})
		}
		next.Cap.Segment = segments
	}
}

// passes publishes a report of a pass that read the list of change and has the client act on it
func (p *publishCase) passes(change uint64, edit func(*kernel.ExitReport)) {
	p.settle(p.stamp(), func(r *kernel.ExitReport) {
		r.Captured = change
		if edit != nil {
			edit(r)
		}
	})
	p.publish()
}

func (p *publishCase) lists(t *testing.T, when string, change uint64, want ...string) {
	t.Helper()
	list := p.c.capturedNow()
	var got []string
	for _, entry := range list.Entries {
		got = append(got, entry.To.String())
	}
	if list.Change != change || !slices.Equal(got, want) {
		t.Fatalf("%s the list is change %d with %v, want %d with %v", when, list.Change, got, change, want)
	}
}

func (p *publishCase) leaves(t *testing.T, when string, want ...string) {
	t.Helper()
	p.c.reloadMu.Lock()
	defer p.c.reloadMu.Unlock()
	var got []string
	for _, policy := range p.c.Mesh.Leaving().Policies() {
		got = append(got, policy.To.String())
	}
	if len(got) != len(p.c.leaving) || !slices.Equal(got, want) {
		t.Fatalf("%s the tun keeps %v of %d entries that leave, want %v", when, got, len(p.c.leaving), want)
	}
}

// Only a change of the captured entries takes a number and wakes the reconciler, and the tun holds each entry ahead of the list
func TestCapturedListNumbersEachChange(t *testing.T) {
	p := aheadOf(t)
	woken := 0
	adapter := p.c.reconcilerNow()
	adapter.CaptureChanged = func() {
		woken++
		for _, entry := range p.c.capturedNow().Entries {
			if entry.To.Addr().Is6() && p.c.Mesh.Steering().Lookup(schema.MustAddr("3fff::2").Addr, entry.To.Addr()) == nil {
				t.Errorf("change %d lists %s, which the tun does not steer", p.c.capturedNow().Change, entry.To)
			}
		}
	}
	p.c.SetReconciler(adapter)
	steers := func(on bool) {
		t.Helper()
		if _, err := p.c.SetSubsystem(t.Context(), control.SubsystemSteering, on); err != nil {
			t.Fatal(err)
		}
	}
	p.lists(t, "without an entry", 0)
	p.reload(t, captureTo(captureVia, captureA))
	p.lists(t, "with the first entry", 1, captureA)
	p.reload(t, captureTo(captureOther, captureA))
	p.lists(t, "with another path", 1, captureA)
	p.leaves(t, "with another path")
	p.reload(t, captureTo(captureVia, captureA, captureB))
	p.lists(t, "with a second entry", 2, captureA, captureB)
	steers(false)
	p.lists(t, "with steering stopped", 3)
	p.leaves(t, "with steering stopped", captureA, captureB)
	p.reload(t, captureTo(captureVia, captureB))
	p.lists(t, "with an entry gone while steering is stopped", 3)
	steers(true)
	p.lists(t, "with steering running again", 4, captureB)
	p.reload(t, func(next *config.Config) {
		captureTo(captureVia, captureB)(next)
		next.Cap.Segment.Steer[0].Capture = false
	})
	p.lists(t, "with the capture gone alone", 5)
	p.leaves(t, "with the capture gone alone", captureA, captureB)
	if woken != 5 {
		t.Errorf("the reconciler was woken %d times for 5 changes", woken)
	}
}

// An entry that is taken out goes on steering until a report shows its rules out and the tun is drained behind that. A second one that goes
// meanwhile waits for a drain of its own.
func TestLeavingEntryWaitsForItsRulesAndTheDrain(t *testing.T) {
	p := aheadOf(t)
	drains := slowDrains(p.publishCase)
	p.reload(t, captureTo(captureVia, captureA, captureB))
	p.passes(1, aheadOff)
	p.reload(t, captureTo(captureVia, captureB))
	p.lists(t, "with the first entry gone", 2, captureB)
	p.leaves(t, "ahead of a report", captureA)
	for name, act := range map[string]func(*kernel.ExitReport){
		"a pass that read the list before": func(r *kernel.ExitReport) { aheadOff(r); r.Captured = 1 },
		"a pass that left a rule of it":    func(r *kernel.ExitReport) { aheadOff(r); r.Captured = 0 },
		"a pass from before a stop":        func(r *kernel.ExitReport) { aheadOff(r); r.Outdated = true },
		"a stop that left something":       func(r *kernel.ExitReport) { stopped(r); r.OtherError = "a rule stays" },
	} {
		p.passes(2, act)
		p.leaves(t, "behind "+name, captureA)
		if len(drains) != 0 {
			t.Fatalf("the tun was drained behind %s", name)
		}
	}
	p.passes(2, aheadOff)
	first := drainAsked(t, drains)
	p.reload(t, captureTo(captureVia))
	p.lists(t, "with both gone", 3)
	p.passes(3, aheadOff)
	p.leaves(t, "during the first drain", captureA, captureB)
	if len(drains) != 0 {
		t.Fatal("a second drain began during the first")
	}
	close(first)
	p.publish()
	p.leaves(t, "behind the first drain", captureB)
	close(drainAsked(t, drains))
	p.publish()
	p.leaves(t, "behind the second drain")
	if p.c.Mesh.Leaving() != nil {
		t.Error("the tun still holds a table of entries that leave")
	}
}

// An entry that loses its capture, and behind that goes whole, stays with the tun in its captured form until its one drain is over
func TestEntryLeavesInItsCapturedForm(t *testing.T) {
	p := aheadOf(t)
	drains := slowDrains(p.publishCase)
	captured := func(when string, want bool) {
		t.Helper()
		if policies := p.c.Mesh.Leaving().Policies(); len(policies) != 1 || policies[0].Capture != want {
			t.Errorf("%s the tun keeps %+v, want the one entry with capture", when, policies)
		}
	}
	p.reload(t, captureTo(captureVia, captureA))
	p.passes(1, aheadOff)
	p.reload(t, func(next *config.Config) {
		captureTo(captureVia, captureA)(next)
		next.Cap.Segment.Steer[0].Capture = false
	})
	p.lists(t, "with the capture gone", 2)
	captured("with the capture gone", true)
	rows := p.c.DebugSegments().Steering.Policies
	if len(rows) != 2 || rows[0].Capture != nil || rows[1].Capture == nil || rows[1].Capture.State != control.CaptureLeaving || rows[0].To != rows[1].To {
		t.Errorf("the segments view shows %+v, want the entry without capture and behind it the one that leaves", rows)
	}
	p.reload(t, captureTo(captureVia))
	p.lists(t, "with the entry gone", 2)
	p.leaves(t, "with the entry gone", captureA)
	captured("with the entry gone", true)
	p.passes(2, aheadOff)
	close(drainAsked(t, drains))
	p.publish()
	p.leaves(t, "behind the drain")
	if len(drains) != 0 {
		t.Error("the one entry had the tun drained twice")
	}
}

// A stopped reconciler that took out all it had written holds no rule of an entry, whatever list it read last
func TestLeavingEntryIsDrainedBehindAStoppedReconciler(t *testing.T) {
	p := aheadOf(t)
	drains := slowDrains(p.publishCase)
	p.reload(t, captureTo(captureVia, captureA))
	p.passes(1, aheadOff)
	p.settle(p.stamp(), stopped)
	p.reload(t, captureTo(captureVia))
	close(drainAsked(t, drains))
	p.publish()
	p.leaves(t, "behind the drain")
}

// The exit and the entries wait for one drain. A request that ends the exit's wait leaves it to the entries, and an exit that needs one has it
// begin behind its own report.
func TestExitAndEntriesShareTheDrain(t *testing.T) {
	begun := func(t *testing.T) (*aheadCase, <-chan chan struct{}, chan struct{}) {
		p := nearSettled(t)
		drains := slowDrains(p.publishCase)
		p.reload(t, captureTo(captureVia, captureA))
		p.passes(1, nil)
		p.reload(t, captureTo(captureVia))
		p.passes(2, nil)
		return p, drains, drainAsked(t, drains)
	}
	runs := func(t *testing.T, p *aheadCase, when string) {
		t.Helper()
		p.c.reloadMu.Lock()
		defer p.c.reloadMu.Unlock()
		if p.c.drain == nil {
			t.Fatalf("%s the drain of the entries is given up", when)
		}
	}
	t.Run("an exit that moves", func(t *testing.T) {
		p, drains, first := begun(t)
		p.reload(t, publishFar)
		runs(t, p, "with another exit asked for")
		p.passes(2, nil)
		p.want(t, "during the drain of the entries", publishWant{sids: 2, mtu: 1320})
		p.leaves(t, "with the exit moved", captureA)
		runs(t, p, "with the exit moved")
		close(first)
		p.publish()
		p.leaves(t, "behind the drain")
		if len(drains) != 0 {
			t.Error("a move to another path had the tun drained")
		}
	})
	t.Run("an exit that ends", func(t *testing.T) {
		p, drains, first := begun(t)
		p.reload(t, func(next *config.Config) { next.Cap.Exit = nil })
		runs(t, p, "with no exit asked for")
		if len(drains) != 0 {
			t.Fatal("the tun was drained ahead of the report that settles the request")
		}
		p.passes(2, aheadOff)
		second := drainAsked(t, drains)
		close(first)
		p.publish()
		p.leaves(t, "behind the drain from before the report", captureA)
		if leavesToMesh(p.c.Mesh.Steering()) {
			t.Error("the tun follows the mesh ahead of the exit's own drain")
		}
		close(second)
		p.publish()
		p.leaves(t, "behind the exit's drain")
		p.want(t, "behind the exit's drain", aheadFollows)
	})
	t.Run("an exit that ends and comes back", func(t *testing.T) {
		p, drains, _ := begun(t)
		p.reload(t, func(next *config.Config) { next.Cap.Exit = nil })
		p.passes(2, aheadOff)
		second := drainAsked(t, drains)
		p.reload(t, publishNear)
		runs(t, p, "with the exit asked for again")
		p.passes(2, nil)
		p.want(t, "with the exit back", publishWant{sids: 1, mtu: 1336})
		p.leaves(t, "with the exit back", captureA)
		close(second)
		p.publish()
		p.leaves(t, "behind the drain the exit had begun")
	})
	t.Run("another entry goes behind the exit's drain", func(t *testing.T) {
		p := nearSettled(t)
		drains := slowDrains(p.publishCase)
		p.reload(t, captureTo(captureVia, captureA))
		p.passes(1, nil)
		p.reload(t, func(next *config.Config) { next.Cap.Exit = nil })
		p.passes(1, aheadOff)
		exits := drainAsked(t, drains)
		p.reload(t, captureTo(captureVia))
		p.passes(2, aheadOff)
		p.leaves(t, "during a drain that began ahead of its rules' end", captureA)
		for len(drains) != 0 {
			// the reload is a request of its own, whose report began the exit's drain again
			exits = <-drains
		}
		close(exits)
		p.publish()
		p.publish()
		if len(drains) != 0 {
			close(<-drains)
			p.publish()
		}
		p.leaves(t, "behind the drains")
		p.want(t, "behind the drains", aheadFollows)
	})
}

// A reload the device refuses leaves the list as it was and nothing leaving, and so does one refused behind the device's move
func TestRefusedReloadKeepsTheCapturedEntries(t *testing.T) {
	p := aheadOf(t)
	p.reload(t, captureTo(captureVia, captureA))
	p.passes(1, aheadOff)
	was := p.c.Mesh.Steering()
	refused, moves := errors.New("the device keeps its mtu"), p.dev.set
	p.dev.set = func(int) error {
		if p.c.Mesh.Leaving() == nil {
			t.Error("the device moves ahead of the entry's mark as leaving")
		}
		return refused
	}
	if err := p.fails(t, captureTo(captureVia)); !errors.Is(err, refused) {
		t.Fatalf("the reload was refused with %v, want %v", err, refused)
	}
	p.lists(t, "behind the refusal", 1, captureA)
	p.leaves(t, "behind the refusal")
	p.dev.set = moves

	run := &reloadRun{tun: tunPlan{from: 1336, to: 1400, final: 1400, tables: true}}
	p.c.reloadMu.Lock()
	refusal, restoreErr := p.c.moveDevice(run)
	p.c.reloadMu.Unlock()
	if refusal != nil || restoreErr != nil {
		t.Fatalf("the device refused its move with %v and %v", refusal, restoreErr)
	}
	p.leaves(t, "with the device moved", captureA)
	p.c.reloadMu.Lock()
	err := p.c.restoreDevice(run)
	p.c.reloadMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	p.leaves(t, "with the device moved back")
	p.lists(t, "with the device moved back", 1, captureA)
	if p.c.Mesh.Steering() != was {
		t.Error("the tun does not steer by the table before")
	}
}

// The loop ends an entry's drain by itself, sleeps while that lasts and behind it, and logs what holds it up once
func TestLoopFollowsTheDrainOfAnEntry(t *testing.T) {
	written := capturedLog(t)
	p := aheadOf(t)
	drains := slowDrains(p.publishCase)
	p.reload(t, captureTo(captureVia, captureA))
	p.passes(1, aheadOff)
	var reads atomic.Int64
	adapter := p.c.reconcilerNow()
	reports := adapter.Reports
	adapter.Reports = func() (kernel.ExitReport, uint64, <-chan struct{}, <-chan struct{}) { reads.Add(1); return reports() }
	p.c.SetReconciler(adapter)
	p.follow(t)
	// quiet waits until the loop has read and decided on act. A loop that does not sleep behind it takes far more than three turns
	quiet := func(when string, act func()) {
		t.Helper()
		before := reads.Load()
		act()
		waitFor(t, 5*time.Second, "a turn "+when, func() bool { return reads.Load() > before })
		p.c.reloadMu.Lock()
		before = reads.Load()
		p.c.reloadMu.Unlock()
		time.Sleep(publishQuiet)
		if turns := reads.Load() - before; turns > 3 {
			t.Errorf("%s the loop took %d turns with nothing to do", when, turns)
		}
	}
	var over chan struct{}
	quiet("during the drain", func() {
		p.reload(t, captureTo(captureVia))
		p.decided(t, p.settle(p.stamp(), func(r *kernel.ExitReport) { aheadOff(r); r.Captured = 2 }))
		over = drainAsked(t, drains)
	})
	late := func() {
		p.c.reloadMu.Lock()
		defer p.c.reloadMu.Unlock()
		p.c.drain.late = time.Now()
		p.c.reread()
	}
	quiet("past the drain's patience", late)
	quiet("past it again", late)
	if lines := written.count("the tun still steers by a captured entry that is taken out"); lines != 1 {
		t.Errorf("the log tells %d times of one reason", lines)
	}
	quiet("behind the drain", func() {
		close(over)
		waitFor(t, 5*time.Second, "the entry to go", func() bool { return p.c.Mesh.Leaving() == nil })
	})
}

// Behind the begin of a stop nothing drains the tun for an entry any more
func TestStopEndsTheDrainOfAnEntry(t *testing.T) {
	p := aheadOf(t)
	drains := slowDrains(p.publishCase)
	p.reload(t, captureTo(captureVia, captureA))
	p.passes(1, aheadOff)
	p.reload(t, captureTo(captureVia))
	p.passes(2, aheadOff)
	close(drainAsked(t, drains))
	p.c.BeginStop()
	p.publish()
	p.c.reloadMu.Lock()
	defer p.c.reloadMu.Unlock()
	if over, late := p.c.drain.signals(); over != nil || late != nil {
		t.Error("a drain goes on behind the begin of the stop")
	}
}

// An entry's state is that of the last pass first, then of the host's own routes, and of its path only where the kernel leads into the tun
func TestStatusTellsTheStateOfACapturedEntry(t *testing.T) {
	p := aheadOf(t)
	drains := slowDrains(p.publishCase)
	p.reload(t, captureTo(captureVia, captureA, captureB))
	p.passes(1, aheadOff)
	a, b := netip.MustParsePrefix(captureA), netip.MustParsePrefix(captureB)
	var states []kernel.CapturedState
	main := make([]kernel.MainRoutes, 2)
	var unread error
	adapter := p.c.reconcilerNow()
	adapter.Captured = func() []kernel.CapturedState { return states }
	adapter.MainRoutes = func(to []netip.Prefix) ([]kernel.MainRoutes, error) {
		if !slices.Equal(to, []netip.Prefix{a, b}) {
			t.Errorf("the status asks for main's routes to %v", to)
		}
		return main, unread
	}
	p.c.SetReconciler(adapter)
	tells := func(when string, want ...control.Capture) {
		t.Helper()
		policies := p.c.DebugSegments().Steering.Policies
		var got []control.Capture
		for _, policy := range policies {
			if policy.Capture != nil {
				got = append(got, *policy.Capture)
			}
		}
		if !slices.Equal(got, want) || policies[0].To != a || policies[1].To != b {
			t.Errorf("%s the segments view tells %+v, want %+v", when, got, want)
		}
		if summary := p.c.Status().Capture; !reflect.DeepEqual(summary, control.SummarizeCapture(policies)) {
			t.Errorf("%s the status sums up %+v beside %+v", when, summary, got)
		}
	}
	unjudged := control.Capture{State: control.CaptureUnknown, Reason: "the reconciler is stopped or its last pass did not judge it"}
	tells("ahead of a pass", unjudged, unjudged)
	states = []kernel.CapturedState{{CapturedEntry: kernel.CapturedEntry{To: a}, Fault: "no address"}, {CapturedEntry: kernel.CapturedEntry{To: b}}}
	down := control.Capture{State: control.CaptureRefused, Reason: captureVia + ", no route"}
	tells("with a fault and a path that is down", control.Capture{State: control.CaptureOff, Reason: "no address"}, down)
	states[0].Fault = ""
	p.c.Mesh.Routes.Set(netip.Prefix{}, netip.PrefixFrom(schema.MustAddr(captureVia).Addr, 64).Masked(), &netstack.Peer{ID: "example/peer"})
	covered := control.Capture{State: control.CaptureRefused, Reason: captureVia + ", no route of its own"}
	tells("with a route that only covers the segment", covered, covered)
	p.c.Mesh.Routes.Set(netip.Prefix{}, netip.PrefixFrom(schema.MustAddr(captureVia).Addr, 128), &netstack.Peer{ID: "example/peer"})
	main[0].Inside = 3
	up := control.Capture{State: control.CaptureOn}
	tells("with the path up", control.Capture{State: control.CaptureOn, Longer: 3}, up)
	main[0] = kernel.MainRoutes{Over: netip.MustParsePrefix("198.0.0.0/8")}
	tells("with a shorter route of the host", control.Capture{State: control.CaptureOff, Reason: "the host's own route 198.0.0.0/8 holds all of it"}, up)
	main, unread = nil, errors.New("no dump")
	unknown := control.Capture{State: control.CaptureUnknown, Reason: "no dump"}
	tells("with main unread", unknown, unknown)
	if _, err := p.c.SetSubsystem(t.Context(), control.SubsystemSteering, false); err != nil {
		t.Fatal(err)
	}
	leaving := control.Capture{State: control.CaptureLeaving}
	tells("with steering stopped", leaving, leaving)
	p.passes(2, aheadOff)
	close(drainAsked(t, drains))
	p.publish()
	ended := control.Capture{State: control.CaptureStopped}
	tells("behind the drain", ended, ended)
}

// The tun asks for a route to an entry's first segment alone, so one that a later segment lacks refuses nothing here
func TestStatusAsksForTheFirstSegmentAlone(t *testing.T) {
	p := aheadOf(t)
	p.reload(t, func(next *config.Config) {
		captureTo(captureVia, captureA)(next)
		next.Cap.Segment.Steer[0].Via = []schema.Addr{schema.MustAddr(captureVia), schema.MustAddr(captureOther)}
	})
	adapter := p.c.reconcilerNow()
	adapter.Captured = func() []kernel.CapturedState {
		return []kernel.CapturedState{{CapturedEntry: kernel.CapturedEntry{To: netip.MustParsePrefix(captureA)}}}
	}
	p.c.SetReconciler(adapter)
	p.c.Mesh.Routes.Set(netip.Prefix{}, netip.PrefixFrom(schema.MustAddr(captureVia).Addr, 128), &netstack.Peer{ID: "example/peer"})
	if got, want := p.c.Status().Capture, (&control.CaptureSummary{Captured: 1}); !reflect.DeepEqual(got, want) {
		t.Errorf("the status sums up %+v, want %+v", got, want)
	}
}
