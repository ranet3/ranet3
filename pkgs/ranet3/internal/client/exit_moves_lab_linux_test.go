// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package client

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

// exitState is a way for the host's traffic to leave, by the file and the saved choice that ask for it
type exitState struct {
	name string
	// block is cap.exit, nil for a file without it
	block *exitchoice.File
	saved *exitchoice.Choice
	// unbound and bound are the uplinks that carry what an unbound socket sends and what one bound to the overlay address sends,
	// empty where nothing leaves
	unbound, bound string
	// needs says that the state leads through the tun by a default of each family in the mesh's table, whose key another program can hold
	needs bool
	// bare is the uplink of what the overlay address sends while the mesh's table holds no default of the family
	bare string
}

func (s exitState) carries(kind exitKind) string {
	switch {
	case kind.bound:
		return s.bound
	case !kind.uplink:
		return s.unbound
	case s.asksSwitch():
		return ""
	}
	// the mesh takes nothing from an address of the uplink's
	return leafUplink
}

// asksSwitch says that the kill switch stands in s, which it does for no node with no exit chosen, whatever its fallback
func (s exitState) asksSwitch() bool {
	return s.block != nil && !s.mesh() && (s.block.Fallback == nil || *s.block.Fallback != "uplink")
}

// mesh says that s asks for no exit, so what the overlay address sends leaves by the mesh's own default
func (s exitState) mesh() bool { return !s.needs && s.bound == "b" }

// chosenByMesh says that what kind sends leaves by the exit the mesh prefers at that time, as it does for auto too
func (s exitState) chosenByMesh(kind exitKind) bool {
	return s.name == "auto" && !kind.uplink || s.mesh() && kind.bound
}

// leavesFor says that a settled s carries on until to is settled, which the kernel routes to the uplink past the tun
func (s exitState) leavesFor(to exitState) bool { return s.needs && to.unbound == leafUplink }

// keepsFor says that a settled s has the tun do what it did until to is settled, as it carries on or as both follow the mesh
func (s exitState) keepsFor(to exitState) bool { return s.leavesFor(to) || s.mesh() && to.mesh() }

// leafUplink is where traffic of the leaf's host leaves past its tun
const leafUplink = "the leaf"

// leavesBy lists the uplinks kind may leave by while the kernel holds the table of any state of kernel and the tun lets out any state of tun
func leavesBy(kind exitKind, kernel, tun []exitState) (allowed []string) {
	for _, state := range kernel {
		if state.carries(kind) == leafUplink {
			allowed = append(allowed, leafUplink)
		}
	}
	for _, state := range tun {
		if by := state.carries(kind); by != "" && by != leafUplink {
			allowed = append(allowed, by)
		}
	}
	slices.Sort(allowed)
	return slices.Compact(allowed)
}

// exitStates are the states of a node's exit. The mesh's own choice is b, so the list ends at a, and nothing that asks for neither
// the mesh's choice nor b may leave by b
func exitStates() []exitState {
	block := func(selected, fallback *string) *exitchoice.File {
		return &exitchoice.File{Default: selected, Fallback: fallback, Paths: map[string][]schema.Addr{
			"a": {schema.AddrFrom(pathSIDA)}, "b": {schema.AddrFrom(pathSIDB)},
		}}
	}
	list := &exitchoice.Choice{Kind: "list", SIDs: []netip.Addr{pathSIDW, pathSIDA}}
	gone := &exitchoice.Choice{Kind: "path", Name: "gone"}
	return []exitState{
		// a node without cap.exit and one with no exit chosen keep the learned defaults for what the overlay address sends
		{name: "off", unbound: "the leaf", bound: "b", bare: "the leaf"},
		{name: "none", block: block(nil, nil), unbound: "the leaf", bound: "b", bare: "the leaf"},
		{name: "auto", block: block(new("auto"), nil), unbound: "b", bound: "b", needs: true},
		{name: "a", block: block(new("a"), nil), unbound: "a", bound: "a", needs: true},
		{name: "b", block: block(new("b"), nil), unbound: "b", bound: "b", needs: true},
		{name: "list", block: block(new("b"), nil), saved: list, unbound: "a", bound: "a", needs: true},
		{name: "held", block: block(new("b"), nil), saved: gone},
		{name: "held under uplink", block: block(new("b"), new("uplink")), saved: gone, unbound: "the leaf", bound: "the leaf"},
	}
}

var exitKinds = []exitKind{{family: 4}, {family: 4, bound: true}, {family: 6}, {family: 6, bound: true}}

func sendTagged(e *exitTraffic, stop *atomic.Bool) error { return sendKinds(exitKinds, e, stop) }

// sendKinds sends one datagram of each of kinds to the internet each millisecond until stop, from a new socket each,
// so each send takes its route and its source anew
func sendKinds(kinds []exitKind, e *exitTraffic, stop *atomic.Bool) error {
	domain := map[int]int{4: unix.AF_INET, 6: unix.AF_INET6}
	send := func(kind exitKind) error {
		fd, err := unix.Socket(domain[kind.family], unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		if kind.bound || kind.uplink {
			from := rulesHost[kind.family].own
			if kind.uplink {
				from = pathUplinks[pathLeaf][0][(kind.family-4)/2]
			}
			switch err := unix.Bind(fd, rulesSockaddr(from.Addr(), 0)); {
			case errors.Is(err, unix.EADDRNOTAVAIL):
				// a reconciler that has not run yet has assigned none
				e.count(err)
				return nil
			case err != nil:
				return err
			}
		}
		e.count(unix.Sendto(fd, kind.payload(e.start), 0, rulesSockaddr(pathInternet[kind.family], rulesDiscard)))
		return nil
	}
	for !stop.Load() {
		e.began.Store(int64(time.Since(e.start)))
		for _, kind := range kinds {
			if err := send(kind); err != nil {
				return fmt.Errorf("%s: %w", kind, err)
			}
		}
		e.bursts.Add(1)
		time.Sleep(time.Millisecond)
	}
	return nil
}

// sent is the time as it is called, and returns once the sender has ended the burst it was at and sent another
func (e *exitTraffic) sent(t *testing.T) time.Duration {
	t.Helper()
	at, from := time.Since(e.start), e.bursts.Load()
	for deadline := time.Now().Add(convergeBudget); e.bursts.Load() < from+2; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for the sender to go on, which has stalled")
		}
	}
	return at
}

// drained is sent, and returns once the leaf's tun is through with all of that as well. A drain takes the place of the one under way,
// so it lets one of the client's own end first, and asks again behind one that the client began since
func (e *exitTraffic) drained(t *testing.T) time.Duration {
	t.Helper()
	at, leaf := e.sent(t), e.leaf
	var over <-chan struct{}
	fault := func() error { return nil }
	asked := 0
	for deadline := time.Now().Add(convergeBudget); ; time.Sleep(time.Millisecond) {
		select {
		case <-over:
			return at
		default:
		}
		leaf.reloadMu.Lock()
		own := leaf.drain != nil
		if !own && (over == nil || asked != e.drains) {
			asked = e.drains
			over, fault = leaf.Mesh.Drain()
		}
		leaf.reloadMu.Unlock()
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for the tun to be through with what was sent, with the client's own drain under way %t: %v", own, fault())
		}
	}
}

// exitMove is one change of the leaf's exit under the sender, its times counted from the sender's start
type exitMove struct {
	from, to exitState
	// held says that another program's route holds the key of the default of IPv6 from before the change until released
	held bool
	// waits says that the tun waited for that key
	waits bool
	// unsettled says that a pass had failed since the exit before went in, so the tun does not carry on with it
	unsettled bool
	// since is the end of the move before, 0 where none is judged. What was sent from then on can still be in the tun as the change is asked for
	since,
	// turned is when the request had returned, with the tun on what it does until the change is settled
	asked, turned, released,
	// published is when the tun followed the change and a pass had verified it, and over when the next one was made ready
	published, over time.Duration
}

func (m exitMove) String() string {
	switch {
	case m.held:
		return m.from.name + " to " + m.to.name + " beside another program's default"
	case m.unsettled:
		return m.from.name + " to " + m.to.name + " behind a failed pass"
	}
	return m.from.name + " to " + m.to.name
}

// check holds that no datagram left by the exit before the change once it was asked for, unless that is left for the uplink, none by the
// new exit while the tun waited for it, and none past the tun where neither state leaves by the uplink. After the publication only the new
// state's uplink carried, and it carried each kind of socket. One sent right before the change left by the exit before, or by the new one
// once that was asked for
func (m exitMove) check(t *testing.T, seen []exitSeen) {
	t.Helper()
	wrong, after := map[string]int{}, map[exitKind]int{}
	for _, s := range seen {
		if s.sent < cmp.Or(m.since, m.asked) || s.sent >= m.over {
			continue
		}
		when, kernel, tun := "after it was in", []exitState{m.to}, []exitState{m.to}
		if s.sent >= m.published {
			after[s.exitKind]++
		} else if s.sent < m.asked {
			when, kernel, tun = "right before it", []exitState{m.from}, []exitState{m.from}
			if s.captured >= m.asked {
				tun = append(tun, m.to)
			}
		} else {
			when, kernel = "while it went in", append(kernel, m.from)
			if m.waits && s.sent < m.released {
				when, tun = "while it waited", nil
			}
			if s.sent < m.turned || !m.unsettled && m.from.leavesFor(m.to) {
				tun = append(tun, m.from)
			}
		}
		allowed := leavesBy(s.exitKind, kernel, tun)
		if (m.held || m.unsettled) && s.bound && s.sent < m.published {
			// the other route's end leaves the family without a default until the next pass
			if s.captured >= m.asked {
				allowed = append(allowed, m.to.bare)
			}
			if s.sent < m.asked {
				// that route is there right before the change
				allowed = append(allowed, m.from.bare)
			}
		}
		if !slices.Contains(allowed, s.place) {
			wrong[fmt.Sprintf("%s %s by %s, want %q", s.exitKind, when, s.place, allowed)]++
		}
	}
	for _, line := range slices.Sorted(maps.Keys(wrong)) {
		t.Errorf("%s: %d datagrams left %s", m, wrong[line], line)
	}
	for _, kind := range exitKinds {
		if m.to.carries(kind) != "" && after[kind] == 0 {
			t.Errorf("%s: no datagram of %s left once it was in, so this proves nothing of it", m, kind)
		}
	}
}

// arrive waits until each kind of socket that state carries has a datagram out that was sent after from, and a while for the rest
func (e *exitTraffic) arrive(t *testing.T, state exitState, from time.Duration) {
	t.Helper()
	waitFor(t, convergeBudget, "what "+state.name+" carries to leave", func() bool {
		seen := e.all()
		return !slices.ContainsFunc(exitKinds, func(kind exitKind) bool {
			return state.carries(kind) != "" && !slices.ContainsFunc(seen, func(s exitSeen) bool {
				return s.exitKind == kind && s.sent >= from && s.place == state.carries(kind)
			})
		})
	})
	time.Sleep(50 * time.Millisecond)
}

// foreign writes or deletes another program's route at the key of the mesh's default of IPv6, which refuses what meets it
func (lab *pathLab) foreign(t *testing.T, verb string) {
	t.Helper()
	args := []string{"-6", "route", verb, "unreachable", "default", "metric", "1024", "table", "200", "proto", "static"}
	if err := lab.nodes[pathLeaf].ns.Do(func() error {
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			return fmt.Errorf("ip %s: %w: %s", strings.Join(args, " "), err, out)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// throughEachMove has ask take the leaf from state to state until each move that reaches allows is made, from states[0] on, once with nothing
// in the way and once with another program's route at the key of the default of IPv6, while the leaf's host sends
// ask also takes it to states[0] from wherever it is, and waits says that the change cannot go in before that route is gone
// each datagram may leave as exitMove.check says, or not at all, and never by the exit that is the mesh's own choice where neither state asks for it
func (lab *pathLab) throughEachMove(t *testing.T, states []exitState, reaches func(from, to exitState) bool, ask func(to exitState, waits bool)) {
	t.Helper()
	c := lab.nodes[pathLeaf].client
	lab.awaitDefault(t)
	traffic := lab.traffic(t, sendTagged)
	now := func() time.Duration { return time.Since(traffic.start) }
	var moves []exitMove
	end := now()
	move := func(from, to exitState, held bool) {
		t.Helper()
		m := exitMove{from: from, to: to, held: held, waits: held && to.needs, since: end}
		if held {
			lab.foreign(t, "replace")
			lab.wake()
		}
		m.asked = traffic.drained(t)
		ask(to, m.waits)
		m.turned = now()
		if held {
			if m.waits {
				waitFor(t, convergeBudget, m.String()+" to wait", func() bool { return c.exitWaits.Load() != nil })
				time.Sleep(100 * time.Millisecond)
				if lab.published() {
					t.Errorf("%s was published while the other route held the key", m)
				}
			} else {
				waitFor(t, convergeBudget, m.String()+" to be published beside the other route", lab.published)
			}
			m.released = traffic.drained(t)
			lab.foreign(t, "del")
			lab.wake()
		}
		waitFor(t, convergeBudget, m.String()+" to be published", lab.published)
		if held {
			traffic.arrive(t, to, now())
		}
		m.published = now()
		traffic.arrive(t, to, m.published)
		// the next change finds nothing in the tun that was sent before
		end = traffic.drained(t)
		m.over = end
		moves = append(moves, m)
	}

	move(exitState{name: "the lab's start", unbound: "a", bound: "a", needs: true}, states[0], false)
	for _, held := range []bool{false, true} {
		left := make([][]bool, len(states))
		for from := range states {
			for to := range states {
				left[from] = append(left[from], from != to && reaches(states[from], states[to]))
			}
		}
		from := 0
		for slices.ContainsFunc(left, func(out []bool) bool { return slices.Contains(out, true) }) {
			to := slices.Index(left[from], true)
			for i := 0; to < 0; i++ {
				// a move already made leads to a state with one left
				if i != from && reaches(states[from], states[i]) && slices.Contains(left[i], true) {
					to = i
				}
			}
			move(states[from], states[to], held)
			left[from][to] = false
			from = to
		}
		if from != 0 {
			move(states[from], states[0], false)
		}
	}
	traffic.finish()
	seen := traffic.all()
	t.Logf("%d moves, the kernel took %d sends and refused %d, and %d reached an uplink", len(moves), traffic.taken.Load(), traffic.refused.Load(), len(seen))
	for _, m := range moves {
		m.check(t, seen)
	}
}

// lateReports is the leaf's reconciler's report as its client reads it. From hold on the client reads the one before, from show on the last one
// as show began, and none wakes it. From fail on each says that a route of the mesh, or a rule, did not go in, so that no change counts as
// applied, and a hold behind that lasts until tell. release ends each and has the client read again
type lateReports struct {
	read func() (kernel.ExitReport, uint64, <-chan struct{}, <-chan struct{})

	mu sync.Mutex
	// late is closed by release, nil while the client reads each report as it is
	late chan struct{}
	// failing is the step each report says to have failed, nil for none
	failing func(*kernel.ExitReport)
	// last is the change that was in force as hold, show or fail began
	last uint64
	// held is the report as hold or show began, nil while the client reads each as it comes
	held *kernel.ExitReport
	// sending is when the sender began the burst it is at. By change, heard is that time as the client first read of a pass on it, ruled as it
	// first read that the rules of the change are in and no other is, and emptied as it first read that a stop took all out
	sending               func() time.Duration
	heard, ruled, emptied map[uint64]time.Duration
}

// failsRoute puts a failed route into a report, failsRule a failed rule
func failsRoute(report *kernel.ExitReport) {
	report.RouteError = "add a route of the mesh: device or resource busy"
}

func failsRule(report *kernel.ExitReport) {
	report.RuleError = "add a rule of the mesh: device or resource busy"
}

func (l *lateReports) latest() (kernel.ExitReport, uint64, <-chan struct{}, <-chan struct{}) {
	l.mu.Lock()
	defer l.mu.Unlock()
	report, last, changed, finished := l.read()
	late := l.late
	if late == nil {
		l.hears(report)
		return report, last, changed, finished
	}
	if l.held != nil {
		return *l.held, l.last, late, finished
	}
	either := make(chan struct{})
	go func() {
		defer close(either)
		select {
		case <-changed:
		case <-late:
		}
	}()
	l.failing(&report)
	l.hears(report)
	return report, l.last, either, finished
}

// hears notes what the client reads in report, with l.mu held
func (l *lateReports) hears(report kernel.ExitReport) {
	if l.sending == nil || report.Outdated {
		return
	}
	note := func(times map[uint64]time.Duration) {
		if _, noted := times[report.Change]; !noted {
			times[report.Change] = l.sending()
		}
	}
	if report.Judged && !report.Stopped {
		note(l.heard)
	}
	if report.Ruled(report.Change) && report.Left == "" {
		note(l.ruled)
	}
	if report.Stopped && report.OtherError == "" {
		note(l.emptied)
	}
}

// note has the times of what the client reads from here on taken by sending
func (l *lateReports) note(sending func() time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sending, l.heard = sending, map[uint64]time.Duration{}
	l.ruled, l.emptied = map[uint64]time.Duration{}, map[uint64]time.Duration{}
}

func (l *lateReports) hasHeard(change uint64) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, heard := l.heard[change]
	return heard
}

// never is a time no datagram is sent behind
const never = time.Duration(math.MaxInt64)

// follows is from when the tun may send a default by the mesh's own choice for a request for state as change while its passes fail: once the
// client has read that a stop took all out or, for one without cap.exit alone, that its rules are in, whatever became of its routes
func (l *lateReports) follows(state exitState, change uint64) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	from := never
	if !state.mesh() {
		return from
	}
	if at, out := l.emptied[change]; out {
		from = min(from, at)
	}
	if at, in := l.ruled[change]; in && state.block == nil {
		from = min(from, at)
	}
	return from
}

func (l *lateReports) hold() {
	l.mu.Lock()
	defer l.mu.Unlock()
	report, last, _, _ := l.read()
	if l.failing != nil {
		l.failing(&report)
	} else {
		l.last, l.late = last, make(chan struct{})
	}
	l.held = &report
}

// tell ends a hold behind a fail and has the client read again
func (l *lateReports) tell() {
	l.mu.Lock()
	defer l.mu.Unlock()
	close(l.late)
	l.late, l.held = make(chan struct{}), nil
}

func (l *lateReports) show() {
	l.mu.Lock()
	defer l.mu.Unlock()
	report, last, _, _ := l.read()
	l.held, l.last = &report, last
}

func (l *lateReports) fail(step func(*kernel.ExitReport)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.read != nil {
		_, l.last, _, _ = l.read()
	}
	l.late, l.held, l.failing = make(chan struct{}), nil, step
}

func (l *lateReports) release() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.late != nil {
		close(l.late)
	}
	l.late, l.held, l.failing = nil, nil, nil
}

// exitChain is a second change of the leaf's exit asked for while the first is not known to be in, its times counted from the sender's start
type exitChain struct {
	// the leaf's host left as in was before between was asked for
	was, between, want exitState
	how                string
	// prior is the state in force from since until the first request, or until the down ahead of it. since is 0 where none is judged. What was
	// sent from then on can still be in the tun as the request comes
	prior exitState
	since time.Duration
	// first and turned are when each request had returned, with the tun on what it does until that is settled
	// shown is when the client could read the first one's report, where it is unread until then
	// second is when want was asked for, taken when a pass had run on its table, and released when nothing was in its way any more
	asked, first, shown, second, turned, taken, released, published, over time.Duration
	// follows is from when the tun may send a default by the mesh's own choice for between and for want (lateReports.follows)
	follows [2]time.Duration
}

func (c exitChain) String() string {
	return c.was.name + ", " + c.between.name + " " + c.how + ", then " + c.want.name
}

// check holds that a datagram left by an exit only where the tun could know it as settled: was until the first request, and behind that only
// while it is left for the uplink, between once its report can be read, and want once nothing was in its way
// two requests for no exit in a row ask for the same, so the second is no move, and was carries on through it unless a pass failed
// one of the two that asks for no exit has the tun send by the mesh's own default from follows on, between until want was asked for
// that default is b but while the mesh has none of b's, and what left by a or by b then left while the mesh had its own lead there, for auto as well
// an entry of that record is stamped behind the write of its route, by eventLag at most, so each passes from eventLag ahead of its own entry on. Behind
// the next entry nothing is added: that route was written by then, so what left by the one before was sent no later, however late it reached the uplink
// from auto to a or to the list, what left by a ahead of its turn passes while auto still sends and that record is at a, as auto leaves by a too
// past the tun it left only where the kernel stood on a table that says so, the first request's until a pass had run on the second's
// what the overlay address sent may do that until the end, by each state asked for before it left, as the family can have no default in the mesh's
// table meanwhile
func (c exitChain) check(t *testing.T, traffic *exitTraffic, seen []exitSeen) byRecord {
	t.Helper()
	wrong, own, passed := c.judge(traffic, seen)
	for _, line := range slices.Sorted(maps.Keys(own)) {
		t.Logf("%s: %d datagrams left %s", c, own[line], line)
	}
	for _, line := range slices.Sorted(maps.Keys(wrong)) {
		t.Errorf("%s: %d datagrams left %s", c, wrong[line], line)
	}
	return passed
}

// byRecord counts the datagrams sent while the tun could follow the mesh, and those of them that left by a as the mesh's recorded default alone allows
type byRecord struct {
	// followed is each of the first, by whatever uplink it left
	followed int
	// atSend were sent while that default led to a. onWay were sent ahead of that and met it on their way, which took longest at most. That time
	// hangs on the load of the host alone, so it is told and has no bound
	atSend, onWay int
	longest       time.Duration
}

// recordShare is the one in how many of followed that may do so at most, set ahead of the runs it judges
const recordShare = 10

func (r byRecord) alone() int { return r.atSend + r.onWay }

// exceeds says that so many did that the lab decides nothing of what follows the mesh, and is to run again
func (r byRecord) exceeds() bool { return r.alone()*recordShare > r.followed }

func (r byRecord) plus(more byRecord) byRecord {
	return byRecord{r.followed + more.followed, r.atSend + more.atSend, r.onWay + more.onWay, max(r.longest, more.longest)}
}

// judge counts by its line what check holds against c, and apart from that what left by a for one that follows the mesh, and what of that passes
func (c exitChain) judge(traffic *exitTraffic, seen []exitSeen) (wrong, own map[string]int, passed byRecord) {
	wrong, own = map[string]int{}, map[string]int{}
	for _, s := range seen {
		var kernel, tun []exitState
		when := ""
		switch {
		case s.sent < cmp.Or(c.since, c.asked) || s.sent >= c.over:
			continue
		case s.sent < c.asked:
			when, kernel, tun = "right before the first request", []exitState{c.prior, c.was}, []exitState{c.prior}
			// it can still be in the tun as each request is made, and leave as that says from then on
			if c.how == "unread" && s.captured >= c.asked {
				tun = append(tun, c.between)
			}
			if s.captured >= c.second {
				tun = append(tun, c.want)
			}
		case s.sent >= c.published:
			when, kernel, tun = "after it was in", []exitState{c.want}, []exitState{c.want}
		case s.sent < c.second:
			when, kernel = "behind the first request", []exitState{c.was, c.between}
		case s.sent < c.taken:
			when, kernel = "ahead of a pass on the second request", []exitState{c.between, c.want}
		default:
			when, kernel = "behind a pass on the second request", []exitState{c.want}
		}
		carries := s.sent < c.turned || c.how == "unread" && s.sent < c.published && c.between.mesh() && c.want.mesh()
		if s.sent >= c.asked && (s.sent < c.first || carries && c.was.leavesFor(c.between)) {
			tun = append(tun, c.was)
		}
		if c.how == "unread" && s.sent >= c.shown && s.sent < c.published && (s.sent < c.turned || c.between.keepsFor(c.want)) {
			tun = append(tun, c.between)
		}
		if s.sent >= c.follows[0] && s.sent < c.turned {
			tun = append(tun, c.between)
		}
		if s.sent >= min(c.released, c.follows[1]) {
			tun = append(tun, c.want)
		}
		chosen := traffic.chose(s.family, s.sent, s.captured)
		byMesh := func(state exitState) bool { return state.chosenByMesh(s.exitKind) }
		// the record alone says what the mesh's own choice allows
		allowed := leavesBy(s.exitKind, kernel, slices.DeleteFunc(slices.Clone(tun), byMesh))
		if slices.ContainsFunc(tun, byMesh) {
			passed.followed++
			if s.place == "a" && !slices.Contains(allowed, "a") {
				toA := func(d exitDefault) bool { return d.by == "a" }
				switch {
				case !slices.ContainsFunc(chosen, toA):
				case slices.ContainsFunc(traffic.chose(s.family, s.sent, s.sent), toA):
					passed.atSend++
				default:
					passed.onWay, passed.longest = passed.onWay+1, max(passed.longest, s.captured-s.sent)
				}
				own[fmt.Sprintf("%s by a %s, the mesh's own default being %v", s.exitKind, when, chosen)]++
			}
			for _, d := range chosen {
				if d.by != "" {
					allowed = append(allowed, d.by)
				}
			}
		}
		if s.bound && s.sent < c.published {
			asked := []exitState{c.prior, c.was}
			if s.captured >= c.asked {
				asked = append(asked, c.between)
			}
			if s.captured >= c.second {
				asked = append(asked, c.want)
			}
			for _, state := range asked {
				if state.bound == leafUplink || state.bare == leafUplink {
					allowed = append(allowed, leafUplink)
				}
			}
		}
		if !slices.Contains(allowed, s.place) {
			slices.Sort(allowed)
			wrong[fmt.Sprintf("%s by %s %s, want %q, the mesh's own default being %v", s.exitKind, s.place, when, slices.Compact(allowed), chosen)]++
		}
	}
	return wrong, own, passed
}

// What follows the mesh may leave by a only while the mesh's recorded default led there. Without a record, or with one that tells of a at another
// time, each such datagram is wrong, and so is one sent ahead of auto's turn, one that still leaves by a once the default is b's again, and one of
// a path chosen by name. This holds the judge, and no real tun that stays at a
func TestExitChainIsJudgedByTheRecordedDefault(t *testing.T) {
	states := map[string]exitState{}
	for _, state := range exitStates() {
		states[state.name] = state
	}
	// the mesh's own default of each family is b's but from a until b
	record := func(a, b time.Duration) (out []exitDefault) {
		for _, family := range []int{4, 6} {
			out = append(out, exitDefault{family, 0, "b"}, exitDefault{family, a, "a"}, exitDefault{family, b, "b"})
		}
		return out
	}
	const ms = time.Millisecond
	const turned, released, published = 2400 * ms, 2600 * ms, 2700 * ms
	// lag is eventLag by its number, so a higher one is red here
	const toA, toB, lag = 10 * time.Second, 12 * time.Second, 20 * ms
	const atSend, onWay = "as it was sent", "on its way"
	told := record(toA, toB)
	for _, c := range []struct {
		name           string
		defaults       []exitDefault
		want           string
		sent, captured time.Duration
		// passes names the moment whose default lets each pass, empty where each is wrong, and follows says that the tun could follow the mesh
		passes  string
		follows bool
	}{
		{"the record as it was", told, "auto", 11 * time.Second, 11*time.Second + ms, atSend, true},
		{"no record", nil, "auto", 11 * time.Second, 11*time.Second + ms, "", true},
		{"the record late by its own span", record(toB, toB+toB-toA), "auto", 11 * time.Second, 11*time.Second + ms, "", true},
		{"the record early by its own span", record(toA-(toB-toA), toA), "auto", 11 * time.Second, 11*time.Second + ms, "", true},
		{"auto still at a", told, "auto", 13 * time.Second, 13*time.Second + ms, "", true},
		{"captured 20 ms ahead of a's entry", told, "auto", toA - lag - ms, toA - lag, onWay, true},
		{"captured ahead of that", told, "auto", toA - lag - 2*ms, toA - lag - ms, "", true},
		{"sent as b's entry begins and captured long behind it", told, "auto", toB, toB + time.Second, atSend, true},
		{"sent behind that", told, "auto", toB + ms, toB + 2*ms, "", true},
		{"ahead of auto's turn", record(time.Second, toB), "auto", (turned + released) / 2, (turned+released)/2 + ms, "", false},
		{"a path by name", told, "b", 11 * time.Second, 11*time.Second + ms, "", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := exitChain{was: states["held"], between: states["off"], want: states[c.want], how: "unread", prior: states["held"],
				asked: 2000 * ms, first: 2100 * ms, shown: 2200 * ms, second: 2300 * ms, turned: turned, taken: 2550 * ms,
				released: released, published: published, over: 20 * time.Second, follows: [2]time.Duration{never, never}}
			var seen []exitSeen
			for _, kind := range exitKinds {
				seen = append(seen, exitSeen{exitKind: kind, sent: c.sent, captured: c.captured, place: "a"})
			}
			wrong, _, passed := m.judge(&exitTraffic{defaults: c.defaults}, seen)
			got := map[string]int{atSend: passed.atSend, onWay: passed.onWay, "": 0}
			for _, n := range wrong {
				got[""] += n
			}
			want := map[string]int{atSend: 0, onWay: 0, "": 0}
			want[c.passes] = len(seen)
			if c.follows != (passed.followed == len(seen)) || !c.follows && passed.followed != 0 {
				t.Errorf("%d of %d datagrams count as sent while the tun could follow the mesh, want each: %t", passed.followed, len(seen), c.follows)
			}
			if !maps.Equal(got, want) {
				t.Errorf("the datagrams by a count %v, want %v, those told as wrong under no name: %v", got, want, wrong)
			}
		})
	}
}

// What follows the mesh may leave by b as well only while the recorded default of its own family led there, and what the overlay address sends may
// leave by the uplink, or by a path chosen by name, for no request that had yet to be made as it left
func TestExitChainAllowsNothingAheadOfItsTime(t *testing.T) {
	states := map[string]exitState{}
	for _, state := range exitStates() {
		states[state.name] = state
	}
	const ms = time.Millisecond
	const asked, second = 2000 * ms, 2300 * ms
	const toA, toB, lag = 10 * time.Second, 12 * time.Second, 20 * ms
	var both []exitDefault
	for _, family := range []int{4, 6} {
		both = append(both, exitDefault{family, 0, "b"}, exitDefault{family, toA, "a"}, exitDefault{family, toB, "b"})
	}
	each := []int{4, 6}
	for _, c := range []struct {
		name               string
		was, between, want string
		defaults           []exitDefault
		sent, captured     time.Duration
		place              string
		// wrong lists the families whose datagrams are
		wrong []int
	}{
		{"b while the record is at b", "held", "off", "auto", both, toA - time.Second, toA - time.Second + ms, "b", nil},
		{"b while the record is at a", "held", "off", "auto", both, toA + time.Second, toA + time.Second + ms, "b", each},
		{"b sent as a's entry begins", "held", "off", "auto", both, toA, toA + ms, "b", nil},
		{"b captured 20 ms ahead of b's entry", "held", "off", "auto", both, toB - time.Second, toB - lag, "b", nil},
		{"b captured ahead of that", "held", "off", "auto", both, toB - time.Second, toB - lag - ms, "b", each},
		{"b without a record", "held", "off", "auto", nil, toA, toA + ms, "b", each},
		{"b while the record of IPv6 alone is at a", "held", "off", "auto", []exitDefault{{4, 0, "b"}, {6, 0, "b"}, {6, toA, "a"}}, toA + time.Second, toA + time.Second + ms, "b", []int{6}},
		{"b with no exit chosen while the record is at a", "a", "b", "none", both, toA + time.Second, toA + time.Second + ms, "b", each},
		{"a path by name ahead of a first request for it", "a", "b", "held", both, asked - 100*ms, asked - ms, "b", each},
		{"the path as that is made", "a", "b", "held", both, asked - 100*ms, asked, "b", nil},
		{"a path by name ahead of a second request for it", "a", "held", "b", both, asked - 100*ms, second - ms, "b", each},
		{"the path as that is made too", "a", "held", "b", both, asked - 100*ms, second, "b", nil},
		{"the uplink ahead of a first request for none", "a", "none", "b", both, asked - 100*ms, asked - ms, leafUplink, each},
		{"the uplink as that is made", "a", "none", "b", both, asked - 100*ms, asked, leafUplink, nil},
		{"the uplink ahead of a second request for none", "a", "b", "none", both, second - 50*ms, second - ms, leafUplink, each},
		{"the uplink as that is made", "a", "b", "none", both, second - 50*ms, second, leafUplink, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := exitChain{was: states[c.was], between: states[c.between], want: states[c.want], how: "unread", prior: states[c.was], since: ms,
				asked: asked, first: 2100 * ms, shown: 2200 * ms, second: second, turned: 2400 * ms, taken: 2550 * ms, released: 2600 * ms,
				published: 2700 * ms, over: 20 * time.Second, follows: [2]time.Duration{never, never}}
			var seen []exitSeen
			for _, family := range each {
				seen = append(seen, exitSeen{exitKind: exitKind{family: family, bound: true}, sent: c.sent, captured: c.captured, place: c.place})
			}
			lines, _, _ := m.judge(&exitTraffic{defaults: c.defaults}, seen)
			var wrong []int
			for _, family := range each {
				if slices.ContainsFunc(slices.Collect(maps.Keys(lines)), func(line string) bool { return strings.HasPrefix(line, fmt.Sprintf("IPv%d ", family)) }) {
					wrong = append(wrong, family)
				}
			}
			if !slices.Equal(wrong, c.wrong) {
				t.Errorf("told as wrong: %v, want the families %v", lines, c.wrong)
			}
		})
	}
}

// reachesByReload says whether a reload takes the leaf from one state to another. A node in mode off holds no saved choice
func reachesByReload(from, to exitState) bool {
	return from.name != to.name && (from.block != nil || to.saved == nil)
}

// passOn reloads the leaf to state and waits until a pass has run on its table, whatever it says
func (lab *pathLab) passOn(t *testing.T, state exitState) {
	t.Helper()
	lab.reloadTo(t, state)
	lab.passed(t, state)
}

// requested is the change of the leaf's last request
func (lab *pathLab) requested() uint64 {
	c := lab.nodes[pathLeaf].client
	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()
	return c.requested.table.ExitChange()
}

func (lab *pathLab) passed(t *testing.T, state exitState) {
	t.Helper()
	change := lab.requested()
	waitFor(t, convergeBudget, "a pass on the table of "+state.name, func() bool {
		report, _, _, _ := lab.routes.ExitReports()
		return report.Change == change && report.Judged && !report.Stopped
	})
}

// heard waits until the leaf's client has read of the failing pass on state, which it asked for last, and has done what it does by that
// opens says that the tun follows the mesh by then where state asks for no exit. What the overlay address sends then leaves by the mesh's own
// default, and otherwise the tun does not follow that
func (lab *pathLab) heard(t *testing.T, traffic *exitTraffic, m exitChain, state exitState, opens bool) {
	t.Helper()
	leaf, change := lab.nodes[pathLeaf].client, lab.requested()
	waitFor(t, convergeBudget, "the client to read of a pass on the table of "+state.name, func() bool { return lab.reports.hasHeard(change) })
	follows := func() bool { return leavesToMesh(leaf.Mesh.Steering()) }
	if state.mesh() && opens {
		waitFor(t, convergeBudget, "the tun to follow the mesh for "+state.name, follows)
		lab.awaitDefault(t)
		traffic.arrive(t, state, time.Since(traffic.start))
		return
	}
	// one that took the pass for enough has drained its tun behind this, and what is sent next finds that open
	traffic.drained(t)
	traffic.sent(t)
	if follows() {
		t.Errorf("%s: the tun follows the mesh by a failed pass on the table of %s", m, state.name)
	}
}

// moveOn asks for m.want while each pass fails, at a route alone or at a rule. The client reads of the pass on it once the sender has gone on
// behind that, and the tun takes no default until then, whatever it did for the request before, but for one that followed the mesh for that
// and is asked for the same
func (lab *pathLab) moveOn(t *testing.T, traffic *exitTraffic, m *exitChain, alone bool) {
	t.Helper()
	m.second = traffic.drained(t)
	mesh := lab.nodes[pathLeaf].client.Mesh
	kept := m.between.mesh() && m.want.mesh() && leavesToMesh(mesh.Steering())
	lab.reports.hold()
	lab.reloadTo(t, m.want)
	m.turned = time.Since(traffic.start)
	lab.passed(t, m.want)
	m.taken = time.Since(traffic.start)
	lab.awaitDefault(t)
	traffic.sent(t)
	if mesh.Steering().RefusesDefault() == kept {
		t.Errorf("%s: ahead of the report on the second request the tun refuses a default: %t, want %t", m, kept, !kept)
	}
	lab.reports.tell()
	lab.heard(t, traffic, *m, m.want, kept || alone && m.want.block == nil)
	m.released = traffic.drained(t)
	m.follows[1] = lab.reports.follows(m.want, lab.requested())
	if kept {
		m.follows[1] = min(m.follows[1], m.follows[0])
	}
}

func checkChains(t *testing.T, traffic *exitTraffic, chains []exitChain) {
	t.Helper()
	traffic.finish()
	seen := traffic.all()
	t.Logf("%d chains, the kernel took %d sends and refused %d, and %d reached an uplink", len(chains), traffic.taken.Load(), traffic.refused.Load(), len(seen))
	var passed byRecord
	for _, m := range chains {
		passed = passed.plus(m.check(t, traffic, seen))
	}
	if passed.followed == 0 {
		t.Logf("none of %d datagrams was sent while the tun could follow the mesh, so this is no proof for auto", len(seen))
		return
	}
	of := func(all int) float64 { return 100 * float64(passed.alone()) / float64(all) }
	t.Logf("%d datagrams left by a as the mesh's recorded default alone allows, %.2f%% of the %d sent while the tun could follow the mesh and %.2f%% of all %d: "+
		"%d were sent while it led there, and %d met that on their way, which took %v at most. It led to a for %v of IPv4 and %v of IPv6",
		passed.alone(), of(passed.followed), passed.followed, of(len(seen)), len(seen), passed.atSend, passed.onWay, passed.longest, traffic.atA(4), traffic.atA(6))
	if passed.exceeds() {
		t.Errorf("NOT DECIDED, run it again: more than one in %d datagrams sent while the tun could follow the mesh left by a as its recorded default alone allows", recordShare)
	}
}

// The bound is one in 10 of what follows the mesh, whatever else left, and one datagram more is above it
func TestRecordedDefaultLetsNoMoreThanAShareLeave(t *testing.T) {
	for _, c := range []struct {
		passed byRecord
		want   bool
	}{
		{byRecord{}, false},
		{byRecord{followed: 100}, false},
		{byRecord{followed: 100, atSend: 6, onWay: 4}, false},
		{byRecord{followed: 100, atSend: 7, onWay: 4}, true},
		{byRecord{followed: 100, atSend: 6, onWay: 5}, true},
	} {
		if got := c.passed.exceeds(); got != c.want {
			t.Errorf("%+v exceeds the share: %t, want %t", c.passed, got, c.want)
		}
	}

	// 11 of 100 that follow auto leave by a, beside 9900 of a path by name, so the share of all is 11 in 10000
	states := map[string]exitState{}
	for _, state := range exitStates() {
		states[state.name] = state
	}
	kind := exitKind{family: 4}
	record := []exitDefault{{4, 0, "a"}, {4, 500 * time.Millisecond, "b"}}
	chain := func(want string, from time.Duration) exitChain {
		return exitChain{was: states["held"], between: states["off"], want: states[want], how: "unread", prior: states["held"], asked: from,
			over: from + time.Second, follows: [2]time.Duration{never, never}}
	}
	var seen []exitSeen
	sent := func(n int, at time.Duration, place string) {
		for range n {
			seen = append(seen, exitSeen{exitKind: kind, sent: at, captured: at, place: place})
		}
	}
	sent(11, 400*time.Millisecond, "a")
	sent(89, 600*time.Millisecond, "b")
	sent(9900, 1500*time.Millisecond, "b")
	var passed byRecord
	for _, c := range []exitChain{chain("auto", time.Millisecond), chain("b", time.Second+time.Millisecond)} {
		wrong, _, more := c.judge(&exitTraffic{defaults: record}, seen)
		if len(wrong) != 0 {
			t.Errorf("%s: told as wrong: %v", c, wrong)
		}
		passed = passed.plus(more)
	}
	if want := (byRecord{followed: 100, atSend: 11}); passed != want || !passed.exceeds() {
		t.Errorf("of %d datagrams the judge counts %+v, above the share %t, want %+v and above it", len(seen), passed, passed.exceeds(), want)
	}
}

// a second reload comes while the change of the first is not known to be in, for any 3 states of the exit
// unread: the pass on the first one's table is done, and nothing but the second one has the leaf's client read that
// held: another program's route holds the key of the default of IPv6 until a while after the second, for each first one that needs it
// failing: each pass says that a rule of the mesh did not go in, until a while after the second
// down: the first is asked for right behind a down and the node put up again, where the passes fail so, so nothing has been settled since,
// for any 2 states behind one another
// Both are run again with passes that say it of a route alone. For a request without cap.exit the tun then follows the mesh, and what the
// overlay address sends leaves by its default, once the client has read of a pass that the rules are in, until the next request. For one with
// no exit chosen it still refuses, as a change that failed keeps its protection. For both it follows the mesh once the client has read of a stop
// that it took all out, and goes on with that from one of the two to the other
// The 4 tell a tun that opens ahead of what the client read. held cannot, since its second request may be followed ahead of its return
// The 2 with a rule tell one that opens though that failed, and the 2 by a route alone, where the first request opens it, one that stays open
// behind the second
func TestTUNExitMovesBehindOneNotInYet(t *testing.T) {
	for _, how := range []string{"unread", "held", "failing", "failing at a route alone", "down", "down and failing at a route alone"} {
		t.Run(how, func(t *testing.T) { chainMoves(t, how) })
	}
}

func chainMoves(t *testing.T, how string) {
	lab := startPathLab(t, pathSIDA)
	leaf := lab.nodes[pathLeaf]
	states := exitStates()
	lab.awaitDefault(t)
	traffic := lab.traffic(t, sendTagged)
	now := func() time.Duration { return time.Since(traffic.start) }
	settle := func(to exitState) {
		t.Helper()
		waitFor(t, convergeBudget, to.name+" to be published", lab.published)
	}
	verb := func(ask func(context.Context) (control.Result, error)) {
		t.Helper()
		if err := leaf.ns.Do(func() error { _, err := ask(context.Background()); return err }); err != nil {
			t.Fatal(err)
		}
	}
	downs, alone, step := strings.HasPrefix(how, "down"), strings.HasSuffix(how, "at a route alone"), failsRule
	if alone {
		step = failsRoute
	}
	fails := downs || strings.HasPrefix(how, "failing")
	down := exitState{name: "a node that is down", unbound: "the leaf", bound: "the leaf"}
	// the first 2 of exitStates
	const off, none = 0, 1

	// was is below 0 where any state will do
	type chain struct{ was, between, want int }
	var left []chain
	for between := range states {
		for want := range states {
			if !reachesByReload(states[between], states[want]) {
				continue
			}
			if downs {
				left = append(left, chain{-1, between, want})
				continue
			}
			for was := range states {
				if reachesByReload(states[was], states[between]) && (how != "held" || states[between].needs) {
					left = append(left, chain{was, between, want})
				}
			}
		}
	}
	var chains []exitChain
	at, end := -1, time.Duration(0)
	for len(left) != 0 {
		next := slices.IndexFunc(left, func(c chain) bool {
			return at >= 0 && (c.was == at || c.was < 0 && reachesByReload(states[at], states[c.between]))
		})
		if next < 0 {
			next = 0
			to := left[0].was
			switch {
			case to < 0 && left[0].between == none:
				to = off
			case to < 0:
				to = none
			}
			// a list or a hold is behind a state with a block alone
			for _, step := range []int{none, to} {
				if step != at {
					lab.passOn(t, states[step])
					settle(states[step])
					at, end = step, traffic.drained(t)
				}
			}
		}
		c := left[next]
		left = slices.Delete(left, next, next+1)
		m := exitChain{was: states[at], between: states[c.between], want: states[c.want], how: how, prior: states[at], since: end, follows: [2]time.Duration{never, never}}
		switch how {
		case "unread":
			lab.reports.hold()
		case "held":
			lab.foreign(t, "replace")
			lab.wake()
		}
		if states[at].mesh() && m.between.mesh() {
			// nothing has led into the tun since it followed the mesh
			m.follows[0] = 0
		}
		if downs {
			verb(leaf.client.Down)
			m.was = down
		} else if fails {
			lab.reports.fail(step)
		}
		m.asked = traffic.drained(t)
		steers := leaf.client.Mesh.Steering()
		lab.reloadTo(t, m.between)
		m.first = now()
		first, opens := lab.requested(), alone && m.between.block == nil || m.follows[0] == 0
		if downs {
			lab.reports.fail(step)
			verb(leaf.client.Up)
			// an up can come ahead of the stopped reconciler's turn on the first one's table, which tells that nothing of an exit is left
			leaf.client.reloadMu.Lock()
			opens = opens || leaf.client.followsMesh()
			leaf.client.reloadMu.Unlock()
		}
		lab.passed(t, m.between)
		if how == "unread" {
			m.shown = traffic.drained(t)
			if now := leaf.client.Mesh.Steering(); m.was.keepsFor(m.between) && !sameSteeringDefault(now, steers) || !m.was.keepsFor(m.between) && !now.RefusesDefault() {
				t.Errorf("%s: the tun takes up %s ahead of the report that settles it", m, m.between.name)
			}
			lab.reports.show()
		}
		if fails {
			lab.heard(t, traffic, m, m.between, opens)
			m.follows[0] = min(m.follows[0], lab.reports.follows(m.between, first))
			lab.moveOn(t, traffic, &m, alone)
		} else {
			m.second = traffic.drained(t)
			lab.reloadTo(t, m.want)
			m.turned = now()
			lab.passed(t, m.want)
			m.taken = now()
			m.released = traffic.drained(t)
		}
		if how == "held" && !m.want.needs {
			// the other route holds nothing that the second one asks for, so the tun can follow it before the request returns
			m.released = m.second
		}
		if how == "held" {
			lab.foreign(t, "del")
			lab.wake()
		}
		lab.reports.release()
		settle(m.want)
		if how == "held" || downs {
			// the family's own default goes in with a pass after the other route is gone
			traffic.arrive(t, m.want, now())
		}
		m.published = now()
		traffic.arrive(t, m.want, m.published)
		end = traffic.drained(t)
		m.over = end
		chains, at = append(chains, m), c.want
	}
	checkChains(t, traffic, chains)
}

// the leaf's daemon starts into a state whose passes fail, and a reload asks for another, so the first was never in force
// from each state to the next one, and to a from those whose tun follows the mesh's own choice. The passes fail at a rule, and each is run again
// with passes that fail at a route alone
func TestTUNExitMovesFromAStartNotInYet(t *testing.T) {
	stopped := exitState{name: "no daemon", unbound: "the leaf", bound: "the leaf"}
	states := exitStates()
	for i, between := range states {
		for j, want := range states {
			next := j == (i+1)%len(states)
			if !reachesByReload(between, want) || !next && !(want.name == "a" && (between.mesh() || between.name == "auto")) {
				continue
			}
			move := func(t *testing.T, how string, step func(*kernel.ExitReport)) {
				m := exitChain{was: stopped, between: between, want: want, how: how, follows: [2]time.Duration{never, never}}
				if between.mesh() {
					// no exit has led into this tun, and it then "refuses none of that traffic behind a start [...] before the first pass and while
					// passes fail" (routing.md, A node without cap.exit), which holds for one with no exit chosen as well
					m.follows[0] = 0
				}
				lab := newPathLab(t, startSpecs(between))
				// ahead of the first datagram, since each that follows the mesh to a counts toward recordShare
				lab.awaitDefault(t)
				traffic := lab.traffic(t, sendTagged)
				lab.reports.fail(step)
				lab.startRoutes(t)
				lab.passed(t, between)
				lab.heard(t, traffic, m, between, true)
				time.Sleep(100 * time.Millisecond)
				lab.moveOn(t, traffic, &m, how != "failing")
				time.Sleep(100 * time.Millisecond)
				lab.reports.release()
				waitFor(t, convergeBudget, want.name+" to be published", lab.published)
				m.published = time.Since(traffic.start)
				traffic.arrive(t, want, m.published)
				// the mesh and the exits' translators can still move after the first verified pass, so what counts as in place begins here
				m.published = time.Since(traffic.start)
				traffic.arrive(t, want, m.published)
				m.over = time.Since(traffic.start)
				checkChains(t, traffic, []exitChain{m})
			}
			name := between.name + " then " + want.name
			t.Run(name, func(t *testing.T) { move(t, "failing", failsRule) })
			t.Run(name+" by a route alone", func(t *testing.T) { move(t, "failing at a route alone", failsRoute) })
		}
	}
}

// startSpecs is the lab whose leaf starts into state
func startSpecs(state exitState) []labSpec {
	specs := pathSpecs(pathSIDA)
	change := specs[pathLeaf].change
	specs[pathLeaf].change = func(cfg *config.Config) {
		change(cfg)
		cfg.Cap.Exit = state.block
	}
	specs[pathLeaf].saved = state.saved
	return specs
}

// learned says that the leaf has a route to address alone
func (lab *pathLab) learned(address netip.Addr) bool {
	return slices.ContainsFunc(lab.nodes[pathLeaf].client.Mesh.Routes.Debug(), func(line string) bool {
		return strings.HasPrefix(line, address.String()+"/128 via ")
	})
}

// lostDefault says that the leaf has learned no default of b's yet in one family at least, of whatever sources
func (lab *pathLab) lostDefault() bool {
	routes := lab.nodes[pathLeaf].client.Mesh.Routes.Debug()
	return slices.ContainsFunc([]string{"0.0.0.0/0 ", "::/0 "}, func(family string) bool {
		return !slices.ContainsFunc(routes, func(line string) bool {
			return strings.HasPrefix(line, family) && strings.Contains(line, " via example/"+lab.nodes[pathExitB].name+":")
		})
	})
}

// awaitDefault waits for b's default of each family, ahead of which the mesh's own choice can be a
func (lab *pathLab) awaitDefault(t *testing.T) {
	t.Helper()
	waitFor(t, convergeBudget, "b's defaults", func() bool { return !lab.lostDefault() })
}

// a is left for a file without cap.exit, and for one with no exit chosen, while the leaf's kernel hands each datagram to the tun 200 ms late,
// by a reload, by one with a down right behind it, and by one with a down and an up. What was sent for a before the change is still on its way as the client learns that the kernel leads
// no more into the tun, and leaves by a or not at all, never by b, the mesh's own choice, which nobody asked for. The host sends nothing from
// the overlay address, which both lead into the tun as well, so no more comes behind that
func TestTUNExitLeftWithItsTrafficOnTheWay(t *testing.T) {
	for _, left := range exitStates()[:2] {
		t.Run(left.name, func(t *testing.T) { leavesOnTheWay(t, left) })
	}
}

func leavesOnTheWay(t *testing.T, left exitState) {
	lab := startPathLab(t, pathSIDA)
	leaf := lab.nodes[pathLeaf]
	const late = 200 * time.Millisecond
	a := exitStates()[3]
	left.bound, a.bound = "", ""
	verb := func(ask func(context.Context) (control.Result, error)) {
		t.Helper()
		if err := leaf.ns.Do(func() error { _, err := ask(context.Background()); return err }); err != nil {
			t.Fatal(err)
		}
	}
	if err := leaf.ns.Do(func() error {
		out, err := exec.Command("tc", "qdisc", "replace", "dev", leaf.client.Mesh.Name, "root", "netem", "delay", late.String(), "limit", "10000").CombinedOutput()
		if err != nil {
			return fmt.Errorf("delay what enters the tun: %w: %s", err, out)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	lab.awaitDefault(t)
	traffic := lab.traffic(t, func(e *exitTraffic, stop *atomic.Bool) error {
		return sendKinds([]exitKind{{family: 4}, {family: 6}}, e, stop)
	})
	now := func() time.Duration { return time.Since(traffic.start) }
	type change struct{ asked, followed time.Duration }
	var changes []change
	for range 3 {
		for _, behind := range [][]func(context.Context) (control.Result, error){nil, {leaf.client.Down}, {leaf.client.Down, leaf.client.Up}} {
			lab.reloadTo(t, a)
			waitFor(t, convergeBudget, "a to be published", lab.published)
			traffic.arrive(t, a, now())
			// a datagram sent later than that is on its way as the change is asked for, however long the sender stalls behind it
			c := change{asked: traffic.sent(t)}
			lab.reloadTo(t, left)
			for _, ask := range behind {
				verb(ask)
			}
			waitFor(t, convergeBudget, "the tun to follow the mesh", func() bool {
				leaf.client.reloadMu.Lock()
				defer leaf.client.reloadMu.Unlock()
				return !leaf.client.steeringPending
			})
			c.followed = now()
			changes = append(changes, c)
			if len(behind) == 1 {
				verb(leaf.client.Up)
			}
			waitFor(t, convergeBudget, left.name+" to be published", lab.published)
			traffic.arrive(t, left, now())
		}
	}
	traffic.finish()
	seen := traffic.all()
	for _, s := range seen {
		if s.place == "b" {
			t.Errorf("a datagram of %s, sent %v after the start, left by b", s.exitKind, s.sent)
		}
	}
	for i, c := range changes {
		if took := c.followed - c.asked; took < late {
			t.Errorf("change %d: the tun followed the mesh %v after it was asked, ahead of what was on its way for %v", i, took, late)
		}
	}
	t.Logf("%d changes, the first in %v, %d datagrams reached an uplink", len(changes), (changes[0].followed - changes[0].asked).Round(time.Millisecond), len(seen))
}

// a is left for a file without cap.exit, and for one with no exit chosen, while the leaf's kernel hands the tun nothing of what is queued
// for it, by a reload, behind which the tun carries on with a, and by one with a down and an up behind it, from which on it refuses. It stays at that for as long as the kernel holds the queue,
// and the status names what it waits for. Once the kernel lets the queue go, or the queue discipline is taken off, the tun follows the mesh,
// and nothing the host sent until then leaves by b
func TestTUNExitLeftWithItsTrafficHeldUp(t *testing.T) {
	for _, left := range exitStates()[:2] {
		t.Run(left.name, func(t *testing.T) { leavesHeldUp(t, left) })
	}
}

func leavesHeldUp(t *testing.T, left exitState) {
	lab := startPathLab(t, pathSIDA)
	leaf := lab.nodes[pathLeaf]
	c := leaf.client
	tc := func(verb string, args ...string) string {
		t.Helper()
		args = append([]string{"-s", "qdisc", verb, "dev", c.Mesh.Name}, args...)
		var out []byte
		if err := leaf.ns.Do(func() (err error) {
			if out, err = exec.Command("tc", args...).CombinedOutput(); err != nil {
				err = fmt.Errorf("tc %s: %w: %s", strings.Join(args, " "), err, out)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	release := []string{"change", "root", "plug", "release_indefinite"}
	tc("replace", "root", "plug", "limit", "10000000")
	tc(release[0], release[1:]...)
	lab.awaitDefault(t)
	traffic := lab.traffic(t, sendTagged)
	now := func() time.Duration { return time.Since(traffic.start) }
	a := exitStates()[3]
	type change struct{ since, released time.Duration }
	var changes []change
	for _, way := range []struct {
		refused bool
		ends    []string
	}{{false, release}, {true, []string{"del", "root"}}} {
		lab.reloadTo(t, a)
		waitFor(t, convergeBudget, "a to be published", lab.published)
		m := change{since: now()}
		traffic.arrive(t, a, now())
		tc("change", "root", "plug", "block")
		// the held queue then holds one burst at least
		traffic.sent(t)
		lab.reloadTo(t, left)
		if way.refused {
			for _, ask := range []func(context.Context) (control.Result, error){c.Down, c.Up} {
				if err := leaf.ns.Do(func() error { _, err := ask(context.Background()); return err }); err != nil {
					t.Fatal(err)
				}
			}
		}
		drains := func() bool {
			waits := c.exitWaits.Load()
			return waits != nil && waits.drain
		}
		waitFor(t, 5*drainPatience, "the drain to be named", drains)
		time.Sleep(2 * drainPatience)
		if steering := c.Mesh.Steering(); !drains() || lab.followed() || leavesToMesh(steering) || steering.RefusesDefault() != way.refused {
			t.Errorf("refused %v: the tun does not wait while the kernel holds what was sent for a", way.refused)
		}
		if held := tc("show"); strings.Contains(held, " 0p ") {
			t.Fatalf("the kernel holds nothing: %s", held)
		}
		// what was sent by then waits in the held queue
		m.released = traffic.sent(t)
		tc(way.ends[0], way.ends[1:]...)
		waitFor(t, convergeBudget, "the tun to follow the mesh", lab.published)
		traffic.arrive(t, left, now())
		changes = append(changes, m)
	}
	traffic.finish()
	for _, s := range traffic.all() {
		for i, m := range changes {
			if s.place == "b" && s.sent > m.since && s.sent < m.released {
				t.Errorf("change %d: a datagram of %s, sent %v ahead of the release, left by b", i+1, s.exitKind, m.released-s.sent)
			}
		}
	}
}

// a start tells the rules of an exit, a held one among them, from those of a node without one and from what a clean stop leaves
func TestTUNRulesTellAStartOfAnExit(t *testing.T) {
	lab := startPathLab(t, pathSIDA)
	leaf := lab.nodes[pathLeaf]
	c := leaf.client
	tells := func(when string, want bool) {
		t.Helper()
		var led bool
		var ours int
		if err := leaf.ns.Do(func() error {
			rules, err := kernel.DumpRules()
			for _, rule := range rules {
				if rule.Protocol == kernel.DefaultProtocol {
					ours++
				}
			}
			led = c.ledBefore(c.config())
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if led != want || ours == 0 {
			t.Errorf("%s: a start would count the tun as led into %t by %d rules, want %t", when, led, ours, want)
		}
	}
	lab.awaitDefault(t)
	for _, state := range exitStates() {
		lab.reloadTo(t, state)
		waitFor(t, convergeBudget, state.name+" to be published", lab.published)
		tells(state.name, state.block != nil && state.name != "none")
	}
	lab.stopRoutes()
	tells("a clean stop", false)
}

// the leaf's exit moves by reload between any 2 of its states
// a node in mode off holds no saved choice, so no reload takes it to a list or a hold
func TestTUNExitMovesByReload(t *testing.T) {
	lab := startPathLab(t, pathSIDA)
	lab.throughEachMove(t, exitStates(), reachesByReload,
		func(to exitState, _ bool) { t.Helper(); lab.reloadTo(t, to) })
}

// each exit is left for direct egress once a pass has failed behind the one that put it in, as another program took a key it needs
// the request finds that exit not known to be in any more, so the tun refuses from then on, though the kernel routes into it
// until a pass has run on the new table, which a change of the network right before has wait
func TestTUNExitLeftBehindAFailedPass(t *testing.T) {
	lab := startPathLab(t, pathSIDA)
	states := exitStates()
	const none = 1
	lab.awaitDefault(t)
	traffic := lab.traffic(t, sendTagged)
	now := func() time.Duration { return time.Since(traffic.start) }
	var moves []exitMove
	for _, from := range states {
		for _, to := range states {
			if !from.leavesFor(to) || !reachesByReload(from, to) {
				continue
			}
			lab.reloadTo(t, states[none])
			lab.reloadTo(t, from)
			waitFor(t, convergeBudget, from.name+" to be published", lab.published)
			traffic.arrive(t, from, now())
			lab.foreign(t, "replace")
			lab.wake()
			waitFor(t, convergeBudget, "a pass to fail", func() bool {
				report, _, _, _ := lab.routes.ExitReports()
				return report.RoutePending != ""
			})
			lab.wake()
			time.Sleep(20 * time.Millisecond)
			m := exitMove{from: from, to: to, unsettled: true, asked: now()}
			lab.reloadTo(t, to)
			m.turned = now()
			lab.passed(t, to)
			lab.foreign(t, "del")
			lab.wake()
			waitFor(t, convergeBudget, m.String()+" to be published", lab.published)
			// the family's own default goes in with a pass after the other route is gone
			traffic.arrive(t, to, now())
			m.published = now()
			traffic.arrive(t, to, m.published)
			m.over = traffic.drained(t)
			moves = append(moves, m)
		}
	}
	traffic.finish()
	seen := traffic.all()
	for _, m := range moves {
		m.check(t, seen)
	}
}

// reloadTo has a reload take the leaf to state, whose choice was saved before
func (lab *pathLab) reloadTo(t *testing.T, state exitState) {
	t.Helper()
	c := lab.nodes[pathLeaf].client
	c.reloadMu.Lock()
	c.record.saved = state.saved
	c.reloadMu.Unlock()
	lab.change(t, func(cfg *config.Config) { cfg.Cap.Exit = state.block })
}

// the leaf's daemon starts into each of its states while its host sends
func TestTUNExitStartsIntoEachState(t *testing.T) {
	stopped := exitState{name: "no daemon", unbound: "the leaf", bound: "the leaf"}
	for _, state := range exitStates() {
		for _, held := range []bool{false, true} {
			if held && !state.needs {
				continue
			}
			m := exitMove{from: stopped, to: state, held: held, waits: held}
			t.Run(m.String(), func(t *testing.T) {
				lab := newPathLab(t, startSpecs(state))
				traffic := lab.traffic(t, sendTagged)
				traffic.arrive(t, exitState{name: "the host without the overlay address", unbound: "the leaf"}, 0)
				lab.awaitDefault(t)
				if held {
					// a pass that finds no route to the exit but a default applies the change with none to wait for
					waitFor(t, convergeBudget, "the leaf's routes to the exits", func() bool {
						return lab.learned(pathSIDA) && lab.learned(pathSIDB) && lab.learned(pathSIDW)
					})
					lab.foreign(t, "replace")
				}
				m.asked = time.Since(traffic.start)
				lab.startRoutes(t)
				if held {
					waitFor(t, convergeBudget, "a pass to find the other route", func() bool {
						return lab.nodes[pathLeaf].client.Status().Kernel.Skipped == 1
					})
					time.Sleep(100 * time.Millisecond)
					m.released = traffic.drained(t)
					lab.foreign(t, "del")
					lab.wake()
				}
				waitFor(t, convergeBudget, "the start to be verified", lab.published)
				m.published = time.Since(traffic.start)
				traffic.arrive(t, state, m.published)
				// the mesh and the exits' translators can still move after the first verified pass, so what counts as in place begins here
				m.published = time.Since(traffic.start)
				traffic.arrive(t, state, m.published)
				m.over = time.Since(traffic.start)
				traffic.finish()
				m.check(t, traffic.all())
			})
		}
	}
}
