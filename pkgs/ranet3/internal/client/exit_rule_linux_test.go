// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package client

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/pbt"
	"ranet3.com/pkgs/ranet3/schema"
)

// ruleState is one way for the host's traffic to leave, by the file and the
// saved choice that ask for it.
type ruleState struct {
	name  string
	block *exitchoice.File
	saved *exitchoice.Choice
	// by is the exit the tun steers a default to, "the mesh" where it has none of its own, and empty where it refuses
	by string
	// leads says that the state's rules send the host's traffic into the tun, and kills that its kill switch stands
	leads, kills bool
}

// catches reports a state whose rules send the host's default into the tun, a choice that is held among them.
func (s ruleState) catches() bool { return s.leads || s.saved != nil }

// direct reports a state whose traffic leaves by the uplink.
func (s ruleState) direct() bool { return !s.leads && !s.kills }

func ruleStates() []ruleState {
	block := func(selected *string, fallback string) *exitchoice.File {
		file := publishExitOf("near", fallback, "near", "far")
		file.Default = selected
		return file
	}
	gone := &exitchoice.Choice{Kind: "path", Name: "gone"}
	return []ruleState{
		{name: "off", by: "the mesh"},
		{name: "none", block: block(nil, "uplink"), by: "the mesh"},
		{name: "auto", block: block(new("auto"), "none"), by: "the mesh", leads: true, kills: true},
		{name: "near", block: block(new("near"), "none"), by: "near", leads: true, kills: true},
		{name: "far", block: block(new("far"), "none"), by: "far", leads: true, kills: true},
		{name: "near under uplink", block: block(new("near"), "uplink"), by: "near", leads: true},
		{name: "held", block: block(new("near"), "none"), saved: gone, kills: true},
		{name: "held under uplink", block: block(new("near"), "uplink"), saved: gone},
	}
}

func ruleStateOf(name string) ruleState {
	states := ruleStates()
	return states[slices.IndexFunc(states, func(s ruleState) bool { return s.name == name })]
}

// ruleTable is a table as the kernel took it, the first being 1.
type ruleTable struct {
	number int
	change uint64
	state  ruleState
}

// ruleTurn is one turn of the reconciler, with the run state it read as it began.
type ruleTurn struct {
	table, before ruleTable
	run           uint64
	stopped, good bool
	// ruled says that the turn has every rule in, though it is not good for a route
	ruled bool
	// bare says that the table asks for the kill switch and the turn could not write it, its routes and rules apart
	bare bool
	// left says that something of a refused table stood in the kernel at its end, and astray that a step failed that no request waits for
	left, astray bool
	// began is when in the history
	began int
	done  chan error
	// first is the turn on a table owed no answer that this one, owed an answer, replaced in the queue, and which goes ahead of it
	first *ruleTurn
}

// ruleKernel stands in for the reconciler: its loop, what a pass leaves in the
// kernel and what it answers and reports, each a step of its own.
type ruleKernel struct {
	run     uint64
	running bool
	table   ruleTable
	queued  *ruleTurn
	turn    *ruleTurn
	made    *ruleTurn
	seen    ruleTurn

	// leads is each state whose defaults stand in the kernel, and force the last one a pass put in whole
	leads map[string]bool
	force ruleState
	// left says that something of a refused table stands there which no turn takes out
	left bool
}

// ruleTun follows the rule for the tun, by the requests to the node and the
// reports it read. Nothing here is the client's.
type ruleTun struct {
	asked ruleState
	// number is the asked state's own table, below 0 where the kernel never got it
	number        int
	settled, open bool
	carries       *ruleState
	// led says that a table that leads the host's default into the tun went out since the tun last followed the mesh with no exit asked for,
	// and draining is the drain of the tun begun behind the report that settles asked, nil where none is under way
	led      bool
	draining *ruleDrain
}

// ruleDrain is a drain of the tun, over once every reader of it has met what was in its queue.
type ruleDrain struct{ over bool }

func (r ruleTun) by() string {
	switch {
	case r.carries != nil:
		return r.carries.by
	case r.open:
		return r.asked.by
	}
	return ""
}

// ruleHow is how a request ends: at its first table, at its last one or at the
// device, and how the way back does.
type ruleHow int

const (
	ruleOrdinary   ruleHow = iota // the reconciler owes the table no answer
	ruleNotTaken                  // it refuses the table before it takes it
	ruleJudged                    // it answers within the wait
	ruleRefused                   // so too, and restored the table before
	ruleUnrestored                // so too, and could not
	rulePending                   // it answers after the wait
)

var (
	errRuleTable  = errors.New("the reconciler refused the table")
	errRuleDevice = errors.New("the device refused the mtu")
)

// ruleWalk drives a node and its stand-in for the reconciler through a history,
// and holds the tun to the rule and the rule to the kernel at each step.
type ruleWalk struct {
	*publishCase
	t    *testing.T
	fail func(format string, args ...any)
	k    ruleKernel
	rule ruleTun
	// proposed is the request of a reload that has not ended, and before the rule as it was asked for
	proposed ruleState
	before   ruleTun
	pending  bool

	clock int
	// since is the last stop, start or refused table, from before which no report counts
	since          int
	down, disabled bool
	ended          bool

	// blocked says that no turn can write the kill switch from now on
	blocked bool
	// astray says that every turn from now on fails at such a step
	astray bool
	// ruled says that a turn that fails from now on fails at a route alone
	ruled bool

	how, back   ruleHow
	device      bool
	handed      int
	direct      int
	tables      int
	last        int
	backNumber  int
	handedBack  bool
	refusedBack bool
	// asked is when the last reload was asked for, cost when the one was that cost the last request its table, and row when the one was whose
	// end the status keeps
	asked, cost, row time.Time

	// slow says that a drain takes until a step of its own from now on, and drains keeps the channel of each the client asked for
	slow   bool
	drains []chan struct{}

	history []string
	// wrong keeps the complaint of a table's hand-over or of a move of the device, and check fails with it
	wrong string
}

func newRuleWalk(t *testing.T, start ruleState, fail func(string, ...any)) *ruleWalk {
	t.Helper()
	w := &ruleWalk{publishCase: publishOf(t, start.block), t: t, fail: fail, tables: 1, since: -1}
	first := ruleTable{1, 1, start}
	w.k = ruleKernel{running: true, table: first, seen: ruleTurn{table: first, good: true}, leads: map[string]bool{}, force: start}
	if start.leads {
		w.k.leads[start.name] = true
	}
	w.rule = ruleTun{asked: start, number: 1, settled: true, open: true, led: start.catches()}
	w.dev.read = func() {
		// What is left of a pending reload moves the device behind a stop too. One the device refuses reads it once more behind its end,
		// where a tun that staysOpen is back already.
		by := w.by()
		back := w.device && w.staysOpen() && by == w.before.by()
		if w.pending && by != "" && by != w.rule.by() && !back {
			w.wrong = fmt.Sprintf("%s: as the device's mtu is read back the tun steers to %q, want %q", w.told(), by, w.rule.by())
		}
	}
	adapter := w.c.reconcilerNow()
	adapter.Table = w.take
	adapter.PrepareFinal = func(table kernel.Table, _ []schema.Prefix, _ []netip.Prefix) (func() (<-chan error, error), error) {
		return func() (<-chan error, error) { return w.hand(table, w.proposed, w.how, false) }, nil
	}
	adapter.Enable = func(_ context.Context, on bool) error {
		// A turn can begin from here on, whatever the command still does.
		if by := w.by(); by != "" && !w.staysOpen() {
			w.fail("%s: as the reconciler is told to run %t the tun steers to %q", w.told(), on, by)
		}
		w.k.run++
		w.k.running = on
		w.outdate()
		return nil
	}
	adapter.Outdate = func() { w.k.run++; w.outdate() }
	w.c.SetReconciler(adapter)
	w.c.drainTUN = func() (<-chan struct{}, func() error) {
		over := make(chan struct{})
		if w.slow {
			w.drains = append(w.drains, over)
		} else {
			close(over)
		}
		return over, noFault
	}
	// A history that fails can leave a reload pending, whose worker the next test would count.
	t.Cleanup(func() { within(t, "the end of the walk", w.c.BeginStop) })
	w.settle(1, w.edit(w.k.seen))
	return w
}

func (w *ruleWalk) edit(turn ruleTurn) func(*kernel.ExitReport) {
	return func(r *kernel.ExitReport) {
		if !turn.table.state.kills {
			aheadOff(r)
		}
		if turn.stopped {
			stopped(r)
		}
		if !turn.good {
			r.RouteError, r.OtherError = "the write failed", "the write failed"
			if !turn.ruled {
				r.RuleError = "the write failed"
			}
		}
		if turn.bare {
			r.Switch = kernel.ExitSwitchNotHolding
		}
		if turn.left {
			r.Left, r.OtherError = "an address stayed", "an address stayed"
		}
		if turn.astray && !turn.stopped {
			r.OtherError = "a lookup is taken by another table"
			if !turn.table.state.kills {
				r.Switch, r.SwitchError = kernel.ExitSwitchDeletionFailed, "the table is busy"
			}
		}
		r.Outdated = turn.run != w.k.run
	}
}

// take gets each table the client hands over by itself: a reload's first, and
// the one before it on the way back.
func (w *ruleWalk) take(table kernel.Table, _ []schema.Prefix, _ []netip.Prefix) (<-chan error, error) {
	w.direct++
	if w.direct > 1 {
		answer, err := w.hand(table, w.rule.asked, w.back, true)
		w.handedBack, w.refusedBack = true, err != nil
		return answer, err
	}
	how := w.how
	if table.ExitChange() == 0 && how != ruleNotTaken && how != rulePending && how != ruleOrdinary {
		// The last table is the one that is refused.
		how = ruleJudged
	}
	state := w.proposed
	if table.ExitChange() == 0 {
		// The first of 2 tables keeps the exit before.
		state = w.rule.asked
	}
	return w.hand(table, state, how, false)
}

func (w *ruleWalk) hand(table kernel.Table, state ruleState, how ruleHow, back bool) (<-chan error, error) {
	if !back && w.c.Mesh.Steering().RefusesDefault() != (w.want(true) == "") {
		// The worker of a pending reload can be the one that hands it over.
		w.wrong = fmt.Sprintf("%s: as a table is handed over the tun steers to %q, want %q", w.told(), w.by(), w.want(true))
	}
	w.handed++
	if how == ruleNotTaken {
		return nil, errRuleTable
	}
	w.tables++
	next := &ruleTurn{table: ruleTable{w.tables, table.ExitChange(), state}}
	if back {
		w.backNumber = w.tables
	} else {
		w.last = w.tables
	}
	queued := w.k.queued
	w.k.queued = next
	if how == ruleOrdinary {
		return nil, nil
	}
	next.done, next.first = make(chan error, 1), queued
	if how == rulePending {
		return next.done, nil
	}
	// The answer is there within the wait, and the turn's report is not published yet.
	for w.k.queued != nil {
		w.finish(true, nil)
		w.publishTurn()
		w.begin(true)
	}
	switch how {
	case ruleRefused:
		w.finish(false, errRuleTable)
	case ruleUnrestored:
		w.finish(false, fmt.Errorf("%w: a route stayed", kernel.ErrUnrestored))
	default:
		w.finish(true, nil)
	}
	return next.done, nil
}

// begin starts a turn, on the queued table where it takes that.
func (w *ruleWalk) begin(adopts bool) {
	k := &w.k
	if k.turn != nil || k.made != nil {
		return
	}
	turn := &ruleTurn{table: k.table, before: k.table}
	if next := k.queued; adopts && next != nil {
		if k.queued = nil; next.first != nil {
			next, next.first, k.queued = next.first, nil, next
		}
		turn.table, turn.done = next.table, next.done
		k.table = turn.table
	}
	turn.run, turn.stopped, turn.began = k.run, !k.running, w.clock
	k.turn = turn
}

// finish ends the turn under way. An owed answer goes out ahead of its report.
func (w *ruleWalk) finish(good bool, refusal error) (answers chan error) {
	k := &w.k
	turn := k.turn
	if turn == nil {
		return nil
	}
	k.turn, k.made = nil, turn
	turn.good, turn.ruled = good, w.ruled && refusal == nil && !turn.stopped
	// A turn that goes back to the table before writes its switch in turn.
	defer func() {
		turn.bare = w.blocked && !turn.stopped && turn.table.state.kills
		turn.left, turn.astray = k.left, w.astray
	}()
	state := turn.table.state
	switch {
	case turn.done != nil && refusal != nil:
		// The turn reports on the table before.
		k.table, turn.table = turn.before, turn.before
		turn.good = !errors.Is(refusal, kernel.ErrUnrestored)
		k.left = k.left || !turn.good
		if turn.good && !turn.stopped {
			w.stands(turn.before.state)
		} else if state.leads && !turn.stopped {
			k.leads[state.name] = true
		}
	case turn.stopped && good:
		k.leads, k.force = map[string]bool{}, ruleState{}
	case turn.stopped:
	case good:
		w.stands(state)
	case turn.ruled && !state.catches():
		k.leads = map[string]bool{}
	case state.leads:
		k.leads[state.name] = true
	}
	if turn.done != nil {
		turn.done <- refusal
	}
	return turn.done
}

func (w *ruleWalk) stands(state ruleState) {
	w.k.leads, w.k.force = map[string]bool{}, state
	if state.leads {
		w.k.leads[state.name] = true
	}
}

// publishTurn returns a channel closed when the client has read the report, nil where there is none.
func (w *ruleWalk) publishTurn() <-chan struct{} {
	if w.k.made == nil {
		return nil
	}
	w.k.seen, w.k.made = *w.k.made, nil
	return w.settle(w.k.seen.table.change, w.edit(w.k.seen))
}

// opensAlone has the client's own loop open the tun behind a refused reload, with nothing asked for any more. That reload has to leave the
// reconciler a turn on the table before it, a turn that fails opens nothing, and the loop has convergeBudget to open the tun behind a good one.
func (w *ruleWalk) opensAlone() {
	w.t.Helper()
	if by, next := w.by(), w.k.queued; by != "" || next == nil || next.table.number != w.rule.number {
		w.t.Fatalf("%s: the tun steers to %q and the reconciler has %+v to take, want a refusal and the table before the refused one", w.told(), by, next)
	}
	w.follow(w.t)
	for _, good := range []bool{false, true} {
		w.starts(true)
		w.ends(good, nil)
		w.note("the loop reads its report")
		w.decided(w.t, w.publishTurn())
		w.reads()
		w.check()
		if opened := w.by() == "the mesh"; opened != good {
			w.t.Fatalf("%s: the tun follows the mesh %t", w.told(), opened)
		}
	}
}

// unasked reports a state that has the tun send a default by the mesh's own choice, though it names no exit.
func (s ruleState) unasked() bool { return s.direct() && s.by == "the mesh" }

// same reports two states that are one request for the tun, as each that has it follow the mesh with no exit asked for is.
func (s ruleState) same(other ruleState) bool {
	return s.name == other.name || s.unasked() && other.unasked()
}

// reads is the client reading the last published report. Without an exit asked for, what the tun still holds for the one before would
// leave by the mesh's own choice, so a tun that comes to that waits for a drain that began behind the report. One that no exit led into
// since it last did has none of that. No route can lead to an exit without its rule, so a turn that failed at a route alone opens it too on a
// node without cap.exit. One with the block that is to leave an exit keeps closed until a turn failed at nothing.
func (r *ruleTun) reads(seen ruleTurn, since int, slow bool) {
	counts := seen.began > since && seen.table.number == r.number && !seen.left
	whole := counts && seen.good && !seen.bare
	if !whole && !(counts && seen.ruled && r.asked.block == nil) {
		r.settled, r.draining = false, nil
		return
	}
	if r.asked.unasked() && r.led && r.by() != "the mesh" {
		if r.draining == nil {
			r.draining = &ruleDrain{over: !slow}
		}
		if !r.draining.over {
			return
		}
	}
	r.settled, r.open, r.carries, r.draining = whole && !seen.stopped, true, nil, nil
	r.led = r.led && !r.asked.unasked()
}

func (w *ruleWalk) reads() {
	if !w.ended && !w.pending {
		w.rule.reads(w.k.seen, w.since, w.slow)
	}
}

// slows has each drain from now on last until drained, or none.
func (w *ruleWalk) slows(on bool) {
	if w.slow != on {
		w.note("a drain of the tun lasts %t", on)
		w.slow = on
	}
}

// drained is every reader of the tun past what its queue held.
func (w *ruleWalk) drained() {
	if len(w.drains) == 0 {
		return
	}
	w.note("the tun is drained")
	for _, over := range w.drains {
		close(over)
	}
	w.drains = nil
	if w.rule.draining != nil {
		w.rule.draining.over = true
	}
}

// proposes is a request whose table is about to go out.
func (r *ruleTun) proposes(next ruleState) {
	settled := r.settled
	r.settled, r.draining, r.led = false, nil, r.led || next.catches()
	switch {
	case next.same(r.asked):
	case settled && r.asked.leads && next.direct():
		r.carries = new(r.asked)
	default:
		r.open, r.carries = false, nil
	}
}

// closes is the end of a request whose table is not known to be back. It leaves
// a tun open that staysOpen.
func (w *ruleWalk) closes(r *ruleTun) {
	r.settled, r.draining = false, nil
	if !w.staysOpen() {
		r.open, r.carries = false, nil
	}
}

// staysOpen reports that the mesh's own choice is asked for and that no exit led
// into the tun since it last followed that.
func (w *ruleWalk) staysOpen() bool { return w.rule.asked.unasked() && !w.rule.led }

// interrupted is a stop or a start.
func (w *ruleWalk) interrupted() {
	w.since = w.clock
	w.closes(&w.rule)
	w.closes(&w.before)
}

// want names the exit the tun steers to, and as a table goes out the refusal
// ahead of it.
func (w *ruleWalk) want(ahead bool) string {
	r := w.rule
	if ahead && !w.pending {
		r.proposes(w.proposed)
	}
	return r.by()
}

func (w *ruleWalk) by() string {
	steering := w.c.Mesh.Steering()
	switch path := steering.Default(); {
	case steering.RefusesDefault():
		return ""
	case path == nil:
		return "the mesh"
	case len(path.Path) == 1:
		return "near"
	}
	return "far"
}

func (w *ruleWalk) told() string { return strings.Join(w.history, ", ") }

func (w *ruleWalk) note(format string, args ...any) {
	w.clock++
	w.history = append(w.history, fmt.Sprintf(format, args...))
}

// accepted is the end of a reload that applied, and refused of one that did
// not, where gone says that the kernel took its table out again. One that keeps
// the exit leaves the tun as it is where the table before is back, too.
func (w *ruleWalk) accepted() {
	same := w.proposed.same(w.before.asked)
	w.rule.asked, w.rule.number, w.pending = w.proposed, w.last, false
	if !same {
		w.rule.open = false
	}
}

func (w *ruleWalk) refused(gone bool) {
	w.pending = false
	if w.handedBack && (w.back == ruleNotTaken || w.back == ruleRefused || w.back == ruleUnrestored) {
		w.cost, w.row = w.asked, w.asked
	}
	same := w.proposed.same(w.before.asked)
	switch {
	case same && !w.k.left && (gone || w.handedBack && !w.refusedBack):
	case w.staysOpen(), gone && w.before.carries == nil && !w.before.asked.kills && !(w.before.asked.unasked() && w.rule.led):
		w.rule.open, w.rule.carries = w.before.open, nil
	default:
		w.rule.open, w.rule.carries = false, nil
	}
	w.rule.settled = false
	if w.handedBack {
		w.rule.number = w.backNumber
		if w.refusedBack {
			w.rule.number = -1
		}
		return
	}
	// The kernel went back by itself, so no report from before says that it did.
	w.since = w.clock
}

// asks has a reload ask for next.
func (w *ruleWalk) asks(next ruleState, how, back ruleHow, device bool) {
	if w.pending || w.ended || next.saved != nil && w.rule.asked.block == nil {
		return
	}
	w.note("asks for %s (%d, back %d, the device refuses %t)", next.name, how, back, device)
	w.reload(next, how, back, device, func(cfg *config.Config) {
		cfg.Cap.Exit = next.block
		if device {
			// The device has a move to refuse where the exit stays, too.
			if cfg.Link.MTU = 1380; w.c.config().Link.MTU == cfg.Link.MTU {
				cfg.Link.MTU = 1400
			}
		}
		publishTable(cfg)
	})
}

// publishTable moves cap.table alone, so that each request hands one over.
func publishTable(cfg *config.Config) {
	table := *cfg.Cap.Table
	if table.Reconcile = schema.Duration(time.Minute); cfg.Cap.Table.Reconcile == table.Reconcile {
		table.Reconcile = schema.Duration(time.Hour)
	}
	cfg.Cap.Table = &table
}

func (w *ruleWalk) reload(next ruleState, how, back ruleHow, device bool, change func(*config.Config)) {
	w.how, w.back, w.device, w.proposed = how, back, device, next
	w.handed, w.direct, w.handedBack, w.refusedBack = 0, 0, false, false
	w.c.reloadMu.Lock()
	w.c.record.saved = next.saved
	w.c.reloadMu.Unlock()
	spentWait(w.c)
	if how != rulePending && back != rulePending {
		w.c.passes = nil
	}
	// The reload reads the last report as it is admitted.
	w.reads()
	w.before = w.rule
	cfg := *w.c.config()
	change(&cfg)
	writeConfig(w.t, w.path, &cfg)
	w.refuseDevice(device)
	w.asked = time.Now()
	err := w.c.reloadFrom(w.path, TrustOrigin{Trigger: "socket"}, w.asked)
	w.refuseDevice(false)
	if w.handed == 0 {
		if err != nil {
			w.fail("%s: the reload ended with %v", w.told(), err)
		}
		w.reads()
		return
	}
	w.rule.proposes(next)
	switch {
	case errors.Is(err, errReloadPending):
		w.pending, w.row = true, w.asked
	case err == nil:
		w.accepted()
		w.reads()
	default:
		w.refusedWith(err)
	}
}

func (w *ruleWalk) refusedWith(err error) {
	if errors.Is(err, kernel.ErrUnrestored) {
		w.row = w.asked
	}
	w.refused(!w.handedBack && !errors.Is(err, kernel.ErrUnrestored))
	// The way back can be pending in its turn.
	w.pending = pendingOf(w.c) != nil
}

func (w *ruleWalk) refuseDevice(refuses bool) {
	w.dev.set = nil
	if refuses {
		size := w.dev.size
		w.dev.set = func(mtu int) error {
			if mtu != size {
				return errRuleDevice
			}
			return nil
		}
	}
}

// ends finishes the turn under way, and with it what waits for its answer.
func (w *ruleWalk) ends(good bool, refusal error) {
	turn := w.k.turn
	if turn == nil {
		return
	}
	w.note("a turn on %s ends, good %t, refusing %v", turn.table.state.name, good, refusal)
	if turn.done == nil {
		w.finish(good, nil)
		return
	}
	held := pendingOf(w.c)
	if held == nil || held.answer != (<-chan error)(turn.done) {
		w.fail("%s: no reload waits for the answer", w.told())
	}
	restoring := held.refusal != nil
	w.refuseDevice(w.device)
	w.finish(refusal == nil, refusal)
	for answered := time.Now(); ; {
		next := pendingOf(w.c)
		if next == nil {
			break
		}
		if time.Since(answered) > convergeBudget {
			w.fail("%s: the reload is still pending %v behind its answer", w.told(), convergeBudget)
		}
		if next.answer != held.answer {
			// The last table or the way back is owed an answer now.
			w.refuseDevice(false)
			if next.refusal != nil && !restoring {
				w.refusedWith(next.refusal)
			}
			return
		}
		time.Sleep(10 * time.Microsecond)
	}
	w.refuseDevice(false)
	status := w.c.lateReload.Load()
	switch {
	case restoring:
		w.pending = false
		if refusal != nil {
			w.closes(&w.rule)
			w.cost, w.row = w.asked, w.asked
		}
	case status.State == control.ReloadApplied:
		w.accepted()
	default:
		w.refused(refusal != nil && !errors.Is(refusal, kernel.ErrUnrestored) && !w.handedBack)
	}
	w.reads()
}

// blocks has another program keep each turn from writing the kill switch, and lets go of it.
func (w *ruleWalk) blocks(on bool) {
	if w.blocked != on {
		w.note("another program holds the kill switch %t", on)
		w.blocked = on
	}
}

// strays has a step fail that no request waits for, in each turn until it does not.
func (w *ruleWalk) strays(on bool) {
	if w.astray != on {
		w.note("another program takes a lookup %t", on)
		w.astray = on
	}
}

// halves has each turn that fails do so at a route alone, with its rules in, and at both.
func (w *ruleWalk) halves(on bool) {
	if w.ruled != on {
		w.note("a turn that fails has its rules in %t", on)
		w.ruled = on
	}
}

// clears takes out what a refused table left.
func (w *ruleWalk) clears() {
	if w.k.left {
		w.note("what the refused table left is taken out")
		w.k.left = false
	}
}

func (w *ruleWalk) turns(good bool) {
	w.starts(true)
	w.ends(good, nil)
	w.publishes()
}

func (w *ruleWalk) starts(adopts bool) {
	if w.k.turn == nil && w.k.made == nil {
		w.note("a turn begins, takes what is queued %t", adopts)
		w.begin(adopts)
	}
}

func (w *ruleWalk) publishes() {
	if w.k.made != nil {
		w.note("its report is published")
		w.publishTurn()
	}
}

func (w *ruleWalk) reading() {
	if !w.pending {
		w.note("the client reads")
		w.reads()
		w.publish()
		w.tells()
	}
}

// lost says that the reconciler neither has the table of the last request nor
// will have it.
func (w *ruleWalk) lost() bool {
	if w.k.table.number == w.rule.number {
		return false
	}
	for _, turn := range []*ruleTurn{w.k.queued, w.k.turn} {
		for ; turn != nil; turn = turn.first {
			if turn.table.number == w.rule.number {
				return false
			}
		}
	}
	return true
}

// tells holds what the node says of such a request to a report that counts: the
// request names the reload that cost it its table, and the status the last one
// whose end it keeps, which is that one until another is refused.
func (w *ruleWalk) tells() {
	w.c.reloadMu.Lock()
	defer w.c.reloadMu.Unlock()
	if w.ended || !w.c.steeringPending || w.k.seen.run != w.k.run {
		return
	}
	waits, late := w.c.exitWaits.Load(), w.c.lateReload.Load()
	says := waits != nil && strings.Contains(waits.cause, "took the place of its cap.table")
	if lost := w.lost(); says != lost || lost && (late == nil || late.State != control.ReloadRefused || !late.Since.Equal(w.row) ||
		strings.HasSuffix(late.Error, "hands over again") != w.row.Equal(w.cost)) {
		w.fail("%s: the request waits for %+v and the status keeps %+v, with its table lost %t to the reload of %v and the last end kept that of %v", w.told(), waits, late, lost, w.cost, w.row)
	}
}

// reloadsSame reloads the file in force, which hands over a table no turn can
// apply any more.
func (w *ruleWalk) reloadsSame() {
	if w.pending || w.ended {
		return
	}
	w.note("reloads the same file")
	lost := w.lost()
	w.reload(w.rule.asked, ruleOrdinary, ruleOrdinary, false, func(*config.Config) {})
	if lost && w.handed == 0 {
		w.fail("%s: the lost table was not handed over again", w.told())
	}
}

func (w *ruleWalk) verb(name string, ask func(context.Context) error) {
	w.note("%s", name)
	if err := ask(context.Background()); err != nil {
		w.fail("%s: %v", w.told(), err)
	}
	w.interrupted()
}

func (w *ruleWalk) goesDown() {
	if !w.down {
		w.verb("down", func(ctx context.Context) error { _, err := w.c.Down(ctx); return err })
		w.down = true
	}
}

func (w *ruleWalk) goesUp() {
	if w.down && !w.pending {
		w.verb("up", func(ctx context.Context) error { _, err := w.c.Up(ctx); return err })
		w.down = false
	}
}

func (w *ruleWalk) disables() {
	w.verb("disable", func(ctx context.Context) error {
		_, err := w.c.SetSubsystem(ctx, control.SubsystemReconciler, false)
		return err
	})
	w.disabled = true
}

func (w *ruleWalk) enables() {
	if w.disabled && !w.down && !w.pending {
		w.verb("enable", func(ctx context.Context) error {
			_, err := w.c.SetSubsystem(ctx, control.SubsystemReconciler, true)
			return err
		})
		w.disabled = false
	}
}

// stops is the end of the daemon, behind which the client publishes nothing.
func (w *ruleWalk) stops() {
	w.note("the daemon stops")
	within(w.t, "the stop", w.c.BeginStop)
	for _, r := range []*ruleTun{&w.rule, &w.before} {
		if r.carries != nil {
			r.open, r.carries = false, nil
		}
	}
	if w.pending {
		w.refused(false)
		w.closes(&w.rule)
	}
	for _, turn := range []*ruleTurn{w.k.queued, w.k.turn} {
		if turn != nil {
			turn.done = nil
		}
	}
	w.ended = true
}

// check holds the tun to the rule, and what leaves by it to the state in force
// or the one asked for.
func (w *ruleWalk) check() {
	if w.wrong != "" {
		w.fail("%s", w.wrong)
	}
	by := w.by()
	if want := w.rule.by(); by != want {
		w.fail("%s: the tun steers to %q, want %q", w.told(), by, want)
	}
	if by != "" && w.k.left && !w.staysOpen() {
		w.fail("%s: the tun steers to %q beside what a refused table left", w.told(), by)
	}
	if by != "" && len(w.k.leads) != 0 && by != w.rule.asked.by && !(w.k.force.leads && by == w.k.force.by) {
		w.fail("%s: the host's traffic leaves by %s, with %q in force and %s asked for", w.told(), by, w.k.force.name, w.rule.asked.name)
	}
	if by == "the mesh" && w.rule.carries == nil && w.rule.asked.unasked() && len(w.k.leads) != 0 {
		w.fail("%s: with no exit asked for the host's traffic of %v leaves by the mesh's own choice", w.told(), w.k.leads)
	}
	w.c.reloadMu.Lock()
	size, budget, sessions := w.dev.size, w.c.tunBudget, sameExitPath(w.c.sessions.steering, w.c.Mesh.Steering())
	settled, carries := w.c.settled, w.c.carries != ""
	w.c.reloadMu.Unlock()
	if w.pending || w.ended {
		// The steps of a reload that waits are not committed, and the daemon's end leaves the device to its closing.
		return
	}
	if settled != w.rule.settled || carries != (w.rule.carries != nil) {
		w.fail("%s: the client counts the request as settled %t and the exit before it as carried %t, want %t and %t",
			w.told(), settled, carries, w.rule.settled, w.rule.carries != nil)
	}
	if size != budget {
		w.fail("%s: the next reload would plan from %d bytes on a tun of %d", w.told(), budget, size)
	}
	if !sessions {
		w.fail("%s: a session would search under another exit than the tun steers to", w.told())
	}
}

// step takes one step that draw decides on, and a request in it is for one of states.
func (w *ruleWalk) step(draw func(int) int, states []ruleState) {
	switch n := draw(38); {
	case n >= 35:
		w.halves(!w.ruled)
	case n >= 33:
		w.slows(!w.slow)
	case n >= 30:
		w.drained()
	case n >= 29:
		w.clears()
	case n >= 26:
		w.strays(!w.astray)
	case n >= 20:
		w.blocks(!w.blocked)
	case n < 6:
		how := []ruleHow{ruleOrdinary, ruleOrdinary, ruleOrdinary, ruleJudged, ruleJudged, rulePending, rulePending, ruleRefused, ruleUnrestored, ruleUnrestored, ruleNotTaken}[draw(11)]
		back := []ruleHow{ruleOrdinary, ruleOrdinary, rulePending, ruleNotTaken}[draw(4)]
		if back == rulePending && how == ruleOrdinary {
			// A table that is owed no answer has none owed to the one before it either.
			how = ruleJudged
		}
		w.asks(states[draw(len(states))], how, back, draw(6) == 0)
	case n < 8:
		w.starts(draw(4) != 0)
	case n < 10:
		w.ends(draw(3) != 0, w.answer(draw(4)))
	case n < 11:
		w.publishes()
	case n < 14:
		w.turns(draw(3) != 0)
	case n < 16:
		w.reading()
	case n < 17 && !w.down:
		w.goesDown()
	case n < 17:
		w.goesUp()
	case n < 18 && !w.disabled:
		w.disables()
	case n < 18:
		w.enables()
	default:
		w.reloadsSame()
	}
	w.check()
}

// answer is a refusal where the turn under way owes an answer.
func (w *ruleWalk) answer(n int) error {
	if w.k.turn == nil || w.k.turn.done == nil {
		return nil
	}
	switch n {
	case 0:
		return errRuleTable
	case 1:
		return fmt.Errorf("%w: a route stayed", kernel.ErrUnrestored)
	}
	return nil
}

// comesTo has the walk end in state with nothing in the way. reads says that the client reads a good turn ahead of the request for it.
func (w *ruleWalk) comesTo(state ruleState, reads bool) {
	w.blocks(false)
	w.clears()
	w.slows(false)
	w.drained()
	for range 6 {
		w.ends(true, nil)
		w.publishes()
		w.turns(true)
		w.goesUp()
		w.enables()
		w.check()
	}
	if reads {
		// Unless its table is lost, nothing is in the way of the last request any more, and what it had the tun refuse ends with nothing more asked for.
		w.reading()
		w.check()
	}
	w.asks(state, ruleOrdinary, ruleOrdinary, false)
	w.check()
	w.turns(true)
	w.turns(true)
	w.reading()
	w.check()
	w.c.reloadMu.Lock()
	defer w.c.reloadMu.Unlock()
	if w.by() != state.by || !w.c.settled || w.c.steeringPending || w.c.carries != "" {
		w.fail("%s: the node does not settle on %s", w.told(), state.name)
	}
}

func ruleHistory(t *testing.T, draw func(int) int, steps int, fail func(string, ...any)) {
	t.Helper()
	states, asked := slices.DeleteFunc(ruleStates(), func(s ruleState) bool { return s.saved != nil }), ruleStates()
	if draw(4) == 0 {
		// The rule for a node that no exit led into the tun is seldom met in a walk through all states.
		states = slices.DeleteFunc(states, ruleState.catches)
		asked = states
	}
	w := newRuleWalk(t, states[draw(len(states))], fail)
	w.history = []string{w.rule.asked.name}
	w.check()
	w.slows(draw(2) == 0)
	for range steps {
		w.step(draw, asked)
	}
	if draw(3) != 0 {
		w.comesTo(ruleStateOf([]string{"off", "auto", "near", "far"}[draw(4)]), draw(2) == 0)
		return
	}
	w.stops()
	w.check()
	for range 3 {
		w.turns(draw(2) == 0)
		w.publish()
		w.check()
	}
}

// The tun lets a default out by the exit of the last request, once a report
// that came behind it and behind each stop and start says that it is in force,
// and by a settled one that is left for direct egress until then.
func TestTunFollowsTheRuleThroughAnyHistory(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		draw := func(n int) int { return hegel.Draw(ht, hegel.Integers(0, n-1)) }
		// A history that fails is tried again in thousands of shorter ones, and what one holds goes with its own test.
		var ended any
		whole := t.Run("history", func(t *testing.T) {
			defer func() {
				if ended = recover(); ended != nil {
					if _, crashed := ended.(runtime.Error); crashed {
						panic(ended)
					}
				}
			}()
			ruleHistory(t, draw, hegel.Draw(ht, pbt.Spanning(1, 24)), ht.Fatalf)
		})
		switch {
		case ended != nil:
			// hegel ends a case by a panic, which has to reach it
			panic(ended)
		case !whole:
			ht.FailNow()
		}
	})
}

// Histories in which the tun could send a default by an exit that is neither in
// force nor asked for.
func TestTunFollowsTheRuleThroughNamedHistories(t *testing.T) {
	asks := func(w *ruleWalk, name string) {
		w.asks(ruleStateOf(name), ruleOrdinary, ruleOrdinary, false)
		w.check()
	}
	reads := func(w *ruleWalk) { w.reading(); w.check() }
	turns := func(w *ruleWalk, good bool) { w.turns(good); w.check() }
	// asksNarrower leaves the exit in a reload that moves the device too, and is pending.
	asksNarrower := func(w *ruleWalk, name string) {
		next := ruleStateOf(name)
		w.note("asks for %s with a smaller link.mtu", name)
		w.reload(next, rulePending, ruleOrdinary, false, func(cfg *config.Config) {
			cfg.Cap.Exit, cfg.Link.MTU = next.block, uint16(cfg.Link.SessionMTU()-20)
			publishTable(cfg)
		})
		w.check()
	}
	// applied reloads the same file, for which nothing is left to hand over.
	applied := func(w *ruleWalk) {
		if w.reloadsSame(); w.handed != 0 {
			t.Fatalf("%s: a table that is in was handed over again", w.told())
		}
	}
	moved := func(w *ruleWalk, before int) {
		if len(w.dev.writes) == before {
			t.Fatalf("%s: the device did not move", w.told())
		}
	}
	for _, tc := range []struct {
		name, start string
		steps       func(w *ruleWalk)
		// the tun then steers to waits, and to ends once a turn on the last request has reported
		waits, ends string
	}{
		{"auto is given up before it went in", "off", func(w *ruleWalk) {
			asks(w, "auto")
			turns(w, false)
			reads(w)
			asks(w, "none")
			turns(w, false)
			reads(w)
		}, "", "the mesh"},
		{"auto is given up for no exit at all", "off", func(w *ruleWalk) {
			asks(w, "auto")
			turns(w, false)
			reads(w)
			asks(w, "off")
			reads(w)
		}, "", "the mesh"},
		{"a pass puts in an exit, none reads it, and it is left", "off", func(w *ruleWalk) {
			asks(w, "near")
			turns(w, true)
			asks(w, "none")
		}, "near", "the mesh"},
		{"a pass puts in off, and none reads it", "far", func(w *ruleWalk) {
			asks(w, "off")
			turns(w, true)
			asks(w, "near")
			turns(w, false)
			reads(w)
		}, "", "near"},
		{"an exit goes down, comes up on failing passes and is left", "near", func(w *ruleWalk) {
			w.goesDown()
			w.check()
			turns(w, true)
			w.goesUp()
			w.check()
			turns(w, false)
			reads(w)
			asks(w, "far")
			turns(w, false)
			reads(w)
		}, "", "far"},
		{"an exit goes down, is left and comes up on failing passes", "near", func(w *ruleWalk) {
			w.goesDown()
			turns(w, true)
			asks(w, "far")
			w.goesUp()
			turns(w, false)
			reads(w)
		}, "", "far"},
		{"a failed pass overwrites the report of the good one", "near", func(w *ruleWalk) {
			asks(w, "far")
			turns(w, true)
			turns(w, false)
			reads(w)
		}, "", "far"},
		{"the report of off is from before a table that stayed", "off", func(w *ruleWalk) {
			w.asks(ruleStateOf("auto"), ruleUnrestored, ruleOrdinary, false)
			w.check()
			reads(w)
			w.publishes()
			reads(w)
			w.clears()
		}, "", "the mesh"},
		{"good turns leave what a refused table left, which outlasts a stop", "near", func(w *ruleWalk) {
			w.asks(ruleStateOf("far"), ruleUnrestored, ruleOrdinary, false)
			for _, ask := range []func(){w.publishes, w.goesDown, w.goesUp} {
				ask()
				turns(w, true)
				reads(w)
			}
			w.clears()
		}, "", "near"},
		{"so does one that kept the exit", "near", func(w *ruleWalk) {
			w.asks(ruleStateOf("near"), ruleUnrestored, ruleOrdinary, false)
			w.check()
			w.publishes()
			turns(w, true)
			reads(w)
			w.clears()
		}, "", "near"},
		{"so does the last of 2 tables behind one that has yet to take the exit out", "near", func(w *ruleWalk) {
			asks(w, "none")
			w.asks(ruleStateOf("off"), ruleUnrestored, ruleOrdinary, false)
			if !w.handedBack {
				t.Fatalf("%s: no table went back", w.told())
			}
			w.check()
			w.publishes()
			turns(w, true)
			reads(w)
			w.clears()
		}, "", "the mesh"},
		{"the table before one that kept the exit goes back", "near", func(w *ruleWalk) {
			w.asks(ruleStateOf("near"), ruleOrdinary, ruleOrdinary, true)
			if !w.handedBack {
				t.Fatalf("%s: no table went back", w.told())
			}
		}, "near", "near"},
		{"the table before one that kept the exit is not taken back", "near", func(w *ruleWalk) {
			w.asks(ruleStateOf("near"), ruleOrdinary, ruleNotTaken, true)
			w.check()
			turns(w, true)
			reads(w)
			w.reloadsSame()
		}, "", "near"},
		{"the table before one that kept the exit is refused in its turn", "near", func(w *ruleWalk) {
			w.asks(ruleStateOf("near"), ruleJudged, rulePending, true)
			w.check()
			w.publishes()
			w.starts(true)
			w.ends(false, errRuleTable)
			w.check()
			turns(w, true)
			turns(w, true)
			reads(w)
			w.reloadsSame()
		}, "", "near"},
		{"another program takes a lookup and nothing is left of a refused table", "near", func(w *ruleWalk) {
			w.strays(true)
			w.asks(ruleStateOf("far"), ruleUnrestored, ruleOrdinary, false)
			w.publishes()
			turns(w, true)
			reads(w)
			w.clears()
		}, "", "near"},
		{"the kill switch before direct egress stays behind a filter that is apart", "near", func(w *ruleWalk) {
			w.c.reloadMu.Lock()
			w.c.tableApart = true
			w.c.reloadMu.Unlock()
			w.strays(true)
			asks(w, "off")
		}, "near", "the mesh"},
		{"the report of a stop comes behind the start", "auto", func(w *ruleWalk) {
			asks(w, "off")
			w.goesDown()
			w.starts(true)
			w.goesUp()
			w.ends(true, nil)
			w.publishes()
			reads(w)
		}, "", "the mesh"},
		{"a settled exit is left for the uplink", "near", func(w *ruleWalk) {
			asks(w, "none")
			turns(w, false)
			reads(w)
		}, "near", "the mesh"},
		{"a settled exit is left for no exit at all", "near", func(w *ruleWalk) {
			asks(w, "off")
			turns(w, false)
			reads(w)
		}, "near", "the mesh"},
		{"a settled exit is left for a hold under uplink", "near", func(w *ruleWalk) {
			asks(w, "held under uplink")
			turns(w, false)
			reads(w)
		}, "near", ""},
		{"a settled exit is left for a hold", "near", func(w *ruleWalk) { asks(w, "held") }, "", ""},
		{"a second request ends that", "near", func(w *ruleWalk) {
			asks(w, "off")
			asks(w, "far")
		}, "", "far"},
		{"a stop ends that", "near", func(w *ruleWalk) {
			asks(w, "off")
			w.goesDown()
			w.check()
			w.goesUp()
		}, "", "the mesh"},
		{"that is asked for again and the daemon stops", "auto", func(w *ruleWalk) {
			asks(w, "off")
			turns(w, false)
			reads(w)
			asks(w, "off")
			w.stops()
		}, "", ""},
		{"that exit is not back with a table that is refused", "near", func(w *ruleWalk) {
			asks(w, "none")
			w.asks(ruleStateOf("far"), ruleRefused, ruleOrdinary, false)
		}, "", ""},
		{"each stop and start refuses before the reconciler hears of it", "near under uplink", func(w *ruleWalk) {
			for _, ask := range []func(){w.goesDown, w.goesUp, w.disables, w.enables} {
				turns(w, true)
				reads(w)
				ask()
				w.check()
			}
		}, "", "near"},
		{"a refused table comes behind one no turn has taken", "near", func(w *ruleWalk) {
			asks(w, "far")
			w.asks(ruleStateOf("auto"), rulePending, ruleOrdinary, false)
			turns(w, true)
			w.starts(true)
			w.ends(false, errRuleTable)
			w.check()
			w.publishes()
			turns(w, true)
			reads(w)
			applied(w)
		}, "far", "far"},
		{"so does one that is refused within the wait", "near", func(w *ruleWalk) {
			asks(w, "far")
			w.asks(ruleStateOf("auto"), ruleRefused, ruleOrdinary, false)
			w.check()
			w.publishes()
			turns(w, true)
			reads(w)
			applied(w)
		}, "far", "far"},
		{"the way back is refused in its turn", "near", func(w *ruleWalk) {
			w.asks(ruleStateOf("far"), ruleJudged, rulePending, true)
			w.publishes()
			w.starts(true)
			w.ends(false, errRuleTable)
			turns(w, true)
			turns(w, true)
			reads(w)
			w.reloadsSame()
		}, "", "near"},
		{"a pending reload is refused behind a lost table", "near", func(w *ruleWalk) {
			w.asks(ruleStateOf("far"), ruleJudged, ruleNotTaken, true)
			w.asks(ruleStateOf("far"), rulePending, ruleOrdinary, false)
			w.publishes()
			w.starts(true)
			w.ends(false, errRuleTable)
			w.publishes()
			turns(w, true)
			reads(w)
			w.reloadsSame()
		}, "", "near"},
		{"a pending reload is refused behind a lost table no report has told of", "near", func(w *ruleWalk) {
			w.asks(ruleStateOf("far"), ruleJudged, ruleNotTaken, true)
			w.disables()
			w.enables()
			w.publishes()
			w.asks(ruleStateOf("far"), rulePending, ruleOrdinary, false)
			w.starts(true)
			w.ends(false, errRuleTable)
			w.publishes()
			turns(w, true)
			reads(w)
			w.reloadsSame()
		}, "", "near"},
		{"a reload is refused within its wait behind a lost table", "near", func(w *ruleWalk) {
			w.asks(ruleStateOf("far"), ruleJudged, ruleNotTaken, true)
			turns(w, true)
			reads(w)
			w.asks(ruleStateOf("far"), ruleUnrestored, ruleOrdinary, false)
			w.publishes()
			turns(w, true)
			reads(w)
			w.clears()
			w.reloadsSame()
		}, "", "near"},
		{"a table goes back behind a lost one", "near under uplink", func(w *ruleWalk) {
			w.asks(ruleStateOf("near"), ruleOrdinary, ruleNotTaken, true)
			w.check()
			turns(w, true)
			reads(w)
			w.asks(ruleStateOf("far"), ruleOrdinary, ruleOrdinary, true)
			w.starts(false)
			w.ends(true, nil)
			w.publishes()
			reads(w)
		}, "", "near"},
		{"a settled exit is left for no exit at all with the tun full", "near", func(w *ruleWalk) {
			w.slows(true)
			asks(w, "off")
			turns(w, true)
			reads(w)
		}, "near", "the mesh"},
		{"no exit at all goes down and comes up", "off", func(w *ruleWalk) {
			w.slows(true)
			for _, ask := range []func(){w.goesDown, w.goesUp} {
				ask()
				turns(w, true)
				reads(w)
			}
		}, "the mesh", "the mesh"},
		{"an exit is left for no exit at all by a pass that fails at a route", "near", func(w *ruleWalk) {
			w.halves(true)
			asks(w, "off")
			turns(w, false)
			reads(w)
		}, "the mesh", "the mesh"},
		{"an exit is left for no exit at all by a pass that fails at a rule", "near", func(w *ruleWalk) {
			asks(w, "off")
			turns(w, false)
			reads(w)
		}, "near", "the mesh"},
		{"no exit at all goes down and comes up while each pass fails", "off", func(w *ruleWalk) {
			for _, ask := range []func(){w.goesDown, w.goesUp} {
				ask()
				turns(w, false)
				reads(w)
			}
		}, "the mesh", "the mesh"},
		{"an exit is left for no exit at all, which goes down and comes up with the tun full", "near", func(w *ruleWalk) {
			w.slows(true)
			asks(w, "off")
			for _, ask := range []func(){w.goesDown, w.goesUp} {
				ask()
				turns(w, true)
				reads(w)
			}
		}, "", "the mesh"},
		{"an exit is refused behind no exit at all with the tun full", "off", func(w *ruleWalk) {
			w.slows(true)
			w.asks(ruleStateOf("near"), ruleRefused, ruleOrdinary, false)
			w.check()
			w.publishes()
			turns(w, true)
			reads(w)
		}, "", "the mesh"},
		{"a drain counts for the request it began behind", "near", func(w *ruleWalk) {
			w.slows(true)
			asks(w, "off")
			turns(w, true)
			reads(w)
			asks(w, "far")
			asks(w, "off")
			turns(w, true)
			w.drained()
			reads(w)
		}, "", "the mesh"},
		{"a failed pass ends the drain before it", "near", func(w *ruleWalk) {
			w.slows(true)
			asks(w, "off")
			turns(w, true)
			reads(w)
			turns(w, false)
			reads(w)
			w.drained()
			turns(w, true)
			reads(w)
		}, "near", "the mesh"},
		{"a held choice is left with the tun full", "none", func(w *ruleWalk) {
			asks(w, "held")
			turns(w, true)
			reads(w)
			w.slows(true)
			asks(w, "off")
			turns(w, true)
			reads(w)
		}, "", "the mesh"},
		{"a held choice under uplink is left with the tun full", "none", func(w *ruleWalk) {
			asks(w, "held under uplink")
			turns(w, true)
			reads(w)
			w.slows(true)
			asks(w, "off")
			turns(w, true)
			reads(w)
		}, "", "the mesh"},
		{"auto needs no drain", "near", func(w *ruleWalk) {
			w.slows(true)
			asks(w, "auto")
			turns(w, true)
			reads(w)
		}, "the mesh", "the mesh"},
		{"an exit needs no drain", "off", func(w *ruleWalk) {
			w.slows(true)
			asks(w, "near")
			turns(w, true)
			reads(w)
		}, "near", "near"},
		{"the kill switch is late", "near", func(w *ruleWalk) {
			w.blocks(true)
			asks(w, "far")
			turns(w, true)
			reads(w)
			w.blocks(false)
			w.starts(true)
			w.ends(true, nil)
			reads(w)
		}, "", "far"},
		{"an exit goes in from no exit without the kill switch", "off", func(w *ruleWalk) {
			w.blocks(true)
			asks(w, "auto")
			turns(w, true)
			reads(w)
			w.blocks(false)
		}, "", "the mesh"},
		{"an exit comes up without the kill switch", "near", func(w *ruleWalk) {
			w.goesDown()
			turns(w, true)
			w.blocks(true)
			w.goesUp()
			turns(w, true)
			reads(w)
			w.blocks(false)
		}, "", "near"},
		{"the kill switch of a settled exit is lost and that is left", "near", func(w *ruleWalk) {
			w.blocks(true)
			turns(w, true)
			reads(w)
			asks(w, "off")
		}, "", "the mesh"},
		{"an exit under uplink needs no kill switch", "near", func(w *ruleWalk) {
			w.blocks(true)
			asks(w, "near under uplink")
			turns(w, true)
			reads(w)
		}, "near", "near"},
		{"a refused table leaves the kill switch of the one before to a report", "near", func(w *ruleWalk) {
			w.asks(ruleStateOf("far"), ruleRefused, ruleOrdinary, false)
			w.check()
			w.publishes()
			reads(w)
		}, "", "near"},
		{"a stop comes ahead of the refusal of a pending request", "near", func(w *ruleWalk) {
			w.asks(ruleStateOf("far"), rulePending, ruleOrdinary, false)
			w.starts(true)
			w.goesDown()
			w.check()
			w.ends(false, errRuleTable)
			w.publishes()
			reads(w)
		}, "", "near"},
		{"a stop comes ahead of the refusal that leaves an exit under uplink", "near under uplink", func(w *ruleWalk) {
			w.asks(ruleStateOf("far"), rulePending, ruleOrdinary, false)
			w.starts(true)
			w.goesDown()
			w.check()
			w.ends(false, errRuleTable)
			w.check()
			w.publishes()
			reads(w)
		}, "", "near"},
		{"a stop comes ahead of the answer that moves the device and takes a settled exit out", "near", func(w *ruleWalk) {
			asksNarrower(w, "none")
			w.starts(true)
			w.goesDown()
			w.check()
			moves := len(w.dev.writes)
			w.ends(true, nil)
			moved(w, moves)
			w.check()
			w.publishes()
			w.starts(true)
			w.ends(true, nil)
		}, "", "the mesh"},
		{"a stop comes ahead of the refusal of the last of 2 tables, which moves the device back", "near", func(w *ruleWalk) {
			asksNarrower(w, "off")
			w.starts(true)
			w.ends(true, nil)
			w.publishes()
			w.starts(true)
			w.goesDown()
			w.check()
			moves := len(w.dev.writes)
			w.ends(false, errRuleTable)
			moved(w, moves)
			w.check()
			w.publishes()
		}, "", "near"},
		{"a stop comes ahead of the refusal of the same request again", "near", func(w *ruleWalk) {
			asks(w, "off")
			turns(w, false)
			w.asks(ruleStateOf("off"), rulePending, ruleOrdinary, false)
			w.starts(true)
			w.goesDown()
			w.check()
			w.ends(false, errRuleTable)
			w.publishes()
			reads(w)
		}, "", "the mesh"},
		{"an exit that a failed pass left unsettled is left", "near", func(w *ruleWalk) {
			turns(w, false)
			reads(w)
			asks(w, "off")
		}, "", "the mesh"},
		{"the same is asked for again", "near", func(w *ruleWalk) {
			asks(w, "near")
			turns(w, false)
			reads(w)
		}, "near", "near"},
		{"no exit is asked for again", "off", func(w *ruleWalk) {
			asks(w, "off")
			turns(w, false)
			reads(w)
		}, "the mesh", "the mesh"},
		{"a held choice is left for no exit at all, and a reload behind it is refused ahead of any pass", "near", func(w *ruleWalk) {
			asks(w, "held under uplink")
			turns(w, true)
			reads(w)
			asks(w, "off")
			w.asks(ruleStateOf("none"), ruleOrdinary, ruleOrdinary, true)
			w.check()
			w.opensAlone()
		}, "the mesh", "the mesh"},
		{"no exit is asked for, and the device refuses a pending reload whose table went in", "off", func(w *ruleWalk) {
			w.asks(ruleStateOf("none"), rulePending, ruleOrdinary, true)
			w.starts(true)
			w.ends(true, nil)
			w.check()
			w.publishes()
		}, "the mesh", "the mesh"},
		{"the fallback alone changes", "near", func(w *ruleWalk) { asks(w, "near under uplink") }, "", "near"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newRuleWalk(t, ruleStateOf(tc.start), t.Fatalf)
			tc.steps(w)
			w.check()
			if got := w.by(); got != tc.waits {
				t.Fatalf("%s: the tun steers to %q, want %q", w.told(), got, tc.waits)
			}
			turns(w, true)
			w.drained()
			reads(w)
			if w.pending {
				t.Fatalf("%s: a reload is still pending", w.told())
			}
			if got := w.by(); got != tc.ends {
				t.Fatalf("%s: the tun steers to %q, want %q", w.told(), got, tc.ends)
			}
		})
	}
}
