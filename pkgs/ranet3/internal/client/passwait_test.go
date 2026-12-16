// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/babel"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

// spentWait gives every wait of c for the reconciler's passes a budget that has ended
func spentWait(c *Client) {
	c.passes = func() (context.Context, context.CancelFunc) {
		ctx, cancel := context.WithCancelCause(context.Background())
		cancel(errPassWait)
		return ctx, func() {}
	}
}

// endlessWait gives every wait of c for the reconciler's passes no end of its own, so only a down or a disable ends one
func endlessWait(c *Client) {
	c.passes = func() (context.Context, context.CancelFunc) { return context.WithCancel(context.Background()) }
}

// reloadEvents follows the daemon.reload events of bus from here on
func reloadEvents(t *testing.T, bus *events.Bus) <-chan control.Delivery {
	t.Helper()
	_, following := bus.Subscribe(func(kind, _ string, _ []slog.Attr) bool { return kind == "daemon.reload" }, 0)
	t.Cleanup(following.Close)
	return following.C()
}

// nextReload waits for the next daemon.reload event and for the goroutine that emitted it to let go of the node
// it returns the event's attributes and whether a reload is pending then
func nextReload(c *Client, following <-chan control.Delivery) (map[string]string, bool) {
	delivery := <-following
	c.reloadMu.Lock()
	pending := c.pending != nil
	c.reloadMu.Unlock()
	return delivery.Event.Attrs, pending
}

// heldReload is a node whose reload answered pending, with the answer the reconciler owes its cap.table
type heldReload struct {
	c          *Client
	path       string
	reconciler *reconcilerStandIn
	old        *config.Config
	answer     chan error
	following  <-chan control.Delivery
}

// pendingReloadOf has a node reload a file that moves cap.table and the announcements under a wait that has ended, with the
// reconciler owing the table an answer, and holds the node to the pending answer
// prepare changes the node, its stand-in and the file before the reload
func pendingReloadOf(t *testing.T, prepare func(*Client, *reconcilerStandIn, *config.Config)) *heldReload {
	t.Helper()
	c, path, reconciler, bus := reloadOf(t, func(old *config.Config) { old.Cap.Table = &kernel.Table{} })
	held := &heldReload{c: c, path: path, reconciler: reconciler, answer: make(chan error, 1)}
	reconciler.answers = []chan error{held.answer}
	c.SetReconciler(Reconciler{Table: reconciler.setTable, Enable: func(context.Context, bool) error { return nil }, DropHold: func() {}})
	next := *c.config()
	next.Cap.Table = &kernel.Table{Reconcile: schema.Duration(time.Minute)}
	next.Cap.Route = &babel.Routes{Announce: announce("fd00:9::/64")}
	if prepare != nil {
		prepare(c, reconciler, &next)
	}
	held.old = c.config()
	writeConfig(t, path, &next)
	c.SetConfigPath(path)
	spentWait(c)
	held.following = reloadEvents(t, bus)
	result, err := c.Reload(context.Background())
	if err != nil || len(result.Acted) != 0 || len(result.Missed) != 1 || result.Missed[0].Entry != path || !strings.Contains(result.Detail, "pending") {
		t.Fatalf("the reload that outlasted its wait answered %+v and %v, want its file missed as pending", result, err)
	}
	if attrs, pending := nextReload(c, held.following); !pending || attrs["state"] != control.ReloadPending || attrs["path"] != path || attrs["err"] != "" || attrs["applied"] != "" {
		t.Fatalf("the pending reload was recorded as %v with a reload pending %t", attrs, pending)
	}
	status := c.Status().Reload
	if status == nil || status.State != control.ReloadPending || status.Path != path || status.Since.IsZero() || !status.At.IsZero() {
		t.Fatalf("the status shows the pending reload as %+v", status)
	}
	if handed := reconciler.firstHanded(); status.Since.After(handed) {
		t.Fatalf("the status dates the pending reload at %s, after the reconciler was handed its cap.table at %s, want the reload's start", status.Since, handed)
	}
	held.unmoved(t)
	return held
}

// unmoved holds that the node serves what it served before the reload
func (h *heldReload) unmoved(t *testing.T) {
	t.Helper()
	if h.c.config() != h.old {
		t.Error("the reload stored its configuration")
	}
	if got := h.c.speaker.Stats().Originated; got != 0 {
		t.Errorf("the reload announces %d prefixes", got)
	}
}

// refused holds that the status shows the reload refused for a reason holding each of reasons
func (h *heldReload) refused(t *testing.T, reasons ...string) {
	t.Helper()
	status := h.c.Status().Reload
	if status == nil || status.State != control.ReloadRefused || status.At.IsZero() {
		t.Fatalf("the status shows the reload as %+v, want it refused", status)
	}
	for _, reason := range reasons {
		if !strings.Contains(status.Error, reason) {
			t.Errorf("the status gives the refusal as %q, want it to hold %q", status.Error, reason)
		}
	}
}

// A reload whose wait for the reconciler ends first has applied nothing and says so. Its remaining steps run once the
// reconciler confirms its cap.table, and none of them where the reconciler refuses it or the node stops first. The status
// and an event carry each end.
func TestReloadThatOutlastsItsWaitEndsWithTheReconcilersAnswer(t *testing.T) {
	t.Run("the reconciler confirms", func(t *testing.T) {
		held := pendingReloadOf(t, nil)
		held.answer <- nil
		attrs, pending := nextReload(held.c, held.following)
		if pending || attrs["err"] != "" || attrs["state"] != "" || !strings.Contains(attrs["applied"], "cap.table") {
			t.Errorf("the confirmed reload was recorded as %v with a reload pending %t", attrs, pending)
		}
		if status := held.c.Status().Reload; status == nil || status.State != control.ReloadApplied || status.At.IsZero() || status.Error != "" {
			t.Errorf("the status shows the confirmed reload as %+v", status)
		}
		if stored := held.c.config().Cap.Table.Reconcile; stored != schema.Duration(time.Minute) || held.c.speaker.Stats().Originated != 1 {
			t.Errorf("the confirmed reload stores cap.table reconcile %s and announces %d prefixes", stored, held.c.speaker.Stats().Originated)
		}
	})
	// the reconciler puts its own table back before it refuses, or says in its refusal that it could not
	for name, refusal := range map[string]error{
		"the reconciler refuses with its table back":     errors.New("kernel: the pass could not stand the table"),
		"the reconciler refuses with its table not back": errors.New("kernel: sourced reload failed and owned kernel state could not be restored: write the mirror: no buffer space available"),
	} {
		t.Run(name, func(t *testing.T) {
			held := pendingReloadOf(t, nil)
			held.answer <- refusal
			attrs, pending := nextReload(held.c, held.following)
			if pending || attrs["err"] != refusal.Error() || attrs["stage"] != "retable" || attrs["applied"] != "" {
				t.Errorf("the refused reload was recorded as %v with a reload pending %t", attrs, pending)
			}
			held.refused(t, refusal.Error())
			held.unmoved(t)
			if got := held.reconciler.handed(); got != 1 {
				t.Errorf("the reconciler was handed %d tables, want the reload's alone, since the reconciler restores its own", got)
			}
			// the node published nothing, so the same file is a change again
			held.c.passes = nil
			if err := held.c.ReloadFrom(held.path); err != nil {
				t.Fatalf("the same reload once more was refused: %v", err)
			}
			if got := held.reconciler.handed(); got != 2 || held.c.config().Cap.Table.Reconcile != schema.Duration(time.Minute) {
				t.Errorf("the same reload once more handed the reconciler %d tables in all and stores reconcile %s", got, held.c.config().Cap.Table.Reconcile)
			}
			if status := held.c.Status().Reload; status != nil {
				t.Errorf("the status still shows %+v after a reload that ended within its wait", status)
			}
		})
	}
	// the reconciler's refusal keeps its reason beside a stop, and its confirmation there runs none of the reload's later steps
	judged := errors.New("kernel: the pass could not stand the table")
	for name, test := range map[string]struct {
		stop   func(*heldReload)
		reason string
	}{
		"the reconciler stops first": {func(held *heldReload) { held.answer <- kernel.ErrStopping },
			"this node stopped before the reconciler had judged the reload's cap.table"},
		"the reconciler confirms once the stop of the node has begun": {func(held *heldReload) { held.c.MarkStopping(); held.answer <- nil },
			"this node stopped before the rest of the reload ran"},
		"the reconciler refuses once the stop of the node has begun": {func(held *heldReload) { held.c.MarkStopping(); held.answer <- judged },
			judged.Error()},
	} {
		t.Run(name, func(t *testing.T) {
			held := pendingReloadOf(t, nil)
			test.stop(held)
			attrs, pending := nextReload(held.c, held.following)
			if pending || !strings.Contains(attrs["err"], test.reason) || attrs["applied"] != "" {
				t.Errorf("the reload a stop ended was recorded as %v with a reload pending %t, want the reason %q", attrs, pending, test.reason)
			}
			held.refused(t, test.reason)
			held.unmoved(t)
			if got := held.reconciler.handed(); got != 1 {
				t.Errorf("the reconciler was handed %d tables, want the reload's alone", got)
			}
		})
	}
}

// A pending reload whose later step fails hands the reconciler the table before, in that order, and is refused. Where the
// reconciler owes that table an answer too, the reload stays in the node's way until the answer has come.
func TestPendingReloadRefusedPastItsTableHandsTheTableBack(t *testing.T) {
	filter := errors.New("the antispoof filter refused the overlay")
	lost := errors.New("kernel: the table before did not stand")
	for _, test := range []struct {
		name string
		// back is the answer the table before is owed once it is asked for, and whether it is there at the handover
		back    error
		at      string
		reasons []string
	}{
		{"the table before is judged at once", nil, "handover", []string{filter.Error()}},
		{"the table before is judged later", nil, "later", []string{filter.Error()}},
		{"the table before cannot be put back", lost, "later", []string{filter.Error(), "could not be put back", lost.Error()}},
	} {
		t.Run(test.name, func(t *testing.T) {
			back := make(chan error, 1)
			var border *borderRecord
			held := pendingReloadOf(t, func(c *Client, reconciler *reconcilerStandIn, next *config.Config) {
				old := c.config()
				old.Overlay = overlayOf("192.0.2.0/24")
				border = &borderRecord{border: *old.Border()}
				c.SetBorder(border)
				next.Overlay = overlayOf("192.0.2.0/24", "198.51.100.0/24")
				reconciler.answers = append(reconciler.answers, back)
			})
			border.mu.Lock()
			border.refusal = filter
			border.mu.Unlock()
			if test.at == "handover" {
				back <- test.back
			}
			held.answer <- nil
			attrs, pending := nextReload(held.c, held.following)
			if !strings.Contains(attrs["err"], filter.Error()) || attrs["stage"] != "reborder" || attrs["applied"] != "" {
				t.Errorf("the reload refused past its table was recorded as %v", attrs)
			}
			held.reconciler.mu.Lock()
			tables := len(held.reconciler.tables)
			last := held.reconciler.tables[tables-1]
			held.reconciler.mu.Unlock()
			if tables != 2 || last.Reconcile != held.old.ReconcilerTable().Reconcile {
				t.Fatalf("the reconciler was handed %d tables, the last with reconcile %s, want the reload's and then the one before", tables, last.Reconcile)
			}
			if test.at == "later" {
				status := held.c.Status().Reload
				if !pending || status == nil || status.State != control.ReloadRestoring || !strings.Contains(status.Error, filter.Error()) {
					t.Fatalf("with the table before unanswered the status shows %+v and a reload pending %t", status, pending)
				}
				held.c.passes = nil
				if err := held.c.ReloadFrom(held.path); err == nil || !strings.Contains(err.Error(), "still waits for the reconciler") {
					t.Errorf("a reload while the table before is unanswered was answered %v, want it refused for the pending one", err)
				}
				back <- test.back
				attrs, pending = nextReload(held.c, held.following)
				if attrs["stage"] != "retable back" || !strings.Contains(attrs["err"], filter.Error()) {
					t.Errorf("the answer to the table before was recorded as %v", attrs)
				}
			}
			if pending {
				t.Error("the refused reload is still pending once the table before is answered")
			}
			held.refused(t, test.reasons...)
			held.unmoved(t)
			if got := border.Capability().Overlay; len(got) != 1 {
				t.Errorf("the filter holds the overlay %v, want the one before", got)
			}
		})
	}
}

// While a reload is pending a down and a disable of the reconciler go through at once, and a second reload, an up and an
// enable of the reconciler are refused by a message that names the pending reload
func TestPendingReloadRefusesWhatWouldWaitAndLetsAStopThrough(t *testing.T) {
	ctx := context.Background()
	held := pendingReloadOf(t, func(c *Client, _ *reconcilerStandIn, _ *config.Config) {
		if err := c.SetStateDir(t.TempDir()); err != nil {
			t.Fatal(err)
		}
	})
	c := held.c
	refusedFor := func(what string, err error, verb string) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "the reload of "+held.path) || !strings.Contains(err.Error(), "still waits for the reconciler") ||
			!strings.Contains(err.Error(), "cannot "+verb) || !strings.Contains(err.Error(), "ranet3 status") {
			t.Errorf("%s while a reload is pending was answered %v, want it refused for that reload", what, err)
		}
	}
	if _, err := c.SetSubsystem(ctx, control.SubsystemReconciler, false); err != nil {
		t.Fatalf("a disable of the reconciler while a reload is pending: %v", err)
	}
	_, err := c.SetSubsystem(ctx, control.SubsystemReconciler, true)
	refusedFor("an enable of the reconciler", err, "enable the reconciler")
	if c.subsystemRunning(control.SubsystemReconciler) {
		t.Error("the refused enable recorded the reconciler as running")
	}
	_, err = c.Reload(ctx)
	refusedFor("a second reload over the socket", err, "reload again")
	refusedFor("a second reload by the signal", c.ReloadFrom(held.path), "reload again")
	if _, err := c.Down(ctx); err != nil {
		t.Fatalf("a down while a reload is pending: %v", err)
	}
	_, err = c.Up(ctx)
	refusedFor("an up", err, "go up")
	if c.Status().Down == nil {
		t.Error("the refused up took the node up")
	}
	if _, err := os.Stat(flagOf(c)); err != nil {
		t.Errorf("the refused up left the flag as %v", err)
	}
	if status := c.Status().Reload; status == nil || status.State != control.ReloadPending {
		t.Errorf("the verbs moved the pending reload to %+v", status)
	}
	held.unmoved(t)
	held.answer <- nil
	if attrs, pending := nextReload(c, held.following); pending || attrs["err"] != "" {
		t.Fatalf("the reload ended as %v with a reload pending %t", attrs, pending)
	}
	c.passes = nil
	if _, err := c.Up(ctx); err != nil {
		t.Errorf("an up once the reload has ended: %v", err)
	}
	if _, err := c.SetSubsystem(ctx, control.SubsystemReconciler, true); err != nil {
		t.Errorf("an enable of the reconciler once the reload has ended: %v", err)
	}
}

// A down and a disable of the reconciler end the wait of the reload that holds the node, which then answers pending, and
// neither waits for the reconciler's answer
func TestDownAndDisableEndTheWaitOfAReload(t *testing.T) {
	ctx := context.Background()
	for name, verb := range map[string]func(*Client) error{
		"down": func(c *Client) error { _, err := c.Down(ctx); return err },
		"disable of the reconciler": func(c *Client) error {
			_, err := c.SetSubsystem(ctx, control.SubsystemReconciler, false)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			c, path, reconciler, bus := reloadOf(t, func(old *config.Config) { old.Cap.Table = &kernel.Table{} })
			if err := c.SetStateDir(t.TempDir()); err != nil {
				t.Fatal(err)
			}
			answer := make(chan error, 1)
			reconciler.answers = []chan error{answer}
			handed := make(chan struct{})
			var once sync.Once
			c.SetReconciler(Reconciler{
				Table: func(table kernel.Table, overlay []schema.Prefix, announced []netip.Prefix) (<-chan error, error) {
					defer once.Do(func() { close(handed) })
					return reconciler.setTable(table, overlay, announced)
				},
				Enable:   func(context.Context, bool) error { return nil },
				DropHold: func() {},
			})
			old := c.config()
			next := *old
			next.Cap.Table = &kernel.Table{Reconcile: schema.Duration(time.Minute)}
			writeConfig(t, path, &next)
			c.SetConfigPath(path)
			endlessWait(c)
			following := reloadEvents(t, bus)
			type answered struct {
				result control.Result
				err    error
			}
			reloaded := make(chan answered, 1)
			go func() {
				result, err := c.Reload(ctx)
				reloaded <- answered{result, err}
			}()
			<-handed
			if err := verb(c); err != nil {
				t.Fatalf("the %s behind a reload in its wait: %v", name, err)
			}
			got := <-reloaded
			if got.err != nil || len(got.result.Missed) != 1 || got.result.Missed[0].Entry != path {
				t.Errorf("the reload whose wait the %s ended answered %+v and %v, want its file missed as pending", name, got.result, got.err)
			}
			if attrs, pending := nextReload(c, following); !pending || attrs["state"] != control.ReloadPending {
				t.Errorf("the reload whose wait the %s ended was recorded as %v with a reload pending %t", name, attrs, pending)
			}
			if c.config() != old {
				t.Error("the reload stored its configuration ahead of the reconciler's answer")
			}
			answer <- nil
			if attrs, pending := nextReload(c, following); pending || attrs["err"] != "" || c.config() == old {
				t.Errorf("once the reconciler confirmed, the reload was recorded as %v with a reload pending %t and the old file stored %t", attrs, pending, c.config() == old)
			}
		})
	}
}

// passJudge is a reconciler's switch that judges a start in a pass, which ends when release is closed or its caller leaves
type passJudge struct {
	mu      sync.Mutex
	asked   []bool
	started chan struct{}
	release chan struct{}
}

func newPassJudge() *passJudge {
	return &passJudge{started: make(chan struct{}, 8), release: make(chan struct{})}
}

func (j *passJudge) enable(wait context.Context, on bool) error {
	j.mu.Lock()
	j.asked = append(j.asked, on)
	j.mu.Unlock()
	if !on {
		return nil
	}
	j.started <- struct{}{}
	// a wait that has ended is read first, as the reconciler reads it, so a start under one fails whatever its pass would say
	if err := context.Cause(wait); err != nil {
		return fmt.Errorf("the start was withdrawn: %w", err)
	}
	select {
	case <-j.release:
		return nil
	case <-wait.Done():
		return fmt.Errorf("the start was withdrawn: %w", context.Cause(wait))
	}
}

func (j *passJudge) calls() []bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	return append([]bool(nil), j.asked...)
}

// judgedNode is a node that down and up act on, whose reconciler judges each start in a pass
func judgedNode(t *testing.T) (*Client, *passJudge) {
	t.Helper()
	c, _, _ := downable(t, t.TempDir())
	judge := newPassJudge()
	c.SetReconciler(Reconciler{Enable: judge.enable, DropHold: func() {}})
	return c, judge
}

// An up and an enable of the reconciler whose wait for the start's pass ends fail, and the node stays down or the reconciler
// stays recorded as stopped
func TestUpAndEnableFailWhereTheirWaitEnds(t *testing.T) {
	ctx := context.Background()
	t.Run("up", func(t *testing.T) {
		c, judge := judgedNode(t)
		if _, err := c.Down(ctx); err != nil {
			t.Fatal(err)
		}
		spentWait(c)
		// the pass itself would succeed, so only the wait's end fails the start
		close(judge.release)
		before := len(judge.calls())
		result, err := c.Up(ctx)
		if !errors.Is(err, errPassWait) || len(result.Acted) != 0 || c.Status().Down == nil {
			t.Fatalf("the up whose wait ended answered %+v and %v with the node down %t", result, err, c.Status().Down != nil)
		}
		if _, err := os.Stat(flagOf(c)); err != nil {
			t.Errorf("the failed up left the flag as %v", err)
		}
		if got := judge.calls()[before:]; len(got) != 2 || !got[0] || got[1] {
			t.Errorf("the failed up asked the reconciler for %v, want a start and then a stop", got)
		}
	})
	t.Run("enable", func(t *testing.T) {
		c, judge := judgedNode(t)
		if _, err := c.SetSubsystem(ctx, control.SubsystemReconciler, false); err != nil {
			t.Fatal(err)
		}
		spentWait(c)
		close(judge.release)
		before := len(judge.calls())
		result, err := c.SetSubsystem(ctx, control.SubsystemReconciler, true)
		if !errors.Is(err, errPassWait) || len(result.Acted) != 0 || c.subsystemRunning(control.SubsystemReconciler) {
			t.Fatalf("the enable whose wait ended answered %+v and %v with the reconciler running %t", result, err, c.subsystemRunning(control.SubsystemReconciler))
		}
		if got := judge.calls()[before:]; len(got) != 1 || !got[0] {
			t.Errorf("the failed enable asked the reconciler for %v, want one start", got)
		}
	})
}

// A down ends the wait of an enable of the reconciler, and a disable the wait of an up, so neither stop waits for a pass
func TestDownAndDisableEndTheWaitOfAStart(t *testing.T) {
	ctx := context.Background()
	t.Run("a down behind an enable", func(t *testing.T) {
		c, judge := judgedNode(t)
		if _, err := c.SetSubsystem(ctx, control.SubsystemReconciler, false); err != nil {
			t.Fatal(err)
		}
		endlessWait(c)
		enabled := make(chan error, 1)
		go func() {
			_, err := c.SetSubsystem(ctx, control.SubsystemReconciler, true)
			enabled <- err
		}()
		<-judge.started
		if _, err := c.Down(ctx); err != nil {
			t.Fatalf("the down behind an enable in its wait: %v", err)
		}
		if err := <-enabled; !errors.Is(err, errYielded) || c.subsystemRunning(control.SubsystemReconciler) {
			t.Errorf("the enable whose wait the down ended answered %v with the reconciler running %t", err, c.subsystemRunning(control.SubsystemReconciler))
		}
		if c.Status().Down == nil {
			t.Error("the down behind the enable left the node up")
		}
	})
	t.Run("a disable behind an up", func(t *testing.T) {
		c, judge := judgedNode(t)
		if _, err := c.Down(ctx); err != nil {
			t.Fatal(err)
		}
		endlessWait(c)
		raised := make(chan error, 1)
		go func() {
			_, err := c.Up(ctx)
			raised <- err
		}()
		<-judge.started
		if _, err := c.SetSubsystem(ctx, control.SubsystemReconciler, false); err != nil {
			t.Fatalf("the disable behind an up in its wait: %v", err)
		}
		if err := <-raised; !errors.Is(err, errYielded) || c.Status().Down == nil {
			t.Errorf("the up whose wait the disable ended answered %v with the node down %t", err, c.Status().Down != nil)
		}
		if c.subsystemRunning(control.SubsystemReconciler) {
			t.Error("the disable behind the up left the reconciler recorded as running")
		}
	})
}

// A wait started while a down already asks for the node has ended as it starts, so the verb that holds the node does not
// begin a wait the down would sit behind
func TestWaitStartedWithAStopAskingHasEnded(t *testing.T) {
	c, _, _ := downable(t, t.TempDir())
	endlessWait(c)
	c.reloadMu.Lock()
	went := make(chan error, 1)
	go func() {
		_, err := c.Down(context.Background())
		went <- err
	}()
	waitFor(t, convergeBudget, "the down to ask for the node", func() bool {
		c.waitMu.Lock()
		defer c.waitMu.Unlock()
		return c.yields == 1
	})
	wait, done, late := c.passBudget(time.Now())
	if late != nil || !errors.Is(context.Cause(wait), errYielded) {
		t.Errorf("a wait started with a down asking reads %v and is late by %v, want it ended for the down", context.Cause(wait), late)
	}
	done()
	c.reloadMu.Unlock()
	if err := <-went; err != nil {
		t.Fatalf("the down: %v", err)
	}
	wait, done, late = c.passBudget(time.Now())
	defer done()
	if err := context.Cause(wait); err != nil || late != nil {
		t.Errorf("a wait started with no stop asking reads %v and is late by %v, want it running", err, late)
	}
}

// The wait of a verb that got the node half a wait after it was asked ends one wait after it was asked, as its context
// carries it, so the time the verb waited for the node is part of its wait
func TestWaitEndsOneWaitAfterItsVerbWasAsked(t *testing.T) {
	c, _ := judgedNode(t)
	asked := time.Now().Add(-control.PassWait / 2)
	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()
	wait, done, late := c.passBudget(asked)
	defer done()
	if late != nil {
		t.Fatalf("a verb asked half its wait ago is late: %v", late)
	}
	end, set := wait.Deadline()
	if want := asked.Add(control.PassWait); !set || !end.Equal(want) {
		t.Errorf("the wait ends at %v with an end set %t, want %v", end, set, want)
	}
}

// A reload asked over the socket is recorded as a verb with no peer, applied or pending: its file is no peer, and the
// daemon.reload event says how the reload ended
func TestReloadVerbIsRecordedWithoutAPeer(t *testing.T) {
	recordedOnce := func(t *testing.T, bus *events.Bus) {
		t.Helper()
		verbs := bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "control.verb" }, 0)
		if len(verbs) != 1 || verbs[0].Peer != "" || verbs[0].Attrs["verb"] != "reload" || verbs[0].Attrs["err"] != "" {
			t.Errorf("the reload was recorded as %+v, want one verb with no peer and no error", verbs)
		}
	}
	t.Run("applied", func(t *testing.T) {
		c, path, _, bus := reloadOf(t, func(old *config.Config) { old.Cap.Table = &kernel.Table{} })
		next := *c.config()
		next.Cap.Table = &kernel.Table{Reconcile: schema.Duration(time.Minute)}
		writeConfig(t, path, &next)
		c.SetConfigPath(path)
		if result, err := c.Reload(context.Background()); err != nil || len(result.Acted) != 1 {
			t.Fatalf("the reload answered %+v and %v, want its file acted on", result, err)
		}
		recordedOnce(t, bus)
	})
	t.Run("pending", func(t *testing.T) {
		recordedOnce(t, pendingReloadOf(t, nil).c.events)
	})
}

// longAsked is a time a verb was asked whose wait for the reconciler's passes has ended
func longAsked() time.Time { return time.Now().Add(-control.PassWait) }

// A reload, an up and an enable of the reconciler count their wait from when they were asked. One that gets the node once
// that wait has ended answers so at once and starts nothing, so the verbs asked behind a pass that does not end all answer
// within one wait.
func TestVerbThatGetsTheNodePastItsWaitStartsNothing(t *testing.T) {
	ctx := context.Background()
	starts := func(judge *passJudge) (n int) {
		for _, on := range judge.calls() {
			if on {
				n++
			}
		}
		return n
	}
	t.Run("an up behind an up in its wait", func(t *testing.T) {
		c, judge := judgedNode(t)
		if _, err := c.Down(ctx); err != nil {
			t.Fatal(err)
		}
		endlessWait(c)
		first, second := make(chan error, 1), make(chan error, 1)
		go func() {
			_, err := c.Up(ctx)
			first <- err
		}()
		<-judge.started
		go func() {
			_, err := c.up(ctx, longAsked())
			second <- err
		}()
		// the down ends the first up's wait, and the second up then gets the node
		if _, err := c.Down(ctx); err != nil {
			t.Fatalf("the down behind the two ups: %v", err)
		}
		if err := <-first; !errors.Is(err, errYielded) {
			t.Errorf("the up in its wait answered %v, want its wait ended for the down", err)
		}
		// a start the second up asked for would succeed from here on
		close(judge.release)
		if err := <-second; !errors.Is(err, errAskedLate) || c.Status().Down == nil {
			t.Errorf("the up that got the node past its wait answered %v with the node down %t, want it late and the node down", err, c.Status().Down != nil)
		}
		if got := starts(judge); got != 1 {
			t.Errorf("the reconciler was asked for %d starts, want the first up's alone", got)
		}
		if _, err := os.Stat(flagOf(c)); err != nil {
			t.Errorf("the late up left the flag as %v", err)
		}
	})
	t.Run("an enable of the reconciler", func(t *testing.T) {
		c, judge := judgedNode(t)
		close(judge.release)
		if _, err := c.SetSubsystem(ctx, control.SubsystemReconciler, false); err != nil {
			t.Fatal(err)
		}
		if _, err := c.setSubsystem(ctx, control.SubsystemReconciler, true, longAsked()); !errors.Is(err, errAskedLate) || c.subsystemRunning(control.SubsystemReconciler) {
			t.Errorf("the enable that got the node past its wait answered %v with the reconciler running %t", err, c.subsystemRunning(control.SubsystemReconciler))
		}
		if got := starts(judge); got != 0 {
			t.Errorf("the late enable asked the reconciler for %d starts, want none", got)
		}
		// only a start waits for a pass, so a stop and an enable that changes nothing are answered whenever they were asked
		if _, err := c.setSubsystem(ctx, control.SubsystemReconciler, false, longAsked()); err != nil {
			t.Errorf("a disable asked long before it got the node: %v", err)
		}
		if _, err := c.SetSubsystem(ctx, control.SubsystemReconciler, true); err != nil {
			t.Fatalf("an enable asked as it got the node: %v", err)
		}
		if result, err := c.setSubsystem(ctx, control.SubsystemReconciler, true, longAsked()); err != nil || !strings.Contains(result.Detail, "already running") {
			t.Errorf("an enable of a running reconciler asked long before it got the node answered %+v and %v", result, err)
		}
	})
	t.Run("a reload", func(t *testing.T) {
		c, path, reconciler, bus := reloadOf(t, func(old *config.Config) { old.Cap.Table = &kernel.Table{} })
		old := c.config()
		next := *old
		next.Cap.Table = &kernel.Table{Reconcile: schema.Duration(time.Minute)}
		writeConfig(t, path, &next)
		err := c.reloadFrom(path, TrustOrigin{Trigger: "socket"}, longAsked())
		if !errors.Is(err, errAskedLate) || errors.Is(err, errReloadPending) {
			t.Fatalf("the reload that got the node past its wait answered %v, want it refused as late", err)
		}
		c.reloadMu.Lock()
		pending := c.pending != nil
		c.reloadMu.Unlock()
		if pending || c.Status().Reload != nil || reconciler.handed() != 0 || c.config() != old {
			t.Errorf("the late reload left a reload pending %t, the status %+v, %d tables handed and the old file stored %t, want nothing started",
				pending, c.Status().Reload, reconciler.handed(), c.config() == old)
		}
		if attrs := lastReload(t, bus); !strings.Contains(attrs["err"], errAskedLate.Error()) || attrs["state"] != "" || attrs["applied"] != "" {
			t.Errorf("the late reload was recorded as %v, want its refusal and nothing pending or applied", attrs)
		}
		if err := c.ReloadFrom(path); err != nil || c.config() == old {
			t.Errorf("the same reload asked as it got the node answered %v and stores the old file %t", err, c.config() == old)
		}
	})
}

// stopAsTheDaemon stops c in the order the daemon does: the refusals, the wait for the verb under way, then the stop's own
// event and the end of every subscription of bus
// the stop has to end without any answer of the reconciler
func stopAsTheDaemon(t *testing.T, c *Client, bus *events.Bus) {
	t.Helper()
	c.MarkStopping()
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		c.BeginStop()
		bus.Emit("daemon.stopping", "")
		bus.Close()
	}()
	waitFor(t, convergeBudget, "the daemon's stop to end without the reconciler's answer", func() bool {
		select {
		case <-ended:
			return true
		default:
			return false
		}
	})
}

// stopEvents follows what bus records of reloads and of the daemon's stop, and untilClosed is all of it once the stop has
// ended the subscription
func stopEvents(t *testing.T, bus *events.Bus) <-chan control.Delivery {
	t.Helper()
	_, following := bus.Subscribe(func(kind, _ string, _ []slog.Attr) bool { return kind == "daemon.reload" || kind == "daemon.stopping" }, 0)
	t.Cleanup(following.Close)
	return following.C()
}

func untilClosed(following <-chan control.Delivery) (out []control.Event) {
	for delivery := range following {
		out = append(out, delivery.Event)
	}
	return out
}

// stopAwaitsReload reports whether a BeginStop waits for the end of the pending reload it cut short
func stopAwaitsReload() bool {
	stacks := make([]byte, stackDumpSize)
	n := runtime.Stack(stacks, true)
	for goroutine := range strings.SplitSeq(string(stacks[:n]), "\n\n") {
		if strings.Contains(goroutine, "[chan receive") && strings.Contains(goroutine, "(*Client).BeginStop") {
			return true
		}
	}
	return false
}

// The daemon's stop waits for no pass. It ends the wait of the verb that holds the node, as a down does, and a reload left
// pending ends with the stop: its status and its event are out before the stop's own event and the end of the subscriptions,
// and the goroutine that waited for the reconciler's answer has ended without it.
func TestDaemonStopEndsEachWaitAndAPendingReloadAheadOfItsOwnEvent(t *testing.T) {
	ctx := context.Background()
	const unjudged = "this node stopped before the reconciler had judged the reload's cap.table"
	// ended holds that the stop recorded the end of held's reload and then itself, and left nothing waiting
	ended := func(t *testing.T, c *Client, record *pendingReload, got []control.Event, stage string, reasons ...string) {
		t.Helper()
		if len(got) != 2 || got[0].Kind != "daemon.reload" || got[0].Attrs["stage"] != stage || got[1].Kind != "daemon.stopping" {
			t.Fatalf("the stop recorded %+v, want the end of the reload at stage %q and then the stop", got, stage)
		}
		status := c.Status().Reload
		if status == nil || status.State != control.ReloadRefused || status.At.IsZero() {
			t.Fatalf("the status shows the reload the stop ended as %+v, want it refused", status)
		}
		for _, reason := range reasons {
			if !strings.Contains(got[0].Attrs["err"], reason) || !strings.Contains(status.Error, reason) {
				t.Errorf("the reload the stop ended reads %q in its event and %q in the status, want %q in both", got[0].Attrs["err"], status.Error, reason)
			}
		}
		c.reloadMu.Lock()
		pending := c.pending != nil
		c.reloadMu.Unlock()
		if pending {
			t.Error("a reload is still pending once the stop has ended")
		}
		select {
		case <-record.done:
		default:
			t.Error("the goroutine that waited for the reconciler's answer outlasted the stop")
		}
	}
	pendingOf := func(c *Client) *pendingReload {
		c.reloadMu.Lock()
		defer c.reloadMu.Unlock()
		return c.pending
	}
	t.Run("a reload left pending", func(t *testing.T) {
		held := pendingReloadOf(t, nil)
		record, following := pendingOf(held.c), stopEvents(t, held.c.events)
		stopAsTheDaemon(t, held.c, held.c.events)
		ended(t, held.c, record, untilClosed(following), "", unjudged)
		held.unmoved(t)
	})
	// the end of the reload is held where the bus records it, and the stop stays behind it
	t.Run("the stop returns once the end of the pending reload is recorded", func(t *testing.T) {
		held := pendingReloadOf(t, nil)
		recording, release := make(chan struct{}), make(chan struct{})
		var once, released sync.Once
		// a subscription is asked about the events recorded before it too, and only one after it is held
		var subscribed atomic.Bool
		_, following := held.c.events.Subscribe(func(kind, _ string, _ []slog.Attr) bool {
			if subscribed.Load() && kind == "daemon.reload" {
				once.Do(func() {
					close(recording)
					<-release
				})
			}
			return false
		}, 0)
		subscribed.Store(true)
		t.Cleanup(following.Close)
		// ahead of the subscription's close, which takes the lock the held recording holds
		t.Cleanup(func() { released.Do(func() { close(release) }) })
		held.c.MarkStopping()
		returned := make(chan struct{})
		go func() {
			defer close(returned)
			held.c.BeginStop()
		}()
		waitFor(t, convergeBudget, "the end of the pending reload to reach the bus", func() bool {
			select {
			case <-recording:
				return true
			default:
				return false
			}
		})
		waitFor(t, convergeBudget, "the stop to wait for the end of the pending reload", stopAwaitsReload)
		released.Do(func() { close(release) })
		<-returned
		held.refused(t, unjudged)
		held.unmoved(t)
	})
	t.Run("a refused reload whose table before is unjudged", func(t *testing.T) {
		filter := errors.New("the antispoof filter refused the overlay")
		var border *borderRecord
		held := pendingReloadOf(t, func(c *Client, reconciler *reconcilerStandIn, next *config.Config) {
			old := c.config()
			old.Overlay = overlayOf("192.0.2.0/24")
			border = &borderRecord{border: *old.Border()}
			c.SetBorder(border)
			next.Overlay = overlayOf("192.0.2.0/24", "198.51.100.0/24")
			reconciler.answers = append(reconciler.answers, make(chan error, 1))
		})
		border.mu.Lock()
		border.refusal = filter
		border.mu.Unlock()
		held.answer <- nil
		if attrs, pending := nextReload(held.c, held.following); !pending || attrs["stage"] != "reborder" {
			t.Fatalf("the reload refused past its table was recorded as %v with a reload pending %t", attrs, pending)
		}
		record, following := pendingOf(held.c), stopEvents(t, held.c.events)
		stopAsTheDaemon(t, held.c, held.c.events)
		ended(t, held.c, record, untilClosed(following), "retable back", filter.Error(), "this node stopped before the reconciler had judged the cap.table before the reload")
		held.unmoved(t)
	})
	t.Run("a reload in its wait", func(t *testing.T) {
		c, path, reconciler, bus := reloadOf(t, func(old *config.Config) { old.Cap.Table = &kernel.Table{} })
		reconciler.answers = []chan error{make(chan error, 1)}
		handed := make(chan struct{})
		var once sync.Once
		c.SetReconciler(Reconciler{Table: func(table kernel.Table, overlay []schema.Prefix, announced []netip.Prefix) (<-chan error, error) {
			defer once.Do(func() { close(handed) })
			return reconciler.setTable(table, overlay, announced)
		}})
		old := c.config()
		next := *old
		next.Cap.Table = &kernel.Table{Reconcile: schema.Duration(time.Minute)}
		writeConfig(t, path, &next)
		c.SetConfigPath(path)
		endlessWait(c)
		following := stopEvents(t, bus)
		reloaded := make(chan control.Result, 1)
		go func() {
			result, err := c.Reload(ctx)
			if err != nil {
				t.Errorf("the reload whose wait the stop ended: %v", err)
			}
			reloaded <- result
		}()
		<-handed
		stopAsTheDaemon(t, c, bus)
		if result := <-reloaded; len(result.Missed) != 1 || result.Missed[0].Entry != path {
			t.Errorf("the reload whose wait the stop ended answered %+v, want its file missed as pending", result)
		}
		got := untilClosed(following)
		if len(got) != 3 || got[0].Kind != "daemon.reload" || got[0].Attrs["state"] != control.ReloadPending ||
			got[1].Kind != "daemon.reload" || !strings.Contains(got[1].Attrs["err"], unjudged) || got[2].Kind != "daemon.stopping" {
			t.Errorf("the stop behind a reload in its wait recorded %+v, want the reload pending, then ended for the stop, then the stop", got)
		}
		if status := c.Status().Reload; status == nil || status.State != control.ReloadRefused || !strings.Contains(status.Error, unjudged) || c.config() != old {
			t.Errorf("the status shows the reload as %+v and the old file is stored %t", status, c.config() == old)
		}
	})
	for name, test := range map[string]struct {
		stop, start func(*Client) error
		holds       func(*Client) bool
	}{
		"an up in its wait": {
			func(c *Client) error { _, err := c.Down(ctx); return err },
			func(c *Client) error { _, err := c.Up(ctx); return err },
			func(c *Client) bool { return c.Status().Down != nil },
		},
		"an enable of the reconciler in its wait": {
			func(c *Client) error { _, err := c.SetSubsystem(ctx, control.SubsystemReconciler, false); return err },
			func(c *Client) error { _, err := c.SetSubsystem(ctx, control.SubsystemReconciler, true); return err },
			func(c *Client) bool { return !c.subsystemRunning(control.SubsystemReconciler) },
		},
	} {
		t.Run(name, func(t *testing.T) {
			c, judge := judgedNode(t)
			if err := test.stop(c); err != nil {
				t.Fatal(err)
			}
			endlessWait(c)
			started := make(chan error, 1)
			go func() { started <- test.start(c) }()
			<-judge.started
			stopAsTheDaemon(t, c, events.New())
			if err := <-started; !errors.Is(err, errYielded) || !test.holds(c) {
				t.Errorf("the start whose wait the stop ended answered %v and left the node as before %t, want its wait ended for the stop", err, test.holds(c))
			}
		})
	}
}

// A rollback that failed stays in the outcome of a reload whose table before the reconciler confirms late: the device's
// refusal of the MTU, the antispoof filter that would not go back, and nothing lost of either once the table is back
func TestRollbackThatFailedStaysInTheOutcomeOnceTheTableBeforeIsBack(t *testing.T) {
	refused, stuck := errors.New("tun mtu refused"), errors.New("the antispoof filter refused the overlay before")
	back := make(chan error, 1)
	var border *borderRecord
	held := pendingReloadOf(t, func(c *Client, reconciler *reconcilerStandIn, next *config.Config) {
		old := c.config()
		old.Overlay = overlayOf("192.0.2.0/24")
		border = &borderRecord{border: *old.Border()}
		c.SetBorder(border)
		// the device refuses the reload's MTU, and from then on the filter refuses the configuration before
		c.Mesh = netstack.NewOnDeviceWithMTU(&routeTun{}, func(string, int) error {
			border.mu.Lock()
			border.refusal = stuck
			border.mu.Unlock()
			return refused
		})
		t.Cleanup(c.Mesh.Close)
		next.Overlay = overlayOf("192.0.2.0/24", "198.51.100.0/24")
		next.Link.MTU = 2000
		reconciler.answers = append(reconciler.answers, back)
	})
	held.answer <- nil
	attrs, pending := nextReload(held.c, held.following)
	status := held.c.Status().Reload
	if !pending || attrs["stage"] != "tun mtu" || status == nil || status.State != control.ReloadRestoring {
		t.Fatalf("the reload whose MTU the device refused was recorded as %v, the status shows %+v and a reload is pending %t", attrs, status, pending)
	}
	for _, reason := range []string{refused.Error(), stuck.Error(), "the old policy could not be restored"} {
		if !strings.Contains(attrs["err"], reason) || !strings.Contains(status.Error, reason) {
			t.Errorf("with the table before unanswered the event reads %q and the status %q, want %q in both", attrs["err"], status.Error, reason)
		}
	}
	back <- nil
	attrs, pending = nextReload(held.c, held.following)
	if pending || attrs["stage"] != "retable back" {
		t.Errorf("the answer to the table before was recorded as %v with a reload pending %t", attrs, pending)
	}
	held.refused(t, refused.Error(), stuck.Error(), "the old policy could not be restored")
	for _, reason := range []string{refused.Error(), stuck.Error()} {
		if !strings.Contains(attrs["err"], reason) {
			t.Errorf("the last event of the reload reads %q, want %q in it", attrs["err"], reason)
		}
	}
	if held.c.config() != held.old {
		t.Error("the refused reload stored its configuration")
	}
}

// A reload by the signal that is left pending is no failure to its caller, and ends as one asked over the socket does
func TestSignalReloadLeftPendingIsNoFailure(t *testing.T) {
	c, path, reconciler, bus := reloadOf(t, func(old *config.Config) { old.Cap.Table = &kernel.Table{} })
	answer := make(chan error, 1)
	reconciler.answers = []chan error{answer}
	old := c.config()
	next := *old
	next.Cap.Table = &kernel.Table{Reconcile: schema.Duration(time.Minute)}
	writeConfig(t, path, &next)
	spentWait(c)
	following := reloadEvents(t, bus)
	if err := c.ReloadFrom(path); err != nil {
		t.Fatalf("the reload left pending answered %v", err)
	}
	if attrs, pending := nextReload(c, following); !pending || attrs["state"] != control.ReloadPending || c.config() != old {
		t.Fatalf("the reload was recorded as %v with a reload pending %t and the old file stored %t", attrs, pending, c.config() == old)
	}
	answer <- nil
	if attrs, pending := nextReload(c, following); pending || attrs["err"] != "" || c.config() == old {
		t.Errorf("once the reconciler confirmed, the reload was recorded as %v with a reload pending %t and the old file stored %t", attrs, pending, c.config() == old)
	}
}

// Inside its wait a reload ends with the reconciler's answer as one call: applied, or refused with nothing left pending
func TestReloadAnsweredWithinItsWaitEndsInOneCall(t *testing.T) {
	refusal := errors.New("kernel: the pass could not stand the table")
	for name, judged := range map[string]error{"confirmed": nil, "refused": refusal} {
		t.Run(name, func(t *testing.T) {
			c, path, reconciler, bus := reloadOf(t, func(old *config.Config) { old.Cap.Table = &kernel.Table{} })
			answer := make(chan error, 1)
			answer <- judged
			reconciler.answers = []chan error{answer}
			old := c.config()
			next := *old
			next.Cap.Table = &kernel.Table{Reconcile: schema.Duration(time.Minute)}
			writeConfig(t, path, &next)
			err := c.ReloadFrom(path)
			attrs := lastReload(t, bus)
			if status := c.Status().Reload; status != nil || attrs["state"] != "" {
				t.Errorf("a reload answered within its wait shows %+v in the status and %v in its event", status, attrs)
			}
			if judged == nil {
				if err != nil || c.config() == old || !strings.Contains(attrs["applied"], "cap.table") {
					t.Errorf("the confirmed reload answered %v, stores the old file %t and was recorded as %v", err, c.config() == old, attrs)
				}
				return
			}
			if !errors.Is(err, refusal) || c.config() != old || attrs["stage"] != "retable" || attrs["err"] != refusal.Error() {
				t.Errorf("the refused reload answered %v, stores the old file %t and was recorded as %v", err, c.config() == old, attrs)
			}
			if got := reconciler.handed(); got != 1 {
				t.Errorf("the refused reload handed the reconciler %d tables, want its own alone", got)
			}
		})
	}
}

// A reload's waits share one budget: the wait for the table before, which a refusal past the table hands back, has what the
// wait for the reload's own table left. Where that ends first the reload is refused at once and stays in the node's way
// until the reconciler has answered for the table before.
func TestReloadsWaitForTheTableBeforeHasWhatItsFirstWaitLeft(t *testing.T) {
	filter := errors.New("the antispoof filter refused the overlay")
	c, path, reconciler, bus := reloadOf(t, func(old *config.Config) { old.Cap.Table = &kernel.Table{} })
	old := c.config()
	old.Overlay = overlayOf("192.0.2.0/24")
	border := &borderRecord{border: *old.Border(), refusal: filter}
	c.SetBorder(border)
	next := *old
	next.Cap.Table = &kernel.Table{Reconcile: schema.Duration(time.Minute)}
	next.Overlay = overlayOf("192.0.2.0/24", "198.51.100.0/24")
	writeConfig(t, path, &next)
	confirmed, back := make(chan error, 1), make(chan error, 1)
	confirmed <- nil
	reconciler.answers = []chan error{confirmed, back}
	budget, end := context.WithCancelCause(context.Background())
	budgets := 0
	c.passes = func() (context.Context, context.CancelFunc) {
		budgets++
		return budget, func() {}
	}
	c.SetReconciler(Reconciler{Table: func(table kernel.Table, overlay []schema.Prefix, announced []netip.Prefix) (<-chan error, error) {
		if reconciler.handed() == 1 {
			// the budget ends as the table before is handed back
			end(errPassWait)
		}
		return reconciler.setTable(table, overlay, announced)
	}})
	following := reloadEvents(t, bus)
	err := c.ReloadFrom(path)
	if err == nil || !strings.Contains(err.Error(), filter.Error()) || !strings.Contains(err.Error(), "has not yet judged the cap.table before") {
		t.Fatalf("the reload was answered %v, want the filter's refusal and that the table before is not yet judged", err)
	}
	if budgets != 1 {
		t.Errorf("the reload started %d budgets, want one for all its waits", budgets)
	}
	attrs, pending := nextReload(c, following)
	status := c.Status().Reload
	if !pending || attrs["stage"] != "reborder" || status == nil || status.State != control.ReloadRestoring || !strings.Contains(status.Error, filter.Error()) {
		t.Fatalf("the refused reload was recorded as %v, the status shows %+v and a reload is pending %t", attrs, status, pending)
	}
	if c.config() != old {
		t.Error("the refused reload stored its configuration")
	}
	back <- nil
	attrs, pending = nextReload(c, following)
	if pending || attrs["stage"] != "retable back" || !strings.Contains(attrs["err"], filter.Error()) {
		t.Errorf("the answer to the table before was recorded as %v with a reload pending %t", attrs, pending)
	}
	if status := c.Status().Reload; status == nil || status.State != control.ReloadRefused || status.At.IsZero() {
		t.Errorf("the status shows the refused reload as %+v", status)
	}
}
