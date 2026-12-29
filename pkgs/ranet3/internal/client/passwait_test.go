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

func reloadEvents(t *testing.T, bus *events.Bus) <-chan control.Delivery {
	t.Helper()
	_, following := bus.Subscribe(func(kind, _ string, _ []slog.Attr) bool { return kind == "daemon.reload" }, 0)
	t.Cleanup(following.Close)
	return following.C()
}

// stopAfterFailure has a test that fails end the pass it holds with release and only then stop c, since the verb that
// waits for that pass holds the node against the stop
func stopAfterFailure(t *testing.T, c *Client, release func()) {
	t.Helper()
	t.Cleanup(func() {
		if t.Failed() {
			release()
			within(t, "the stop of the node after a failed test", c.BeginStop)
		}
	})
}

// answerAfterFailure has a test that fails answer an offer no stand-in owes, as a reconciler that stops does
// it follows stopAfterFailure, since the cleanup registered last runs first and the stop waits for this answer
func answerAfterFailure(t *testing.T, answer chan error) {
	t.Helper()
	t.Cleanup(func() {
		if t.Failed() {
			(&reconcilerStandIn{answers: []chan error{answer}}).answerAll()
		}
	})
}

// followClientReload is c's daemon.reload events
// a test that fails answers the tables reconciler still owes an answer before it stops c
func followClientReload(t *testing.T, c *Client, reconciler *reconcilerStandIn) <-chan control.Delivery {
	t.Helper()
	following := reloadEvents(t, c.events)
	stopAfterFailure(t, c, reconciler.answerAll)
	return following
}

// awaited is the next value of from, and fails the test where none comes within convergeBudget
func awaited[T any](t testing.TB, what string, from <-chan T) (value T) {
	t.Helper()
	select {
	case value = <-from:
	case <-time.After(convergeBudget):
		t.Fatalf("timed out waiting for %s", what)
	}
	return value
}

// within runs act and fails the test where act has not returned within convergeBudget, as a stop that waits behind a pass
// has not
func within(t testing.TB, what string, act func()) {
	t.Helper()
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		act()
	}()
	awaited(t, what, returned)
}

func pendingOf(c *Client) *pendingReload {
	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()
	return c.pending
}

// A refusal can start a second worker before the first closes done.
func answerReload(t testing.TB, c *Client, answer chan error, err error) {
	t.Helper()
	record := pendingOf(c)
	if record == nil || record.answer != answer {
		t.Fatal("the pending reload is not waiting for this answer")
	}
	select {
	case answer <- err:
	default:
		t.Fatal("the pending reload already has an answer")
	}
	awaited(t, "the pending reload worker to finish", record.done)
}

func nextReload(t testing.TB, c *Client, following <-chan control.Delivery) (map[string]string, bool) {
	t.Helper()
	delivery := awaited(t, "the next daemon.reload event", following)
	// following passes no other kind, so only a closed stream gives one
	if delivery.Event.Kind != "daemon.reload" {
		t.Fatal("the event stream closed ahead of the next daemon.reload event")
	}
	return delivery.Event.Attrs, pendingOf(c) != nil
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
	c, path, reconciler, _ := reloadOf(t, func(old *config.Config) { old.Cap.Table = &kernel.Table{} })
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
	held.following = followClientReload(t, c, reconciler)
	var result control.Result
	var err error
	// the answer the reload outlasts its wait for is held back, so a reload that waits for it never returns
	within(t, "the reload to answer pending once its wait has ended", func() { result, err = c.Reload(context.Background()) })
	const reason = "the reload outlasted its wait for the reconciler"
	detail := "The reload of " + path + " was pending when its wait ended. Check ranet3 status --long for the recorded outcome."
	if err != nil || len(result.Acted) != 0 || len(result.Missed) != 1 || result.Missed[0].Entry != path ||
		result.Missed[0].Reason != reason || result.Detail != detail {
		t.Fatalf("the reload answered %+v and %v, want %q missed for %q with detail %q", result, err, path, reason, detail)
	}
	if attrs, pending := nextReload(t, c, held.following); !pending || attrs["state"] != control.ReloadPending || attrs["path"] != path || attrs["err"] != "" || attrs["applied"] != "" {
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

func (h *heldReload) confirm(t *testing.T) {
	t.Helper()
	answerReload(t, h.c, h.answer, nil)
	attrs, pending := nextReload(t, h.c, h.following)
	if pending || attrs["path"] != h.path || attrs["err"] != "" || attrs["state"] != "" || !strings.Contains(attrs["applied"], "cap.table") {
		t.Fatalf("the confirmed reload was recorded as %v with a reload pending %t", attrs, pending)
	}
	if status := h.c.Status().Reload; status == nil || status.Path != h.path || status.State != control.ReloadApplied || status.At.IsZero() || status.Error != "" {
		t.Errorf("the status shows the confirmed reload as %+v, want applied", status)
	}
	h.checkReloadCount(t, 2)
}

func (h *heldReload) checkReloadCount(t testing.TB, want int) {
	t.Helper()
	got := h.c.events.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "daemon.reload" }, 0)
	if len(got) != want {
		t.Errorf("got %d daemon.reload events, want %d", len(got), want)
	}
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

// A status under way while a pending reload is confirmed and applied shows it pending beside the configuration before it,
// never applied beside that one. The status here has read both and still waits for the reconciler's as the reload ends.
func TestStatusShowsNoReloadAppliedBesideTheConfigurationBeforeIt(t *testing.T) {
	var reading atomic.Bool
	reached, resume := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(resume) })
	defer release()
	held := pendingReloadOf(t, func(c *Client, reconciler *reconcilerStandIn, next *config.Config) {
		next.Cap.Route = &babel.Routes{Announce: announce("fd00:9::1/128")}
		c.SetReconciler(Reconciler{Table: reconciler.setTable, Enable: func(context.Context, bool) error { return nil }, DropHold: func() {},
			Status: func() control.KernelStatus {
				if reading.CompareAndSwap(true, false) {
					close(reached)
					<-resume
				}
				return control.KernelStatus{}
			}})
	})
	reading.Store(true)
	shown := make(chan control.Status, 1)
	go func() { shown <- held.c.Status() }()
	awaited(t, "the status to ask the reconciler", reached)
	held.confirm(t)
	release()
	status := awaited(t, "the status", shown)
	if status.Reload == nil || status.Reload.State != control.ReloadPending || len(status.MeshAddresses) != 0 {
		t.Errorf("the status under way shows the reload %+v beside the mesh addresses %v, want it pending beside none", status.Reload, status.MeshAddresses)
	}
	if after := held.c.Status(); after.Reload.State != control.ReloadApplied || len(after.MeshAddresses) != 1 {
		t.Errorf("the status after it shows the reload %+v beside the mesh addresses %v, want it applied beside its address", after.Reload, after.MeshAddresses)
	}
}

// A reload whose wait for the reconciler ends first has applied nothing and says so. Its remaining steps run once the
// reconciler confirms its cap.table, and none of them where the reconciler refuses it or stops first. The status and an
// event carry each end.
func TestReloadThatOutlastsItsWaitEndsWithTheReconcilersAnswer(t *testing.T) {
	t.Run("the reconciler confirms", func(t *testing.T) {
		held := pendingReloadOf(t, nil)
		held.confirm(t)
		if stored := held.c.config().Cap.Table.Reconcile; stored != schema.Duration(time.Minute) || held.c.speaker.Stats().Originated != 1 {
			t.Errorf("the confirmed reload stores cap.table reconcile %s and announces %d prefixes", stored, held.c.speaker.Stats().Originated)
		}
	})
	// the reconciler puts its own table back before it refuses, or says in its refusal that it could not, whose record then
	// stays until a table the reconciler judges
	for name, test := range map[string]struct {
		refusal error
		kept    bool
	}{
		"the reconciler refuses with its table back":     {refusal: errors.New("kernel: the pass could not stand the table")},
		"the reconciler refuses with its table not back": {refusal: fmt.Errorf("%w: write the mirror: no buffer space available", kernel.ErrUnrestored), kept: true},
	} {
		t.Run(name, func(t *testing.T) {
			held, refusal := pendingReloadOf(t, nil), test.refusal
			answerReload(t, held.c, held.answer, refusal)
			attrs, pending := nextReload(t, held.c, held.following)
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
			if status := held.c.Status().Reload; (status != nil) != test.kept {
				t.Errorf("after a reload that ended within its wait and whose table was owed no answer the status shows %+v, want the refused one %t", status, test.kept)
			}
		})
	}
	// the reconciler holds a table it confirmed through the stop of the node, so the rest of that reload runs there too
	t.Run("the reconciler confirms once the stop of the node has begun", func(t *testing.T) {
		held := pendingReloadOf(t, nil)
		held.c.MarkStopping()
		held.confirm(t)
		if stored := held.c.config().Cap.Table.Reconcile; stored != schema.Duration(time.Minute) {
			t.Errorf("the reload confirmed beside a stop stores cap.table reconcile %s, want the table the reconciler holds", stored)
		}
	})
	// the reconciler's refusal keeps its reason beside a stop
	judged := errors.New("kernel: the pass could not stand the table")
	for name, test := range map[string]struct {
		stop   func(*heldReload)
		reason string
	}{
		"the reconciler stops first": {func(held *heldReload) { held.answer <- kernel.ErrStopping },
			"this node stopped before the reconciler had judged the reload's cap.table"},
		"the reconciler refuses once the stop of the node has begun": {func(held *heldReload) { held.c.MarkStopping(); held.answer <- judged },
			judged.Error()},
	} {
		t.Run(name, func(t *testing.T) {
			held := pendingReloadOf(t, nil)
			record := pendingOf(held.c)
			test.stop(held)
			awaited(t, "the pending reload worker to finish", record.done)
			attrs, pending := nextReload(t, held.c, held.following)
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
	stopped := fmt.Errorf("kernel: restoration failed: %w", errors.Join(kernel.ErrStopping, lost))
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
		{"the reconciler stops during restoration", stopped, "later", []string{filter.Error(), "could not be put back", stopped.Error()}},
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
				if test.at == "later" {
					preparePendingVerbs(t, c)
				}
			})
			border.mu.Lock()
			border.refusal = filter
			border.mu.Unlock()
			const restoringReason = "was refused and still waits for the reconciler's decision on the cap.table before the reload to be recorded"
			var asked time.Time
			answerHeld := func(answer chan error, result error) (control.ReloadStatus, <-chan struct{}) {
				t.Helper()
				c := held.c
				within(t, "the reload lock", c.reloadMu.Lock)
				defer c.reloadMu.Unlock()
				record := c.pending
				if record == nil || record.answer != answer {
					t.Fatal("the pending reload is not waiting for this answer")
				}
				var before control.ReloadStatus
				within(t, "the reload status before the answer", func() {
					if s := c.Status().Reload; s != nil {
						before = *s
					}
				})
				if before.Path != held.path || before.Since.IsZero() || !before.Since.Equal(record.run.asked) || !before.At.IsZero() {
					t.Fatalf("the status before the answer is %+v, want %q pending since %s", before, held.path, record.run.asked)
				}
				reason := "still waits for the reconciler's decision on its cap.table to be recorded"
				if answer == back {
					reason = restoringReason
					if !errors.Is(record.refusal, filter) || before.State != control.ReloadRestoring || !before.Since.Equal(asked) ||
						before.Error != record.refusal.Error() || !strings.Contains(before.Error, filter.Error()) {
						t.Fatalf("the restoration status is %+v, want the refusal %v since %s", before, record.refusal, asked)
					}
				} else if record.refusal != nil || before.State != control.ReloadPending || before.Error != "" {
					t.Fatalf("the proposed table has status %+v and refusal %v, want pending without a refusal", before, record.refusal)
				}

				// A drained buffer alone does not show that the worker reached reloadMu.
				workers := func() (total, blocked int) {
					for _, stack := range goroutines() {
						if strings.Contains(stack, "(*Client).keep.func1(") {
							total++
							if strings.Contains(stack, "[sync.Mutex.Lock") {
								blocked++
							}
						}
					}
					return total, blocked
				}
				if total, blocked := workers(); blocked != 0 {
					t.Fatalf("before the %s answer, %d of %d reload workers were blocked on a mutex", before.State, blocked, total)
				}
				select {
				case answer <- result:
				default:
					t.Fatal("the pending reload already has an answer")
				}
				waitFor(t, convergeBudget, "the reload worker to receive the answer and wait for reloadMu", func() bool {
					total, blocked := workers()
					return len(answer) == 0 && total == 1 && blocked == 1
				})

				var after *control.ReloadStatus
				var refused error
				within(t, "the reload status and refusal after receipt", func() {
					refused = c.refuseWhilePending("reload again")
					after = c.Status().Reload
				})
				if after == nil || after.Path != before.Path || !after.Since.Equal(before.Since) || !after.At.IsZero() ||
					after.State != before.State || after.Error != before.Error {
					t.Fatalf("after receipt with reloadMu held the status is %+v, want %+v", after, before)
				}
				select {
				case <-record.done:
					t.Fatalf("the %s worker finished while reloadMu was held", before.State)
				default:
				}
				want := "control: the reload of " + held.path + " asked at " + stamp(before.Since) + " " + reason +
					", so this node cannot reload again until ranet3 status --long shows how that reload ended"
				if refused == nil || refused.Error() != want {
					t.Errorf("reload after receipt while %s returned %v, want %q", before.State, refused, want)
				}
				return before, record.done
			}
			if test.at == "handover" {
				back <- test.back
				answerReload(t, held.c, held.answer, nil)
			} else {
				status, done := answerHeld(held.answer, nil)
				asked = status.Since
				awaited(t, "the proposed table worker to finish", done)
			}
			attrs, pending := nextReload(t, held.c, held.following)
			if !strings.Contains(attrs["err"], filter.Error()) || attrs["stage"] != "reborder" || attrs["applied"] != "" {
				t.Errorf("the reload refused past its table was recorded as %v", attrs)
			}
			held.reconciler.mu.Lock()
			tables := len(held.reconciler.tables)
			if tables != 2 {
				held.reconciler.mu.Unlock()
				t.Fatalf("the reconciler was handed %d tables, want the reload's and then the one before", tables)
			}
			last := held.reconciler.tables[1]
			held.reconciler.mu.Unlock()
			if want := held.old.WrittenTable().Reconcile; last.Reconcile != want {
				t.Fatalf("the last table has reconcile %s, want %s from the previous table", last.Reconcile, want)
			}
			if test.at == "later" {
				if !pending {
					t.Fatal("the refused reload left no pending restoration")
				}
				held.c.passes = nil
				held.checkBlockedVerbs(t, restoringReason)
				status, done := answerHeld(back, test.back)
				awaited(t, "the restoration worker to finish", done)
				attrs, pending = nextReload(t, held.c, held.following)
				want := status.Error
				if test.back != nil {
					want += "\nconfig: the cap.table before the reload could not be put back: " + test.back.Error()
				}
				if attrs["stage"] != "retable back" || attrs["err"] != want {
					t.Errorf("the restoration event was %v, want retable back with %q", attrs, want)
				}
				held.checkReloadCount(t, 3)
			} else {
				held.checkReloadCount(t, 2)
			}
			if pending {
				t.Error("the refused reload is still pending once the table before is answered")
			}
			held.refused(t, test.reasons...)
			if got := held.c.Status().Reload.Error; got != attrs["err"] {
				t.Errorf("the final refusal in status is %q, want the event error %q", got, attrs["err"])
			}
			held.unmoved(t)
			if got := border.Capability().Overlay; len(got) != 1 {
				t.Errorf("the filter holds the overlay %v, want the one before", got)
			}
		})
	}
}

func preparePendingVerbs(t *testing.T, c *Client) {
	t.Helper()
	c.config().Link.Listen = true
	if err := c.SetStateDir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
}

func (held *heldReload) checkBlockedVerbs(t *testing.T, reason string) {
	t.Helper()
	ctx := context.Background()
	c := held.c
	record := pendingOf(c)
	before := c.Status().Reload
	if record == nil || before == nil || before.Path != held.path || before.Since.IsZero() {
		t.Fatalf("missing reload request in status %+v", before)
	}
	refusedFor := func(what string, err error, verb string) {
		t.Helper()
		want := "control: the reload of " + held.path + " asked at " + stamp(before.Since) + " " + reason +
			", so this node cannot " + verb + " until ranet3 status --long shows how that reload ended"
		if err == nil || err.Error() != want {
			t.Errorf("%s while %s returned %v, want %q", what, before.State, err, want)
		}
	}
	if result, err := c.Up(ctx); err != nil || !strings.Contains(result.Detail, "already up") {
		t.Errorf("up on an up node while %s returned %+v and %v", before.State, result, err)
	}
	if result, err := c.SetSubsystem(ctx, control.SubsystemReconciler, true); err != nil || !strings.Contains(result.Detail, "already running") {
		t.Errorf("enable of a running reconciler while %s returned %+v and %v", before.State, result, err)
	}
	for _, on := range []bool{false, true} {
		if _, err := c.SetSubsystem(ctx, control.SubsystemResponder, on); err != nil || c.subsystemRunning(control.SubsystemResponder) != on {
			t.Errorf("setting the responder to %t while %s failed with %v", on, before.State, err)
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
	_, err = c.Reload(ctx)
	refusedFor("a reload while down", err, "reload again")
	refusedFor("a reload by signal while down", c.ReloadFrom(held.path), "reload again")
	down := c.Status().Down
	if down == nil {
		t.Fatal("down left the node up")
	}
	_, err = c.SetSubsystem(ctx, control.SubsystemReconciler, true)
	want := "control: this node is down since " + stamp(down.Since) + ", so it cannot enable until ranet3 up puts it back on the mesh"
	if err == nil || err.Error() != want || c.subsystemRunning(control.SubsystemReconciler) {
		t.Errorf("enable while down and %s returned %v, want %q with the reconciler still disabled", before.State, err, want)
	}
	_, err = c.Up(ctx)
	refusedFor("an up", err, "go up")
	if c.Status().Down == nil {
		t.Error("the refused up took the node up")
	}
	if _, err := os.Stat(flagOf(c)); err != nil {
		t.Errorf("the refused up left the flag as %v", err)
	}
	if status := c.Status().Reload; pendingOf(c) != record || status == nil || status.State != before.State ||
		status.Path != before.Path || !status.Since.Equal(before.Since) || status.Error != before.Error {
		t.Errorf("the verbs moved the reload from %+v to %+v", before, status)
	}
	held.unmoved(t)
}

func TestPendingReloadRefusesWhatWouldWaitAndLetsAStopThrough(t *testing.T) {
	ctx := context.Background()
	held := pendingReloadOf(t, func(c *Client, _ *reconcilerStandIn, _ *config.Config) {
		preparePendingVerbs(t, c)
	})
	c := held.c
	held.checkBlockedVerbs(t, "still waits for the reconciler's decision on its cap.table to be recorded")
	held.confirm(t)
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
			c, path, reconciler, _ := reloadOf(t, func(old *config.Config) { old.Cap.Table = &kernel.Table{} })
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
			following := followClientReload(t, c, reconciler)
			type answered struct {
				result control.Result
				err    error
			}
			reloaded := make(chan answered, 1)
			go func() {
				result, err := c.Reload(ctx)
				reloaded <- answered{result, err}
			}()
			awaited(t, "the reload to hand over its cap.table", handed)
			var stopped error
			within(t, "the "+name+" behind a reload in its wait", func() { stopped = verb(c) })
			if stopped != nil {
				t.Fatalf("the %s behind a reload in its wait: %v", name, stopped)
			}
			got := awaited(t, "the answer of the reload whose wait the "+name+" ended", reloaded)
			if got.err != nil || len(got.result.Missed) != 1 || got.result.Missed[0].Entry != path {
				t.Errorf("the reload whose wait the %s ended answered %+v and %v, want its file missed as pending", name, got.result, got.err)
			}
			if attrs, pending := nextReload(t, c, following); !pending || attrs["state"] != control.ReloadPending {
				t.Errorf("the reload whose wait the %s ended was recorded as %v with a reload pending %t", name, attrs, pending)
			}
			if c.config() != old {
				t.Error("the reload stored its configuration ahead of the reconciler's answer")
			}
			answerReload(t, c, answer, nil)
			if attrs, pending := nextReload(t, c, following); pending || attrs["err"] != "" || c.config() == old {
				t.Errorf("once the reconciler confirmed, the reload was recorded as %v with a reload pending %t and the old file stored %t", attrs, pending, c.config() == old)
			}
		})
	}
}

// passJudge is a reconciler's switch that judges a start in a pass, which ends once release is called or its caller leaves
type passJudge struct {
	mu       sync.Mutex
	asked    []bool
	started  chan struct{}
	released chan struct{}
	release  func()
}

func newPassJudge() *passJudge {
	released := make(chan struct{})
	return &passJudge{started: make(chan struct{}, 8), released: released, release: sync.OnceFunc(func() { close(released) })}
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
	case <-j.released:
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
	stopAfterFailure(t, c, judge.release)
	return c, judge
}

// An up and an enable of the reconciler whose wait for the start's pass ends fail, and the node stays down or the reconciler
// stays recorded as stopped
func TestUpAndEnableFailWhereTheirWaitEnds(t *testing.T) {
	want := fmt.Sprintf("the wait of %s for the reconciler's pass expired", control.Spelled(control.PassWait))
	if got := errPassWait.Error(); got != want {
		t.Errorf("the pass deadline error is %q, want %q", got, want)
	}
	ctx := context.Background()
	t.Run("up", func(t *testing.T) {
		c, judge := judgedNode(t)
		if _, err := c.Down(ctx); err != nil {
			t.Fatal(err)
		}
		spentWait(c)
		// the pass itself would succeed, so only the wait's end fails the start
		judge.release()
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
		judge.release()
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
		awaited(t, "the enable's pass to start", judge.started)
		var went error
		within(t, "the down behind an enable in its wait", func() { _, went = c.Down(ctx) })
		if went != nil {
			t.Fatalf("the down behind an enable in its wait: %v", went)
		}
		if err := awaited(t, "the answer of the enable whose wait the down ended", enabled); !errors.Is(err, errYielded) || c.subsystemRunning(control.SubsystemReconciler) {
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
		awaited(t, "the up's pass to start", judge.started)
		var disabled error
		within(t, "the disable behind an up in its wait", func() { _, disabled = c.SetSubsystem(ctx, control.SubsystemReconciler, false) })
		if disabled != nil {
			t.Fatalf("the disable behind an up in its wait: %v", disabled)
		}
		if err := awaited(t, "the answer of the up whose wait the disable ended", raised); !errors.Is(err, errYielded) || c.Status().Down == nil {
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
	var once sync.Once
	unlock := func() { once.Do(c.reloadMu.Unlock) }
	t.Cleanup(unlock)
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
	unlock()
	if err := awaited(t, "the down that asked for the node", went); err != nil {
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
		held := pendingReloadOf(t, nil)
		recordedOnce(t, held.c.events)
		held.confirm(t)
		recordedOnce(t, held.c.events)
	})
}

// longAsked is a time a verb was asked whose wait for the reconciler's passes has ended
func longAsked() time.Time { return time.Now().Add(-control.PassWait) }

// Backdating simulates an expired pass budget when a verb gets reloadMu. The verb must then start nothing.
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
		awaited(t, "the first up's pass to start", judge.started)
		go func() {
			_, err := c.up(ctx, longAsked())
			second <- err
		}()
		// the down ends the first up's wait, and the second up then gets the node
		var went error
		within(t, "the down behind the two ups", func() { _, went = c.Down(ctx) })
		if went != nil {
			t.Fatalf("the down behind the two ups: %v", went)
		}
		if err := awaited(t, "the answer of the up in its wait", first); !errors.Is(err, errYielded) {
			t.Errorf("the up in its wait answered %v, want its wait ended for the down", err)
		}
		// a start the second up asked for would succeed from here on
		judge.release()
		if err := awaited(t, "the answer of the up behind it", second); !errors.Is(err, errAskedLate) || c.Status().Down == nil {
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
		judge.release()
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

// stopAsTheDaemon must preserve the daemon's shutdown order without a reconciler answer.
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
	awaited(t, "the daemon's stop to end without the reconciler's answer", ended)
}

func stopEvents(t *testing.T, bus *events.Bus) <-chan control.Delivery {
	t.Helper()
	_, following := bus.Subscribe(func(kind, _ string, _ []slog.Attr) bool { return kind == "daemon.reload" || kind == "daemon.stopping" }, 0)
	t.Cleanup(following.Close)
	return following.C()
}

func untilClosed(t testing.TB, following <-chan control.Delivery) (out []control.Event) {
	t.Helper()
	end := time.After(convergeBudget)
	for {
		select {
		case delivery, ok := <-following:
			if !ok {
				return out
			}
			out = append(out, delivery.Event)
		case <-end:
			t.Fatal("timed out waiting for the stop to close the subscription")
		}
	}
}

// answeredWait is a wait that has ended, whose answer comes in as a select looks for that end
type answeredWait struct {
	context.Context
	answer func()
}

func (w answeredWait) Done() <-chan struct{} {
	w.answer()
	return w.Context.Done()
}

// an answer that is there as the wait ends is taken, the one for the reload's cap.table and the one for the cap.table before
// it. Each wait here brings both up at once, of which a lone select takes either.
func TestAnswerThatIsThereAsTheWaitEndsIsTaken(t *testing.T) {
	const waits = 64
	over, end := context.WithCancel(context.Background())
	end()
	refusal := errors.New("the pass failed")
	c, _, reconciler, _ := reloadOf(t, func(cfg *config.Config) { cfg.Cap.Table = &kernel.Table{} })
	for name, take := range map[string]func(wait context.Context, answer chan error) (left bool, err error){
		"the reload's cap.table": func(wait context.Context, answer chan error) (bool, error) { return awaitPass(wait, answer) },
		"the cap.table before it": func(wait context.Context, answer chan error) (bool, error) {
			reconciler.answers = append(reconciler.answers, answer)
			c.reloadMu.Lock()
			defer c.reloadMu.Unlock()
			run := &reloadRun{oldView: c.serving.Load(), cfg: c.config(), wait: wait}
			_, err := c.retableBack(run)
			return run.back != nil, err
		},
	} {
		t.Run(name, func(t *testing.T) {
			missed := 0
			for range waits {
				answer := make(chan error, 1)
				left, err := take(answeredWait{Context: over, answer: func() { answer <- refusal }}, answer)
				if left {
					missed++
				} else if err != refusal {
					t.Fatalf("the wait answered %v, want %v", err, refusal)
				}
			}
			if missed != 0 {
				t.Errorf("%d of %d waits left an answer that was there as they ended", missed, waits)
			}
		})
	}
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

// In this simulated stop without a pass answer, the reload's refusal event must precede daemon.stopping.
func TestDaemonStopEndsEachWaitAndAPendingReloadAheadOfItsOwnEvent(t *testing.T) {
	ctx := context.Background()
	const unjudged = "this node stopped before the reconciler had judged the reload's cap.table"
	ended := func(t *testing.T, c *Client, record *pendingReload, got []control.Event, stage string, reasons ...string) {
		t.Helper()
		select {
		case <-record.done:
		default:
			t.Error("the goroutine that waited for the reconciler's answer outlasted the stop")
			awaited(t, "the pending reload worker to finish", record.done)
		}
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
		if pendingOf(c) != nil {
			t.Error("a reload is still pending once the stop has ended")
		}
	}
	t.Run("a reload left pending", func(t *testing.T) {
		held := pendingReloadOf(t, nil)
		record, following := pendingOf(held.c), stopEvents(t, held.c.events)
		stopAsTheDaemon(t, held.c, held.c.events)
		ended(t, held.c, record, untilClosed(t, following), "", unjudged)
		held.unmoved(t)
	})
	// the end of the reload is held where the bus records it, and the stop stays behind it
	t.Run("the stop returns once the end of the pending reload is recorded", func(t *testing.T) {
		held := pendingReloadOf(t, nil)
		record := pendingOf(held.c)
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
		awaited(t, "the stop behind the recorded end of the pending reload", returned)
		awaited(t, "the pending reload worker to finish", record.done)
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
		answerReload(t, held.c, held.answer, nil)
		if attrs, pending := nextReload(t, held.c, held.following); !pending || attrs["stage"] != "reborder" {
			t.Fatalf("the reload refused past its table was recorded as %v with a reload pending %t", attrs, pending)
		}
		record, following := pendingOf(held.c), stopEvents(t, held.c.events)
		stopAsTheDaemon(t, held.c, held.c.events)
		ended(t, held.c, record, untilClosed(t, following), "retable back", filter.Error(), "this node stopped before the reconciler had judged the cap.table before the reload")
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
		stopAfterFailure(t, c, reconciler.answerAll)
		reloaded := make(chan control.Result, 1)
		go func() {
			result, err := c.Reload(ctx)
			if err != nil {
				t.Errorf("the reload whose wait the stop ended: %v", err)
			}
			reloaded <- result
		}()
		awaited(t, "the reload to hand over its cap.table", handed)
		stopAsTheDaemon(t, c, bus)
		if result := awaited(t, "the answer of the reload whose wait the stop ended", reloaded); len(result.Missed) != 1 || result.Missed[0].Entry != path {
			t.Errorf("the reload whose wait the stop ended answered %+v, want its file missed as pending", result)
		}
		got := untilClosed(t, following)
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
			awaited(t, "the start's pass to begin", judge.started)
			stopAsTheDaemon(t, c, events.New())
			if err := awaited(t, "the answer of the start whose wait the stop ended", started); !errors.Is(err, errYielded) || !test.holds(c) {
				t.Errorf("the start whose wait the stop ended answered %v and left the node as before %t, want its wait ended for the stop", err, test.holds(c))
			}
		})
	}
}

// A stop after confirmation still lets the remaining reload steps run.
func TestStopLeavesTheTableOfAPendingReloadOrRunsTheRestOfAConfirmedOne(t *testing.T) {
	const unjudged = "config: this node stopped before the reconciler had judged the reload's cap.table"
	var asked atomic.Int32
	var strange atomic.Bool
	leaving := func(left func(answer chan<- error) bool) func(*Client, *reconcilerStandIn, *config.Config) {
		return func(c *Client, reconciler *reconcilerStandIn, _ *config.Config) {
			answer := reconciler.answers[0]
			c.SetReconciler(Reconciler{
				Table:    reconciler.setTable,
				Enable:   func(context.Context, bool) error { return nil },
				DropHold: func() {},
				Leave: func(owed <-chan error) bool {
					asked.Add(1)
					if owed != answer {
						strange.Store(true)
					}
					return left(answer)
				},
			})
		}
	}
	confirmed := func(answer chan<- error) bool {
		answer <- nil
		return false
	}
	stopped := func(t *testing.T, held *heldReload) []control.Event {
		t.Helper()
		asked.Store(0)
		record := pendingOf(held.c)
		following := stopEvents(t, held.c.events)
		stopAsTheDaemon(t, held.c, held.c.events)
		awaited(t, "the pending reload worker to finish", record.done)
		got := untilClosed(t, following)
		if len(got) != 2 || got[0].Kind != "daemon.reload" || got[1].Kind != "daemon.stopping" {
			t.Fatalf("the stop recorded %+v, want the end of the reload and then the stop", got)
		}
		if asked.Load() != 1 || strange.Load() {
			t.Errorf("the stop asked the reconciler for %d withdrawals, one of another answer %t, want one of the reload's table", asked.Load(), strange.Load())
		}
		if pendingOf(held.c) != nil {
			t.Error("a reload is still pending once the stop has ended")
		}
		return got
	}
	wrappedStop := fmt.Errorf("kernel: sourced reload failed: %w", kernel.ErrStopping)
	wrappedLeft := fmt.Errorf("kernel: sourced reload failed: %w", kernel.ErrTableLeft)
	restore := errors.New("owned kernel state could not be restored: write the mirror: no buffer space available")
	joined := fmt.Errorf("kernel: sourced reload failed: %w", errors.Join(kernel.ErrTableLeft, restore))
	for _, test := range []struct {
		name   string
		answer error
		want   string
	}{
		{"no answer", nil, unjudged},
		{"bare stop", kernel.ErrStopping, unjudged},
		{"bare withdrawal", kernel.ErrTableLeft, unjudged},
		{"wrapped stop", wrappedStop, unjudged + "\n" + wrappedStop.Error()},
		{"wrapped withdrawal", wrappedLeft, unjudged + "\n" + wrappedLeft.Error()},
		{"wrapped restoration failure", joined, unjudged + "\n" + joined.Error()},
	} {
		t.Run(test.name, func(t *testing.T) {
			held := pendingReloadOf(t, leaving(func(answer chan<- error) bool {
				if test.answer != nil {
					answer <- test.answer
				}
				return true
			}))
			record := pendingOf(held.c)
			refusal := record.run.result.Refused
			before := held.c.serving.Load()
			_, other := held.c.events.Subscribe(func(kind, _ string, _ []slog.Attr) bool {
				return kind != "daemon.reload" && kind != "daemon.stopping"
			}, 0)
			t.Cleanup(other.Close)
			following := other.C()
			attrs := stopped(t, held)[0].Attrs
			if _, staged := attrs["stage"]; staged || attrs["applied"] != "" || attrs["path"] != held.path || attrs["err"] != test.want {
				t.Errorf("unjudged reload event %v, want %q without a stage or applied changes", attrs, test.want)
			}
			status := held.c.Status().Reload
			if status == nil || status.State != control.ReloadRefused || status.At.IsZero() || status.Path != held.path || status.Error != test.want {
				t.Errorf("unjudged reload status %+v, want refusal %q", status, test.want)
			}
			if record.run.result.Refused != refusal || held.c.serving.Load() != before {
				t.Error("an unjudged reload changed trust or the serving state")
			}
			if extra := untilClosed(t, following); len(extra) != 0 {
				t.Errorf("an unjudged reload emitted extra events %v", extra)
			}
			held.unmoved(t)
		})
	}
	t.Run("a table whose pass had failed", func(t *testing.T) {
		judged := errors.New("kernel: the pass could not stand the table")
		held := pendingReloadOf(t, leaving(func(answer chan<- error) bool {
			answer <- judged
			return true
		}))
		if got := stopped(t, held); got[0].Attrs["err"] != judged.Error() || got[0].Attrs["stage"] != "retable" || got[0].Attrs["applied"] != "" {
			t.Errorf("the reload whose table the reconciler had refused was recorded as %v, want the reconciler's reason", got[0].Attrs)
		}
		held.refused(t, judged.Error())
		if got := held.c.Status().Reload.Error; got != judged.Error() {
			t.Errorf("the judged refusal in status is %q, want %q", got, judged)
		}
		held.unmoved(t)
	})
	t.Run("a table the reconciler had confirmed", func(t *testing.T) {
		held := pendingReloadOf(t, leaving(confirmed))
		// a dialer the file does not name, which a reload stops and waits for
		const unnamed = "example/unnamed:0@0"
		canceled := make(chan struct{})
		held.c.dialersMu.Lock()
		held.c.dialers[unnamed] = &dialer{cancel: sync.OnceFunc(func() { close(canceled) }), wake: make(chan struct{}, 1), done: canceled}
		held.c.dialersMu.Unlock()
		if got := stopped(t, held); got[0].Attrs["err"] != "" || !strings.Contains(got[0].Attrs["applied"], "cap.table") {
			t.Errorf("the reload whose table the reconciler had confirmed was recorded as %v, want it applied", got[0].Attrs)
		}
		if status := held.c.Status().Reload; status == nil || status.State != control.ReloadApplied || status.Error != "" {
			t.Errorf("the status shows the reload whose table the reconciler had confirmed as %+v, want it applied", status)
		}
		if stored := held.c.config().Cap.Table.Reconcile; stored != schema.Duration(time.Minute) || held.c.speaker.Stats().Originated != 1 {
			t.Errorf("the node stores cap.table reconcile %s and announces %d prefixes, want what the confirmed reload names", stored, held.c.speaker.Stats().Originated)
		}
		held.c.sessions.mu.Lock()
		hurried := held.c.sessions.hurried
		held.c.sessions.mu.Unlock()
		if !hurried {
			t.Error("the stop that waited for the rest of the reload closes its sessions with the wait of a node leaving the mesh, want the grace alone")
		}
		held.c.dialersMu.Lock()
		_, kept := held.c.dialers[unnamed]
		held.c.dialersMu.Unlock()
		if !kept || isClosed(canceled) {
			t.Error("the rest of the reload behind the stop stopped a dialer the file does not name, want it left to the stop, which stops every dialer")
		}
	})
	t.Run("a table the reconciler had confirmed, with a later step refused", func(t *testing.T) {
		filter := errors.New("the antispoof filter refused the overlay")
		const before = "this node stopped before the reconciler had judged the cap.table before the reload"
		var border *borderRecord
		held := pendingReloadOf(t, func(c *Client, reconciler *reconcilerStandIn, next *config.Config) {
			leaving(confirmed)(c, reconciler, next)
			old := c.config()
			old.Overlay = overlayOf("192.0.2.0/24")
			border = &borderRecord{border: *old.Border()}
			c.SetBorder(border)
			next.Overlay = overlayOf("192.0.2.0/24", "198.51.100.0/24")
			// the reconciler never answers for the table before
			reconciler.answers = append(reconciler.answers, make(chan error, 1))
		})
		border.mu.Lock()
		border.refusal = filter
		border.mu.Unlock()
		got := stopped(t, held)
		if got[0].Attrs["stage"] != "reborder" || !strings.Contains(got[0].Attrs["err"], filter.Error()) || !strings.Contains(got[0].Attrs["err"], before) {
			t.Errorf("the reload refused behind the stop was recorded as %v, want the filter's refusal and the table before unjudged", got[0].Attrs)
		}
		held.refused(t, filter.Error(), before)
		held.unmoved(t)
		if handed := held.reconciler.handed(); handed != 2 {
			t.Errorf("the reconciler was handed %d tables, want the reload's and then the one before", handed)
		}
	})
}

// ReconcilerOf sets the Leave hook, and the hook answers false for a reconciler that owes no answer. With no hook set a stop
// counts every pending table as left, one the reconciler had confirmed among them.
func TestReconcilerOfWiresTheLeaveOfATable(t *testing.T) {
	leave := ReconcilerOf(&kernel.Reconciler{}).Leave
	if leave == nil {
		t.Fatal("ReconcilerOf leaves the Leave hook unset")
	}
	if leave(make(chan error)) {
		t.Error("a reconciler that owes no answer let a table be left")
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
		// the device refuses the reload's MTU, and the filter refuses each request from the table before on
		c.Mesh = netstack.NewOnDeviceWithMTU(&routeTun{}, func(string, int) error { return refused })
		t.Cleanup(c.Mesh.Close)
		c.SetReconciler(Reconciler{Table: func(table kernel.Table, overlay []schema.Prefix, announced []netip.Prefix) (<-chan error, error) {
			if reconciler.handed() == 1 {
				border.mu.Lock()
				border.refusal = stuck
				border.mu.Unlock()
			}
			return reconciler.setTable(table, overlay, announced)
		}, Enable: func(context.Context, bool) error { return nil }, DropHold: func() {}})
		next.Overlay = overlayOf("192.0.2.0/24", "198.51.100.0/24")
		next.Link.MTU = 2000
		reconciler.answers = append(reconciler.answers, back)
	})
	answerReload(t, held.c, held.answer, nil)
	attrs, pending := nextReload(t, held.c, held.following)
	status := held.c.Status().Reload
	if !pending || attrs["stage"] != "tun mtu" || status == nil || status.State != control.ReloadRestoring {
		t.Fatalf("the reload whose MTU the device refused was recorded as %v, the status shows %+v and a reload is pending %t", attrs, status, pending)
	}
	for _, reason := range []string{refused.Error(), stuck.Error(), "the old policy could not be restored"} {
		if !strings.Contains(attrs["err"], reason) || !strings.Contains(status.Error, reason) {
			t.Errorf("with the table before unanswered the event reads %q and the status %q, want %q in both", attrs["err"], status.Error, reason)
		}
	}
	answerReload(t, held.c, back, nil)
	attrs, pending = nextReload(t, held.c, held.following)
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
	c, path, reconciler, _ := reloadOf(t, func(old *config.Config) { old.Cap.Table = &kernel.Table{} })
	answer := make(chan error, 1)
	reconciler.answers = []chan error{answer}
	old := c.config()
	next := *old
	next.Cap.Table = &kernel.Table{Reconcile: schema.Duration(time.Minute)}
	writeConfig(t, path, &next)
	spentWait(c)
	following := followClientReload(t, c, reconciler)
	var err error
	// the answer the reload outlasts its wait for is held back, so a reload that waits for it never returns
	within(t, "the reload asked by signal to return once its wait has ended", func() { err = c.ReloadFrom(path) })
	if err != nil {
		t.Fatalf("the reload left pending answered %v", err)
	}
	if attrs, pending := nextReload(t, c, following); !pending || attrs["state"] != control.ReloadPending || c.config() != old {
		t.Fatalf("the reload was recorded as %v with a reload pending %t and the old file stored %t", attrs, pending, c.config() == old)
	}
	answerReload(t, c, answer, nil)
	if attrs, pending := nextReload(t, c, following); pending || attrs["err"] != "" || c.config() == old {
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
	c, path, reconciler, _ := reloadOf(t, func(old *config.Config) { old.Cap.Table = &kernel.Table{} })
	old := c.config()
	old.Overlay = overlayOf("192.0.2.0/24")
	border := &borderRecord{border: *old.Border()}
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
		if reconciler.handed() == 0 {
			// the filter refuses from the reload's table on
			border.mu.Lock()
			border.refusal = filter
			border.mu.Unlock()
		}
		if reconciler.handed() == 1 {
			// the budget ends as the table before is handed back
			end(errPassWait)
		}
		return reconciler.setTable(table, overlay, announced)
	}})
	following := followClientReload(t, c, reconciler)
	var err error
	// the answer to the table before is held back until the reload has returned, so a reload that waits for it never does
	within(t, "the reload to be refused once its budget has ended", func() { err = c.ReloadFrom(path) })
	if !errors.Is(err, filter) {
		t.Fatalf("the reload returned %v without the original filter refusal", err)
	}
	const suffix = "\nconfig: the daemon has not recorded a result for restoring the previous cap.table"
	if got, want := err.Error(), filter.Error()+suffix; got != want {
		t.Fatalf("the reload refusal is %q, want %q", got, want)
	}
	if budgets != 1 {
		t.Errorf("the reload started %d budgets, want one for all its waits", budgets)
	}
	attrs, pending := nextReload(t, c, following)
	status := c.Status().Reload
	if !pending || attrs["stage"] != "reborder" || status == nil || status.State != control.ReloadRestoring || !strings.Contains(status.Error, filter.Error()) {
		t.Fatalf("the refused reload was recorded as %v, the status shows %+v and a reload is pending %t", attrs, status, pending)
	}
	if c.config() != old {
		t.Error("the refused reload stored its configuration")
	}
	answerReload(t, c, back, nil)
	attrs, pending = nextReload(t, c, following)
	if pending || attrs["stage"] != "retable back" || !strings.Contains(attrs["err"], filter.Error()) {
		t.Errorf("the answer to the table before was recorded as %v with a reload pending %t", attrs, pending)
	}
	if status := c.Status().Reload; status == nil || status.State != control.ReloadRefused || status.At.IsZero() {
		t.Errorf("the status shows the refused reload as %+v", status)
	}
}
