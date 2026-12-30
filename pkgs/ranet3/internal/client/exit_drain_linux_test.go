// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package client

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

// slowDrains has each drain of the node's tun last until the test ends it, and returns them as they are asked for.
func slowDrains(p *publishCase) <-chan chan struct{} {
	asked := make(chan chan struct{}, 16)
	p.c.drainTUN = func() (<-chan struct{}, func() error) {
		over := make(chan struct{})
		asked <- over
		return over, noFault
	}
	return asked
}

func noFault() error { return nil }

func drainAsked(t *testing.T, asked <-chan chan struct{}) chan struct{} {
	t.Helper()
	select {
	case over := <-asked:
		return over
	case <-time.After(5 * time.Second):
		t.Fatal("the tun was not drained")
		return nil
	}
}

// Each way to no exit, without cap.exit or with none chosen, by which one can have led the host's default into the tun leaves the tun on what it
// did until what it held is through, and no further report opens it then.
func TestTunIsDrainedAheadOfModeOff(t *testing.T) {
	refuses := publishWant{sids: publishRefuses, mtu: 1400, owed: true}
	off := func(t *testing.T, p *aheadCase) { p.reload(t, func(next *config.Config) { next.Cap.Exit = nil }) }
	for _, tc := range []struct {
		name string
		from func(t *testing.T) *aheadCase
		ask  func(t *testing.T, p *aheadCase)
		pass func(*kernel.ExitReport)
		// waits holds during the drain
		waits publishWant
	}{
		{"a file without cap.exit", nearSettled, off, aheadOff, publishWant{sids: 1, mtu: 1336, waiting: 1400, owed: true}},
		{"a file without cap.exit, and down", nearSettled, func(t *testing.T, p *aheadCase) {
			off(t, p)
			if _, err := p.c.Down(t.Context()); err != nil {
				t.Fatal(err)
			}
		}, stopped, publishWant{sids: publishRefuses, mtu: 1336, waiting: 1400, owed: true}},
		{"a file with no exit chosen", nearSettled, func(t *testing.T, p *aheadCase) { p.reload(t, publishNone) }, aheadOff,
			publishWant{sids: 1, mtu: 1336, waiting: 1400, owed: true}},
		{"a saved clear", nearSettled, func(t *testing.T, p *aheadCase) {
			p.c.reloadMu.Lock()
			p.c.record.dir = t.TempDir()
			p.c.reloadMu.Unlock()
			answered := make(chan error, 1)
			go func() {
				_, err := p.c.ClearExit(t.Context())
				answered <- err
			}()
			t.Cleanup(func() {
				if err := <-answered; err != nil {
					t.Errorf("the clear was refused with %v", err)
				}
			})
			waitFor(t, 5*time.Second, "the clear to be asked for", func() bool {
				p.c.reloadMu.Lock()
				defer p.c.reloadMu.Unlock()
				return p.c.requested.resolution.State == "none"
			})
		}, aheadOff, publishWant{sids: 1, mtu: 1336, waiting: 1400, owed: true}},
		{"a refused path in mode off", aheadOf, func(t *testing.T, p *aheadCase) {
			p.at[1] = func() error { return errors.New("the reconciler refused the table") }
			_ = p.fails(t, publishNear)
		}, aheadOff, refuses},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := tc.from(t)
			drains := slowDrains(p.publishCase)
			p.follow(t)
			tc.ask(t, p)
			if len(drains) != 0 {
				t.Fatal("the tun was drained ahead of the report that settles the request")
			}
			p.decided(t, p.settle(p.stamp(), tc.pass))
			over := drainAsked(t, drains)
			p.want(t, "with the tun not drained", tc.waits)
			// so the end of the drain alone wakes the client
			p.c.reloadMu.Lock()
			p.c.drain.late = time.Now().Add(time.Hour)
			p.c.reloadMu.Unlock()
			p.decided(t, p.settle(p.stamp(), tc.pass))
			p.want(t, "behind a second report", tc.waits)
			if len(drains) != 0 {
				t.Error("a second report began another drain")
			}
			close(over)
			waitFor(t, 5*time.Second, "the tun to follow the mesh", func() bool {
				p.c.reloadMu.Lock()
				defer p.c.reloadMu.Unlock()
				return !p.c.steeringPending
			})
			if steering := p.c.Mesh.Steering(); !leavesToMesh(steering) {
				t.Errorf("the tun steers to %v and refuses %t, want the mesh's own choice", steering.Default(), steering.RefusesDefault())
			}
		})
	}
}

// A path is refused while the tun is drained for mode off, and its table had led the host's defaults into the tun until then. The drain from
// before that says nothing of what came in by it, so the tun is drained anew.
func TestDrainDoesNotCountBehindARefusedPath(t *testing.T) {
	p := nearSettled(t)
	drains := slowDrains(p.publishCase)
	p.reload(t, func(next *config.Config) { next.Cap.Exit = nil })
	p.settle(p.stamp(), aheadOff)
	p.publish()
	before := drainAsked(t, drains)
	p.at[len(p.refused)+1] = func() error { return errors.New("the reconciler refused the table") }
	_ = p.fails(t, publishNear)
	close(before)
	p.settle(p.stamp(), aheadOff)
	p.publish()
	if len(drains) != 1 {
		t.Fatalf("the tun was drained %d times behind the refused path, want once", len(drains))
	}
	if steering := p.c.Mesh.Steering(); !steering.RefusesDefault() {
		t.Errorf("the tun steers to %v before it is drained, want it to refuse a default", steering.Default())
	}
	close(<-drains)
	p.publish()
	p.want(t, "once it is drained", aheadFollows)
}

// nearSettled is a node that has settled on the near path.
func nearSettled(t *testing.T) *aheadCase {
	t.Helper()
	p := aheadFrom(t, publishExitOf("near", "none", "near", "far"))
	p.want(t, "at the start", publishWant{sids: 1, mtu: 1336})
	return p
}

// A move to an exit, auto or a refusal takes what is late with the rest, and asks for no drain.
func TestOnlyNoExitDrainsTheTun(t *testing.T) {
	p := nearSettled(t)
	saves := func(saved *exitchoice.Choice) {
		p.c.reloadMu.Lock()
		defer p.c.reloadMu.Unlock()
		p.c.record.saved = saved
	}
	drains := slowDrains(p.publishCase)
	for _, tc := range []struct {
		name   string
		change func(*config.Config)
		want   publishWant
	}{
		{"a longer path", publishFar, publishWant{sids: 2, mtu: 1320}},
		{"auto", func(next *config.Config) { next.Cap.Exit = publishExitOf("auto", "none", "near", "far") }, publishWant{mtu: 1400}},
		{"a choice held beside the uplink", func(next *config.Config) {
			saves(&exitchoice.Choice{Kind: "path", Name: "gone"})
			next.Cap.Exit = publishExitOf("near", "uplink", "near", "far")
		}, publishWant{sids: publishRefuses, mtu: 1400}},
		{"a path", func(next *config.Config) { saves(nil); publishNear(next) }, publishWant{sids: 1, mtu: 1336}},
	} {
		p.reload(t, tc.change)
		p.settle(p.stamp(), func(r *kernel.ExitReport) {
			if p.c.requested.direct() {
				aheadOff(r)
			}
		})
		p.publish()
		p.want(t, tc.name, tc.want)
	}
	if len(drains) != 0 {
		t.Errorf("the tun was drained %d times", len(drains))
	}
}

// In mode off, a stop and a start leave the tun open, where no exit was in since the tun last followed the mesh.
func TestNoDrainWithoutAnExitBefore(t *testing.T) {
	p := aheadOf(t)
	drains := slowDrains(p.publishCase)
	staysOpen := func(when string) {
		t.Helper()
		for _, step := range []struct {
			name string
			ask  func(*Client, context.Context) error
			pass func(*kernel.ExitReport)
		}{
			{"down", func(c *Client, ctx context.Context) error { _, err := c.Down(ctx); return err }, stopped},
			{"up", func(c *Client, ctx context.Context) error { _, err := c.Up(ctx); return err }, aheadOff},
		} {
			if err := step.ask(p.c, t.Context()); err != nil {
				t.Fatal(err)
			}
			p.want(t, when+", ahead of the report on "+step.name, publishWant{mtu: 1400, owed: true})
			p.settle(p.stamp(), step.pass)
			p.publish()
			p.want(t, when+", behind the report on "+step.name, aheadFollows)
		}
		if len(drains) != 0 {
			t.Fatalf("%s: the tun was drained %d times", when, len(drains))
		}
	}
	staysOpen("with no exit at all")
	p.reload(t, publishNear)
	p.settle(p.stamp(), nil)
	p.publish()
	p.reload(t, func(next *config.Config) { next.Cap.Exit = nil })
	p.settle(p.stamp(), aheadOff)
	p.publish()
	close(drainAsked(t, drains))
	p.publish()
	p.want(t, "once the tun is drained of the exit", aheadFollows)
	staysOpen("with the exit drained")
}

// A start drains the tun where routes or rules of an earlier process can have led into it, and where it cannot know.
func TestStartKnowsWhatWasLeft(t *testing.T) {
	const table = uint32(kernel.DefaultTable)
	overlay := netip.MustParsePrefix("3fff::/20")
	exits := kernel.DumpedRule{Priority: 5440, IIF: "lo", Action: "lookup", Table: table}
	rules := func(proto uint8, ours ...kernel.DumpedRule) func() ([]kernel.DumpedRule, error) {
		return func() ([]kernel.DumpedRule, error) {
			held := []kernel.DumpedRule{{Protocol: 2, Action: "lookup", Table: uint32(schema.TableMain)}}
			for _, rule := range ours {
				rule.Protocol = proto
				held = append(held, rule)
			}
			return held, nil
		}
	}
	for _, tc := range []struct {
		name              string
		created, attached bool
		proto             uint8
		rules             func() ([]kernel.DumpedRule, error)
		want              bool
	}{
		{"nothing left", false, false, 0, rules(3), false},
		{"an exit's rule", false, false, 0, rules(kernel.DefaultProtocol, exits), true},
		{"an exit's rule under the protocol the file names", false, false, 99, rules(99, exits), true},
		{"such a rule of another program", false, false, 99, rules(kernel.DefaultProtocol, exits), false},
		{"what a clean stop leaves", false, false, 0, rules(kernel.DefaultProtocol,
			kernel.DumpedRule{Priority: 32764, To: overlay, Action: "lookup", Table: uint32(schema.TableMain), Suppress: kernel.SuppressUpTo(19)},
			kernel.DumpedRule{Priority: 32765, To: overlay, Action: "unreachable"}), false},
		{"the rules without an exit", false, false, 0, rules(kernel.DefaultProtocol,
			kernel.DumpedRule{Priority: 5110, To: overlay, Action: "lookup", Table: table},
			kernel.DumpedRule{Priority: 5420, Action: "lookup", Table: table, Suppress: kernel.SuppressUpTo(15)},
			kernel.DumpedRule{Priority: 5430, From: overlay, Action: "lookup", Table: table}), false},
		{"rules that cannot be read", false, false, 0, func() ([]kernel.DumpedRule, error) { return nil, errors.New("no rules") }, true},
		{"a tun that was there", false, true, 0, rules(3), true},
		{"a tun nothing can have led into", true, false, 0, func() ([]kernel.DumpedRule, error) { return nil, kernel.ErrUnsupported }, false},
	} {
		cfg := &config.Config{}
		cfg.Cap.Table = &kernel.Table{Proto: tc.proto}
		c := &Client{Mesh: &netstack.Mesh{Created: tc.created, Attached: tc.attached}, ruleDump: tc.rules}
		if got := c.ledBefore(cfg); got != tc.want {
			t.Errorf("%s: a start counts the tun as led into %t, want %t", tc.name, got, tc.want)
		}
	}
}

// A start in mode off drains a tun of before, and a new one not. On a choice that is held its own table leads into the tun.
func TestStartKnowsWhatLeadsIntoTheTun(t *testing.T) {
	for _, tc := range []struct {
		name       string
		left, held bool
	}{{"a new tun", false, false}, {"a tun of before", true, false}, {"a new tun under a held choice", false, true}} {
		cfg, privateKey, reg := runtimeFixture(t)
		cfg.Cap.Table = &kernel.Table{}
		var unread error
		if tc.held {
			cfg.Cap.Exit, unread = publishExitOf("auto", "none"), errors.New("no choice can be read")
		}
		requested, err := prepareExit(cfg, nil, unread, initialExitChange(cfg))
		if err != nil {
			t.Fatal(err)
		}
		mesh := netstack.NewRoutesOnly()
		mesh.Created, mesh.Attached = !tc.left, tc.left
		c, err := newClient(cfg, requested, testSigner(privateKey), trust(t, reg), mesh, nil, events.New())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		c.reloadMu.Lock()
		if want := tc.left || tc.held; c.led != want || c.drains() != (want && !tc.held) {
			t.Errorf("%s: a start counts it as led into %t and drains it %t, want %t and %t", tc.name, c.led, c.drains(), want, want && !tc.held)
		}
		if refuses := c.Mesh.Steering().RefusesDefault(); refuses != (tc.left || tc.held) {
			t.Errorf("%s: a start has it refuse a default %t, want %t", tc.name, refuses, tc.left || tc.held)
		}
		c.reloadMu.Unlock()
	}
}

// Behind the begin of a stop nothing follows a drain, so it ends there and wakes the client no more. No exit carries on here, since a stop
// ends that by a request of its own.
func TestStopEndsTheDrain(t *testing.T) {
	p := nearSettled(t)
	drains := slowDrains(p.publishCase)
	p.reload(t, func(next *config.Config) { next.Cap.Exit = nil })
	if _, err := p.c.Down(t.Context()); err != nil {
		t.Fatal(err)
	}
	p.settle(p.stamp(), stopped)
	p.publish()
	close(drainAsked(t, drains))
	p.c.BeginStop()
	p.publish()
	p.c.reloadMu.Lock()
	defer p.c.reloadMu.Unlock()
	if over, late := p.c.drain.signals(); over != nil || late != nil {
		t.Error("a drain goes on behind the begin of the stop")
	}
}

// A refused reload that asked for an exit has a node without one drain its tun. However long that takes, the node then follows no exit, so
// nothing tells of one.
func TestLastingDrainOfARefusedExitIsFollowedByNone(t *testing.T) {
	refused := errors.New("the reconciler refused the table")
	p := aheadOf(t)
	before, written := len(p.published()), capturedLog(t)
	drains := slowDrains(p.publishCase)
	p.at[1] = func() error { return refused }
	if err := p.fails(t, publishNear); !errors.Is(err, refused) {
		t.Fatalf("the reload was refused with %v, want %v", err, refused)
	}
	p.settle(p.stamp(), aheadOff)
	p.publish()
	over := drainAsked(t, drains)
	p.c.reloadMu.Lock()
	p.c.drain.late = time.Now()
	p.c.reloadMu.Unlock()
	p.publish()
	if waits := p.c.exitWaits.Load(); waits == nil || !waits.drain {
		t.Fatalf("past the drain's patience the node waits for %+v, want the drain", waits)
	}
	close(over)
	p.publish()
	p.want(t, "once it is drained", aheadFollows)
	if got, lines := len(p.published())-before, written.count("the tun follows the requested exit"); got != 0 || lines != 0 {
		t.Errorf("the node recorded %d times and logged %d lines on an exit it follows", got, lines)
	}
}

// A drain that lasts is kept as the reason with what holds it up, and logged once for each reason, and the tun stays as it is.
func TestLastingDrainIsNamed(t *testing.T) {
	written := capturedLog(t)
	p := nearSettled(t)
	over, unread := make(chan struct{}), errors.New("the kernel does not say")
	var fault atomic.Pointer[error]
	p.c.drainTUN = func() (<-chan struct{}, func() error) {
		return over, func() error {
			if err := fault.Load(); err != nil {
				return *err
			}
			return nil
		}
	}
	p.follow(t)
	ahead := time.Now()
	p.reload(t, func(next *config.Config) { next.Cap.Exit = nil })
	p.decided(t, p.settle(p.stamp(), aheadOff))
	// behind a stall as long as the drain's patience the reason is rightly there
	if waits := p.c.exitWaits.Load(); waits != nil && time.Since(ahead) < drainPatience {
		t.Errorf("the reason is %q as the drain begins", waits.cause)
	}
	named := func(when string, unreadable bool) {
		t.Helper()
		waitFor(t, 5*time.Second, "the reason "+when, func() bool {
			waits := p.c.exitWaits.Load()
			return waits != nil && waits.drain && strings.Contains(waits.cause, unread.Error()) == unreadable
		})
		p.want(t, when, publishWant{sids: 1, mtu: 1336, waiting: 1400, owed: true})
	}
	named("past the drain's patience", false)
	fault.Store(&unread)
	named("with a count that cannot be read", true)
	fault.Store(nil)
	named("with the count read again", false)
	time.Sleep(drainPatience * 3 / 2)
	if lines := written.lines("the tun does not follow the exit asked for yet"); len(lines) != 3 || !strings.Contains(lines[1], unread.Error()) {
		t.Errorf("the log names what the tun waits for in %q, want a line for each of 3 reasons", lines)
	}
	close(over)
	waitFor(t, 5*time.Second, "no reason", func() bool { return p.c.exitWaits.Load() == nil })
	p.want(t, "once it is drained", aheadFollows)
}
