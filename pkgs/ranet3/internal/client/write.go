// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/identity"
)

// This file is the runtime's side of the control socket's write path: the
// verbs of control.Sink and the operational state they own, down and up
// apart, which updown.go holds, and the exit verbs, which exit_verb.go holds.
//
// None of them touches the configuration, which keeps its two entry points,
// the file and SIGHUP. What they act on is whether a subsystem the file
// already describes is running right now, which session this node holds for a
// peer, and when the next Child SA is negotiated. Every one of those is
// reversible, bounded and already in the file's gift. See the control package
// doc for who may ask for them.
//
// The state lives here and nowhere else. A restart starts everything the file
// names, and a reload leaves it alone: the trust document is rewritten every
// time any node joins the mesh, so a reload that started a subsystem again
// would undo a decision somebody took minutes earlier, on a schedule nobody
// chose.

// startedSubsystems is the state a node comes up in, which is the state its
// file describes.
func startedSubsystems() map[control.Subsystem]bool {
	running := make(map[control.Subsystem]bool, len(control.Subsystems))
	for _, name := range control.Subsystems {
		running[name] = true
	}
	return running
}

// SetConfigPath records where this node's configuration was read from, so the
// reload verb re-reads the file SIGHUP re-reads. The daemon sets it, and a
// client it was never set on reloads through ReloadFrom with its own path.
func (c *Client) SetConfigPath(path string) { c.configPath.Store(&path) }

// noteVerb records a verb with the caller the socket reported, and what it came to
// it is recorded under the path of each session or dialer it acted on, as every other event about a peer is
// and under the path of each it missed with why in the attribute err
// one that acted on none and missed none is recorded once without a peer
// the peer as the caller named it goes in the attribute peer
func (c *Client) noteVerb(ctx context.Context, verb, peer string, result control.Result, err error, attrs ...slog.Attr) {
	attrs = append([]slog.Attr{slog.String("verb", verb)}, attrs...)
	if peer != "" {
		attrs = append(attrs, slog.String("peer", peer))
	}
	if caller, known := control.CallerOf(ctx); known {
		attrs = append(attrs, slog.Any("uid", caller.UID), slog.Any("pid", caller.PID))
	}
	if err != nil {
		attrs = append(attrs, slog.String("err", err.Error()))
	}
	if len(result.Acted) == 0 && len(result.Missed) == 0 {
		c.events.Emit("control.verb", "", attrs...)
	}
	for _, path := range result.Acted {
		c.events.Emit("control.verb", path, attrs...)
	}
	for _, missed := range result.Missed {
		c.events.Emit("control.verb", missed.Entry, append(slices.Clip(attrs), slog.String("err", missed.Reason))...)
	}
}

// SetSubsystem stops or starts one subsystem, reporting whether the state moved
// and refusing a subsystem this node does not run.
func (c *Client) SetSubsystem(ctx context.Context, name control.Subsystem, on bool) (control.Result, error) {
	return c.setSubsystem(ctx, name, on, time.Now())
}

// setSubsystem is SetSubsystem asked at asked, from which a start of the reconciler counts its wait for the pass
func (c *Client) setSubsystem(ctx context.Context, name control.Subsystem, on bool, asked time.Time) (_ control.Result, err error) {
	verb := "disable"
	if on {
		verb = "enable"
	}
	defer func() { c.noteVerb(ctx, verb, "", control.Result{}, err, slog.String("subsystem", string(name))) }()
	if !slices.Contains(control.Subsystems, name) {
		return control.Result{}, fmt.Errorf("control: no subsystem is called %q, so nothing changed: this node runs %s",
			name, strings.Join(control.SubsystemNames(), ", "))
	}
	if name == control.SubsystemReconciler && !on {
		c.lockAhead()
	} else {
		c.reloadMu.Lock()
	}
	defer c.reloadMu.Unlock()
	c.runningMu.Lock()
	defer c.runningMu.Unlock()
	if err := c.subsystemRuns(name); err != nil {
		return control.Result{}, err
	}
	// read under the lock down applies its stop under, so an enable and a down cannot cross
	if on {
		if err := c.refuseWhileDown("enable"); err != nil {
			return control.Result{}, err
		}
	}
	wait := ctx
	if on && name == control.SubsystemReconciler && !c.running[name] {
		if err := c.refuseWhileStopping("enable the reconciler"); err != nil {
			return control.Result{}, err
		}
		if err := c.refuseWhilePending("enable the reconciler"); err != nil {
			return control.Result{}, err
		}
		budget, done, late := c.passBudget(asked)
		if late != nil {
			return control.Result{}, fmt.Errorf("control: could not enable the reconciler: %w", late)
		}
		defer done()
		wait = budget
	}
	if c.running[name] == on {
		// a stopped reconciler asked to stop again is woken for a pass at once,
		// which takes up a withdrawal still owed without waiting out its retry
		if name == control.SubsystemReconciler && !on {
			if err := c.applySubsystem(wait, name, on); err != nil {
				return control.Result{}, err
			}
		}
		return control.Result{Acted: []string{string(name)},
			Detail: fmt.Sprintf("The %s was already %s", name, startedStopped(on))}, nil
	}
	// runningMu covers the request and the record update. An enable that
	// fails is not recorded, though the pass of a withdrawn sourced start can
	// still write and leave withdrawal and cleanup due. A disable that fails
	// is recorded, since the reconciler stores it before the wait that the
	// error is about.
	if err := c.applySubsystem(wait, name, on); err != nil {
		if !on {
			c.setRunning(name, false)
		}
		return control.Result{}, err
	}
	c.setRunning(name, on)
	slog.Info(fmt.Sprintf("control: the %s is %s", name, startedStopped(on)))
	return control.Result{Acted: []string{string(name)},
		Detail: fmt.Sprintf("The %s is %s", name, startedStopped(on))}, nil
}

// subsystemRuns refuses a subsystem this node's file never turned on. It is a
// refusal rather than a quiet success because an operator told "steering is
// stopped" by a node that never steered has been told nothing, and the answer
// they need is which of their assumptions is wrong.
func (c *Client) subsystemRuns(name control.Subsystem) error {
	switch name {
	case control.SubsystemReconciler:
		// a node configuring its routes externally refuses the verb by name
		if c.reconcilerNow().Enable == nil {
			return errors.New("control: this node reconciles no routes, so there is nothing to stop: it writes no cap.table block and its routes are configured outside it")
		}
	case control.SubsystemSteering:
		if steering := c.Mesh.Steering(); len(steering.Entries()) == 0 {
			if steering.Default() != nil {
				return errors.New("control: this node has no cap.segment steer policy to stop, and the exit path stays in place")
			}
			if steering.RefusesDefault() {
				return errors.New("control: this node has no cap.segment steer policy to stop, and the default exit refusal stays in place")
			}
			return errors.New("control: this node steers nothing, so there is nothing to stop: cap.segment configures no steer policy")
		}
	case control.SubsystemResponder:
		if !c.config().Link.Listen {
			return errors.New("control: this node answers no dials, so there is nothing to stop: link.listen is off")
		}
	}
	return nil
}

// applySubsystem leaves the responder to read running per handshake.
// wait limits the caller's wait for a sourced start, and for the last
// withdrawal of a failed mesh, all that a stop of the reconciler waits for.
func (c *Client) applySubsystem(wait context.Context, name control.Subsystem, on bool) error {
	switch name {
	case control.SubsystemReconciler:
		r := c.reconcilerNow()
		if !on && r.DropHold != nil {
			r.DropHold()
		}
		return c.enableReconciler(wait, on)
	case control.SubsystemSteering:
		c.Mesh.SetSteeringEnabled(on)
	}
	return nil
}

// setRunning records whether name runs. c.runningMu is held.
func (c *Client) setRunning(name control.Subsystem, on bool) {
	c.recordMu.Lock()
	defer c.recordMu.Unlock()
	c.running[name] = on
}

// subsystemRunning is the read the responder makes per inbound handshake.
func (c *Client) subsystemRunning(name control.Subsystem) bool {
	c.recordMu.Lock()
	defer c.recordMu.Unlock()
	return c.running[name]
}

// disabledSubsystems is the stopped set a status reports, in the order the
// declaration lists them. Nil where everything is running, so the field is
// absent rather than empty on every healthy node.
func (c *Client) disabledSubsystems() []control.Subsystem {
	c.recordMu.Lock()
	defer c.recordMu.Unlock()
	var out []control.Subsystem
	for _, name := range control.Subsystems {
		if !c.running[name] {
			out = append(out, name)
		}
	}
	return out
}

func startedStopped(on bool) string {
	if on {
		return "running"
	}
	return "stopped"
}

// Redial drops the sessions this node holds for a peer, or every session, and
// sets the matching dialers going again at once.
//
// A peer holding a session whose far end is gone does not retry on its own,
// and one was seen to sit that way for sixteen minutes. This is that peer's
// own operator saying so, on the side that can act. The sessions go first and
// the dialers are woken after, so a dialer does not find the path still held
// and stand down for another reconnect delay.
// every peer at once answers a network change the watch cannot see, such as a captive portal
func (c *Client) Redial(ctx context.Context, peer string, all bool) (result control.Result, err error) {
	defer func() { c.noteVerb(ctx, "redial", peer, result, err, slog.Bool("all", all)) }()
	if all == (peer != "") {
		return control.Result{}, errors.New("control: redial takes either a peer or every peer, not both and not neither")
	}
	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()
	if err := c.refuseWhileStopping("redial"); err != nil {
		return control.Result{}, err
	}
	if err := c.refuseWhileDown("redial"); err != nil {
		return control.Result{}, err
	}
	dialers := c.matchingDialers(peer, all)
	dropped := c.sessions.closeMatching(peer, all)
	if len(dialers) == 0 && len(dropped) == 0 {
		if all {
			return control.Result{}, errors.New("control: this node neither dials nor holds a session, so there is nothing to redial")
		}
		return control.Result{}, fmt.Errorf("control: this node neither dials nor holds a session with %q, so there is nothing to redial", peer)
	}
	c.redialNow(dialers)
	acted := slices.Concat(dialers, dropped)
	slices.Sort(acted)
	if all {
		slog.Info(fmt.Sprintf("control: redialing every peer, %d session(s) closed", len(dropped)))
	} else {
		slog.Info(fmt.Sprintf("control: redialing %s, %d session(s) closed", peer, len(dropped)))
	}
	return control.Result{Acted: slices.Compact(acted),
		Detail: fmt.Sprintf("Closed %d session(s) and set %d dialer(s) going again",
			len(dropped), len(dialers))}, nil
}

// matchingDialers names the running peer loops for one peer, or every one
func (c *Client) matchingDialers(peer string, all bool) []string {
	c.dialersMu.Lock()
	defer c.dialersMu.Unlock()
	var out []string
	for path := range c.dialers {
		if all || identity.Names(path, peer) || servesEndpoint(path, peer) {
			out = append(out, path)
		}
	}
	slices.Sort(out)
	return out
}

// servesEndpoint reports whether the dialer at path dials the node of the endpoint peer names, from the local endpoint after peer's @ where it names one
func servesEndpoint(path, peer string) bool {
	node, local, _ := strings.Cut(path, "@")
	text, peerLocal, pinned := strings.Cut(peer, "@")
	id, err := identity.Parse(text)
	return err == nil && id.Node().String() == node && (!pinned || peerLocal == local)
}

// wakeDialers cuts the wait before the next dial short on the loops named,
// skipping any that ended in the meantime. A wake that finds the buffer full is
// dropped, because a loop with one ask already queued makes one attempt either
// way.
func (c *Client) wakeDialers(paths []string) {
	c.dialersMu.Lock()
	defer c.dialersMu.Unlock()
	for _, path := range paths {
		running, ok := c.dialers[path]
		if !ok {
			continue
		}
		select {
		case running.wake <- struct{}{}:
		default:
		}
	}
}

// redialNow is wakeDialers for an operator who asks for a dial, so it ends the handshake a loop has under way, and the loop begins another at once
// a handshake no peer answers goes on until the wait behind its last send is over, and that wait is the longest
func (c *Client) redialNow(paths []string) {
	c.dialersMu.Lock()
	var waiting []string
	for _, path := range paths {
		if running, ok := c.dialers[path]; ok && running.end != nil {
			running.end(errRedialed)
		} else {
			waiting = append(waiting, path)
		}
	}
	c.dialersMu.Unlock()
	c.wakeDialers(waiting)
}

// Rekey asks one peer's sessions, or every session, to replace their Child SA
// it answers once each rekey has ended or the session set's rekey wait ran out, naming the sessions that rekeyed and each that did not with why
func (c *Client) Rekey(ctx context.Context, peer string, all bool) (result control.Result, err error) {
	defer func() { c.noteVerb(ctx, "rekey", peer, result, err, slog.Bool("all", all)) }()
	var asked []liveSessionView
	if _, err := c.askSessions("rekey", peer, all, func(live liveSessionView) { asked = append(asked, live) }); err != nil {
		return control.Result{}, err
	}
	rekeyed, missed := c.sessions.rekeyEach(ctx, asked)
	slog.Info(fmt.Sprintf("control: %d of %d session(s) replaced their child SA", len(rekeyed), len(asked)))
	detail := fmt.Sprintf("Rekeyed %d session(s), and the new SPIs show under sessions", len(rekeyed))
	if len(missed) > 0 {
		detail = fmt.Sprintf("Rekeyed %d of %d session(s), and the %d listed with a reason did not", len(rekeyed), len(asked), len(missed))
	}
	return control.Result{Acted: rekeyed, Missed: missed, Detail: detail}, nil
}

// askSessions runs act on one peer's sessions, or every session, for the verb named
// it refuses an ask naming both a peer and every session or neither, and one that meets no session
func (c *Client) askSessions(verb, peer string, all bool, act func(liveSessionView)) ([]string, error) {
	if all == (peer != "") {
		return nil, fmt.Errorf("control: %s takes either a peer or every session, not both and not neither", verb)
	}
	if err := c.refuseWhileDown(verb); err != nil {
		return nil, err
	}
	asked := c.sessions.matching(peer, all, act)
	if len(asked) == 0 {
		if all {
			return nil, fmt.Errorf("control: this node holds no session, so there is nothing to %s", verb)
		}
		return nil, fmt.Errorf("control: this node holds no session with %q, so there is nothing to %s", peer, verb)
	}
	return asked, nil
}

// Reload re-reads the configuration file and the trust document it names, as
// SIGHUP does, so a supervisor is not the only way to ask.
// Reload lists the file under Missed (exit 1) only when it leaves the wait for the proposed cap.table without taking the answer.
func (c *Client) Reload(ctx context.Context) (result control.Result, err error) {
	// the file is no peer, and daemon.reload carries how the reload ended
	defer func() { c.noteVerb(ctx, "reload", "", control.Result{}, err) }()
	asked := time.Now()
	path := c.configPath.Load()
	if path == nil || *path == "" {
		return control.Result{}, errors.New("control: this node was never told which file it was configured from, so there is nothing to re-read")
	}
	origin := TrustOrigin{Trigger: "socket"}
	if caller, known := control.CallerOf(ctx); known {
		origin.Caller = &caller
	}
	if err := c.reloadFrom(*path, origin, asked); errors.Is(err, errReloadPending) {
		return control.Result{
			Missed: []control.Missed{{Entry: *path, Reason: "the reload outlasted its wait for the reconciler"}},
			Detail: "The reload of " + *path + " was pending when its wait ended. Check ranet3 status --long for the recorded outcome.",
		}, nil
	} else if err != nil {
		return control.Result{}, err
	}
	detail := "Re-read " + *path + " and the trust document it names" + mtuDetail(c.waitingMTU())
	if conflict := c.reconcilerNow().SwitchConflict; conflict != nil {
		if err := conflict(); err != nil {
			detail += ". The kill switch was left alone: " + err.Error()
		}
	}
	return control.Result{Acted: []string{*path}, Detail: detail}, nil
}

func mtuDetail(waiting *control.MTUWaiting) string {
	switch {
	case waiting == nil:
		return ""
	case waiting.Error != "":
		return fmt.Sprintf(". The tun keeps its smaller MTU, since the device refused %d and is asked again at the next pass: %s", waiting.MTU, waiting.Error)
	}
	return fmt.Sprintf(". The tun takes its MTU of %d once the reconciler has applied the table", waiting.MTU)
}
