// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/babel"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// syncPeers starts a dialer for every pair dials names and stops the rest, and off the mesh stops every one
// it reports the dialers it stopped, which a reload and a sweep wait for
func (c *Client) syncPeers() (stopped []*dialer) {
	c.dialersMu.Lock()
	defer c.dialersMu.Unlock()
	// read under the lock, since Run and every SIGHUP may call this at once and a set read before it may be stale when installed
	view := c.serving.Load()
	cfg := view.cfg
	if !c.onMeshLocked() {
		for path, running := range c.dialers {
			running.cancel()
			delete(c.dialers, path)
			stopped = append(stopped, running)
		}
		return stopped
	}
	wanted := make(map[string]struct{})
	for _, d := range dials(cfg, view.index) {
		wanted[d.path] = struct{}{}
		if _, running := c.dialers[d.path]; running {
			continue
		}
		ctx, cancel := context.WithCancel(c.ctx)
		running := &dialer{cancel: cancel, wake: make(chan struct{}, 1), done: make(chan struct{})}
		c.dialers[d.path] = running
		c.peers.Go(func() {
			defer close(running.done)
			defer cancel()
			// a dialer that gives up on its own leaves the map, or every later reload would skip it
			defer c.forgetDialer(d.path, running)
			c.runPeer(ctx, d, running)
		})
	}
	for path, running := range c.dialers {
		if _, keep := wanted[path]; keep {
			continue
		}
		slog.Info(fmt.Sprintf("peer %s: no longer configured", path))
		running.cancel()
		delete(c.dialers, path)
		stopped = append(stopped, running)
	}
	return stopped
}

// ReloadFrom reloads the configuration at path and its trust document
// for SIGHUP. It keeps tunnels both still admit. If an IKE SA's PRF is
// no longer allowed, replacing that SA requires a new handshake.
// It refuses changes to what peers authenticated or what the dataplane is attached to.
// ReloadFrom returns nil for a pending proposal and returns the refusal even if restoration is pending.
// An error matching ErrChoiceEnd leaves the reload applied.
func (c *Client) ReloadFrom(path string) error {
	if err := c.reloadFrom(path, TrustOrigin{Trigger: "sighup"}, time.Now()); !errors.Is(err, errReloadPending) {
		return err
	}
	return nil
}

// reloadFrom refuses a late request before reading the file. It returns
// errReloadPending only if the wait ends with the proposal's answer unread.
func (c *Client) reloadFrom(path string, origin TrustOrigin, asked time.Time) (err error) {
	release, err := c.admitTable(context.Background(), asked.Add(control.PassWait), "reload", "reload again", errAskedLate)
	if err != nil {
		if err == errAskedLate || err == errClearLate || err == errYielded {
			err = fmt.Errorf("config: the reload of %s was not started: %w", path, err)
			run := reloadRun{path: path, asked: asked.UTC()}
			run.emit(c.events, err)
		}
		return err
	}
	defer c.reloadMu.Unlock()
	run := &reloadRun{path: path, asked: asked.UTC(), release: release}
	defer c.releaseReload(run)
	defer func() { run.emit(c.events, err) }()
	wait, done, late := c.passBudget(asked)
	if late != nil {
		return fmt.Errorf("config: the reload of %s was not started: %w", path, late)
	}
	defer done()
	run.wait = wait
	oldView := c.serving.Load()
	old := oldView.cfg
	cfg, err := config.Load(path)
	if err != nil {
		c.refusedTrust(TrustResult{Record: c.loader, Refused: &TrustRefusal{Reason: "config error", At: time.Now().UTC()}})
		return err
	}
	var selected exitSelection
	var tun tunPlan
	var validation membershipProblems
	result, err := LoadTrust(cfg, c.trustDir, c.loader, oldView.held, &TrustChecks{
		Origin: origin,
		Base: func(next *config.Config) error {
			if err := c.sameIdentityKeys(next.Auth.Keys); err != nil {
				return err
			}
			if err := c.borderRefusal(next.Border()); err != nil {
				return err
			}
			if err := refuseForwardedHere(next, c.Mesh.Name, c.network); err != nil {
				return err
			}
			if err := reloadable(old, next); err != nil {
				return err
			}
			var err error
			selected, tun, err = c.previewFile(old, next)
			return err
		},
		Members: func(index *trustdoc.Index) error {
			var err error
			validation, err = checkMembership(cfg, c.privateKeys, trustMembers{index})
			return err
		},
	})
	if err != nil {
		c.refusedTrust(TrustResult{Record: c.loader, Refused: &TrustRefusal{Reason: "config error", At: time.Now().UTC()}})
		return err
	}
	if result.Record != nil {
		c.loader = result.Record
	}
	if !result.Applies || result.Index == nil {
		c.refusedTrust(result)
		emitTrustEvents(c.events, result)
		if result.Row == trustdoc.D19 && result.failureErr != nil {
			return fmt.Errorf("trust: reload refused: %s: %w", result.Row, result.failureErr)
		}
		return fmt.Errorf("trust: reload refused: %s: %s", result.Row, result.Failure)
	}
	run.oldView, run.cfg, run.result, run.validation, run.tun = oldView, cfg, result, validation, tun
	if err := c.beginTable(run, selected); err != nil {
		return err
	}
	return c.finish(run)
}

// finish requires reloadMu and confirmation of the first table if it needs an answer.
func (c *Client) finish(run *reloadRun) error {
	old, cfg, result := run.oldView.cfg, run.cfg, run.result
	if err := c.borderBehind(run.border, old, cfg, run.judged); err != nil {
		// A request the filter refused before it took it puts the table back
		// and, once the reconciler has answered for that, the filter. One it
		// took and the host did not read back moves the table no further.
		restoreErr := c.restamp(run)
		if run.retabled && !errors.Is(err, errUnread) {
			if restoreErr = errors.Join(restoreErr, c.putBack(run.border, run)); restoreErr != nil {
				err = errors.Join(err, fmt.Errorf("config: restore after reload failure: %w", restoreErr))
			}
			c.tableApart = c.tableApart || restoreErr != nil || run.back != nil
		}
		err = c.stopUnread(err)
		if restoreErr != nil {
			if !run.returned {
				c.overtake(run, err)
			}
			c.keepRefused(run, err)
		}
		c.endBack(run, restoreErr != nil)
		run.stage = "reborder"
		result.ApplyFailure(run.stage)
		c.refusedTrust(result)
		emitTrustEvents(c.events, result)
		return c.owed(run, err)
	}
	c.rejoin(run.judged)
	warnReloadMembership(run.validation)

	// A refused device write must not publish the new configuration: an
	// identical retry must reach the write again, not treat it as applied.
	delayed := run.table.final != nil
	if mtuErr, restoreErr := c.moveDevice(run); mtuErr != nil {
		return c.restorePolicy(run, "tun mtu", mtuErr, restoreErr)
	}
	if delayed {
		offer := run.table.final
		run.table.final = nil
		answer, err := offer()
		if err != nil {
			return c.refuseFinal(run, err)
		}
		if err := c.awaitFinal(run, answer); err != nil {
			return err
		}
	}
	return c.publishReload(run, delayed)
}

// The caller holds reloadMu and the reload can no longer be refused.
func (c *Client) commitReloadExit(run *reloadRun) {
	selected := run.table.selected
	hand := run.table.first != nil
	c.steeringPending = owesSteering(run.oldView.cfg, run.cfg, selected.table != nil, hand, c.steeringPending)
	c.tunBudget = run.tun.to
	c.tunWaits.Store(waitingGrowth(run.tun))
	if hand {
		c.handedAgain()
		c.acceptExit(selected)
	} else {
		c.endLate()
		c.requested = selected
		// The path that went on does not fit a lower link.mtu (waitingTUN). An exit by the mesh's own default has no path and goes on.
		if run.tun.steering.RefusesDefault() {
			c.carries = ""
		}
	}
}

// endLate ends the record of an earlier reload. The caller holds reloadMu.
func (c *Client) endLate() {
	if !c.tableApart {
		c.lateReload.Store(nil)
	}
}

// publishReload requires reloadMu. For a delayed offer, moveDevice already installed any new steering.
func (c *Client) publishReload(run *reloadRun, delayed bool) error {
	defer c.noteExit()
	c.commitReloadExit(run)
	old, cfg, oldView, result, tun := run.oldView.cfg, run.cfg, run.oldView, run.result, run.tun
	x := result.Index
	held := result.Prepared
	if held == nil {
		held = result.Held
	}
	// a peer the trust document cannot support is skipped rather than refused
	// or one stale entry would block every later reload
	peers := effectivePeers(cfg, x)
	literals := !slices.Equal(oldView.index.Underlay(), x.Underlay())
	closes := c.sessions.sweep(x, func() {
		if tun.tables {
			c.republishMu.Lock()
			defer c.republishMu.Unlock()
		}
		c.discovery.mu.Lock()
		closed := c.discovery.closedReason()
		c.serving.Store(&servingState{cfg: cfg, held: held, index: x, result: frozenTrust(result, held)})
		// discovery without a view does not run, as on a node that is down, and a sync there would open its socket
		switch {
		case c.discovery.view != nil:
			c.discovery.sync(time.Now())
		case c.downSince.Load() != nil:
			// against the reason the views gave until now, which a discovery that never ran has not recorded
			c.discovery.lastReason = closed
			c.discovery.announce(false, c.discovery.closedReason())
		}
		c.discovery.mu.Unlock()
		if !cfg.Link.Listen {
			c.stopAnswering()
		}
		if tun.tables {
			c.Mesh.SetSegments(tun.segments)
			if wake := c.reconcilerNow().SegmentsChanged; wake != nil {
				wake()
			}
		}
	})
	// Reads tell of the new request from here, and what the tun and the sessions need for it goes in ahead of every wait.
	c.noteExit()
	c.Republish()
	c.retakeTTL()
	c.reweigh()
	assigned := assignedAddresses(cfg)
	c.speaker.SetAssigned(assigned)
	c.Mesh.SetTunAddresses(assigned)
	// A peer that is dropped is off the mesh before the tun takes the new exit, as the sweep has a refused one.
	awaitDropped := c.resyncPeers(run)
	c.relist()
	// A dialer that just started charges its peer by the new cap.babel. The speaker queues what it announces and waits for no peer.
	c.speaker.SetConfig(cfg.Babel())
	if !sameOverlay(old, cfg) {
		c.Mesh.SetOverlay(cfg.Overlay)
	}
	if tun.tables && tun.to == tun.from && !delayed {
		c.Mesh.SetSteering(tun.steering)
	}
	// The tun has the table in, and nothing refuses the reload any more.
	c.capture()
	// Every live session's search takes the new link.mtu and steering table.
	c.sessions.relink(cfg.Link.SessionMTU(), tun.tables, tun.steering)
	// The closes, a dropped dialer and the responder can each wait for a peer that does not answer. The tun does not wait with
	// them, since nothing can refuse the reload any more.
	c.publishDuring(func() {
		closes()
		c.discovery.signal()
		if literals {
			c.endpointsChanged()
		}
		warnKeyless(cfg, x)
		emitTrustEvents(c.events, result)
		// every exchange from here reads the cap.crypto lists just stored
		// and every live session checks the SAs it holds against them
		c.sessions.resuite()
		awaitDropped()
		if old.Link.Listen != cfg.Link.Listen {
			closed := c.syncResponder()
			c.events.Emit("responder.changed", "", slog.Bool("listen", cfg.Link.Listen), slog.Int("closed", closed))
		}
	})
	nodes := len(x.Nodes())
	run.applied = changedCapabilities(old, cfg)
	if c.tunWaits.Load() != nil {
		run.applied = slices.DeleteFunc(run.applied, func(name string) bool { return name == "link.mtu" })
	}
	slog.Info(fmt.Sprintf("reloaded %s: %d peers, %d nodes in the trust document", run.path, len(peers), nodes))
	warnExit(cfg, c.requested, c.record)
	warnUnbordered(cfg.Border(), hostForwarding)
	var mode *kernel.ExitMode
	if table := run.table.selected.table; table != nil {
		mode = table.Mode()
	}
	warnForwardedUnderExit(mode, hostForwarding, c.events)
	warnCountedAdvertisements(cfg)
	warnUnmatchedExclusions(cfg, net.Interfaces)
	chosen := c.record.holds()
	if _, err := c.record.afterFile(old, cfg, exitchoice.End); err != nil {
		return fmt.Errorf("config: %w: %w", ErrChoiceEnd, err)
	}
	c.record.noteEnd(chosen)
	return nil
}

func (c *Client) restorePolicy(run *reloadRun, stage string, cause, restoreErr error) error {
	restoreErr = errors.Join(restoreErr, c.restamp(run))
	back := c.wayBack(run)
	if back != nil {
		restoreErr = errors.Join(restoreErr, c.stopUnread(back))
	}
	c.tableApart = c.tableApart || run.retabled && (back != nil || run.back != nil)
	if stage == "tun mtu" {
		run.tunMTU = c.Mesh.MTU()
	}
	run.stage = stage
	result := run.result
	result.ApplyFailure(run.stage)
	c.refusedTrust(result)
	emitTrustEvents(c.events, result)
	if restoreErr != nil {
		cause = fmt.Errorf("config: reload failed and the old policy could not be restored: %w", errors.Join(cause, restoreErr))
	}
	if back != nil && run.retabled && !run.returned {
		c.overtake(run, cause)
	}
	// The table before can be back beside what a refused last one left.
	c.endBack(run, restoreErr != nil || errors.Is(cause, kernel.ErrUnrestored))
	if restoreErr != nil || stage == "retable" && c.tableApart {
		c.keepRefused(run, cause)
	}
	return c.owed(run, cause)
}

func (c *Client) refuseFinal(run *reloadRun, cause error) error {
	restoreErr := c.restoreDevice(run)
	if errors.Is(cause, kernel.ErrUnrestored) {
		c.tableApart = true
	}
	return c.restorePolicy(run, "retable", cause, restoreErr)
}

// resyncPeers requires reloadMu and takes the peers of the dialers it drops off the mesh, and those of a responder that was turned off.
// wait returns once those dialers have ended. A reload resumed during shutdown leaves the dialers to the stop.
func (c *Client) resyncPeers(run *reloadRun) (wait func()) {
	if run.behindStop {
		return func() {}
	}
	dropped := c.syncPeers()
	c.sessions.leaveDropped()
	return func() {
		for _, stopped := range dropped {
			<-stopped.done
		}
	}
}

// The caller holds reloadMu and any table reservation.
func (c *Client) beginTable(run *reloadRun, selected exitSelection) error {
	defer c.noteExit()
	old, next := run.oldView.cfg, run.cfg
	chosen := c.record.holds()
	var err error
	if c.tableApart && old.Cap.Table == nil {
		err = errors.New("client: table divergence without a served cap.table")
	} else if err = c.record.beforeBlock(old, next, exitchoice.End); err == nil {
		c.record.noteEnd(chosen)
		run.table, err = c.planReloadTable(old, next, selected, c.tableApart)
	}
	if err != nil {
		run.stage = "retable"
		run.result.ApplyFailure(run.stage)
		c.refusedTrust(run.result)
		emitTrustEvents(c.events, run.result)
		return err
	}

	var hand bool
	run.border, hand, err = c.borderAhead(old, next, run.table.first != nil)
	if err != nil {
		run.stage = "reborder"
		run.result.ApplyFailure(run.stage)
		c.refusedTrust(run.result)
		emitTrustEvents(c.events, run.result)
		return c.stopUnread(err)
	}
	if !hand {
		return nil
	}

	c.refuseAhead(run)
	// With a stable adapter, any replay forced by borderAhead already has a first table.
	answer, err := c.reconcilerNow().Table(*run.table.first, next.Overlay, next.Routes().Announced())
	if err == nil {
		c.endLate()
	}
	if err == nil && answer != nil {
		var left bool
		if left, err = awaitPass(run.wait, answer); left {
			c.hold(run, answer)
			return fmt.Errorf("config: %w, since %w", errReloadPending, context.Cause(run.wait))
		}
		if stopped := unjudgedReload(true, err); stopped != nil {
			c.endRefusal(run, false)
			return stopped
		}
		run.judged = err == nil
	}
	if err != nil {
		return c.refuseTable(run, err)
	}
	run.retabled = true
	return nil
}

// changedCapabilities names each capability a reload from old to next applied in place
func changedCapabilities(old, next *config.Config) []string {
	var out []string
	// each table reaches the handshakes after the reload, and a session already up keeps the peer its handshake resolved
	if !maps.Equal(old.Auth.Aliases.Local, next.Auth.Aliases.Local) {
		out = append(out, "auth.aliases.local")
	}
	if !old.Auth.Aliases.Remote.Equal(next.Auth.Aliases.Remote) {
		out = append(out, "auth.aliases.remote")
	}
	if old.Babel().Effective() != next.Babel().Effective() || !old.Babel().Cost.Extra.Equal(next.Babel().Cost.Extra) {
		out = append(out, "cap.babel")
	}
	// both configurations passed Validate
	// and Validate resolves the lists
	was, _ := old.Crypto().Suites()
	is, _ := next.Crypto().Suites()
	out = append(out, was.Changed(is)...)
	if !sameOverlay(old, next) {
		out = append(out, "overlay")
	}
	if !sameAntispoof(old, next) {
		out = append(out, "cap.antispoof")
	}
	if !reflect.DeepEqual(old.Routes(), next.Routes()) {
		out = append(out, "cap.route")
	}
	if !sameSegments(old, next) {
		out = append(out, "cap.segment")
	}
	if !sameTable(old, next) {
		out = append(out, "cap.table")
	}
	if !sameExitFile(old, next) {
		out = append(out, "cap.exit")
	}
	if !sameExclusions(old, next) {
		out = append(out, config.DirectExcludeKey)
	}
	if old.Link.Listen != next.Link.Listen {
		out = append(out, "link.listen")
	}
	if old.Link.SessionMTU() != next.Link.SessionMTU() {
		out = append(out, "link.mtu")
	}
	if old.Link.Discover != next.Link.Discover {
		out = append(out, "link.discover")
	}
	return out
}

// tables and steering describe the first step, which can retain the installed default.
type tunPlan struct {
	tables   bool
	segments *srv6.LocalTable
	steering *srv6.SteerTable
	// refuse has the tun refuse a default before the table goes out, and
	// carries is Client.carries from then on (planMove)
	refuse  bool
	carries string

	from, to, final int
}

// from is the last committed device MTU. A pending exit change can keep it below what current allows.
func planTUN(old, next *config.Config, selected exitSelection, current *srv6.SteerTable, from int, wait bool, check func() error) (tunPlan, error) {
	largest := next.Link.SessionMTU()
	plan := tunPlan{from: from}
	if wait {
		steering, waiting, final, err := selected.waitingTUN(current, largest)
		if err != nil {
			return tunPlan{}, err
		}
		plan.steering, plan.to, plan.final = steering, min(from, waiting), final
	} else {
		mtu, err := steeredMTU(largest, selected.steering)
		if err != nil {
			return tunPlan{}, err
		}
		plan.steering, plan.to, plan.final = selected.steering, mtu, mtu
	}

	plan.tables = !sameSegments(old, next) || !sameOverlay(old, next) || !sameSteeringDefault(current, plan.steering)
	if plan.tables {
		plan.segments = selected.local
	}

	target := plan.to
	if target == from {
		target = plan.final
	}
	if target != from {
		if err := check(); err != nil {
			return tunPlan{}, fmt.Errorf("config: tun mtu %d to %d: %w", from, target, err)
		}
	}
	return plan, nil
}

// sameSegments compares cap.segment as the tables are built from it
func sameSegments(old, next *config.Config) bool {
	return reflect.DeepEqual(old.Segments().Normalized(), next.Segments().Normalized())
}

func sameExitPath(a, b *srv6.SteerTable) bool {
	left, right := a.Default(), b.Default()
	if left == nil || right == nil {
		return left == right
	}
	return left.Source == right.Source && slices.Equal(left.Path, right.Path)
}

func sameSteeringDefault(a, b *srv6.SteerTable) bool {
	return a.RefusesDefault() == b.RefusesDefault() && sameExitPath(a, b)
}

// responderRun is one acceptPeers a responder start began, with what it reports once done is closed
type responderRun struct {
	cancel context.CancelFunc
	done   chan struct{}
	closed int
}

// stopAnswering ends the running responder without the wait for it, which syncResponder does
// a reload calls it as it stores link.listen off, before it waits for any close, so no handshake that ends after that lets a session in
// and the sessions it answered that the sweep keeps close beside the ones the sweep refuses
func (c *Client) stopAnswering() {
	c.dialersMu.Lock()
	defer c.dialersMu.Unlock()
	if c.responder != nil {
		c.responder.cancel()
	}
}

// syncResponder starts the responder where link.listen is on and none runs, and stops the running one where it is off
// it reads the configuration under dialersMu, as syncPeers does, so a start in Run and a stop in a reload cannot cross
// and off the mesh it stops the responder and starts none, so c.peers.Go never races the wait in Run
// it reports how many answered sessions the stop closed
func (c *Client) syncResponder() int {
	c.dialersMu.Lock()
	run := c.responder
	listen := c.config().Link.Listen && c.onMeshLocked()
	if listen && run == nil {
		ctx, cancel := context.WithCancel(c.ctx)
		started := &responderRun{cancel: cancel, done: make(chan struct{})}
		c.responder = started
		c.peers.Go(func() {
			defer close(started.done)
			defer cancel()
			closed, err := c.acceptPeers(ctx)
			started.closed = closed
			if err != nil && ctx.Err() == nil {
				slog.Warn("responder: " + err.Error())
			}
		})
	}
	if listen || run == nil {
		c.dialersMu.Unlock()
		return 0
	}
	c.responder = nil
	c.dialersMu.Unlock()
	run.cancel()
	<-run.done
	// only once the responder is gone, since a Serve it had not yet reached would Listen again
	// a responder started later answers nothing that arrived while this one was off
	c.hub.StopListening()
	// a peer this node also dials comes back now rather than after the reconnect delay
	c.dialersMu.Lock()
	paths := slices.Collect(maps.Keys(c.dialers))
	c.dialersMu.Unlock()
	c.wakeDialers(paths)
	return run.closed
}

// sameIdentityKeys refuses a reload that would change the keys this node holds.
// Paths and order may change, but replacing, adding or removing a key needs a
// restart so existing sessions and the listener retain one signing identity.
func (c *Client) sameIdentityKeys(paths []string) error {
	keys, err := trustdoc.LoadPrivateKeys(paths)
	if err != nil {
		return err
	}
	if len(keys) != len(c.privateKeys) {
		return fmt.Errorf("config: auth.keys changed, restart to apply")
	}
	for _, key := range keys {
		matched := false
		for _, held := range c.privateKeys {
			if key.Public().Equal(held.Public()) {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("config: auth.keys changed, restart to apply")
		}
	}
	return nil
}

// reloadable reports why a change cannot be applied in place, or nil
// a block this node reads once at startup is compared whole
// so a capability that grows a field grows no check here
// cap.crypto is the one block split
// its lists reload
// the timers and the window a session captures at its start do not
func reloadable(old, next *config.Config) error {
	switch moved := tableMoved(old.Cap.Table, next.Cap.Table); {
	case old.Node != next.Node:
		return fmt.Errorf("config: node changed, restart to apply")
	case old.Link.Port != next.Link.Port:
		return fmt.Errorf("config: link.port changed, restart to apply")
	case old.Link.TUN != next.Link.TUN:
		return fmt.Errorf("config: link.tun changed, restart to apply")
	case !slices.Equal(sortedEndpoints(old.Link.Endpoints), sortedEndpoints(next.Link.Endpoints)):
		// the listener answers to one identity per local endpoint and builds that set once
		// each endpoint runs its own dialers
		// every reader of the list builds a set from it
		// so two lines swapped are no change
		return fmt.Errorf("config: link.endpoints changed, restart to apply")
	case old.Transits() != next.Transits():
		return fmt.Errorf("config: cap.transit changed, restart to apply")
	case moved == "sourced id changed":
		return fmt.Errorf("config: cap.table.sourced id changed, restart to apply")
	case moved != "":
		return fmt.Errorf("config: cap.table %s, restart to apply", moved)
	case !sameCrypto(old, next):
		// accepted sessions take the timers and the window from the listener built at startup
		// so a change dialed sessions alone took would run two policies at once
		return fmt.Errorf("config: cap.crypto rekey or replay changed, restart to apply")
	case !sameEgress(old, next):
		// the translator is built once in main and owns the chains, sets and objects it wrote for the families it translated at startup
		// a new block applied here would leave the host holding rules from a configuration nothing runs any more
		return fmt.Errorf("config: cap.egress changed, restart to apply")
	case len(old.Segments().Egress()) == 0 && len(next.Segments().Egress()) > 0:
		// the translator's families are fixed at startup, and a first egress segment has it translate a family it advertises nothing for
		return fmt.Errorf("config: cap.segment adds the first egress segment, restart to apply")
	case len(old.Segments().Egress()) > 0 && len(next.Segments().Egress()) == 0:
		return fmt.Errorf("config: cap.segment removes the last egress segment, restart to apply")
	case old.Border() == nil && next.Border() != nil:
		// the filter's chain and the readers of the overlay are built once in main, as the translator is
		return fmt.Errorf("config: overlay added, restart to apply")
	case old.Border() != nil && next.Border() == nil:
		return fmt.Errorf("config: overlay removed, restart to apply")
	}
	return sameMeshSources(old, next)
}

// errUnread is in the failure of a request the antispoof filter took and the
// host did not read back, which stops the node
var errUnread = errors.New("config: antispoof readback failed, node stopped")

// stopUnread stops the node where err holds errUnread, since the mesh would
// serve under a host policy nothing read back. Run then returns err, unless the
// daemon's own stop began first. The filter keeps the request for retries.
// The stop has begun once this returns, so what would start the node is refused
// as soon as it gets reloadMu, however long Run then waits for the loops.
// c.reloadMu is held
func (c *Client) stopUnread(err error) error {
	if !errors.Is(err, errUnread) {
		return err
	}
	if !c.stopBegun.Swap(true) {
		c.fail(err)
	}
	if closeErr := c.Close(); closeErr != nil {
		return errors.Join(err, fmt.Errorf("config: restore after reload failure: %w", closeErr))
	}
	return err
}

// borderLeg keeps the antispoof filter's state across a table change.
// The reconciler may answer between the filter request ahead of the
// table and the request behind it
type borderLeg struct {
	// back is the filter's configuration as the move found it, which a table
	// the reconciler refused and restored from puts back
	back egress.Border
	// held is each overlay the filter was found holding where the
	// reconciler's table was apart from the served file's (Client.tableApart)
	held [][]schema.Prefix
	// across says the host read back a request the filter took ahead of the
	// table
	across bool
}

// borderAhead is the antispoof filter's request ahead of a table that moves
// from one configuration to another, where moved says the files move it.
//
// Where the overlay moves with the table, the filter holds both overlays
// (egress.Border.Toward) from before the reconciler is handed the table until
// it has confirmed it, so neither table routes a destination the none sets hold
// as another node's. A table the reconciler owes no answer has the filter hold
// both until the hand-over alone, which the pass that adopts the table can
// follow. Where an earlier reload left the reconciler's table apart from the
// served file's (Client.tableApart), the reconciler is handed to's table
// whatever the files say, which hand reports, the filter keeps every overlay it
// was found holding, and borderBehind lets go of them only behind a table the
// reconciler judged and accepted.
func (c *Client) borderAhead(from, to *config.Config, moved bool) (leg borderLeg, hand bool, err error) {
	var found egress.Border
	if f := c.border.Load(); f != nil {
		found = (*f).Capability()
	}
	leg.back = found
	if c.tableApart {
		leg.held = found.Overlays()
		moved = moved || c.reconcilerNow().Table != nil
	} else if from.Border() != nil {
		leg.back = *from.Border()
	}
	if !moved || c.reconcilerNow().Table == nil || from.Border() == nil {
		return leg, moved, nil
	}
	both := from.Border().Across(slices.Concat(leg.held, [][]schema.Prefix{to.Overlay})...)
	if len(both.Toward) == 0 || sameBorder(found, both) {
		return leg, moved, nil
	}
	err = c.applyBorder(both)
	leg.across = err == nil
	return leg, moved, err
}

// borderBehind is the filter's request behind the table: to's policy, with
// every overlay leg found held as well unless judged says the reconciler
// judged to's table and accepted it. It asks nothing where the filter holds
// what the request would ask for, nor where the files leave the filter as it
// is and leg found the reconciler's table the served file's.
func (c *Client) borderBehind(leg borderLeg, from, to *config.Config, judged bool) error {
	f := c.border.Load()
	if f == nil || from.Border() == nil || to.Border() == nil {
		return nil
	}
	last := *to.Border()
	if len(leg.held) != 0 && !judged {
		last = last.Across(slices.Concat(leg.held, [][]schema.Prefix{from.Overlay})...)
	}
	if sameBorder((*f).Capability(), last) || len(leg.held) == 0 && sameBorder(*from.Border(), *to.Border()) {
		return nil
	}
	return c.applyBorder(last)
}

// wayBack starts restoring the served configuration. If the filter
// request ahead of the old table fails, the reconciler keeps the new
// table. Refusal before acceptance leaves the filter request unchanged.
// If the host fails to confirm an accepted request, that request still
// describes the desired policy and the node stops. When a table must
// go back, putBack handles it and the following filter request.
func (c *Client) wayBack(run *reloadRun) error {
	served, left := run.oldView.cfg, run.cfg
	leg, moved, err := c.borderAhead(left, served, run.retabled)
	if err != nil {
		return err
	}
	if !moved {
		return c.borderBehind(leg, left, served, false)
	}
	return c.putBack(leg, run)
}

// putBack hands the reconciler the table of the file the node serves again and
// has the filter follow, where leg says what the filter was found holding.
// Behind a table the reconciler owed an answer and accepted inside the
// reload's wait, the filter ends under the served file's policy alone, and
// what an earlier reload left apart ends with it (rejoin). Behind one it owed
// no answer, the filter keeps the overlays an earlier reload left it on. Where
// the reconciler refused the table, could not restore from the refusal or has
// yet to answer, the filter ends under the served file's rules inside every
// overlay it held (holdUnder), whichever of the three it was.
func (c *Client) putBack(leg borderLeg, run *reloadRun) error {
	served := run.oldView.cfg
	judged, err := c.retableBack(run)
	if err != nil || run.back != nil {
		return errors.Join(err, c.holdUnder(served))
	}
	if err := c.borderBehind(leg, run.cfg, served, judged); err != nil {
		return err
	}
	c.rejoin(judged)
	return nil
}

// rejoin ends what an earlier reload left apart (Client.tableApart) and its
// record in the status, where judged says the reconciler owed the table last
// handed to it an answer and accepted it. Its caller has had the filter let go
// of every other overlay behind that table first. A reload still pending keeps
// the record, which is its own.
func (c *Client) rejoin(judged bool) {
	if !judged || !c.tableApart {
		return
	}
	c.tableApart = false
	if c.pending == nil {
		c.lateReload.Store(nil)
	}
}

// holdUnder has the filter run the rules of served, the file the node serves,
// with the none sets inside every overlay the filter holds, where a way back
// that failed left it under the rules of the file a reload did not publish.
func (c *Client) holdUnder(served *config.Config) error {
	f := c.border.Load()
	if f == nil || served.Border() == nil {
		return nil
	}
	found := (*f).Capability()
	held := served.Border().Across(found.Overlays()...)
	if sameBorder(found, held) {
		return nil
	}
	return c.applyBorder(held)
}

// applyBorder waits borderReloadTimeout at most for the running antispoof
// filter to read border back, and does nothing where none runs. The loader ran
// every check the filter runs, so a failure that leaves border in the filter
// is the host not reading it back, which the error then holds as errUnread.
func (c *Client) applyBorder(border egress.Border) error {
	f := c.border.Load()
	if f == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(c.ctx, borderReloadTimeout)
	defer cancel()
	err := (*f).Apply(ctx, border)
	if err != nil && reflect.DeepEqual((*f).Capability(), border) {
		return fmt.Errorf("%w: %w", errUnread, err)
	}
	return err
}

// sameBorder compares two configurations of the filter as it runs them, each list in any order
func sameBorder(a, b egress.Border) bool {
	return slices.EqualFunc(a.Normalized().Overlays(), b.Normalized().Overlays(), func(x, y []schema.Prefix) bool { return slices.Equal(x, y) }) &&
		slices.Equal(a.Exemptions(), b.Exemptions()) &&
		slices.Equal(sortedPrefixes(a.Own), sortedPrefixes(b.Own)) && slices.Equal(sortedPrefixes(a.Addresses), sortedPrefixes(b.Addresses))
}

// sameAntispoof compares cap.antispoof's exemptions as the filter runs them, in any order
func sameAntispoof(old, next *config.Config) bool {
	exemptions := func(cfg *config.Config) []egress.Exemption {
		if border := cfg.Border(); border != nil {
			return border.Exemptions()
		}
		return nil
	}
	return slices.Equal(exemptions(old), exemptions(next))
}

// sameExclusions compares the entries of link.direct.exclude, in any order
func sameExclusions(old, next *config.Config) bool {
	sorted := func(cfg *config.Config) []string { return slices.Sorted(slices.Values(cfg.Link.Direct.Exclude)) }
	return slices.Equal(sorted(old), sorted(next))
}

// sameOverlay compares the overlay as the filter runs it, in any order
func sameOverlay(old, next *config.Config) bool {
	sorted := func(cfg *config.Config) []schema.Prefix {
		return slices.SortedFunc(slices.Values(cfg.Overlay), schema.ComparePrefix)
	}
	return slices.Equal(sorted(old), sorted(next))
}

// sameMeshSources refuses a reload that moves a mesh source of a family cap.egress translates, which the translator read once, at startup
// they are the source the In direction translates to where no class names one, and those this node's own traffic out of another link leaves from under their class
// the capability and the families it translates are unchanged, since sameEgress and the egress segments' checks refuse a reload that changes them
// so with the sources unchanged the return source resolves as it did at startup
// a file whose addresses resolve no return source is refused as a restart on it would be, by the reason naming what settles it
func sameMeshSources(old, next *config.Config) error {
	exit := next.Egress()
	if exit == nil {
		return nil
	}
	if err := exit.CheckReturn(MeshAddresses(next)); err != nil {
		return err
	}
	for _, family := range exit.Translated(len(next.Segments().Egress()) != 0) {
		if !slices.Equal(egress.MeshSources(family, MeshAddresses(old)), egress.MeshSources(family, MeshAddresses(next))) {
			return errors.New("config: cap.route or cap.table moved a mesh address cap.egress translates under, restart to apply")
		}
	}
	return nil
}

// sameEgress compares the capability by what it was given rather than by how
// the file was written, as sameTable does. The capability itself says what
// that means, so a field that grows a default does not also have to be
// remembered here.
func sameEgress(old, next *config.Config) bool {
	normalize := func(e *egress.Egress) *egress.Egress {
		if e == nil {
			return nil
		}
		normalized := e.Normalized()
		return &normalized
	}
	return reflect.DeepEqual(normalize(old.Egress()), normalize(next.Egress()))
}

// sameCrypto compares the timers, the Child SA byte cap and the window a session captures when it is created
// as a session reads them
// so an omitted interval and one spelled out as its own default are no change
// the lists reload in place
// so it leaves them out
func sameCrypto(old, next *config.Config) bool {
	a, b := old.Crypto(), next.Crypto()
	return a.ChildInterval() == b.ChildInterval() &&
		a.ChildByteLimit() == b.ChildByteLimit() &&
		a.IKEInterval() == b.IKEInterval() &&
		a.Margin() == b.Margin() &&
		a.Jitter() == b.Jitter() &&
		a.RetryFirst() == b.RetryFirst() &&
		a.RetryMax() == b.RetryMax() &&
		a.ReplayWindow() == b.ReplayWindow()
}

// tableMoved says what of cap.table only a restart applies, or is empty
// main builds the reconciler for the block written at startup
// and kernel.Table.Unreloadable names what that reconciler keeps for its life
func tableMoved(old, next *kernel.Table) string {
	switch {
	case old == nil && next != nil:
		return "added"
	case old != nil && next == nil:
		return "removed"
	case old == nil:
		return ""
	}
	if setting := old.Unreloadable(*next); setting != "" {
		return setting + " changed"
	}
	return ""
}

// sameTable reports that next gives the reconciler the capability it runs
// the two are compared as New resolves one, so a field spelled out as its own default is no change
// the addresses are compared as localize expands cap.route into them
func sameTable(old, next *config.Config) bool {
	if (old.Cap.Table == nil) != (next.Cap.Table == nil) {
		return false
	}
	if old.Cap.Table == nil {
		return true
	}
	if !reflect.DeepEqual(old.Cap.Table.Normalized(), next.Cap.Table.Normalized()) {
		return false
	}
	return slices.Equal(
		sortedPrefixes(old.Cap.Table.Assigned(old.Routes().Announced())),
		sortedPrefixes(next.Cap.Table.Assigned(next.Routes().Announced())))
}

// Sourced checks include unsourced own prefixes that are not assigned to the tun.
func sameSourcedInputs(old, next *config.Config) bool {
	return reflect.DeepEqual(old.WrittenTable().Normalized(), next.WrittenTable().Normalized()) &&
		slices.Equal(sortedPrefixes(old.Routes().Announced()), sortedPrefixes(next.Routes().Announced()))
}

func sameExitFile(old, next *config.Config) bool {
	a, b := old.Cap.Exit, next.Cap.Exit
	if a == nil || b == nil {
		return a == b
	}
	oldMode, oldErr := old.ExitPolicy()
	nextMode, nextErr := next.ExitPolicy()
	if oldErr != nil || nextErr != nil {
		return false
	}
	return reflect.DeepEqual(a.Default, b.Default) &&
		maps.EqualFunc(a.Paths, b.Paths, slices.Equal) &&
		equalExitModes(oldMode, nextMode)
}

func sameExitPolicy(a, b exitSelection) bool {
	if a.steering.RefusesDefault() != b.steering.RefusesDefault() {
		return false
	}
	if a.table == nil || b.table == nil {
		return a.table == b.table
	}
	return equalExitModes(a.table.Mode(), b.table.Mode())
}

// sameRequest reports that b asks for what a does, in the tun and in the table,
// by whatever name or list.
func sameRequest(a, b exitSelection) bool {
	return sameExitPath(a.steering, b.steering) && sameExitPolicy(a, b)
}

func equalExitModes(a, b *kernel.ExitMode) bool {
	if a == nil || b == nil {
		return a == b
	}
	return reflect.DeepEqual(a.Normalized(), b.Normalized())
}

// sameExit reports that next makes this node an exit exactly where old does,
// judged under next's overlay. Changes to nondefault sourced announcements
// are compared separately by sameSourcedInputs.
func sameExit(old, next *config.Config) bool {
	return old.ExitReason(next.Overlay).Is() == next.ExitReason(next.Overlay).Is()
}

// sortedEndpoints puts the local endpoints in one order, for the same reason
// sortedPrefixes does. The serial alone decides it, since two endpoints
// sharing one are refused where the file is read.
func sortedEndpoints(endpoints []config.Endpoint) []config.Endpoint {
	out := slices.Clone(endpoints)
	slices.SortFunc(out, func(a, b config.Endpoint) int { return cmp.Compare(a.Serial, b.Serial) })
	return out
}

// sortedPrefixes puts an address set in one order, so two of them compare as
// sets rather than as the lists two files happened to write.
func sortedPrefixes(prefixes []netip.Prefix) []netip.Prefix {
	out := slices.Clone(prefixes)
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if order := a.Addr().Compare(b.Addr()); order != 0 {
			return order
		}
		return a.Bits() - b.Bits()
	})
	return out
}

// announced is every prefix this node is putting into the mesh right now: the
// ones cap.route asks for unconditionally, plus the ones cap.egress is
// currently willing to stand behind, plus the /128 of each egress SID while
// the translator's last word says the SIDs are served. The second and third
// sets are read from what the translator last reported on every call rather
// than from the file, because an exit withholds a prefix whose chain does not
// read back as written and that answer changes under a running node.
// advertised is the second set, as the caller's one read of egressAdvertised gives it
func (c *Client) announced(cfg *config.Config, advertised []netip.Prefix) []babel.OriginatedRoute {
	routes := cfg.Routes().Originated()
	for _, prefix := range advertised {
		routes = append(routes, babel.OriginatedRoute{Destination: prefix})
	}
	if !c.egressServes.Load() {
		return routes
	}
	for _, segment := range cfg.Segments().Egress() {
		routes = append(routes, babel.OriginatedRoute{Destination: netip.PrefixFrom(segment.SID.Addr, segment.SID.BitLen())})
	}
	return routes
}

// egressAdvertised is the prefixes the exit may advertise now, and none on a
// node with no exit. See announced.
func (c *Client) egressAdvertised() []netip.Prefix {
	if exit := c.exit.Load(); exit != nil {
		return (*exit).Announce()
	}
	return nil
}

// Republish rebuilds the announcement set and hands it to the speaker, and the router-ids and the answer SID to the mesh,
// which End's answers to a packet past its session and transit's errors come from, as netstack's AnswerSources says.
// cap.egress calls it whenever the prefixes it may advertise change, which is
// how an exit whose rule stopped being installed retracts rather than going on
// attracting traffic it would have to drop.
// the mesh takes the families cap.egress may advertise before the speaker announces or retracts them, both from one read
// so a family Ready holds has its word set before its prefix is announced
// and mode 2 egress of a family that went is dropped before its retraction reaches anyone
func (c *Client) Republish() {
	c.republishMu.Lock()
	defer c.republishMu.Unlock()
	cfg := c.config()
	advertised := c.egressAdvertised()
	var v4, v6 bool
	for _, prefix := range advertised {
		v4, v6 = v4 || prefix.Addr().Is4(), v6 || prefix.Addr().Is6()
	}
	c.egressMu.Lock()
	c.advertised4, c.advertised6 = v4, v6
	c.moveMeshEgressLocked()
	c.egressMu.Unlock()
	c.speaker.SetOriginated(c.announced(cfg, advertised))
	c.Mesh.SetAnswerSources(answerSources(cfg))
}

// forgetDialer drops a dialer that ended by itself, and only if the map still
// holds this one, so a dialer stopped and immediately restarted by a reload
// cannot delete its own replacement.
func (c *Client) forgetDialer(path string, running *dialer) {
	c.dialersMu.Lock()
	defer c.dialersMu.Unlock()
	if c.dialers[path] == running {
		delete(c.dialers, path)
	}
}
