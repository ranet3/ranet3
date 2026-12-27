// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"

	"ranet3.com/pkgs/ranet3/schema"
)

type sourcedReloadState struct {
	table     schema.TableID
	addresses []netip.Prefix
	routes    []Route
	rules     []Rule
	mirror    []Route
	admission []DumpedRule
	owned     map[netip.Prefix]bool
}

func (r *Reconciler) readSourcedReloadState(id schema.TableID) (sourcedReloadState, error) {
	state := sourcedReloadState{table: id, owned: maps.Clone(r.owned)}
	var err error
	if state.addresses, err = r.plat.Addrs(); err != nil {
		return sourcedReloadState{}, fmt.Errorf("read tun addresses before sourced reload: %w", err)
	}
	if state.routes, err = r.plat.Routes(); err != nil {
		return sourcedReloadState{}, fmt.Errorf("read ordinary routes before sourced reload: %w", err)
	}
	if r.rules == nil {
		return sourcedReloadState{}, errors.New("read ordinary rules before sourced reload: rule reader unavailable")
	}
	if state.rules, err = r.rules.Rules(); err != nil {
		return sourcedReloadState{}, fmt.Errorf("read ordinary rules before sourced reload: %w", err)
	}
	reader, ok := r.plat.(interface {
		SourcedRoutes(schema.TableID) ([]Route, int, error)
		SourcedRules() ([]DumpedRule, error)
	})
	if !ok {
		return sourcedReloadState{}, errors.New("read sourced policy before reload: policy reader unavailable")
	}
	var foreign int
	if state.mirror, foreign, err = reader.SourcedRoutes(id); err != nil {
		return sourcedReloadState{}, fmt.Errorf("read sourced mirror before reload: %w", err)
	}
	if foreign != 0 {
		return sourcedReloadState{}, fmt.Errorf("sourced table %d holds %d foreign routes before reload", id, foreign)
	}
	if state.admission, err = reader.SourcedRules(); err != nil {
		return sourcedReloadState{}, fmt.Errorf("read sourced rules before reload: %w", err)
	}
	state.addresses = slices.Clone(state.addresses)
	state.routes = slices.Clone(state.routes)
	state.rules = slices.Clone(state.rules)
	state.mirror = slices.Clone(state.mirror)
	state.admission = slices.Clone(state.admission)
	return state, nil
}

func sameSourcedMembers[T comparable](before, after []T) bool {
	if len(before) != len(after) {
		return false
	}
	remaining := make(map[T]int, len(before))
	for _, value := range before {
		remaining[value]++
	}
	for _, value := range after {
		if remaining[value] == 0 {
			return false
		}
		remaining[value]--
	}
	return true
}

func (r *Reconciler) verifySourcedReloadState(state sourcedReloadState) error {
	actual, err := r.readSourcedReloadState(state.table)
	if err != nil {
		return err
	}
	// the unsourced default follows the listing of the addresses, so a pass that assigns one anew leaves it to the next
	routes := func(routes []Route) []Route { return slices.DeleteFunc(slices.Clone(routes), isUnsourcedDefault) }
	if !sameSourcedMembers(state.addresses, actual.addresses) ||
		!sameSourcedMembers(routes(state.routes), routes(actual.routes)) ||
		!sameSourcedMembers(state.rules, actual.rules) ||
		!sameSourcedMembers(state.mirror, actual.mirror) ||
		!sameSourcedMembers(state.admission, actual.admission) || !maps.Equal(state.owned, actual.owned) {
		// an address the tun gained keeps the restoration unverified past the passes that mend the rest, and the operator's
		// remedy needs it, so the answer and the sourced state's error, which keeps it, name it
		return errors.Join(errors.New("owned routes, rules, mirror or tun addresses differ from the old policy"), r.addedSince(&state))
	}
	return nil
}

// verifySourcedRestoration names an address on the tun that was not there
// before the refused reload sourcedUnverified is from, if one is. A pass that
// succeeds leaves the routes, the rules and the mirror the accepted table's,
// and the snapshot's measure nothing once the mesh, another program or a stop
// has moved one. An address the reconciler holds no claim on outlasts every
// pass.
func (r *Reconciler) verifySourcedRestoration() error {
	if r.sourcedUnverified == nil {
		return nil
	}
	return r.addedSince(r.sourcedUnverified)
}

// strandedError names an address on the tun that was not there before a refused reload and that the capability in force does
// not list
type strandedError struct{ address netip.Prefix }

func (e *strandedError) Error() string {
	return fmt.Sprintf("kernel: sourced restoration remains unverified: the tun holds %s, which it did not before the refused reload", e.address)
}

// addedSince names an address on the tun that was not there when state was read and that the capability in force does not
// list, if one is
func (r *Reconciler) addedSince(state *sourcedReloadState) error {
	actual, err := r.plat.Addrs()
	if err != nil {
		return fmt.Errorf("kernel: sourced restoration remains unverified: read tun addresses: %w", err)
	}
	for _, prefix := range actual {
		// the kernel gives the tun a link-local address of its own
		if slices.Contains(r.addresses, prefix) || slices.Contains(state.addresses, prefix) ||
			prefix.Addr().Is6() && prefix.Addr().IsLinkLocalUnicast() {
			continue
		}
		return &strandedError{address: prefix}
	}
	return nil
}

// restand stands the refusals, the filter and the main rules of the key in force for a reconciler that runs no pass, since
// no pass of it stood them: adoption takes them where it removes the key, and a capability taken or put back with the
// reconciler stopped names destinations no pass has stood. A stop holds them as it holds the down set, and DropHold's stop
// takes them with the rest, so under it none is stood.
func (r *Reconciler) restand() error {
	if r.table.Sourced == nil || r.dropHold.Load() {
		return nil
	}
	stand, ok := r.plat.(interface {
		standSourced(*Reconciler, passNetwork) error
	})
	if !ok {
		return fmt.Errorf("kernel: sourced protection is unavailable on %s", r.Where())
	}
	return stand.standSourced(r, r.readNetwork())
}

// retireStanding removes obsolete D/source protection after restand and withdrawal succeed. As after mirror convergence,
// a true result means a guard keeps obsolete refusals or just its pair's filter lines. A later pass or withdrawal can
// retire them once no matching guard remains.
func (r *Reconciler) retireStanding() (bool, error) {
	if r.table.Sourced == nil || r.dropHold.Load() {
		return false, nil
	}
	retire, ok := r.plat.(interface {
		retireSourcedStanding(*Reconciler) (bool, error)
	})
	if !ok {
		return false, fmt.Errorf("kernel: sourced protection is unavailable on %s", r.Where())
	}
	return retire.retireSourcedStanding(r)
}

// holdStopped can succeed with holdOwed still set. A guard may keep
// obsolete refusals or filter entries past withdrawal.
func (r *Reconciler) holdStopped(cause error) error {
	r.forgetSourced()
	standErr := r.restand()
	withdrawErr := r.withdraw(cause)
	var kept bool
	var retireErr error
	if standErr == nil && withdrawErr == nil {
		kept, retireErr = r.retireStanding()
	}
	// the withdrawal's first, since it may name a switch nobody could read, and the command shows the first line of an error alone
	err := errors.Join(withdrawErr, standErr, retireErr)
	r.holdOwed = err != nil || kept
	return err
}

// ErrUnrestored is in SetTable's refusal where the table it refused may have
// left routes or pairs of its own in the kernel beside the restored table's
var ErrUnrestored = errors.New("kernel: sourced reload failed and owned kernel state could not be restored")

func (r *Reconciler) restoreSourcedReload(previous error) (ExitReport, error) {
	if r.reloadPrevious.table.Sourced == nil && r.table.Sourced != nil {
		r.sourcedCleanup = r.table.Sourced
	}
	// A withdrawn pass may have succeeded. Only the restoration's status counts.
	r.sourcedTentative = nil
	state := r.reloadState
	var restoreErr error
	if r.reloadPrevious.table.Sourced == nil && r.table.Sourced != nil {
		// Cleanup of a refused first key requires proof of ownership.
		if remove, ok := r.plat.(interface{ removeSourcedKey(*Reconciler) error }); ok {
			restoreErr = remove.removeSourcedKey(r)
		} else {
			restoreErr = errors.New("sourced withdrawal is unavailable on this platform")
		}
	}
	if restoreErr == nil {
		r.sourcedCleanup = nil
	}
	r.restoreReload()
	r.trigger = "reload restore"
	// After a stop, only unexpected addresses still need checking against the snapshot.
	running := r.enabled.Load()
	var report ExitReport
	var readErr error
	if running {
		var passErr error
		report, passErr = r.reconcilePass()
		if passErr != nil {
			// The last withdrawal may be the next chance to protect the restored key.
			r.holdOwed = true
		}
		report.OtherError = appendFailure(report.OtherError, restoreErr)
		restoreErr = errors.Join(restoreErr, passErr)
		readErr = r.verifySourcedReloadState(*state)
	} else {
		heldErr := r.holdStopped(errStopped)
		if heldErr == nil {
			r.mendSourced()
			heldErr = r.observeSourced(nil)
		}
		report = r.stoppedReport(nil)
		report.OtherError = appendFailure(exitFailure(restoreErr), heldErr)
		restoreErr = errors.Join(restoreErr, heldErr)
		readErr = r.addedSince(state)
	}
	// An early failure must still name a previously stranded address.
	var named *strandedError
	if restoreErr != nil && !errors.As(restoreErr, &named) {
		if stranded := r.verifySourcedRestoration(); stranded != nil {
			report.OtherError = appendFailure(report.OtherError, stranded)
			restoreErr = errors.Join(restoreErr, stranded)
		}
	}
	r.reloadState = nil
	if restoreErr != nil || readErr != nil {
		// An unverified restoration must not admit peers.
		if disarm, ok := r.plat.(interface{ disarmSourcedPeers(*Reconciler) error }); ok && r.table.Sourced != nil {
			disarmErr := disarm.disarmSourcedPeers(r)
			report.OtherError = appendFailure(report.OtherError, disarmErr)
			restoreErr = errors.Join(restoreErr, disarmErr)
		}
		report.OtherError = appendFailure(report.OtherError, readErr)
		report.Left, r.sourcedLeft = exitFailure(errors.Join(restoreErr, readErr)), true
		causes := errors.Join(previous, restoreErr, readErr)
		if conflict := r.SwitchConflict(); conflict != nil && errors.Is(restoreErr, conflict) && restoreErr.Error() == previous.Error() {
			// the conflict over the kill switch alone failed the pass of either table, and is named once
			causes = errors.Join(previous, readErr)
		}
		degraded := fmt.Errorf("%w: %w", ErrUnrestored, causes)
		// The caller may have left before this error could reach it.
		slog.Warn("kernel could not put back the cap.table before a refused reload", "err", degraded)
		if r.sourcedUnverified == nil {
			if r.table.Sourced == nil {
				r.publishSourced(SourcedStatus{State: "failing", Error: degraded.Error()})
			} else {
				r.sourcedFailure(degraded)
			}
			r.sourcedUnverified = state
		}
		return report, degraded
	}
	if r.sourcedTentative != nil {
		r.publishSourced(*r.sourcedTentative)
	}
	return report, previous
}

// cleanupSourcedKey retries only the key this reconciler installed before a refused reload.
func (r *Reconciler) cleanupSourcedKey() error {
	if r.sourcedCleanup == nil || r.table.Sourced != nil {
		return nil
	}
	remove, ok := r.plat.(interface{ removeSourcedKey(*Reconciler) error })
	if !ok {
		return errors.New("sourced withdrawal is unavailable on this platform")
	}
	r.table.Sourced = r.sourcedCleanup
	err := remove.removeSourcedKey(r)
	r.table.Sourced = nil
	if err != nil {
		return fmt.Errorf("kernel: retry sourced key withdrawal: %w", err)
	}
	r.sourcedCleanup = nil
	return nil
}
