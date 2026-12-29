// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"fmt"
	"slices"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/kernel"
)

type reloadTable struct {
	selected exitSelection
	first    *kernel.Table
	final    func() (<-chan error, error)
}

func reloadTableMove(old, next *config.Config, requested, selected exitSelection, apart, canOffer bool) (moved string, removed bool, err error) {
	if (requested.table == nil) != (old.Cap.Table == nil) ||
		(selected.table == nil) != (next.Cap.Table == nil) ||
		(requested.table == nil) != (selected.table == nil) {
		return "", false, errors.New("client: inconsistent cap.table presence on reload")
	}
	if requested.table == nil {
		return "", false, nil
	}
	if requested.table.ExitChange() == 0 {
		return "", false, errors.New("client: missing startup exit change")
	}

	removed = old.Cap.Exit != nil && next.Cap.Exit == nil
	switch {
	case !sameTable(old, next):
		moved = "cap.table"
	case !sameOverlay(old, next):
		moved = "overlay"
	case removed || !sameExitPolicy(requested, selected):
		moved = "cap.exit"
	case !sameExitPath(requested.steering, selected.steering):
		left, right := requested.steering.Default(), selected.steering.Default()
		moved = "cap.exit"
		if left != nil && right != nil && slices.Equal(left.Path, right.Path) {
			moved = "cap.segment source"
		}
	case !sameExit(old, next) || next.Cap.Table.Sourced != nil && !sameSourcedInputs(old, next):
		// The other keys that make a node an exit need a restart.
		moved = "cap.route announce"
	case apart && canOffer:
		moved = "cap.table"
	}
	return moved, removed, nil
}

// The caller holds reloadMu and any table writer reservation.
func (c *Client) previewFile(old, next *config.Config) (exitSelection, tunPlan, error) {
	if c.tunBudget <= 0 {
		return exitSelection{}, tunPlan{}, fmt.Errorf("config: committed tun mtu must be positive, got %d", c.tunBudget)
	}
	return c.previewReload(old, next, c.tunBudget, c.exitReported(old), c.steeringPending, c.tableApart)
}

// The caller holds reloadMu and keeps table admission stable through commit.
func (c *Client) previewReload(old, next *config.Config, from int, running, pending, apart bool) (exitSelection, tunPlan, error) {
	// A return from off can succeed only after the old choice is gone.
	var record exitRecord
	if old.Cap.Exit != nil {
		record = c.record
	}
	selected, err := prepareExit(next, record.saved, record.readErr, 0)
	if err != nil {
		return exitSelection{}, tunPlan{}, err
	}
	moved, _, err := reloadTableMove(old, next, c.requested, selected, apart, c.reconcilerNow().Table != nil)
	if err != nil {
		return exitSelection{}, tunPlan{}, err
	}

	wait := running && owesSteering(old, next, selected.table != nil, moved != "", pending)
	installed := c.Mesh.Steering()
	var tun tunPlan
	switch asked := selected; {
	case old.Cap.Exit == nil && next.Cap.Exit == nil && installed.Default() == nil && c.carries == "":
		// On a node without an exit the refusal of a start or a stop waits, where
		// there is one (followsMesh), and its MTU for nothing. A growth the device
		// refused behind the exit before goes on waiting, so that no other reload is
		// refused for it.
		if wait && installed.RefusesDefault() {
			asked.steering = asked.steering.WithRefusal()
		}
		tun, err = planTUN(old, next, asked, installed, from, wait && c.tunWaits.Load() != nil, c.Mesh.CheckMTU)
	case moved != "":
		tun, err = c.planMove(old, next, selected, from, wait)
	default:
		tun, err = planTUN(old, next, selected, installed, from, wait, c.Mesh.CheckMTU)
	}
	if err != nil {
		return exitSelection{}, tunPlan{}, err
	}
	return selected, tun, nil
}

// A removal can still be pending after both files omit cap.exit.
func owesSteering(old, next *config.Config, hasTable, hand, previous bool) bool {
	return hasTable && (previous || hand && (old.Cap.Exit != nil || next.Cap.Exit != nil))
}

// The caller holds reloadMu and, for a table reload, the writer reservation.
func (c *Client) planReloadTable(old, next *config.Config, selected exitSelection, apart bool) (reloadTable, error) {
	requested := c.requested
	r := c.reconcilerNow()
	moved, removed, err := reloadTableMove(old, next, requested, selected, apart, r.Table != nil)
	if err != nil {
		return reloadTable{}, err
	}
	if moved == "" {
		if selected.table != nil {
			selected.table = new(selected.table.WithExitChange(requested.table.ExitChange()))
		}
		return reloadTable{selected: selected}, nil
	}
	if r.Table == nil {
		return reloadTable{}, fmt.Errorf("config: %s changed and no reconciler is running to take it, restart to apply", moved)
	}

	change, err := c.issueExit()
	if err != nil {
		return reloadTable{}, err
	}
	selected.table = new(selected.table.WithExitChange(change))
	first, delayed := selected.table.FirstForReload(*requested.table, removed)
	result := reloadTable{selected: selected, first: &first}
	if !delayed {
		return result, nil
	}
	if r.PrepareFinal == nil {
		return reloadTable{}, errors.New("client: reconciler cannot prepare the final reload table")
	}
	result.final, err = r.PrepareFinal(*selected.table, next.Overlay, next.Routes().Announced())
	if err != nil {
		return reloadTable{}, fmt.Errorf("client: prepare final reload table: %w", err)
	}
	if result.final == nil {
		return reloadTable{}, errors.New("client: reconciler returned no final table handoff")
	}
	return result, nil
}
