// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"fmt"
	"net/netip"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/srv6"
)

type exitSelection struct {
	resolution exitchoice.Resolution
	table      *kernel.Table
	local      *srv6.LocalTable
	entries    *srv6.SteerTable
	steering   *srv6.SteerTable
}

func prepareExit(cfg *config.Config, saved *exitchoice.Choice, readErr error, change uint64) (exitSelection, error) {
	resolution, err := cfg.ResolveExit(cfg.Cap.Exit, saved, readErr)
	if err != nil {
		return exitSelection{}, err
	}
	mode, err := cfg.ExitPolicy()
	if err != nil {
		return exitSelection{}, err
	}
	local, steering, err := cfg.Segments().Tables(cfg.Overlay)
	if err != nil {
		return exitSelection{}, err
	}

	entries := steering
	var source netip.Addr
	var extraDecline bool
	switch resolution.State {
	case "off", "auto":
	case "none":
		// a node with no exit chosen asks for what one without cap.exit does
		mode = nil
	case "held":
		extraDecline = true
		steering = steering.WithRefusal()
	case "path", "list":
		source = cfg.ExitSource()
		steering, err = steering.WithDefault(source, resolution.SIDs)
		if err != nil {
			return exitSelection{}, err
		}
	default:
		return exitSelection{}, fmt.Errorf("client: unknown exit state %q", resolution.State)
	}

	selection := exitSelection{resolution: resolution, local: local, entries: entries, steering: steering}
	if written := cfg.WrittenTable(); written != nil {
		table := written.WithExit(mode, source, resolution.SIDs, extraDecline, change)
		selection.table = &table
	}
	return selection, nil
}

// current is the installed steering, with a refusal in place of its default where the move refuses one ahead (planMove). Since a
// previous change may still be pending, the requested one does not do.
func (s exitSelection) waitingTUN(current *srv6.SteerTable, largest int) (steering *srv6.SteerTable, waitingMTU, finalMTU int, err error) {
	finalMTU, err = steeredMTU(largest, s.steering)
	if err != nil {
		return nil, 0, 0, err
	}
	waitingMTU, err = steeredMTU(largest, s.entries)
	if err != nil {
		return nil, 0, 0, err
	}

	steering = s.entries
	if path := current.Default(); path != nil {
		steering, err = s.entries.WithDefault(path.Source, path.Path)
		if err != nil {
			return nil, 0, 0, err
		}
		if mtu, err := steeredMTU(largest, steering); err != nil {
			// The new entries fit, so only the installed path can be too long.
			steering = s.entries.WithRefusal()
		} else {
			waitingMTU = mtu
		}
	} else if current.RefusesDefault() {
		steering = s.entries.WithRefusal()
	}
	return steering, min(waitingMTU, finalMTU), finalMTU, nil
}
