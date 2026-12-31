// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package config

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"

	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/srv6"
)

func (c *Config) checkExitFile(file *exitchoice.File) error {
	if file == nil {
		return nil
	}
	if err := c.checkExitOnAnExit(file); err != nil {
		return err
	}
	if err := exitchoice.CheckNames(file.Paths, file.Default); err != nil {
		return fmt.Errorf("cap.exit: %w", err)
	}
	for _, name := range slices.Sorted(maps.Keys(file.Paths)) {
		path := file.Paths[name]
		if len(path) > srv6.MaxSegments {
			return fmt.Errorf("cap.exit.paths[%q]: srv6: %d segments is more than the %d this node will build", name, len(path), srv6.MaxSegments)
		}
		sids := make([]netip.Addr, len(path))
		for i, sid := range path {
			sids[i] = sid.Addr
		}
		if err := c.checkExitPath(sids); err != nil {
			return fmt.Errorf("cap.exit.paths[%q]: %w", name, err)
		}
	}
	if _, err := exitPolicy(file); err != nil {
		return err
	}
	// A saved choice can go, so a written "none" is sure of an exit only beside a default.
	if file.Default == nil && file.Fallback != nil && *file.Fallback == string(kernel.FallbackNone) {
		return errors.New(`config: cap.exit fallback = "none" is written and default is absent, so the file chooses no exit for the kill switch: write default = "auto" or a path's name to have both, or remove fallback for direct egress`)
	}
	return nil
}

// checkExitOnAnExit refuses, on a node that is an exit, a block that could send more over a path than the connections the node opens
// itself, or that leaves them no way while the path is down. It asks this of a file with no default too, since a saved choice can
// take a path there.
func (c *Config) checkExitOnAnExit(file *exitchoice.File) error {
	because := c.AnExit()
	if because == "" {
		return nil
	}
	switch {
	case file.Fallback == nil:
		return exitRefused(because, "cap.exit writes no fallback")
	case *file.Fallback != string(kernel.FallbackUplink):
		return exitRefused(because, fmt.Sprintf("cap.exit writes fallback = %q", *file.Fallback))
	case file.Default != nil && *file.Default == "auto":
		return exitRefused(because, `cap.exit writes default = "auto"`)
	case len(file.Forward) > 0:
		return exitRefused(because, "cap.exit writes forward")
	case len(file.Inbound) > 0:
		return exitRefused(because, "cap.exit writes inbound")
	case len(file.LAN) > 0:
		return exitRefused(because, "cap.exit writes lan")
	case c.Cap.Table != nil && c.Cap.Table.Sourced != nil:
		return exitRefused(because, "cap.table.sourced is written")
	}
	return nil
}

// exitRefused is the one refusal of cap.exit on an exit, because being why the node is one and what the part of the file or the
// request that is refused
func exitRefused(because, what string) error {
	return fmt.Errorf(`config: this node is an exit (%s), and %s: an exit takes cap.exit only on Linux and only to send the connections it opens itself over a path, with fallback = "uplink" written and without default = "auto", forward, inbound, lan or cap.table.sourced`, because, what)
}

// ExitPolicy returns a read-only policy that shares the file's lists.
// The client decides whether the policy is active.
func (c *Config) ExitPolicy() (*kernel.ExitMode, error) {
	if c.Cap.Exit == nil {
		return nil, nil
	}
	mode, err := exitPolicy(c.Cap.Exit)
	if err != nil {
		return nil, err
	}
	return &mode, nil
}

func exitPolicy(file *exitchoice.File) (kernel.ExitMode, error) {
	mode := kernel.ExitMode{
		Forward:  file.Forward,
		Inbound:  file.Inbound,
		LAN:      file.LAN,
		Fallback: kernel.FallbackNone,
	}
	if file.Fallback != nil {
		if *file.Fallback == "" {
			return kernel.ExitMode{}, errors.New("cap.exit: fallback is empty")
		}
		mode.Fallback = kernel.Fallback(*file.Fallback)
	}
	if err := mode.Validate(); err != nil {
		return kernel.ExitMode{}, err
	}
	return mode, nil
}

// Keep the configuration, exit file and choice unchanged from CheckExitRequest through Save or End.
func (c *Config) CheckExitRequest(file *exitchoice.File, choice exitchoice.Choice, useDefault bool) error {
	if err := c.checkExitFile(file); err != nil {
		return err
	}
	if because := c.AnExit(); file != nil && choice.Kind == "auto" && because != "" {
		return exitRefused(because, "auto was asked for")
	}
	return exitchoice.CheckRequest(file, choice, useDefault, c.checkExitPath)
}

// ResolveExit requires every configured path to be valid, even if none is selected.
// Pass the choice and error from exitchoice.Load together.
func (c *Config) ResolveExit(file *exitchoice.File, saved *exitchoice.Choice, readErr error) (exitchoice.Resolution, error) {
	if err := c.checkExitFile(file); err != nil {
		return exitchoice.Resolution{}, err
	}
	resolution, err := exitchoice.Resolve(file, saved, readErr, c.checkExitPath)
	// an exit refuses auto in its file, so this one was saved while the node was none
	if err == nil && resolution.State == "auto" && c.AnExit() != "" {
		return exitchoice.Resolution{State: "held", Reason: "auto refused on an exit"}, nil
	}
	return resolution, err
}
