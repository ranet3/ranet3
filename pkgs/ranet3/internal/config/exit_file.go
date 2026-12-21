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
	_, err := exitPolicy(file)
	return err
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
	return exitchoice.CheckRequest(file, choice, useDefault, c.checkExitPath)
}

// ResolveExit requires every configured path to be valid, even if none is selected.
// Pass the choice and error from exitchoice.Load together.
func (c *Config) ResolveExit(file *exitchoice.File, saved *exitchoice.Choice, readErr error) (exitchoice.Resolution, error) {
	if err := c.checkExitFile(file); err != nil {
		return exitchoice.Resolution{}, err
	}
	return exitchoice.Resolve(file, saved, readErr, c.checkExitPath)
}
