// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package exitchoice

import (
	"errors"
	"net/netip"
	"slices"

	"ranet3.com/pkgs/ranet3/schema"
)

type File struct {
	Paths    map[string][]schema.Addr `yaml:"paths,omitempty" json:"paths,omitempty" toml:"paths,omitempty"`
	Default  *string                  `yaml:"default,omitempty" json:"default,omitempty" toml:"default,omitempty"`
	Forward  []string                 `yaml:"forward,omitempty" json:"forward,omitempty" toml:"forward,omitempty"`
	Inbound  []string                 `yaml:"inbound,omitempty" json:"inbound,omitempty" toml:"inbound,omitempty"`
	LAN      []schema.Prefix          `yaml:"lan,omitempty" json:"lan,omitempty" toml:"lan,omitempty"`
	Fallback *string                  `yaml:"fallback,omitempty" json:"fallback,omitempty" toml:"fallback,omitempty"`
}

type Resolution struct {
	State  string
	Name   string
	SIDs   []netip.Addr
	Reason string
}

// Before calling Resolve, validate the default and every configured path.
// For a present file, check must validate saved lists against the current source and MTU.
// A saved clear suppresses the default. Only a missing record permits it.
func Resolve(file *File, saved *Choice, readErr error, check func([]netip.Addr) error) (Resolution, error) {
	if file == nil {
		return Resolution{State: "off"}, nil
	}
	if err := CheckNames(file.Paths, file.Default); err != nil {
		return Resolution{}, err
	}
	if check == nil {
		return Resolution{}, errors.New("missing path check")
	}
	if readErr != nil {
		return Resolution{State: "held", Reason: "unreadable choice"}, nil
	}

	var name string
	if saved == nil {
		if file.Default == nil {
			return Resolution{State: "none"}, nil
		}
		if *file.Default == "auto" {
			return Resolution{State: "auto"}, nil
		}
		name = *file.Default
	} else {
		if saved.Validate() != nil {
			return Resolution{State: "held", Reason: "invalid choice"}, nil
		}
		switch saved.Kind {
		case "clear":
			return Resolution{State: "none"}, nil
		case "auto":
			return Resolution{State: "auto"}, nil
		case "list":
			sids := slices.Clone(saved.SIDs)
			if check(slices.Clone(sids)) != nil {
				return Resolution{State: "held", Reason: "path no longer valid"}, nil
			}
			return Resolution{State: "list", SIDs: sids}, nil
		case "path":
			name = saved.Name
		}
	}

	path, ok := file.Paths[name]
	if !ok {
		return Resolution{State: "held", Reason: "path no longer defined"}, nil
	}
	if len(path) == 0 {
		return Resolution{}, errors.New("configured path is empty")
	}
	sids := make([]netip.Addr, len(path))
	for i, sid := range path {
		sids[i] = sid.Addr
	}
	return Resolution{State: "path", Name: name, SIDs: sids}, nil
}
