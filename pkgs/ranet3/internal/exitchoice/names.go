// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package exitchoice

import (
	"errors"
	"fmt"
	"maps"
	"slices"

	"ranet3.com/pkgs/ranet3/schema"
)

func CheckName(name string) error {
	if len(name) == 0 || len(name) > maxNameBytes {
		return fmt.Errorf("name must be 1 to %d bytes", maxNameBytes)
	}
	for i := range len(name) {
		c := name[i]
		if 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' {
			continue
		}
		if i == 0 || c != '.' && c != '_' && c != '-' {
			return errors.New("invalid character in name")
		}
	}
	switch name {
	case "auto", "default", "direct", "none":
		return errors.New("reserved name")
	}
	return nil
}

func CheckNames(paths map[string][]schema.Addr, def *string) error {
	for _, name := range slices.Sorted(maps.Keys(paths)) {
		if err := CheckName(name); err != nil {
			return fmt.Errorf("path %q: %w", name, err)
		}
	}
	if def == nil || *def == "auto" {
		return nil
	}
	if err := CheckName(*def); err != nil {
		return fmt.Errorf("default %q: %w", *def, err)
	}
	if _, ok := paths[*def]; !ok {
		return fmt.Errorf("default %q: undefined path", *def)
	}
	return nil
}
