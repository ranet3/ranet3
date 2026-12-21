// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package exitchoice

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
)

// CheckRequest requires a validated file and a path check using the current source and MTU.
// After a successful default request, End removes the override.
func CheckRequest(file *File, c Choice, useDefault bool, check func([]netip.Addr) error) error {
	if file == nil {
		return errors.New("missing exit block")
	}
	if check == nil {
		return errors.New("missing path check")
	}
	if useDefault {
		if !c.isZero() {
			return errors.New("default does not take a choice")
		}
		if file.Default == nil {
			return errors.New("no exit default configured")
		}
		return nil
	}
	if err := c.Validate(); err != nil {
		return err
	}
	switch c.Kind {
	case "path":
		if _, ok := file.Paths[c.Name]; !ok {
			return fmt.Errorf("path %q: undefined path", c.Name)
		}
	case "list":
		return check(slices.Clone(c.SIDs))
	}
	return nil
}
