// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package exitchoice

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"ranet3.com/pkgs/ranet3/srv6"
)

type Choice struct {
	Kind string
	Name string
	SIDs []netip.Addr
}

func (c Choice) isZero() bool {
	return c.Kind == "" && c.Name == "" && c.SIDs == nil
}

func (c Choice) Validate() error {
	switch c.Kind {
	case "path":
		if err := CheckName(c.Name); err != nil {
			return fmt.Errorf("path %q: %w", c.Name, err)
		}
	case "auto", "clear":
		if c.Name != "" {
			return fmt.Errorf("%s does not take a name", c.Kind)
		}
	case "list":
		if c.Name != "" {
			return errors.New("list does not take a name")
		}
		if len(c.SIDs) == 0 || len(c.SIDs) > srv6.MaxSegments {
			return fmt.Errorf("sids must contain 1 to %d addresses", srv6.MaxSegments)
		}
		for i, sid := range c.SIDs {
			if !srv6.Usable(sid) {
				return fmt.Errorf("sids[%d] is not a usable IPv6 segment address", i+1)
			}
			if j := slices.Index(c.SIDs[:i], sid); j >= 0 {
				return fmt.Errorf("sids[%d] duplicates sids[%d]", i+1, j+1)
			}
		}
		return nil
	default:
		return fmt.Errorf("unknown kind %q", c.Kind)
	}
	if c.SIDs != nil {
		return fmt.Errorf("%s does not take sids", c.Kind)
	}
	return nil
}
