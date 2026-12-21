// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package config

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

// ExitSource prefers cap.segment source. Otherwise it takes the first IPv6
// address that cap.table lists inside the overlay, in file order.
func (c *Config) ExitSource() netip.Addr {
	if source := c.Segments().Source; source.IsValid() {
		return source.Addr
	}
	if c.Cap.Table != nil {
		for _, address := range c.Cap.Table.Addresses {
			addr := address.Addr()
			if addr.Is6() && !addr.Is4In6() && c.inOverlay(addr) {
				return addr
			}
		}
	}
	return netip.Addr{}
}

func (c *Config) checkExitPath(path []netip.Addr) error {
	if !slices.ContainsFunc(c.Overlay, func(prefix schema.Prefix) bool { return prefix.Addr().Is6() }) {
		return errors.New("exit path requires an IPv6 prefix in overlay")
	}
	source := c.ExitSource()
	if !source.IsValid() {
		return errors.New("exit path needs cap.segment source or an IPv6 cap.table address inside overlay")
	}
	if !c.inOverlay(source) {
		return fmt.Errorf("exit path source %s lies outside overlay", source)
	}
	if err := srv6.CheckPath(source, path); err != nil {
		return err
	}
	for i, sid := range path {
		if slices.Contains(path[:i], sid) {
			return fmt.Errorf("exit path repeats segment %s", sid)
		}
	}
	for _, segment := range c.Segments().Local {
		i := slices.Index(path, segment.SID.Addr)
		if i < 0 {
			continue
		}
		if i == 0 || i == len(path)-1 {
			return fmt.Errorf("exit path cannot start or end at local segment %s", segment.SID)
		}
		if segment.Behavior != srv6.BehaviorEnd {
			return fmt.Errorf("local waypoint %s has behavior %s, which does not forward to the next segment", segment.SID, segment.Behavior)
		}
	}
	minimum := srv6.MinimumIPv6MTU + srv6.Overhead(len(path))
	if mtu := c.Link.SessionMTU(); mtu < minimum {
		return fmt.Errorf("link.mtu is %d bytes, but this exit path requires at least %d bytes", mtu, minimum)
	}
	return nil
}
