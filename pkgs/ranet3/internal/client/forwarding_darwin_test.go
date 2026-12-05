// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build darwin

package client

import (
	"encoding/binary"
	"testing"

	"golang.org/x/sys/unix"
)

// a setting the kernel does not answer for is neither on nor off, and each family's setting reads as the raw integer the kernel holds
func TestForwardingSettingThatCannotBeReadIsUnknown(t *testing.T) {
	if got := onOffUnread(sysctlIsOne("net.inet.ip.no_such_setting")); got != "unread" {
		t.Errorf("a setting the kernel does not name is read as %s, want it unread", got)
	}
	v4, v6 := forwardingEnabled()
	for _, setting := range []struct {
		name string
		got  *bool
	}{
		{"net.inet.ip.forwarding", v4},
		{"net.inet6.ip6.forwarding", v6},
	} {
		raw, err := unix.SysctlRaw(setting.name)
		if err != nil {
			t.Errorf("read %s independently: %v", setting.name, err)
			continue
		}
		if len(raw) != 4 {
			t.Errorf("%s holds %d bytes, want a 32-bit integer", setting.name, len(raw))
			continue
		}
		value := binary.NativeEndian.Uint32(raw)
		if setting.got == nil || *setting.got != (value != 0) {
			t.Errorf("%s read as %s, want %t for value %d", setting.name, onOffUnread(setting.got), value != 0, value)
		}
	}
}
