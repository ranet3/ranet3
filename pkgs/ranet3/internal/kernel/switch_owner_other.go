// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build !linux || android

package kernel

// SwitchOwner decides nothing here, where no kill switch is one of chains that
// two processes could share
type SwitchOwner struct{}

// OpenSwitch opens nothing here
func OpenSwitch() *SwitchOwner { return nil }

// Take has no other process to refuse for here
func (*SwitchOwner) Take() error { return nil }

// Conflict is nil here, where any start may delete the switch
func (*SwitchOwner) Conflict() error { return nil }

// Close has nothing to let go here
func (*SwitchOwner) Close() error { return nil }
