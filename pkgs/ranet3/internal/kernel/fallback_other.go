// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build (!linux && !darwin) || android || ios

package kernel

import "ranet3.com/pkgs/ranet3/schema"

// ReadFallback has no switch to read here, where fallback = "none" is refused at start
func ReadFallback() (FallbackDebug, error) { return FallbackDebug{}, ErrUnsupported }

// deleteLeftFallback has no switch or hold to delete here
func deleteLeftFallback(_ *SwitchOwner, _ uint8, _ []schema.Prefix) (fallbackForm, error) {
	return fallbackForm{}, nil
}

// ResolvedLinkServers has no systemd-resolved to ask here
func ResolvedLinkServers() ([]LinkResolver, error) { return nil, nil }
