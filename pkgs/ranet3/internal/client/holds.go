// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"log/slog"
	"net/netip"
	"slices"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// heldAddresses is each host address the snapshot x allocates that cfg's
// local overlay does not cover, in address order. Routing to each is refused
// whether or not cap.dns is set, and a node with no local overlay holds every
// one.
func heldAddresses(cfg *config.Config, x *trustdoc.Index) []netip.Addr {
	if x == nil {
		return nil
	}
	local := kernel.SchemaPrefixes(cfg.Overlay)
	var held []netip.Addr
	for _, address := range x.Hosts() {
		if !slices.ContainsFunc(local, func(prefix netip.Prefix) bool { return prefix.Contains(address) }) {
			held = append(held, address)
		}
	}
	return held
}

// overlayMismatch is each family the snapshot x signs an overlay in whose
// prefixes differ from cfg's local overlay's there, ipv4 before ipv6
func overlayMismatch(cfg *config.Config, x *trustdoc.Index) []string {
	if x == nil {
		return nil
	}
	local := kernel.SchemaPrefixes(cfg.Overlay)
	var mismatched []string
	for _, family := range []struct {
		name string
		is4  bool
	}{{"ipv4", true}, {"ipv6", false}} {
		in := func(prefixes []netip.Prefix) []netip.Prefix {
			var out []netip.Prefix
			for _, prefix := range prefixes {
				if prefix.Addr().Is4() == family.is4 {
					out = append(out, prefix.Masked())
				}
			}
			slices.SortFunc(out, netip.Prefix.Compare)
			return slices.Compact(out)
		}
		if signed := in(x.Overlay()); len(signed) != 0 && !slices.Equal(signed, in(local)) {
			mismatched = append(mismatched, family.name)
		}
	}
	return mismatched
}

// noteOverlayMismatch reports each family newly mismatched between the
// signed overlay and the local one, where routing to the signed host
// addresses the local overlay leaves out is refused
func (c *Client) noteOverlayMismatch(cfg *config.Config, x *trustdoc.Index) {
	mismatched := overlayMismatch(cfg, x)
	for _, family := range mismatched {
		if !slices.Contains(c.mismatched, family) {
			c.events.Emit("dns.overlay.mismatch", "", slog.String("family", family), slog.String("routing", "refused"))
		}
	}
	c.mismatched = mismatched
}

// applyHolds hands the speaker and the reconciler the held set, and answers
// the reconciler's error, which comes once a pass has applied the set where it
// runs, a *kernel.HoldError where that pass did not read the refusal of every
// address back standing
func (c *Client) applyHolds(held []netip.Addr) error {
	c.held.Store(&held)
	if c.speaker != nil {
		c.speaker.HoldMembers(held)
	}
	if r := c.reconcilerNow(); r.Held != nil {
		return r.Held(held)
	}
	return nil
}

// heldNow is the set applyHolds last handed over
func (c *Client) heldNow() []netip.Addr {
	if held := c.held.Load(); held != nil {
		return *held
	}
	return nil
}

// unionOf is every address of a or b, in address order
func unionOf(a, b []netip.Addr) []netip.Addr {
	out := slices.Concat(a, b)
	slices.SortFunc(out, netip.Addr.Compare)
	return slices.Compact(out)
}
