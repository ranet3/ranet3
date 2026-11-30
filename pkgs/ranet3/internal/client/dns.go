// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"log/slog"
	"strings"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/dns"
	"ranet3.com/pkgs/ranet3/internal/events"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// answerView is the resolver's view of cfg's cap.dns over the snapshot x
// indexes, nil without cap.dns, and previous where that answers every name
// alike. A new view's SOA serial is the second it was derived in, moved past
// previous's in RFC 1982 serial arithmetic where the clock has not, so two
// acceptances in one second or across a clock step back never share a
// serial. The snapshot height is no serial, since a recovery acceptance can
// take a lower height.
func answerView(cfg *config.Config, x *trustdoc.Index, now time.Time, previous *dns.View) *dns.View {
	if cfg.Cap.DNS == nil || x == nil {
		return nil
	}
	serial := uint32(now.Unix())
	if previous != nil && int32(serial-previous.Serial()) <= 0 {
		serial = previous.Serial() + 1
	}
	organization, _ := cfg.Node.NodeParts()
	if view := dns.NewView(cfg.Cap.DNS.Zone, organization, x, serial); !view.Same(previous) {
		return view
	}
	return previous
}

// emitAnswerEvents reports each record a newly published view withholds, and
// a view kept from the previous publication is not reported again
func emitAnswerEvents(bus *events.Bus, view *dns.View) {
	if view == nil {
		return
	}
	for _, withheld := range view.Withheld() {
		if withheld.Label == "" {
			bus.Emit("dns.owner.withheld", "", slog.String("identity", withheld.Identities[0].String()), slog.String("reason", withheld.Reason))
			continue
		}
		identities := make([]string, 0, len(withheld.Identities))
		for _, id := range withheld.Identities {
			identities = append(identities, id.String())
		}
		bus.Emit("dns.owner.withheld", "", slog.String("label", withheld.Label), slog.String("identities", strings.Join(identities, ",")), slog.String("reason", withheld.Reason))
	}
}

// runResolver starts the resolver where cfg carries cap.dns and none runs,
// and stops the running one where cfg carries none. The resolver loads each
// answer's view from the serving state, so a zone change or an accepted
// snapshot reaches it with no restart.
func (c *Client) runResolver(cfg *config.Config) {
	c.resolverMu.Lock()
	defer c.resolverMu.Unlock()
	switch {
	case cfg.Cap.DNS != nil && c.resolver == nil:
		port := c.resolverPort
		if port == 0 {
			port = dns.Port
		}
		c.resolver = dns.NewServer(port, func() *dns.View { return c.serving.Load().answers }, func(kind string, attrs ...slog.Attr) {
			c.events.Emit(kind, "", attrs...)
		})
	case cfg.Cap.DNS == nil && c.resolver != nil:
		c.resolver.Close()
		c.resolver = nil
	}
}

// stopResolver stops the resolver where one runs
func (c *Client) stopResolver() {
	c.resolverMu.Lock()
	defer c.resolverMu.Unlock()
	if c.resolver != nil {
		c.resolver.Close()
		c.resolver = nil
	}
}

// DebugDNS is the resolver's zone, listeners and answer view as the serving
// state and the running resolver hold them, and the membership holds
func (c *Client) DebugDNS() control.DNSDebug {
	view := c.serving.Load()
	var d control.DNSDebug
	if view.cfg.Cap.DNS != nil {
		d.Zone = view.cfg.Cap.DNS.Zone
	}
	if answers := view.answers; answers != nil {
		d.Snapshot, d.Serial = true, answers.Serial()
		for _, member := range answers.Members() {
			d.Members = append(d.Members, control.DNSMember{Label: member.Label, Identity: member.Identity.String(), Addresses: member.Addresses})
		}
		for _, withheld := range answers.Withheld() {
			entry := control.DNSWithheld{Label: withheld.Label, Reason: withheld.Reason}
			for _, id := range withheld.Identities {
				entry.Identities = append(entry.Identities, id.String())
			}
			d.Withheld = append(d.Withheld, entry)
		}
	}
	c.resolverMu.Lock()
	resolver := c.resolver
	c.resolverMu.Unlock()
	if resolver != nil {
		for _, listener := range resolver.Listeners() {
			d.Listeners = append(d.Listeners, control.DNSListener{Address: listener.Address, Bound: listener.Bound, Error: listener.Error})
		}
		drops := resolver.Drops()
		d.Drops = control.DNSDrops{OffHost: drops.OffHost.Load(), Unreported: drops.Unreported.Load(), Busy: drops.Busy.Load()}
	}
	d.Mismatch = overlayMismatch(view.cfg, view.index)
	d.Held = c.heldNow()
	return d
}
