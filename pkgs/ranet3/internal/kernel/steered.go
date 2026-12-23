// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"log/slog"
	"net/netip"
	"slices"
	"strings"

	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

var steeredDestinations = [...]netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}

func (t Table) steers() bool { return len(t.path.sids) != 0 }

// PathStatus describes the selected exit path as of one route pass.
type PathStatus struct {
	SIDs   []netip.Addr
	Source netip.Addr
	// Down is the first unresolved SID, invalid when all segments resolve.
	Down    netip.Addr
	Verdict string
	// Installed includes families whose steered default is present as a cover.
	Installed []Family
}

func (r *Reconciler) steeredDefaults(out []Route) []Route {
	// Path status needs the first unresolved SID even when capture is off.
	r.pathDown, r.pathVerdict = r.unresolvedSegment()
	if !r.capture || r.pathDown.IsValid() {
		return out
	}
	for _, destination := range steeredDestinations {
		out = append(out, Route{Destination: destination, Metric: routeMetric(destination, false)})
	}
	return out
}

func (r *Reconciler) unresolvedSegment() (netip.Addr, string) {
	return UnresolvedSegment(r.src, r.rt.LocalSID, r.rt.Overlay, r.table.path.source, r.table.path.sids)
}

// UnresolvedSegment is the first of sids that src does not resolve for packets
// from source, and its answer, the zero Addr where all resolve.
// A match shorter than /128 could send traffic to a node outside the path.
func UnresolvedSegment(src RouteSource, localSID func(netip.Addr) bool, overlay []schema.Prefix, source netip.Addr, sids []netip.Addr) (netip.Addr, string) {
	for i, sid := range sids {
		_, verdict, match := src.Resolve(source, sid)
		switch {
		case verdict == netstack.RouteLocal && i > 0 && match.Bits == sid.BitLen():
			// This node must originate the /128 that matches the outer source most closely.
			prefix := netip.PrefixFrom(sid, 128)
			local, sourceBits := false, -2
			for _, entry := range src.Snapshot() {
				if entry.Destination != prefix || entry.Source.IsValid() && !entry.Source.Contains(source) {
					continue
				}
				bits := -1
				if entry.Source.IsValid() {
					bits = entry.Source.Bits()
				}
				if bits > sourceBits {
					local, sourceBits = entry.Value == netstack.Local, bits
				}
			}
			if !local || localSID == nil || !localSID(sid) {
				return sid, "no local SID of its own"
			}
		case verdict == netstack.RouteLocal && i > 0:
			return sid, "no local SID of its own"
		case verdict == netstack.RouteNone:
			return sid, "no route"
		case verdict == netstack.RouteHeld:
			return sid, "held"
		case verdict == netstack.RouteLocal:
			return sid, "this node's own"
		case schema.CapturesTheMachine(netip.PrefixFrom(sid, match.Bits).Masked(), overlay):
			return sid, "only through a route that counts as a default"
		case verdict == netstack.RoutePeer && match.Bits != sid.BitLen():
			return sid, "no route of its own"
		}
	}
	return netip.Addr{}, ""
}

func (r *Reconciler) pathPass(held map[Route]bool) *PathStatus {
	if !r.table.steers() {
		r.pathReported = nil
		return nil
	}
	status := &PathStatus{
		SIDs:    slices.Clone(r.table.path.sids),
		Source:  r.table.path.source,
		Down:    r.pathDown,
		Verdict: r.pathVerdict,
	}
	for route := range held {
		steered := slices.Contains(steeredDestinations[:], route.Destination) && !route.Unreachable && !route.Throw && !route.Source.IsValid()
		// Steering excludes learned defaults, so a cover member counts for its family.
		family := familyOf(route.Destination.Addr())
		if (steered || route.Cover) && !slices.Contains(status.Installed, family) {
			status.Installed = append(status.Installed, family)
		}
	}
	slices.Sort(status.Installed)
	r.reportPath(status)
	return status
}

// Changes to the source or SIDs alone do not trigger kernel.path.
func (r *Reconciler) reportPath(status *PathStatus) {
	if last := r.pathReported; last != nil && last.Down == status.Down && last.Verdict == status.Verdict && slices.Equal(last.Installed, status.Installed) {
		return
	}
	r.pathReported = status
	attrs := []slog.Attr{slog.String("state", "up"), slog.String("installed", familyList(status.Installed))}
	if status.Down.IsValid() {
		attrs = []slog.Attr{slog.String("state", "down"), slog.String("segment", status.Down.String()), slog.String("verdict", status.Verdict), attrs[1]}
		slog.Warn("kernel is withdrawing the steered defaults", "segment", status.Down, "verdict", status.Verdict,
			"detail", "the fallback policy applies until every segment of the selected exit path resolves")
	} else {
		slog.Info("kernel resolved every segment of the selected exit path", "installed", familyList(status.Installed))
	}
	r.rt.Events.Emit("kernel.path", "", attrs...)
}

// familyList is families as one attribute, none for no family
func familyList(families []Family) string {
	if len(families) == 0 {
		return "none"
	}
	names := make([]string, len(families))
	for i, family := range families {
		names[i] = string(family)
	}
	return strings.Join(names, " ")
}
