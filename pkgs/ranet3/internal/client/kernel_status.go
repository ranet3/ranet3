// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"net/netip"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

// Reconciler is the route reconciler as the node reads and drives it. The
// command builds the reconciler, since it owns the kernel and this owns the
// mesh, and hands it over whole through SetReconciler. A field a test leaves
// nil reads as a node with no reconciler.
type Reconciler struct {
	// Status is its own view of its last pass, the status's and the metrics'
	Status func() control.KernelStatus
	// Reports reads the latest report and last applied change together.
	// The channels close on the next report and on completion, respectively.
	Reports func() (kernel.ExitReport, uint64, <-chan struct{}, <-chan struct{})
	// Enable starts or stops the reconciler. Cancellation can withdraw a
	// pending or taken sourced start. A claimed answer wins over cancellation.
	// A stop too late for the last withdrawal of a failed mesh answers with
	// what that left.
	Enable func(context.Context, bool) error
	// Outdate has a new turn report on the table in force.
	Outdate func()
	// DropHold has its next stop, the operator's, take the down set a down leaves
	DropHold func()
	// Reserve excludes switch deletion by a running pass while active.
	// If wait is nonnil, unlock reloadMu and retry after wait closes.
	Reserve func() (release func(), wait <-chan struct{}, err error)
	// On acceptance Table returns a channel for one answer if the offered table,
	// the table in force or the one under judgment carries a sourced key.
	// Otherwise the channel is nil. If both tables lack a key at adoption,
	// success on the channel confirms adoption alone, without a pass.
	Table func(kernel.Table, []schema.Prefix, []netip.Prefix) (<-chan error, error)
	// PrepareFinal returns a single-use handoff with Table's reply rules.
	// The same reservation must be active at handoff.
	PrepareFinal func(kernel.Table, []schema.Prefix, []netip.Prefix) (func() (<-chan error, error), error)
	// Leave matches the last accepted offer by its outstanding answer channel.
	// Even an answerless acceptance rules out a fresh match for an older offer.
	// Withdrawal can win while the offer is handed or taken, until confirmation
	// or retirement for reply. On false, wait for the answer. It can be a refusal.
	Leave func(<-chan error) bool
	// SwitchConflict is why its passes leave alone the kill switch the table in force asks for, which a reload's answer names
	SwitchConflict func() error
	// SegmentsChanged wakes mode 3 after the local SID table changes
	SegmentsChanged func()
	// CaptureChanged wakes it once the list of captured steer entries is another
	CaptureChanged func()
	// Network wakes it for a change of the host's network
	Network func(kernel.NetworkChange)
	// Endpoints wakes it for a change of the addresses the underlay sends to
	Endpoints func()
	// Rules reads the rules it derived, for the rules and route views
	Rules func() []kernel.DumpedRule
	// Captured reads each captured steer entry as its last pass left it
	Captured func() []kernel.CapturedState
	// MainRoutes reads the part of each prefix that the host's main table answers for ahead of a captured entry, which a status read alone asks
	MainRoutes func([]netip.Prefix) ([]kernel.MainRoutes, error)
	// Lookups reads the lookups its last pass whose batch answered asked
	Lookups func() []kernel.Lookup
	// Resolvers asks systemd-resolved for the DNS servers beyond the switch's LAN, which a status read asks and a metrics scrape and debug rules do not
	Resolvers func() []kernel.LinkResolver
	// Covers reports a member of the cover its last pass left installed at a destination, for the route view
	Covers func(netip.Prefix) bool
	// Holes reports the hole its last pass cut a piece at a destination from, for the route view
	Holes func(netip.Prefix) (kernel.Hole, bool)
	// Beneath reports the longest route its last pass scoped beneath a route of the host's holding a destination, for the route view
	Beneath func(netip.Addr) (kernel.Beneath, bool)
}

// ReconcilerOf is routes as the node reads and drives it, every field set
func ReconcilerOf(routes *kernel.Reconciler) Reconciler {
	return Reconciler{
		Status:          func() control.KernelStatus { return kernelStatus(routes) },
		Reports:         routes.ExitReports,
		Enable:          routes.SetEnabled,
		Outdate:         routes.Outdate,
		DropHold:        routes.DropHold,
		Reserve:         routes.ReserveTable,
		Table:           routes.SetTable,
		PrepareFinal:    routes.PrepareFinalTable,
		Leave:           routes.LeaveTable,
		SwitchConflict:  routes.SwitchConflict,
		SegmentsChanged: routes.SegmentsChanged,
		CaptureChanged:  routes.CaptureChanged,
		Network:         routes.NetworkChanged,
		Endpoints:       routes.EndpointsChanged,
		Rules:           routes.DerivedRules,
		Captured:        func() []kernel.CapturedState { return routes.Stats().Captured },
		MainRoutes:      kernel.ReadMainRoutes,
		Lookups:         func() []kernel.Lookup { return routes.Stats().Lookups },
		Resolvers:       routes.FallbackResolvers,
		Covers:          routes.CoverInstalled,
		Holes:           routes.HoleAt,
		Beneath:         routes.BeneathAt,
	}
}

// SetReconciler hands the node the reconciler the command built, before the
// socket serves, SIGHUP reloads or Run starts. A node that starts down hands
// it its stop here, before its first pass.
func (c *Client) SetReconciler(r Reconciler) {
	c.runningMu.Lock()
	defer c.runningMu.Unlock()
	c.reconciler.Store(&r)
	if r.Enable != nil && c.downSince.Load() != nil {
		r.Enable(context.Background(), false)
	}
}

// reconcilerNow is the reconciler SetReconciler took, the zero value before it or on a node with no cap.table
func (c *Client) reconcilerNow() Reconciler {
	if r := c.reconciler.Load(); r != nil {
		return *r
	}
	return Reconciler{}
}

// kernelStatus is the reconciler as the control surface reports it: what it
// was configured to own and what its last pass did. The configuration half
// comes from the capability the reconciler resolved rather than from the file,
// so the defaults it filled in are the ones reported.
func kernelStatus(routes *kernel.Reconciler) control.KernelStatus {
	status := kernelStatusOf(routes.Where(), routes.Table(), routes.Stats(), routes.Enabled())
	if sourced, ok := routes.SourcedStatus(); ok {
		status.Sourced = sourcedStatus(sourced)
	}
	return status
}

// kernelStatusOf is kernelStatus of a reconciler at where under table whose
// last pass recorded stats, enabled unless an operator or a down stopped it. A
// start whose pass has not ended still holds the stopped pass's record, which
// proves none of what the start asks for, so it reads as starting.
func kernelStatusOf(where string, table kernel.Table, stats kernel.Stats, enabled bool) control.KernelStatus {
	return control.KernelStatus{
		Enabled:         true,
		Disabled:        !enabled,
		Starting:        stats.Stopped && enabled,
		Where:           where,
		Table:           uint32(table.ID),
		Protocol:        table.Proto,
		PassAt:          stats.At,
		Installed:       stats.Installed,
		Skipped:         stats.Skipped,
		Added:           stats.Added,
		Removed:         stats.Removed,
		Held:            stats.Held,
		HeldUnknown:     stats.HeldUnknown,
		Owed:            stats.Owed,
		HoldPieces:      stats.HoldPieces,
		HoldsWhole:      stats.HoldsWhole,
		HoldPieceBudget: stats.HoldPieceBudget,
		Cover:           familyNames(stats.Cover),
		Exit:            kernelExit(stats.Exit),
		ExitPath:        kernelExitPath(stats.Path),
		SwitchWaiting:   stats.SwitchWaiting,
		Err:             stats.Err,
	}
}

func sourcedStatus(observed kernel.SourcedStatus) *control.KernelSourced {
	status := &control.KernelSourced{
		Named: observed.Named, Supported: observed.Supported, Pairs: observed.Pairs,
		Rules: observed.Rules, Limited: observed.Limited, State: observed.State, Error: observed.Error,
	}
	for _, answer := range observed.Answers {
		item := control.KernelSourcedAnswer{
			To: answer.To.String(), Kind: answer.Kind, Protection: answer.Protection,
		}
		if answer.From.IsValid() {
			item.From = answer.From.String()
		}
		if (answer.Kind == "main" || answer.Kind == "refused") && answer.MainPrefix.IsValid() {
			item.MainPrefix = answer.MainPrefix.String()
			protocol := answer.MainProtocol
			item.MainProtocol = &protocol
		}
		status.Answers = append(status.Answers, item)
	}
	if filter := observed.Filter; filter.State != "" {
		status.Filter = &control.KernelSourcedFilter{State: filter.State, Error: filter.Error, Lines: filter.Lines, Refused: filter.Refused}
	}
	return status
}

// kernelExit is cap.exit's mode as the control surface reports it, nil in mode off
func kernelExit(exit *kernel.ExitStatus) *control.KernelExit {
	if exit == nil {
		return nil
	}
	out := &control.KernelExit{Forwarded: exit.Forwarded, Unaddressed: familyNames(exit.Unaddressed)}
	for _, skip := range exit.Skipped {
		out.Skipped = append(out.Skipped, control.KernelSkip{Entry: skip.Entry, Link: skip.Link, Reason: skip.Reason})
	}
	if f := exit.Fallback; f != nil {
		out.Fallback = &control.KernelFallback{State: string(f.State), Reason: f.Fault, Uncounted: f.Uncounted}
		if f.DropsRead {
			out.Fallback.Dropped = &control.FallbackDrops{Packets: f.Dropped, Bytes: f.DroppedBytes}
		}
		for _, network := range f.Captured {
			out.Fallback.Captured = append(out.Fallback.Captured, network.String())
		}
		for _, network := range f.Public {
			out.Fallback.Public = append(out.Fallback.Public, network.String())
		}
	}
	return out
}

// kernelExitPath reports the selected path in packet order, or nil if none
// is selected. The dataplane supplies the packet counts and whether the tun
// steers to it (Client.meetTUN).
func kernelExitPath(path *kernel.PathStatus) *control.KernelExitPath {
	if path == nil {
		return nil
	}
	out := &control.KernelExitPath{Source: path.Source.String(), State: "up", Installed: familyNames(path.Installed)}
	for _, sid := range path.SIDs {
		out.SIDs = append(out.SIDs, sid.String())
	}
	if path.Down.IsValid() {
		out.State, out.Down, out.Verdict = "down", path.Down.String(), path.Verdict
	}
	return out
}

func familyNames(families []kernel.Family) []string {
	var names []string
	for _, family := range families {
		names = append(names, string(family))
	}
	return names
}
