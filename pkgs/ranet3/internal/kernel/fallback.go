// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"

	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/sadr"
	"ranet3.com/pkgs/ranet3/schema"
)

// FallbackState is the switch fallback = "none" asks for, as a pass leaves it.
// On Linux its three chains in table inet ranet3 pass only the packets listed
// in routing.md's "The kill switch on Linux" and drop the rest. The table
// carries no owner flag, so the chains outlive the process that wrote them.
// On macOS the switch is reject routes on lo0 instead.
type FallbackState string

const (
	// FallbackHolding is the switch reading back as written, on linux each 5450
	// with its chains, while no route of the mesh meets a send of the host's own
	// with no source yet
	FallbackHolding FallbackState = "holding"
	// FallbackPassing is the same while one does, which takes it into the tun
	FallbackPassing FallbackState = "passing"
	// FallbackNotHolding is a switch that does not read back as written or
	// cannot be read or written, while on linux 5405 and 5435 stay out but where
	// mendRules leaves them or a pass cannot list the rules, or on linux one
	// whose chains read back while a 5450 is missing or not known to stand, where
	// both stay
	FallbackNotHolding FallbackState = "not holding"
)

// FallbackStatus is the switch as the last pass left it
type FallbackStatus struct {
	State FallbackState
	// Fault is why the switch does not read back, under FallbackNotHolding, and
	// otherwise the note on the routes the state was read from (switchState) and
	// on each 5445 that is missing
	Fault string
	// Dropped and DroppedBytes sum the last lines of the three chains as the
	// last successful read found them. DropsRead says a read succeeded.
	// Uncounted marks a switch that counts no refusals, as on darwin.
	Dropped, DroppedBytes uint64
	DropsRead             bool
	Uncounted             bool
	// Captured is each connected network left out of the LAN, since its
	// length counts as capturing the machine, empty where the switch passes
	// the LAN by no line, as on darwin
	Captured []netip.Prefix
	// Public is each connected network of a link forward does not name, or of
	// one sharing an address with the overlay each prefix of its part outside
	// the overlay, that the LAN leaves out in whole or in part, since the part
	// lies outside the private and link-local ranges and every prefix cap.exit
	// lan lists
	Public []netip.Prefix
	// tun and passed are the mesh's device and the LAN's and this node's own
	// prefixes the switch's lines pass, which FallbackResolvers reads
	tun    string
	passed []netip.Prefix
	// chained says the chains read back as written, or on darwin the rejects,
	// whatever rule of the switch is missing beside them
	chained bool
	// open says that a rule at 5450 is missing or the rules are not known, so
	// with the chains not holding main's default can take what 5450 would refuse
	open bool
}

// LinkResolver is a DNS server systemd-resolved queries through one link
type LinkResolver struct {
	Link    string
	Address netip.Addr
}

// FallbackDebug is the switch as a read finds it now, its chains and sets on
// linux and the rejects on lo0 on darwin, which have no hook, priority or sets
type FallbackDebug struct {
	Where    string
	Hook     string
	Priority int
	// Held is whether the kernel holds the switch at all
	Held  bool
	Rules []FallbackDebugRule
	Sets  []FallbackDebugSet
}

// FallbackDebugRule is one line of a chain, by the comment it was written
// under, with what it counted, or on darwin one reject
type FallbackDebugRule struct {
	Chain          string
	Spec           string
	Packets, Bytes uint64
}

// FallbackDebugSet is one named set with what a lookup in it finds, each entry
// as nftables.Set.Text spells it
type FallbackDebugSet struct {
	Name     string
	Elements []string
}

// fallbackSets holds one pass's Linux switch inputs, including the source
// prefixes selected by rule 5430. Each prefix list is masked, sorted and unique.
type fallbackSets struct {
	// tun is the mesh's device, which the chain's first line passes with lo
	tun string
	// forwarded is the links forward expands to
	forwarded []string
	// lan is each family's LAN, as routing.md's "The kill switch on Linux"
	// lists it
	lan4, lan6 []netip.Prefix
	// self is this node's own prefixes the mesh's table throws, as 5445 reads
	// them, less the carve-outs, which lan holds less the mesh's prefixes
	// inside them
	self4, self6 []netip.Prefix
	// from is the outermost own prefixes, including those inside the overlay
	from4, from6 []netip.Prefix
	// tcp and udp are inbound's services of each protocol, joined
	tcp, udp []Service
	// captured is each connected network left out of lan because it counts as
	// capturing the machine
	captured []netip.Prefix
	// public is each connected network of a link forward does not name, or of
	// one sharing an address with the overlay each prefix of its part outside
	// the overlay, that lan leaves out in whole or in part, lying outside
	// lanRanges and the prefixes cap.exit lan lists
	public []netip.Prefix
}

// lanRanges is the ranges a connected network counts as the LAN inside: the
// private ones of RFC 1918, link-local of RFC 3927 and RFC 4291 section 2.5.6,
// and the unique local ones of RFC 4193
var lanRanges = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("fc00::/7"),
}

// fallbackSetsOf derives the switch's sets. carveOuts is each prefix inside the
// overlay the LAN holds. The own prefixes are the same snapshot's 5430 source list.
func (v exitView) fallbackSetsOf(tun string, overlay []schema.Prefix, inbound []Service, carveOuts, own []netip.Prefix) fallbackSets {
	out := fallbackSets{tun: tun, forwarded: slices.Clone(v.forwarded)}
	slices.Sort(out.forwarded)
	inOverlay := Ranges(SchemaPrefixes(overlay))
	var lan []netip.Prefix
	for _, links := range [][]Link{v.network.IPv4.Links, v.network.IPv6.Links} {
		for _, link := range links {
			for _, prefix := range link.Prefixes {
				network := prefix.Masked()
				if schema.CapturesTheMachine(network, overlay) {
					out.captured = append(out.captured, network)
					continue
				}
				for _, outside := range subtract(Ranges([]netip.Prefix{network}), inOverlay) {
					for _, part := range RangePrefixes(outside) {
						if slices.Contains(v.forwarded, link.Name) {
							// a hostile network reaches the host by an uplink, which forward never names
							lan = append(lan, part)
							continue
						}
						parts := lanParts(part, v.lan)
						lan = append(lan, parts...)
						if !covers(part, parts) {
							out.public = append(out.public, part)
						}
					}
				}
			}
		}
	}
	lan = append(lan, carveOuts...)
	out.lan4, out.lan6 = familyPrefixes(FamilyIPv4, lan), familyPrefixes(FamilyIPv6, lan)
	self := slices.DeleteFunc(slices.Clone(v.own), func(prefix netip.Prefix) bool { return schema.InsideOverlay(prefix, overlay) })
	out.self4, out.self6 = familyPrefixes(FamilyIPv4, self), familyPrefixes(FamilyIPv6, self)
	out.from4, out.from6 = outermost(familyPrefixes(FamilyIPv4, own)), outermost(familyPrefixes(FamilyIPv6, own))
	out.captured = slices.Compact(slices.SortedFunc(slices.Values(out.captured), comparePrefixes))
	out.public = slices.Compact(slices.SortedFunc(slices.Values(out.public), comparePrefixes))
	for _, service := range inbound {
		if service.Protocol == "tcp" {
			out.tcp = append(out.tcp, service)
		} else {
			out.udp = append(out.udp, service)
		}
	}
	return out
}

// lanParts is each part of network inside a range of lanRanges or a prefix of
// listed, but one another part holds, in order. Two prefixes share an address
// only where one holds the other, so a part is network or the range it holds.
func lanParts(network netip.Prefix, listed []netip.Prefix) []netip.Prefix {
	var parts []netip.Prefix
	for _, r := range slices.Concat(lanRanges, listed) {
		r = r.Masked()
		switch {
		case encloses(r, network):
			parts = append(parts, network)
		case network.Bits() < r.Bits() && network.Contains(r.Addr()):
			parts = append(parts, r)
		}
	}
	// in this order a part comes after each part holding it
	var out []netip.Prefix
	for _, part := range slices.SortedFunc(slices.Values(parts), comparePrefixes) {
		if !slices.ContainsFunc(out, func(kept netip.Prefix) bool { return encloses(kept, part) }) {
			out = append(out, part)
		}
	}
	return out
}

// covers reports parts, each inside network and none holding another, in
// order, holding every address of it
func covers(network netip.Prefix, parts []netip.Prefix) bool {
	next, last := network.Addr(), lastAddress(network)
	for _, part := range parts {
		if next.Less(part.Addr()) {
			return false
		}
		end := lastAddress(part)
		if end == last {
			return true
		}
		next = end.Next()
	}
	return false
}

// fallbackFor is the sets of the switch exit asks for, none for a switch of
// reject routes, which passes nothing by a line, and whether it asks for one
func (r *Reconciler) fallbackFor(exit exitView, own []netip.Prefix) (fallbackSets, bool) {
	mode := r.table.Mode()
	if !exit.on || !exit.fallback || mode == nil {
		return fallbackSets{}, false
	}
	if r.switchForm().keys != nil {
		return fallbackSets{}, true
	}
	return exit.fallbackSetsOf(r.rt.Interface, r.rt.Overlay, mode.Services(), exit.carvedLAN(), own), true
}

// wordFallback gives a switch standFallback read back its state and note. Both
// read the routes, so a pass that writes routes words the switch after them.
func (r *Reconciler) wordFallback(status *FallbackStatus) {
	if status != nil && status.chained {
		status.State, status.Fault = r.switchState()
	}
}

// wordRules words the switch of status by its rules too, as v, the view the
// pass's rule writes left, shows them. Without a 5450 main's default takes what
// the chains pass, so while one is missing or not known to stand the switch does
// not hold. A missing 5445 refuses more and passes nothing, so the state stays
// the chains' and the note names that rule. Of a view that did not list it knows
// the refusals refuseBlind put in alone, and asks for no 5445.
func (r *Reconciler) wordRules(status *FallbackStatus, v *ruleView, own []netip.Prefix, exit exitView) {
	if status == nil || v == nil {
		return
	}
	said, holds := "", false
	status.open = r.switchElsewhere || v.broken
	if r.switchElsewhere {
		// chains that do not read back give the reason themselves
		if !status.chained {
			return
		}
		said = "whether its rules stand is not known, since this process does not manage them"
	} else {
		missing := slices.DeleteFunc(derivedRules(r.table.ID, r.rt.Overlay, own, exit), func(rule Rule) bool {
			if v.broken {
				return rule.Priority != priorityRefused || slices.Contains(v.blind, rule)
			}
			return !isSwitchRule(rule) || v.has(rule)
		})
		switch {
		case len(missing) == 0:
			return
		case v.broken:
			said = "its rules did not list, and it is not known that these stand: " + ruleNames(missing)
		default:
			said = "its rules lack " + ruleNames(missing)
			holds = !slices.ContainsFunc(missing, func(rule Rule) bool { return rule.Priority == priorityRefused })
		}
	}
	switch {
	case !status.chained:
		status.open = !holds
		status.Fault += ", and " + said
	case !holds:
		status.State, status.Fault = FallbackNotHolding, said
	case status.Fault != "":
		status.Fault += ", " + said
	default:
		status.Fault = said
	}
}

// mendSwitch brings the switch to what the table asks for in a pass that ended
// ahead of its step: its chains, then its rules (mendRules), then the state both
// leave. Under a table that asks for none it takes away the rules a refused
// reload's pass wrote, of which a 5450 would refuse the host's traffic, and the
// chains go behind them, or stay where the rules do not list (Reconciler.settleSwitch). v is
// the pass's view of the rules, with the snapshot and the network the pass
// derived it from. Where v is nil the pass ended ahead of that, and mendSwitch
// samples for itself. Of the tun it knows the last listing. report takes what
// failed.
func (r *Reconciler) mendSwitch(report *ExitReport, v *ruleView, snapshot []sadr.Route[*netstack.Peer], network passNetwork) error {
	if v == nil {
		snapshot, network = r.src.Snapshot(), r.readNetwork()
	}
	exit, now := r.exitPass(r.tun, snapshot, network)
	if exit.fallback {
		exit.own = thrown(r.desired(snapshot, network))
	}
	if r.bare == nil && now != nil {
		// nobody has listed the tun yet, so no family is known to be left out
		now.Unaddressed = nil
	}
	r.reportExit(now)
	var own []netip.Prefix
	if r.rules != nil {
		own = r.ownPrefixes(snapshot)
		if v == nil {
			v = r.viewRules(network)
		}
	}
	sets, asked := r.fallbackFor(exit, own)
	r.switchAsked = asked
	var status *FallbackStatus
	var err, rulesErr error
	if asked {
		status, err = r.standFallback(sets)
		r.wordFallback(status)
	}
	if r.rules != nil {
		exit.unheld = status != nil && !status.chained
		rulesErr = r.mendRules(v, own, exit)
		r.wordRules(status, v, own, exit)
	}
	if status != nil {
		r.reportFallbackState(status)
	}
	if r.exitStatus != nil {
		// this pass's own, which no reader holds yet
		r.exitStatus.Fallback = status
	}
	if asked {
		_, report.SwitchError = requestedSwitch(status, err)
	}
	report.RuleError = appendFailure(report.RuleError, rulesErr)
	return errors.Join(err, rulesErr)
}

// guardedClear is for the running loop after it judges the switch
// unnecessary and completes any required confirmation. Only the loop
// takes or requeues next, so excluding acceptance keeps the slot empty.
func (r *Reconciler) guardedClear() (ExitSwitch, string) {
	r.ending.Lock()
	if r.ended {
		r.ending.Unlock()
		return ExitSwitchNotAttempted, ""
	}
	if r.next.Load() != nil {
		r.ending.Unlock()
		return ExitSwitchKeptForNewerTable, ""
	}
	if r.tableReserved {
		r.retryClear = true
		r.ending.Unlock()
		return ExitSwitchNotAttempted, ""
	}
	done := make(chan struct{})
	r.clearDone = done
	r.ending.Unlock()

	defer func() {
		r.ending.Lock()
		r.clearDone = nil
		close(done)
		r.ending.Unlock()
	}()
	return r.clearFallback()
}

func (r *Reconciler) clearFallback() (ExitSwitch, string) {
	r.reportFallbackState(nil)
	sw := r.sw
	if sw == nil {
		return ExitSwitchNotAttempted, ""
	}
	if r.fallbackClear && r.refusalsLeft == "" {
		return ExitSwitchDeleted, ""
	}
	// past its own delete a pass only looks, since a further one could take the switch of an instance that has just ended
	if !r.fallbackClear {
		form := sw.form()
		if err := sw.deleteFallback(); err != nil && !errors.Is(err, errNoNFTables) {
			r.forgetRefusals()
			opens := openByHand
			if form.keys != nil {
				// the fix for darwin's rejects begins with a start
				opens = opensHost
			}
			form.fix = opens + form.fix
			warnFallbackLeft(form, err)
			return ExitSwitchDeletionFailed, exitFailure(err)
		}
		r.fallbackClear, r.fallbackDropped, r.fallbackBytes = true, 0, 0
	}
	if left := r.tellRefusals(sw); left != "" {
		return ExitSwitchDeletionFailed, left
	}
	return ExitSwitchDeleted, ""
}

// tellRefusals is why the host's traffic may still be refused behind the delete of
// the switch, empty where it is not. It warns of the same reason once.
func (r *Reconciler) tellRefusals(sw switcher) string {
	ruled, ok := sw.(refusalFinder)
	if !ok {
		return ""
	}
	form, err := ruled.leftRefusals()
	left := exitFailure(err)
	if err != nil && left != r.refusalsLeft {
		warnFallbackLeft(form, err)
	}
	_, foreign := errors.AsType[foreignRefusal](err)
	r.refusalsLeft, r.refusalForeign = left, foreign
	return left
}

// forgetRefusals ends what tellRefusals found, where no look came behind it
func (r *Reconciler) forgetRefusals() { r.refusalsLeft, r.refusalForeign = "", false }

// refusalFinder is the optional half of a switcher beside whose switch policy
// rules refuse the host's traffic, as linux's do
type refusalFinder interface {
	// leftRefusals is an error where such a rule stands under another protocol
	// than this reconciler's, whose passes delete their own alone, where this
	// process leaves a switch alone, and where neither can be read
	leftRefusals() (fallbackForm, error)
}

// foreignRefusal is the error of leftRefusals where it found such a rule or
// switch, in place of one that kept it from looking. told says that a line of the
// log has named it already, and fix gives an operator the ways past a switch.
type foreignRefusal struct {
	text, fix string
	told      bool
}

func (e foreignRefusal) Error() string { return e.text }

// standFallback can precede route changes that would otherwise lose capture.
// Only wordFallback can judge holding or passing against the resulting routes.
func (r *Reconciler) standFallback(sets fallbackSets) (*FallbackStatus, error) {
	sw := r.sw
	if sw == nil {
		r.reportFallbackState(nil)
		return nil, nil
	}
	form := sw.form()
	r.fallbackClear = false
	r.forgetRefusals()
	var read fallbackRead
	var err error
	// every asked pass takes what the monitor reported, so a change during its read is left for the next
	rec := r.liveRecord()
	moved := rec == nil || rec.takeMoved()
	if !moved && rec.holds(sets) && routeOnly(r.trigger) {
		// a skipped read reports the drops the last read found
		read.dropped, read.bytes = r.fallbackDropped, r.fallbackBytes
	} else {
		// a read that fails on a switch no write touched keeps the drops the last read found, and a rewrite starts them from zero
		read, err = sw.readFallback(sets)
		r.fallbackDropsRead = r.fallbackDropsRead || err == nil && !form.uncounted
		switch {
		case err != nil:
			read.dropped, read.bytes = r.fallbackDropped, r.fallbackBytes
		case read.fault != "":
			if err = sw.writeFallback(sets, read.remake); err != nil {
				err = fmt.Errorf("%s, and the write failed: %w", read.fault, err)
			} else {
				read, err = sw.readFallback(sets)
			}
		}
	}
	r.fallbackDropped, r.fallbackBytes = read.dropped, read.bytes
	if err != nil {
		read.fault = exitFailure(err)
		err = fmt.Errorf("write the kill switch, %s: %w", form.where, err)
	}
	// the record of a watch the read opened takes the read
	if rec := r.liveRecord(); rec != nil {
		rec.record(sets, read.fault == "")
	}
	status := &FallbackStatus{
		State: FallbackHolding, Fault: read.fault, Dropped: read.dropped, DroppedBytes: read.bytes, DropsRead: r.fallbackDropsRead, Uncounted: form.uncounted,
		Captured: sets.captured, Public: sets.public, tun: sets.tun, passed: slices.Concat(sets.lan4, sets.lan6, sets.self4, sets.self6),
		chained: read.fault == "",
	}
	if !status.chained {
		status.State = FallbackNotHolding
	}
	return status, err
}

// routeOnly is whether trigger is a change in the mesh's routes or a
// notification of the route monitor, which the switch's own monitor reports
// apart. Every other trigger reads the switch.
func routeOnly(trigger string) bool { return trigger == "mesh" || trigger == "kernel" }

// liveRecord is the record of the platform's switch, nil where no monitor of
// it reads
func (r *Reconciler) liveRecord() *switchRecord {
	if watcher, ok := r.sw.(switchWatcher); ok {
		return watcher.liveRecord()
	}
	return nil
}

// switchWatcher is the optional half of a switcher whose switch a monitor
// watches for every other writer's change, as linux's nf_tables monitor does.
// A switcher without one has its switch read on every pass that asks for it.
type switchWatcher interface {
	liveRecord() *switchRecord
}

// fallbackStager is the optional half of a switcher written as routes, which
// writes the switch at each key the pass's listing found free, ahead of the
// pass's route writes (applyRoutes) or of a table's adoption (adopt), and
// names each key the listing and the writes since left without a reject of
// the switch's shape
type fallbackStager interface {
	stageFallback() error
	unrejected() []netip.Prefix
}

// switchRecord holds what the switch's monitor reported since the last read of
// the switch began and what that read found. moved is set by the monitor's
// goroutine at each change and each loss it reports, and clean, the sets of a
// read that found the switch holding them as written and nil after any other
// read, belongs to the reconcile loop.
type switchRecord struct {
	moved atomic.Bool
	clean *fallbackSets
	// state is the monitor's count of stops and returns at the loop's last look
	state uint64
}

// at is the record under a monitor whose count of stops and returns is state,
// moved where the count moved since the last look
func (rec *switchRecord) at(state uint64) *switchRecord {
	if state != rec.state {
		rec.state = state
		rec.moved.Store(true)
	}
	return rec
}

// takeMoved is whether the monitor reported a change or a loss since the last
// call, and clears it
func (rec *switchRecord) takeMoved() bool { return rec.moved.Swap(false) }

// holds is whether the last read found the switch holding sets as written
func (rec *switchRecord) holds(sets fallbackSets) bool {
	return rec.clean != nil && reflect.DeepEqual(*rec.clean, sets)
}

// record keeps a read of sets and whether it found the switch holding them as written
func (rec *switchRecord) record(sets fallbackSets, clean bool) {
	rec.clean = nil
	if clean {
		rec.clean = &sets
	}
}

// warnFallbackLeft is the one line for a delete of the switch that failed, and
// for a rule that refuses the host's traffic behind one that did not, but where
// the log has told of that rule
func warnFallbackLeft(form fallbackForm, err error) {
	if foreign, ok := errors.AsType[foreignRefusal](err); ok {
		if foreign.told {
			return
		}
		// its text ends in its fix, which the line gives apart
		err = errors.New(strings.TrimSuffix(foreign.text, ": "+foreign.fix))
	}
	slog.Warn("kernel could not delete a kill switch an earlier instance may have left, and one that is there can go on refusing the host's traffic until it is deleted",
		"where", form.where, "err", err, "fix", form.fix)
}

// switchKeeper is the optional half of a switcher whose switch a start that
// runs no pass can leave, as linux's chains are. The rejects of darwin, which
// are routes, only a pass writes.
type switchKeeper interface {
	// keepFallback is now, the sets a pass would write, but for each set of a
	// switch that stands, which keeps the members it holds. kept names the sets
	// of which now has other members. Where no chain of the switch stands it is
	// now as given.
	keepFallback(now fallbackSets) (sets fallbackSets, kept []string, err error)
}

// LeaveSwitch is for a start refused before Run, which runs no pass. Where the
// table asks for the kill switch it reads the switch back, writes the chains
// and sets whole where any part of them is missing or changed, and reads that
// back too. The sets of a switch that stands keep their members (keepFallback),
// so such a start refuses the host nothing the last pass let out and lets
// out nothing it refused, whatever addresses the links have by then. It writes
// no rule, since a 5450 without the rules a pass writes ahead of it refuses the
// LAN and the mesh's own packets, and no route or address. The error it answers
// names the switch that stands or says why the host may be open, and is nil
// where the table asks for none.
func (r *Reconciler) LeaveSwitch() error {
	keeper, ok := r.sw.(switchKeeper)
	if !ok || !r.refuses() {
		return nil
	}
	where := r.sw.form().where
	detail, kept, err := r.keepSwitch(keeper)
	fix := "remove the cause and start RANet3 again, which takes the switch over, or deletes it if that start asks for none." + r.opensByHand()
	if err != nil {
		slog.Warn("kernel could not leave its kill switch whole after a start refused before its first pass", "where", where, "err", err, "fix", fix)
		return fmt.Errorf("its kill switch may not stand, %s, so the host's traffic may leave by the host's own routes: %w", where, err)
	}
	attrs := []any{"where", where, "detail", detail}
	if len(kept) != 0 {
		attrs = append(attrs, "kept_sets", strings.Join(kept, ", "))
	}
	slog.Warn("kernel is leaving its kill switch after a start refused before its first pass", append(attrs, "fix", fix)...)
	return fmt.Errorf("its kill switch stands, %s", where)
}

// keepSwitch claims the switch and brings it to what LeaveSwitch leaves. detail
// tells what it found and wrote, and kept names the sets whose members a pass would
// change. It writes nothing where it could not claim or read the switch.
func (r *Reconciler) keepSwitch(keeper switchKeeper) (detail string, kept []string, err error) {
	if err := r.enterSwitch(true); err != nil {
		return "", nil, fmt.Errorf("this start wrote nothing of it, since it could not find who manages it: %w", err)
	}
	snapshot, network := r.src.Snapshot(), r.readNetwork()
	exit, _ := r.exitPass(nil, snapshot, network)
	exit.own = thrown(r.desired(snapshot, network))
	now, _ := r.fallbackFor(exit, r.ownPrefixes(snapshot))
	sets, kept, err := keeper.keepFallback(now)
	if err != nil {
		return "", nil, fmt.Errorf("this start wrote nothing of it, since it could not read it: %w", err)
	}
	read, err := r.sw.readFallback(sets)
	if err != nil {
		return "", nil, fmt.Errorf("this start wrote nothing of it, since it could not read it: %w", err)
	}
	if read.fault == "" {
		return "it read back whole, and this start changed none of it", kept, nil
	}
	status, err := r.standFallback(sets)
	if err == nil && !status.chained {
		err = fmt.Errorf("it does not read back as written: %s", status.Fault)
	}
	return read.fault + ", so this start wrote its chains and sets, which read back as written, and no rule of it", kept, err
}

// DeleteFallback deletes the switch an earlier instance left, on linux with its
// rules under proto and on darwin with its holds at the keys of overlay, for a
// start that runs no reconciler to delete them or comes up down. An error leaves
// one that may stand, or a rule that refuses the host's traffic without one, and
// the log tells of either once. A switch that owner may not take stays too, an
// error that owner has warned of.
func DeleteFallback(owner *SwitchOwner, proto uint8, overlay []schema.Prefix) error {
	form, err := deleteLeftFallback(owner, proto, overlay)
	if err != nil {
		warnFallbackLeft(form, err)
	}
	return err
}

// RetryFallback tries again what DeleteFallback failed at with left, for a node
// that runs no reconciler to do so, until a try succeeds or ctx ends. Behind a
// delete that went through a try lets the switch go and only looks. Each try's
// answer goes to tell. The waits are those of a failed pass under the default
// interval, since such a node configures none.
func RetryFallback(ctx context.Context, owner *SwitchOwner, proto uint8, overlay []schema.Prefix, left error, tell func(error)) {
	retryFallback(ctx, left, tell, func() (fallbackForm, error) { return deleteLeftFallback(owner, proto, overlay) })
}

func retryFallback(ctx context.Context, left error, tell func(error), try func() (fallbackForm, error)) {
	retry := NewRetryTimer()
	defer retry.Stop()
	for left != nil {
		retry.Failed(DefaultReconcileInterval)
		select {
		case <-ctx.Done():
			return
		case <-retry.C:
		}
		form, err := try()
		switch {
		case err == nil:
			slog.Info("kernel no longer holds a kill switch an earlier instance may have left", "where", form.where)
		case err.Error() != left.Error():
			warnFallbackLeft(form, err)
		}
		tell(err)
		left = err
	}
}

// FallbackResolvers is each DNS server systemd-resolved queries now through a
// link outside the mesh at an address outside the LAN, this node's own
// prefixes, loopback and link-local, nil where no pass asked for the switch. A
// status read asks resolved, never a pass, so a resolved slow to answer delays
// no withdrawal of 5405 and 5435.
// A read that fails is logged once, until one succeeds.
func (r *Reconciler) FallbackResolvers() []LinkResolver {
	stats := r.stats.Load()
	if stats == nil || stats.Exit == nil || stats.Exit.Fallback == nil || r.rt.Resolvers == nil {
		return nil
	}
	status := stats.Exit.Fallback
	all, err := r.rt.Resolvers()
	if err != nil {
		if !r.resolversFailed.Swap(true) {
			slog.Warn("kernel could not read the DNS servers systemd-resolved queries through each link", "err", err)
		}
		return nil
	}
	r.resolversFailed.Store(false)
	var out []LinkResolver
	for _, resolver := range all {
		address := resolver.Address.Unmap()
		if resolver.Link == status.tun || address.IsLoopback() || address.IsLinkLocalUnicast() ||
			slices.ContainsFunc(status.passed, func(prefix netip.Prefix) bool { return prefix.Contains(address) }) {
			continue
		}
		out = append(out, resolver)
	}
	return out
}

// errNoNFTables is a failed delete of the switch on a kernel without
// nf_tables, which holds no table and so no switch
var errNoNFTables = errors.New("the kernel has no nf_tables")

// reportFallbackState records the switch's state, nil where no pass asks for
// it, with a line each time it, the switch's fault or whether main's default
// can take what 5450 would refuse changes, and an event each time the state
// does. A note that changes under the same state is recorded alone.
func (r *Reconciler) reportFallbackState(status *FallbackStatus) {
	state, fault, open := FallbackState(""), "", false
	r.fallbackChained = false
	if status != nil {
		state, fault, r.fallbackChained = status.State, status.Fault, status.chained
		// while the chains hold only what they pass can leave, whatever the rules
		open = status.open && !status.chained
	}
	if state == r.fallbackState && (fault == r.fallbackFault && open == r.fallbackOpen || state != FallbackNotHolding) {
		r.fallbackFault, r.fallbackOpen = fault, open
		return
	}
	form := r.switchForm()
	switch state {
	case FallbackNotHolding:
		message, detail := "kernel's kill switch does not read back as written", form.unheld
		switch {
		case r.fallbackChained:
			message = "kernel's kill switch does not hold, though its chains read back as written"
			detail = "only what the chains pass can leave, which main's default takes where 5450 would refuse it"
		case slices.ContainsFunc(r.standing, isSourceRule):
			// mendRules leaves them on a trial whose table before asks for no switch
			detail = "the host's own lookups from the uplink's addresses reach main with its default, since a rule at 5405 or 5435 stands"
		case open:
			detail = "main's default can take what a rule at 5450 would refuse, since one is missing or the rules are not known"
		}
		slog.Warn(message, "where", form.where, "fault", fault, "detail", detail)
	case FallbackHolding:
		slog.Info("kernel's kill switch holds the host's traffic that no route of the mesh takes", "where", form.where, "note", fault)
	case FallbackPassing:
		slog.Info("kernel's kill switch passes the host's traffic that a route of the mesh takes into the tun", "where", form.where, "note", fault)
	case "":
		slog.Info("kernel's kill switch is no longer asked for", "where", form.where)
	}
	if state != r.fallbackState {
		r.rt.Events.Emit("kernel.fallback", "", slog.String("state", cmp.Or(string(state), "off")), slog.String("was", cmp.Or(string(r.fallbackState), "off")))
	}
	r.fallbackState, r.fallbackFault, r.fallbackOpen = state, fault, open
}

// startUnverified is why the first pass of a start leaves the kill switch
// fallback = "none" asks for unverified, nil where the mode asks for no switch
// or the pass read the switch's chains back as written. The reason of the
// switch's state names a rule missing beside them. A sourced start dials only
// past a first pass this answers nil for (FirstPassError).
func (r *Reconciler) startUnverified() error {
	switch {
	case !r.refuses() || r.fallbackChained:
		return nil
	case r.fallbackState == FallbackNotHolding:
		return fmt.Errorf("kernel: the first pass left the kill switch not reading back as written, so the sourced start does not dial: %s", r.fallbackFault)
	}
	return errors.New("kernel: the first pass did not read the kill switch back, so the sourced start does not dial")
}

// switchForm is the form of the platform's switch, the zero form on a
// platform with none
func (r *Reconciler) switchForm() fallbackForm {
	if r.sw != nil {
		return r.sw.form()
	}
	return fallbackForm{}
}

// switcher is the optional half of a platform that writes the kill switch,
// its chains in the table inet ranet3 on linux and the rejects on lo0 on darwin. A
// platform without one runs no fallback = "none", which its start refuses.
type switcher interface {
	// writeFallback writes the switch whole, on linux in one transaction with
	// its sets flushed and filled and its chains rewritten, each chain or set
	// that cannot change in place deleted first where remake, as the read
	// before it found, and where nf_tables refuses that transaction with
	// EEXIST, every set of the switch's the table holds, as
	// nftables.Hold.Rewrite says
	writeFallback(sets fallbackSets, remake bool) error
	// readFallback reads the switch back against what writeFallback writes for sets, the zero fallbackRead where the read fails
	readFallback(fallbackSets) (fallbackRead, error)
	// deleteFallback deletes the switch where this process may, and a nil error does not say that none stands.
	// An error leaves one that may stand, but for errNoNFTables.
	deleteFallback() error
	// holdsFallback is whether a listing finds the switch, whoever wrote it
	holdsFallback() (bool, error)
	form() fallbackForm
}

// switchManager is the optional half of a switcher whose switch one process of
// a network namespace manages at a time, as linux's chains are. A process that
// does not manage it writes and deletes nothing of it. A switcher without this
// half shares its switch with no other process.
type switchManager interface {
	// takeSwitch takes the switch for a reload, and refuses where it cannot. This process manages it from the first pass that asks.
	// asked says that the capability in force asks for the switch already, so the reload takes nothing and is accepted for its rest.
	takeSwitch(asked bool) error
	// claimSwitch takes the switch where asked, and otherwise one that stands and whose owner is gone, so it can be deleted.
	// It is whether this process manages the switch, and warns once of one it leaves alone. err is why it could not tell or take it, and
	// nil where asked beside a switch it leaves alone, which the write of the switch reports.
	claimSwitch(asked bool) (managed bool, err error)
	// managesSwitch is whether this process manages the switch now, which a delete that leaves it alone ends
	managesSwitch() bool
	// switchReserved is whether this process holds the switch for a reload alone, which no pass that asks for it has taken up
	switchReserved() bool
	// standingSwitchRules names the switch's rules that stand, whoever wrote them, and gives the commands that delete them, both empty
	// where none does
	standingSwitchRules() (rules, fix string, err error)
	// switchManagedElsewhere is whether another process holds the switch now, so the rules that stand are its own
	switchManagedElsewhere() bool
	// switchChains is whether chains of the switch stand, also where that does not read, and whether they read as an older version's or as
	// ones without a mark, which no start takes
	switchChains() (stand, older bool)
	// settleSwitch lets the switch go once nothing of it stands, and one taken for a reload that no pass took up at once, whole as
	// it stands
	settleSwitch() error
	// unwatchFallback ends the watch on the switch, which the next pass that asks for the switch opens again, as deleteFallback does
	unwatchFallback() error
}

// enterSwitch claims the switch ahead of a pass or a withdrawal's first listing
// of the rules, which holds the switch's rules only where this process manages
// it. asked says that what follows may write the switch. Past the end of its
// chains a process that still manages the switch claims it all the same, since a
// rule of it may stand yet, or an older version may have written chains since.
func (r *Reconciler) enterSwitch(asked bool) error {
	r.sourcesLeft, r.switchUnread = false, nil
	manager, ok := r.sw.(switchManager)
	if !ok {
		return nil
	}
	if !asked && r.fallbackClear && !manager.managesSwitch() {
		// whatever stands since the pass that let the switch go is not this process's
		r.switchElsewhere = true
		return nil
	}
	managed, err := manager.claimSwitch(asked)
	r.switchElsewhere, r.switchUnread = !managed && err == nil, err
	if err == nil {
		r.unreadPasses, r.unreadTold = 0, ""
	}
	if !managed {
		// the listing lacks these for that reason, not since another writer deleted them
		r.standing = slices.DeleteFunc(slices.Clone(r.standing), isSwitchRule)
	}
	if asked {
		// what stands is this process's from here, also where the pass fails ahead of the switch, so a later one that asks for none deletes it
		r.fallbackClear = r.fallbackClear && !managed
	}
	return err
}

// enterStop is enterSwitch for a withdrawal, whose one answer decides for the chains and for the rules at 5445 and 5450. unread is why
// the last of stopClaims claims failed too, past which nobody asks again and the switch stays (leaveUnread).
func (r *Reconciler) enterStop() (unread error) {
	for range stopClaims {
		if unread = r.enterSwitch(false); unread == nil {
			return nil
		}
	}
	return unread
}

// leaveUnread answers for a withdrawal that could not read who manages the switch, for the reason unread, and for one that would take rules
// from ahead of a switch's it leaves, since no process is known to manage them. It answers nothing for any other. The switch stays as it
// stands, and err names it and the ways to take it away. whole says that the withdrawal leaves everything else as well, as SIGKILL
// does, since a listing shows a rule of the switch or fails: without 5405 and 5410 ahead of it 5450 would refuse the LAN and the answers of
// the services inbound lists, which the chains pass, and without 5110 and the holds those two would send the overlay out by main ahead of
// the down set. A process that holds the switch writes its own 5405 and 5410. takes is whether the withdrawal would take such a rule, asked
// only where no process is known to manage the switch.
func (r *Reconciler) leaveUnread(unread error, takes func() bool) (whole bool, err error) {
	manager, ok := r.sw.(switchManager)
	if !ok || unread == nil && (!r.switchElsewhere || manager.switchManagedElsewhere() || !takes()) {
		return false, nil
	}
	form := r.sw.form()
	left := fmt.Errorf("no process is known to manage any kill switch there, %s", form.where)
	if unread != nil {
		left = fmt.Errorf("find who manages the kill switch, %s: %w", form.where, unread)
	}
	rules, fix, err := manager.standingSwitchRules()
	switch {
	case unread == nil && err == nil && rules == "":
		return false, nil
	case err != nil:
		return true, fmt.Errorf("%w: the stop leaves any chains of it and every rule and route as they stand, since its rules did not list either (%w): %s",
			left, err, r.waysOut(manager, unlistedRules(r.table.Proto), unread != nil))
	case rules != "":
		return true, fmt.Errorf("%w: the stop leaves any chains of it, its rules %s and every other rule and route as they stand: %s", left, rules, r.waysOut(manager, fix, unread != nil))
	}
	return false, fmt.Errorf("%w: the stop leaves any chains of it as they stand, and no rule of it stands: %s", left, r.waysOut(manager, "", unread != nil))
}

// takesRules is whether a withdrawal by the listing held deletes a rule from ahead of the switch's, of either family. The down rules stand
// behind 5450, and a withdrawal that took the others leaves only them.
func takesRules(held []Rule) bool {
	return slices.ContainsFunc(held, func(rule Rule) bool { return !isDownRule(rule) })
}

// unlistedRules is how an operator takes away the switch's rules of protocol proto that did not list, each known by its whole line, since
// another program's rule can stand at its priority, also ahead of it, where a delete takes that one (ruleAhead)
func unlistedRules(proto uint8) string { return rulesUnder(fmt.Sprint(proto)) }

func rulesUnder(proto string) string {
	return fmt.Sprintf("read ip rule and ip -6 rule whole first, since a delete takes the first rule it matches, and stop where another rule of the same "+
		"priority and protocol stands ahead of one of these: delete each at 5450 that reads from all iif LINK unreachable proto %[1]s, and then each "+
		"at 5445 that reads from all to PREFIX lookup main proto %[1]s, and no other rule", proto)
}

// nameSwitchRules warns of the switch's rules a withdrawal for cause left, with the ways out (waysOut). Rules that do not list it says how to
// find. Rules another process manages are that process's, so it names none of them. The retries of a stop over the control socket do not
// warn again.
func (r *Reconciler) nameSwitchRules(cause error) {
	manager, ok := r.sw.(switchManager)
	if !ok || cause == errStopped && r.rulesNamed || manager.switchManagedElsewhere() {
		return
	}
	rules, fix, err := manager.standingSwitchRules()
	if err == nil && rules == "" {
		return
	}
	r.rulesNamed = true
	if err != nil {
		slog.Warn("kernel could not list the rules of a kill switch that its stop may leave", "err", err, "fix", r.waysOut(manager, unlistedRules(r.table.Proto), false))
		return
	}
	slog.Warn("kernel is leaving the rules of a kill switch, and a 5450 refuses the host's traffic also once the chains are gone", "rules", rules, "fix", r.waysOut(manager, fix, false))
}

// tableUnheld names the lookups linux's main table answers while the chains do
// not hold and each 5450 stands: 5410 looks main up without its default, 5445
// with it
const tableUnheld = "the host's own lookups from the uplink's addresses reach main only for its routes longer than /0, and by its default only for the destinations of a rule at 5445"

// openByHand stands ahead of the commands that open the host
const openByHand = "to open the host by hand, once no other instance runs, "

// listRules stands in place of the commands for the switch's rules where no
// family has one
const listRules = "ip rule and ip -6 rule list them and the other rules ahead of them, which a delete would take in their place"

// opensWith is fix, the way to take the switch's rules away, behind the words
// that it opens the host, which listRules alone does not
func opensWith(fix string) string {
	if fix == listRules {
		return fix
	}
	return openByHand + fix
}

// opensHost stands ahead of the ways to delete darwin's rejects, the first of which is a start
const opensHost = "to open the host, "

// waysOut gives an operator the ways past a switch that a stop leaves, each named by what it is for. rules deletes its rules, empty where
// none stands, and unread says that nobody could tell who manages it. The way that keeps the host closed comes first wherever the next
// start can take what stands: a start takes marked chains with their rules, to go on with them or, where it asks for no switch, to delete
// them, and rules alone only where it asks for the switch. On a node that is down such a start deletes the rules rather than go on with them,
// and the node is to leave the host open. A disable ends with the process, so a start behind it (dropHold) runs passes, but the node can be
// down as well.
func (r *Reconciler) waysOut(manager switchManager, rules string, unread bool) string {
	chains := r.sw.form().fix
	stand, older := manager.switchChains()
	asks := r.table.writesFallback()
	switch {
	case !stand && rules != "" && asks && r.enabled.Load():
		return "start RANet3 again, which takes these rules over, or " + opensWith(rules)
	case !stand && rules != "" && asks && r.dropHold.Load():
		return "start RANet3 again, which takes these rules over unless the node is down, or " + opensWith(rules)
	case !stand && rules != "":
		return opensWith(rules)
	case older && !unread:
		return "once no other instance runs, " + pastUnmarked(rules, chains)
	}
	return "start RANet3 again, which takes the switch over, deletes it where its file asks for none or the node is down, or says why it leaves it, or " +
		openByHand + rulesThenChains(rules, chains)
}

// pastUnmarked gives an operator the two ways past chains no start takes, an older version's. The one that keeps the host closed deletes the
// chains alone, since a 5450 for lo beside them goes on refusing the host's traffic of its family until the next start takes it over. Where
// one is missing it has a gap, which it names ahead of the commands that open it.
func pastUnmarked(rules, chains string) string {
	return "where the kill switch is asked for, delete its chains alone and start RANet3 again, which takes the rules over. Until that start has written the switch, " +
		"a rule at 5450 refuses only what reaches it in its own family, the host's own traffic where it names lo, and the rest leaves by the host's routes: " + chains +
		". To open the host instead, " + rulesThenChains(rules, chains)
}

// mayLeaveSwitchRules is whether a rule of the switch this process manages, or
// could not tell whether it does (switchUnread), stands, or may since none could
// be listed, with the way to delete it. A kernel without policy rules refuses the
// listing with EOPNOTSUPP and holds none.
func (r *Reconciler) mayLeaveSwitchRules() (fix string, left bool) {
	manager, ok := r.sw.(switchManager)
	if !ok || !manager.managesSwitch() && r.switchUnread == nil {
		return "", false
	}
	rules, fix, err := manager.standingSwitchRules()
	if err != nil {
		return unlistedRules(r.table.Proto), !errors.Is(err, syscall.EOPNOTSUPP)
	}
	return fix, rules != ""
}

// tellUnread is why a pass that leaves the switch could not claim it (switchUnread). From the second such pass in a row on, since the next
// pass mends a claim that failed once, it warns of the same reason once, until a claim comes good, with the commands for the rules by fix
// ahead of those for the chains. A later start takes marked chains without a rule and leaves rules without a chain, so whoever runs the
// first commands alone still has the next start open the host.
func (r *Reconciler) tellUnread(fix string) string {
	form, cause := r.switchForm(), exitFailure(r.switchUnread)
	if r.unreadPasses++; r.unreadPasses > 1 && cause != r.unreadTold {
		r.unreadTold = cause
		warnFallbackLeft(fallbackForm{where: form.where, fix: openByHand + rulesThenChains(fix, form.fix)}, r.switchUnread)
	}
	return fmt.Sprintf("find who manages the kill switch, %s: %s", form.where, cause)
}

// rulesThenChains tells an operator to run the commands rules and then the commands chains, which opens the host, and the second alone where
// rules is empty, since none stands. A start that asks for no switch takes marked chains without a rule and leaves rules without a chain, so
// the other order can end in a host that stays refused, and so can chains that go beside a rule no command deletes.
func rulesThenChains(rules, chains string) string {
	if rules == "" {
		return "delete its chains alone, since no rule of it stands: " + chains
	}
	return "delete its rules and only then its chains, since once the chains are gone a start that asks for no switch leaves the rules, and a 5450 for lo among them goes on refusing the host's traffic: " +
		rules + thenChains + chains
}

// opensByHand ends the ways past a refused start's switch with the one that opens the host, empty where nothing of the switch stands. It gives
// the commands for the rules, where one stands or none could be listed, ahead of those for the chains, where those stand or do not read.
func (r *Reconciler) opensByHand() string {
	const opens = " To open the host by hand instead, with RANet3 stopped"
	chains := r.sw.form().fix
	manager, ruled := r.sw.(switchManager)
	if !ruled {
		return opens + ": " + chains
	}
	stand, _ := manager.switchChains()
	rules, left := r.mayLeaveSwitchRules()
	switch {
	case !stand && !left:
		return ""
	case !stand:
		return " Rules of it may stand without its chains: " + opensWith(rules)
	case !left:
		rules = ""
	}
	return opens + ", " + rulesThenChains(rules, chains)
}

// thenChains stands between the commands for the rules and those for the chains
const thenChains = ", and then, once no rule of it stands, "

// letSwitchGo lets the switch go behind a pass or a withdrawal under a
// capability that asks for none, unless one waits that does, for which SetTable
// has taken it. A pass whose reload is still to be judged comes too early, since
// a refusal puts back the capability before.
func (r *Reconciler) letSwitchGo() {
	manager, ok := r.sw.(switchManager)
	if !ok || r.table.writesFallback() {
		return
	}
	r.ending.Lock()
	defer r.ending.Unlock()
	// a writer's final table may have taken the switch already (PrepareFinalTable), and the release wakes a pass that looks again
	if r.tableReserved {
		r.retryClear = true
		return
	}
	if next := r.next.Load(); next != nil && (next.table.writesFallback() || next.first != nil && next.first.table.writesFallback()) {
		return
	}
	if err := manager.settleSwitch(); err != nil {
		slog.Warn("kernel could not let its kill switch go, and tries again behind the next pass", "where", r.sw.form().where, "err", err)
	}
}

// fallbackForm is how a platform's switch reads in a log line and a status
type fallbackForm struct {
	// where names the switch, and fix says how an operator deletes one left
	// behind
	where, fix string
	// unheld says what the host's traffic meets while the switch does not
	// read back as written
	unheld string
	// keys is where a switch of reject routes, keyed as the tun's routes are,
	// holds one, as darwin's does, and nil for chains whose lines pass the
	// LAN and this node's own prefixes as fallbackSets derives them, as
	// linux's
	keys []netip.Prefix
	// uncounted says the switch counts nothing it refuses
	uncounted bool
}

// fallbackRead is the switch as a read finds it
type fallbackRead struct {
	// fault names the first way the switch differs from what was written, its
	// chains or a reject missing among them, empty where none does
	fault string
	// dropped and bytes sum the last lines of the three chains
	dropped, bytes uint64
	// remake is a chain or set a rewrite cannot mend in place, which goes first
	remake bool
}
