// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package kernel

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/netstack"
)

const (
	// otherRouteStands is how long another program's route holds a key against
	// a reload, past the attempt at which the backoff reaches the sweep
	otherRouteStands = 5 * time.Minute
	// passTakes sets a timer that a pass arms for one sweep behind the tick of
	// the next, as on a host. In no time the two tie and either one goes first.
	passTakes = time.Millisecond
)

// rejectingKernel is the covering fake with darwin's switch and overlay holds:
// a reject at each key of the sets handed it and a hold at each overlay
// prefix, both in the key space of the unscoped routes, so two unscoped routes
// at one key refuse each other's add as darwin's kernel does. ops is each
// route add and refusal, each write and delete of the switch and each reject
// a write adds, in order.
type rejectingKernel struct {
	*coveringKernel
	smu sync.Mutex
	// rejects is each key the fake holds a reject at, others each key
	// another program's route holds, described, and loopbacks each key a
	// loopback route of another shape holds
	rejects   map[netip.Prefix]bool
	others    map[netip.Prefix]string
	loopbacks map[netip.Prefix]bool
	// failReject is the error the write of the reject at a key answers with,
	// writing nothing, and rejected, where set, is told of each such write
	failReject map[netip.Prefix]error
	rejected   func(netip.Prefix)
	// rows is the switch as the pass's listing read it, which writes update,
	// nil before one
	rows rejectRows
	ops  []string
}

// fakeRejectsForm is darwin's switch as the fake's lines read it
var fakeRejectsForm = fallbackForm{where: "rejects on lo0", fix: "route -n delete", unheld: "the host's unbound traffic leaves by its own routes", keys: rejectKeys, uncounted: true}

func (k *rejectingKernel) form() fallbackForm { return fakeRejectsForm }

func (k *rejectingKernel) note(op string) {
	k.smu.Lock()
	defer k.smu.Unlock()
	k.ops = append(k.ops, op)
}

// unscopedAt is an unscoped route the fake holds in r's key, described,
// which at a full length is a hold's for a hold and the tun's for a route of
// the tun's, darwin writing the latter as a host route
func (k *rejectingKernel) unscopedAt(r Route) (string, bool) {
	k.fakeKernel.mu.Lock()
	defer k.fakeKernel.mu.Unlock()
	for held := range k.fakeKernel.routes {
		if held.Destination == r.Destination && !held.Scoped && (!r.Destination.IsSingleIP() || k.heldApart(held) == k.heldApart(r)) {
			return held.Destination.String() + " on ranet0", true
		}
	}
	return "", false
}

func (k *rejectingKernel) Routes() ([]Route, error) {
	routes, err := k.coveringKernel.Routes()
	k.smu.Lock()
	defer k.smu.Unlock()
	k.rows = nil
	if err != nil {
		return nil, err
	}
	k.rows = make(rejectRows)
	for _, key := range rejectKeys {
		switch {
		case k.rejects[key]:
			k.rows.record(key, rowShaped, nil)
		case k.others[key] != "":
			k.rows.record(key, rowOther, func() string { return k.others[key] })
		case k.loopbacks[key]:
			k.rows.record(key, rowLoopback, func() string { return key.String() + " on lo0" })
		}
	}
	for _, r := range routes {
		if !r.Scoped && slices.Contains(rejectKeys, r.Destination) {
			k.rows.record(r.Destination, rowTun, func() string { return r.Destination.String() + " on ranet0" })
		}
	}
	return routes, nil
}

// heldApart is a hold at an overlay prefix, which darwin writes on lo0
func (k *rejectingKernel) heldApart(r Route) bool {
	return r.Unreachable && !r.Scoped && !r.Source.IsValid() && slices.Contains(overlayKeys(k.overlay), r.Destination)
}

func (k *rejectingKernel) scopes(r Route) bool {
	return !k.heldApart(r) && k.coveringKernel.scopes(r)
}

func (k *rejectingKernel) AddRoute(r Route) error {
	scoped := k.scopes(r)
	_, held := k.unscopedAt(r)
	k.smu.Lock()
	taken := !scoped && (held || k.rejects[r.Destination] || k.others[r.Destination] != "" || k.loopbacks[r.Destination])
	k.smu.Unlock()
	if taken {
		k.note("refused " + r.Destination.String())
		return errRouteSkipped
	}
	k.note("add " + r.Destination.String())
	if k.heldApart(r) {
		return k.fakeKernel.AddRoute(r)
	}
	return k.coveringKernel.AddRoute(r)
}

func (k *rejectingKernel) writeFallback(fallbackSets, bool) error {
	k.note("write")
	rows, err := k.listing()
	if err != nil {
		return err
	}
	return rows.write(fakeRejectsForm.keys, k.addReject, k.otherAt)
}

func (k *rejectingKernel) stageFallback() error {
	k.note("stage")
	rows, err := k.listing()
	if err != nil {
		return err
	}
	return rows.write(rows.free(fakeRejectsForm.keys), k.addReject, k.otherAt)
}

// listing is the switch as the pass's listing read it
func (k *rejectingKernel) listing() (rejectRows, error) {
	k.smu.Lock()
	defer k.smu.Unlock()
	if k.rows == nil {
		return nil, errors.New("no listing of this pass")
	}
	return k.rows, nil
}

// addReject adds the reject at key, which an unscoped route there refuses,
// and tells rejected of the write
func (k *rejectingKernel) addReject(key netip.Prefix) error {
	k.note("reject " + key.String())
	err := k.reject(key)
	if k.rejected != nil {
		k.rejected(key)
	}
	return err
}

func (k *rejectingKernel) reject(key netip.Prefix) error {
	if _, ok := k.unscopedAt(Route{Destination: key}); ok {
		return errKeyTaken
	}
	k.smu.Lock()
	defer k.smu.Unlock()
	if err := k.failReject[key]; err != nil {
		return err
	}
	if k.others[key] != "" || k.loopbacks[key] {
		return errKeyTaken
	}
	k.rejects[key] = true
	return nil
}

// unrejected is each key at which the pass's listing and the writes since
// found no reject of the switch's shape, each key before a listing
func (k *rejectingKernel) unrejected() []netip.Prefix {
	rows, err := k.listing()
	if err != nil {
		return fakeRejectsForm.keys
	}
	return rows.unshaped(fakeRejectsForm.keys)
}

// otherAt names another program's route at key, empty for none
func (k *rejectingKernel) otherAt(key netip.Prefix) string {
	k.smu.Lock()
	defer k.smu.Unlock()
	return k.others[key]
}

func (k *rejectingKernel) readFallback(fallbackSets) (fallbackRead, error) {
	k.smu.Lock()
	defer k.smu.Unlock()
	if k.rows == nil {
		return fallbackRead{}, errors.New("no listing of this pass")
	}
	return fallbackRead{fault: k.rows.fault(fakeRejectsForm.keys)}, nil
}

func (k *rejectingKernel) deleteFallback() error {
	k.note("delete")
	k.smu.Lock()
	defer k.smu.Unlock()
	clear(k.rejects)
	k.rows = nil
	return nil
}

func (k *rejectingKernel) holdsFallback() (bool, error) {
	k.smu.Lock()
	defer k.smu.Unlock()
	return len(k.rejects) > 0, nil
}

// held is the keys the fake holds a reject at, in rejectKeys' order, and the ops so far
func (k *rejectingKernel) held() ([]netip.Prefix, []string) {
	k.smu.Lock()
	defer k.smu.Unlock()
	var out []netip.Prefix
	for _, key := range rejectKeys {
		if k.rejects[key] {
			out = append(out, key)
		}
	}
	return out, slices.Clone(k.ops)
}

// rejectingHarness is a reconciler on rejectingKernel with no policy rules, as
// darwin's, under mode over coverOverlay, a session live and the tun holding
// addresses
func rejectingHarness(t *testing.T, mode *ExitMode, addresses ...netip.Prefix) (*Reconciler, *netstack.RouteTable, *rejectingKernel) {
	t.Helper()
	reconciler, table, covering := coveredHarness(t, Table{}.WithMode(mode), Runtime{Sessions: func() int { return 1 }}, addresses...)
	reconciler.now = func() time.Time { return start }
	k := &rejectingKernel{coveringKernel: covering, rejects: map[netip.Prefix]bool{}, others: map[netip.Prefix]string{}, loopbacks: map[netip.Prefix]bool{}}
	reconciler.use(k)
	reconciler.rules = nil
	return reconciler, table, k
}

// switchReads is the switch's state and fault as the last pass of reconciler reported them
func switchReads(reconciler *Reconciler) string {
	exit := reconciler.Stats().Exit
	if exit == nil || exit.Fallback == nil {
		return "off"
	}
	if exit.Fallback.Fault != "" {
		return fmt.Sprintf("%s: %s", exit.Fallback.State, exit.Fallback.Fault)
	}
	return string(exit.Fallback.State)
}

// On a covering platform with no policy rules a pass under fallback = "none"
// writes a reject at each key of both families' covers, though the tun holds
// an address of IPv4 alone, and reads them back as holding, reporting no drops
// since the rejects count none, and kernel.fallback says so. A public
// connected network is named neither captured nor public, since the rejects
// pass it by length whatever lan lists.
func TestSwitchWithoutRulesWritesTheRejectsOfBothFamilies(t *testing.T) {
	reconciler, _, k := rejectingHarness(t, &ExitMode{Fallback: FallbackNone}, prefix("192.0.2.1/24"))
	bus := events.New()
	reconciler.rt.Events = bus
	network := NetworkState{
		IPv4: NetworkFamily{Links: []Link{{Name: "en0", Prefixes: []netip.Prefix{prefix("198.51.100.0/24")}}}},
		IPv6: NetworkFamily{Links: []Link{{Name: "en0", Prefixes: []netip.Prefix{prefix("2001:db8:a::/64")}}}},
	}
	reconciler.rt.Network = func() NetworkState { return network }
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	if got := bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "kernel.fallback" }, 0); len(got) != 1 || got[0].Attrs["state"] != string(FallbackHolding) {
		t.Errorf("the pass emitted kernel.fallback %+v, want one, holding", got)
	}
	if held, _ := k.held(); !slices.Equal(held, rejectKeys) {
		t.Errorf("the pass holds rejects at %v, want at %v", held, rejectKeys)
	}
	if got := switchReads(reconciler); got != string(FallbackHolding) {
		t.Errorf("the switch reads %s, want holding", got)
	}
	fallback := reconciler.Stats().Exit.Fallback
	if fallback.DropsRead || !fallback.Uncounted {
		t.Errorf("the switch reports drops read %v and uncounted %v, want unread and uncounted", fallback.DropsRead, fallback.Uncounted)
	}
	if len(fallback.Captured) != 0 || len(fallback.Public) != 0 {
		t.Errorf("beside a public connected network the switch names %v captured and %v public, want none", fallback.Captured, fallback.Public)
	}
}

// The fix for rejects begins with a start on darwin, so their warning says that it opens the host and not that all of it goes by hand
func TestPassThatCannotDeleteTheRejectsCallsNoStartByHand(t *testing.T) {
	r, k := fallbackHarness(t, &ExitMode{Fallback: FallbackUplink})
	k.switchForm, k.failFallback = fakeRejectsForm, syscall.EBUSY
	line := saidOf(t, warnsOfLeft, func() { _ = passOf(r) })
	if want := `fix="to open the host, ` + fakeRejectsForm.fix + `"`; !strings.Contains(line, want) {
		t.Errorf("the pass said\n%s\nwant %s", line, want)
	}
}

// opsFrom is ops past the first n
func opsFrom(ops []string, n int) []string { return ops[min(n, len(ops)):] }

// A pass asking for the switch writes it before its routes, at the keys no
// route holds, and a pass that no longer asks for it deletes it before them,
// so the members of a default announced with the reload find their keys free
// and go in whole
func TestSwitchIsWrittenBeforeTheRoutesAndDeletedBeforeThem(t *testing.T) {
	reconciler, table, k := rejectingHarness(t, &ExitMode{Fallback: FallbackNone}, coverAddresses...)
	table.Set(netip.Prefix{}, prefix("198.51.100.0/24"), nil)
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	_, ops := k.held()
	if add, rejected := slices.Index(ops, "add 198.51.100.0/24"), lastOp(ops, "reject "); add < 0 || rejected < 0 || add < rejected {
		t.Errorf("the pass asking for the switch ran %v, want each reject written before the route is added", ops)
	}
	if err := reconciler.setTable(reconciler.table.WithMode(&ExitMode{Fallback: FallbackUplink}), coverOverlay, nil); err != nil {
		t.Fatal(err)
	}
	reconciler.adopt()
	table.Set(netip.Prefix{}, prefix("0.0.0.0/0"), nil)
	before := len(ops)
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	held, ops := k.held()
	turned := opsFrom(ops, before)
	if len(held) != 0 || len(turned) == 0 || turned[0] != "delete" {
		t.Errorf("the pass turning the switch off ran %v and left rejects at %v, want the switch deleted first", turned, held)
	}
	if v4, _ := coverMembers(k.fakeKernel); v4 != len(zeroFreeCover[true]) {
		t.Errorf("the pass turning the switch off installed %d IPv4 members, want %d: %v", v4, len(zeroFreeCover[true]), turned)
	}
}

// firstOp and lastOp are the index of the first and of the last of ops that
// opens with prefix, -1 where none does
func firstOp(ops []string, prefix string) int {
	return slices.IndexFunc(ops, func(op string) bool { return strings.HasPrefix(op, prefix) })
}

func lastOp(ops []string, prefix string) int {
	for i := len(ops) - 1; i >= 0; i-- {
		if strings.HasPrefix(ops[i], prefix) {
			return i
		}
	}
	return -1
}

// steppedRejects is rejectingKernel noting each route delete as well, and
// reading, around each route write and after each write of the switch and of
// each reject, while strict says the table in force asks for the switch,
// where an unbound send to each of probes ends beside the host's routes in
// hosts: at a route of ours or a reject, or at a route of the host's or
// nothing, which leaves it to the host's routes. bare is each step that left
// a probe to them.
type steppedRejects struct {
	*rejectingKernel
	probes []netip.Addr
	hosts  []hostRoute
	strict func() bool
	bare   []string
}

// stepping is k as steppedRejects, told of each reject k writes
func stepping(k *rejectingKernel, probes []netip.Addr, hosts []hostRoute, strict func() bool) *steppedRejects {
	stepped := &steppedRejects{rejectingKernel: k, probes: probes, hosts: hosts, strict: strict}
	k.rejected = func(key netip.Prefix) { stepped.step("after the write of the reject at " + key.String()) }
	return stepped
}

// strictInForce is whether the table reconciler reports in force asks for
// the switch
func strictInForce(reconciler *Reconciler) func() bool {
	return func() bool {
		mode := reconciler.Table().Mode()
		return mode != nil && mode.Refuses()
	}
}

func (k *steppedRejects) AddRoute(r Route) error {
	k.step("before the add of " + r.Destination.String())
	err := k.rejectingKernel.AddRoute(r)
	k.step("after the add of " + r.Destination.String())
	return err
}

func (k *steppedRejects) DelRoute(r Route) error {
	k.step("before the delete of " + r.Destination.String())
	k.note("del " + r.Destination.String())
	err := k.rejectingKernel.DelRoute(r)
	k.step("after the delete of " + r.Destination.String())
	return err
}

func (k *steppedRejects) stageFallback() error {
	err := k.rejectingKernel.stageFallback()
	k.step("after the switch was staged")
	return err
}

func (k *steppedRejects) writeFallback(sets fallbackSets, remake bool) error {
	err := k.rejectingKernel.writeFallback(sets, remake)
	k.step("after the switch was written")
	return err
}

// step records when with the first probe it leaves to the host's routes,
// while the table in force asks for the switch
func (k *steppedRejects) step(when string) {
	if !k.strict() {
		return
	}
	routes := k.snapshot()
	rejects, _ := k.held()
	for _, probe := range k.probes {
		if end := unboundAt(routes, rejects, k.hosts, probe); end.ours == nil && !end.reject.IsValid() {
			k.bare = append(k.bare, when+" left "+probe.String()+" at "+end.String())
			return
		}
	}
}

// keyProbes is the first and last address of each half of each key of the
// switch's, but those inside coverOverlay
func keyProbes() []netip.Addr {
	var out []netip.Addr
	for _, key := range rejectKeys {
		for _, half := range halves(key) {
			for _, address := range []netip.Addr{half.Addr(), lastAddress(half)} {
				if !slices.ContainsFunc(overlayKeys(coverOverlay), func(p netip.Prefix) bool { return p.Contains(address) }) {
					out = append(out, address)
				}
			}
		}
	}
	return out
}

// steppedHarness is rejectingHarness under mode after a pass over both zero
// routes, its reconciler then on steppedRejects probing keyProbes while the
// table in force asks for the switch
func steppedHarness(t *testing.T, mode *ExitMode) (*Reconciler, *netstack.RouteTable, *steppedRejects) {
	t.Helper()
	reconciler, table, k := rejectingHarness(t, mode, coverAddresses...)
	table.Set(netip.Prefix{}, prefix("0.0.0.0/0"), nil)
	table.Set(netip.Prefix{}, prefix("::/0"), nil)
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	stepped := stepping(k, keyProbes(), nil, strictInForce(reconciler))
	reconciler.use(stepped)
	reconciler.rules = nil
	return reconciler, table, stepped
}

// openKey is the first IPv4 key of the switch's outside coverOverlay
func openKey(t *testing.T) netip.Prefix {
	t.Helper()
	for _, key := range zeroFreeCover[true] {
		if !slices.ContainsFunc(overlayKeys(coverOverlay), key.Overlaps) {
			return key
		}
	}
	t.Fatal("each IPv4 key of the switch's meets coverOverlay")
	return netip.Prefix{}
}

func keysBut(key netip.Prefix) []netip.Prefix {
	return slices.DeleteFunc(slices.Clone(rejectKeys), func(k netip.Prefix) bool { return k == key })
}

// toNone reloads reconciler into fallback = "none" and runs the pass that
// takes the reload, returning the ops of that pass and its error
func toNone(t *testing.T, reconciler *Reconciler, k *steppedRejects) ([]string, error) {
	t.Helper()
	_, before := k.held()
	if err := reconciler.setTable(reconciler.table.WithMode(&ExitMode{Fallback: FallbackNone}), coverOverlay, nil); err != nil {
		t.Fatal(err)
	}
	reconciler.adopt()
	_, err := reconciler.reconcileTurn()
	_, ops := k.held()
	return opsFrom(ops, len(before)), err
}

// A reload from mode off into fallback = "none" with a session live writes a
// reject at each key ahead of its first route write, so no step of the pass
// leaves an address under a key to the host's routes, and the pass ends
// passing with each member's halves in
func TestSwitchStandsBeforeTheRoutesOfAReloadFromModeOff(t *testing.T) {
	reconciler, _, k := steppedHarness(t, nil)
	if held, _ := k.held(); len(held) != 0 {
		t.Fatalf("mode off holds rejects at %v, want none", held)
	}
	turned, err := toNone(t, reconciler, k)
	if err != nil {
		t.Fatal(err)
	}
	if len(k.bare) > 0 {
		t.Errorf("the reload's pass left an address to the host's routes at %d steps, the first %s\nops %v", len(k.bare), k.bare[0], turned)
	}
	rejected := lastOp(turned, "reject ")
	for _, write := range []string{"add ", "del "} {
		if at := firstOp(turned, write); at < 0 || at < rejected {
			t.Errorf("the reload's pass ran %v, want each reject written ahead of its first route write", turned)
		}
	}
	if held, _ := k.held(); !slices.Equal(held, rejectKeys) || switchReads(reconciler) != string(FallbackPassing) {
		t.Errorf("the reload's pass holds rejects at %v and reads %s, want one at each key and passing", held, switchReads(reconciler))
	}
	routes := k.snapshot()
	for _, key := range rejectKeys {
		for _, half := range halves(key) {
			if !slices.ContainsFunc(routes, func(r Route) bool { return r.Destination == half && r.Cover && !r.Scoped }) {
				t.Errorf("the reload's pass left the half %s of the member %s out: %v", half, key, routes)
			}
		}
	}
}

// A reload from fallback = "uplink" into "none" with a session live puts each
// member's halves in before the member leaves and the reject at its key after
// it, so no step of the pass leaves an address under a key to the host's
// routes, and no add meets a member or a reject
func TestSwitchReloadFromUplinkDeletesEachMemberAfterItsHalves(t *testing.T) {
	reconciler, _, k := steppedHarness(t, &ExitMode{Fallback: FallbackUplink})
	if v4, v6 := coverMembers(k.fakeKernel); v4 != len(zeroFreeCover[true]) || v6 != len(zeroFreeCover[false]) {
		t.Fatalf("under uplink the kernel holds %d and %d members, want each whole", v4, v6)
	}
	turned, err := toNone(t, reconciler, k)
	if err != nil {
		t.Fatal(err)
	}
	if len(k.bare) > 0 {
		t.Errorf("the reload's pass left an address to the host's routes at %d steps, the first %s\nops %v", len(k.bare), k.bare[0], turned)
	}
	var misordered []netip.Prefix
	for _, key := range rejectKeys {
		deleted, rejected := slices.Index(turned, "del "+key.String()), slices.Index(turned, "reject "+key.String())
		ordered := deleted >= 0 && rejected > deleted
		for _, half := range halves(key) {
			added := slices.Index(turned, "add "+half.String())
			ordered = ordered && added >= 0 && added < deleted
		}
		if !ordered {
			misordered = append(misordered, key)
		}
	}
	if len(misordered) > 0 {
		t.Errorf("the reload's pass ran %v, want each member's halves added before it is deleted and the reject at its key written after it, which the members %v miss", turned, misordered)
	}
	if refused := firstOp(turned, "refused "); refused >= 0 {
		t.Errorf("an add of the reload's pass was refused: %v", turned)
	}
	if held, _ := k.held(); !slices.Equal(held, rejectKeys) || switchReads(reconciler) != string(FallbackPassing) {
		t.Errorf("the reload's pass holds rejects at %v and reads %s, want one at each key and passing", held, switchReads(reconciler))
	}
}

// Where a half of an IPv4 member fails to go in during a reload from
// fallback = "uplink" into "none", the IPv4 members stay whole out of the tun
// and the switch reads not holding at their keys, no step of the pass leaving
// an address under a key to the host's routes, and the next pass, the add
// answered, puts the halves in and the rejects at the members' keys
func TestSwitchReloadFromUplinkKeepsTheMembersOfABrokenFamily(t *testing.T) {
	reconciler, _, k := steppedHarness(t, &ExitMode{Fallback: FallbackUplink})
	key := zeroFreeCover[true][0]
	i := slices.IndexFunc(k.snapshot(), func(r Route) bool { return r.Cover && r.Destination == key })
	if i < 0 {
		t.Fatalf("under uplink the kernel holds no member at %s", key)
	}
	half := k.snapshot()[i]
	half.Destination = halves(key)[1]
	k.fakeKernel.mu.Lock()
	k.failAdd[half] = errors.New("route socket: no buffer space available")
	k.fakeKernel.mu.Unlock()
	turned, err := toNone(t, reconciler, k)
	if err == nil {
		t.Errorf("the pass whose add of %s failed reported no error", half.Destination)
	}
	if len(k.bare) > 0 {
		t.Errorf("the reload's pass left an address to the host's routes at %d steps, the first %s\nops %v", len(k.bare), k.bare[0], turned)
	}
	cover := func(destination netip.Prefix) bool {
		return slices.ContainsFunc(k.snapshot(), func(r Route) bool { return r.Destination == destination && r.Cover && !r.Scoped })
	}
	for _, member := range zeroFreeCover[true] {
		if !cover(member) || cover(halves(member)[0]) || cover(halves(member)[1]) {
			t.Errorf("with an IPv4 half refused the kernel holds the member %s %v and its halves %v and %v, want the member whole", member, cover(member), cover(halves(member)[0]), cover(halves(member)[1]))
		}
	}
	held, _ := k.held()
	if got := switchReads(reconciler); !slices.Equal(held, zeroFreeCover[false]) || !strings.Contains(got, string(FallbackNotHolding)+": this node's own route") {
		t.Errorf("with an IPv4 half refused the switch holds rejects at %v and reads %s, want the IPv6 keys alone and not holding at a member", held, got)
	}

	k.fakeKernel.mu.Lock()
	delete(k.failAdd, half)
	k.fakeKernel.mu.Unlock()
	k.bare = nil
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	if len(k.bare) > 0 {
		t.Errorf("the next pass left an address to the host's routes at %d steps, the first %s", len(k.bare), k.bare[0])
	}
	for _, member := range zeroFreeCover[true] {
		if cover(member) || !cover(halves(member)[0]) || !cover(halves(member)[1]) {
			t.Errorf("the next pass leaves the member %s %v and its halves %v and %v, want the halves alone", member, cover(member), cover(halves(member)[0]), cover(halves(member)[1]))
		}
	}
	if held, _ := k.held(); !slices.Equal(held, rejectKeys) || switchReads(reconciler) != string(FallbackPassing) {
		t.Errorf("the next pass holds rejects at %v and reads %s, want one at each key and passing", held, switchReads(reconciler))
	}
}

// A reload from mode off into fallback = "none" takes effect once a reject
// stands at each key, read back, so each reject goes in while the table in
// force is mode off, and no write of the reload, a reject's among them,
// leaves an address under a key to the host's routes while the table in force
// asks for the switch
func TestSwitchReloadFromModeOffTakesEffectOnceEachRejectStands(t *testing.T) {
	reconciler, _, k := steppedHarness(t, nil)
	var early []netip.Prefix
	step := k.rejected
	k.rejected = func(key netip.Prefix) {
		if k.strict() {
			early = append(early, key)
		}
		step(key)
	}
	turned, err := toNone(t, reconciler, k)
	if err != nil {
		t.Fatal(err)
	}
	if len(early) > 0 {
		t.Errorf("the reload wrote the rejects at %v while the table in force asked for the switch, want each written before it takes effect\nops %v", early, turned)
	}
	if len(k.bare) > 0 {
		t.Errorf("the reload left an address to the host's routes at %d steps, the first %s\nops %v", len(k.bare), k.bare[0], turned)
	}
	if !k.strict() || switchReads(reconciler) != string(FallbackPassing) {
		t.Errorf("after the reload's pass the table in force asks for the switch %v and the switch reads %s, want it asked for and passing", k.strict(), switchReads(reconciler))
	}
}

// A reload from mode off into fallback = "none" whose reject at a key fails
// is not taken: mode off stays in force, its pass keeping the rejects that went
// in for the queued table. Once the reject can go in the reload is taken, and no
// step leaves an address to the host's routes while the table in force asks for
// the switch.
func TestSwitchReloadFromModeOffWaitsForAFailedReject(t *testing.T) {
	reconciler, _, k := steppedHarness(t, nil)
	key := openKey(t)
	k.smu.Lock()
	k.failReject = map[netip.Prefix]error{key: errors.New("route socket: no buffer space available")}
	k.smu.Unlock()
	if err := reconciler.setTable(reconciler.table.WithMode(&ExitMode{Fallback: FallbackNone}), coverOverlay, nil); err != nil {
		t.Fatal(err)
	}
	if reconciler.adopt() {
		t.Errorf("a reload whose reject at %s failed was taken", key)
	}
	if mode := reconciler.Table().Mode(); mode != nil {
		t.Errorf("with the reject at %s failed the table in force reads mode %+v, want mode off", key, *mode)
	}
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	if held, _ := k.held(); !slices.Equal(held, keysBut(key)) {
		t.Errorf("the pass in mode off left rejects at %v, want one at each key but %s", held, key)
	}
	k.smu.Lock()
	k.failReject = nil
	k.smu.Unlock()
	if !reconciler.adopt() {
		t.Fatalf("the reload was not taken once the reject at %s could go in", key)
	}
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	if len(k.bare) > 0 {
		t.Errorf("the reload left an address to the host's routes at %d steps, the first %s", len(k.bare), k.bare[0])
	}
	if held, _ := k.held(); !slices.Equal(held, rejectKeys) || !k.strict() || switchReads(reconciler) != string(FallbackPassing) {
		t.Errorf("the reload's pass holds rejects at %v, asks for the switch %v and reads %s, want one at each key, the switch asked for and passing", held, k.strict(), switchReads(reconciler))
	}
}

// The loop takes a reload whose reject failed again at the retry, mode off
// staying in force until the reject goes in
func TestSwitchReloadIsTakenAtTheRetryOnceItsRejectsStand(t *testing.T) {
	reconciler, _, k := rejectingHarness(t, nil, coverAddresses...)
	key := openKey(t)
	k.smu.Lock()
	k.failReject = map[netip.Prefix]error{key: errors.New("route socket: no buffer space available")}
	k.smu.Unlock()
	runThroughFirstPass(t, reconciler)
	if err := reconciler.setTable(reconciler.Table().WithMode(&ExitMode{Fallback: FallbackNone}), coverOverlay, nil); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		_, ops := k.held()
		return slices.Contains(ops, "reject "+key.String())
	})
	if mode := reconciler.Table().Mode(); mode != nil {
		t.Errorf("with the reject at %s failed the table in force reads mode %+v, want mode off", key, *mode)
	}
	k.smu.Lock()
	k.failReject = nil
	k.smu.Unlock()
	waitFor(t, func() bool {
		held, _ := k.held()
		return strictInForce(reconciler)() && slices.Equal(held, rejectKeys)
	})
}

// Where the reject at a key is gone and its write fails in a pass that
// deletes the members' halves, the halves under that key stay, holding its
// destinations in the tun, and no step leaves an address to the host's
// routes. The next pass, the write answered, puts the reject in before those
// halves leave.
func TestSwitchKeepsTheHalvesUnderAKeyWhoseRejectFailed(t *testing.T) {
	reconciler, table, k := steppedHarness(t, &ExitMode{Fallback: FallbackNone})
	key := openKey(t)
	k.smu.Lock()
	delete(k.rejects, key)
	k.failReject = map[netip.Prefix]error{key: errors.New("route socket: no buffer space available")}
	k.smu.Unlock()
	table.Remove(netip.Prefix{}, netip.PrefixFrom(netip.IPv4Unspecified(), 0))
	if _, err := reconciler.reconcileTurn(); err == nil {
		t.Errorf("the pass whose write of the reject at %s failed reported no error", key)
	}
	if len(k.bare) > 0 {
		t.Errorf("the pass left an address to the host's routes at %d steps, the first %s", len(k.bare), k.bare[0])
	}
	cover := func(destination netip.Prefix) bool {
		return slices.ContainsFunc(k.snapshot(), func(r Route) bool { return r.Destination == destination && r.Cover && !r.Scoped })
	}
	for _, half := range halves(key) {
		if !cover(half) {
			t.Errorf("with the reject at %s failed the pass deleted its half %s", key, half)
		}
	}
	k.smu.Lock()
	k.failReject = nil
	k.smu.Unlock()
	k.bare = nil
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	if len(k.bare) > 0 {
		t.Errorf("the next pass left an address to the host's routes at %d steps, the first %s", len(k.bare), k.bare[0])
	}
	for _, member := range zeroFreeCover[true] {
		if cover(halves(member)[0]) || cover(halves(member)[1]) {
			t.Errorf("the next pass left a half of %s in", member)
		}
	}
	if held, _ := k.held(); !slices.Equal(held, rejectKeys) || switchReads(reconciler) != string(FallbackPassing) {
		t.Errorf("the next pass holds rejects at %v and reads %s, want one at each key and passing", held, switchReads(reconciler))
	}
}

// A route the mesh announces at a key, whose half fails to go in during a
// reload from fallback = "uplink" into "none", stays whole out of the tun
// beside its other half, the switch reading not holding at it, and no step
// leaves an address to the host's routes. The next pass, the add answered,
// puts the half in, and the reject at the key once the route leaves.
func TestSwitchReloadFromUplinkKeepsARouteAtAKeyWhoseHalfFailed(t *testing.T) {
	reconciler, table, plain := rejectingHarness(t, &ExitMode{Fallback: FallbackUplink}, coverAddresses...)
	key := openKey(t)
	table.Set(netip.Prefix{}, key, nil)
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	at := func(destination netip.Prefix) bool {
		return slices.ContainsFunc(plain.snapshot(), func(r Route) bool { return r.Destination == destination && !r.Cover && !r.Scoped })
	}
	i := slices.IndexFunc(plain.snapshot(), func(r Route) bool { return r.Destination == key })
	if i < 0 || !at(key) {
		t.Fatalf("under uplink the kernel holds no unscoped route of the mesh's at %s: %v", key, plain.snapshot())
	}
	half := plain.snapshot()[i]
	half.Destination = halves(key)[1]
	plain.fakeKernel.mu.Lock()
	plain.failAdd[half] = errors.New("route socket: no buffer space available")
	plain.fakeKernel.mu.Unlock()
	k := stepping(plain, keyProbes(), nil, strictInForce(reconciler))
	reconciler.use(k)
	reconciler.rules = nil
	turned, err := toNone(t, reconciler, k)
	if err == nil {
		t.Errorf("the pass whose add of %s failed reported no error", half.Destination)
	}
	if len(k.bare) > 0 {
		t.Errorf("the reload left an address to the host's routes at %d steps, the first %s\nops %v", len(k.bare), k.bare[0], turned)
	}
	if !at(key) || !at(halves(key)[0]) || at(halves(key)[1]) {
		t.Errorf("with the half %s failed the kernel holds the route at %s %v and its halves %v and %v, want the route and its first half", half.Destination, key, at(key), at(halves(key)[0]), at(halves(key)[1]))
	}
	if got := switchReads(reconciler); !strings.Contains(got, string(FallbackNotHolding)+": this node's own route") {
		t.Errorf("with the half %s failed the switch reads %s, want not holding at the route of the mesh's", half.Destination, got)
	}
	plain.fakeKernel.mu.Lock()
	delete(plain.failAdd, half)
	plain.fakeKernel.mu.Unlock()
	k.bare = nil
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	if len(k.bare) > 0 {
		t.Errorf("the next pass left an address to the host's routes at %d steps, the first %s", len(k.bare), k.bare[0])
	}
	if at(key) || !at(halves(key)[0]) || !at(halves(key)[1]) {
		t.Errorf("the next pass leaves the route at %s %v and its halves %v and %v, want the halves alone", key, at(key), at(halves(key)[0]), at(halves(key)[1]))
	}
	// with no zero route no exit is live, so the switch holds
	if held, _ := k.held(); !slices.Equal(held, rejectKeys) || switchReads(reconciler) != string(FallbackHolding) {
		t.Errorf("the next pass holds rejects at %v and reads %s, want one at each key and holding", held, switchReads(reconciler))
	}
}

// A reload from mode off into fallback = "none" is not taken while a key holds
// a route that is neither a reject of the switch's shape nor one of ours,
// another program's route or a loopback route of another shape, since a send
// under that key would leave by that route while the table in force asks for
// the switch. Mode off stays in force, its pass keeping the rejects that went in
// for the queued table, and once the route leaves the reload is taken, its pass
// passing.
func TestSwitchReloadWaitsWhileAnotherRouteHoldsAKey(t *testing.T) {
	for name, take := range map[string]func(k *rejectingKernel, key netip.Prefix, on bool){
		"another program's route": func(k *rejectingKernel, key netip.Prefix, on bool) {
			if on {
				k.others[key] = key.String() + " on utun5"
			} else {
				delete(k.others, key)
			}
		},
		"a loopback route": func(k *rejectingKernel, key netip.Prefix, on bool) {
			if on {
				k.loopbacks[key] = true
			} else {
				delete(k.loopbacks, key)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			reconciler, _, k := steppedHarness(t, nil)
			key := openKey(t)
			k.smu.Lock()
			take(k.rejectingKernel, key, true)
			k.smu.Unlock()
			if err := reconciler.setTable(reconciler.table.WithMode(&ExitMode{Fallback: FallbackNone}), coverOverlay, nil); err != nil {
				t.Fatal(err)
			}
			if reconciler.adopt() {
				t.Errorf("a reload was taken while %s held the key %s", name, key)
			}
			if mode := reconciler.Table().Mode(); mode != nil {
				t.Errorf("with %s at %s the table in force reads mode %+v, want mode off", name, key, *mode)
			}
			if _, err := reconciler.reconcileTurn(); err != nil {
				t.Fatal(err)
			}
			if held, _ := k.held(); !slices.Equal(held, keysBut(key)) {
				t.Errorf("the pass in mode off left rejects at %v, want one at each key but %s", held, key)
			}
			k.smu.Lock()
			take(k.rejectingKernel, key, false)
			k.smu.Unlock()
			if !reconciler.adopt() {
				t.Fatalf("the reload was not taken once %s left %s", name, key)
			}
			if _, err := reconciler.reconcileTurn(); err != nil {
				t.Fatal(err)
			}
			if len(k.bare) > 0 {
				t.Errorf("the reload left an address to the host's routes at %d steps, the first %s", len(k.bare), k.bare[0])
			}
			if held, _ := k.held(); !slices.Equal(held, rejectKeys) || !k.strict() || switchReads(reconciler) != string(FallbackPassing) {
				t.Errorf("the reload's pass holds rejects at %v, asks for the switch %v and reads %s, want one at each key, the switch asked for and passing", held, k.strict(), switchReads(reconciler))
			}
		})
	}
}

// The loop takes a reload into fallback = "none" within two sweeps of the
// moment another program's route leaves a key, however long that route stood
// and however often a pass of the table in force succeeded meanwhile
func TestSwitchReloadIsTakenHoweverLongAnotherRouteHeldAKey(t *testing.T) {
	for name, learned := range map[string]bool{"without a default": false, "with a learned default": true} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			reconciler, table, k := rejectingHarness(t, nil, coverAddresses...)
			reconciler.now = time.Now
			reconciler.rt.Sessions = func() int {
				time.Sleep(passTakes)
				return 1
			}
			if learned {
				table.Set(netip.Prefix{}, prefix("0.0.0.0/0"), nil)
			}
			said := logged(t)
			tries := func() int { return strings.Count(said.String(), "kernel keeps the cap.table in force") }
			// one at once, 5 on a backoff still under the sweep and one a sweep behind them
			most := 6 + int(otherRouteStands/reconciler.Table().Reconcile.Duration())
			key := openKey(t)
			k.others[key] = key.String() + " on utun5"
			runThroughFirstPass(t, reconciler)
			if err := reconciler.setTable(reconciler.Table().WithMode(&ExitMode{Fallback: FallbackNone}), coverOverlay, nil); err != nil {
				t.Fatal(err)
			}
			time.Sleep(otherRouteStands)
			synctest.Wait()
			if n := tries(); strictInForce(reconciler)() || n == 0 || n > most {
				t.Fatalf("after %d tries in %s with %s held by another route the table in force asks for the switch %v, want 1 to %d tries and mode off", n, otherRouteStands, key, strictInForce(reconciler)(), most)
			}
			k.smu.Lock()
			delete(k.others, key)
			k.smu.Unlock()
			time.Sleep(2 * reconciler.Table().Reconcile.Duration())
			synctest.Wait()
			if held, _ := k.held(); !strictInForce(reconciler)() || !slices.Equal(held, rejectKeys) {
				t.Errorf("two sweeps after another route left %s, and %d refused tries in all, the table in force asks for the switch %v with rejects at %v, want it asked for and one at each key", key, tries(), strictInForce(reconciler)(), held)
			}
		}))
	}
}

// A newer reload replaces the one that waits for its kill switch, so the loop
// takes the newer one at once and never tries the older one again
func TestSwitchReloadThatWaitsGivesWayToANewerOne(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		reconciler, _, k := rejectingHarness(t, nil, coverAddresses...)
		key := openKey(t)
		k.others[key] = key.String() + " on utun5"
		runThroughFirstPass(t, reconciler)
		reload := func(fallback Fallback) *ExitMode {
			if err := reconciler.setTable(reconciler.Table().WithMode(&ExitMode{Fallback: fallback}), coverOverlay, nil); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			return reconciler.Table().Mode()
		}
		if mode := reload(FallbackNone); mode != nil {
			t.Fatalf("with %s held by another route the table in force reads mode %+v, want mode off", key, *mode)
		}
		if mode := reload(FallbackUplink); mode == nil || mode.Refuses() {
			t.Fatalf("the newer reload left mode %+v in force, want the uplink's", mode)
		}
		k.smu.Lock()
		delete(k.others, key)
		k.smu.Unlock()
		_, before := k.held()
		time.Sleep(otherRouteStands)
		synctest.Wait()
		held, ops := k.held()
		if strictInForce(reconciler)() || len(held) != 0 || slices.Contains(opsFrom(ops, len(before)), "stage") {
			t.Errorf("behind the newer reload the table in force asks for the switch %v with rejects at %v after %v, want neither and no try of the older one", strictInForce(reconciler)(), held, opsFrom(ops, len(before)))
		}
	})(t)
}

// A newer reload into fallback = "none" that replaces one that waits, and is
// refused too, is tried again after the first delay, not after the one the
// older reload had reached
func TestSwitchReloadThatReplacesAWaitingOneStartsTheBackoffOver(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		reconciler, _, k := rejectingHarness(t, nil, coverAddresses...)
		key := openKey(t)
		k.others[key] = key.String() + " on utun5"
		runThroughFirstPass(t, reconciler)
		reload := func() {
			t.Helper()
			if err := reconciler.setTable(reconciler.Table().WithMode(&ExitMode{Fallback: FallbackNone}), coverOverlay, nil); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			if strictInForce(reconciler)() {
				t.Fatalf("a reload was taken while another route held the key %s", key)
			}
		}
		reload()
		// between the tries at 15 s and 31 s
		time.Sleep(20 * time.Second)
		reload()
		k.smu.Lock()
		delete(k.others, key)
		k.smu.Unlock()
		time.Sleep(minRetryInterval)
		synctest.Wait()
		if held, _ := k.held(); !strictInForce(reconciler)() || !slices.Equal(held, rejectKeys) {
			t.Errorf("%s after the newer reload was refused the table in force asks for the switch %v with rejects at %v, want it asked for and one at each key", minRetryInterval, strictInForce(reconciler)(), held)
		}
	})(t)
}

// Where another program's route takes a key whose reject is gone, in a pass
// that deletes the members' halves, the halves under that key stay, holding
// its destinations in the tun rather than leaving them to that route, the
// switch naming the route, and no step leaves an address to the host's
// routes. Once the route leaves, the next pass puts the reject in before
// those halves leave.
func TestSwitchKeepsTheHalvesUnderAKeyAnotherRouteTook(t *testing.T) {
	reconciler, table, k := steppedHarness(t, &ExitMode{Fallback: FallbackNone})
	key := openKey(t)
	k.smu.Lock()
	delete(k.rejects, key)
	k.others[key] = key.String() + " on utun5"
	k.smu.Unlock()
	table.Remove(netip.Prefix{}, netip.PrefixFrom(netip.IPv4Unspecified(), 0))
	_, _ = reconciler.reconcileTurn()
	if len(k.bare) > 0 {
		t.Errorf("the pass left an address to the host's routes at %d steps, the first %s", len(k.bare), k.bare[0])
	}
	cover := func(destination netip.Prefix) bool {
		return slices.ContainsFunc(k.snapshot(), func(r Route) bool { return r.Destination == destination && r.Cover && !r.Scoped })
	}
	for _, half := range halves(key) {
		if !cover(half) {
			t.Errorf("with another program's route at %s the pass deleted its half %s", key, half)
		}
	}
	want := string(FallbackNotHolding) + ": another program's route " + key.String() + " on utun5 holds a key of the switch's"
	if got := switchReads(reconciler); got != want {
		t.Errorf("the switch reads %q, want %q", got, want)
	}
	k.smu.Lock()
	delete(k.others, key)
	k.smu.Unlock()
	k.bare = nil
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	if len(k.bare) > 0 {
		t.Errorf("the next pass left an address to the host's routes at %d steps, the first %s", len(k.bare), k.bare[0])
	}
	for _, member := range zeroFreeCover[true] {
		if cover(halves(member)[0]) || cover(halves(member)[1]) {
			t.Errorf("the next pass left a half of %s in", member)
		}
	}
	if held, _ := k.held(); !slices.Equal(held, rejectKeys) || switchReads(reconciler) != string(FallbackPassing) {
		t.Errorf("the next pass holds rejects at %v and reads %s, want one at each key and passing", held, switchReads(reconciler))
	}
}

// A reject gone from a key is written again by the next pass, which adds that
// reject alone, and a key another program's route holds is named as the
// fault, written again by each pass and never taken over, the other keys
// holding their rejects
func TestSwitchFaultIsRewritten(t *testing.T) {
	reconciler, _, k := rejectingHarness(t, &ExitMode{Fallback: FallbackNone}, coverAddresses...)
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	gone := prefix("128.0.0.0/1")
	k.smu.Lock()
	delete(k.rejects, gone)
	k.smu.Unlock()
	_, before := k.held()
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	held, ops := k.held()
	if !slices.Contains(held, gone) || switchReads(reconciler) != string(FallbackHolding) {
		t.Errorf("after the reject at %s went the pass holds %v and reads %s, want it written again and holding", gone, held, switchReads(reconciler))
	}
	if added := slices.DeleteFunc(opsFrom(ops, len(before)), func(op string) bool { return !strings.HasPrefix(op, "reject ") }); !slices.Equal(added, []string{"reject " + gone.String()}) {
		t.Errorf("after the reject at %s went the pass added %v, want that reject alone", gone, added)
	}

	taken := prefix("2000::/3")
	k.smu.Lock()
	delete(k.rejects, taken)
	k.others[taken] = "2000::/3 on utun5"
	k.smu.Unlock()
	for range 2 {
		_, before := k.held()
		_, _ = reconciler.reconcileTurn()
		if _, ops := k.held(); !slices.Contains(opsFrom(ops, len(before)), "write") {
			t.Errorf("a pass meeting another program's route at %s did not write the switch again: %v", taken, opsFrom(ops, len(before)))
		}
	}
	want := string(FallbackNotHolding) + ": another program's route 2000::/3 on utun5 holds a key of the switch's"
	if got := switchReads(reconciler); got != want {
		t.Errorf("the switch reads %q, want %q", got, want)
	}
	if held, _ := k.held(); slices.Contains(held, taken) || len(held) != len(rejectKeys)-1 {
		t.Errorf("beside another program's route at %s the fake holds rejects at %v, want every other key's", taken, held)
	}
}

// lateRoute is rejectingKernel where another program's route goes in at key
// after the pass's listing and before its write
type lateRoute struct {
	*rejectingKernel
	key netip.Prefix
}

// take puts another program's route in at key
func (k lateRoute) take() {
	k.smu.Lock()
	k.others[k.key] = k.key.String() + " on utun5"
	k.smu.Unlock()
}

func (k lateRoute) stageFallback() error {
	k.take()
	return k.rejectingKernel.stageFallback()
}

func (k lateRoute) writeFallback(sets fallbackSets, rewrite bool) error {
	k.take()
	return k.rejectingKernel.writeFallback(sets, rewrite)
}

// A key whose reject is gone and which another program's route takes between
// the pass's listing and its write is named as that route's, not as a
// missing reject
func TestSwitchNamesARouteThatTookAKeyAfterTheListing(t *testing.T) {
	reconciler, _, k := rejectingHarness(t, &ExitMode{Fallback: FallbackNone}, coverAddresses...)
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	taken := prefix("2000::/3")
	k.smu.Lock()
	delete(k.rejects, taken)
	k.smu.Unlock()
	reconciler.use(lateRoute{k, taken})
	reconciler.rules = nil
	_, _ = reconciler.reconcileTurn()
	want := string(FallbackNotHolding) + ": another program's route 2000::/3 on utun5 holds a key of the switch's"
	if got := switchReads(reconciler); got != want {
		t.Errorf("the switch reads %q, want %q", got, want)
	}
}

// stuckRejects is rejectingKernel whose delete of the switch fails, leaving
// the rejects in
type stuckRejects struct{ *rejectingKernel }

func (k stuckRejects) deleteFallback() error {
	k.note("delete failed")
	return errors.New("route socket: no buffer space available")
}

// A pass that no longer asks for the switch but could not delete it keeps the
// members out of the left rejects' keys as their halves, so no add meets a
// reject
func TestSwitchLeftInKeepsTheMembersSplit(t *testing.T) {
	reconciler, table, k := rejectingHarness(t, &ExitMode{Fallback: FallbackNone}, coverAddresses...)
	reconciler.use(stuckRejects{k})
	reconciler.rules = nil
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	if err := reconciler.setTable(reconciler.table.WithMode(&ExitMode{Fallback: FallbackUplink}), coverOverlay, nil); err != nil {
		t.Fatal(err)
	}
	reconciler.adopt()
	table.Set(netip.Prefix{}, prefix("0.0.0.0/0"), nil)
	_, before := k.held()
	_, _ = reconciler.reconcileTurn()
	held, ops := k.held()
	turned := opsFrom(ops, len(before))
	if len(held) != len(rejectKeys) || !slices.Contains(turned, "delete failed") {
		t.Fatalf("the pass turning the switch off ran %v and left rejects at %v, want a failed delete leaving every reject", turned, held)
	}
	if refused := slices.DeleteFunc(slices.Clone(turned), func(op string) bool { return !strings.HasPrefix(op, "refused ") }); len(refused) > 0 {
		t.Errorf("beside the rejects left in the pass met them: %v", refused)
	}
	if got := routesAt(k.fakeKernel, "128.0.0.0/2", "192.0.0.0/2"); len(got) != 2 {
		t.Errorf("beside the rejects left in the kernel holds %v at 128.0.0.0/1's halves, want both", got)
	}
}

// A failed mesh's stop leaves the rejects, which a second reconciler takes
// over with no write and no warning, and an operator's stop deletes them
func TestSwitchOutlivesAFailedStopAndGoesAtAnOperatorsStop(t *testing.T) {
	reconciler, table, k := rejectingHarness(t, &ExitMode{Fallback: FallbackNone}, coverAddresses...)
	table.Set(netip.Prefix{}, prefix("198.51.100.0/24"), nil)
	said := logged(t)
	stop := runThroughFirstPass(t, reconciler)
	stop(ErrMeshFailed)
	held, ops := k.held()
	if !slices.Equal(held, rejectKeys) || len(k.snapshot()) != 0 {
		t.Fatalf("the failed mesh's stop left rejects at %v and routes %v, want every reject and no route", held, k.snapshot())
	}
	if !strings.Contains(said.String(), leftLine+`" where="rejects on lo0" state=holding`) {
		t.Errorf("the failed mesh's stop did not warn that it leaves the rejects:\n%s", said)
	}

	second := newReconciler(reconciler.table, reconciler.rt, reconciler.addresses, table, k)
	second.use(k)
	second.rules, second.look, second.now = nil, nil, reconciler.now
	written := strings.Count(said.String(), "\n")
	stop = runThroughFirstPass(t, second)
	if _, after := k.held(); slices.Contains(opsFrom(after, len(ops)), "write") || switchReads(second) != string(FallbackHolding) {
		t.Errorf("the second reconciler ran %v and reads %s, want the rejects taken over with no write", opsFrom(after, len(ops)), switchReads(second))
	}
	for _, line := range strings.Split(said.String(), "\n")[written:] {
		if strings.Contains(line, "level=WARN") {
			t.Errorf("the second reconciler warned: %s", line)
		}
	}
	stop(nil)
	if held, _ := k.held(); len(held) != 0 {
		t.Errorf("the operator's stop left rejects at %v", held)
	}
}

// refusedKernel is rejectingKernel beside what another run left to refuse the host's traffic, as a policy rule on linux does, nil for nothing.
// looks counts the looks for it. The lock of rejectingKernel holds both, since the run looks while the test goes on.
type refusedKernel struct {
	*rejectingKernel
	left  error
	looks int
}

func (k *refusedKernel) leftRefusals() (fallbackForm, error) {
	k.smu.Lock()
	defer k.smu.Unlock()
	k.looks++
	return fallbackForm{where: "a rule", fix: "ip rule del"}, k.left
}

// looked is how many times the run has looked so far
func (k *refusedKernel) looked() int {
	k.smu.Lock()
	defer k.smu.Unlock()
	return k.looks
}

// leave has the next look find left
func (k *refusedKernel) leave(left error) {
	k.smu.Lock()
	defer k.smu.Unlock()
	k.left = left
}

// A stop looks for what another run left to refuse the host's traffic, warns of it once and reports it as the state of the switch. No retry is due
// for it: the next sweep looks again, until nothing is left, and deletes no switch a second time. The run ends without an error beside it. Only a
// rule that was found counts as another run's, and rules that could not be read do not.
func TestStopTellsOfARefusalAndRetriesNothing(t *testing.T) {
	const warns = "kernel could not delete a kill switch an earlier instance may have left"
	begin := func(t *testing.T, left error) (*Reconciler, *refusedKernel, *strings.Builder, func(error)) {
		t.Helper()
		reconciler, _, k := rejectingHarness(t, &ExitMode{Fallback: FallbackNone}, coverAddresses...)
		refused := &refusedKernel{rejectingKernel: k, left: left}
		reconciler.use(refused)
		reconciler.rules = nil
		said := logged(t)
		return reconciler, refused, said, runThroughFirstPass(t, reconciler)
	}
	for refusal, foreign := range map[error]bool{foreignRefusal{text: "the host's traffic is refused by a rule"}: true, errors.New("the policy rules could not be read"): false} {
		left := refusal.Error()
		t.Run(left, bubble.Run(func(t *testing.T) {
			reconciler, k, said, _ := begin(t, refusal)
			sweep := reconciler.Table().Reconcile.Duration()
			if err := reconciler.SetEnabled(t.Context(), false); err != nil {
				t.Fatal(err)
			}
			reports := func(when string, looks int, state ExitSwitch, reason string) {
				t.Helper()
				synctest.Wait()
				_, ops := k.held()
				deletes := len(slices.DeleteFunc(ops, func(op string) bool { return op != "delete" }))
				looked := k.looked()
				report, _, _, _ := reconciler.ExitReports()
				if !report.Stopped || report.Switch != state || report.SwitchError != reason || report.OtherError != "" || looked != looks || deletes != 1 ||
					report.Foreign != (foreign && reason != "") {
					t.Errorf("%s the stop reports %+v after %d looks and %d deletes, want the switch %q with %q after %d and 1, another run's %t and no other error",
						when, report, looked, deletes, state, reason, looks, foreign && reason != "")
				}
			}
			reports("at once", 1, ExitSwitchDeletionFailed, left)
			time.Sleep(sweep / 2)
			reports("ahead of the sweep", 1, ExitSwitchDeletionFailed, left)
			time.Sleep(sweep)
			reports("behind the sweep", 2, ExitSwitchDeletionFailed, left)
			if n := strings.Count(said.String(), warns); n != 1 {
				t.Errorf("two looks warned %d times of the same refusal:\n%s", n, said)
			}
			k.leave(nil)
			time.Sleep(sweep)
			reports("with nothing left", 3, ExitSwitchNotAttempted, "")
		}))
	}
	t.Run("the end of the run", bubble.Run(func(t *testing.T) {
		_, _, said, stop := begin(t, foreignRefusal{text: "the host's traffic is refused by a rule"})
		// it fails the test where the run answers an error
		stop(nil)
		if n := strings.Count(said.String(), warns); n != 1 {
			t.Errorf("the end of the run warned %d times:\n%s", n, said)
		}
	}))
}

// routesAt is each route the fake holds at destination
func routesAt(fake *fakeKernel, destinations ...string) []Route {
	var out []Route
	for _, r := range fake.snapshot() {
		for _, destination := range destinations {
			if r.Destination == prefix(destination) {
				out = append(out, r)
			}
		}
	}
	return out
}

// An announced 128.0.0.0/1 in mode 2 goes in as 128.0.0.0/2 and 192.0.0.0/2
// while the switch is asked for, whole once it is not, and the reject takes
// its key
func TestSwitchSplitsARouteAtAKey(t *testing.T) {
	reconciler, table, k := rejectingHarness(t, &ExitMode{Fallback: FallbackNone}, coverAddresses...)
	table.Set(netip.Prefix{}, prefix("128.0.0.0/1"), nil)
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	want := []Route{{Destination: prefix("128.0.0.0/2")}, {Destination: prefix("192.0.0.0/2")}}
	if got := routesAt(k.fakeKernel, "128.0.0.0/1", "128.0.0.0/2", "192.0.0.0/2"); !slices.Equal(got, want) || switchReads(reconciler) != string(FallbackPassing) {
		t.Errorf("under the switch the kernel holds %v and the switch reads %s, want %v and passing", got, switchReads(reconciler), want)
	}
	if err := reconciler.setTable(reconciler.table.WithMode(&ExitMode{Fallback: FallbackUplink}), coverOverlay, nil); err != nil {
		t.Fatal(err)
	}
	reconciler.adopt()
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	want = []Route{{Destination: prefix("128.0.0.0/1")}}
	if got := routesAt(k.fakeKernel, "128.0.0.0/1", "128.0.0.0/2", "192.0.0.0/2"); !slices.Equal(got, want) {
		t.Errorf("with the switch off the kernel holds %v, want %v", got, want)
	}
}

// NAT64's prefixes are members of the IPv6 cover, so an announced ::/0 goes in
// at each whole while the switch is not asked for, and as its halves beside a
// reject at each while it is
func TestSwitchHoldsNAT64sPrefixesAsKeys(t *testing.T) {
	var whole, split []string
	for _, key := range nat64Prefixes {
		whole = append(whole, key.String())
		for _, half := range halves(key) {
			split = append(split, half.String())
		}
	}
	for _, switched := range []bool{false, true} {
		mode, want := &ExitMode{Fallback: FallbackUplink}, whole
		if switched {
			mode, want = &ExitMode{Fallback: FallbackNone}, split
		}
		reconciler, table, k := rejectingHarness(t, mode, coverAddresses...)
		table.Set(netip.Prefix{}, prefix("::/0"), nil)
		if _, err := reconciler.reconcileTurn(); err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, r := range routesAt(k.fakeKernel, slices.Concat(whole, split)...) {
			if !r.Scoped {
				got = append(got, r.Destination.String())
			}
		}
		slices.Sort(got)
		want = slices.Sorted(slices.Values(want))
		held, _ := k.held()
		if !slices.Equal(got, want) || switched != (slices.Contains(held, nat64Prefixes[0]) && slices.Contains(held, nat64Prefixes[1])) {
			t.Errorf("with the switch asked for %v the kernel holds %v unscoped at NAT64's prefixes and rejects at %v, want %v", switched, got, held, want)
		}
	}
}

// Under the switch a route of the mesh's holding NAT64's prefix, where a
// route of the host's as long or longer holds the prefix too, puts no half of
// the prefix in, so the reject refuses it where the host's route answers ahead
// of the mesh's. A route of the mesh inside an overlay prefix is not scoped
// beneath one of the host's at its own key, so it is the one as long
func TestSwitchHalvesNoKeyARouteOfTheHostsAsLongHolds(t *testing.T) {
	for _, c := range []struct{ overlay, mesh, host string }{
		{"3fff:c::/32", "64::/16", "64:ff9b::/95"},
		{"64::/16", "64:ff9b::/47", "64:ff9b::/47"},
	} {
		host := c.host
		reconciler, table, k := rejectingHarness(t, &ExitMode{Fallback: FallbackNone}, coverAddresses...)
		reconciler.rt.Overlay = append(slices.Clone(coverOverlay), prefixes(prefix(c.overlay))...)
		reconciler.rt.Selection = newFakeSelection(hostRoute{destination: prefix(host), index: 2})
		table.Set(netip.Prefix{}, prefix(c.mesh), nil)
		if _, err := reconciler.reconcileTurn(); err != nil {
			t.Fatal(err)
		}
		key := prefix("64:ff9b::/96")
		split := halves(key)
		if got := routesAt(k.fakeKernel, key.String(), split[0].String(), split[1].String()); len(got) != 0 {
			t.Errorf("beneath the host's %s the kernel holds %v, want nothing at %s or its halves", host, got, key)
		}
		if held, _ := k.held(); !slices.Equal(held, rejectKeys) {
			t.Errorf("beneath the host's %s the pass holds rejects at %v, want at %v", host, held, rejectKeys)
		}
	}
}

// Under the switch a route of the mesh at an overlay prefix one bit shorter
// than a key of NAT64's goes in as its halves, and the half at that key as its
// own halves in turn, so the reject keeps the key, also beside a route of the
// mesh and one of the host's at ::/1 while the tun holds no IPv6 address
func TestSwitchHalvesAHalfAtAKeyAgain(t *testing.T) {
	for _, beside := range []bool{false, true} {
		reconciler, table, k := rejectingHarness(t, &ExitMode{Fallback: FallbackNone}, coverAddresses[:1]...)
		reconciler.rt.Overlay = append(slices.Clone(coverOverlay), prefixes(prefix("64:ff9b::/47"))...)
		table.Set(netip.Prefix{}, prefix("64:ff9b::/47"), nil)
		if beside {
			reconciler.rt.Selection = newFakeSelection(hostRoute{destination: prefix("::/1"), index: 2})
			table.Set(netip.Prefix{}, prefix("::/1"), nil)
		}
		if _, err := reconciler.reconcileTurn(); err != nil {
			t.Fatal(err)
		}
		got := routesAt(k.fakeKernel, "64:ff9b:1::/48")
		if held, _ := k.held(); len(got) != 0 || !slices.Equal(held, rejectKeys) {
			t.Errorf("beside ::/1 %v the kernel holds %v and rejects at %v, want a reject alone at each of %v", beside, got, held, rejectKeys)
		}
	}
}

// Under the switch a route of the mesh's holding NAT64's prefixes, beside an
// announced ::/0, puts each prefix in as its halves with the route's own
// fields, which win over the reject there, so the route carries the
// prefixes' traffic as linux's switch passes what the mesh routes
func TestSwitchHalvesAKeyAShorterRouteHolds(t *testing.T) {
	reconciler, table, k := rejectingHarness(t, &ExitMode{Fallback: FallbackNone}, coverAddresses...)
	holder := prefix("64:ff9b::/32")
	table.Set(netip.Prefix{}, prefix("::/0"), nil)
	table.Set(netip.Prefix{}, holder, nil)
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	ours := k.snapshot()
	at := routesAt(k.fakeKernel, holder.String())
	if len(at) != 1 || at[0].Scoped || at[0].Cover {
		t.Fatalf("the kernel holds %v at %s, want the mesh's route unscoped: %v", at, holder, ours)
	}
	held, _ := k.held()
	for _, key := range nat64Prefixes {
		if !slices.Contains(held, key) {
			t.Errorf("no reject at %s under the switch: %v", key, held)
		}
		for _, half := range halves(key) {
			want := at[0]
			want.Destination = half
			if !k.has(want) {
				t.Errorf("the kernel holds no %+v beside the reject at %s: %v", want, key, ours)
			}
			if got := unboundAt(ours, held, nil, half.Addr().Next()); got.ours == nil || got.ours.Destination != half {
				t.Errorf("an unbound lookup of %s ends at %s, want the half at %s", half.Addr().Next(), got, half)
			}
		}
	}
}

// Under the switch a member row L6 scopes beneath the host's 64.0.0.0/2 goes
// in whole, keyed apart from the reject, and every other member as its
// halves. With the switch off every member goes in whole.
func TestSwitchKeepsAScopedMemberWhole(t *testing.T) {
	for _, switched := range []bool{true, false} {
		mode := &ExitMode{Fallback: FallbackUplink}
		if switched {
			mode = &ExitMode{Fallback: FallbackNone}
		}
		reconciler, table, k := rejectingHarness(t, mode, coverAddresses...)
		reconciler.rt.Selection = newFakeSelection(hostRoute{destination: prefix("64.0.0.0/2"), index: 2})
		table.Set(netip.Prefix{}, prefix("0.0.0.0/0"), nil)
		if _, err := reconciler.reconcileTurn(); err != nil {
			t.Fatal(err)
		}
		member := Route{Destination: prefix("64.0.0.0/2"), Cover: true, Scoped: true}
		v4, _ := coverMembers(k.fakeKernel)
		members := len(zeroFreeCover[true])
		want := map[bool]int{true: 2*members - 1, false: members}[switched]
		if !k.has(member) || v4 != want {
			t.Errorf("with the switch asked for %v the cover is %d IPv4 routes holding %+v %v, want %d: %v", switched, v4, member, k.has(member), want, k.snapshot())
		}
	}
}

// A mesh route at a half's key that row L6 scopes beneath the host's route
// there withholds that half under the switch, as it withholds the whole member
// at its own key, and the other half goes in
func TestSwitchWithholdsAHalfUnderAScopedRouteAtItsKey(t *testing.T) {
	reconciler, table, k := rejectingHarness(t, &ExitMode{Fallback: FallbackNone}, coverAddresses...)
	reconciler.rt.Selection = newFakeSelection(hostRoute{destination: prefix("128.0.0.0/2"), index: 2})
	table.Set(netip.Prefix{}, prefix("0.0.0.0/0"), nil)
	table.Set(netip.Prefix{}, prefix("128.0.0.0/2"), nil)
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	want := []Route{{Destination: prefix("128.0.0.0/2"), Scoped: true}, {Destination: prefix("192.0.0.0/2"), Cover: true}}
	if got := routesAt(k.fakeKernel, "128.0.0.0/1", "128.0.0.0/2", "192.0.0.0/2"); !slices.Equal(got, want) {
		t.Errorf("the kernel holds %v, want %v", got, want)
	}
}

// A half gives way to a route of ours at its own key, so one route goes in at
// that key, and the other half goes in
func TestSplitHalfGivesWayToARouteOfOursAtItsKey(t *testing.T) {
	member := Route{Destination: prefix("128.0.0.0/1"), Cover: true}
	announced := Route{Destination: prefix("128.0.0.0/2"), Metric: 7}
	got := splitAtKeys([]Route{member, announced}, rejectKeys, func(Route) bool { return false }, nil)
	want := []Route{announced, {Destination: prefix("192.0.0.0/2"), Cover: true}}
	if !slices.Equal(got, want) {
		t.Errorf("the split of %v beside %v is %v, want %v", member, announced, got, want)
	}
}

// Under the switch a route of the mesh inside the overlay and around NAT64's
// well-known prefix, cut around an endpoint the host routes by a shorter
// route, leaves a piece at that prefix's key, which goes in as its halves, so
// the reject keeps the key
func TestSwitchHalvesAPieceAnEndpointCutLeavesAtAKey(t *testing.T) {
	reconciler, table, k := rejectingHarness(t, &ExitMode{Fallback: FallbackNone}, coverAddresses...)
	reconciler.rt.Overlay = append(slices.Clone(coverOverlay), prefixes(prefix("64:ff9b::/32"))...)
	reconciler.rt.Selection = newFakeSelection(hostRoute{destination: prefix("64::/16"), index: 2})
	reconciler.rt.Underlay = func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("64:ff9b::1:0:5")} }
	table.Set(netip.Prefix{}, prefix("64:ff9b::/64"), nil)
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	key := prefix("64:ff9b::/96")
	split := halves(key)
	got := routesAt(k.fakeKernel, key.String(), split[0].String(), split[1].String())
	held, _ := k.held()
	if len(got) != 2 || got[0].Destination == key || got[1].Destination == key || !slices.Contains(held, key) {
		t.Errorf("the kernel holds %v and rejects at %v, want the halves of %s and its reject", got, held, key)
	}
}

// Under the switch an endpoint in the overlay that the host routes by its
// 128.0.0.0/1 is cut out of the overlay's piece of the half that holds it, and
// the hole names that half, which goes in in place of the member, not the
// member
func TestSwitchCutsAnEndpointOutOfAHalf(t *testing.T) {
	reconciler, table, _ := rejectingHarness(t, &ExitMode{Fallback: FallbackNone}, coverAddresses...)
	endpoint := netip.MustParseAddr("192.0.2.9")
	reconciler.rt.Selection = newFakeSelection(hostRoute{destination: prefix("128.0.0.0/1"), index: 2})
	reconciler.rt.Underlay = func() []netip.Addr { return []netip.Addr{endpoint} }
	table.Set(netip.Prefix{}, prefix("0.0.0.0/0"), nil)
	if _, err := reconciler.reconcileTurn(); err != nil {
		t.Fatal(err)
	}
	half := prefix("192.0.0.0/2")
	pieces := without(prefix("192.0.2.0/24"), hostPrefixes(endpoint))
	slices.SortFunc(pieces, comparePrefixes)
	if holes := reconciler.Stats().Holes; len(holes) != 1 || holes[0].Route != half || !slices.Equal(holes[0].Endpoints, []netip.Addr{endpoint}) || !slices.Equal(holes[0].Pieces, pieces) {
		t.Errorf("the pass reports the holes %+v, want %s cut around %s into %v", holes, half, endpoint, pieces)
	}
}
