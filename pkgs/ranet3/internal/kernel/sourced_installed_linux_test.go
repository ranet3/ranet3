// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

// sourcedFault answers each request fails picks with an error, after the
// kernel took it where lands is set
type sourcedFault struct {
	netlinkConn
	fails func(kind uint16, body []byte) bool
	lands bool
}

func (c *sourcedFault) execute(kind, flags uint16, body []byte) ([]netlink.Message, error) {
	if c.fails == nil || !c.fails(kind, body) {
		return c.netlinkConn.execute(kind, flags, body)
	}
	if c.lands {
		if _, err := c.netlinkConn.execute(kind, flags, body); err != nil {
			return nil, err
		}
	}
	return nil, unix.ENOBUFS
}

// aboutSourced picks each request of kind about the sourced table
func aboutSourced(kind uint16) func(uint16, []byte) bool {
	return func(got uint16, body []byte) bool {
		if got != kind {
			return false
		}
		for attr, value := range (netlink.Message{Data: body}).Attributes(unix.SizeofRtMsg) {
			if attr == unix.RTA_TABLE && len(value) == 4 {
				return binary.NativeEndian.Uint32(value) == 201
			}
		}
		return false
	}
}

// andListings picks what write picks and each listing of the sourced table
// after the first of those
func andListings(write func(uint16, []byte) bool) func(uint16, []byte) bool {
	listing, written := aboutSourced(unix.RTM_GETROUTE), false
	return func(kind uint16, body []byte) bool {
		if write(kind, body) {
			written = true
			return true
		}
		return written && listing(kind, body)
	}
}

// Under cap.table.sourced each pass tells the source every route the sourced
// table may hold once it ends, so a none set over the key's destination leaves
// out their addresses and no others: those of a route an earlier instance left
// whose delete the kernel refused, of one whose add landed with its answer
// lost, of one that stands, of the same after a pass that failed ahead of its
// writes, and of one whose entry left while its delete fails. The addresses of
// a route whose delete the table's next listing confirms are back in the set
// though the pass then fails to add another route. Those of an add or a delete
// that failed stay out where that listing fails too, at a pass and at a
// withdrawal. A pass whose deletes the kernel took and a withdrawal that
// deleted every route leave none out. The pass reads the source for the
// destinations the key names.
func TestReconcilerTellsItsSourceWhatTheSourcedTableMayHold(t *testing.T) {
	r, p := sourcedDeliveryPlatform(t)
	source, lan := prefix("2001:db8:40::/48"), r.table.Sourced.To[0].Prefix
	other := netip.PrefixFrom(lastAddress(lan), lan.Bits()+1).Masked()
	src := &toldSource{RouteTable: netstack.NewRouteTable()}
	r.src = src
	r.table.ownAnnounced = []netip.Prefix{source}
	p.retable(r.table)
	if err := p.AddSourcedRoute(r.table.Sourced.ID, Route{Destination: other, Source: source, Metric: defaultIPv6Metric}); err != nil {
		t.Fatal(err)
	}
	fault := &sourcedFault{netlinkConn: p.conn}
	p.conn = fault
	t.Cleanup(func() { p.conn = fault.netlinkConn })
	run := func(what string, act func() error, fails func(uint16, []byte) bool, lands bool, want ...netip.Prefix) {
		t.Helper()
		fault.fails, fault.lands = fails, lands
		_, reports := src.last()
		if err := act(); (err != nil) != (fails != nil) || err != nil && !errors.Is(err, unix.ENOBUFS) {
			t.Fatalf("%s: it answered %v", what, err)
		}
		src.mu.Lock()
		routes, now := src.routes, src.reports
		src.mu.Unlock()
		_, out := Kept(routes, Ranges([]netip.Prefix{lan}), nil)
		if got := RangePrefixes(out...); now != reports+1 || !slices.Equal(got, want) {
			t.Fatalf("%s: %d reports, the last of %v, keep %v out of the none set, want one report that keeps out %v", what, now-reports, routes, got, want)
		}
	}
	pass, withdraw := r.reconcile, func() error { return r.withdraw(nil) }
	refusedDelete, refusedAdd := aboutSourced(unix.RTM_DELROUTE), aboutSourced(unix.RTM_NEWROUTE)

	run("the delete of an earlier instance's route refused", pass, refusedDelete, false, other)
	if !slices.Equal(src.sourced, r.table.Sourced.To) {
		t.Fatalf("the pass read the source for the sourced destinations %v, want %v", src.sourced, r.table.Sourced.To)
	}
	run("that delete taken", pass, nil, false)
	src.Set(source, lan, &netstack.Peer{ID: "gateway"})
	run("the add's answer lost", pass, refusedAdd, true, lan)
	run("the route standing", pass, nil, false, lan)
	run("a pass that cannot read the rules", pass, func(kind uint16, _ []byte) bool { return kind == unix.RTM_GETRULE }, false, lan)
	src.Remove(source, lan)
	run("the delete of a withdrawn entry's route refused", pass, refusedDelete, false, lan)

	src.Set(source, other, &netstack.Peer{ID: "gateway"})
	toOther := func(kind uint16, body []byte) bool {
		return refusedAdd(kind, body) && bytes.Contains(body, other.Addr().AsSlice())
	}
	run("that delete taken and another route's add refused", pass, toOther, false)
	run("the add's answer lost and the listing after it failed", pass, andListings(toOther), true, other)
	run("the other route standing", pass, nil, false, other)
	src.Remove(source, other)
	run("a delete refused and the listing after it failed", pass, andListings(refusedDelete), false, other)
	run("a withdrawal whose delete is refused and the listing after it failed", withdraw, andListings(refusedDelete), false, other)
	run("a withdrawal that deletes every route", withdraw, nil, false)
}

// A listing of the sourced table that counts a route it does not recognize,
// as one of an earlier key is once the key names another destination, leaves
// the record of that route in place and adds the routes it does recognize. A
// withdrawal then takes the routes it deleted out of the record alone.
func TestSourcedRecordKeepsARouteItsListingDoesNotRecognize(t *testing.T) {
	r, p, _ := sourcedMirrorHarness(t)
	source := prefix("2001:db8:40::/48")
	earlier := Route{Destination: r.table.Sourced.To[0].Prefix, Source: source, Metric: defaultIPv6Metric}
	current := Route{Destination: prefix("2001:db8:41::/64"), Source: source, Metric: defaultIPv6Metric}
	list := func(what string, recognized, unrecognized int, want ...Route) {
		t.Helper()
		if held, foreign, err := p.listSourced(r); err != nil || len(held) != recognized || foreign != unrecognized {
			t.Fatalf("%s: the listing held %v and %d others, err %v, want %d and %d", what, held, foreign, err, recognized, unrecognized)
		}
		if !slices.Equal(r.mirrored, want) {
			t.Fatalf("%s: the record names %v, want %v", what, r.mirrored, want)
		}
	}
	add := func(route Route) {
		t.Helper()
		if err := p.AddSourcedRoute(r.table.Sourced.ID, route); err != nil {
			t.Fatal(err)
		}
	}
	add(earlier)
	list("the earlier key's route", 1, 0, earlier)
	r.table.Sourced = &Sourced{To: []schema.Prefix{schema.PrefixFrom(current.Destination)}, ID: r.table.Sourced.ID}
	p.retable(r.table)
	add(current)
	list("a key that names another destination", 1, 1, earlier, current)
	if _, err := p.withdrawSourcedAdmission(r); err != nil {
		t.Fatal(err)
	}
	if want := []Route{earlier}; !slices.Equal(r.mirrored, want) {
		t.Fatalf("after the withdrawal the record names %v, want %v", r.mirrored, want)
	}
}

// A withdrawal whose delete the kernel refused keeps the route in the record
// though the listing after it counts the route as foreign through its flags,
// as the kernel may mark a route that stands, so the report after it keeps
// the destination out of the none set.
func TestSourcedWithdrawalKeepsARouteWhoseDeleteFailed(t *testing.T) {
	r, p, conn := sourcedMirrorHarness(t)
	lan := r.table.Sourced.To[0].Prefix
	src := &toldSource{RouteTable: netstack.NewRouteTable()}
	r.src = src
	conn.stand(sourcedEntry(lan))
	refused := aboutSourced(unix.RTM_DELROUTE)
	p.conn = &sourcedFault{netlinkConn: conn, fails: func(kind uint16, body []byte) bool {
		if !refused(kind, body) {
			return false
		}
		conn.mu.Lock()
		defer conn.mu.Unlock()
		for _, held := range conn.mirror {
			held.Data[8] = 1
		}
		return true
	}}
	if _, err := p.withdrawSourcedAdmission(r); !errors.Is(err, unix.ENOBUFS) {
		t.Fatalf("the withdrawal answered %v, want its refused delete", err)
	}
	if _, foreign, err := p.SourcedRoutes(r.table.Sourced.ID); err != nil || foreign != 1 {
		t.Fatalf("the listing counted %d foreign routes, err %v, want the flagged route", foreign, err)
	}
	r.tell()
	if _, out := Kept(src.routes, Ranges([]netip.Prefix{lan}), nil); !slices.Equal(RangePrefixes(out...), []netip.Prefix{lan}) {
		t.Fatalf("the report of %v keeps %v out of the none set, want %v", src.routes, RangePrefixes(out...), lan)
	}
}
