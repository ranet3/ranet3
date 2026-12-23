// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/internal/nftables"
	"ranet3.com/pkgs/ranet3/schema"
)

// heldProtection is how much of a sourced key's protection of one destination a real kernel holds: its main rules, 5401, its
// refusals, 5404, and the lines of the filter's chains that name it
type heldProtection struct {
	main, refused, filtered int
	err                     error
}

// protectionOf reads through conn, a socket of the caller's own, and through a socket to nftables of its own, and fails no
// test, so the loop's goroutine may call it
func protectionOf(conn *nlConn, destination netip.Prefix) (held heldProtection) {
	body := make([]byte, sizeofFibRuleHdr)
	body[0] = unix.AF_UNSPEC
	replies, err := conn.execute(unix.RTM_GETRULE, unix.NLM_F_DUMP, body)
	if err != nil {
		held.err = fmt.Errorf("dump the rules: %w", err)
		return held
	}
	rules, err := decodeRuleDump(replies)
	if err != nil {
		held.err = fmt.Errorf("decode the rules: %w", err)
		return held
	}
	for _, rule := range rules {
		if rule.To != destination {
			continue
		}
		switch rule.Priority {
		case prioritySourcedMain:
			held.main++
		case prioritySourcedRefused:
			held.refused++
		}
	}
	filter, err := nftables.Dial()
	if err != nil {
		held.err = err
		return held
	}
	defer filter.Close()
	tables, err := nftables.Tables(filter, nftables.Table)
	if err != nil {
		held.err = err
		return held
	}
	if _, there := tables[unix.NFPROTO_INET]; !there {
		return held
	}
	lines, err := nftables.TableRules(filter, unix.NFPROTO_INET, nftables.Table)
	if err != nil {
		held.err = err
		return held
	}
	for _, line := range lines {
		if slices.ContainsFunc(sourcedContents.Chains, func(chain nftables.Chain) bool { return chain.Name == line.Chain }) &&
			strings.Contains(line.Spec, "ip6 daddr "+destination.String()+" ") {
			held.filtered++
		}
	}
	return held
}

// stopAfterRemoval is the platform on a real kernel whose first removal of the sourced key ends the loop once it is done, so
// the loop has taken the removal and runs no pass for it. It keeps what the kernel held of the key's protection then, read
// through reader. Like nativeSourcedFault it takes no wake from the kernel and leaves closing the platform to the test.
type stopAfterRemoval struct {
	*netlinkPlatform
	stop        context.CancelFunc
	reader      *nlConn
	destination netip.Prefix
	removed     atomic.Int64
	left        atomic.Pointer[heldProtection]
}

func (p *stopAfterRemoval) removeSourcedKey(r *Reconciler) error {
	err := p.netlinkPlatform.removeSourcedKey(r)
	if p.removed.Add(1) == 1 {
		left := protectionOf(p.reader, p.destination)
		p.left.Store(&left)
		p.stop()
	}
	return err
}

func (*stopAfterRemoval) Notify() <-chan struct{} { return nil }
func (*stopAfterRemoval) Close() error            { return nil }

// A stop that comes on a real kernel once the loop has taken the removal of the key, and before any pass of it, puts the keyed
// capability back. The removal took the key's main rules, its refusals and its filter lines out of the kernel, and the
// kernel holds as many of each again after the stop.
// The test then takes out what the stop holds, through the platform's own withdrawal, so its namespace ends with none of it.
func TestNetlinkStopAfterAKeyRemovalStandsItsProtectionAgain(t *testing.T) {
	netnstest.RunIsolated(t, func(t *testing.T) {
		const device = "tunhandover0"
		netnstest.EnterEmpty(t)
		createTUN(t, device)
		source := prefix("2001:db8:40::/48")
		destination := schema.MustPrefix("2001:db8:64::/96")
		table, runtime := platformFor(device)
		table.Addresses = []schema.Prefix{schema.PrefixFrom(netip.PrefixFrom(source.Addr().Next(), 128))}
		table.ownAnnounced = []netip.Prefix{source}
		table.Sourced = &Sourced{To: []schema.Prefix{destination}, ID: 201}
		table.Reconcile = schema.Duration(time.Minute)
		table = table.Normalized()
		runtime.Overlay = []schema.Prefix{schema.PrefixFrom(source)}
		runtime.Announced = []netip.Prefix{source}
		runtime.Sessions = func() int { return 1 }
		opened, err := newPlatform(table, runtime)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = opened.Close() })
		inner := opened.(*netlinkPlatform)
		setLinkFlags(t, inner.conn.(*nlConn), inner.index, unix.IFF_UP)
		var sockets [2]*nlConn
		for i := range sockets {
			if sockets[i], err = dialNetlink(); err != nil {
				t.Fatal(err)
			}
			conn := sockets[i]
			t.Cleanup(func() { _ = conn.Close() })
		}
		ctx, cancel := context.WithCancel(context.Background())
		plat := &stopAfterRemoval{netlinkPlatform: inner, stop: cancel, reader: sockets[0], destination: destination.Prefix}
		reader := sockets[1]
		mesh := netstack.NewRouteTable()
		mesh.Set(source, destination.Prefix, &netstack.Peer{ID: "gateway"})
		r := newReconciler(table, runtime, table.Assigned(runtime.Announced), mesh, plat)
		var returned error
		ended := make(chan struct{})
		go func() {
			returned = r.Run(ctx)
			close(ended)
		}()
		// the stop holds the key's protection, which the test asks of it, so the test takes it out of the namespace once
		// Run has returned and nothing but the test reads the reconciler
		t.Cleanup(func() {
			cancel()
			select {
			case <-ended:
			case <-time.After(waitBudget):
				t.Error("the reconciler did not stop, so what it holds stays")
				return
			}
			if _, err := inner.withdrawSourcedAdmission(r); err != nil {
				t.Errorf("withdraw admission: %v", err)
			}
			if err := inner.clearSourcedStanding(); err != nil {
				t.Errorf("withdraw standing rules: %v", err)
			}
		})
		select {
		case <-r.FirstPass():
			if err := r.FirstPassError(); err != nil {
				t.Fatalf("the committed key: %v", err)
			}
		case <-time.After(waitBudget):
			t.Fatal("the committed key's first pass did not end")
		}
		before := protectionOf(reader, destination.Prefix)
		if before.err != nil || before.main == 0 || before.refused == 0 || before.filtered == 0 {
			t.Fatalf("the key in force holds %d main rules, %d refusals and %d filter lines of %s, read with %v, so the test shows nothing",
				before.main, before.refused, before.filtered, destination, before.err)
		}
		next := r.Table()
		next.Sourced = nil
		if err := handed(t, r, "the removal it took as it stopped", next, runtime.Overlay, runtime.Announced); !errors.Is(err, ErrStopping) {
			t.Errorf("the removal the loop took as it stopped was answered %v, want ErrStopping", err)
		}
		select {
		case <-ended:
			if returned != nil {
				t.Errorf("the stop that puts the key back returned %v", returned)
			}
		case <-time.After(waitBudget):
			t.Fatal("the reconciler did not stop")
		}
		left := plat.left.Load()
		if left == nil || left.err != nil || left.main != 0 || left.refused != 0 || left.filtered != 0 {
			t.Fatalf("the removal left %+v of the key's protection in the kernel, want it read with none left, so the test shows nothing", left)
		}
		after := protectionOf(reader, destination.Prefix)
		if after.err != nil {
			t.Fatalf("read the kernel after the stop: %v", after.err)
		}
		if r.Table().Sourced == nil || after.main != before.main || after.refused != before.refused || after.filtered != before.filtered {
			t.Errorf("after the stop the key in force is %v and the kernel holds %d main rules, %d refusals and %d filter lines of %s, want the key and, as before the removal, %d, %d and %d",
				r.Table().Sourced, after.main, after.refused, after.filtered, destination, before.main, before.refused, before.filtered)
		}
	})
}
