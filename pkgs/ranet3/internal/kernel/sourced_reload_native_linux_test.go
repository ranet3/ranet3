// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

var errCandidateRefused = errors.New("the test refuses the candidate key's standing protection")

// restoreFaultPlatform is the platform on a real kernel under a keyed reload whose restoration does not verify: the pass of
// the candidate key fails at its standing protection, and once the restoration's pass has observed the old key another
// writer adds unexpected to the tun through writer, a socket of its own, which the restoration's readback then lists. Every
// pass after that waits at its standing protection, ahead of any arming, until the test closes held, so the test reads the
// kernel as the restoration left it. Like nativeSourcedFault it takes no wake from the kernel and leaves closing the platform
// to the test.
type restoreFaultPlatform struct {
	*netlinkPlatform
	candidate, unexpected netip.Prefix
	writer                *nlConn
	added                 atomic.Bool
	held                  chan struct{}
}

func (p *restoreFaultPlatform) standSourced(r *Reconciler, network passNetwork) error {
	if p.added.Load() {
		<-p.held
	}
	if r.table.Sourced.To[0].Prefix == p.candidate {
		return errCandidateRefused
	}
	return p.netlinkPlatform.standSourced(r, network)
}

func (p *restoreFaultPlatform) sourcedObserved(r *Reconciler, routes []Route) (SourcedStatus, error) {
	status, err := p.netlinkPlatform.sourcedObserved(r, routes)
	if err == nil && r.trigger == "reload restore" && p.added.CompareAndSwap(false, true) {
		flags := uint16(unix.NLM_F_CREATE | unix.NLM_F_EXCL | unix.NLM_F_ACK)
		if _, addErr := p.writer.execute(unix.RTM_NEWADDR, flags, p.addrMessage(p.unexpected)); addErr != nil {
			return status, fmt.Errorf("another writer's address on the tun: %w", addErr)
		}
	}
	return status, err
}

func (*restoreFaultPlatform) Notify() <-chan struct{} { return nil }
func (*restoreFaultPlatform) Close() error            { return nil }

// kernelSourcedRules is the kernel's rules decodeRuleDump reads, dumped through conn, a socket of the test's own, so the read
// leaves the platform's record of its peers as it is
func kernelSourcedRules(t *testing.T, conn *nlConn) []DumpedRule {
	t.Helper()
	body := make([]byte, sizeofFibRuleHdr)
	body[0] = unix.AF_UNSPEC
	replies, err := conn.execute(unix.RTM_GETRULE, unix.NLM_F_DUMP, body)
	if err != nil {
		t.Fatalf("dump the rules: %v", err)
	}
	rules, err := decodeRuleDump(replies)
	if err != nil {
		t.Fatalf("decode the rules: %v", err)
	}
	return rules
}

// passUntil runs passes, at most three, until done holds for the pairs the kernel admits, and fails t where it never does
func passUntil(t *testing.T, r *Reconciler, reader *nlConn, done func(admitted int, status SourcedStatus) bool) int {
	t.Helper()
	for range 3 {
		status, _ := r.SourcedStatus()
		if admitted := len(unguardedPeers(kernelSourcedRules(t, reader))); done(admitted, status) {
			return admitted
		}
		before := r.Stats().At
		select {
		case r.network <- struct{}{}:
		default:
		}
		waitSyntheticSourcedPass(t, r, before)
	}
	status, _ := r.SourcedStatus()
	admitted := len(unguardedPeers(kernelSourcedRules(t, reader)))
	if !done(admitted, status) {
		t.Fatalf("three passes left %d pairs admitted under %+v", admitted, status)
	}
	return admitted
}

// A keyed reload on a real kernel whose candidate pass fails, and whose restoration an address another writer puts on the
// tun keeps from verifying, reports failing with no pair admitted, and the pass that verifies once that address is gone
// admits the pairs again
func TestNetlinkSourcedUnverifiedRestorationAdmitsNoPair(t *testing.T) {
	netnstest.RunIsolated(t, func(t *testing.T) {
		const device = "tunrestore0"
		netnstest.EnterEmpty(t)
		createTUN(t, device)
		source := prefix("2001:db8:40::/48")
		old, candidate := schema.MustPrefix("2001:db8:64::/96"), schema.MustPrefix("2001:db8:65::/96")
		table, runtime := platformFor(device)
		table.Addresses = []schema.Prefix{schema.PrefixFrom(netip.PrefixFrom(source.Addr().Next(), 128))}
		table.ownAnnounced = []netip.Prefix{source}
		table.Sourced = &Sourced{To: []schema.Prefix{old}, ID: 201}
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
		writer, reader := sockets[0], sockets[1]
		plat := &restoreFaultPlatform{netlinkPlatform: inner, candidate: candidate.Prefix,
			unexpected: prefix("2001:db8:dd::1/128"), writer: writer, held: make(chan struct{})}
		var release sync.Once
		resume := func() { release.Do(func() { close(plat.held) }) }
		mesh := netstack.NewRouteTable()
		for _, to := range []schema.Prefix{old, candidate} {
			mesh.Set(source, to.Prefix, &netstack.Peer{ID: "gateway"})
		}
		r := newReconciler(table, runtime, table.Assigned(runtime.Announced), mesh, plat)
		ctx, cancel := context.WithCancel(context.Background())
		ended := make(chan error, 1)
		go func() { ended <- r.Run(ctx) }()
		t.Cleanup(func() {
			resume()
			r.DropHold()
			cancel()
			select {
			case err := <-ended:
				if err != nil {
					t.Errorf("withdraw the policy: %v", err)
				}
			case <-time.After(waitBudget):
				t.Fatal("the reconciler did not stop")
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
		committed := passUntil(t, r, reader, func(admitted int, _ SourcedStatus) bool { return admitted > 0 })
		next := r.Table()
		next.Sourced = &Sourced{To: []schema.Prefix{candidate}, ID: 201}
		err = r.SetTable(next, runtime.Overlay, nil)
		status, present := r.SourcedStatus()
		if !errors.Is(err, errCandidateRefused) || !strings.Contains(err.Error(), "could not be restored") ||
			!present || status.State != "failing" || !plat.added.Load() {
			t.Fatalf("the reload did not end in an unverified restoration: %v, status %+v, address added %v", err, status, plat.added.Load())
		}
		if admitted := unguardedPeers(kernelSourcedRules(t, reader)); len(admitted) != 0 {
			t.Errorf("an unverified restoration reports failing with %d pairs admitted: %+v", len(admitted), admitted)
		}
		if _, err := writer.execute(unix.RTM_DELADDR, unix.NLM_F_ACK, inner.addrMessage(plat.unexpected)); err != nil {
			t.Fatalf("delete the other writer's address: %v", err)
		}
		resume()
		passUntil(t, r, reader, func(admitted int, status SourcedStatus) bool {
			return admitted == committed && status.State != "failing"
		})
	})
}
