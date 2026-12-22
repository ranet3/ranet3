// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

// A fault that stands has brought the retry to the sweep by the time a table is refused. The refused table's switch goes
// with the restoring pass all the same, and one that the table in force again asks for stays, also where that pass cannot
// read the tun's addresses and so judges no exit.
func TestExitOrderRefusedBehindAStandingFault(t *testing.T) {
	uplink, protect := &ExitMode{Fallback: FallbackUplink}, &ExitMode{Fallback: FallbackNone}
	for _, tc := range []struct {
		name string
		mode *ExitMode
		// pending has the fault keep a route out without an error, any other fault is a lookup that ends elsewhere
		pending, unread bool
	}{
		{name: "taken lookup without a mode"},
		{name: "taken lookup over uplink", mode: uplink},
		{name: "pending route over uplink", mode: uplink, pending: true},
		{name: "taken lookup over none", mode: protect},
		{name: "pending route over none", mode: protect, pending: true},
		{name: "unread addresses over none", mode: protect, unread: true},
		{name: "unread addresses over uplink", mode: uplink, unread: true},
		{name: "unread addresses without a mode", unread: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r, fake, _, stop := sourcedTransactionHarness(t)
				t.Cleanup(stop)
				synctest.Wait()
				p := r.plat.(*sourcedTransactionPlatform)
				r.sw = fake
				r.rt.Sessions = func() int { return 1 }
				r.rt.Network = (&hostNetwork{state: exitPassHost()}).read
				const sweep = 64 * minRetryInterval
				table := r.Table().WithMode(tc.mode)
				table.Reconcile = schema.Duration(sweep)
				table.change = 1
				if err := answered(t, "initial table", owedTable(t, r, table)); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()

				faulty := func(when string) {
					t.Helper()
					r.Outdate()
					synctest.Wait()
					got, _, _, _ := r.ExitReports()
					if got.Outdated || (got.RoutePending != "") != tc.pending || (got.OtherError != "") == tc.pending {
						t.Fatalf("%s the turn reports %+v", when, got)
					}
				}
				if tc.pending {
					r.src.(*netstack.RouteTable).Set(netip.Prefix{}, netip.MustParsePrefix("::/0"), &netstack.Peer{ID: "synthetic-exit"})
					<-time.After(sweep)
					synctest.Wait()
					fake.mu.Lock()
					for route := range fake.routes {
						if r.captures(route) {
							delete(fake.routes, route)
							fake.failAdd[route] = errRouteSkipped
						}
					}
					fake.mu.Unlock()
				} else {
					r.look = takenLookups
				}
				faulty("behind the fault")
				<-time.After(4 * sweep)
				synctest.Wait()
				faulty("with the fault standing")

				counts := func() (stands bool, writes, deletes int) {
					fake.mu.Lock()
					defer fake.mu.Unlock()
					return fake.fallback != nil, fake.fallbackWrites, fake.fallbackDeletes
				}
				asks := tc.mode == protect
				stands, writes, deletes := counts()
				if stands != asks {
					t.Fatalf("ahead of the trial the switch stands %t, want %t", stands, asks)
				}
				trial := table.WithMode(protect)
				trial.change = 2
				written := false
				stand := func() error {
					in, _, _ := counts()
					written = written || in && r.trigger == "reload restore"
					return nil
				}
				p.failStand.Store(&stand)
				if tc.unread {
					listing := func() {
						fake.mu.Lock()
						defer fake.mu.Unlock()
						fake.failAddrs = nil
						if r.trigger == "reload restore" {
							fake.failAddrs = errors.New("addresses not read")
						}
					}
					p.listingAddrs.Store(&listing)
				}
				p.failStatusOnce = tc.pending
				reply := owedReply(t, r, "refused trial", owedTable(t, r, trial))
				if reply == nil || errors.Is(reply, ErrUnrestored) == tc.pending {
					t.Fatalf("the trial returned %v", reply)
				}
				start := time.Now()
				synctest.Wait()
				if !written {
					t.Fatal("the trial was refused ahead of its switch")
				}
				stands, wrote, deleted := counts()
				for stands && time.Since(start) < 2*sweep {
					<-time.After(minRetryInterval)
					synctest.Wait()
					stands, wrote, deleted = counts()
				}
				if asks {
					if !stands || deleted != deletes {
						t.Fatalf("the switch that the table in force asks for stands %t after %d deletes", stands, deleted-deletes)
					}
					return
				}
				if stood := time.Since(start); stood != 0 || wrote != writes+1 || deleted != deletes+1 {
					t.Fatalf("the refused table's switch stood %v behind the reply after %d writes and %d deletes, want it gone with the restoring pass",
						stood, wrote-writes, deleted-deletes)
				}
			})
		})
	}
}
