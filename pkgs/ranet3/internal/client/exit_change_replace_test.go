// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"net/netip"
	"reflect"
	"testing"
	"testing/synctest"

	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/srv6"
)

func exitChangeReplaceList(t *testing.T, change uint64) exitSelection {
	t.Helper()
	saved := &exitchoice.Choice{
		Kind: "list",
		SIDs: []netip.Addr{prepareExitMatrixAddr(4), prepareExitMatrixAddr(2)},
	}
	next, err := prepareExit(prepareExitMatrixConfig(&exitchoice.File{}), saved, nil, change)
	if err != nil {
		t.Fatal(err)
	}
	return next
}

func exitChangeReplaceIssue(t *testing.T, c *Client, want uint64) exitSelection {
	t.Helper()
	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()
	current, signal := c.requested, c.replaced
	id, err := c.issueExit()
	if err != nil || id != want {
		t.Fatalf("issueExit = %d, %v, want %d, nil", id, err, want)
	}
	if c.replaced != signal || !reflect.DeepEqual(c.requested, current) {
		t.Fatal("issuance replaced the request or its signal")
	}
	return exitChangeReplaceList(t, id)
}

func exitChangeReplaceAccept(t *testing.T, c *Client, next exitSelection) {
	t.Helper()
	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()
	id := c.exitChange
	want := exitChangeReplaceList(t, id)
	previous := c.requested.table
	stamp := previous.ExitChange()
	c.acceptExit(next)
	if previous.ExitChange() != stamp {
		t.Fatal("acceptance restamped the previous table")
	}
	if c.exitChange != id {
		t.Fatalf("acceptance changed the counter from %d to %d", id, c.exitChange)
	}
	if c.replaced != nil {
		t.Fatal("unobserved request already has a replacement signal")
	}
	got := c.requested
	if got.local != next.local || got.entries != next.entries || got.steering != next.steering {
		t.Fatal("acceptance lost the prepared segment or steering tables")
	}
	if !reflect.DeepEqual(got.resolution, want.resolution) {
		t.Fatalf("accepted resolution = %+v, want %+v", got.resolution, want.resolution)
	}
	if got.table != next.table || !reflect.DeepEqual(got.table, want.table) {
		t.Fatal("acceptance did not preserve the prepared exit table")
	}
}

func exitChangeReplaceSignal(t *testing.T, name string, ch <-chan struct{}, closed bool) {
	t.Helper()
	select {
	case _, ok := <-ch:
		if ok {
			t.Errorf("%s received a value", name)
		} else if !closed {
			t.Errorf("%s closed early", name)
		}
	default:
		if closed {
			t.Errorf("%s is still open", name)
		}
	}
}

func exitChangeReplaceRead(t *testing.T, c *Client, want uint64) <-chan struct{} {
	t.Helper()
	c.reloadMu.Lock()
	r := c.readExit()
	signal := c.replaced
	c.reloadMu.Unlock()
	if r.change != want {
		t.Errorf("read change = %d, want %d", r.change, want)
	}
	if r.replaced == nil || r.replaced != signal || cap(r.replaced) != 0 {
		t.Errorf("request %d did not return its own unbuffered signal", want)
	}
	exitChangeReplaceSignal(t, "current replacement", r.replaced, false)
	return r.replaced
}

func TestExitChangeReplaceUnobserved(t *testing.T) {
	start, err := prepareExit(prepareExitMatrixConfig(nil), nil, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	c := &Client{requested: start, exitChange: 1}
	next := exitChangeReplaceIssue(t, c, 2)
	// these tables expose a partial copy even without configured segments
	next.local = new(srv6.LocalTable)
	next.entries = new(srv6.SteerTable)
	exitChangeReplaceAccept(t, c, next)
	exitChangeReplaceRead(t, c, 2)
}

func TestExitChangeReplaceObservers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &Client{requested: exitChangeReplaceList(t, 1), exitChange: 1}
		changed, finished := make(chan struct{}), make(chan struct{})
		c.SetReconciler(Reconciler{Reports: func() (kernel.ExitReport, uint64, <-chan struct{}, <-chan struct{}) {
			return kernel.ExitReport{}, 0, changed, finished
		}})
		first := exitChangeReplaceRead(t, c, 1)
		if first == changed || first == finished {
			t.Fatal("request shares a signal with the reconciler")
		}

		close(changed)
		changed = make(chan struct{})

		const observers = 16
		cancel := make(chan struct{})
		defer close(cancel)
		woke := make(chan struct{}, observers)
		for range observers {
			go func() {
				ch := exitChangeReplaceRead(t, c, 1)
				if ch != first {
					t.Error("observers received different replacement signals")
				}
				select {
				case _, ok := <-ch:
					if ok {
						t.Error("observer received a value on the replacement signal")
					}
					woke <- struct{}{}
				case <-cancel:
				}
			}()
		}
		synctest.Wait()
		next := exitChangeReplaceIssue(t, c, 2)
		synctest.Wait()
		if len(woke) != 0 {
			t.Fatalf("%d observers woke before acceptance", len(woke))
		}
		late := exitChangeReplaceRead(t, c, 1)
		if late != first {
			t.Fatal("late observer missed the current signal after issuance")
		}

		exitChangeReplaceAccept(t, c, next)
		synctest.Wait()
		if len(woke) != observers {
			t.Fatalf("acceptance woke %d of %d observers", len(woke), observers)
		}
		second := exitChangeReplaceRead(t, c, 2)
		exitChangeReplaceSignal(t, "late observer", late, true)
		if second == first {
			t.Fatal("second request reused the first signal")
		}

		next = exitChangeReplaceIssue(t, c, 3)
		exitChangeReplaceSignal(t, "second replacement", second, false)
		exitChangeReplaceAccept(t, c, next)
		third := exitChangeReplaceRead(t, c, 3)
		if third == first || third == second {
			t.Fatal("third request reused a prior signal")
		}
		exitChangeReplaceSignal(t, "first replacement", first, true)
		exitChangeReplaceSignal(t, "second replacement", second, true)
		exitChangeReplaceSignal(t, "report change", changed, false)
		exitChangeReplaceSignal(t, "completion", finished, false)
	})
}
