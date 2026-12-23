// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

// unitStop is the time the service units give a stop, TimeoutStopSec in the NixOS module and ExitTimeOut in the darwin one
const unitStop = 30 * time.Second

// readbackBound is the time the pages give each request of the antispoof filter that a reload makes, stated here by itself so
// that a borderReloadTimeout of another length fails the tests that count in it
const readbackBound = 5 * time.Second

// bounded holds that ctx leaves a request of the filter that has just begun the whole of readbackBound and no more
func bounded(t *testing.T, ctx context.Context) {
	t.Helper()
	if deadline, set := ctx.Deadline(); !set || time.Until(deadline) != readbackBound {
		t.Errorf("a request of the filter ends after %s, bounded %t, want it bounded at %s", time.Until(deadline), set, readbackBound)
	}
}

// boundFilter is an antispoof filter whose host reads each request back as the bound of the reload that made it runs out
type boundFilter struct {
	*borderRecord
	t *testing.T
}

func (f boundFilter) Apply(ctx context.Context, cfg egress.Border) error {
	bounded(f.t, ctx)
	if err := f.borderRecord.Apply(context.Background(), cfg); err != nil {
		return err
	}
	<-ctx.Done()
	return nil
}

// a stop that finds a reload under way waits for each request the reload makes of the antispoof filter, 5 seconds where the
// host reads it back as its bound runs out: the one ahead of the table and the one behind it where the overlay moves under
// the reconciler, and the same 2 on the way back where the device then refuses the tun MTU
// both end inside the time the service units give a stop
// a stop that begins while the reload waits for one of them cuts none short, and the reload makes each one after it as well
// the reload the device refused closes no session and stops no dialer, so the stop's own closes are all that follow it
func TestStopBehindAReloadThatMovesItsOverlayEndsInsideTheUnitsStopTime(t *testing.T) {
	const (
		// applied is both requests, the session the reload no longer admits beside the dial it cancels, and the stop's own close and dial
		applied = 2*borderReloadTimeout + max(deleteGrace, canceledAuth) + deleteGrace + canceledAuth
		// refused is both requests, the 2 of the way back, and the stop's own close and dial
		refused = 4*borderReloadTimeout + deleteGrace + canceledAuth
	)
	before, after := overlayOf("198.51.100.0/24"), overlayOf("198.51.100.0/24", "203.0.113.0/24")
	old := &config.Config{Overlay: before}
	old.Cap.Table = &kernel.Table{}
	next := *old
	next.Overlay = after
	requested, err := prepareExit(old, nil, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	selected, err := prepareExit(&next, nil, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		// mtu has the device refuse the tun MTU behind the reload's last request
		mtu      bool
		requests int
		most     time.Duration
		// stated is most in seconds, which the constants it adds up are not to move
		stated time.Duration
	}{
		{"applied", false, 2, applied, 16 * time.Second},
		{"a refused tun mtu", true, 4, refused, 24 * time.Second},
	} {
		// steps runs a reload under reloadMu from its request ahead of the table on, in the order reloadFrom and finish take
		steps := func(t *testing.T, c *Client) {
			filter := boundFilter{&borderRecord{border: *old.Border()}, t}
			c.SetBorder(filter)
			c.SetReconciler(Reconciler{Table: func(kernel.Table, []schema.Prefix, []netip.Prefix) (<-chan error, error) {
				return answerOf(nil), nil
			}})
			c.Mesh, c.requested, c.exitChange = netstack.NewRoutesOnly(), requested, 1
			run := &reloadRun{oldView: &servingState{cfg: old}, cfg: &next, wait: c.ctx, behindStop: c.stopBegun.Load()}
			began := time.Now()
			err := c.beginTable(run, selected)
			if err == nil {
				err = c.borderBehind(run.border, old, &next, run.judged)
			}
			want := *next.Border()
			if err == nil && test.mtu {
				err, want = c.wayBack(run), *old.Border()
			}
			if waited, least := time.Since(began), time.Duration(test.requests)*borderReloadTimeout; waited < least {
				t.Errorf("the reload's %d requests of the filter took %s, want each waited for, %s in all", test.requests, waited, least)
			}
			if err == nil && !test.mtu {
				closes := c.sessions.sweep(nil, func() {
					c.sessions.trust = trustFunc(func(identity.Identity) (ed25519.PublicKey, error) { return nil, errors.New("no such node") })
				})
				awaitDropped := c.resyncPeers(run)
				closes()
				awaitDropped()
			}
			if got := filter.Capability(); err != nil || filter.calls() != test.requests || !sameBorder(got, want) {
				t.Errorf("the reload's steps answered %v after %d requests of the filter and left it on %v toward %v, want %d requests and %v",
					err, filter.calls(), kernel.SchemaPrefixes(got.Overlay), towardPrefixes(got), test.requests, kernel.SchemaPrefixes(want.Overlay))
			}
		}
		t.Run(test.name, func(t *testing.T) {
			if test.most != test.stated {
				t.Errorf("a stop behind a reload with %s adds up to %s, want %s", test.name, test.most, test.stated)
			}
			if test.most >= unitStop {
				t.Fatalf("a stop behind a reload with %s takes up to %s, not under the %s of the service units", test.name, test.most, unitStop)
			}
			var longest time.Duration
			for apart := time.Duration(0); apart <= fourthSend; apart += time.Second {
				if !t.Run(fmt.Sprint(apart), bubble.Run(func(t *testing.T) {
					took := stopBehindReload(t, func(c *Client) { steps(t, c) }, !test.mtu, apart, -1)
					if took > test.most {
						t.Errorf("the stop and the reload it found took %s, want %s at most", took, test.most)
					}
					longest = max(longest, took)
				})) {
					break
				}
			}
			if !t.Failed() && longest != test.most {
				t.Errorf("the longest took %s, want one that reaches the bound of %s", longest, test.most)
			}
			// the stop begins halfway into each request in turn
			for request := range test.requests {
				into := time.Duration(request)*borderReloadTimeout + borderReloadTimeout/2
				if !t.Run(fmt.Sprintf("begun %s into the requests", into), bubble.Run(func(t *testing.T) {
					if took := stopBehindReload(t, func(c *Client) { steps(t, c) }, !test.mtu, 0, into); took > test.most {
						t.Errorf("the stop and the reload it began in took %s, want %s at most", took, test.most)
					}
				})) {
					break
				}
			}
		})
	}
}

// stopBehindReload is how long a reload's steps and the stop that finds them holding the node take together, set up as
// stopBehind sets up a verb: the first session's next send is the latest the cap holds as the steps begin, and the
// second's check starts apart after the first's
// revokes says the steps close the first session and cancel a dial in its IKE_AUTH, which leaves the stop the second
// session and a dial of its own, where steps that revoke nothing leave it both sessions
// the daemon's stop begins into after the steps do where into is not negative, and once they have returned where it is
func stopBehindReload(t *testing.T, steps func(*Client), revokes bool, apart, into time.Duration) time.Duration {
	t.Helper()
	c, first := closingClient(t), quietSession(t)
	setServingConfig(c, &config.Config{})
	if _, adopted := c.sessions.adoptPreferred(t, "example/first:0@0", first, true, nil); !adopted {
		t.Fatal("the first session was not adopted")
	}
	if revokes {
		cancelInAuth(t, c)
	}
	first.Probe()
	ran := make(chan time.Duration, 1)
	start := time.Now().Add(fourthSend - (deleteGrace + deleteWaitCap - deleteAnswerMargin))
	go func() {
		time.Sleep(time.Until(start))
		c.reloadMu.Lock()
		steps(c)
		ran <- time.Since(start)
	}()
	if into >= 0 {
		go func() {
			time.Sleep(time.Until(start.Add(into)))
			c.MarkStopping()
		}()
	}
	time.Sleep(apart)
	second := quietSession(t)
	second.Probe()
	took := <-ran
	cancelInAuth(t, c)
	if _, adopted := c.sessions.adoptPreferred(t, "example/second:0@0", second, true, nil); !adopted {
		t.Fatal("the second session was not adopted")
	}
	stop := time.Now()
	limit := time.NewTimer(unitStop)
	defer limit.Stop()
	begun := make(chan struct{})
	c.MarkStopping()
	go func() {
		defer close(begun)
		c.BeginStop()
	}()
	err := waitForYield(c)
	c.reloadMu.Unlock()
	if err != nil {
		t.Errorf("could not observe BeginStop behind the reload (%v)", err)
	}
	select {
	case <-begun:
	case <-limit.C:
		t.Fatalf("BeginStop did not return within %s of MarkStopping", unitStop)
	}
	c.stopDialers()
	left := 2
	if revokes {
		left = 1
	}
	if closed := c.leave(); len(closed) != left {
		t.Errorf("the stop closed %v, want the %d sessions the reload left", closed, left)
	}
	return took + time.Since(stop)
}

// requestTime is how long the host of a timedFilter takes to read a request back, inside the bound of the reload that made it
const requestTime = borderReloadTimeout - time.Second

// timedFilter is a stepFilter each of whose requests, numbered from 1, is outstanding while during runs
type timedFilter struct {
	*stepFilter
	during func(ctx context.Context, request int)
}

func (f timedFilter) Apply(ctx context.Context, cfg egress.Border) error {
	if err := f.stepFilter.Apply(ctx, cfg); err != nil {
		return err
	}
	f.during(ctx, f.calls())
	return ctx.Err()
}

// a stop that begins while a reload waits for one of its requests of the antispoof filter cuts none short and adds nothing: the
// reload takes the steps it takes with no stop, waits for the filter's host and for nothing else, and leaves the filter on the
// policy of the file the node then serves, and BeginStop returns behind it
// the bubble's clock stands while BeginStop waits for reloadMu, so each request is met by a stop twice: marked halfway into it,
// with every request of the reload timed, and marked and begun, BeginStop at the end of the request's time with the request
// still outstanding, with those up to it timed
func TestStopDuringARequestOfTheFilterLeavesTheReloadAsItWas(t *testing.T) {
	before, after := overlayOf("198.51.100.0/24"), overlayOf("198.51.100.0/24", "203.0.113.0/24")
	both, moved := filterStep(before, after), tableStep(after)
	for _, test := range []struct {
		name string
		// refusal is the device error on an MTU change, nil when no change is requested
		refusal  error
		requests int
		steps    []string
	}{
		{"applied", nil, 2, []string{both, moved, filterStep(after)}},
		{"a refused tun mtu", errors.New("tun mtu refused"), 4,
			[]string{both, moved, filterStep(after), filterStep(after, before), tableStep(before), filterStep(before)}},
	} {
		// reload runs the reload with the stop marked in the request numbered marked and begun in the one numbered begun, in none where 0
		reload := func(marked, begun int) func(*testing.T) {
			return bubble.Run(func(t *testing.T) {
				c, path, reconciler, filter := stepNode(t, &kernel.Table{}, before)
				offSockets(c)
				reconciler.answers = []chan error{answerOf(nil), answerOf(nil)}
				served := c.config()
				next := *served
				next.Overlay = after
				if test.refusal != nil {
					refuseTUNMTU(t, c, &next, test.refusal, nil)
				}
				writeConfig(t, path, &next)
				var stopped chan struct{}
				c.SetBorder(timedFilter{filter, func(ctx context.Context, request int) {
					bounded(t, ctx)
					for half := 0; half < 2 && stopped == nil; half++ {
						select {
						case <-time.After(requestTime / 2):
						case <-ctx.Done():
						}
						if half == 0 && request == marked {
							c.MarkStopping()
						}
					}
					if request == begun {
						stopped = make(chan struct{})
						go func() {
							defer close(stopped)
							c.BeginStop()
						}()
						if err := waitForYield(c); err != nil {
							t.Errorf("could not observe BeginStop behind request %d of the reload (%v)", request, err)
						}
					}
					if err := ctx.Err(); err != nil {
						t.Errorf("request %d of the filter was ended with %v while its host had yet to read it back", request, err)
					}
				}})
				began := time.Now()
				err := c.ReloadFrom(path)
				took := time.Since(began)
				if stopped != nil {
					select {
					case <-stopped:
					case <-time.After(unitStop):
						t.Fatalf("BeginStop did not return within %s of the reload it waited for", unitStop)
					}
				}
				timed := cmp.Or(begun, test.requests)
				if want := time.Duration(timed) * requestTime; took != want {
					t.Errorf("the reload took %s, want the %s its first %d requests of the filter take and no more", took, want, timed)
				}
				serves := c.config()
				if !errors.Is(err, test.refusal) || (serves == served) != (err != nil) || c.ctx.Err() != nil {
					t.Fatalf("the reload answered %v, serves the file before %t and left the node ended with %v, want the answer %v and the node running",
						err, serves == served, c.ctx.Err(), test.refusal)
				}
				if got := filter.took(); !slices.Equal(got, test.steps) {
					t.Errorf("the reload took the steps\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(test.steps, "\n"))
				}
				if got := filter.Capability(); !sameBorder(got, *serves.Border()) {
					t.Errorf("the filter holds %v toward %v, want the policy of the file the node serves, inside %v alone",
						kernel.SchemaPrefixes(got.Overlay), towardPrefixes(got), kernel.SchemaPrefixes(serves.Overlay))
				}
			})
		}
		t.Run(test.name, func(t *testing.T) {
			t.Run("no stop", reload(0, 0))
			for request := range test.requests {
				t.Run(fmt.Sprintf("marked in request %d", request+1), reload(request+1, 0))
			}
			if t.Failed() {
				// a wait added to the reload never ends once BeginStop has the clock stand
				return
			}
			for request := range test.requests {
				t.Run(fmt.Sprintf("begun in request %d", request+1), reload(request+1, request+1))
			}
		})
	}
}
