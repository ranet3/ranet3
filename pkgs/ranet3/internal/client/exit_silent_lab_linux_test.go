// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package client

import (
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/egress"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// pathSilent is the place of a fifth node, which the leaf dials and which carries nothing of the other four's
const pathSilent = pathWaypoint + 1

// silentLink is its veth pair to the leaf
var silentLink = labLink{places: [2]int{pathLeaf, pathSilent}, ends: [2]netip.Prefix{netip.MustParsePrefix("198.51.100.13/30"), netip.MustParsePrefix("198.51.100.14/30")}}

// silence has nothing the leaf and the fifth node send each other arrive from then on, with both links up: each takes the other to be at a
// hardware address no interface holds
func (lab *pathLab) silence(t *testing.T) {
	t.Helper()
	for side, place := range silentLink.places {
		other := 1 - side
		link := fmt.Sprintf("v%c%c", 'a'+place, 'a'+silentLink.places[other])
		if err := lab.nodes[place].ns.Do(func() error {
			out, err := exec.Command("ip", "neigh", "replace", silentLink.ends[other].Addr().String(), "lladdr", "02:00:00:00:00:01", "dev", link, "nud", "permanent").CombinedOutput()
			if err != nil {
				return fmt.Errorf("%w: %s", err, out)
			}
			return nil
		}); err != nil {
			t.Fatalf("silence %s: %v", link, err)
		}
	}
}

// lateFilter is the leaf's antispoof filter on a host that reads each request back that much later
type lateFilter struct {
	borderFilter
	late time.Duration
}

func (f lateFilter) Apply(ctx context.Context, cfg egress.Border) error {
	err := f.borderFilter.Apply(ctx, cfg)
	time.Sleep(f.late)
	return err
}

// a reload takes the leaf from the path to a to the one to b while its host sends, and changes something else beside that, for which it waits
// the change alone interrupts the host's traffic for as long as a pass takes, tens of milliseconds
// a peer that answers nothing any more has the reload wait for the whole grace of its session's close, whether the leaf no longer dials it or the
// trust document leaves it out, and the traffic goes on by b meanwhile
// the antispoof filter can still refuse the reload while it is read back, so the traffic waits for that one
// nothing leaves past the tun, whatever the reload waits for
func TestTUNExitSwitchBesideASilentPeer(t *testing.T) {
	const (
		// late is under the bound a reload gives the filter
		late = 2 * time.Second
		// prompt is far above what a pass takes and far under each wait here
		prompt = time.Second
	)
	silent := func(lab *pathLab) string { return "example/" + lab.nodes[pathSilent].name }
	for _, tc := range []struct {
		name string
		// begin readies the lab right before the reload, and change edits the file of the reload beside its exit
		begin  func(t *testing.T, lab *pathLab)
		change func(t *testing.T, lab *pathLab, cfg *config.Config)
		// waits is how long the reload waits at least, and interrupted how much of that the host's traffic waits as well
		waits, interrupted time.Duration
	}{
		{"nothing beside the exit", func(*testing.T, *pathLab) {}, func(*testing.T, *pathLab, *config.Config) {}, 0, 0},
		{"a silent peer no longer dialed", func(t *testing.T, lab *pathLab) { lab.silence(t) }, func(_ *testing.T, lab *pathLab, cfg *config.Config) {
			gone := identity.MustParse(silent(lab))
			cfg.Dial.To = slices.DeleteFunc(slices.Clone(cfg.Dial.To), func(to identity.Identity) bool { return to.Node() == gone })
		}, deleteGrace, 0},
		{"a silent peer the trust document leaves out", func(t *testing.T, lab *pathLab) { lab.silence(t) }, func(t *testing.T, lab *pathLab, cfg *config.Config) {
			held := lab.nodes[pathLeaf].client.serving.Load().held
			document := held.Verified.Payload.Document
			document.Nodes = slices.DeleteFunc(slices.Clone(document.Nodes), func(node trustdoc.Node) bool { return node.Name == silent(lab) })
			signedSuccessor(t, cfg.Auth.Trust, held, document)
		}, deleteGrace, 0},
		{"an antispoof filter read back late", func(_ *testing.T, lab *pathLab) {
			lab.nodes[pathLeaf].client.SetBorder(lateFilter{lab.borders[pathLeaf], late})
		}, func(_ *testing.T, _ *pathLab, cfg *config.Config) {
			cfg.Cap.Antispoof = &egress.Antispoof{Exempt: overlayOf("192.0.2.128/25")}
		}, late, late},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hosts := []netip.Addr{netip.MustParseAddr("192.0.2.5"), netip.MustParseAddr("3fff::5")}
			specs := append(pathSpecs(pathSIDA), labSpec{
				announce: []string{netip.PrefixFrom(hosts[0], 32).String(), netip.PrefixFrom(hosts[1], 128).String()},
				change:   func(cfg *config.Config) { cfg.Overlay = rulesOverlay },
			})
			specs[pathLeaf].dial = append(specs[pathLeaf].dial, pathSilent)
			lab := newPathLab(t, specs, silentLink)
			lab.startRoutes(t)
			pathFound(t, lab.nodes[pathLeaf], append(hosts, pathSIDA, pathSIDB, pathSIDW)...)
			waitFor(t, convergeBudget, "the path to a to be published", lab.published)
			traffic := lab.traffic(t, sendTagged)
			a, b := exitState{name: "a", unbound: "a", bound: "a"}, exitState{name: "b", unbound: "b", bound: "b"}
			traffic.arrive(t, a, 0)

			tc.begin(t, lab)
			bursts, asked, began := traffic.bursts.Load(), traffic.drained(t), time.Now()
			lab.change(t, func(cfg *config.Config) {
				cfg.Cap.Exit = labExitPath(*cfg.Cap.Exit, pathSIDB)
				tc.change(t, lab, cfg)
			})
			waited := time.Since(began)
			waitFor(t, convergeBudget, "the path to b to be published", lab.published)
			traffic.arrive(t, b, time.Since(traffic.start))
			traffic.finish()

			// last is when each kind of socket last sent what left by a, and first when it first sent what left by b
			last, first, left := map[exitKind]time.Duration{}, map[exitKind]time.Duration{}, map[string]int{}
			for _, s := range traffic.all() {
				if s.sent >= asked {
					left[s.place]++
				}
				switch at, ok := first[s.exitKind]; {
				case s.place == "a":
					last[s.exitKind] = max(last[s.exitKind], s.sent)
				case s.place == "b" && (!ok || s.sent < at):
					first[s.exitKind] = s.sent
				}
			}
			var interrupted time.Duration
			for _, kind := range exitKinds {
				interrupted = max(interrupted, first[kind]-last[kind])
			}
			t.Logf("the reload answered after %v, the host's traffic was interrupted for %v, and of about %d datagrams sent from the request on %v left by each uplink",
				waited.Round(time.Millisecond), interrupted.Round(time.Millisecond), (traffic.bursts.Load()-bursts)*int64(len(exitKinds)), left)
			if waited < tc.waits {
				t.Fatalf("setup: the reload answered after %v, want it to wait for %v, so this proves nothing", waited, tc.waits)
			}
			if interrupted < tc.interrupted || interrupted >= tc.interrupted+prompt {
				t.Errorf("the host's traffic was interrupted for %v while the reload waited, want from %v to under %v", interrupted, tc.interrupted, tc.interrupted+prompt)
			}
			if n := left[leafUplink]; n != 0 {
				t.Errorf("%d datagrams left by the leaf's own uplink", n)
			}
		})
	}
}
