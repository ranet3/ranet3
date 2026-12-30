// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

// counted matches the numbers that the kernel's listings count up or let run down
var counted = regexp.MustCompile(` expires [0-9]+sec|packets [0-9]+ bytes [0-9]+`)

// kernelState is the leaf's rules, routes and nf_tables, one line each under the command that lists it, less the link-local addresses that
// each link draws for itself
func (lab *pathLab) kernelState(t *testing.T) (state []string) {
	t.Helper()
	if err := lab.nodes[pathLeaf].ns.Do(func() error {
		for _, command := range []string{"ip -4 rule", "ip -6 rule", "ip -4 route show table all", "ip -6 route show table all", "nft list ruleset"} {
			args := strings.Fields(command)
			out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
			if err != nil {
				return fmt.Errorf("%s: %w: %s", command, err, out)
			}
			lines := slices.DeleteFunc(strings.Split(counted.ReplaceAllString(string(out), ""), "\n"), func(line string) bool {
				return strings.TrimSpace(line) == "" || strings.Contains(line, "fe80::")
			})
			if strings.Contains(command, "route") {
				slices.Sort(lines)
			}
			for _, line := range lines {
				state = append(state, command+": "+line)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return state
}

// reachesEach says that the mesh's table in the leaf's kernel holds a route to each address the other nodes announce, which the mesh's own table
// learns a pass earlier
func (lab *pathLab) reachesEach(t *testing.T) bool {
	t.Helper()
	var routes []kernelRoute
	if err := lab.nodes[pathLeaf].ns.Do(func() (err error) { routes, err = dumpRoutes(); return err }); err != nil {
		t.Fatalf("read the leaf's routes: %v", err)
	}
	addresses := []netip.Addr{pathSIDA, pathSIDAOutside, pathSIDB, pathSIDW}
	for _, place := range []int{pathExitA, pathExitB, pathWaypoint} {
		addresses = append(addresses, pathRouter[place][4], pathRouter[place][6])
	}
	return !slices.ContainsFunc(addresses, func(address netip.Addr) bool {
		return !slices.ContainsFunc(routes, func(route kernelRoute) bool {
			return route.table == kernel.DefaultTable && route.protocol == kernel.DefaultProtocol && route.kind == unix.RTN_UNICAST &&
				route.destination == netip.PrefixFrom(address, address.BitLen())
		})
	})
}

// holds fails the test unless the leaf's kernel comes to hold want and the leaf's tun steers as steering says
func (lab *pathLab) holds(t *testing.T, when string, want []string, steering *srv6.SteerTable) {
	t.Helper()
	waitFor(t, convergeBudget, when+" to be published", lab.published)
	var got []string
	for deadline := time.Now().Add(convergeBudget); ; time.Sleep(50 * time.Millisecond) {
		if got = lab.kernelState(t); slices.Equal(got, want) {
			break
		}
		if time.Now().After(deadline) {
			apart := func(from, less []string) []string {
				return slices.DeleteFunc(slices.Clone(from), func(line string) bool { return slices.Contains(less, line) })
			}
			t.Errorf("%s: the kernel lacks %q and holds %q beside what it holds without cap.exit", when, apart(want, got), apart(got, want))
			break
		}
	}
	if now := lab.nodes[pathLeaf].client.Mesh.Steering(); !steersAs(now, steering) {
		t.Errorf("%s: the tun steers by %+v, want %+v as without cap.exit", when, now, steering)
	}
}

// leaves fails the test unless what the leaf's host sends from an unbound socket leaves by its uplink, and what it sends from its overlay address
// by b, the mesh's own choice
func (lab *pathLab) leaves(t *testing.T, when string, next *int) {
	t.Helper()
	for p, got := range lab.send(t, next) {
		want := leafUplink
		if p.probe.socket == rulesFromOverlay {
			want = "b"
		}
		if got != want {
			t.Errorf("%s: %s from a socket %s to %s left by %s, want %s", when, p.protocol, p.probe.socket, p.probe.destination, got, want)
		}
	}
}

func (lab *pathLab) clearExit(t *testing.T) {
	t.Helper()
	leaf := lab.nodes[pathLeaf]
	leaf.client.reloadMu.Lock()
	if leaf.client.record.dir == "" {
		leaf.client.record.dir = t.TempDir()
	}
	leaf.client.reloadMu.Unlock()
	if err := leaf.ns.Do(func() error { _, err := leaf.client.ClearExit(context.Background()); return err }); err != nil {
		t.Fatalf("clear the exit: %v", err)
	}
}

// One host with no exit chosen and the same host without cap.exit hold the same rules, routes and nf_tables, steer the same and send the same way:
// at a start with an empty block, at one with a saved clear beside a default in the file, behind a reload that writes the block and behind
// a clear that leaves an exit. The state of an exit between them is another, so the comparison can tell.
func TestTUNNoExitChosenRoutesAsWithoutTheBlock(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("creating a tun needs root on linux")
	}
	states := exitStates()
	off, a := states[0], states[3]
	empty := exitState{name: "an empty block", block: &exitchoice.File{}}
	cleared := exitState{name: "a saved clear beside a default", block: a.block, saved: &exitchoice.Choice{Kind: "clear"}}
	var want []string
	var steering *srv6.SteerTable
	next := 0
	start := func(t *testing.T, state exitState) *pathLab {
		t.Helper()
		lab := newPathLab(t, startSpecs(state))
		lab.startRoutes(t)
		pathFound(t, lab.nodes[pathLeaf], pathSIDA, pathSIDB, pathSIDW, pathRouter[pathExitB][4], pathRouter[pathExitB][6])
		lab.awaitDefault(t)
		waitFor(t, convergeBudget, "the start to be published", lab.published)
		return lab
	}
	t.Run("without the block and by reloads", func(t *testing.T) {
		lab := start(t, off)
		waitFor(t, convergeBudget, "the mesh's own defaults in the leaf's table", func() bool { return exitDefaults(t, lab.nodes[pathLeaf].ns, true) })
		waitFor(t, convergeBudget, "every address of the mesh in the leaf's table", func() bool { return lab.reachesEach(t) })
		want, steering = lab.kernelState(t), lab.nodes[pathLeaf].client.Mesh.Steering()
		lab.leaves(t, "without cap.exit", &next)
		lab.reloadTo(t, empty)
		lab.holds(t, "a reload to an empty block", want, steering)
		lab.leaves(t, "behind a reload to an empty block", &next)
		lab.reloadTo(t, a)
		waitFor(t, convergeBudget, "a to be published", lab.published)
		if slices.Equal(lab.kernelState(t), want) || steersAs(lab.nodes[pathLeaf].client.Mesh.Steering(), steering) {
			t.Error("under an exit the kernel or the tun reads as without cap.exit, so this comparison proves nothing")
		}
		lab.clearExit(t)
		lab.holds(t, "a clear that leaves a", want, steering)
		lab.leaves(t, "behind a clear that leaves a", &next)
		lab.reloadTo(t, off)
		lab.holds(t, "a reload without the block", want, steering)
	})
	if want == nil {
		t.Fatal("nothing to compare a start with")
	}
	for _, state := range []exitState{empty, cleared} {
		t.Run("a start with "+state.name, func(t *testing.T) {
			lab := start(t, state)
			lab.holds(t, "a start with "+state.name, want, steering)
			lab.leaves(t, "behind a start with "+state.name, &next)
		})
	}
}

// The mesh's default can hold for the overlay's sources alone, as an exit announces it from its own transit prefix. With no exit chosen what the
// leaf's host sends from its overlay address takes it, ahead of a's default for every source, and the unbound socket keeps the uplink.
// It is of IPv6 alone, since cap.route announces no IPv4 route of a source.
func TestTUNNoExitChosenTakesADefaultOfTheOverlaysSourcesAlone(t *testing.T) {
	for _, state := range exitStates()[:2] {
		t.Run(state.name, func(t *testing.T) {
			specs := startSpecs(state)
			change := specs[pathExitB].change
			specs[pathExitB].change = func(cfg *config.Config) {
				change(cfg)
				cfg.Cap.Egress.Advertise = []schema.Prefix{schema.MustPrefix("0.0.0.0/0")}
				cfg.Cap.Route.Announce = append(cfg.Cap.Route.Announce, schema.Announce{Prefix: schema.MustPrefix("::/0"), From: schema.MustPrefix("3fff::/32")})
			}
			lab := newPathLab(t, specs)
			lab.startRoutes(t)
			lab.awaitDefault(t)
			waitFor(t, convergeBudget, "the start to be published", lab.published)
			waitFor(t, convergeBudget, "the default of the overlay's sources in the leaf's table", func() bool {
				return slices.ContainsFunc(lab.kernelState(t), func(line string) bool { return strings.Contains(line, "default from 3fff::/32 dev ") })
			})
			next := 0
			lab.leaves(t, state.name, &next)
		})
	}
}

// serves runs a service of the leaf's host on a wildcard TCP socket, which answers each line it is sent, until the test ends
func (lab *pathLab) serves(t *testing.T) (port uint16) {
	t.Helper()
	var listener net.Listener
	if err := lab.nodes[pathLeaf].ns.Do(func() (err error) { listener, err = net.Listen("tcp", ":0"); return err }); err != nil {
		t.Fatalf("listen at the leaf: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(labRetry))
				_, _ = io.CopyN(conn, conn, int64(len(exitMark)))
			}()
		}
	}()
	return uint16(listener.Addr().(*net.TCPAddr).Port)
}

// asksService sends a request from host to the leaf's overlay address of family at port and reads the answer of the service there
func asksService(t *testing.T, host *netnstest.Thread, family int, port uint16, patience time.Duration) error {
	t.Helper()
	var err error
	if doErr := host.Do(func() error {
		var conn net.Conn
		if conn, err = net.DialTimeout("tcp", netip.AddrPortFrom(rulesHost[family].own.Addr(), port).String(), patience); err != nil {
			return nil
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(patience))
		if _, err = conn.Write(exitMark); err != nil {
			return nil
		}
		answer := make([]byte, len(exitMark))
		if _, err = io.ReadFull(conn, answer); err == nil && string(answer) != string(exitMark) {
			err = fmt.Errorf("the service answers %q", answer)
		}
		return nil
	}); doErr != nil {
		t.Fatal(doErr)
	}
	return err
}

// The internet reaches a service at the leaf's overlay address through b, the exit the mesh selects. With no exit chosen the service answers as it
// does without cap.exit, since what the host sends from that address takes the mesh's default back. Under a held choice it does not answer.
func TestTUNServiceAtAnOverlayAddressAnswersWithNoExitChosen(t *testing.T) {
	states := exitStates()
	off, none, a, held := states[0], states[1], states[3], states[6]
	specs := startSpecs(off)
	change := specs[pathExitB].change
	specs[pathExitB].change = func(cfg *config.Config) {
		change(cfg)
		// b's entry chain passes a connection from the internet to an address of a none class alone
		for _, family := range []int{4, 6} {
			cfg.Cap.Egress.Translate = append(cfg.Cap.Egress.Translate, egress.Class{From: schema.PrefixFrom(rulesHost[family].own), To: egress.Translation{None: true}})
		}
	}
	lab := newPathLab(t, specs)
	lab.startRoutes(t)
	lab.awaitDefault(t)
	waitFor(t, convergeBudget, "the start to be published", lab.published)
	client := lab.far[pathExitB]
	if err := client.Do(func() error {
		var errs []error
		for _, family := range []int{4, 6} {
			own, gateway := rulesHost[family].own, pathUplinks[pathExitB][0][(family-4)/2].Addr()
			out, err := exec.Command("ip", fmt.Sprintf("-%d", family), "route", "replace", own.String(), "via", gateway.String()).CombinedOutput()
			if err != nil {
				errs = append(errs, fmt.Errorf("%w: %s", err, out))
			}
		}
		return errors.Join(errs...)
	}); err != nil {
		t.Fatalf("route the leaf's overlay addresses through b: %v", err)
	}
	port := lab.serves(t)
	answers := func(when string) {
		t.Helper()
		waitFor(t, convergeBudget, when+" to be published", lab.published)
		for _, family := range []int{4, 6} {
			if err := asksService(t, client, family, port, 5*time.Second); err != nil {
				t.Errorf("%s: the service at the overlay address does not answer over IPv%d: %v", when, family, err)
			}
		}
	}
	answers("without cap.exit")
	lab.reloadTo(t, none)
	answers("a block with no exit chosen")
	lab.reloadTo(t, a)
	waitFor(t, convergeBudget, "a to be published", lab.published)
	lab.clearExit(t)
	answers("a clear that leaves a")
	lab.reloadTo(t, held)
	waitFor(t, convergeBudget, "the held choice to be published", lab.published)
	for _, family := range []int{4, 6} {
		if err := asksService(t, client, family, port, time.Second); err == nil {
			t.Errorf("under a held choice the service at the overlay address answers over IPv%d", family)
		}
	}
}
