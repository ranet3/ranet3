// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package client

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/schema"
)

// change reloads the leaf with its configuration changed by change, waiting for no pass
func (lab *pathLab) change(t *testing.T, change func(*config.Config)) {
	t.Helper()
	leaf := lab.nodes[pathLeaf]
	cfg := *leaf.client.config()
	if cfg.Cap.Exit != nil {
		cfg.Cap.Exit = new(*cfg.Cap.Exit)
	}
	change(&cfg)
	writeConfig(t, leaf.configPath, &cfg)
	if err := leaf.ns.Do(func() error { return leaf.client.ReloadFrom(leaf.configPath) }); err != nil {
		t.Fatalf("reload the leaf: %v", err)
	}
}

// ip runs ip in the leaf's namespace and wakes the leaf's reconciler
func (lab *pathLab) ip(t *testing.T, args ...string) {
	t.Helper()
	if err := lab.nodes[pathLeaf].ns.Do(func() error {
		out, err := exec.Command("ip", args...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("ip %s: %w: %s", strings.Join(args, " "), err, out)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	lab.wake()
}

// wake has the leaf's reconciler run a pass
func (lab *pathLab) wake() { lab.routes.NetworkChanged(kernel.NetworkChange{}) }

// another program's route in the mesh's table at the key of one the mesh wants stays there, and the mesh leaves its own out
// at the key of a route the exit does not need, b's router-id, a change of exit from a to b goes in as with no such route
// at the key of the steered default of IPv6 a change back to a cannot, so the tun sends along neither, status gives a's path as waiting for that key,
// and the log says so once, until the other route goes
func TestTUNExitChangeBesideAnotherProgramsRoute(t *testing.T) {
	lab := startPathLab(t, pathSIDA)
	leaf := lab.nodes[pathLeaf]
	written := capturedLog(t)
	const says = "the tun waits for the reconciler to apply the exit asked for"
	next := 0
	lab.expect(t, &next, "a")
	skipped := func(want string) {
		t.Helper()
		waitFor(t, convergeBudget, "a pass to skip the mesh's route at "+want, func() bool {
			return leaf.client.Status().Kernel.Skipped == 1
		})
	}
	// the metric the mesh's IPv6 routes carry, so the route is at the same key
	foreign := func(verb string, route ...string) {
		t.Helper()
		lab.ip(t, slices.Concat([]string{"-6", "route", verb}, route, []string{"metric", "1024", "table", "200", "proto", "static"})...)
	}

	router := []string{pathRouter[pathExitB][6].String() + "/128", "dev", "lo"}
	foreign("replace", router...)
	skipped(router[0])
	lab.reload(t, pathSIDB)
	lab.expect(t, &next, "b")
	if got := written.count(says); got != 0 {
		t.Errorf("a change that needs no route at the other program's key was logged as waiting %d times", got)
	}
	foreign("del", router...)
	waitFor(t, convergeBudget, "the mesh's route to take its key back", func() bool { return leaf.client.Status().Kernel.Skipped == 0 })

	everything := []string{"unreachable", "default"}
	foreign("replace", everything...)
	skipped("::/0")
	lab.change(t, func(cfg *config.Config) { cfg.Cap.Exit = labExitPath(*cfg.Cap.Exit, pathSIDA) })
	const cause = "another route holds the key ::/0"
	waitFor(t, convergeBudget, "status to say what a's path waits for", func() bool {
		path := lab.path(t)
		return slices.Equal(path.SIDs, []string{pathSIDA.String()}) && path.State == "waiting" && path.Verdict == cause
	})
	// the tun refuses what the other program's route or the switch does not
	refusals := []string{"nowhere", string(rulesUnreachable), string(rulesSwitchRefused)}
	for p, got := range lab.send(t, &next) {
		if !slices.Contains(refusals, got) {
			t.Errorf("while a's path waits, %s from a socket %s to %s met %s, want a refusal", p.protocol, p.probe.socket, p.probe.destination, got)
		}
	}
	if got := written.lines(says); len(got) != 1 || !strings.Contains(got[0], cause) {
		t.Errorf("the log says what the change waits for in %q, want one line naming %q", got, cause)
	}
	foreign("del", everything...)
	waitFor(t, convergeBudget, "a's path up", func() bool { return lab.path(t).State == "up" })
	lab.expect(t, &next, "a")
}

// exitMark opens the payload of each of the sender's datagrams, which goes on with its socket and when it was sent
var exitMark = []byte("exit")

// exitSeen is one of the sender's datagrams on the far end of an uplink, sent and captured there that long after the sender's start
type exitSeen struct {
	exitKind
	sent, captured time.Duration
	place          string
}

// exitDefault is the exit the leaf's mesh had its own default of family lead to from since on, empty where it had none
type exitDefault struct {
	family int
	since  time.Duration
	by     string
}

func (d exitDefault) String() string { return fmt.Sprintf("%q since %v", d.by, d.since) }

// exitKind is a kind of socket the sender sends from
type exitKind struct {
	family int
	// bound says that it is bound to the overlay address, and uplink that it is bound to the uplink's. connected says that it was connected
	// while an exit stood, which gave it the overlay address for as long as it is open
	bound, uplink, connected bool
}

func (s exitKind) String() string {
	switch {
	case s.bound:
		return fmt.Sprintf("IPv%d from the overlay address", s.family)
	case s.uplink:
		return fmt.Sprintf("IPv%d from the uplink's address", s.family)
	case s.connected:
		return fmt.Sprintf("IPv%d connected under an exit", s.family)
	}
	return fmt.Sprintf("IPv%d unbound", s.family)
}

func (s exitKind) payload(start time.Time) []byte {
	out := append(slices.Clone(exitMark), 0)
	switch {
	case s.bound:
		out[len(exitMark)] = 1
	case s.uplink:
		out[len(exitMark)] = 2
	case s.connected:
		out[len(exitMark)] = 3
	}
	return binary.BigEndian.AppendUint64(out, uint64(time.Since(start)))
}

func exitSentAt(raw []byte) (seen exitSeen, ok bool) {
	header := 0
	switch {
	case len(raw) >= 20 && raw[0]>>4 == 4 && raw[9] == unix.IPPROTO_UDP:
		header, seen.family = int(raw[0]&15)*4+8, 4
	case len(raw) >= 40 && raw[0]>>4 == 6 && raw[6] == unix.IPPROTO_UDP:
		header, seen.family = 48, 6
	default:
		return exitSeen{}, false
	}
	if len(raw) < header+len(exitMark)+9 || !bytes.HasPrefix(raw[header:], exitMark) {
		return exitSeen{}, false
	}
	payload := raw[header+len(exitMark):]
	seen.bound, seen.uplink, seen.connected = payload[0] == 1, payload[0] == 2, payload[0] == 3
	seen.sent = time.Duration(binary.BigEndian.Uint64(payload[1:]))
	return seen, true
}

// exitTraffic records the datagrams the leaf's host sends without a pause and the uplink each one left by
type exitTraffic struct {
	start          time.Time
	taken, refused atomic.Int64
	// bursts counts the rounds of the sender, and began is when sendKinds began the one it is at, since start
	bursts, began atomic.Int64
	// finish ends the sender and the captures, once
	finish func()
	// leaf is the client whose tun takes what is sent. drains counts the drains of that tun it began, and its reloadMu guards the count
	leaf   *Client
	drains int

	mu       sync.Mutex
	seen     []exitSeen
	defaults []exitDefault
}

func (e *exitTraffic) count(err error) {
	if err != nil {
		e.refused.Add(1)
	} else {
		e.taken.Add(1)
	}
}

func (e *exitTraffic) all() []exitSeen {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.seen)
}

// eventLag bounds how long behind a change of the mesh's default its event is told, since the speaker tells of a route it has written
const eventLag = 20 * time.Millisecond

// chose lists what the leaf's mesh had its own default of family lead to at any time between from and to
func (e *exitTraffic) chose(family int, from, to time.Duration) (chosen []exitDefault) {
	e.mu.Lock()
	defer e.mu.Unlock()
	until := time.Duration(math.MaxInt64)
	for _, d := range slices.Backward(e.defaults) {
		if d.family != family {
			continue
		}
		if d.since-eventLag <= to && until >= from {
			chosen = append(chosen, d)
		}
		until = d.since
	}
	slices.Reverse(chosen)
	return chosen
}

// atA is how long the leaf's mesh had its own default of family lead to a, up to now while it still does
func (e *exitTraffic) atA(family int) (all time.Duration) {
	e.mu.Lock()
	defer e.mu.Unlock()
	until := time.Since(e.start)
	for _, d := range slices.Backward(e.defaults) {
		if d.family != family {
			continue
		}
		if d.by == "a" {
			all += until - d.since
		}
		until = d.since
	}
	return all
}

// followDefaults keeps each choice the leaf's mesh makes for its own default until the function it returns is called. It leads to b
// by b's own session, and to a by the waypoint's, which has no other exit
func (lab *pathLab) followDefaults(t *testing.T, e *exitTraffic) func() {
	t.Helper()
	families := map[string]int{"0.0.0.0/0": 4, "::/0": 6}
	keep := func(route, peer string, since time.Duration) {
		d := exitDefault{family: families[route], since: since}
		for by, place := range map[string]int{"a": pathWaypoint, "b": pathExitB} {
			if strings.HasPrefix(peer, "example/"+lab.nodes[place].name+":") {
				d.by = by
			}
		}
		e.mu.Lock()
		defer e.mu.Unlock()
		e.defaults = append(e.defaults, d)
	}
	_, choices := e.leaf.events.Subscribe(func(kind, _ string, attrs []slog.Attr) bool {
		return (kind == "babel.route.selected" || kind == "babel.route.retracted") && slices.ContainsFunc(attrs, func(a slog.Attr) bool {
			return a.Key == "route" && families[a.Value.String()] != 0
		})
	}, 0)
	for _, line := range e.leaf.Mesh.Routes.Debug() {
		if route, peer, ok := strings.Cut(line, " via "); ok && families[route] != 0 {
			keep(route, peer, 0)
		}
	}
	return keepEvents(t.Errorf, choices, func(told control.Event) { keep(told.Attrs["route"], told.Peer, told.At.Sub(e.start)) })
}

// keepEvents hands each event of choices to keep until the function it returns is called. Each run of events the queue refused is a failure, also
// one behind the last event told, since a record that misses the end of a default has it stand for good
func keepEvents(fails func(format string, args ...any), choices *events.Subscription, keep func(control.Event)) (stop func()) {
	const untold = "%d changes of the mesh's default went untold"
	var following sync.WaitGroup
	following.Go(func() {
		for told := range choices.C() {
			if told.Dropped != 0 {
				fails(untold, told.Dropped)
			}
			keep(told.Event)
		}
	})
	return func() {
		choices.Close()
		following.Wait()
		if dropped := choices.Dropped(); dropped != 0 {
			fails(untold+", behind the last one told", dropped)
		}
	}
}

// A hole in the record of the mesh's default fails the test that reads it, ahead of a later event and behind the last one
func TestRecordOfTheDefaultTellsOfEachHole(t *testing.T) {
	const lost = 3
	for name, later := range map[string]bool{"ahead of a later event": true, "behind the last one": false} {
		t.Run(name, func(t *testing.T) {
			bus := events.New()
			_, choices := bus.Subscribe(func(string, string, []slog.Attr) bool { return true }, 0)
			var told []string
			kept, held := 0, make(chan struct{})
			stop := keepEvents(func(format string, args ...any) { told = append(told, fmt.Sprintf(format, args...)) }, choices,
				func(control.Event) { <-held; kept++ })
			taken := func() bool { return len(choices.C()) == 0 }
			emit := func(n int) {
				for range n {
					bus.Emit("babel.route.selected", "")
				}
			}
			emit(1)
			waitFor(t, convergeBudget, "the first event to be taken", taken)
			emit(cap(choices.C()) + lost)
			close(held)
			want := 1 + cap(choices.C())
			if later {
				waitFor(t, convergeBudget, "the queue to be read", taken)
				emit(1)
				want++
			}
			stop()
			if kept != want || len(told) != 1 || !strings.HasPrefix(told[0], fmt.Sprintf("%d changes ", lost)) {
				t.Errorf("%d events were kept and the record told of %q, want %d and one hole of %d", kept, told, want, lost)
			}
		})
	}
}

// capturedAt is when the kernel took a datagram for a capture with SO_TIMESTAMPNS, by the control message beside it
func capturedAt(oob []byte) (time.Time, error) {
	messages, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return time.Time{}, err
	}
	for _, m := range messages {
		if m.Header.Level == unix.SOL_SOCKET && m.Header.Type == unix.SCM_TIMESTAMPNS && len(m.Data) >= 16 {
			return time.Unix(int64(binary.NativeEndian.Uint64(m.Data)), int64(binary.NativeEndian.Uint64(m.Data[8:]))), nil
		}
	}
	return time.Time{}, errors.New("no time stands beside a datagram")
}

// traffic runs send in the leaf's namespace until the test ends or finish is called, and reads the capture of each uplink meanwhile
func (lab *pathLab) traffic(t *testing.T, send func(e *exitTraffic, stop *atomic.Bool) error) *exitTraffic {
	t.Helper()
	places := map[string]int{"a": pathExitA, "b": pathExitB, "the leaf": pathLeaf}
	for name, place := range places {
		if err := unix.SetsockoptInt(lab.captures[place], unix.SOL_SOCKET, unix.SO_TIMESTAMPNS, 1); err != nil {
			t.Fatalf("have the capture of %s give times: %v", name, err)
		}
	}
	leaf := lab.nodes[pathLeaf].client
	e := &exitTraffic{start: time.Now(), leaf: leaf}
	leaf.reloadMu.Lock()
	leaf.drainTUN = func() (<-chan struct{}, func() error) {
		e.drains++
		return leaf.Mesh.Drain()
	}
	leaf.reloadMu.Unlock()
	lab.reports.note(func() time.Duration { return time.Duration(e.began.Load()) })
	stopFollowing := lab.followDefaults(t, e)
	var stopSending, stopReading atomic.Bool
	var sending, reading sync.WaitGroup
	for name, place := range places {
		reading.Go(func() {
			buf, oob := make([]byte, 1<<16), make([]byte, 128)
			for {
				n, beside, _, _, err := unix.Recvmsg(lab.captures[place], buf, oob, 0)
				switch {
				case errors.Is(err, unix.EINTR):
				case errors.Is(err, unix.EAGAIN):
					if stopReading.Load() {
						return
					}
				case err != nil:
					t.Errorf("read the capture of %s: %v", name, err)
					return
				default:
					if seen, ok := exitSentAt(buf[:n]); ok {
						at, err := capturedAt(oob[:beside])
						now := time.Now()
						// how long it lay in the capture until this reader came to it, by the wall clock of the kernel's stamp
						lay := now.Sub(at)
						if err != nil || lay < 0 {
							t.Errorf("a datagram of %s was captured %v before it was read: %v", name, lay, err)
							return
						}
						seen.place, seen.captured = name, now.Sub(e.start)-lay
						e.mu.Lock()
						e.seen = append(e.seen, seen)
						e.mu.Unlock()
					}
				}
			}
		})
	}
	runner := netnstest.JoinThread(t, lab.nodes[pathLeaf].ns.Path)
	sending.Go(func() {
		if err := runner.Do(func() error { return send(e, &stopSending) }); err != nil {
			t.Errorf("the sender: %v", err)
		}
	})
	e.finish = sync.OnceFunc(func() {
		stopSending.Store(true)
		sending.Wait()
		stopReading.Store(true)
		reading.Wait()
		stopFollowing()
	})
	t.Cleanup(e.finish)
	return e
}

// published says that the leaf's tun follows the exit asked for and the last pass verified its table
func (lab *pathLab) published() bool {
	c := lab.nodes[pathLeaf].client
	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()
	return c.pending == nil && !c.steeringPending && c.settled && c.readExit().verified
}

// sendMarked sends UDP of both families to the internet until stop: each burst from one unconnected and one connected socket held throughout,
// and every fifth from a new one, unbound or bound to the overlay address in turn. It counts the sends the kernel took and those it refused
func sendMarked(e *exitTraffic, stop *atomic.Bool) error {
	send := func(kind exitKind, fd int, to unix.Sockaddr) {
		var err error
		if to == nil {
			_, err = unix.Write(fd, kind.payload(e.start))
		} else {
			err = unix.Sendto(fd, kind.payload(e.start), 0, to)
		}
		e.count(err)
	}
	domain := map[int]int{4: unix.AF_INET, 6: unix.AF_INET6}
	open := func(family int) (int, error) {
		return unix.Socket(domain[family], unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	}
	type socket struct {
		kind exitKind
		fd   int
		to   unix.Sockaddr
	}
	var held []socket
	defer func() {
		for _, s := range held {
			_ = unix.Close(s.fd)
		}
	}()
	for _, family := range []int{4, 6} {
		to := rulesSockaddr(pathInternet[family], rulesDiscard)
		for _, connected := range []bool{false, true} {
			fd, err := open(family)
			if err != nil {
				return err
			}
			s := socket{exitKind{family: family, connected: connected}, fd, to}
			held = append(held, s)
			if connected {
				if err := unix.Connect(fd, to); err != nil {
					return err
				}
				held[len(held)-1].to = nil
			}
		}
	}
	for burst := 0; !stop.Load(); burst++ {
		for _, s := range held {
			send(s.kind, s.fd, s.to)
		}
		if burst%5 == 0 {
			for _, family := range []int{4, 6} {
				fd, err := open(family)
				if err != nil {
					return err
				}
				kind := exitKind{family: family, bound: burst%10 == 0}
				if kind.bound {
					if err := unix.Bind(fd, rulesSockaddr(rulesHost[family].own.Addr(), 0)); err != nil {
						_ = unix.Close(fd)
						return err
					}
				}
				send(kind, fd, rulesSockaddr(pathInternet[family], rulesDiscard))
				_ = unix.Close(fd)
			}
		}
		e.bursts.Add(1)
		time.Sleep(time.Millisecond)
	}
	return nil
}

// exitPhase is one change under the sender. A datagram sent before published may leave by the exit before the change or by the new one,
// and one sent after it, until the next change is asked for, by the new one alone. Both are out of no uplink where want or was is empty
type exitPhase struct {
	name, was, want  string
	asked, published time.Duration
}

// carries is the uplink of what kind sends while the exit of a phase is by. Direct egress leaves what the overlay address sends to the mesh's
// own choice, which is b, an open connection from that address among it
func (exitPhase) carries(by string, kind exitKind) string {
	if by == leafUplink && (kind.bound || kind.connected) {
		return "b"
	}
	return by
}

// the leaf's host sends without a pause while its exit changes: from path to path, to a longer one and back, to a smaller link.mtu and a larger, to the mesh's own choice,
// into a choice held and out of it, to direct egress and back, and to a path whose exit is gone and comes back
// each datagram carries when it was sent, so none is judged by how long the mesh or a capture took to deliver it
// none leaves by an uplink neither the exit before a change nor the new one uses, and none sent after the publication leaves by any but the new one's
// the tun runs the MTU each change leaves room for once it is published, a larger one among them
func TestTUNExitSenderThroughEachChange(t *testing.T) {
	const steady = 500 * time.Millisecond
	lab := startPathLab(t, pathSIDA)
	leaf := lab.nodes[pathLeaf]
	c := leaf.client
	traffic := lab.traffic(t, sendMarked)
	start := traffic.start
	tun := func() (mtu int) {
		t.Helper()
		if err := leaf.ns.Do(func() error { mtu = linkMTU(t, c.Mesh.Name); return nil }); err != nil {
			t.Fatal(err)
		}
		return mtu
	}
	var phases []exitPhase
	was := "a"
	step := func(name, want string, act func()) {
		t.Helper()
		phase := exitPhase{name: name, was: was, want: want, asked: traffic.drained(t)}
		act()
		waitFor(t, convergeBudget, name+" to be published", lab.published)
		phase.published = time.Since(start)
		phases, was = append(phases, phase), want
		c.reloadMu.Lock()
		size := c.tunBudget
		c.reloadMu.Unlock()
		if got := tun(); got != size {
			t.Errorf("%s: the tun runs an MTU of %d once the change is published, want %d", name, got, size)
		}
		time.Sleep(steady)
		// a sender that stalled throughout has sent again behind this
		traffic.sent(t)
	}
	paths := map[string][]schema.Addr{
		"a":     {schema.AddrFrom(pathSIDA)},
		"b":     {schema.AddrFrom(pathSIDB)},
		"far-a": {schema.AddrFrom(pathSIDW), schema.AddrFrom(pathSIDA)},
	}
	pick := func(name string) func() {
		return func() {
			t.Helper()
			lab.change(t, func(cfg *config.Config) {
				cfg.Cap.Exit.Paths, cfg.Cap.Exit.Fallback, cfg.Cap.Exit.Default = paths, nil, &name
			})
		}
	}
	link := func(mtu int) func() {
		return func() { t.Helper(); lab.change(t, func(cfg *config.Config) { cfg.Link.MTU = uint16(mtu) }) }
	}
	record := c.record
	choose := func(saved *exitchoice.Choice) {
		c.reloadMu.Lock()
		defer c.reloadMu.Unlock()
		c.record = record
		c.record.saved = saved
	}

	step("a under its own name", "a", pick("a"))
	step("a to b", "b", pick("b"))
	step("b to a through the waypoint", "a", pick("far-a"))
	waitFor(t, convergeBudget, "b's default to be the leaf's better", func() bool {
		return slices.ContainsFunc(c.Mesh.Routes.Debug(), func(line string) bool {
			return strings.HasPrefix(line, "0.0.0.0/0 via example/"+lab.nodes[pathExitB].name+":")
		})
	})
	step("a path to the mesh's own choice", "b", pick("auto"))
	step("the mesh's own choice to a", "a", pick("a"))
	full := c.config().Link.SessionMTU()
	step("a smaller link.mtu", "a", link(full-40))
	smaller := tun()
	step("a larger link.mtu", "a", link(full))
	if larger := tun(); larger != smaller+40 {
		t.Errorf("the tun grew from %d to %d with link.mtu 40 larger", smaller, larger)
	}
	choose(&exitchoice.Choice{Kind: "path", Name: "gone"})
	step("a to a choice held", "", pick("a"))
	choose(nil)
	step("a choice held to b", "b", pick("b"))
	step("b to direct egress", "the leaf", func() {
		lab.change(t, func(cfg *config.Config) { cfg.Cap.Exit.Default, cfg.Cap.Exit.Fallback = nil, new("uplink") })
	})
	step("direct egress to a", "a", pick("a"))
	lab.exits[pathExitB].SetEnabled(false)
	waitFor(t, convergeBudget, "the leaf to lose b's SID", func() bool { return pathLost(leaf, pathSIDB) })
	step("a to b while b is gone", "", pick("b"))
	step("b is back", "b", func() {
		lab.exits[pathExitB].SetEnabled(true)
		pathFound(t, leaf, pathSIDB)
		waitFor(t, convergeBudget, "the path to b up", func() bool { return lab.path(t).State == "up" })
	})
	traffic.finish()
	seen := traffic.all()
	t.Logf("the kernel took %d sends and refused %d, and %d reached an uplink", traffic.taken.Load(), traffic.refused.Load(), len(seen))

	for i, phase := range phases {
		type way struct {
			exitKind
			place string
		}
		during, after := map[way]int{}, map[way]int{}
		for _, s := range seen {
			switch {
			case s.sent < phase.asked || i+1 < len(phases) && s.sent >= phases[i+1].asked:
			case s.sent < phase.published:
				during[way{s.exitKind, s.place}]++
			default:
				after[way{s.exitKind, s.place}]++
			}
		}
		t.Logf("%-32s published in %s, by socket and uplink %v before that and %v after", phase.name, (phase.published - phase.asked).Round(time.Millisecond), during, after)
		for by, n := range during {
			if was, want := phase.carries(phase.was, by.exitKind), phase.carries(phase.want, by.exitKind); by.place != was && by.place != want {
				t.Errorf("%s: %d datagrams of %s sent while it went in left %s's uplink, want %q or %q", phase.name, n, by.exitKind, by.place, was, want)
			}
		}
		for by, n := range after {
			if want := phase.carries(phase.want, by.exitKind); by.place != want {
				t.Errorf("%s: %d datagrams of %s sent after its publication left %s's uplink, want %q", phase.name, n, by.exitKind, by.place, want)
			}
		}
		for _, kind := range append(slices.Clone(exitKinds), exitKind{family: 4, connected: true}, exitKind{family: 6, connected: true}) {
			if want := phase.carries(phase.want, kind); want != "" && after[way{kind, want}] == 0 {
				t.Errorf("%s: no datagram of %s sent after its publication left %s's uplink, so this proves nothing of it", phase.name, kind, want)
			}
		}
	}
}
