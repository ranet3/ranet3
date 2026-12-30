// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build darwin && !ios

package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netstack"
)

// automaticExit is a cap.exit whose default is the mesh's own choice, without the kill switch
const automaticExit = "{default: auto, fallback: uplink}"

// savedClear is a state directory that holds the choice of ranet3 exit clear
func savedClear(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if ok, err := exitchoice.Save(dir, exitchoice.Choice{Kind: "clear"}, time.Now()); err != nil || !ok {
		t.Fatalf("save a clear: %v, %v", ok, err)
	}
	return dir
}

// state is each route and each address the recorded machine holds, one line each in one order
func (k *recordedKernel) state() (state []string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	for held := range k.held {
		state = append(state, fmt.Sprintf("route %+v", held))
	}
	for index, addresses := range k.assigned {
		for _, address := range addresses {
			state = append(state, fmt.Sprintf("address %s on %d", address, index))
		}
	}
	slices.Sort(state)
	return state
}

// One Mac with no exit chosen and the same Mac without cap.exit hold the same routes and addresses and steer the same: at a start with an empty
// block, at one with a saved clear beside a default in the file, behind a reload that writes the block, behind a clear that leaves an exit
// and behind a reload that keeps that clear. The mesh announces a default of each family and one for the overlay's sources alone.
func TestNoExitChosenRoutesAsWithoutTheBlockOnTheRecordedHost(t *testing.T) {
	default4 := netip.MustParsePrefix("0.0.0.0/0")
	start := func(t *testing.T, exit, dir string) *daemon {
		t.Helper()
		d := startDaemonFrom(t, exit, dir, recordedHost(t))
		followsExit(t, d.node)
		d.live(t)
		d.announce(default4)
		d.announce(capturingPrefix)
		d.node.Mesh.Routes.Set(daemonOverlay[0], capturingPrefix, &netstack.Peer{ID: "peer"})
		return d
	}
	published := func(d *daemon) func() bool { return func() bool { return d.node.seeExit().inPlace() } }

	off := start(t, "", t.TempDir())
	waitForKernel(t, "the mesh's own defaults and the overlay's holds reach the kernel", func() bool {
		_, scoped4 := off.host.installed(default4)
		_, scoped6 := off.host.installed(capturingPrefix)
		return scoped4 && scoped6 && off.dressed() && slices.Equal(off.host.loopRejects(), loopSorted(daemonOverlay))
	})
	before := off.routes.Stats().At
	waitForKernel(t, "a pass behind them", func() bool { return off.routes.Stats().At.After(before) })
	want, steering := off.host.state(), off.node.Mesh.Steering()
	holds := func(t *testing.T, d *daemon, when string) {
		t.Helper()
		waitForKernel(t, when+" is in place", published(d))
		var got []string
		for deadline := time.Now().Add(bareBudget); ; time.Sleep(barePoll) {
			if got = d.host.state(); slices.Equal(got, want) {
				break
			}
			if time.Now().After(deadline) {
				t.Errorf("%s: the Mac holds %q, want %q as without cap.exit", when, got, want)
				break
			}
		}
		if now := d.node.Mesh.Steering(); !steersAs(now, steering) {
			t.Errorf("%s: the tun steers by %+v, want %+v as without cap.exit", when, now, steering)
		}
	}
	reload := func(t *testing.T, d *daemon, exit string) {
		t.Helper()
		d.file.exit = exit
		d.file.write(t, exit != "")
		if err := d.node.ReloadFrom(d.file.path); err != nil {
			t.Fatalf("reload to cap.exit %q: %v", exit, err)
		}
	}

	reload(t, off, "{}")
	holds(t, off, "a reload to an empty block")
	reload(t, off, automaticExit)
	waitForKernel(t, "the exit is in place", published(off))
	if slices.Equal(off.host.state(), want) {
		t.Error("under an exit the Mac holds what it holds without cap.exit, so this comparison proves nothing")
	}
	if _, err := off.node.ClearExit(context.Background()); err != nil {
		t.Fatalf("clear the exit: %v", err)
	}
	holds(t, off, "a clear that leaves an exit")
	reload(t, off, automaticExit)
	holds(t, off, "a reload that keeps the clear")
	reload(t, off, "")
	holds(t, off, "a reload without the block")

	t.Run("a start with an empty block", func(t *testing.T) {
		holds(t, start(t, "{}", t.TempDir()), "the start")
	})
	t.Run("a start with a saved clear beside a default", func(t *testing.T) {
		holds(t, start(t, automaticExit, savedClear(t)), "the start")
	})
}

// A failed mesh's stop leaves the kill switch's rejects on lo0, as a kill does. A start with no exit chosen deletes them as one without cap.exit
// does, and leaves another program's reject of their shape alone.
func TestStartWithNoExitChosenTakesTheRejectsOfAFailedRun(t *testing.T) {
	for _, next := range []struct {
		name, exit string
		cleared    bool
	}{
		{"without the block", "", false},
		{"an empty block", "{}", false},
		{"a saved clear beside the kill switch", "{default: auto, fallback: none}", true},
	} {
		t.Run(next.name, func(t *testing.T) {
			host := recordedHost(t)
			host.hold(recordedRoute{destination: anotherReject, index: host.loopback, gateway: netip.MustParseAddr("127.0.0.1"), reject: true})
			failed := startDaemonWith(t, "{default: auto, fallback: none}", host)
			left := loopSorted(switchKeys, []netip.Prefix{anotherReject})
			waitForKernel(t, "the rejects and the holds reach lo0", func() bool { return slices.Equal(host.loopRejects(), loopSorted(left, daemonOverlay)) })
			failed.end(kernel.ErrMeshFailed)
			if got := host.loopRejects(); !slices.Equal(got, left) {
				t.Fatalf("the failed mesh's stop left lo0's rejects at %v, want %v", got, left)
			}
			dir := t.TempDir()
			if next.cleared {
				dir = savedClear(t)
			}
			startDaemonFrom(t, next.exit, dir, host)
			waitForKernel(t, "the start takes the rejects and leaves the other program's", func() bool {
				return slices.Equal(host.loopRejects(), loopSorted([]netip.Prefix{anotherReject}, daemonOverlay))
			})
		})
	}
}

// The addresses of the test below, documentation prefixes all of them: the overlay, the node's own in it, and the client's on the internet
var (
	answerOverlay = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("3fff::/20")}
	answerOwn     = []netip.Prefix{netip.MustParsePrefix("203.0.113.202/32"), netip.MustParsePrefix("3fff:a::202/128")}
	answerClient  = []netip.Addr{netip.MustParseAddr("198.51.100.9"), netip.MustParseAddr("2001:db8:200::9")}
)

// answerNIC is the one interface of the client's stack
const answerNIC tcpip.NICID = 1

// answerFile writes the file of a node on a real utun with exit as its cap.exit, none where exit is empty
func answerFile(t *testing.T, dir, exit string, port uint16) (path string) {
	t.Helper()
	if exit != "" {
		exit = "  exit: " + exit + "\n"
	}
	path = filepath.Join(dir, "config.yaml")
	body := fmt.Sprintf(`node: example/laptop
overlay: [%q, %q]
auth:
  keys: [%s]
  trust: %s
  authority: [%q]
link:
  port: %d
  listen: true
  endpoints:
    - serial: "0"
      family: ip4
cap:
%s  route:
    announce: [%q, %q]
  table:
    localize: true
    reconcile: 1s
`, answerOverlay[0], answerOverlay[1], filepath.Join(dir, "key.pem"), filepath.Join(dir, "trust.cose"), syntheticAuthority(t), port, exit, answerOwn[0], answerOwn[1])
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// startAnswering runs a node without cap.exit on a real utun, a session counting as live, whose mesh has a default of each family by far
func startAnswering(t *testing.T, far *answerFar) (u *utunNode, reload func(exit string)) {
	t.Helper()
	keepSwitchRejects(t)
	dir, port := t.TempDir(), freeUDPPort(t)
	path := answerFile(t, dir, "", port)
	writeDaemonIdentity(t, filepath.Join(dir, "key.pem"), filepath.Join(dir, "trust.cose"), port)
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("the configuration this test writes does not load: %v", err)
	}
	node, err := New(cfg, t.TempDir(), events.New())
	if err != nil {
		t.Fatalf("start a node on a utun: %v", err)
	}
	table, err := node.StartupTable()
	if err != nil {
		node.Close()
		t.Fatal(err)
	}
	rt := node.KernelRuntime()
	rt.Sessions = func() int { return 1 }
	routes, err := kernel.New(*table, rt, node.Mesh.Routes)
	if err != nil {
		node.Close()
		t.Fatalf("the reconciler this node described was refused: %v", err)
	}
	node.SetReconciler(ReconcilerOf(routes))
	far.serves(t, node.Mesh)
	u = runUTUN(t, node, routes)
	return u, func(exit string) {
		t.Helper()
		answerFile(t, dir, exit, port)
		if err := node.ReloadFrom(path); err != nil {
			t.Fatalf("reload to cap.exit %q: %v", exit, err)
		}
	}
}

// answerFar is a client on the internet behind the exit the mesh selects: a TCP stack of its own that takes what the node sends the exit's peer
// and whose packets reach the node as that peer's
type answerFar struct {
	stack *stack.Stack
	link  *channel.Endpoint
	peer  *netstack.Peer
}

func newAnswerFar(t *testing.T) *answerFar {
	t.Helper()
	far := &answerFar{
		link: channel.New(256, netstack.DefaultMTU, ""),
		stack: stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
		}),
	}
	t.Cleanup(func() {
		far.stack.Close()
		far.stack.Wait()
	})
	if err := far.stack.CreateNIC(answerNIC, far.link); err != nil {
		t.Fatalf("the client's interface: %s", err)
	}
	for _, address := range answerClient {
		if err := far.stack.AddProtocolAddress(answerNIC, tcpip.ProtocolAddress{
			Protocol: answerNetwork(address), AddressWithPrefix: netip.PrefixFrom(address, address.BitLen()),
		}, stack.AddressProperties{}); err != nil {
			t.Fatalf("the client's address %s: %s", address, err)
		}
	}
	far.stack.SetRouteTable([]tcpip.Route{
		{Destination: netip.PrefixFrom(netip.IPv4Unspecified(), 0), NIC: answerNIC},
		{Destination: netip.PrefixFrom(netip.IPv6Unspecified(), 0), NIC: answerNIC},
	})
	far.peer = netstack.NewPeer("exit", func(int) (netstack.BatchSealer, error) {
		return func(raw [][]byte, _ []byte, _ [][]byte) ([][]byte, error) {
			out := make([][]byte, len(raw))
			for i, packet := range raw {
				out[i] = slices.Clone(packet)
			}
			return out, nil
		}, nil
	}, func(packets [][]byte) error {
		for _, raw := range packets {
			protocol := ipv4.ProtocolNumber
			if raw[0]>>4 == 6 {
				protocol = ipv6.ProtocolNumber
			}
			packet := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(raw)})
			far.link.InjectInbound(protocol, packet)
			packet.DecRef()
		}
		return nil
	}, nil)
	t.Cleanup(far.peer.Close)
	return far
}

func answerNetwork(address netip.Addr) tcpip.NetworkProtocolNumber {
	if address.Is4() {
		return ipv4.ProtocolNumber
	}
	return ipv6.ProtocolNumber
}

// serves makes far's peer mesh's default of each family and hands mesh what far sends, until the test ends
func (far *answerFar) serves(t *testing.T, mesh *netstack.Mesh) {
	t.Helper()
	for _, address := range answerClient {
		mesh.Routes.Set(netip.Prefix{}, netip.PrefixFrom(address, 0).Masked(), far.peer)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		for packet := far.link.ReadContext(ctx); packet != nil; packet = far.link.ReadContext(ctx) {
			view := packet.ToView()
			mesh.DeliverInbound(view.AsSlice(), netstack.DefaultMTU)
			view.Release()
			packet.DecRef()
		}
	}()
	t.Cleanup(func() { cancel(); <-done })
}

// asks sends ask from the client at from to the service at to and reads the answer
func (far *answerFar) asks(from netip.Addr, to netip.AddrPort, ask string, patience time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), patience)
	defer cancel()
	conn, err := gonet.DialTCPWithBind(ctx, far.stack, tcpip.FullAddress{NIC: answerNIC, Addr: from},
		tcpip.FullAddress{NIC: answerNIC, Addr: to.Addr(), Port: to.Port()}, answerNetwork(from))
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(patience)); err != nil {
		return err
	}
	if _, err := io.WriteString(conn, ask); err != nil {
		return err
	}
	answer := make([]byte, len(ask))
	if _, err := io.ReadFull(conn, answer); err != nil {
		return err
	}
	if string(answer) != ask {
		return fmt.Errorf("the service answers %q, want %q", answer, ask)
	}
	return nil
}

// echoes answers each connection with what it is sent, on a wildcard TCP socket of this Mac, until the test ends
func echoes(t *testing.T) (port uint16) {
	t.Helper()
	listener, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatalf("listen on the wildcard: %v", err)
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
				_ = conn.SetDeadline(time.Now().Add(utunBudget))
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	return uint16(listener.Addr().(*net.TCPAddr).Port)
}

// The internet reaches a service at this Mac's overlay address through the exit the mesh selects, over IPv4 and IPv6. With no exit chosen the
// service answers as it does without cap.exit, behind a reload to an empty block and behind a clear that leaves an exit, and an unbound
// socket of this Mac keeps its source off the utun. Under a choice held it does not answer, so the client's word counts.
//
// While the exit stands this Mac's own traffic goes into the utun and nowhere from there, for as long as a clear takes.
func TestServiceOnARealUTUNAnswersWithNoExitChosen(t *testing.T) {
	requireRealUTUN(t)
	far := newAnswerFar(t)
	u, reload := startAnswering(t, far)
	port := echoes(t)
	settled := func(when string) {
		t.Helper()
		waitFor(t, utunBudget, when+" to be in place", func() bool { return u.node.seeExit().inPlace() })
	}
	answers := func(when string) {
		t.Helper()
		settled(when)
		for i, own := range answerOwn {
			var err error
			// the route goes in behind the first pass that finds the address on the utun
			for deadline := time.Now().Add(utunBudget); ; {
				if err = far.asks(answerClient[i], netip.AddrPortFrom(own.Addr(), port), when, time.Second); err == nil || time.Now().After(deadline) {
					break
				}
			}
			if err != nil {
				t.Errorf("%s: the service at %s does not answer %s: %v, the mesh counting %+v", when, own.Addr(), answerClient[i], err, u.node.Mesh.TransitCounters())
			}
			// a family this Mac has no route in answers the dial with an error, and takes no source
			if conn, err := net.Dial("udp", netip.AddrPortFrom(answerClient[i], 9).String()); err == nil {
				if source := conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap(); source == own.Addr() {
					t.Errorf("%s: an unbound socket to %s takes the overlay address %s, want one of the uplink's", when, answerClient[i], source)
				}
				_ = conn.Close()
			}
		}
	}
	answers("without cap.exit")
	reload("{}")
	answers("an empty block")
	reload(automaticExit)
	settled("the mesh's own choice")
	if _, err := u.node.ClearExit(context.Background()); err != nil {
		t.Fatalf("clear the exit: %v", err)
	}
	answers("a clear that leaves an exit")
	reload(automaticExit)
	answers("a reload that keeps the clear")

	// a saved path that the file does not hold is held
	u.node.reloadMu.Lock()
	u.node.record.saved = &exitchoice.Choice{Kind: "path", Name: "gone"}
	u.node.reloadMu.Unlock()
	reload("{fallback: uplink}")
	settled("a choice held")
	for i, own := range answerOwn {
		if err := far.asks(answerClient[i], netip.AddrPortFrom(own.Addr(), port), "held", time.Second); err == nil {
			t.Errorf("under a choice held the service at %s answers %s", own.Addr(), answerClient[i])
		} else if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("under a choice held the service at %s was asked with %v, want no answer at all", own.Addr(), err)
		}
	}
}
