// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package userspace

import (
	"bytes"
	"io"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/egress"
)

// A leaf's SYN sent again while its dial runs is taken without a second
// admission, since the stack's forwarder hands no second request for it, and
// once the dial fails every count is back and the exit stops
func TestSYNAgainWhileDialingIsAdmittedOnce(t *testing.T) {
	release := make(chan struct{})
	released := sync.OnceFunc(func() { close(release) })
	h := newRelayHarness(t, func(rt *Runtime, _ *egress.Egress) {
		rt.Platform.Prepare = func(_ string, to netip.AddrPort, _ syscall.RawConn) error {
			if !to.IsValid() {
				return nil
			}
			<-release
			return syscall.ENETUNREACH
		}
	})
	t.Cleanup(released)
	leaf, server := netip.AddrPortFrom(leaf4, 43020), netip.AddrPortFrom(server4, 80)
	for range 2 {
		if reason := h.syn(t, leaf, server); reason != "" {
			t.Fatalf("the SYN was refused past %s", reason)
		}
	}
	if held := h.x.tcp.held(); held != [3]int{1, 1, 1} {
		t.Errorf("the relay holds dials, connections and flows %v for one SYN sent twice, want 1 each", held)
	}
	released()
	h.waitConnections(t, 0)
	if held := h.x.tcp.held(); held != [3]int{} {
		t.Errorf("the relay holds dials, connections and flows %v once the dial failed, want none", held)
	}
}

// A dial that completes after the relay's withdraw resets the leaf and the
// server rather than relaying a connection withdraw did not list
func TestDialDoneAfterWithdrawalResetsBothEnds(t *testing.T) {
	h := newRelayHarness(t, nil)
	allowLoopback(t, h.x.stack)
	accepted := make(chan *net.TCPConn, 1)
	server := tcpServer(t, netip.MustParseAddr("127.0.0.1"), func(conn *net.TCPConn) { accepted <- conn })
	leaf := netip.AddrPortFrom(leaf4, 43030)
	if reason := h.syn(t, leaf, server); reason != "" {
		t.Fatalf("the SYN was refused past %s", reason)
	}
	synAck := h.waitLaid(t, "the SYN-ACK toward the leaf", func(raw []byte) bool {
		p, ok := parse(raw)
		return ok && p.protocol == protoTCP && p.flags == tcpSYN|tcpACK && netip.AddrPortFrom(p.dst, p.dstPort) == leaf
	})
	h.x.tcp.withdraw()
	p, _ := parse(synAck)
	h.x.link.deliver(tcpSegment(leaf, server, leafISN+1, p.seq+1, tcpACK, nil))
	h.waitLaid(t, "the reset toward the leaf", func(raw []byte) bool {
		p, ok := parse(raw)
		return ok && p.resetToward(leaf)
	})
	var conn *net.TCPConn
	select {
	case conn = <-accepted:
	case <-time.After(exitWait):
		t.Fatal("the server accepted no connection")
	}
	defer conn.Close()
	if err := peerSaw(conn, exitWait); !reset(err) {
		t.Errorf("the server read %v, want a reset", err)
	}
	h.waitConnections(t, 0)
}

// Withdrawal waits for an endpoint that sent a SYN-ACK before it stops the
// answer lane, so both the leaf and the server see a reset
func TestWithdrawalResetsEndpointCreatedBeforeRegistration(t *testing.T) {
	mesh := newFakeMesh()
	h := newExitHarness(t, mesh, &fakePlatform{routes4: true, routes6: true})
	h.exit.rt.Platform.Prepare = func(_ string, to netip.AddrPort, _ syscall.RawConn) error {
		if to.IsValid() && !to.Addr().IsLoopback() {
			return syscall.ENETUNREACH
		}
		return nil
	}
	allowLoopback(t, h.exit.stack)
	fakeClock(h.exit.link)
	accepted := make(chan *net.TCPConn, 1)
	server := tcpServer(t, netip.MustParseAddr("127.0.0.1"), func(conn *net.TCPConn) { accepted <- conn })
	created := make(chan struct{})
	release := make(chan struct{})
	released := sync.OnceFunc(func() { close(release) })
	t.Cleanup(released)
	h.exit.tcp.created = func() {
		close(created)
		<-release
	}
	joining := make(chan struct{})
	h.exit.tcp.joining = sync.OnceFunc(func() { close(joining) })
	h.run(t)
	leaf := netip.AddrPortFrom(leaf4, 43051)
	if !h.exit.link.deliver(tcpSegment(leaf, server, leafISN, 0, tcpSYN, nil)) {
		t.Fatal("the link refused the leaf's SYN")
	}
	var synAck sent
	waitFor(t, "SYN-ACK toward the leaf", func() bool {
		for _, raw := range mesh.laidPackets() {
			if p, ok := parse(raw); ok && p.protocol == protoTCP && p.flags == tcpSYN|tcpACK && netip.AddrPortFrom(p.dst, p.dstPort) == leaf {
				synAck = p
				return true
			}
		}
		return false
	})
	if !h.exit.link.deliver(tcpSegment(leaf, server, leafISN+1, synAck.seq+1, tcpACK, nil)) {
		t.Fatal("the link refused the leaf's ACK")
	}
	select {
	case <-created:
	case <-time.After(exitWait):
		t.Fatalf("the dial never created the leaf endpoint: held %v, laid %d, accepted %d", h.exit.tcp.held(), len(mesh.laidPackets()), len(accepted))
	}
	h.exit.SetEnabled(false)
	select {
	case <-joining:
	case <-time.After(exitWait):
		t.Fatalf("the stop began no wait for the handshakes under way within %s", exitWait)
	}
	released()
	waitFor(t, "reset toward the leaf after withdrawal", func() bool {
		for _, raw := range mesh.laidPackets() {
			if p, ok := parse(raw); ok && p.resetToward(leaf) {
				return true
			}
		}
		return false
	})
	var conn *net.TCPConn
	select {
	case conn = <-accepted:
	case <-time.After(exitWait):
		t.Fatal("the server accepted no connection")
	}
	defer conn.Close()
	if err := peerSaw(conn, exitWait); !reset(err) {
		t.Errorf("the server read %v, want a reset", err)
	}
	waitFor(t, "the flow to end", func() bool { return h.exit.tcp.held() == [3]int{} })
}

// A handshake whose leaf never answers its SYN-ACK holds a stop no longer than
// pendingHandshakeWait: the stop resets the dial's host socket there and goes
// on, an up behind it is taken, and the leaf's late ACK draws a reset rather
// than a relayed connection
func TestPendingHandshakeHoldsNoStopPastItsBound(t *testing.T) {
	mesh := newFakeMesh()
	h := newExitHarness(t, mesh, &fakePlatform{routes4: true, routes6: true})
	h.exit.rt.Platform.Prepare = func(_ string, to netip.AddrPort, _ syscall.RawConn) error {
		if to.IsValid() && !to.Addr().IsLoopback() {
			return syscall.ENETUNREACH
		}
		return nil
	}
	allowLoopback(t, h.exit.stack)
	fakeClock(h.exit.link)
	accepted := make(chan *net.TCPConn, 1)
	server := tcpServer(t, netip.MustParseAddr("127.0.0.1"), func(conn *net.TCPConn) { accepted <- conn })
	h.run(t)
	leaf := netip.AddrPortFrom(leaf4, 43052)
	if !h.exit.link.deliver(tcpSegment(leaf, server, leafISN, 0, tcpSYN, nil)) {
		t.Fatal("the link refused the leaf's SYN")
	}
	var synAck sent
	waitFor(t, "SYN-ACK toward the leaf", func() bool {
		for _, raw := range mesh.laidPackets() {
			if p, ok := parse(raw); ok && p.protocol == protoTCP && p.flags == tcpSYN|tcpACK && netip.AddrPortFrom(p.dst, p.dstPort) == leaf {
				synAck = p
				return true
			}
		}
		return false
	})
	ack := tcpSegment(leaf, server, leafISN+1, synAck.seq+1, tcpACK, nil)
	// the leaf's ACK ends a handshake a failed run left under way
	t.Cleanup(func() { h.exit.link.deliver(ack) })
	var conn *net.TCPConn
	select {
	case conn = <-accepted:
	case <-time.After(exitWait):
		t.Fatal("the server accepted no connection")
	}
	defer conn.Close()
	stopped := time.Now()
	h.exit.SetEnabled(false)
	if err := peerSaw(conn, pendingHandshakeWait+time.Second); !reset(err) {
		t.Fatalf("within %s of the stop the server read %v, want the reset of the handshake the stop stopped waiting for", pendingHandshakeWait+time.Second, err)
	}
	if waited := time.Since(stopped); waited < pendingHandshakeWait {
		t.Errorf("the stop reset the pending handshake's host socket %s after it began, before its bound of %s", waited, pendingHandshakeWait)
	}
	h.exit.SetEnabled(true)
	waitFor(t, "the exit taking again", h.exit.taking.Load)
	if !h.exit.link.deliver(ack) {
		t.Fatal("the link refused the leaf's ACK")
	}
	waitFor(t, "a reset toward the leaf", func() bool {
		for _, raw := range mesh.laidPackets() {
			if p, ok := parse(raw); ok && p.resetToward(leaf) {
				return true
			}
		}
		return false
	})
	waitFor(t, "the handshake to end", func() bool { return h.exit.tcp.held() == [3]int{} })
}

// A stop's join waits for a handshake whose accept finds the relay withdrawn
// until its endpoint's reset reaches the link: with the stop's join begun
// after that finding and accept paused before its reset, the stop stays in
// join and the link takes resets, and the reset leaves once accept goes on
func TestJoinWaitsForTheResetOfAClaimedHandshake(t *testing.T) {
	mesh := newFakeMesh()
	h := newExitHarness(t, mesh, &fakePlatform{routes4: true, routes6: true})
	h.exit.rt.Platform.Prepare = func(_ string, to netip.AddrPort, _ syscall.RawConn) error {
		if to.IsValid() && !to.Addr().IsLoopback() {
			return syscall.ENETUNREACH
		}
		return nil
	}
	allowLoopback(t, h.exit.stack)
	fakeClock(h.exit.link)
	accepted := make(chan *net.TCPConn, 1)
	server := tcpServer(t, netip.MustParseAddr("127.0.0.1"), func(conn *net.TCPConn) { accepted <- conn })
	// created holds accept between its claim and the flow set, joining the
	// stop before it reads the handshakes under way, and resetting accept
	// before its reset, each until the test lets it go on
	created, enterNow := make(chan struct{}), make(chan struct{})
	joining, joinNow := make(chan struct{}), make(chan struct{})
	resetting, resetNow := make(chan struct{}), make(chan struct{})
	enter := sync.OnceFunc(func() { close(enterNow) })
	join := sync.OnceFunc(func() { close(joinNow) })
	resetGo := sync.OnceFunc(func() { close(resetNow) })
	t.Cleanup(func() { enter(); join(); resetGo() })
	h.exit.tcp.created = func() {
		close(created)
		<-enterNow
	}
	h.exit.tcp.joining = sync.OnceFunc(func() {
		close(joining)
		<-joinNow
	})
	h.exit.tcp.resetting = func() {
		close(resetting)
		<-resetNow
	}
	h.run(t)
	leaf := netip.AddrPortFrom(leaf4, 43054)
	if !h.exit.link.deliver(tcpSegment(leaf, server, leafISN, 0, tcpSYN, nil)) {
		t.Fatal("the link refused the leaf's SYN")
	}
	var synAck sent
	waitFor(t, "SYN-ACK toward the leaf", func() bool {
		for _, raw := range mesh.laidPackets() {
			if p, ok := parse(raw); ok && p.protocol == protoTCP && p.flags == tcpSYN|tcpACK && netip.AddrPortFrom(p.dst, p.dstPort) == leaf {
				synAck = p
				return true
			}
		}
		return false
	})
	if !h.exit.link.deliver(tcpSegment(leaf, server, leafISN+1, synAck.seq+1, tcpACK, nil)) {
		t.Fatal("the link refused the leaf's ACK")
	}
	for _, step := range []struct {
		what string
		at   <-chan struct{}
		next func()
	}{
		{"the leaf endpoint created", created, func() { h.exit.SetEnabled(false) }},
		{"the stop's join begun", joining, enter},
		{"accept at the withdrawn endpoint's reset", resetting, join},
	} {
		select {
		case <-step.at:
		case <-time.After(exitWait):
			t.Fatalf("no %s within %s", step.what, exitWait)
		}
		step.next()
	}
	waitFor(t, "the stop waiting in join for the reset", func() bool {
		if h.exit.link.stoppedForGood() {
			t.Fatal("the stop stopped the link before the claimed handshake's reset")
		}
		return len(lockWaiters("(*tcpRelay).join", "select"))+len(lockWaiters("(*tcpRelay).join", "chan receive")) != 0
	})
	resetGo()
	waitFor(t, "reset toward the leaf", func() bool {
		for _, raw := range mesh.laidPackets() {
			if p, ok := parse(raw); ok && p.resetToward(leaf) {
				return true
			}
		}
		return false
	})
	var conn *net.TCPConn
	select {
	case conn = <-accepted:
	case <-time.After(exitWait):
		t.Fatal("the server accepted no connection")
	}
	defer conn.Close()
	if err := peerSaw(conn, exitWait); !reset(err) {
		t.Errorf("the server read %v, want a reset", err)
	}
	waitFor(t, "the flow to end", func() bool { return h.exit.tcp.held() == [3]int{} })
}

// A stop's join keeps waiting past its bound for a handshake its accept
// claimed before the bound: with accept paused after its claim until join is
// past its bound, the link still takes resets, and the leaf's reset leaves
// once accept goes on
func TestJoinPastItsBoundWaitsForAReturnedEndpoint(t *testing.T) {
	mesh := newFakeMesh()
	h := newExitHarness(t, mesh, &fakePlatform{routes4: true, routes6: true})
	h.exit.rt.Platform.Prepare = func(_ string, to netip.AddrPort, _ syscall.RawConn) error {
		if to.IsValid() && !to.Addr().IsLoopback() {
			return syscall.ENETUNREACH
		}
		return nil
	}
	allowLoopback(t, h.exit.stack)
	fakeClock(h.exit.link)
	accepted := make(chan *net.TCPConn, 1)
	server := tcpServer(t, netip.MustParseAddr("127.0.0.1"), func(conn *net.TCPConn) { accepted <- conn })
	// created holds accept after its claim until the test lets it go on
	created, enterNow := make(chan struct{}), make(chan struct{})
	enter := sync.OnceFunc(func() { close(enterNow) })
	t.Cleanup(enter)
	h.exit.tcp.created = func() {
		close(created)
		<-enterNow
	}
	// joined closes as the stop's join begins. The stop stops the link once
	// before it has the link take resets again and begins the join
	// (Exit.withdraw), so the link reads stopped for good before the join by
	// design, and from the join on only once the join returned
	joined := make(chan struct{})
	h.exit.tcp.joining = sync.OnceFunc(func() { close(joined) })
	h.run(t)
	leaf := netip.AddrPortFrom(leaf4, 43055)
	if !h.exit.link.deliver(tcpSegment(leaf, server, leafISN, 0, tcpSYN, nil)) {
		t.Fatal("the link refused the leaf's SYN")
	}
	var synAck sent
	waitFor(t, "SYN-ACK toward the leaf", func() bool {
		for _, raw := range mesh.laidPackets() {
			if p, ok := parse(raw); ok && p.protocol == protoTCP && p.flags == tcpSYN|tcpACK && netip.AddrPortFrom(p.dst, p.dstPort) == leaf {
				synAck = p
				return true
			}
		}
		return false
	})
	if !h.exit.link.deliver(tcpSegment(leaf, server, leafISN+1, synAck.seq+1, tcpACK, nil)) {
		t.Fatal("the link refused the leaf's ACK")
	}
	select {
	case <-created:
	case <-time.After(exitWait):
		t.Fatalf("no leaf endpoint created within %s", exitWait)
	}
	stopped := time.Now()
	h.exit.SetEnabled(false)
	select {
	case <-joined:
	case <-time.After(exitWait):
		t.Fatalf("no join begun within %s of the stop", exitWait)
	}
	waitFor(t, "the stop waiting in join past its bound", func() bool {
		if h.exit.link.stoppedForGood() {
			t.Fatal("the stop left a handshake whose CreateEndpoint had returned and stopped the link before its reset")
		}
		return len(lockWaiters("(*tcpRelay).join", "chan receive")) != 0
	})
	if waited := time.Since(stopped); waited < pendingHandshakeWait {
		t.Errorf("join waited on the handshake alone %s after the stop began, before its bound of %s", waited, pendingHandshakeWait)
	}
	enter()
	waitFor(t, "reset toward the leaf", func() bool {
		for _, raw := range mesh.laidPackets() {
			if p, ok := parse(raw); ok && p.resetToward(leaf) {
				return true
			}
		}
		return false
	})
	var conn *net.TCPConn
	select {
	case conn = <-accepted:
	case <-time.After(exitWait):
		t.Fatal("the server accepted no connection")
	}
	defer conn.Close()
	if err := peerSaw(conn, exitWait); !reset(err) {
		t.Errorf("the server read %v, want a reset", err)
	}
	waitFor(t, "the flow to end", func() bool { return h.exit.tcp.held() == [3]int{} })
}

// stoppedForGood is whether l refuses every write, resets among them, as a
// stop leaves it once its resets are laid
func (l *link) stoppedForGood() bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.stopped && !l.resets
}

// A dial that ends once the relay is withdrawn gives its leaf no endpoint: the
// relay sends no SYN-ACK toward the leaf, resets the host's connection and
// gives every count back
func TestDialDoneAfterCancelOpensNoLeafEndpoint(t *testing.T) {
	h := newRelayHarness(t, nil)
	allowLoopback(t, h.x.stack)
	dialed := make(chan struct{})
	release := make(chan struct{})
	released := sync.OnceFunc(func() { close(release) })
	t.Cleanup(released)
	h.x.tcp.connected = func(*net.TCPConn) {
		close(dialed)
		<-release
	}
	accepted := make(chan *net.TCPConn, 1)
	server := tcpServer(t, netip.MustParseAddr("127.0.0.1"), func(conn *net.TCPConn) { accepted <- conn })
	leaf := netip.AddrPortFrom(leaf4, 43053)
	if reason := h.syn(t, leaf, server); reason != "" {
		t.Fatalf("the SYN was refused past %s", reason)
	}
	select {
	case <-dialed:
	case <-time.After(exitWait):
		t.Fatal("the dial never connected")
	}
	h.x.tcp.withdraw()
	released()
	var conn *net.TCPConn
	select {
	case conn = <-accepted:
	case <-time.After(exitWait):
		t.Fatal("the server accepted no connection")
	}
	defer conn.Close()
	if err := peerSaw(conn, exitWait); !reset(err) {
		t.Errorf("the server read %v, want a reset", err)
	}
	h.waitConnections(t, 0)
	for raw := h.laid(); raw != nil; raw = h.laid() {
		if p, ok := parse(raw); ok && p.protocol == protoTCP && p.flags&tcpSYN != 0 && netip.AddrPortFrom(p.dst, p.dstPort) == leaf {
			t.Errorf("sent the leaf a SYN-ACK once the relay was withdrawn")
		}
	}
}

// A stop resets a relayed connection toward its leaf, through the answer lane
// once the exit has withdrawn, as well as toward its server, and the resets
// are all the lane lays from then on
func TestWithdrawalResetsTheLeafOfARelayedConnection(t *testing.T) {
	mesh := newFakeMesh()
	var mu sync.Mutex
	var late [][]byte
	mesh.laidTo = func(raw []byte) {
		if mesh.stopped.Load() {
			mu.Lock()
			late = append(late, bytes.Clone(raw))
			mu.Unlock()
		}
	}
	h := newExitHarness(t, mesh, &fakePlatform{routes4: true, routes6: true})
	h.exit.rt.Platform.Prepare = func(_ string, to netip.AddrPort, _ syscall.RawConn) error {
		if to.IsValid() && !to.Addr().IsLoopback() {
			return syscall.ENETUNREACH
		}
		return nil
	}
	allowLoopback(t, h.exit.stack)
	// the link's clock stays at zero, so its controlled delay drops no packet the test waits for
	fakeClock(h.exit.link)
	accepted := make(chan *net.TCPConn, 1)
	server := tcpServer(t, netip.MustParseAddr("127.0.0.1"), func(conn *net.TCPConn) { accepted <- conn })
	h.run(t)
	leaf := netip.AddrPortFrom(leaf4, 43050)
	if !h.exit.link.deliver(tcpSegment(leaf, server, leafISN, 0, tcpSYN, nil)) {
		t.Fatal("the link refused the leaf's SYN")
	}
	var synAck sent
	waitFor(t, "SYN-ACK toward the leaf", func() bool {
		for _, raw := range mesh.laidPackets() {
			if p, ok := parse(raw); ok && p.protocol == protoTCP && p.flags == tcpSYN|tcpACK && netip.AddrPortFrom(p.dst, p.dstPort) == leaf {
				synAck = p
				return true
			}
		}
		return false
	})
	if !h.exit.link.deliver(tcpSegment(leaf, server, leafISN+1, synAck.seq+1, tcpACK, nil)) {
		t.Fatal("the link refused the leaf's ACK")
	}
	var conn *net.TCPConn
	select {
	case conn = <-accepted:
	case <-time.After(exitWait):
		t.Fatal("the server accepted no connection")
	}
	defer conn.Close()
	waitFor(t, "connection relayed", func() bool {
		h.exit.tcp.mu.Lock()
		defer h.exit.tcp.mu.Unlock()
		return len(h.exit.tcp.flows) == 1
	})
	h.exit.SetEnabled(false)
	waitFor(t, "reset toward the leaf once the exit withdrew", func() bool {
		mu.Lock()
		defer mu.Unlock()
		for _, raw := range late {
			if p, ok := parse(raw); ok && p.resetToward(leaf) {
				return true
			}
		}
		return false
	})
	if err := peerSaw(conn, exitWait); !reset(err) {
		t.Errorf("the server read %v, want a reset", err)
	}
	time.Sleep(stackSettle)
	mu.Lock()
	defer mu.Unlock()
	for _, raw := range late {
		if p, ok := parse(raw); !ok || !p.resetToward(leaf) {
			t.Errorf("laid %+v after withdrawal, want only the leaf's reset", p)
		}
	}
}

// The leaf's endpoint of a relayed connection has keepalives on
func TestRelayedLeafEndpointKeepsAlive(t *testing.T) {
	h := newRelayHarness(t, nil)
	allowLoopback(t, h.x.stack)
	server := tcpServer(t, netip.MustParseAddr("127.0.0.1"), readsToTheEnd)
	h.open(t, netip.AddrPortFrom(leaf4, 43040), server)
	if !listedFlow(t, h).ep.SocketOptions().GetKeepAlive() {
		t.Error("the leaf's endpoint has keepalives off")
	}
}

// A server's reset after its FIN reaches the leaf as a reset while the leaf,
// which acknowledged the FIN, sends nothing more, and the connection ends
func TestServersResetAfterItsFINReachesTheLeaf(t *testing.T) {
	h := newRelayHarness(t, nil)
	allowLoopback(t, h.x.stack)
	resetNow := make(chan struct{})
	resets := resetsOn(resetNow)
	server := tcpServer(t, netip.MustParseAddr("127.0.0.1"), func(conn *net.TCPConn) {
		_ = conn.CloseWrite()
		resets(conn)
	})
	c := h.open(t, netip.AddrPortFrom(leaf4, 43000), server)
	c.ack = h.stackFIN(t, c)
	h.x.link.deliver(tcpSegment(c.leaf, c.server, c.seq, c.ack, tcpACK, nil))
	close(resetNow)
	h.waitLaid(t, "the reset toward the leaf after the server's FIN", func(raw []byte) bool {
		p, ok := parse(raw)
		return ok && p.resetToward(c.leaf)
	})
	h.waitConnections(t, 0)
}

// A leaf's reset after its FIN reaches the server as a reset while the
// server, which read the FIN, sends nothing, and the connection ends
func TestLeafsResetAfterItsFINReachesTheServer(t *testing.T) {
	h := newRelayHarness(t, nil)
	allowLoopback(t, h.x.stack)
	server, readFIN := readsToTheFIN(t)
	c := h.open(t, netip.AddrPortFrom(leaf4, 43010), server)
	h.x.link.deliver(tcpSegment(c.leaf, c.server, c.seq, c.ack, tcpACK|tcpFIN, nil))
	c.seq++
	conn := readFIN()
	h.x.link.deliver(tcpSegment(c.leaf, c.server, c.seq, c.ack, tcpRST|tcpACK, nil))
	waitFor(t, "error on the server's socket after the leaf's reset", func() bool { return socketErrno(t, conn) != 0 })
	h.waitConnections(t, 0)
}

// readsToTheFIN is a loopback server that reads each connection to the
// client's FIN and keeps it open, and a wait for the connection whose FIN it
// read, closed as t ends
func readsToTheFIN(t *testing.T) (netip.AddrPort, func() *net.TCPConn) {
	finished := make(chan *net.TCPConn, 1)
	server := tcpServer(t, netip.MustParseAddr("127.0.0.1"), func(conn *net.TCPConn) {
		_ = conn.SetReadDeadline(time.Now().Add(exitWait))
		_, _ = io.Copy(io.Discard, conn)
		finished <- conn
	})
	return server, func() *net.TCPConn {
		t.Helper()
		select {
		case conn := <-finished:
			t.Cleanup(func() { _ = conn.Close() })
			return conn
		case <-time.After(exitWait):
			t.Fatal("the server read no FIN")
			return nil
		}
	}
}
