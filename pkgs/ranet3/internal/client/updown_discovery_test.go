// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/ipv4"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/lan"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// offMeshReason is the reason the views give for a discovery the file turns on while the node is off the mesh
const offMeshReason = "this node is off the mesh"

// discoveringNode is alpha of a loopback mesh whose two nodes hold a key each, with no peer to dial
// its discovery runs on one link over loopback, where bravo's queries come from the test, and it counts what discovery opens and sends
type discoveringNode struct {
	*loopbackNode
	body    string
	peer    *lan.Wire
	peerID  identity.Identity
	network *fakeNetwork

	mu sync.Mutex
	// refusal is the error each open returns, nil where it opens a socket
	refusal error
	// sending holds each send until it is closed, nil for none
	sending chan struct{}
	conn    *net.UDPConn
	seen    discoveryTraffic
}

// discoveryTraffic is how many sockets discovery asked for and how many datagrams of each kind it sent
type discoveryTraffic struct{ opens, queries, answers int }

func newDiscoveringNode(t *testing.T, discover bool) *discoveringNode {
	t.Helper()
	alpha, bravo := newLoopbackMeshKeyed(t)
	file, err := os.ReadFile(alpha.configPath)
	if err != nil {
		t.Fatal(err)
	}
	c := alpha.client
	n := &discoveringNode{loopbackNode: alpha, peerID: bravo.cfg.Node,
		body: strings.Replace(string(file), fmt.Sprintf("dial:\n  to:\n    - %s:0\n", bravo.cfg.Node), "", 1)}
	if n.body == string(file) {
		t.Fatal("alpha's file names no peer to take out")
	}
	view := c.serving.Load()
	n.peer, err = lan.New(view.index, view.held.Verified.Payload.Mesh, n.peerID, bravo.client.privateKeys[0].Key.(ed25519.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	setServingConfig(c, n.describe(t, discover))

	if c.network != nil {
		if err := c.network.Close(); err != nil {
			t.Fatal(err)
		}
	}
	// the node's own address on the link is another than the one the queries come from, which it would take for its own
	n.network = &fakeNetwork{changes: make(chan kernel.NetworkChange), current: kernel.NetworkState{IPv4: kernel.NetworkFamily{
		Links: []kernel.Link{{Name: "link-a", Prefixes: []netip.Prefix{netip.MustParsePrefix("127.0.0.2/8")}}}}}}
	c.network = n.network

	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	index := 0
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback != 0 && iface.Flags&net.FlagUp != 0 {
			index = iface.Index
			break
		}
	}
	if index == 0 {
		t.Fatal("no loopback interface is up")
	}
	d := c.discovery
	d.interfaceOf = func(string) (*net.Interface, error) {
		return &net.Interface{Index: index, Flags: net.FlagUp | net.FlagBroadcast}, nil
	}
	// a transmit in place keeps discovery from opening a socket, so each sync without one takes the last away
	d.ready = func() error {
		if d.socket == nil {
			d.transmit = nil
		}
		return nil
	}
	d.open = n.open
	return n
}

// describe writes the node's file with link.discover at discover and loads it back
func (n *discoveringNode) describe(t *testing.T, discover bool) *config.Config {
	t.Helper()
	body := strings.Replace(n.body, "  listen: true\n", fmt.Sprintf("  listen: true\n  discover: %t\n", discover), 1)
	if err := os.WriteFile(n.configPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(n.configPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Link.Discover != discover {
		t.Fatalf("the file reads link.discover as %t, want %t", cfg.Link.Discover, discover)
	}
	return cfg
}

// open stands in for the socket on the discovery port, and runs under discovery's mutex
func (n *discoveringNode) open() (*discoverySocket, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.seen.opens++
	if n.refusal != nil {
		return nil, n.refusal
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	packet := ipv4.NewPacketConn(conn)
	if err := packet.SetControlMessage(ipv4.FlagTTL|ipv4.FlagInterface, true); err != nil {
		return nil, errors.Join(err, conn.Close())
	}
	n.conn, n.client.discovery.transmit = conn, n.send
	return &discoverySocket{conn: conn, packet: packet}, nil
}

func (n *discoveringNode) send(packet []byte, _ int, _ netip.Addr, _ netip.AddrPort) error {
	message, err := lan.Decode(packet)
	if err != nil {
		return err
	}
	n.mu.Lock()
	sending := n.sending
	if message.Kind == lan.Query {
		n.seen.queries++
	} else {
		n.seen.answers++
	}
	n.mu.Unlock()
	if sending != nil {
		<-sending
	}
	return nil
}

func (n *discoveringNode) traffic() discoveryTraffic {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.seen
}

// asker sends bravo's queries to the socket discovery holds now, each naming a port of its own, so no two are one datagram
func (n *discoveringNode) asker(t *testing.T) func(port uint16) error {
	t.Helper()
	n.mu.Lock()
	to := n.conn.LocalAddr().(*net.UDPAddr)
	n.mu.Unlock()
	sender, err := net.DialUDP("udp4", nil, to)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sender.Close() })
	if err := ipv4.NewPacketConn(sender).SetTTL(255); err != nil {
		t.Fatal(err)
	}
	return func(port uint16) error {
		query, err := n.peer.Send(lan.Query, port, netip.MustParseAddr("127.0.0.1"), netip.Addr{}, time.Now())
		if err != nil {
			return err
		}
		_, err = sender.Write(query[:])
		return err
	}
}

// meets runs the node's discovery until it has sent its first query, learned bravo and answered it, and returns bravo's queries
func (n *discoveringNode) meets(t *testing.T) func(port uint16) error {
	t.Helper()
	waitFor(t, convergeBudget, "discovery's first query", func() bool { return n.traffic().queries > 0 })
	ask := n.asker(t)
	if err := ask(13000); err != nil {
		t.Fatal(err)
	}
	waitFor(t, convergeBudget, "discovery to answer bravo", func() bool { return n.traffic().answers == 1 })
	if entries := n.client.discovery.entries(n.peerID, time.Now()); len(entries) != 1 {
		t.Fatalf("discovery answered bravo and holds %+v of it, want one entry", entries)
	}
	return ask
}

func (n *discoveringNode) down(t *testing.T) {
	t.Helper()
	if _, err := n.client.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// closed fails t where discovery holds a socket, a link or an entry, or where the views give another reason than want
func (n *discoveringNode) closed(t *testing.T, want string) {
	t.Helper()
	d := n.client.discovery
	d.mu.Lock()
	socket, links := d.socket != nil, len(d.links)
	d.mu.Unlock()
	entries := d.entries(n.peerID, time.Now())
	if view := n.client.DebugDiscovery(); socket || links != 0 || len(entries) != 0 || view.Enabled || view.Reason != want || len(view.Links) != 0 {
		t.Errorf("discovery holds a socket %t, %d links and the entries %+v, and reads %+v, want none of them for %q", socket, links, entries, view, want)
	}
}

// ended is closed for a node whose discovery does not run either, so no timer and no datagram can have it send later
func (n *discoveringNode) ended(t *testing.T, want string) {
	t.Helper()
	settle(t)
	for _, goroutine := range goroutines() {
		if strings.Contains(goroutine, "(*discovery).run(") || strings.Contains(goroutine, "(*discovery).receive(") {
			t.Errorf("discovery still runs:\n%s", goroutine)
		}
	}
	n.closed(t, want)
}

// a node whose flag is there starts with no discovery: it opens no socket and sends nothing, and the view says why
func TestStartFromTheDownFlagRunsNoDiscovery(t *testing.T) {
	n := newDiscoveringNode(t, true)
	dir := t.TempDir()
	if err := writeDownFlag(dir, flaggedAt); err != nil {
		t.Fatal(err)
	}
	if err := n.client.SetStateDir(dir); err != nil {
		t.Fatal(err)
	}
	run(t, n.loopbackNode)
	n.ended(t, offMeshReason)
	if got := n.traffic(); got != (discoveryTraffic{}) {
		t.Errorf("the node started down with the discovery traffic %+v, want none", got)
	}
}

// once down has returned no query and no answer leaves, the peer discovery had learned is gone, and the event and the view say why
func TestDownStopsDiscovery(t *testing.T) {
	n := newDiscoveringNode(t, true)
	if err := n.client.SetStateDir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	run(t, n.loopbackNode)
	ask := n.meets(t)
	written := capturedLog(t)
	n.down(t)
	returned := n.traffic()
	n.ended(t, offMeshReason)
	// the socket it went to is closed, so the send itself can fail
	_ = ask(13001)
	settle(t)
	if got := n.traffic(); got != returned {
		t.Errorf("discovery went from %+v to %+v after down had returned", returned, got)
	}
	if got := recorded(n.events, "discovery.expired"); len(got) != 1 || got[0].Peer != n.peerID.String() {
		t.Errorf("down recorded the entries %+v gone, want bravo's", got)
	}
	changed := recorded(n.events, "discovery.changed")
	if len(changed) != 2 || changed[1].Attrs["enabled"] != "false" || changed[1].Attrs["reason"] != offMeshReason {
		t.Errorf("discovery recorded the changes %+v, want it on and then off for %q", changed, offMeshReason)
	}
	if warned, said := written.lines("discovery is off"), written.count("control: this node is down"); len(warned) != 0 || said != 1 {
		t.Errorf("a down somebody asked for said so %d times and warned %q, want it said once with no warning", said, warned)
	}
}

// a down that finds a query on its way out returns only once the query has left and discovery has closed
func TestDownWaitsOutADiscoverySend(t *testing.T) {
	n := newDiscoveringNode(t, true)
	if err := n.client.SetStateDir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	n.sending = make(chan struct{})
	release := sync.OnceFunc(func() { close(n.sending) })
	run(t, n.loopbackNode)
	// ahead of the stop that run registered, which waits for the send too
	t.Cleanup(release)
	waitFor(t, convergeBudget, "a query on its way out", func() bool { return n.traffic().queries == 1 })
	answered := make(chan error, 1)
	go func() {
		_, err := n.client.Down(context.Background())
		answered <- err
	}()
	settle(t)
	select {
	case err := <-answered:
		t.Fatalf("down returned %v with a query on its way out", err)
	default:
	}
	release()
	select {
	case err := <-answered:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(convergeBudget):
		t.Fatal("down did not return once the query had left")
	}
	n.closed(t, offMeshReason)
}

// a down that comes while a shutdown already waits for discovery to end waits for the same run, so it returns with discovery's socket closed as well
func TestDownBesideAShutdownWaitsForDiscoveryToEnd(t *testing.T) {
	n := newDiscoveringNode(t, true)
	if err := n.client.SetStateDir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	n.sending = make(chan struct{})
	release := sync.OnceFunc(func() { close(n.sending) })
	run(t, n.loopbackNode)
	// ahead of the stop that run registered, which waits for the send too
	t.Cleanup(release)
	waitFor(t, convergeBudget, "a query on its way out", func() bool { return n.traffic().queries == 1 })
	ended := make(chan string, 2)
	go func() {
		n.client.stopDialers()
		n.client.leave()
		ended <- "the shutdown"
	}()
	settle(t)
	go func() {
		if _, err := n.client.Down(context.Background()); err != nil {
			t.Error(err)
		}
		ended <- "down"
	}()
	settle(t)
	if len(ended) != 0 {
		t.Fatalf("%s returned with a query on its way out", <-ended)
	}
	release()
	for range cap(ended) {
		select {
		case <-ended:
		case <-time.After(convergeBudget):
			t.Fatal("the shutdown and down did not both return once the query had left")
		}
	}
	n.closed(t, offMeshReason)
}

// a reload of link.discover on a node that is down records the reason the views give from then on, and opens no socket for it
// it does so whether discovery ran before the node went down or never did, and a reload that changes nothing records nothing
func TestReloadWhileDownRecordsWhyDiscoveryIsClosed(t *testing.T) {
	for _, tc := range []struct {
		name string
		// goes takes the node down, running it
		goes func(*testing.T, *discoveringNode)
	}{
		{"after a down", func(t *testing.T, n *discoveringNode) {
			if err := n.client.SetStateDir(t.TempDir()); err != nil {
				t.Fatal(err)
			}
			run(t, n.loopbackNode)
			waitFor(t, convergeBudget, "discovery's first query", func() bool { return n.traffic().queries > 0 })
			n.down(t)
		}},
		{"after a down before discovery ran", func(t *testing.T, n *discoveringNode) {
			if err := n.client.SetStateDir(t.TempDir()); err != nil {
				t.Fatal(err)
			}
			n.down(t)
			run(t, n.loopbackNode)
			n.ended(t, offMeshReason)
		}},
		{"after a start from the flag", func(t *testing.T, n *discoveringNode) {
			dir := t.TempDir()
			if err := errors.Join(writeDownFlag(dir, flaggedAt), n.client.SetStateDir(dir)); err != nil {
				t.Fatal(err)
			}
			run(t, n.loopbackNode)
			n.ended(t, offMeshReason)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := newDiscoveringNode(t, true)
			tc.goes(t, n)
			before, changes := n.traffic(), len(recorded(n.events, "discovery.changed"))
			for _, step := range []struct {
				discover bool
				// records is whether the reload changes the reason, which is want after it
				records bool
				want    string
			}{{true, false, offMeshReason}, {false, true, "off"}, {false, false, "off"}, {true, true, offMeshReason}, {false, true, "off"}} {
				n.describe(t, step.discover)
				if err := n.client.ReloadFrom(n.configPath); err != nil {
					t.Fatal(err)
				}
				changed := recorded(n.events, "discovery.changed")
				if step.records {
					changes++
					if last := changed[max(len(changed), 1)-1:]; len(last) != 1 || last[0].Attrs["enabled"] != "false" || last[0].Attrs["reason"] != step.want {
						t.Errorf("after a reload with link.discover %t the last change reads %+v, want it off for %q", step.discover, last, step.want)
					}
				}
				if len(changed) != changes {
					t.Fatalf("after a reload with link.discover %t discovery has recorded %+v, want %d changes", step.discover, changed, changes)
				}
				n.closed(t, step.want)
			}
			if _, err := n.client.Up(context.Background()); err != nil {
				t.Fatal(err)
			}
			settle(t)
			if got, changed := n.traffic(), recorded(n.events, "discovery.changed"); got != before || len(changed) != changes {
				t.Errorf("up took a discovery the file turns off from %+v to %+v and recorded %+v, want nothing new", before, got, changed)
			}
		})
	}
}

// a reload of link.discover before the node first dials records nothing, since it is not off the mesh and its first run says how discovery stands
func TestReloadBeforeTheFirstDialLeavesDiscoveryToItsRun(t *testing.T) {
	n := newDiscoveringNode(t, false)
	n.describe(t, true)
	if err := n.client.ReloadFrom(n.configPath); err != nil {
		t.Fatal(err)
	}
	if changed := recorded(n.events, "discovery.changed"); len(changed) != 0 {
		t.Errorf("the reload recorded %+v before discovery ran", changed)
	}
}

// withThird is the trust document c holds with a third node of the same organization in it
func withThird(c *Client, third identity.Identity) trustdoc.Document {
	document := c.serving.Load().held.Verified.Payload.Document
	id, address := "0", "127.0.0.1"
	key := publicKeyText(discoveryKey(3).Public().(ed25519.PublicKey))
	document.Nodes = append(document.Nodes[:len(document.Nodes):len(document.Nodes)], trustdoc.Node{Name: third.String(), Key: &key,
		Endpoints: []trustdoc.Endpoint{{ID: &id, Family: "ip4", Address: &address, Port: 13000}}})
	return document
}

// while the node is down no reload, trust change, network change or due retry opens discovery's socket or sends
func TestNothingStartsDiscoveryWhileDown(t *testing.T) {
	third := identity.MustParse("example/third")
	reload := func(t *testing.T, n *discoveringNode) {
		t.Helper()
		if err := n.client.ReloadFrom(n.configPath); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name string
		// as the node goes down discover is link.discover, and refused has discovery wait on the retry of an open that failed
		discover, refused bool
		move              func(*testing.T, *discoveringNode)
	}{
		{"a reload", true, true, reload},
		{"a reload that turns it on", false, false, func(t *testing.T, n *discoveringNode) {
			n.describe(t, true)
			reload(t, n)
		}},
		{"a trust change", true, true, func(t *testing.T, n *discoveringNode) {
			c := n.client
			signedSuccessor(t, n.cfg.Auth.Trust, c.serving.Load().held, withThird(c, third))
			reload(t, n)
			if !slices.Contains(c.index().Nodes(), third) {
				t.Fatal("the reload did not take the new trust document")
			}
		}},
		{"a network change", true, false, func(t *testing.T, n *discoveringNode) {
			n.network.current.IPv4.Links = []kernel.Link{{Name: "link-a", Prefixes: []netip.Prefix{netip.MustParsePrefix("127.0.0.3/8")}}}
			n.network.changes <- kernel.NetworkChange{At: time.Now()}
			waitFor(t, convergeBudget, "the network change to be taken", func() bool { return len(recorded(n.events, "network.changed")) == 1 })
		}},
		{"a due retry", true, true, func(_ *testing.T, n *discoveringNode) {
			d := n.client.discovery
			d.mu.Lock()
			d.retryAt = time.Now()
			d.mu.Unlock()
			d.signal()
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := newDiscoveringNode(t, tc.discover)
			if err := n.client.SetStateDir(t.TempDir()); err != nil {
				t.Fatal(err)
			}
			if tc.refused {
				n.refusal = errors.New("discovery bind refused")
			}
			run(t, n.loopbackNode)
			switch {
			case tc.refused:
				waitFor(t, convergeBudget, "the refused open", func() bool { return n.traffic().opens == 1 })
			case tc.discover:
				waitFor(t, convergeBudget, "discovery's first query", func() bool { return n.traffic().queries == 1 })
			}
			n.down(t)
			n.mu.Lock()
			n.refusal = nil
			n.mu.Unlock()
			before := n.traffic()
			tc.move(t, n)
			n.ended(t, offMeshReason)
			if got := n.traffic(); got != before {
				t.Errorf("%s took discovery on a node that is down from %+v to %+v", tc.name, before, got)
			}
		})
	}
}

// an up that is refused, by its admission or by a flag that stays, has opened no discovery socket and sent nothing, whatever woke discovery meanwhile
func TestRefusedUpStartsNoDiscovery(t *testing.T) {
	for _, tc := range []struct {
		name string
		// admit is the admission's answer, with the flag at its path
		admit func(flag string) error
	}{
		{"by its admission", func(string) error { return errors.New("sourced refusal did not read back") }},
		// a directory that holds a file is the flag no remove takes away
		{"by a flag that stays", func(flag string) error {
			return errors.Join(os.Remove(flag), os.Mkdir(flag, 0o700), os.WriteFile(filepath.Join(flag, "held"), nil, 0o600))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := newDiscoveringNode(t, true)
			c := n.client
			if err := c.SetStateDir(t.TempDir()); err != nil {
				t.Fatal(err)
			}
			admissions := 0
			var during control.DiscoveryInfo
			c.SetReconciler(Reconciler{Enable: func(_ context.Context, on bool) error {
				if !on {
					return nil
				}
				admissions++
				n.network.changes <- kernel.NetworkChange{At: time.Now()}
				settle(t)
				during = c.DebugDiscovery()
				return tc.admit(flagOf(c))
			}})
			run(t, n.loopbackNode)
			waitFor(t, convergeBudget, "discovery's first query", func() bool { return n.traffic().queries == 1 })
			n.down(t)
			before := n.traffic()
			if result, err := c.Up(context.Background()); err == nil || admissions != 1 {
				t.Fatalf("up answered %+v after %d admissions, want a refusal after one", result, admissions)
			}
			if got := n.traffic(); got != before {
				t.Errorf("a refused up took discovery from %+v to %+v", before, got)
			}
			if during.Enabled || during.Reason != offMeshReason {
				t.Errorf("the admission found discovery at %+v, want it off for %q", during, offMeshReason)
			}
			n.ended(t, offMeshReason)
		})
	}
}

// up starts discovery once, under the file and the trust document the node took while it was down
func TestUpStartsDiscoveryOnceOnWhatIsInForce(t *testing.T) {
	third := identity.MustParse("example/third")
	for _, discover := range []bool{true, false} {
		t.Run(fmt.Sprintf("discover=%t", discover), func(t *testing.T) {
			n := newDiscoveringNode(t, true)
			c := n.client
			if err := c.SetStateDir(t.TempDir()); err != nil {
				t.Fatal(err)
			}
			run(t, n.loopbackNode)
			n.meets(t)
			n.down(t)
			before, changes := n.traffic(), len(recorded(n.events, "discovery.changed"))

			signedSuccessor(t, n.cfg.Auth.Trust, c.serving.Load().held, withThird(c, third))
			n.describe(t, discover)
			if err := c.ReloadFrom(n.configPath); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				if _, err := c.Up(context.Background()); err != nil {
					t.Fatal(err)
				}
			}
			waitFor(t, convergeBudget, "discovery's change to be recorded", func() bool { return len(recorded(n.events, "discovery.changed")) > changes })
			if discover {
				waitFor(t, convergeBudget, "discovery's first query after up", func() bool { return n.traffic().queries > before.queries })
			}
			// a query leaves and is counted under the lock, so the link's own count stands beside the traffic whatever of its burst has gone
			d := c.discovery
			d.mu.Lock()
			got, changed := n.traffic(), recorded(n.events, "discovery.changed")[changes:]
			admits := d.wire != nil && d.wire.HasRecord(third)
			sent := 0
			for _, link := range d.links {
				sent += int(link.sent)
			}
			d.mu.Unlock()
			if !discover {
				if got != before || len(changed) != 1 || changed[0].Attrs["reason"] != "off" {
					t.Errorf("up took discovery from %+v to %+v with the changes %+v, want it off as the file asks", before, got, changed)
				}
				n.closed(t, "off")
				return
			}
			// one start sends the link's one burst, and a second start would begin another that this count leaves out
			before.opens, before.queries = before.opens+1, before.queries+sent
			if got != before || len(changed) != 1 || changed[0].Attrs["enabled"] != "true" {
				t.Errorf("up took discovery to %+v with the changes %+v, want %+v and it on once", got, changed, before)
			}
			if !admits {
				t.Error("discovery does not admit the node the trust document gained while this one was down")
			}
		})
	}
}

// the end of the daemon closes discovery and drops its entries, and is no change of whether discovery is on
func TestDaemonEndClosesDiscoveryWithNoChange(t *testing.T) {
	n := newDiscoveringNode(t, true)
	if err := n.client.SetStateDir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	_, stop := run(t, n.loopbackNode)
	ask := n.meets(t)
	stop()
	ended := n.traffic()
	d := n.client.discovery
	if d.socket != nil || d.wire != nil || len(d.links) != 0 {
		t.Errorf("the end of the daemon left the socket %v, the wire %v and %d links", d.socket, d.wire, len(d.links))
	}
	_ = ask(13001)
	settle(t)
	if got := n.traffic(); got != ended {
		t.Errorf("discovery went from %+v to %+v after the daemon had ended", ended, got)
	}
	if expired, changed := recorded(n.events, "discovery.expired"), recorded(n.events, "discovery.changed"); len(expired) != 1 || len(changed) != 1 {
		t.Errorf("the end of the daemon recorded %+v and %+v, want bravo's entry gone and discovery's start alone", expired, changed)
	}
}

// a node with link.discover off reads the same down and up, with nothing opened, sent or recorded
func TestDownAndUpLeaveDiscoveryTheFileTurnsOff(t *testing.T) {
	n := newDiscoveringNode(t, false)
	c := n.client
	if err := c.SetStateDir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	run(t, n.loopbackNode)
	n.closed(t, "off")
	n.down(t)
	n.closed(t, "off")
	if _, err := c.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	settle(t)
	n.closed(t, "off")
	if got := n.traffic(); got != (discoveryTraffic{}) {
		t.Errorf("a discovery the file turns off has the traffic %+v", got)
	}
	if changed := recorded(n.events, "discovery.changed"); len(changed) != 0 {
		t.Errorf("a discovery the file turns off recorded %+v", changed)
	}
}
