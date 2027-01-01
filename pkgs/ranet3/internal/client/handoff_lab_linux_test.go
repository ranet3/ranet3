// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package client

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

const (
	// handoffHello is each node's Babel Hello interval, which sets how long an end holds a neighbor that went silent
	handoffHello = time.Second
	// handoffFlap is how long a short flap holds the link down at least, the design's short flap
	handoffFlap = 2 * time.Second
	// handoffFlapMost is the longest a short flap may hold before it fails, short of the earliest an end can time a silent
	// neighbor out, 3.5 Hello intervals after a Hello it sent up to 15/16 of an interval before the flap
	handoffFlapMost = 5 * handoffHello / 2
	// handoffFlapTries is how many flaps a run makes before it fails for want of a short one, since the host can undo one late
	// while it works on its other links, and that one was no short flap
	handoffFlapTries = 3
	// handoffEvery is how far apart each direction's datagrams are sent, which is how finely a loss is placed
	handoffEvery = 10 * time.Millisecond
	// handoffLead is how many datagrams each direction delivers ahead of a fault, during it where the path carries them, and after it
	handoffLead = 100
	// handoffSample is how often a node's drop counters are read while traffic runs, so a neighbor gone by the end of a run,
	// or one made anew, loses from the count at most what it dropped since the read before
	handoffSample = 50 * time.Millisecond
	// handoffStray bounds what crosses the transit node in a run besides each of the run's datagrams once: the few of the run
	// before still on their way, and the errors a closed socket sends back for them and for this run's last, where a loop
	// repeats each datagram it holds until its TTL runs out
	handoffStray = handoffLead
	// handoffSize is a datagram's payload
	handoffSize = 1200
	handoffPort = 7001
	// handoffApart is how far apart the two ends' clocks stand, past any time a run could measure, so a time taken across them shows
	handoffApart = 1000 * time.Hour
	// handoffLink is each end's name of the link the two share
	handoffLink = "lan0"
)

// handoffNodes are the nodes of the lab's trust document, each in an organization of its own, with the overlay address it signs for each
// the first two share a link, the last carries transit between them, and the third runs nowhere
var handoffNodes = [4]struct {
	name    string
	overlay netip.Addr
}{
	{"org-a/node-1", netip.MustParseAddr("192.0.2.1")},
	{"org-b/node-2", netip.MustParseAddr("192.0.2.2")},
	{"org-c/node-3", netip.MustParseAddr("192.0.2.3")},
	{"org-d/node-4", netip.MustParseAddr("192.0.2.4")},
}

// handoffTransit is the place in handoffNodes of the node that carries transit
const handoffTransit = 3

var (
	// handoffLAN is each end's address on the link they share
	handoffLAN = [2]netip.Prefix{netip.MustParsePrefix("198.51.100.1/24"), netip.MustParsePrefix("198.51.100.2/24")}
	// handoffUplinks join each end to the transit node
	handoffUplinks = [2]labLink{
		{places: [2]int{0, handoffTransit}, ends: [2]netip.Prefix{netip.MustParsePrefix("203.0.113.1/30"), netip.MustParsePrefix("203.0.113.2/30")}},
		{places: [2]int{1, handoffTransit}, ends: [2]netip.Prefix{netip.MustParsePrefix("203.0.113.5/30"), netip.MustParsePrefix("203.0.113.6/30")}},
	}
)

// handoffEnd is one of the two nodes on the shared link, with the clock everything of its own is timed on
type handoffEnd struct {
	*labNode
	started time.Time
	ahead   time.Duration
}

func (e *handoffEnd) at(when time.Time) time.Duration { return when.Sub(e.started) + e.ahead }
func (e *handoffEnd) now() time.Duration              { return e.at(time.Now()) }

// handoffLab is two ends on one link, a bridge in a namespace of its own, so a fault at one end's port leaves the other's carrier up,
// and a transit node each reaches over an uplink of its own
type handoffLab struct {
	ends    [2]*handoffEnd
	transit *labNode
	link    *netnstest.Thread
	// runs is how many runs of traffic the lab began
	runs uint64
	// direct is whether the first end dials the second over the link, where the mesh otherwise carries everything between them
	direct bool
}

// handoffDocument lists handoffNodes, each with a key of its own in keys, and the endpoints the lab's nodes are dialed at
func handoffDocument(keys [4]ed25519.PrivateKey) trustdoc.Document {
	document := trustdoc.Document{Overlay: []string{labOverlay[0].String()}}
	for i, node := range handoffNodes {
		key := publicKeyText(keys[i].Public().(ed25519.PublicKey))
		entry := trustdoc.Node{Name: node.name, Key: &key, Endpoints: []trustdoc.Endpoint{}, Addresses: []trustdoc.HostAddress{{Address: node.overlay.String()}}}
		dialed := []netip.Prefix{}
		switch i {
		case 0, 1:
			dialed = append(dialed, handoffLAN[i])
		case handoffTransit:
			dialed = append(dialed, handoffUplinks[0].ends[1], handoffUplinks[1].ends[1])
		}
		for serial, address := range dialed {
			text := address.Addr().String()
			entry.Endpoints = append(entry.Endpoints, syntheticEndpoint(fmt.Sprint(serial), "ip4", &text, labMeshPort))
		}
		document.Nodes = append(document.Nodes, entry)
	}
	return document
}

// startHandoffLab runs the lab and returns once each end sends to the other over the link where direct is set, and through the transit node where it is not
func startHandoffLab(t *testing.T, direct bool) *handoffLab {
	t.Helper()
	if os.Getuid() != 0 {
		t.Skip("creating a tun needs root on linux")
	}
	var keys [4]ed25519.PrivateKey
	for i := range keys {
		var err error
		if _, keys[i], err = ed25519.GenerateKey(rand.Reader); err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	trustPath := filepath.Join(dir, "trust.cose")
	document := handoffDocument(keys)
	firstSignedRoster(t, trustPath, document)

	lab := &handoffLab{link: netnstest.StartThread(t), direct: direct}
	nodes := map[int]*labNode{}
	for _, place := range []int{0, 1, handoffTransit} {
		nodes[place] = &labNode{loopbackNode: &loopbackNode{name: handoffNodes[place].name, port: labMeshPort, events: events.New()}, ns: netnstest.StartThread(t)}
	}
	started := time.Now()
	for i := range lab.ends {
		lab.ends[i] = &handoffEnd{labNode: nodes[i], started: started, ahead: time.Duration(i) * handoffApart}
	}
	lab.transit = nodes[handoffTransit]
	lab.join(t)

	transit := handoffNodes[handoffTransit].name
	dials := map[int][]string{0: {transit + ":0"}, 1: {transit + ":1"}}
	if direct {
		dials[0] = append(dials[0], handoffNodes[1].name+":0")
	}
	var running []*loopbackNode
	for _, place := range []int{0, 1, handoffTransit} {
		node := nodes[place]
		keyPath := filepath.Join(dir, fmt.Sprintf("key-%d.pem", place))
		writeKey(t, keyPath, keys[place])
		var body strings.Builder
		fmt.Fprintf(&body, "node: %s\nauth:\n  keys: [%s]\n  trust: %s\n  authority: [%q]\nlink:\n  port: %d\n  listen: true\n  endpoints:\n",
			node.name, keyPath, trustPath, syntheticAuthority(t), labMeshPort)
		for _, endpoint := range document.Nodes[place].Endpoints {
			fmt.Fprintf(&body, "    - serial: %q\n      family: ip4\n", *endpoint.ID)
		}
		if len(dials[place]) != 0 {
			fmt.Fprintf(&body, "dial:\n  to: [%s]\n", strings.Join(dials[place], ", "))
		}
		overlay := netip.PrefixFrom(handoffNodes[place].overlay, 32)
		fmt.Fprintf(&body, "cap:\n  babel:\n    hello: %s\n  route:\n    announce: [%q]\n", handoffHello, overlay)
		if place == handoffTransit {
			body.WriteString("  transit: {}\n")
		}
		node.configPath = filepath.Join(dir, fmt.Sprintf("config-%d.yaml", place))
		if err := os.WriteFile(node.configPath, []byte(body.String()), 0o600); err != nil {
			t.Fatal(err)
		}
		var err error
		if node.cfg, err = config.Load(node.configPath); err != nil {
			t.Fatalf("%s: %v", node.name, err)
		}
		if err := node.ns.Do(func() (err error) {
			node.client, err = New(node.cfg, filepath.Join(dir, fmt.Sprintf("state-%d", place)), node.events)
			return err
		}); err != nil {
			t.Fatalf("build %s: %v", node.name, err)
		}
		// the client holds its tun, hub, watch and store lock from here, whatever fails after
		t.Cleanup(func() { _ = node.client.Close() })
		if err := inNamespace(node.ns, func(netlink netnstest.Netlink) error {
			if err := netlink.AddAddresses(node.client.Mesh.Name, overlay); err != nil {
				return err
			}
			return labRouteDevice(netlink, unix.RTM_NEWROUTE, node.client.Mesh.Name, labOverlay[0])
		}); err != nil {
			t.Fatalf("route %s's overlay to its tun: %v", node.name, err)
		}
		running = append(running, node.loopbackNode)
	}
	run(t, running...)
	lab.settled(t)
	return lab
}

// join makes the link, a bridge with a port to each end, and the uplinks
func (l *handoffLab) join(t *testing.T) {
	t.Helper()
	inLink := func(f func(netnstest.Netlink) error) {
		t.Helper()
		if err := inNamespace(l.link, f); err != nil {
			t.Fatalf("make the link: %v", err)
		}
	}
	inLink(func(netlink netnstest.Netlink) error {
		return netlink.Request(unix.RTM_NEWLINK, unix.NLM_F_CREATE|unix.NLM_F_EXCL, slices.Concat(netnstest.IfInfo(0, unix.IFF_UP),
			netnstest.Attr(unix.IFLA_IFNAME, netnstest.CString("bridge")), netnstest.Attr(unix.IFLA_LINKINFO, netnstest.Attr(unix.IFLA_INFO_KIND, netnstest.CString("bridge")))))
	})
	for i, end := range l.ends {
		if err := inNamespace(end.ns, func(netlink netnstest.Netlink) error {
			if err := netlink.AddVeth(handoffLink, handoffLinkPort(i), 0, l.link.Path); err != nil {
				return err
			}
			return netlink.AddAddresses(handoffLink, handoffLAN[i])
		}); err != nil {
			t.Fatalf("join %s to the link: %v", end.name, err)
		}
		inLink(func(netlink netnstest.Netlink) error {
			bridge, err := net.InterfaceByName("bridge")
			if err != nil {
				return err
			}
			port, err := net.InterfaceByName(handoffLinkPort(i))
			if err != nil {
				return err
			}
			return netlink.Request(unix.RTM_NEWLINK, 0, slices.Concat(netnstest.IfInfo(port.Index, unix.IFF_UP), netnstest.Attr(unix.IFLA_MASTER, netnstest.U32(uint32(bridge.Index)))))
		})
		labPair(t, end.labNode, l.transit, handoffUplinks[i])
	}
}

// handoffLinkPort is the link's port to the end at place
func handoffLinkPort(place int) string { return fmt.Sprintf("port%d", place) }

// inNamespace runs f with a netlink socket of ns's namespace
func inNamespace(ns *netnstest.Thread, f func(netnstest.Netlink) error) error {
	return ns.Do(func() error {
		netlink, err := netnstest.OpenNetlink()
		if err != nil {
			return err
		}
		defer netlink.Close()
		return f(netlink)
	})
}

// handoffRouteTo is the prefix the end at place announces
func handoffRouteTo(place int) netip.Prefix {
	return netip.PrefixFrom(handoffNodes[place].overlay, 32)
}

// via is the node the end at place sends the other end's traffic to, empty for none, and how many it could
func (l *handoffLab) via(place int) (string, int) {
	for _, route := range l.ends[place].client.speaker.RouteDump() {
		if route.Destination == handoffRouteTo(1-place) && !route.Source.IsValid() {
			node, _, _ := strings.Cut(route.Via, ":")
			return node, route.Candidates
		}
	}
	return "", 0
}

// routed waits until each end sends the other's traffic to want of it, able to send it least ways
func (l *handoffLab) routed(t *testing.T, what string, want func(place int) string, least int) {
	t.Helper()
	waitFor(t, convergeBudget, what, func() bool {
		for place := range l.ends {
			if node, ways := l.via(place); node != want(place) || ways < least {
				return false
			}
		}
		return true
	})
}

func throughTransit(int) string { return handoffNodes[handoffTransit].name }

// settled waits until the ends send to each other as the lab has them do with no fault, the way through the transit node known beside the link
func (l *handoffLab) settled(t *testing.T) {
	t.Helper()
	if l.direct {
		l.routed(t, "each end to send to the other over the link, with the way through the transit node beside it", func(place int) string { return handoffNodes[1-place].name }, 2)
		return
	}
	l.routed(t, "each end to send to the other through the transit node", throughTransit, 1)
}

// signals is every network change the end at place has recorded
func (l *handoffLab) signals(place int) []control.Event {
	return recorded(l.ends[place].events, "network.changed")
}

// turns are the route changes the end at place made toward the other end from since on, on its own clock
func (l *handoffLab) turns(place int, since time.Duration) (turns []control.Event) {
	end := l.ends[place]
	for _, event := range recorded(end.events, "babel.route.selected") {
		if end.at(event.At) >= since && event.Attrs["route"] == handoffRouteTo(1-place).String() {
			turns = append(turns, event)
		}
	}
	return turns
}

// left is when the end at place first sent the other's traffic through the transit node from since on, on its own clock
func (l *handoffLab) left(place int, since time.Duration) (time.Duration, bool) {
	for _, turn := range l.turns(place, since) {
		if strings.HasPrefix(turn.Peer, throughTransit(place)+":") {
			return l.ends[place].at(turn.At), true
		}
	}
	return 0, false
}

// switches are the route changes the end at place made toward the other end from since on, with the neighbor each left
// the speaker sets the route before it records the change, so each is timed after the datagrams it dropped were sent
func (l *handoffLab) switches(place int, since time.Duration) (switches []handoffSwitch) {
	for _, turn := range l.turns(place, since) {
		switches = append(switches, handoffSwitch{at: l.ends[place].at(turn.At), left: turn.Attrs["from"]})
	}
	return switches
}

// linkState is whether the kernel of the end at place holds its side of the link up, and its address there
func (l *handoffLab) linkState(place int) (up, addressed bool, err error) {
	err = l.ends[place].ns.Do(func() error {
		link, err := net.InterfaceByName(handoffLink)
		if err != nil {
			return err
		}
		addresses, err := link.Addrs()
		if err != nil {
			return err
		}
		up = link.Flags&net.FlagUp != 0
		addressed = slices.ContainsFunc(addresses, func(address net.Addr) bool { return address.String() == handoffLAN[place].String() })
		return nil
	})
	return up, addressed, err
}

// handoffFlow is one direction's traffic while it runs
type handoffFlow struct {
	from, to         *handoffEnd
	sender, receiver *net.UDPConn
	// run is in every datagram, since one of the run before can arrive once this one holds its port
	run     uint64
	mu      sync.Mutex
	stream  handoffStream
	highest int
}

// traffic sends from each end to the other until the returned stop, which returns both streams by the sender's place, and how
// many datagrams the two sent in all, the ones past the streams' cut included
func (l *handoffLab) traffic(t *testing.T) (flows [2]*handoffFlow, stop func() ([2]handoffReading, int)) {
	t.Helper()
	var sockets [2]*net.UDPConn
	for i, end := range l.ends {
		if err := end.ns.Do(func() (err error) {
			sockets[i], err = net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(handoffNodes[i].overlay, handoffPort)))
			return err
		}); err != nil {
			t.Fatalf("open %s's socket: %v", end.name, err)
		}
		t.Cleanup(func() { _ = sockets[i].Close() })
	}
	ctx, cancel := context.WithCancel(context.Background())
	var senders, receivers sync.WaitGroup
	l.runs++
	for i := range flows {
		flow := &handoffFlow{from: l.ends[i], to: l.ends[1-i], sender: sockets[i], receiver: sockets[1-i], run: l.runs, highest: -1}
		flows[i] = flow
		senders.Go(func() { flow.send(ctx, netip.AddrPortFrom(handoffNodes[1-i].overlay, handoffPort)) })
		receivers.Go(flow.receive)
	}
	t.Cleanup(cancel)
	return flows, func() (readings [2]handoffReading, sent int) {
		t.Helper()
		var last [2]int
		for i, flow := range flows {
			last[i] = flow.count()
		}
		// what is sent past the last datagram read gives each one up to it the time to arrive, out of order included
		carried(t, flows, "the end of the traffic")
		cancel()
		senders.Wait()
		for _, socket := range sockets {
			_ = socket.Close()
		}
		receivers.Wait()
		for i, flow := range flows {
			stream := flow.stream
			sent += len(stream.sent)
			stream.sent = stream.sent[:last[i]]
			stream.arrivals = slices.DeleteFunc(stream.arrivals, func(arrival handoffArrival) bool { return arrival.seq >= last[i] })
			readings[i] = stream.read()
		}
		return readings, sent
	}
}

// handoffPayload is the datagram at seq of a run
func handoffPayload(run uint64, seq int) []byte {
	payload := make([]byte, handoffSize)
	binary.BigEndian.PutUint64(payload, run)
	binary.BigEndian.PutUint64(payload[8:], uint64(seq))
	return payload
}

func (f *handoffFlow) send(ctx context.Context, to netip.AddrPort) {
	ticker := time.NewTicker(handoffEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		f.mu.Lock()
		seq := len(f.stream.sent)
		f.stream.sent = append(f.stream.sent, f.from.now())
		f.mu.Unlock()
		// a send the host refuses reads as a datagram lost
		_, _ = f.sender.WriteToUDPAddrPort(handoffPayload(f.run, seq), to)
	}
}

func (f *handoffFlow) receive() {
	payload := make([]byte, handoffSize)
	for {
		n, _, err := f.receiver.ReadFromUDPAddrPort(payload)
		now := f.to.now()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err == nil {
			f.take(payload[:n], now)
		}
	}
}

// take records the arrival at now of one of the run's own datagrams
func (f *handoffFlow) take(datagram []byte, now time.Duration) {
	if len(datagram) != handoffSize || binary.BigEndian.Uint64(datagram) != f.run {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	seq := int(binary.BigEndian.Uint64(datagram[8:]))
	f.stream.arrivals = append(f.stream.arrivals, handoffArrival{seq, now})
	f.highest = max(f.highest, seq)
}

// count is how many datagrams the flow has sent
func (f *handoffFlow) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.stream.sent)
}

// carried waits until each flow delivered a datagram sent handoffLead after now
func carried(t *testing.T, flows [2]*handoffFlow, during string) {
	t.Helper()
	targets := [2]int{flows[0].count() + handoffLead, flows[1].count() + handoffLead}
	for i, flow := range flows {
		target := targets[i]
		waitFor(t, convergeBudget, fmt.Sprintf("a datagram from %s to %s at %s", flow.from.name, flow.to.name, during), func() bool {
			flow.mu.Lock()
			defer flow.mu.Unlock()
			return flow.highest >= target
		})
	}
}

// countDrops counts by neighbor the packets node itself drops from now until the returned stop, but for what its delay control
// sheds, which comes at no route change
// what was queued to a neighbor as a route turned from it is among them, and so are the refusals of the dataplane's budget,
// of a closing peer and of sealing, which no counter tells apart
func countDrops(t *testing.T, node *labNode) (stop func() map[string]uint64) {
	read := func() map[string]uint64 {
		drops := map[string]uint64{}
		for _, neighbor := range node.client.speaker.Stats().Neighbors {
			drops[neighbor.Peer] += neighbor.Dropped - neighbor.DelayDropped
		}
		return drops
	}
	last, counted := read(), map[string]uint64{}
	add := func() {
		now := read()
		for peer, count := range now {
			// a neighbor new since the read before, or made anew below its count there, counts from zero
			if was, ok := last[peer]; ok && count >= was {
				count -= was
			}
			counted[peer] += count
		}
		last = now
	}
	done := make(chan struct{})
	var sampler sync.WaitGroup
	sampler.Go(func() {
		ticker := time.NewTicker(handoffSample)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				add()
			}
		}
	})
	halt := sync.OnceFunc(func() {
		close(done)
		sampler.Wait()
	})
	t.Cleanup(halt)
	return func() map[string]uint64 {
		halt()
		add()
		return counted
	}
}

// handoffFault is something that goes wrong with the link at one end
type handoffFault struct {
	name        string
	apply, undo func(l *handoffLab, place int) error
	// up and addressed are the faulted end's side of the link while the fault holds, as its kernel reads it
	up, addressed bool
	// removed names the key of network.changed, and its value, that the faulted end's watch records of the fault, none where nothing signals it
	removed func(place int) (key, value string)
	// deaf is whether the faulted end also loses what the other sends it
	deaf bool
	// flap undoes the fault handoffFlap after it was made, whatever either end did meanwhile, where any other holds until both
	// ends send through the transit node
	flap bool
}

var handoffFaults = []handoffFault{
	{
		name: "silent loss", up: true, addressed: true,
		apply: func(l *handoffLab, place int) error {
			return l.nft(fmt.Sprintf("table netdev silent { chain loss { type filter hook ingress device %q priority 0; policy accept; meta protocol ip drop; }; }", handoffLinkPort(place)))
		},
		undo: func(l *handoffLab, _ int) error { return l.nft("delete table netdev silent") },
	},
	{
		name: "link down", addressed: true, deaf: true, removed: handoffLinkRemoved,
		apply: func(l *handoffLab, place int) error { return l.setLink(place, 0) },
		undo:  func(l *handoffLab, place int) error { return l.setLink(place, unix.IFF_UP) },
	},
	{
		name: "address removed", up: true, deaf: true,
		removed: func(place int) (string, string) { return "ipv4_links_changed", handoffLink },
		apply: func(l *handoffLab, place int) error {
			return l.onLink(place, func(netlink netnstest.Netlink, index int) error { return netlink.DelAddress(index, handoffLAN[place]) })
		},
		undo: func(l *handoffLab, place int) error {
			return l.onLink(place, func(netlink netnstest.Netlink, index int) error { return netlink.AddAddress(index, handoffLAN[place]) })
		},
	},
	{
		name: "short flap", addressed: true, deaf: true, flap: true, removed: handoffLinkRemoved,
		apply: func(l *handoffLab, place int) error { return l.setLink(place, 0) },
		undo:  func(l *handoffLab, place int) error { return l.setLink(place, unix.IFF_UP) },
	},
}

func handoffLinkRemoved(int) (string, string) { return "ipv4_links_removed", handoffLink }

// nft runs command in the link's namespace
func (l *handoffLab) nft(command string) error {
	return l.link.Do(func() error {
		if output, err := exec.Command("nft", command).CombinedOutput(); err != nil {
			return fmt.Errorf("nft %s: %w: %s", command, err, output)
		}
		return nil
	})
}

// onLink runs f on the link's side of the end at place
func (l *handoffLab) onLink(place int, f func(netlink netnstest.Netlink, index int) error) error {
	return inNamespace(l.ends[place].ns, func(netlink netnstest.Netlink) error {
		link, err := net.InterfaceByName(handoffLink)
		if err != nil {
			return err
		}
		return f(netlink, link.Index)
	})
}

// setLink sets the up flag of the link's side of the end at place to up, IFF_UP or 0
func (l *handoffLab) setLink(place int, up uint32) error {
	return l.onLink(place, func(netlink netnstest.Netlink, index int) error {
		message := netnstest.IfInfo(index, unix.IFF_UP)
		// ifi_flags of struct ifinfomsg, whose ifi_change IfInfo set to the one flag
		binary.NativeEndian.PutUint32(message[8:], up)
		return netlink.Request(unix.RTM_NEWLINK, 0, message)
	})
}

// handoffRun holds the readings of a run under traffic, each by the place of the end it is of, the sender's for a stream
type handoffRun struct {
	// fault is from ahead of the fault to after it was undone, on each end's clock
	fault [2]handoffSpan
	// held is how long the fault held at most, from ahead of making it to after its undo, on the faulted end's clock
	held time.Duration
	// undoing is each end's clock right before the fault was undone, the latest a route change counts as made under it
	undoing  [2]time.Duration
	readings [2]handoffReading
	// signals are each end's network changes from the fault on
	signals [2][]control.Event
	// switches are each end's route changes toward the other end from the start of the traffic on
	switches [2][]handoffSwitch
	// dropped counts by neighbor the packets each end dropped itself, which no fault of the link did
	dropped [2]map[string]uint64
	// forwarded is how many datagrams the transit node carried
	forwarded uint64
}

// measure runs traffic both ways through fault at the end at place, or through none where fault applies nothing
func (l *handoffLab) measure(t *testing.T, fault handoffFault, place int) handoffRun {
	t.Helper()
	var result handoffRun
	var before [2]int
	var began [2]time.Duration
	var drops [2]func() map[string]uint64
	for i, end := range l.ends {
		before[i], began[i], drops[i] = len(l.signals(i)), end.now(), countDrops(t, end.labNode)
	}
	forwarded := l.transit.client.Mesh.TransitCounters().Forwarded
	flows, stop := l.traffic(t)
	carried(t, flows, "the start")
	// an end can turn from the link after the run before ended, by the Hellos a flap cost it, and a fault is read from the path
	// the lab has with none
	l.settled(t)

	faulted := l.ends[place]
	for i, end := range l.ends {
		result.fault[i].from = end.now()
	}
	if fault.apply == nil {
		carried(t, flows, "no fault")
	} else {
		if err := fault.apply(l, place); err != nil {
			t.Fatalf("%s at %s: %v", fault.name, faulted.name, err)
		}
		// the host can take long to make a fault too, so a flap's time runs from here, where the kernel holds the link down
		made := faulted.now()
		undone := false
		// a run that fails from here leaves the lab without its fault for whatever runs after it
		t.Cleanup(func() {
			if !undone {
				if err := fault.undo(l, place); err != nil {
					t.Errorf("undo %s at %s: %v", fault.name, faulted.name, err)
				}
			}
		})
		for i := range l.ends {
			up, addressed, err := l.linkState(i)
			if wantUp, wantAddressed := i != place || fault.up, i != place || fault.addressed; err != nil || up != wantUp || addressed != wantAddressed {
				t.Errorf("under the fault %s's kernel holds the link up %t and addressed %t (%v), want %t and %t", l.ends[i].name, up, addressed, err, wantUp, wantAddressed)
			}
		}
		if fault.flap {
			time.Sleep(made + handoffFlap - faulted.now())
		} else {
			if fault.removed != nil {
				waitFor(t, convergeBudget, faulted.name+"'s watch to record the fault", func() bool { return len(l.signals(place)) > before[place] })
			}
			l.routed(t, "each end to send through the transit node under the fault", throughTransit, 1)
			carried(t, flows, "the fault")
		}
		for i, end := range l.ends {
			result.undoing[i] = end.now()
		}
		if err := fault.undo(l, place); err != nil {
			t.Fatalf("undo %s at %s: %v", fault.name, faulted.name, err)
		}
		undone = true
		result.held = faulted.now() - result.fault[place].from
		if fault.removed != nil {
			address := handoffLAN[place].Addr().String()
			waitFor(t, convergeBudget, faulted.name+"'s watch to record the address back", func() bool {
				signals := l.signals(place)[before[place]:]
				return len(signals) != 0 && signals[len(signals)-1].Attrs["ipv4_added"] == address
			})
		}
	}
	for i, end := range l.ends {
		result.fault[i].to = end.now()
	}
	l.settled(t)
	carried(t, flows, "the end of the fault")
	var sent int
	result.readings, sent = stop()
	for i := range l.ends {
		result.signals[i] = l.signals(i)[before[i]:]
		result.switches[i] = l.switches(i, began[i])
		result.dropped[i] = drops[i]()
	}
	result.forwarded = l.transit.client.Mesh.TransitCounters().Forwarded - forwarded
	if result.forwarded > uint64(sent+handoffStray) {
		t.Errorf("%s carried %d datagrams, past the %d the ends sent and %d more", l.transit.name, result.forwarded, sent, handoffStray)
	}
	return result
}

// overlong is whether the run's fault was a flap held past handoffFlapMost in a try that passed every check, and so has to be
// made again, and fails the test where try was the last of handoffFlapTries
// a try that failed a check ends the tries, since only a flap that missed its own time is made again, never a result
func (r handoffRun) overlong(t *testing.T, fault handoffFault, try int) bool {
	t.Helper()
	if t.Failed() || !fault.flap || r.held <= handoffFlapMost {
		return false
	}
	if try == handoffFlapTries {
		t.Errorf("none of %d flaps held the link down within the %s a short flap may, the last for %s", try, handoffFlapMost, r.held)
		return false
	}
	t.Logf("try %d of %d held the link down %s, past the %s a short flap may, and is made again", try, handoffFlapTries, r.held, handoffFlapMost)
	return true
}

// clean fails the test where a datagram of the run was lost or arrived again, and logs how many came out of order
func (r handoffRun) clean(t *testing.T, l *handoffLab) {
	t.Helper()
	for i, reading := range r.readings {
		if reading.lost != 0 || reading.duplicated != 0 {
			t.Errorf("%s lost %d of the %d datagrams it sent and %d arrived again, in the runs %+v", l.ends[i].name, reading.lost, reading.sent, reading.duplicated, reading.losses)
		}
	}
	t.Logf("%d and %d datagrams arrived out of order, %d carried through %s", r.readings[0].reordered, r.readings[1].reordered, r.forwarded, l.transit.name)
}

// a datagram of the run before that arrives late counts for nothing in the run that holds its port now
func TestHandoffFlowTakesNoDatagramOfAnotherRun(t *testing.T) {
	flow := &handoffFlow{run: 2, highest: -1}
	flow.take(handoffPayload(1, 500), time.Second)
	flow.take(handoffPayload(2, 0), 2*time.Second)
	if want := []handoffArrival{{0, 2 * time.Second}}; !slices.Equal(flow.stream.arrivals, want) || flow.highest != 0 {
		t.Errorf("the run took the datagrams %v up to %d, want %v up to 0", flow.stream.arrivals, flow.highest, want)
	}
}

// sees runs fault at the end at place and holds what each end read of it to the fault
func (l *handoffLab) sees(t *testing.T, fault handoffFault, place int) handoffRun {
	t.Helper()
	began := time.Now()
	result := l.measure(t, fault, place)
	faulted, other := l.ends[place], l.ends[1-place]

	signals := result.signals[place]
	if fault.removed == nil {
		if len(signals) != 0 {
			t.Errorf("%s's watch recorded a fault nothing signals: %v", faulted.name, signals)
		}
	} else if key, value := fault.removed(place); signals[0].Attrs[key] != value || signals[0].Attrs["ipv4_removed"] != handoffLAN[place].Addr().String() ||
		signals[len(signals)-1].Attrs["ipv4_added"] != handoffLAN[place].Addr().String() {
		t.Errorf("%s's watch recorded %v, want first %s %s with its address removed and last the address back", faulted.name, signals, key, value)
	}
	if signals := result.signals[1-place]; len(signals) != 0 {
		t.Errorf("%s's watch recorded the other end's fault: %v", other.name, signals)
	}

	sent, heard := result.readings[place], result.readings[1-place]
	loss, ok := sent.during(result.fault[place], onSender)
	if !ok {
		t.Fatalf("what %s sent was lost nowhere across its fault: %+v", faulted.name, sent)
	}
	deaf, lost := heard.during(result.fault[place], onReceiver)
	if fault.deaf && !lost {
		t.Errorf("what %s sent was lost nowhere across %s's fault: %+v", other.name, faulted.name, heard)
	}
	// a node drops what it had queued to a neighbor as its route turns from it, and nothing else is lost where the fault
	// leaves the traffic alone
	if unaccounted := heard.unaccounted(result.switches[1-place], result.dropped[1-place]); !fault.deaf && unaccounted != 0 {
		t.Errorf("%d datagrams %s sent were lost at no route change of its own, which were %v with the drops %v: %+v",
			unaccounted, other.name, result.switches[1-place], result.dropped[1-place], heard)
	}
	if sent.duplicated+heard.duplicated != 0 {
		t.Errorf("%d datagrams arrived again", sent.duplicated+heard.duplicated)
	}

	// each figure is a difference of two readings of one clock, so none can be longer than the run
	took := time.Since(began)
	figures := map[string]time.Duration{"nothing arrived from " + faulted.name: loss.silence}
	if fault.deaf {
		figures["nothing arrived from "+other.name] = deaf.silence
	}
	// each end leaves the link while the fault holds, on its own clock, but where it is a flap
	for _, end := range []struct {
		place int
		since time.Duration
	}{{place, result.fault[place].from}, {1 - place, loss.receiver.from}} {
		name := l.ends[end.place].name
		at, ok := l.left(end.place, result.fault[end.place].from)
		if !fault.flap && (!ok || at > result.undoing[end.place]) {
			t.Errorf("%s sent none of %s's traffic through %s while the fault held, which was undone at %s on its clock: it first did at %s, %t",
				name, l.ends[1-end.place].name, l.transit.name, result.undoing[end.place], at, ok)
		}
		if ok {
			figures[name+" left the link"] = at - end.since
		}
	}
	for what, figure := range figures {
		if figure < 0 || figure > took {
			t.Errorf("%s in %s of a run of %s", what, figure, took)
		}
	}
	t.Logf("%v, held %s, %d of %d and %d of %d datagrams lost, %d and %d out of order, %v and %v dropped by the ends, %d carried through %s",
		figures, result.held, sent.lost, sent.sent, heard.lost, heard.sent, sent.reordered, heard.reordered, result.dropped[place], result.dropped[1-place],
		result.forwarded, l.transit.name)
	return result
}

// each fault of the link, at the end that dialed the session over it and at the end that answered, reads as itself: which directions lost
// their traffic across it, and what the watch of the faulted end recorded, the other end's recording nothing
// every time is read on the clock of the end it happened at, and the two clocks stand handoffApart from each other
func TestTUNHandoffLabSeesEachFaultAtEitherEnd(t *testing.T) {
	for _, fault := range handoffFaults {
		// the next fault waits for both ends of this one, so at most two labs are up at once however many processors there are
		t.Run(fault.name, func(t *testing.T) {
			for place := range 2 {
				t.Run(handoffNodes[place].name, func(t *testing.T) {
					t.Parallel()
					lab := startHandoffLab(t, true)
					for try := 1; lab.sees(t, fault, place).overlong(t, fault, try); try++ {
					}
				})
			}
		})
	}
}

// traffic over the link with no fault loses and repeats nothing, signals nothing at either end and never leaves the link
func TestTUNHandoffLabReadsCleanWithoutAFault(t *testing.T) {
	lab := startHandoffLab(t, true)
	result := lab.measure(t, handoffFault{}, 0)
	result.clean(t, lab)
	for i, end := range lab.ends {
		if len(result.signals[i]) != 0 {
			t.Errorf("%s's watch recorded %v", end.name, result.signals[i])
		}
	}
	if result.forwarded != 0 {
		t.Errorf("%s carried %d datagrams of traffic over the link", lab.transit.name, result.forwarded)
	}
}

// traffic the mesh carries through the transit node loses nothing to a fault of the link the ends share
// and the trust document every node holds names the owner of each address, in an organization of its own
func TestTUNHandoffLabCarriesTrafficThroughTheTransitNode(t *testing.T) {
	lab := startHandoffLab(t, false)
	for _, node := range []*labNode{lab.ends[0].labNode, lab.ends[1].labNode, lab.transit} {
		organizations := map[string]bool{}
		for _, listed := range handoffNodes {
			owner, ok := node.client.index().Owner(listed.overlay)
			if !ok || owner != identity.MustParse(listed.name) {
				t.Errorf("%s holds %s of %s as %v's, %t", node.name, listed.overlay, listed.name, owner, ok)
			}
			organization, _ := owner.NodeParts()
			organizations[organization] = true
		}
		if len(organizations) != len(handoffNodes) {
			t.Errorf("%s's trust document names the organizations %v, want %d", node.name, organizations, len(handoffNodes))
		}
	}
	// the link carries none of the traffic, so a fault at the other end would show nothing a fault at this one does not
	for _, fault := range handoffFaults {
		// a run that failed leaves the lab in a state no later run is measured from
		if !t.Run(fmt.Sprintf("%s at %s", fault.name, lab.ends[0].name), func(t *testing.T) {
			for try := 1; ; try++ {
				result := lab.measure(t, fault, 0)
				result.clean(t, lab)
				if sent := result.readings[0].sent + result.readings[1].sent; result.forwarded < uint64(sent) {
					t.Errorf("%s carried %d of the %d datagrams", lab.transit.name, result.forwarded, sent)
				}
				if !result.overlong(t, fault, try) {
					return
				}
			}
		}) {
			return
		}
	}
}
