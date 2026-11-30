// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package client

import (
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/lan"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// A shared link has three consumers that each send, receive and answer on its own socket.
func TestDiscoverySocketThreeMemberBridgeConsumer(t *testing.T) {
	netnstest.EnterEmpty(t)
	command := func(args ...string) {
		t.Helper()
		if output, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %s: %v", args, output, err)
		}
	}
	command("link", "add", "disc-br", "type", "bridge")
	command("link", "set", "disc-br", "up")
	n, err := netnstest.OpenNetlink()
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	type member struct {
		ns     *netnstest.Thread
		name   string
		id     identity.Identity
		prefix netip.Prefix
		index  int
		socket *discoverySocket
		client *Client
		d      *discovery
	}
	ids := [3]identity.Identity{discoverySelf, discoveryPeer, identity.MustParse("example/third")}
	var members [3]member
	var nodes []trustdoc.Node
	serial := "0"
	for i := range members {
		m := &members[i]
		m.ns = netnstest.StartThread(t)
		m.name, m.id = fmt.Sprintf("lan-m%d", i), ids[i]
		m.prefix = netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(10 + i)}), 24)
		bridgeEnd := fmt.Sprintf("lan-bridge%d", i)
		if err := n.AddVeth(bridgeEnd, m.name, 0, m.ns.Path); err != nil {
			t.Fatal(err)
		}
		command("link", "set", bridgeEnd, "master", "disc-br")
		command("link", "set", bridgeEnd, "up")
		if err := m.ns.Do(func() (err error) {
			inside, err := netnstest.OpenNetlink()
			if err != nil {
				return err
			}
			defer inside.Close()
			if err := inside.AddAddresses(m.name, m.prefix); err != nil {
				return err
			}
			iface, err := net.InterfaceByName(m.name)
			if err != nil {
				return err
			}
			m.index = iface.Index
			m.socket, err = listenDiscovery()
			return err
		}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { m.socket.conn.Close() })
		keyDER, err := x509.MarshalPKIXPublicKey(discoveryKey(byte(i + 1)).Public())
		if err != nil {
			t.Fatal(err)
		}
		key := base64.StdEncoding.EncodeToString(keyDER)
		nodes = append(nodes, trustdoc.Node{Name: m.id.String(), Key: &key, Endpoints: []trustdoc.Endpoint{{ID: &serial, Family: "ip4", Port: 13000}}})
	}
	index, err := trustdoc.NewIndex(trustdoc.Document{Nodes: nodes})
	if err != nil {
		t.Fatal(err)
	}
	type answerTarget struct {
		sender int
		to     netip.AddrPort
	}
	answerTargets := make(chan answerTarget, 6)
	for i := range members {
		m := &members[i]
		network := &discoveryNetwork{state: kernel.NetworkState{IPv4: kernel.NetworkFamily{Links: []kernel.Link{{Name: m.name, Prefixes: []netip.Prefix{m.prefix}}}}}}
		m.client = &Client{events: events.New(), network: network, privateKeys: []trustdoc.DeviceSigner{testSigner(discoveryKey(byte(i + 1)))}, sessions: newSessionSet()}
		view := discoveryView(index, true)
		view.cfg.Node = m.id
		m.client.serving.Store(view)
		m.d = newDiscovery(m.client)
		m.client.discovery = m.d
		m.d.interfaceOf = func(name string) (*net.Interface, error) {
			if name != m.name {
				return nil, fmt.Errorf("unrecognized discovery link %s", name)
			}
			return &net.Interface{Index: m.index, Flags: net.FlagUp | net.FlagBroadcast}, nil
		}
		m.d.transmit = func([]byte, int, netip.Addr, netip.AddrPort) error { return nil }
		m.d.sync(time.Now())
		if m.d.wire == nil || m.d.links[m.name] == nil {
			t.Fatal("member did not select its signed link")
		}
		if ttl, err := m.socket.packet.TTL(); err != nil || ttl != 255 {
			t.Fatalf("member %d discovery query TTL = %d, want 255: %v", i, ttl, err)
		}
		m.d.socket = m.socket
		m.d.transmit = func(packet []byte, index int, source netip.Addr, to netip.AddrPort) error {
			message, err := lan.Decode(packet)
			if err != nil {
				return err
			}
			if message.Kind == lan.Answer {
				select {
				case answerTargets <- answerTarget{i, to}:
				default:
				}
			}
			return m.socket.send(packet, index, source, to)
		}
		m.d.generation++
		generation := m.d.generation
		done := make(chan struct{})
		go func() {
			m.d.receive(m.socket, generation)
			close(done)
		}()
		t.Cleanup(func() {
			_ = m.socket.conn.Close()
			m.d.close()
			<-done
		})
	}
	var due time.Time
	for i := range members {
		m := &members[i]
		if next := m.d.links[m.name].link.Next(); next.After(due) {
			due = next
		}
	}
	time.Sleep(time.Until(due))
	for i := range members {
		m := &members[i]
		m.d.mu.Lock()
		m.d.advance(time.Now())
		sent := m.d.links[m.name].sent
		m.d.mu.Unlock()
		if sent != 1 {
			t.Fatalf("member %d did not send its query: sent %d", i, sent)
		}
	}
	for range len(members) * (len(members) - 1) {
		select {
		case answer := <-answerTargets:
			valid := false
			if answer.to.Port() == lan.DiscoveryPort {
				for i := range members {
					if i != answer.sender && answer.to.Addr() == members[i].prefix.Addr() {
						valid = true
						break
					}
				}
			}
			if !valid {
				t.Fatalf("member %d answered to the wrong destination: %v", answer.sender, answer.to)
			}
		case <-time.After(discoveryReadTimeout):
			t.Fatal("members did not send their answers")
		}
	}
	waitFor(t, 3*discoveryReadTimeout, "all consumers to exchange queries and answers", func() bool {
		for i := range members {
			m := &members[i]
			m.d.mu.Lock()
			link := m.d.links[m.name]
			ready := link.sent == 1 && link.answered == 2 && len(link.active) == 2
			m.d.mu.Unlock()
			if !ready {
				return false
			}
		}
		return true
	})
	for i := range members {
		m := &members[i]
		m.d.mu.Lock()
		link := m.d.links[m.name]
		sent, answered, refused := link.sent, link.answered, len(link.refused)
		m.d.mu.Unlock()
		if sent != 1 || answered != 2 || refused != 0 || len(discoveryEvents(m.client.events, "discovery.refused")) != 0 {
			t.Fatalf("member %d: sent %d, answered %d, refused %d", i, sent, answered, refused)
		}
	}
}
