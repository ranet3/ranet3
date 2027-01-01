// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

const (
	// natNodeDir and natNodeSocket name the directory and the control socket of the node TestNATNodeHelper runs
	natNodeDir    = "RANET3_NAT_NODE"
	natNodeSocket = "RANET3_NAT_SOCKET"

	natLinkPort = 4500
	natDataPort = 7001
	// natEvery is how far apart each end's datagrams are, which keep the demand for a direct session
	natEvery = 50 * time.Millisecond
	// natMeets bounds the first path between two ends, and the session of their own after it
	natMeets = 60 * time.Second
	// natWholeAttempt is longer than one attempt at a direct session, the end of its exchange included
	natWholeAttempt = 30 * time.Second
	// natAlone is how many times each end hears the other while the transit node has to forward nothing
	natAlone = 20
)

// natLabNodes are two ends and the node each has a session with, each in an organization of its own
var natLabNodes = [3]struct {
	name    string
	overlay netip.Addr
}{
	{"org-a/node-1", netip.MustParseAddr("192.0.2.1")},
	{"org-b/node-2", netip.MustParseAddr("192.0.2.2")},
	{"org-c/node-3", netip.MustParseAddr("192.0.2.3")},
}

const natTransit = 2

// natExit is whether the two ends choose an exit under the kill switch, and whether the transit node offers one
type natExit struct{ chosen, offered bool }

// natEnd is one of the two ends, which sends numbered datagrams to the other over the mesh
type natEnd struct {
	host    *netnstest.Host
	control *control.Client
	conn    *net.UDPConn
	// sent is the number of its last datagram, the first being 1
	sent atomic.Uint64

	mu sync.Mutex
	// received has the numbers of the other end's datagrams that came
	received map[uint64]bool
}

// natLab is the two ends, the control socket of the transit node and the routers between the three
type natLab struct {
	ends     [2]*natEnd
	transit  *control.Client
	internet *netnstest.Internet
}

// forwarded is how many packets the transit node sent on
func (l *natLab) forwarded(t *testing.T) uint64 {
	t.Helper()
	status, err := l.transit.Status()
	if err != nil {
		t.Fatalf("read the status of the transit node: %v", err)
	}
	return status.Transit.Forwarded
}

func (e *natEnd) heard() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.received)
}

// source is the address the end's host sends to to from, and an error where it has no route there
// connecting asks for the route and sends nothing
func (e *natEnd) source(to netip.AddrPort) (from netip.Addr, err error) {
	err = e.host.Do(func() error {
		conn, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(to))
		if err != nil {
			return err
		}
		from = conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
		return conn.Close()
	})
	return from, err
}

// lacks is how many of the datagrams other sent did not come
func (e *natEnd) lacks(other *natEnd) (missing int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for number := uint64(1); number <= other.sent.Load(); number++ {
		if !e.received[number] {
			missing++
		}
	}
	return missing
}

// TestNATNodeHelper is the daemon of one node in a process of its own, in the network namespace it was started in, and passes where nothing names one
func TestNATNodeHelper(t *testing.T) {
	dir := os.Getenv(natNodeDir)
	if dir == "" {
		return
	}
	os.Exit(runDaemon(options{configPath: filepath.Join(dir, "config.yaml"), controlPath: os.Getenv(natNodeSocket), stateDir: filepath.Join(dir, "state"), level: slog.LevelInfo}))
}

// startNATNodes runs the daemons of two ends behind nats, or on a routed host where one has none, and of a transit node everyone reaches, in one family, and returns once each end holds its overlay address
func startNATNodes(t *testing.T, family string, nats [2][]netnstest.NAT, exit natExit) *natLab {
	t.Helper()
	internet := netnstest.StartInternet(t)
	lab := &natLab{internet: internet}
	var hosts [3]*netnstest.Host
	for i, chain := range nats {
		if chain == nil {
			hosts[i] = internet.Routed(t)
			continue
		}
		hosts[i], _ = internet.Site(t, natLinkPort, chain...)
	}
	hosts[natTransit] = internet.Host(t)

	_, authority, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir, serial := t.TempDir(), "0"
	document := trustdoc.Document{Overlay: []string{"192.0.2.0/24"}}
	for i, node := range natLabNodes {
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalPKCS8PrivateKey(private)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(natNodePath(dir, i), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(natNodePath(dir, i), "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		key, endpoint := natPublicKey(t, public), trustdoc.Endpoint{ID: &serial, Family: family, Port: natLinkPort}
		if i == natTransit {
			at := hosts[i].IPv4.String()
			if family == "ip6" {
				at = hosts[i].IPv6.String()
			}
			endpoint.Address = &at
		}
		document.Nodes = append(document.Nodes, trustdoc.Node{Name: node.name, Key: &key, Endpoints: []trustdoc.Endpoint{endpoint}, Addresses: []trustdoc.HostAddress{{Address: node.overlay.String()}}})
	}
	trust := filepath.Join(dir, "trust.cose")
	signDaemonTrust(t, trust, authority, document)

	for i, node := range natLabNodes {
		dial, more, offered := fmt.Sprintf("dial:\n  to: [%q]\n", natLabNodes[natTransit].name+":0"), "", ""
		if exit.chosen {
			more = "  exit:\n    default: auto\n    fallback: none\n"
		}
		if i == natTransit {
			dial, more = "", "  transit: {}\n"
			if exit.offered {
				offered = ", 0.0.0.0/0"
			}
		}
		body := fmt.Sprintf(`node: %s
auth:
  keys: [%s]
  trust: %s
  authority: [%q]
link:
  port: %d
  listen: %t
  endpoints:
    - serial: "0"
      family: %s
%soverlay: [192.0.2.0/24]
cap:
%s  table:
    addresses: [%s/32]
  route:
    announce: [%s/32%s]
`, node.name, filepath.Join(natNodePath(dir, i), "key.pem"), trust, natPublicKey(t, authority.Public().(ed25519.PublicKey)), natLinkPort, i == natTransit, family, dial, more, node.overlay, node.overlay, offered)
		if err := os.WriteFile(filepath.Join(natNodePath(dir, i), "config.yaml"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		socket := socketPath(t)
		startNATNode(t, node.name, hosts[i], natNodePath(dir, i), socket)
		if i == natTransit {
			lab.transit = control.Dial(socket)
			continue
		}
		lab.ends[i] = &natEnd{host: hosts[i], control: control.Dial(socket), received: make(map[uint64]bool)}
	}
	for i, end := range lab.ends {
		natWaits(t, natLabNodes[i].name+" to hold its overlay address", func() bool {
			return hosts[i].Do(func() (err error) {
				end.conn, err = net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(natLabNodes[i].overlay, natDataPort)))
				return err
			}) == nil
		})
		t.Cleanup(func() { _ = end.conn.Close() })
		go func() {
			for buf := make([]byte, 8); ; {
				if _, err := io.ReadFull(end.conn, buf); err != nil {
					return
				}
				end.mu.Lock()
				end.received[binary.BigEndian.Uint64(buf)] = true
				end.mu.Unlock()
			}
		}()
	}
	return lab
}

func natNodePath(dir string, place int) string {
	return filepath.Join(dir, fmt.Sprintf("node-%d", place+1))
}

func natPublicKey(t *testing.T, key ed25519.PublicKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

// startNATNode runs the daemon of the node in dir on host until t ends, and logs what it wrote where t failed
func startNATNode(t *testing.T, name string, host *netnstest.Host, dir, socket string) {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	log, err := os.Create(filepath.Join(dir, "log"))
	if err != nil {
		t.Fatal(err)
	}
	node := exec.Command(executable, "-test.run=^TestNATNodeHelper$")
	node.Env = append(os.Environ(), natNodeDir+"="+dir, natNodeSocket+"="+socket)
	node.Stdout, node.Stderr = log, log
	// a process starts in the network namespace of the thread that makes it
	if err := host.Do(node.Start); err != nil {
		t.Fatalf("start %s: %v", name, err)
	}
	t.Cleanup(func() {
		_ = node.Process.Signal(syscall.SIGTERM)
		if err := node.Wait(); err != nil {
			t.Errorf("%s ended with %v", name, err)
		}
		_ = log.Close()
		if t.Failed() {
			written, _ := os.ReadFile(log.Name())
			t.Logf("%s wrote\n%s", name, written)
		}
	})
}

func natWaits(t *testing.T, what string, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(natMeets); !done(); time.Sleep(natEvery) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// natSends has each end send to the other until ctx ends
func natSends(ctx context.Context, ends [2]*natEnd) {
	for i, end := range ends {
		go func() {
			for ; ctx.Err() == nil; time.Sleep(natEvery) {
				_, _ = end.conn.WriteToUDPAddrPort(binary.BigEndian.AppendUint64(nil, end.sent.Add(1)), netip.AddrPortFrom(natLabNodes[1-i].overlay, natDataPort))
			}
		}()
	}
}

// natVia is the node the end at place sends the other end's traffic to, and empty where it has no route
func natVia(t *testing.T, ends [2]*natEnd, place int) string {
	t.Helper()
	routes, err := ends[place].control.Routes()
	if err != nil {
		t.Fatalf("read the routes of %s: %v", natLabNodes[place].name, err)
	}
	for _, route := range routes {
		if route.Destination == netip.PrefixFrom(natLabNodes[1-place].overlay, 32) {
			name, _, _ := strings.Cut(route.Via, "@")
			name, _, _ = strings.Cut(name, ":")
			return name
		}
	}
	return ""
}

// natHandoff is the row the end at place has of the other end in its direct sessions view, and the zero one where it has none
func natHandoff(t *testing.T, ends [2]*natEnd, place int) (row control.HandoffNode) {
	t.Helper()
	nodes, err := ends[place].control.Handoff()
	if err != nil {
		t.Fatalf("read the direct sessions of %s: %v", natLabNodes[place].name, err)
	}
	for _, node := range nodes {
		if node.Node == natLabNodes[1-place].name {
			return node
		}
	}
	return row
}

func natEachHears(t *testing.T, ends [2]*natEnd, how string) {
	t.Helper()
	before := [2]int{ends[0].heard(), ends[1].heard()}
	natWaits(t, "each end to hear the other "+how, func() bool { return ends[0].heard() > before[0] && ends[1].heard() > before[1] })
}

// two nodes behind NATs that never dial each other get a session of their own once their traffic crosses a third node, wherever each NAT has one port for every destination
// the third node then forwards nothing between them until the way of that session is cut, and all of it again after that
func TestNATNodesGetASessionOfTheirOwn(t *testing.T) {
	kept, moved := netnstest.NAT{Mapping: netnstest.PortKept}, netnstest.NAT{Mapping: netnstest.PortMoved}
	for name, test := range map[string]struct {
		family string
		nats   [2][]netnstest.NAT
		cut    bool
	}{
		"two homes":                       {"ip4", [2][]netnstest.NAT{{kept}, {kept}}, true},
		"two homes with moved ports":      {"ip4", [2][]netnstest.NAT{{moved}, {moved}}, false},
		"a home and one behind a carrier": {"ip4", [2][]netnstest.NAT{{kept}, {kept, moved}}, false},
		"two firewalls over IPv6":         {"ip6", [2][]netnstest.NAT{{kept}, {kept}}, false},
		"a routed server and a home":      {"ip4", [2][]netnstest.NAT{nil, {kept}}, false},
	} {
		t.Run(name, func(t *testing.T) {
			lab := startNATNodes(t, test.family, test.nats, natExit{})
			ends := lab.ends
			natSends(t.Context(), ends)
			natEachHears(t, ends, "over the transit node")
			for place := range ends {
				natWaits(t, fmt.Sprintf("%s to send to %s over a session of their own", natLabNodes[place].name, natLabNodes[1-place].name), func() bool {
					return natVia(t, ends, place) == natLabNodes[1-place].name
				})
			}
			natEachHears(t, ends, "over the session of their own")
			var outer [2]netip.Addr
			for place := range ends {
				row := natHandoff(t, ends, place)
				if row.Session == nil || !row.Session.Outer.IsValid() || row.Public.Attempts == 0 {
					t.Fatalf("%s has %+v, want a session between public addresses", natLabNodes[place].name, row)
				}
				outer[place] = row.Session.Outer.Addr()
			}
			if !test.cut {
				return
			}
			var still uint64
			// the last messages of the exchange that led to the session still cross the transit node
			natWaits(t, "the transit node to forward nothing while each end hears the other", func() bool {
				still = lab.forwarded(t)
				for range natAlone {
					natEachHears(t, ends, "over the session of their own alone")
				}
				return lab.forwarded(t) == still
			})
			lab.internet.Cut(t, outer[0], outer[1])
			for place := range ends {
				natWaits(t, fmt.Sprintf("%s to send to %s over the transit node again", natLabNodes[place].name, natLabNodes[1-place].name), func() bool {
					return natVia(t, ends, place) == natLabNodes[natTransit].name
				})
			}
			natEachHears(t, ends, "over the transit node again")
			if lab.forwarded(t) == still {
				t.Error("the transit node forwarded nothing after the cut, so its count shows nothing")
			}
		})
	}
}

// two nodes behind NATs that choose an exit get a session of their own past it, whether the kill switch refuses all else or the exit takes it
func TestNATNodesGetASessionOfTheirOwnBesideAnExit(t *testing.T) {
	home := []netnstest.NAT{{Mapping: netnstest.PortKept}}
	for name, test := range map[string]struct {
		offered bool
		state   kernel.FallbackState
	}{
		"the kill switch refuses the rest": {false, kernel.FallbackHolding},
		"the exit takes the rest":          {true, kernel.FallbackPassing},
	} {
		t.Run(name, func(t *testing.T) {
			ends := startNATNodes(t, "ip4", [2][]netnstest.NAT{home, home}, natExit{chosen: true, offered: test.offered}).ends
			natSends(t.Context(), ends)
			natEachHears(t, ends, "over the transit node")
			for place, end := range ends {
				natWaits(t, fmt.Sprintf("the kill switch of %s to be %s", natLabNodes[place].name, test.state), func() bool {
					status, err := end.control.Status()
					return err == nil && status.Kernel.Exit != nil && status.Kernel.Exit.Fallback != nil && status.Kernel.Exit.Fallback.State == string(test.state)
				})
				natWaits(t, fmt.Sprintf("%s to send to %s over a session of their own", natLabNodes[place].name, natLabNodes[1-place].name), func() bool {
					return natVia(t, ends, place) == natLabNodes[1-place].name
				})
			}
			natEachHears(t, ends, "over the session of their own")
			var outer [2]netip.AddrPort
			for place := range ends {
				row := natHandoff(t, ends, place)
				if row.Session == nil || !row.Session.Outer.IsValid() || row.Public.Attempts == 0 {
					t.Fatalf("%s has %+v, want a session between public addresses", natLabNodes[place].name, row)
				}
				outer[place] = row.Session.Outer
			}
			for place, end := range ends {
				from, err := end.source(outer[1-place])
				if refused := errors.Is(err, syscall.ENETUNREACH); refused == test.offered || test.offered && from != natLabNodes[place].overlay {
					t.Errorf("a socket of the host of %s toward %s leaves from %s, %v, want the exit to take it: %t", natLabNodes[place].name, outer[1-place], from, err, test.offered)
				}
			}
		})
	}
}

// where no dial can pass, the traffic of two nodes stays on the transit node and loses nothing to the attempts
func TestNATNodesStayOnTransitWhereNoDialPasses(t *testing.T) {
	ends := startNATNodes(t, "ip4", [2][]netnstest.NAT{{{Mapping: netnstest.PortKept}}, {{Mapping: netnstest.PortEach}}}, natExit{}).ends
	for place := range ends {
		natWaits(t, natLabNodes[place].name+" to have a route over the transit node", func() bool { return natVia(t, ends, place) == natLabNodes[natTransit].name })
	}
	// the kernel has a route a moment after the mesh, and a host without one refuses what it sends and drops what comes
	for place, end := range ends {
		natWaits(t, "the host of "+natLabNodes[place].name+" to have that route", func() bool {
			from, err := end.source(netip.AddrPortFrom(natLabNodes[1-place].overlay, natDataPort))
			return err == nil && from == natLabNodes[place].overlay
		})
	}
	// an attempt begins with the first datagram that an end sends
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	natSends(ctx, ends)
	for over := time.Now().Add(natWholeAttempt); time.Now().Before(over); time.Sleep(natEvery) {
		for place := range ends {
			if via := natVia(t, ends, place); via != natLabNodes[natTransit].name {
				t.Fatalf("%s sends to the other end over %q, want the transit node", natLabNodes[place].name, via)
			}
		}
	}
	for place := range ends {
		if row := natHandoff(t, ends, place); row.Session != nil || row.Public.Attempts == 0 || row.Delay == 0 {
			t.Errorf("%s has %+v, want an attempt at a public address that failed", natLabNodes[place].name, row)
		}
	}
	stop()
	natWaits(t, "every datagram of each end", func() bool { return ends[0].lacks(ends[1]) == 0 && ends[1].lacks(ends[0]) == 0 })
}
