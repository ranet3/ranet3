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

// natEnd is one of the two ends, which sends numbered datagrams to the other over the mesh
type natEnd struct {
	control *control.Client
	conn    *net.UDPConn
	// sent is the number of its last datagram, the first being 1
	sent atomic.Uint64

	mu sync.Mutex
	// received has the numbers of the other end's datagrams that came
	received map[uint64]bool
}

func (e *natEnd) heard() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.received)
}

// lacks is how many of the datagrams other sent after the one numbered from did not come
func (e *natEnd) lacks(other *natEnd, from uint64) (missing int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for number := from + 1; number <= other.sent.Load(); number++ {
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

// startNATNodes runs the daemons of two ends behind nats and of a transit node everyone reaches, in one family, and returns the ends once each hears the other through the transit node
func startNATNodes(t *testing.T, family string, nats [2][]netnstest.NAT) [2]*natEnd {
	t.Helper()
	internet := netnstest.StartInternet(t)
	var hosts [3]*netnstest.Host
	for i, chain := range nats {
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

	var ends [2]*natEnd
	for i, node := range natLabNodes {
		dial, transit := fmt.Sprintf("dial:\n  to: [%q]\n", natLabNodes[natTransit].name+":0"), ""
		if i == natTransit {
			dial, transit = "", "  transit: {}\n"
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
    announce: [%s/32]
`, node.name, filepath.Join(natNodePath(dir, i), "key.pem"), trust, natPublicKey(t, authority.Public().(ed25519.PublicKey)), natLinkPort, i == natTransit, family, dial, transit, node.overlay, node.overlay)
		if err := os.WriteFile(filepath.Join(natNodePath(dir, i), "config.yaml"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		socket := socketPath(t)
		startNATNode(t, node.name, hosts[i], natNodePath(dir, i), socket)
		if i != natTransit {
			ends[i] = &natEnd{control: control.Dial(socket), received: make(map[uint64]bool)}
		}
	}
	for i, end := range ends {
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
	return ends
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

func natEachHears(t *testing.T, ends [2]*natEnd, how string) {
	t.Helper()
	before := [2]int{ends[0].heard(), ends[1].heard()}
	natWaits(t, "each end to hear the other "+how, func() bool { return ends[0].heard() > before[0] && ends[1].heard() > before[1] })
}

// where no dial can pass, the traffic of two nodes stays on the transit node and loses nothing to the attempts
func TestNATNodesStayOnTransitWhereNoDialPasses(t *testing.T) {
	ends := startNATNodes(t, "ip4", [2][]netnstest.NAT{{{Mapping: netnstest.PortKept}}, {{Mapping: netnstest.PortEach}}})
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	natSends(ctx, ends)
	natEachHears(t, ends, "over the transit node")
	// what was sent ahead of the first route is lost
	from := [2]uint64{ends[0].sent.Load(), ends[1].sent.Load()}
	for over := time.Now().Add(natWholeAttempt); time.Now().Before(over); time.Sleep(natEvery) {
		for place := range ends {
			if via := natVia(t, ends, place); via != natLabNodes[natTransit].name {
				t.Fatalf("%s sends to the other end over %q, want the transit node", natLabNodes[place].name, via)
			}
		}
	}
	stop()
	natWaits(t, "every datagram since each end heard the other", func() bool {
		return ends[0].lacks(ends[1], from[1]) == 0 && ends[1].lacks(ends[0], from[0]) == 0
	})
}
