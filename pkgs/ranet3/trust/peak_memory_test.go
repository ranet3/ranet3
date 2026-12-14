// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package trust

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// maxHostDocument spreads the most addresses a document holds over nodes, every second one IPv6
func maxHostDocument(nodes int, shared bool) Document {
	document := Document{Nodes: make([]Node, nodes), Overlay: []string{"10.0.0.0/8", "2001:db8::/32"}}
	perNode := MaxHostAddresses / nodes
	for i := range document.Nodes {
		node := &document.Nodes[i]
		node.Name = fmt.Sprintf("example/n%d", i)
		node.Endpoints = []Endpoint{}
		node.Addresses = make([]HostAddress, perNode)
		for j := range node.Addresses {
			host := i*perNode + j
			address := netip.AddrFrom4([4]byte{10, byte(host >> 16), byte(host >> 8), byte(host)})
			if host%2 == 1 {
				address = netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, byte(host >> 24), byte(host >> 16), byte(host >> 8), byte(host), 15: 1})
			}
			node.Addresses[j] = HostAddress{Address: address.String(), Shared: shared}
		}
	}
	return document
}

// TestHostMapMaxEntries measures the index of the most addresses a document holds in an isolated process for each way to list them.
func TestHostMapMaxEntries(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("peak RSS is read from Linux procfs")
	}
	shapes := map[string]struct {
		nodes  int
		shared bool
	}{
		"two on each node":        {MaxEntries, false},
		"two shared on each node": {MaxEntries, true},
		"all on one node":         {1, false},
	}
	const childEnv = "RANET3_TRUST_HOST_PEAK_CHILD"
	shape, child := shapes[os.Getenv(childEnv)]
	if !child {
		for name := range shapes {
			t.Run(name, func(t *testing.T) {
				run := exec.Command(os.Args[0], "-test.run=^TestHostMapMaxEntries$", "-test.count=1", "-test.v")
				run.Env = append(os.Environ(), childEnv+"="+name)
				out, err := run.CombinedOutput()
				if err != nil {
					t.Fatalf("isolated host measurement: %v\n%s", err, out)
				}
				marker := strings.Index(string(out), "HOST_PEAK ")
				if marker < 0 {
					t.Fatalf("isolated host measurement has no peak: %s", out)
				}
				var entries, signedBytes int
				var peakRSS uint64
				if _, err := fmt.Sscanf(string(out[marker:]), "HOST_PEAK %d %d %d", &entries, &signedBytes, &peakRSS); err != nil {
					t.Fatal(err)
				}
				if entries != MaxHostAddresses || signedBytes > MaxSignedBytes || peakRSS == 0 {
					t.Fatalf("host entries %d, signed %d, peak RSS %d", entries, signedBytes, peakRSS)
				}
				t.Logf("largest host snapshot: hosts=%d signed=%d isolated-peak-RSS=%d bytes", entries, signedBytes, peakRSS)
			})
		}
		return
	}
	document := maxHostDocument(shape.nodes, shape.shared)
	body, err := encodePayload(Payload{Height: 1, Document: document, Mesh: MeshID{6: 0x70, 8: 0x80}})
	if err != nil {
		t.Fatal(err)
	}
	file, _ := signTestFile(t, body, ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)), algorithmEd25519)
	index, err := NewIndex(document)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("HOST_PEAK %d %d %d\n", len(index.hosts.held), len(file), linuxPeakRSS(t))
	runtime.KeepAlive(index)
	runtime.KeepAlive(file)
}

func TestPeakMemory(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("peak RSS is read from Linux procfs")
	}
	const childEnv = "RANET3_TRUST_INDEX_PEAK_CHILD"
	if os.Getenv(childEnv) != "" {
		peakRSS, signedBytes, targets := indexWorstSignedSnapshot(t)
		runtime.GC()
		var after runtime.MemStats
		runtime.ReadMemStats(&after)
		fmt.Printf("INDEX_PEAK %d %d %d %d %d\n", os.Getpid(), peakRSS, signedBytes, targets, after.HeapAlloc)
		return
	}
	run := exec.Command(os.Args[0], "-test.run=^TestPeakMemory$", "-test.count=1", "-test.v")
	run.Env = append(os.Environ(), childEnv+"=1")
	out, err := run.CombinedOutput()
	if err != nil {
		t.Fatalf("isolated Index measurement: %v\n%s", err, out)
	}
	marker := strings.Index(string(out), "INDEX_PEAK ")
	if marker < 0 {
		t.Fatalf("isolated Index measurement has no peak: %s", out)
	}
	var pid, signedBytes, targets int
	var peakRSS, afterGCHeap uint64
	if _, err := fmt.Sscanf(string(out[marker:]), "INDEX_PEAK %d %d %d %d %d", &pid, &peakRSS, &signedBytes, &targets, &afterGCHeap); err != nil {
		t.Fatalf("isolated Index measurement: %v\n%s", err, out)
	}
	if pid == os.Getpid() || peakRSS <= afterGCHeap {
		t.Fatalf("Index child %d, parent %d, peak RSS %d, after-GC heap %d", pid, os.Getpid(), peakRSS, afterGCHeap)
	}
	t.Logf("Index worst signed file: signed=%d indexed-targets=%d isolated-peak-RSS=%d after-GC-heap=%d bytes", signedBytes, targets, peakRSS, afterGCHeap)
}

// The input is signed-limit sized and has keyed nodes and distinct endpoint
// identities throughout, so Index materializes every target and its key.
func indexWorstSignedSnapshot(t *testing.T) (peakRSS uint64, signedBytes, targets int) {
	t.Helper()
	private := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	der, err := x509.MarshalPKIXPublicKey(private.Public())
	if err != nil {
		t.Fatal(err)
	}
	key := base64.StdEncoding.EncodeToString(der)
	const fullNodes = 139
	const endpointsPerNode = 32768
	document := Document{Nodes: make([]Node, fullNodes+1)}
	for i := range document.Nodes {
		count := endpointsPerNode
		if i == fullNodes {
			count = 22000
		}
		node := &document.Nodes[i]
		node.Name = fmt.Sprintf("example/n%d", i)
		node.Key = &key
		node.Endpoints = make([]Endpoint, count)
		for j := range node.Endpoints {
			serial := strconv.Itoa(j)
			node.Endpoints[j] = Endpoint{ID: &serial, Family: "ip4", Port: 1}
		}
		targets += count
	}
	mesh := MeshID{6: 0x70, 8: 0x80}
	body, err := encodePayload(Payload{Height: 1, Document: document, Mesh: mesh})
	if err != nil {
		t.Fatal(err)
	}
	file, _ := signTestFile(t, body, private, algorithmEd25519)
	signedBytes = len(file)
	if signedBytes > MaxSignedBytes || signedBytes < MaxSignedBytes-(16<<10) {
		t.Fatalf("indexed snapshot has %d bytes, want within 16 KiB of the signed limit", signedBytes)
	}
	index, err := NewIndex(document)
	if err != nil {
		t.Fatal(err)
	}
	if len(index.Nodes()) != len(document.Nodes) || len(index.Targets(index.Nodes()[0])) != endpointsPerNode {
		t.Fatal("Index did not retain the keyed endpoints")
	}
	peakRSS = linuxPeakRSS(t)
	runtime.KeepAlive(file)
	runtime.KeepAlive(index)
	return peakRSS, signedBytes, targets
}

func linuxPeakRSS(t *testing.T) uint64 {
	t.Helper()
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(status), "\n") {
		if !strings.HasPrefix(line, "VmHWM:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 3 || fields[2] != "kB" {
			t.Fatalf("unexpected VmHWM line %q", line)
		}
		kilobytes, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		return kilobytes * 1024
	}
	t.Fatal("no VmHWM in proc status")
	return 0
}
