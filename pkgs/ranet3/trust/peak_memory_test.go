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
	"path/filepath"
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

// TestPeakMemory verifies and indexes a signed file at the file and endpoint limits in an isolated process, then once more
// with the first index and payload held, as a reload and a start over a store hold them.
func TestPeakMemory(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("peak RSS is read from Linux procfs")
	}
	const childEnv = "RANET3_TRUST_INDEX_PEAK_CHILD"
	private := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	if path := os.Getenv(childEnv); path != "" {
		loadSignedSnapshotTwice(t, path, private)
		return
	}
	path := filepath.Join(t.TempDir(), "signed")
	signed := largestSignedSnapshot(t, private)
	if err := os.WriteFile(path, signed, 0600); err != nil {
		t.Fatal(err)
	}
	run := exec.Command(os.Args[0], "-test.run=^TestPeakMemory$", "-test.count=1", "-test.v")
	run.Env = append(os.Environ(), childEnv+"="+path)
	out, err := run.CombinedOutput()
	if err != nil {
		t.Fatalf("isolated load: %v\n%s", err, out)
	}
	marker := strings.Index(string(out), "LOAD_PEAK ")
	if marker < 0 {
		t.Fatalf("isolated load has no peak: %s", out)
	}
	var one, two, heap uint64
	if _, err := fmt.Sscanf(string(out[marker:]), "LOAD_PEAK %d %d %d", &one, &two, &heap); err != nil {
		t.Fatalf("isolated load: %v\n%s", err, out)
	}
	if one == 0 || two < one || two <= heap {
		t.Fatalf("peak RSS %d for one snapshot and %d for two, heap %d", one, two, heap)
	}
	t.Logf("largest signed file: signed=%d endpoints=%d peak-RSS=%d with a second one=%d heap-of-both=%d bytes", len(signed), MaxEndpoints, one, two, heap)
}

func loadSignedSnapshotTwice(t *testing.T, path string, private ed25519.PrivateKey) {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(private.Public())
	if err != nil {
		t.Fatal(err)
	}
	key, err := ParseAuthorityKey(base64.StdEncoding.EncodeToString(der))
	if err != nil {
		t.Fatal(err)
	}
	var peaks [2]uint64
	var held [2]Verified
	var indexes [2]*Index
	for i := range peaks {
		if held[i], err = ReadSignedFile(path, []AuthorityKey{key}); err != nil {
			t.Fatal(err)
		}
		if indexes[i], err = NewIndex(held[i].Payload.Document); err != nil {
			t.Fatal(err)
		}
		targets := 0
		for _, id := range indexes[i].Nodes() {
			targets += len(indexes[i].Targets(id))
		}
		if targets != MaxEndpoints {
			t.Fatalf("the index holds %d targets, want %d", targets, MaxEndpoints)
		}
		peaks[i] = linuxPeakRSS(t)
	}
	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	fmt.Printf("LOAD_PEAK %d %d %d\n", peaks[0], peaks[1], after.HeapAlloc)
	runtime.KeepAlive(held)
	runtime.KeepAlive(indexes)
}

// largestSignedSnapshot has the most endpoints, each one a target with an identity, and host names that fill the file
func largestSignedSnapshot(t *testing.T, private ed25519.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(private.Public())
	if err != nil {
		t.Fatal(err)
	}
	key := base64.StdEncoding.EncodeToString(der)
	sign := func(width int) []byte {
		const nodes = 8
		host := hostPadding(width)
		document := Document{Nodes: make([]Node, nodes)}
		for i := range document.Nodes {
			node := &document.Nodes[i]
			node.Name, node.Key, node.Endpoints = fmt.Sprintf("example/n%d", i), &key, make([]Endpoint, MaxEndpoints/nodes)
			for j := range node.Endpoints {
				node.Endpoints[j] = Endpoint{ID: new(strconv.Itoa(j)), Address: &host, Family: "ip4", Port: 1}
			}
		}
		body, err := encodePayload(Payload{Height: 1, Document: document, Mesh: MeshID{6: 0x70, 8: 0x80}})
		if err != nil {
			t.Fatal(err)
		}
		file, _ := signTestFile(t, body, private, algorithmEd25519)
		return file
	}
	const width = 32
	file := sign(width + (MaxSignedBytes-len(sign(width)))/MaxEndpoints)
	if len(file) > MaxSignedBytes || len(file)+MaxEndpoints <= MaxSignedBytes {
		t.Fatalf("signed snapshot has %d bytes, want less than a letter a host name below the limit", len(file))
	}
	return file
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
