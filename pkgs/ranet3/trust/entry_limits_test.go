// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package trust

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/identity"
)

func TestEntryCountsBeyondLimit(t *testing.T) {
	for _, test := range []struct {
		name     string
		document func() Document
		refusal  string
	}{
		{
			name: "nodes",
			document: func() Document {
				result := Document{Nodes: make([]Node, MaxEntries+1)}
				for i := range result.Nodes {
					result.Nodes[i] = Node{Name: fmt.Sprintf("a/n%d", i), Endpoints: []Endpoint{}}
				}
				return result
			},
			refusal: "nodes must be present and have at most",
		},
		{
			name: "endpoints",
			document: func() Document {
				result := Document{Nodes: []Node{{Name: "a/a", Endpoints: make([]Endpoint, MaxEntries+1)}}}
				for i := range result.Nodes[0].Endpoints {
					result.Nodes[0].Endpoints[i] = Endpoint{Family: "ip4", Port: 1}
				}
				return result
			},
			refusal: "needs endpoints with at most",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			document := test.document()
			wire := cborDocument{Nodes: make([]cborNode, len(document.Nodes))}
			for i, node := range document.Nodes {
				wire.Nodes[i] = cborNode{Name: node.Name, Endpoints: node.Endpoints}
			}
			mesh := MeshID{6: 0x70, 8: 0x80}
			body, err := marshalCBOR(payloadWire{Height: 1, Document: wire, Mesh: mesh[:]})
			if err != nil {
				t.Fatal(err)
			}
			file, key := signTestFile(t, body, ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)), algorithmEd25519)
			t.Run("CBOR", func(t *testing.T) {
				if _, err := VerifySignedFile(file, []AuthorityKey{key}); err == nil || !strings.Contains(err.Error(), test.refusal) {
					t.Fatalf("accepted signed %s with %d entries: %v", test.name, MaxEntries+1, err)
				}
			})
			jsonBody, err := json.Marshal(document)
			if err != nil {
				t.Fatal(err)
			}
			t.Run("JSON", func(t *testing.T) {
				if _, err := ReadJSON(jsonBody); err == nil || !strings.Contains(err.Error(), test.refusal) {
					t.Fatalf("accepted authored %s with %d entries: %v", test.name, MaxEntries+1, err)
				}
			})
		})
	}
}

func TestMaxHostAddressesOnOneNode(t *testing.T) {
	document := maxHostDocument(1, false)
	private := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	body, err := encodePayload(Payload{Height: 1, Document: document, Mesh: MeshID{6: 0x70, 8: 0x80}})
	if err != nil {
		t.Fatal(err)
	}
	file, key := signTestFile(t, body, private, algorithmEd25519)
	verified, err := VerifySignedFile(file, []AuthorityKey{key})
	if err != nil || !reflect.DeepEqual(verified.Payload.Document, document) {
		t.Fatalf("signed document of %d addresses on one node changed or was refused: %v", MaxHostAddresses, err)
	}
	authored, err := RenderJSON(document)
	if err != nil {
		t.Fatal(err)
	}
	if read, err := ReadJSON(authored); err != nil || !reflect.DeepEqual(read, document) {
		t.Fatalf("authored document of %d addresses on one node changed or was refused: %v", MaxHostAddresses, err)
	}
	index, err := NewIndex(document)
	if err != nil || len(index.Addresses(identity.MustParse("example/n0"))) != MaxHostAddresses {
		t.Fatalf("index of %d addresses on one node: %v", MaxHostAddresses, err)
	}
}

// Every entry is empty, which no step after the count accepts, so the error tells that each reader counts first.
func TestEntriesBeyondDocumentLimitStopEachReader(t *testing.T) {
	for _, test := range []struct {
		field   string
		limit   int
		refusal error
		add     func(*Node)
	}{
		{"addresses", MaxHostAddresses, errHostAddresses, func(node *Node) { node.Addresses = append(node.Addresses, HostAddress{}) }},
		{"endpoints", MaxEndpoints, errEndpoints, func(node *Node) { node.Endpoints = append(node.Endpoints, Endpoint{}) }},
	} {
		for _, nodes := range []int{1, 3} {
			t.Run(fmt.Sprintf("%s of %d nodes", test.field, nodes), func(t *testing.T) {
				document, wire := Document{Nodes: make([]Node, nodes)}, cborDocument{Nodes: make([]cborNode, nodes)}
				for i := range document.Nodes {
					document.Nodes[i] = Node{Name: fmt.Sprintf("a/n%d", i), Endpoints: []Endpoint{}}
				}
				for i := range test.limit + 1 {
					test.add(&document.Nodes[i%nodes])
				}
				for i, node := range document.Nodes {
					wire.Nodes[i] = cborNode{Name: node.Name, Endpoints: node.Endpoints, Addresses: node.Addresses}
				}
				if err := document.Validate(); !errors.Is(err, test.refusal) {
					t.Errorf("validation read on past the limit: %v", err)
				}
				body, err := json.Marshal(document)
				if err != nil {
					t.Fatal(err)
				}
				body = append(body[:len(body)-1], `,"unknown":0}`...)
				if _, err := ReadJSON(body); !errors.Is(err, test.refusal) {
					t.Errorf("JSON decoder read on past the limit: %v", err)
				}
				file, key := signWire(t, wire)
				// the decoder's own bound refuses one list that is too long
				want := fmt.Sprintf("exceeded max number of elements %d", MaxHostAddresses)
				if nodes > 1 {
					want = test.refusal.Error()
				}
				if _, err := AuthenticateSignedFile(file, []AuthorityKey{key}); err == nil || !strings.Contains(err.Error(), want) {
					t.Errorf("CBOR decoder read on past the limit: %v, want %s", err, want)
				}
			})
		}
	}
}

// spreadJSON gives total entries in lists of at most MaxEntries, each placed by node with the number of its node, and
// the first entry first
func spreadJSON(total int, node, first, rest string) string {
	var text strings.Builder
	text.WriteString(`{"nodes":[`)
	for i := 0; total > 0; i++ {
		n := min(total, MaxEntries)
		total -= n
		if i > 0 {
			text.WriteByte(',')
		}
		head := rest
		if i == 0 {
			head = first
		}
		fmt.Fprintf(&text, node, "["+head+strings.Repeat(","+rest, n-1)+"]", i)
	}
	text.WriteString(`]}`)
	return text.String()
}

// Each list stays within its own limit and the sum is one past the document's, and the first entry cannot be decoded
// into its field. A reader that decoded before it counted would stop at that entry instead.
func TestJSONCountsWholeDocumentBeforeDecoding(t *testing.T) {
	spread := spreadJSON
	for _, test := range []struct {
		name, body string
		refusal    error
	}{
		{"endpoints", spread(MaxEndpoints+1, `{"endpoints":%s,"name":"a/n%d"}`, `{"port":"x"}`, `{}`), errEndpoints},
		{"addresses", spread(MaxHostAddresses+1, `{"addresses":%s,"endpoints":[],"name":"a/n%d"}`, `{"address":1}`, `{}`), errHostAddresses},
		{"nodes", `{"nodes":[{"name":1}` + strings.Repeat(`,{}`, MaxEntries) + `]}`, errNodes},
		{"overlay", `{"nodes":[],"overlay":[1` + strings.Repeat(`,"x"`, MaxEntries) + `]}`, errOverlay},
		{"keys", `{"nodes":[{"endpoints":[],"keys":[1,2,3,4,5],"name":"a/b"}]}`, errKeys("a/b")},
	} {
		if _, err := ReadJSON([]byte(test.body)); err == nil || err.Error() != test.refusal.Error() {
			t.Errorf("%s: %v, want %v", test.name, err, test.refusal)
		}
	}
}

// Each text breaks after a list that a decoder would store before it met the break: more keys than a node may list,
// or the most endpoints or nodes of a document and a broken one more. Each is a parse error, and reading it allocates less than
// four times the text, where storing the list takes ten times the text or more, so the decoder never started.
func TestJSONTextBrokenAfterLongListIsParseError(t *testing.T) {
	keys := `{"nodes":[{"endpoints":[],"keys":[""` + strings.Repeat(`,""`, MaxHostAddresses-1) + `]`
	full := spreadJSON(MaxEndpoints, `{"endpoints":%s,"name":"a/n%d"}`, `{}`, `{}`)
	endpoints := full[:strings.LastIndex(full, "{}")+2]
	for _, test := range []struct{ name, body, want string }{
		{"object cut after the keys", keys, ""},
		{"member repeated after the keys", keys + `,"keys":[]}]}`, ""},
		{"cut after the most endpoints", endpoints, ""},
		{"cut inside one endpoint more", endpoints + `,{"port":`, ""},
		{"cut inside one string more", endpoints + `,"ab`, ""},
		{"broken literal one more", endpoints + `,tru]}]}`, ""},
		{"broken number one more", endpoints + `,-x]}]}`, ""},
		{"cut inside one node more", `{"nodes":[{}` + strings.Repeat(`,{}`, MaxEntries-1) + `,{"name":`, ""},
		{"value after the document", `{"nodes":[]} {}`, "trust: parse JSON: data after the document"},
	} {
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		_, err := ReadJSON([]byte(test.body))
		runtime.ReadMemStats(&after)
		allocated := after.TotalAlloc - before.TotalAlloc
		if err == nil || !strings.HasPrefix(err.Error(), "trust: parse JSON: ") || test.want != "" && err.Error() != test.want ||
			allocated > 4*uint64(len(test.body))+1<<16 {
			t.Errorf("%s: %v after %d bytes allocated for a text of %d", test.name, err, allocated, len(test.body))
		}
	}
}

// An entry that the count does not read and the decoder cannot take stops a decoder that runs first, so a refusal of
// the count tells that the count came first. A name the refusal quotes is bounded as any check after the signature is.
func TestCBORCountsBeforeDecoding(t *testing.T) {
	type node struct {
		Name      string        `cbor:"1,keyasint"`
		Endpoints []map[int]any `cbor:"3,keyasint"`
		Keys      []int         `cbor:"5,keyasint,omitempty"`
	}
	nodes := make([]node, MaxEntries+1)
	for i := range nodes {
		nodes[i] = node{Name: fmt.Sprintf("a/n%d", i), Endpoints: []map[int]any{}}
	}
	// a port written as text
	nodes[0].Endpoints = []map[int]any{{2: "ip4", 4: "x"}}
	// a prefix written as a number
	overlay := make([]any, MaxEntries+1)
	overlay[0] = 1
	for i := 1; i < len(overlay); i++ {
		overlay[i] = "192.0.2.0/24"
	}
	const lead = "trust: signed payload: trust: decode CBOR: "
	long := strings.Repeat("x", 4096)
	for _, test := range []struct {
		name, want string
		nodes      []node
		overlay    []any
	}{
		{"nodes", lead + errNodes.Error(), nodes, nil},
		{"overlay", lead + errOverlay.Error(), []node{}, overlay},
		{"keys", lead + errKeys("a/b").Error(), []node{{Name: "a/b", Endpoints: []map[int]any{}, Keys: []int{1, 2, 3, 4, 5}}}, nil},
		{"keys of a long name", shortened(lead+errKeys(long).Error(), maxRefusalBytes), []node{{Name: long, Endpoints: []map[int]any{}, Keys: []int{1, 2, 3, 4, 5}}}, nil},
	} {
		file, key := signWire(t, struct {
			Nodes   []node `cbor:"1,keyasint"`
			Overlay []any  `cbor:"2,keyasint,omitempty"`
		}{test.nodes, test.overlay})
		if _, err := AuthenticateSignedFile(file, []AuthorityKey{key}); err == nil || err.Error() != test.want {
			t.Errorf("%s: %v, want %q", test.name, err, test.want)
		}
	}
}

// Nodes that each list the most keys the decoder takes, all empty, fill a signed file. Decoded, the keys would take
// more than 2.5 GB, and counted first they take nothing beyond the copies of the file that verifying it makes.
func TestKeysOfAFullFileAreCountedBeforeOneIsDecoded(t *testing.T) {
	keys := make([][]byte, MaxHostAddresses)
	for i := range keys {
		keys[i] = []byte{}
	}
	wire := cborDocument{Nodes: make([]cborNode, (MaxSignedBytes-4096)/(len(keys)+16))}
	for i := range wire.Nodes {
		wire.Nodes[i] = cborNode{Name: fmt.Sprintf("a/n%d", i), Endpoints: []Endpoint{}, Keys: keys}
	}
	file, key := signWire(t, wire)
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err := AuthenticateSignedFile(file, []AuthorityKey{key})
	runtime.ReadMemStats(&after)
	if allocated := after.TotalAlloc - before.TotalAlloc; !strings.HasSuffix(fmt.Sprint(err), ": "+errKeys("a/n0").Error()) || allocated > 2*uint64(len(file)) {
		t.Fatalf("a file of %d bytes took %d bytes to refuse: %v", len(file), allocated, err)
	}
}

// The count of keys takes each of them, so every combination of one key of each algorithm, in key or in keys, reads
// back from both forms.
func TestEveryCombinationOfNodeKeysReadsBack(t *testing.T) {
	seed := make([]byte, 32)
	der, err := x509.MarshalPKIXPublicKey(ed25519.NewKeyFromSeed(seed).Public())
	if err != nil {
		t.Fatal(err)
	}
	legacy := base64.StdEncoding.EncodeToString(der)
	typed := []string{legacy}
	for _, set := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		private, err := mldsa.NewPrivateKey(set, seed)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalPKIXPublicKey(private.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		typed = append(typed, base64.StdEncoding.EncodeToString(der))
	}
	for combination := range 32 {
		node := Node{Name: "a/b", Endpoints: []Endpoint{}}
		if combination&16 != 0 {
			// one Ed25519 key a node holds once, in key or in keys
			if combination&1 != 0 {
				continue
			}
			node.Key = &legacy
		}
		for i, text := range typed {
			if combination&(1<<i) != 0 {
				node.Keys = append(node.Keys, text)
			}
		}
		document := Document{Nodes: []Node{node}}
		body, err := encodePayload(Payload{Height: 1, Document: document, Mesh: MeshID{6: 0x70, 8: 0x80}})
		if err != nil {
			t.Fatal(err)
		}
		file, key := signTestFile(t, body, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize)), algorithmEd25519)
		verified, err := VerifySignedFile(file, []AuthorityKey{key})
		if err != nil || !reflect.DeepEqual(verified.Payload.Document, document) {
			t.Errorf("signed keys %05b: %v", combination, err)
		}
		authored, err := RenderJSON(document)
		if err != nil {
			t.Fatalf("keys %05b: %v", combination, err)
		}
		if read, err := ReadJSON(authored); err != nil || !reflect.DeepEqual(read, document) {
			t.Errorf("authored keys %05b: %v", combination, err)
		}
	}
}
