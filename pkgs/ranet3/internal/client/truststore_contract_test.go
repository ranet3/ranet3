// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"bytes"
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"ranet3.com/pkgs/ranet3/internal/statefile"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

func TestTrustClosedStoreRefusalsLeavePathBytes(t *testing.T) {
	f := localTrustFixtureOf(t)
	mode, err := cbor.CoreDetEncOptions().EncMode()
	if err != nil {
		t.Fatal(err)
	}
	encode := func(v any) []byte {
		t.Helper()
		body, err := mode.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	for _, test := range []struct {
		name string
		body []byte
	}{
		{"only signed", encode(map[uint64]any{1: f.first, 3: []any{}})},
		{"only signer", encode(map[uint64]any{2: f.oldKey.DER, 3: []any{}})},
		{"unknown top", encode(map[uint64]any{3: []any{}, 4: uint64(1)})},
		{"missing list", encode(map[uint64]any{1: f.first, 2: f.oldKey.DER})},
		{"wrong list type", encode(map[uint64]any{3: "not an array"})},
		{"wrong key type", encode(map[uint64]any{3: []any{map[uint64]any{1: "not bytes"}}})},
		{"wrong floor type", encode(map[uint64]any{3: []any{map[uint64]any{1: f.oldKey.DER, 2: "not uint"}}})},
		{"zero floor", encode(map[uint64]any{3: []any{map[uint64]any{1: f.oldKey.DER, 2: uint64(0)}}})},
		{"overheight floor", encode(map[uint64]any{3: []any{map[uint64]any{1: f.oldKey.DER, 2: trustdoc.MaxHeight + 1}}})},
		{"unknown entry", encode(map[uint64]any{3: []any{map[uint64]any{1: f.oldKey.DER, 4: uint64(1)}}})},
		{"duplicate top", []byte{0xa2, 0x03, 0x80, 0x03, 0x80}},
		{"duplicate entry", append(append([]byte{0xa1, 0x03, 0x81, 0xa2, 0x01, 0x58, byte(len(f.oldKey.DER))}, f.oldKey.DER...), append([]byte{0x01, 0x58, byte(len(f.oldKey.DER))}, f.oldKey.DER...)...)},
		{"noncanonical", []byte{0xb8, 0x01, 0x03, 0x80}},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(f.dir, trustStoreName)
			if err := os.WriteFile(path, test.body, 0600); err != nil {
				t.Fatal(err)
			}
			result, err := LoadTrust(f.cfg, f.dir, nil, nil, nil)
			if err != nil || result.Row != trustdoc.D14 || result.Record != nil || result.Status(f.cfg) != nil {
				t.Fatalf("D14: %+v, %v", result, err)
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(after, test.body) {
				t.Fatalf("D14 changed bytes: %x, %v", after, err)
			}
		})
	}
}

func TestTrustStorePathReaderCapBeforeDecode(t *testing.T) {
	f := localTrustFixtureOf(t)
	path := filepath.Join(f.dir, trustStoreName)
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Truncate(int64(trustdoc.MaxStoreBytes + 1)); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, present, err := readTrustStore(path); err == nil || present {
		t.Fatalf("capped path read: present %t, %v", present, err)
	}
	result, err := LoadTrust(f.cfg, f.dir, nil, nil, nil)
	if err != nil || result.Row != trustdoc.D14 {
		t.Fatalf("oversized path: %+v, %v", result, err)
	}
	stat, err := os.Stat(path)
	if err != nil || stat.Size() != int64(trustdoc.MaxStoreBytes+1) {
		t.Fatalf("path changed: %+v, %v", stat, err)
	}
}

func localMLDSAAuthority(t *testing.T, set trustdoc.DeviceAlgorithm, seed byte) (*mldsa.PrivateKey, trustdoc.AuthorityKey) {
	t.Helper()
	info, err := set.Info()
	if err != nil {
		t.Fatal(err)
	}
	private, err := mldsa.NewPrivateKey(info.Parameters, bytes.Repeat([]byte{seed}, mldsa.PrivateKeySize))
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(private.Public())
	if err != nil {
		t.Fatal(err)
	}
	key, err := trustdoc.ParseAuthorityKey(base64.StdEncoding.EncodeToString(der))
	if err != nil {
		t.Fatal(err)
	}
	return private, key
}

// nearLimitSnapshot signs a valid document within 1 KiB of the signed limit,
// each endpoint naming a host name of 253 octets.
func nearLimitSnapshot(t *testing.T, signer crypto.Signer) []byte {
	t.Helper()
	label := strings.Repeat("a", 63)
	host := label + "." + label + "." + label + "." + label[:61]
	sign := func(counts ...int) []byte {
		t.Helper()
		document := trustdoc.Document{Nodes: make([]trustdoc.Node, len(counts))}
		for i, count := range counts {
			endpoints := make([]trustdoc.Endpoint, count)
			for j := range endpoints {
				endpoints[j] = trustdoc.Endpoint{Address: &host, Family: "ip4", Port: 1}
			}
			document.Nodes[i] = trustdoc.Node{Name: fmt.Sprintf("example/n%d", i), Endpoints: endpoints}
		}
		signed, err := trustdoc.SignPayload(trustdoc.Payload{Height: 1, Mesh: trustdoc.MeshID{6: 0x70, 8: 0x80}, Document: document}, signer)
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}
	each := len(sign(301)) - len(sign(300))
	const first = 100000
	short := trustdoc.MaxSignedBytes - len(sign(trustdoc.MaxEntries, first))
	signed := sign(trustdoc.MaxEntries, first+short/each)
	if len(signed) > trustdoc.MaxSignedBytes || len(signed) < trustdoc.MaxSignedBytes-1024 {
		t.Fatalf("signed snapshot has %d bytes, want within 1 KiB of the 64 MiB limit", len(signed))
	}
	return signed
}

// The largest store image holds a signed file at the limit, an ML-DSA-87 signer
// and 64 ML-DSA-87 compromised keys at the greatest floor.
func TestTrustStorePersistsMLDSA87ImageNearSignedLimit(t *testing.T) {
	private, signer := localMLDSAAuthority(t, trustdoc.MLDSA87, 200)
	list := make([]trustdoc.CompromisedKey, 64)
	for i := range list {
		_, key := localMLDSAAuthority(t, trustdoc.MLDSA87, byte(i))
		list[i] = trustdoc.CompromisedKey{Key: key, Floor: trustdoc.MaxHeight}
	}
	slices.SortFunc(list, func(a, b trustdoc.CompromisedKey) int { return bytes.Compare(a.Key.DER, b.Key.DER) })
	signed := nearLimitSnapshot(t, private)
	verified, err := trustdoc.VerifySignedFile(signed, []trustdoc.AuthorityKey{signer})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), trustStoreName)
	image := trustdoc.StoreImage{Signed: signed, Signer: signer, Verified: &verified, Compromised: list}
	if err := replaceTrustMarker(path, &TrustRecord{}, image, statefile.ReplaceSynced, trustWrite{}); err != nil {
		t.Fatal(err)
	}
	stat, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if beside := int(stat.Size()) - len(signed); beside != 170884 || trustdoc.MaxSignedBytes+beside > trustdoc.MaxStoreBytes {
		t.Fatalf("store holds %d bytes beside the signed file, want 170884 within the bound", beside)
	}
	stored, _, present, err := readTrustStore(path)
	if err != nil || !present || !bytes.Equal(stored.Signed, signed) || !bytes.Equal(stored.Signer.DER, signer.DER) || stored.Verified == nil || stored.Verified.Digest != verified.Digest || !equalCompromised(stored.Compromised, list) {
		t.Fatalf("stored image read back as signer %t, %d compromised keys, %v", present, len(stored.Compromised), err)
	}
}
