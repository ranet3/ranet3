// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package trust

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"os"
	"strings"
	"testing"
)

func TestMLDSAUnavailableUnderFIPSv1(t *testing.T) {
	if os.Getenv("GOFIPS140") != "v1.0.0" {
		t.Skip("requires the pinned FIPS module v1.0.0")
	}
	for _, algorithm := range []DeviceAlgorithm{MLDSA44, MLDSA65, MLDSA87} {
		info, err := algorithm.Info()
		if err != nil {
			t.Fatal(err)
		}
		t.Run(info.Name, func(t *testing.T) {
			oid := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, int(algorithm) + 15}
			pkixID := pkix.AlgorithmIdentifier{Algorithm: oid}
			seed := make([]byte, 34)
			seed[0], seed[1] = 0x80, 32
			privateDER, err := asn1.Marshal(struct {
				Version    int
				Algorithm  pkix.AlgorithmIdentifier
				PrivateKey []byte
			}{Algorithm: pkixID, PrivateKey: seed})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := LoadPrivateKeys([]string{devicePEM(t, privateDER)}); err == nil || !strings.Contains(err.Error(), "unavailable") {
				t.Fatalf("FIPS device key: %v", err)
			}
			publicDER, err := asn1.Marshal(struct {
				Algorithm pkix.AlgorithmIdentifier
				PublicKey asn1.BitString
			}{Algorithm: pkixID, PublicKey: asn1.BitString{Bytes: make([]byte, info.PublicKeySize), BitLength: info.PublicKeySize * 8}})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ParseNodeKey(base64.StdEncoding.EncodeToString(publicDER)); err == nil || !strings.Contains(err.Error(), "unavailable") {
				t.Fatalf("FIPS enrolled node key: %v", err)
			}
		})
	}
}
