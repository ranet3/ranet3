// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/config"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

func generatedDevicePath(t *testing.T, private any) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "device.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestDeviceKeysMembershipAndReload(t *testing.T) {
	cfg, ed, document := runtimeFixture(t)
	cfg.Link.Port = 13000
	cfg.Auth.Trust = "trust.cose"
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), make([]byte, mldsa.PrivateKeySize))
	if err != nil {
		t.Fatal(err)
	}
	publicDER, err := x509.MarshalPKIXPublicKey(ml.Public())
	if err != nil {
		t.Fatal(err)
	}
	public := base64.StdEncoding.EncodeToString(publicDER)
	document.Nodes[0].Keys = []string{public}
	index, err := trustdoc.NewIndex(document)
	if err != nil {
		t.Fatal(err)
	}
	edPath, mlPath := generatedDevicePath(t, ed), generatedDevicePath(t, ml)
	cfg.Auth.Keys = []string{mlPath, edPath}
	keys, err := trustdoc.LoadPrivateKeys(cfg.Auth.Keys)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := checkTrustMembership(cfg, keys, index); err != nil {
		t.Fatalf("mixed enrollment refused: %v", err)
	}
	client := &Client{privateKeys: keys}
	if err := client.sameIdentityKeys([]string{edPath, mlPath}); err != nil {
		t.Fatalf("reordered paths changed key material: %v", err)
	}
	if err := client.sameIdentityKeys([]string{generatedDevicePath(t, ed), generatedDevicePath(t, ml)}); err != nil {
		t.Fatalf("new paths changed key material: %v", err)
	}
	if err := client.sameIdentityKeys([]string{edPath}); err == nil {
		t.Fatal("removed ML-DSA key applied without restart")
	}
	other, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), append([]byte{1}, make([]byte, mldsa.PrivateKeySize-1)...))
	if err != nil {
		t.Fatal(err)
	}
	if err := client.sameIdentityKeys([]string{edPath, generatedDevicePath(t, other)}); err == nil {
		t.Fatal("changed ML-DSA key applied without restart")
	}
	if _, err := checkTrustMembership(cfg, []trustdoc.DeviceSigner{{Algorithm: trustdoc.MLDSA65, Key: other}}, index); err == nil {
		t.Fatal("unenrolled ML-DSA key matched a different signed key")
	}
	for _, algorithm := range []trustdoc.DeviceAlgorithm{trustdoc.MLDSA44, trustdoc.MLDSA87} {
		info, _ := algorithm.Info()
		another, err := mldsa.NewPrivateKey(info.Parameters, make([]byte, mldsa.PrivateKeySize))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := checkTrustMembership(cfg, []trustdoc.DeviceSigner{{Algorithm: algorithm, Key: another}}, index); err == nil {
			t.Fatalf("absent %s enrollment accepted", info.Name)
		}
	}
}

func TestMLDSAOnlyNodeMembership(t *testing.T) {
	cfg, _, document := runtimeFixture(t)
	cfg.Link.Port = 13000
	cfg.Link.Listen = true
	cfg.Dial = config.Dial{}
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), make([]byte, mldsa.PrivateKeySize))
	if err != nil {
		t.Fatal(err)
	}
	publicDER, err := x509.MarshalPKIXPublicKey(ml.Public())
	if err != nil {
		t.Fatal(err)
	}
	document.Nodes[0].Key = nil
	document.Nodes[0].Keys = []string{base64.StdEncoding.EncodeToString(publicDER)}
	index, err := trustdoc.NewIndex(document)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Auth.Keys = []string{generatedDevicePath(t, ml)}
	keys, err := trustdoc.LoadPrivateKeys(cfg.Auth.Keys)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := checkTrustMembership(cfg, keys, index); err != nil {
		t.Fatalf("ML-DSA-only membership refused: %v", err)
	}
	if verifiers, err := index.Keys(cfg.Node); err != nil || len(verifiers) != 1 || !keys[0].Public().Equal(verifiers[0]) {
		t.Fatalf("ML-DSA-only node's IKE keys: %d, %v", len(verifiers), err)
	}
}
