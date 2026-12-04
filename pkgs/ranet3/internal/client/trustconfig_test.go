// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/internal/babel"
	"ranet3.com/pkgs/ranet3/internal/config"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// ValidateTrustReplacement checks a verified candidate with startup's
// membership refusal policy without changing the running serving state.
func ValidateTrustReplacement(cfg *config.Config, key ed25519.PrivateKey, x *trustdoc.Index) error {
	if err := checkTrustBase(cfg); err != nil {
		return err
	}
	_, err := checkTrustMembership(cfg, []trustdoc.DeviceSigner{testSigner(key)}, x)
	return err
}

func TestTrustReplacementUsesStartupMembershipRefusals(t *testing.T) {
	cfg, privateKey, _ := runtimeFixture(t)
	der, err := x509.MarshalPKIXPublicKey(privateKey.Public())
	if err != nil {
		t.Fatal(err)
	}
	key := base64.StdEncoding.EncodeToString(der)
	id := "0"
	peerID := "1"
	document := trustdoc.Document{Nodes: []trustdoc.Node{
		{Name: "example/local", Key: &key, Endpoints: []trustdoc.Endpoint{{ID: &id, Family: "ip4", Port: 13000}}},
		{Name: "example/gateway", Key: &key, Endpoints: []trustdoc.Endpoint{{ID: &peerID, Family: "ip4", Port: 13000}}},
	}}
	x, err := trustdoc.NewIndex(document)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateTrustReplacement(cfg, privateKey, x); err != nil {
		t.Fatal(err)
	}
	dir := signedRuntimeFixture(t, cfg, privateKey, document)
	result, err := LoadTrust(cfg, dir, nil, nil, nil)
	if err != nil || !result.Applies {
		t.Fatalf("valid signed start: %+v, %v", result, err)
	}
	for _, test := range []struct {
		name   string
		change func()
		want   string
	}{
		{"peer endpoint", func() { cfg.Dial.To = []identity.Identity{identity.MustParse("example/gateway:missing")} }, "config: peer endpoint example/gateway:missing not found"},
		{"peer node", func() { cfg.Dial.To = []identity.Identity{identity.MustParse("example/unknown")} }, "config: peer node example/unknown not found"},
		{"alias", func() {
			cfg.Auth.Aliases = ike.Aliases{Remote: ike.RemoteAliases{FQDN: map[string]identity.Identity{"missing.example.net": identity.MustParse("example/unknown")}}}
		}, "a node the trust document does not name"},
	} {
		t.Run(test.name, func(t *testing.T) {
			named := *cfg
			named.Dial.To = append([]identity.Identity(nil), cfg.Dial.To...)
			named.Auth.Aliases = cfg.Auth.Aliases
			test.change()
			if err := ValidateTrustReplacement(cfg, privateKey, x); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Errorf("replacement check: %v, want %q", err, test.want)
			}
			*cfg = named
		})
	}
	wrong := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x71}, ed25519.SeedSize))
	if err := ValidateTrustReplacement(cfg, wrong, x); err == nil || !strings.Contains(err.Error(), "auth.keys does not match") {
		t.Fatalf("local mismatch: %v", err)
	}
}

func TestTrustMembershipDistinguishesReloadWarnings(t *testing.T) {
	cfg, privateKey, document := runtimeFixture(t)
	cfg.Dial.To = []identity.Identity{identity.MustParse("example/missing"), identity.MustParse("example/gateway:missing"), identity.MustParse("example/gateway:1")}
	cfg.Auth.Aliases = ike.Aliases{Remote: ike.RemoteAliases{FQDN: map[string]identity.Identity{"missing.example.net": identity.MustParse("example/missing")}}}
	problems, err := checkMembership(cfg, []trustdoc.DeviceSigner{testSigner(privateKey)}, trustMembers{trust(t, document)})
	if err != nil {
		t.Fatal(err)
	}
	if len(problems.refuse) != 2 || len(problems.aliases) != 1 || len(problems.skip) != 1 {
		t.Fatalf("peer/alias categories: %+v", problems)
	}
	written := capturedLog(t)
	warnReloadMembership(problems)
	for _, want := range []string{
		"reload: config: peer node example/missing not found, each dialer toward it gives up at the next pass that finds it unsupported",
		"reload: config: peer endpoint example/gateway:missing not found, each dialer toward it gives up at the next pass that finds it unsupported",
		"reload: config: peer endpoint example/gateway:1 carries no address, each dialer toward it gives up at the next pass that finds it unsupported",
		"reload: config: auth.aliases.remote.fqdn \"missing.example.net\" names example/missing, a node the trust document does not name, so no handshake can use it",
	} {
		if got := written.count(want); got != 1 {
			t.Errorf("reload warned %d times for %q", got, want)
		}
	}
	wrong := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x72}, ed25519.SeedSize))
	if _, err := checkMembership(cfg, []trustdoc.DeviceSigner{testSigner(wrong)}, trustMembers{trust(t, document)}); err == nil {
		t.Error("a reload accepted a mismatched local key")
	}
}

func TestKeylessMembershipAndResetAcceptNamedEntries(t *testing.T) {
	f := localTrustFixtureOf(t)
	device, _ := localAuthority(t, 0x44)
	keyless := identity.MustParse("example/keyless")
	payload := f.newProof.Payload
	keylessID := "1"
	payload.Document.Nodes = append(slices.Clone(payload.Document.Nodes), trustdoc.Node{Name: keyless.String(), Endpoints: []trustdoc.Endpoint{{ID: &keylessID, Family: "ip4", Port: 13000}}})
	index, err := trustdoc.NewIndex(payload.Document)
	if err != nil {
		t.Fatal(err)
	}
	f.cfg.Dial.To = append(f.cfg.Dial.To, keyless)
	f.cfg.Dial.All = true
	f.cfg.Auth.Aliases = ike.Aliases{Remote: ike.RemoteAliases{FQDN: map[string]identity.Identity{"keyless.example.net": keyless.At(keylessID)}}}
	f.cfg.Cap.Babel = &babel.Config{Cost: babel.CostOptions{Extra: babel.ExtraCost{Node: map[string]uint16{keyless.String(): 10}}}}
	if err := ValidateTrustReplacement(f.cfg, device, index); err != nil {
		t.Fatalf("keyless entries rejected: %v", err)
	}
	problems, err := checkMembership(f.cfg, []trustdoc.DeviceSigner{testSigner(device)}, trustMembers{index})
	if err != nil || len(problems.refuse) != 0 || len(problems.aliases) != 0 {
		t.Fatalf("keyless entries reported as missing: %+v, %v", problems, err)
	}
	peers, explicit := memberPeers(f.cfg, trustMembers{index})
	if explicit != 1 || !slices.Equal(peers, []identity.Identity{identity.MustParse("example/gateway:1")}) {
		t.Fatalf("keyless explicit or generated dial: %v, %d explicit", peers, explicit)
	}
	f.cfg.Auth.Authority = []string{base64.StdEncoding.EncodeToString(f.newKey.DER)}
	writeConfig(t, f.configPath, f.cfg)
	f.writeStore(t, f.oldKey, f.first, f.firstProof, []trustdoc.CompromisedKey{{Key: f.oldKey}})
	signed, err := trustdoc.SignPayload(payload, f.newPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.cfg.Auth.Trust, signed, 0600); err != nil {
		t.Fatal(err)
	}
	verified, err := trustdoc.VerifySignedFile(signed, []trustdoc.AuthorityKey{f.newKey})
	if err != nil {
		t.Fatal(err)
	}
	message, err := ResetTrust(f.configPath, f.dir, hex.EncodeToString(verified.Digest[:]))
	if err != nil || message == "" {
		t.Fatalf("reset under keyless entries: %q, %v (store %s)", message, err, filepath.Join(f.dir, trustStoreName))
	}
}

type countedDialMembers struct {
	members
	nodeReads int
}

func (x *countedDialMembers) Nodes() []identity.Identity {
	x.nodeReads++
	return x.members.Nodes()
}

func TestDialAllBuildsKeyedPeersWithoutPerPeerNodeScans(t *testing.T) {
	cfg, _, first := runtimeFixture(t)
	cfg.Dial.To = nil
	cfg.Dial.All = true
	for _, count := range []int{256, 2048} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			document := first
			document.Nodes = slices.Clone(first.Nodes)
			for i := range count {
				node := trustdoc.Node{Name: fmt.Sprintf("example/peer%d", i), Key: first.Nodes[0].Key, Endpoints: []trustdoc.Endpoint{}}
				if i%7 == 0 {
					node.Key = nil
				}
				document.Nodes = append(document.Nodes, node)
			}
			index := trust(t, document)
			counted := &countedDialMembers{members: trustMembers{index}}
			peers, explicit := memberPeers(cfg, counted)
			want := 1 + count - (count+6)/7
			if explicit != 0 || len(peers) != want || counted.nodeReads != 1 {
				t.Fatalf("dial.all selected %d peers (%d explicit), read the node list %d times; want %d peers and one read",
					len(peers), explicit, counted.nodeReads, want)
			}
			dialed := dials(cfg, index)
			if len(dialed) != want {
				t.Fatalf("dial.all produced %d dials, want %d", len(dialed), want)
			}
			for i, dial := range dialed {
				if !dial.generated || dial.peer != peers[i] || index.Keyless(dial.peer) {
					t.Fatalf("dial %d selected a non-generated or keyless peer: %+v", i, dial)
				}
			}
		})
	}
}
