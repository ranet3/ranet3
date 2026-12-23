// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	yaml "go.yaml.in/yaml/v3"
	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/internal/babel"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/internal/statefile"
	"ranet3.com/pkgs/ranet3/transport"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// This exercises the daemon's reload entry point, not a second call to the loader.
// The valid signed first snapshot is held while step 1 refuses a replacement.
func TestDaemonReloadStepOneRetainsSignedServingAndStore(t *testing.T) {
	dir := t.TempDir()
	device := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x44}, ed25519.SeedSize))
	signer := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x55}, ed25519.SeedSize))
	deviceDER, err := x509.MarshalPKIXPublicKey(device.Public())
	if err != nil {
		t.Fatal(err)
	}
	signerDER, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "device.pem")
	privateDER, err := x509.MarshalPKCS8PrivateKey(device)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER}), 0600); err != nil {
		t.Fatal(err)
	}
	serial := "0"
	encoded := base64.StdEncoding.EncodeToString(deviceDER)
	payload := trustdoc.Payload{Height: 1, Mesh: trustdoc.MeshID{6: 0x70, 8: 0x80}, Document: trustdoc.Document{Nodes: []trustdoc.Node{{
		Name: "example/local", Key: &encoded, Endpoints: []trustdoc.Endpoint{{ID: &serial, Family: "ip4", Port: 13000}},
	}}}}
	signed, err := trustdoc.SignPayload(payload, signer)
	if err != nil {
		t.Fatal(err)
	}
	trustPath := filepath.Join(dir, "trust.cose")
	if err := os.WriteFile(trustPath, signed, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Node: identity.MustParse("example/local"),
		Auth: config.Auth{Keys: []string{keyPath}, Trust: trustPath, Authority: []string{base64.StdEncoding.EncodeToString(signerDER)}},
		Link: config.Link{Listen: true, Port: 13000, Endpoints: []config.Endpoint{{Serial: serial, Family: "ip4"}}}}
	initial, err := LoadTrust(cfg, dir, nil, nil, nil)
	if err != nil || !initial.Applies || initial.Index == nil || initial.Prepared == nil {
		t.Fatalf("signed first load: %+v, %v", initial, err)
	}
	storePath := filepath.Join(dir, trustStoreName)
	before, err := os.ReadFile(storePath)
	if err != nil {
		t.Fatal(err)
	}
	mesh, bus := netstack.NewRoutesOnly(), events.New()
	speaker, err := babel.New(cfg.Babel(), cfg.Routes(), babel.Runtime{Events: bus, Organization: "example"}, mesh)
	if err != nil {
		t.Fatal(err)
	}
	network := transport.NewMemoryNetwork()
	hub, err := network.NewHub()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); hub.Close(); mesh.Close() })
	c := &Client{Mesh: mesh, stateDir: dir, trustDir: dir, privateKeys: []trustdoc.DeviceSigner{testSigner(device)}, loader: initial.Record, events: bus,
		speaker: speaker, hub: hub, sessions: newSessionSet(), dialers: make(map[string]*dialer),
		ctx: ctx, cancel: cancel, started: time.Now(), stopped: true, tunBudget: cfg.Link.SessionMTU(),
		borderRefusal: func(*egress.Border) error { return nil }}
	c.discovery = newDiscovery(c)
	c.sessions.trust, c.sessions.events = liveTrust{c}, bus
	c.serving.Store(&servingState{cfg: cfg, held: initial.Prepared, index: initial.Index, result: frozenTrust(initial, initial.Prepared)})
	replacement := *cfg
	replacement.Auth.Authority = nil
	configPath := filepath.Join(dir, "replacement.yaml")
	body, err := yaml.Marshal(&replacement)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, body, 0600); err != nil {
		t.Fatal(err)
	}
	if err := c.ReloadFrom(configPath); err == nil || !strings.Contains(err.Error(), "auth.authority") {
		t.Fatalf("step 1 reload: %v", err)
	}
	view := c.serving.Load()
	if view.cfg != cfg || view.held != initial.Prepared || view.index != initial.Index || view.result.Refused == nil || view.result.Refused.Reason != "config error" {
		t.Fatalf("refusal published serving mutation: %+v", view)
	}
	response := httptest.NewRecorder()
	control.Handler(c).ServeHTTP(response, httptest.NewRequest(http.MethodGet, control.PathDebugTrust, nil))
	var debug control.TrustDebug
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &debug) != nil ||
		debug.Height == nil || *debug.Height != 1 || debug.Digest != hex.EncodeToString(initial.Prepared.Verified.Digest[:]) ||
		debug.Refused == nil || debug.Refused.Reason != "config error" || debug.Refused.Height != nil ||
		debug.Refused.HeldDigest != debug.Digest {
		t.Fatalf("public debug trust does not retain held snapshot and refusal: %d %s", response.Code, response.Body.String())
	}
	if after, err := os.ReadFile(storePath); err != nil || !bytes.Equal(after, before) {
		t.Fatalf("refused reload changed store: %x, %v", after, err)
	}
	observed := bus.Recorded(func(string, string, []slog.Attr) bool { return true }, 0)
	if len(observed) != 1 || observed[0].Kind != "daemon.reload" {
		t.Fatalf("step 1 emitted unexpected events: %+v", observed)
	}
	foreign := payload
	foreign.Mesh[15] = 1
	offered, err := trustdoc.SignPayload(foreign, signer)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(trustPath, offered, 0600); err != nil {
		t.Fatal(err)
	}
	body, err = yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, body, 0600); err != nil {
		t.Fatal(err)
	}
	if err := c.ReloadFrom(configPath); err == nil || !strings.Contains(err.Error(), "D12") {
		t.Fatalf("verified foreign-mesh reload: %v", err)
	}
	view = c.serving.Load()
	if view.cfg != cfg || view.held != initial.Prepared || view.index != initial.Index ||
		view.result.Refused == nil || view.result.Refused.Reason != "file of another mesh" {
		t.Fatalf("verified refusal changed serving membership: %+v", view)
	}
	if after, err := os.ReadFile(storePath); err != nil || !bytes.Equal(after, before) {
		t.Fatalf("verified refusal changed store: %x, %v", after, err)
	}
	response = httptest.NewRecorder()
	control.Handler(c).ServeHTTP(response, httptest.NewRequest(http.MethodGet, control.PathDebugTrust, nil))
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &debug) != nil ||
		debug.Digest != hex.EncodeToString(initial.Prepared.Verified.Digest[:]) || debug.Document == nil ||
		debug.Refused == nil || debug.Refused.Height == nil || *debug.Refused.Height != 1 ||
		debug.Refused.Digest == "" || debug.Refused.Digest == debug.Digest {
		t.Fatalf("public debug trust reported offered as held: %d %s", response.Code, response.Body.String())
	}
	observed = bus.Recorded(func(string, string, []slog.Attr) bool { return true }, 0)
	if len(observed) != 3 || observed[1].Kind != "trust.refused" || observed[2].Kind != "daemon.reload" {
		t.Fatalf("verified refusal event order: %+v", observed)
	}
	if view.result.Offered != nil || view.result.Prepared != nil {
		t.Fatal("the refused serving record retained the offered signed document")
	}
	successor := payload
	previous := initial.Prepared.Verified.Digest
	successor.Height, successor.Previous = 2, &previous
	signedSuccessor, err := trustdoc.SignPayload(successor, signer)
	if err != nil {
		t.Fatal(err)
	}
	signerKey, err := trustdoc.ParseAuthorityKey(base64.StdEncoding.EncodeToString(signerDER))
	if err != nil {
		t.Fatal(err)
	}
	proof, err := trustdoc.VerifySignedFile(signedSuccessor, []trustdoc.AuthorityKey{signerKey})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(trustPath, signedSuccessor, 0600); err != nil {
		t.Fatal(err)
	}
	replacement = *cfg
	replacement.Link.Port++
	writeConfig(t, configPath, &replacement)
	if err := c.ReloadFrom(configPath); err == nil || !strings.Contains(err.Error(), "D19") {
		t.Fatalf("verified step-8 refusal: %v", err)
	}
	view = c.serving.Load()
	if view.cfg != cfg || view.held != initial.Prepared || view.index != initial.Index ||
		view.result.Offered != nil || view.result.Prepared != nil {
		t.Fatalf("D19 retained an offer or changed membership: %+v", view)
	}
	response = httptest.NewRecorder()
	control.Handler(c).ServeHTTP(response, httptest.NewRequest(http.MethodGet, control.PathStatus, nil))
	var status control.Status
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &status) != nil ||
		status.Trust == nil || status.Trust.Digest != hex.EncodeToString(previous[:]) ||
		status.Trust.Refused == nil || status.Trust.Refused.Reason != "reload error" ||
		status.Trust.Refused.Height == nil || *status.Trust.Refused.Height != 2 ||
		status.Trust.Refused.Digest != hex.EncodeToString(proof.Digest[:]) {
		t.Fatalf("public status omitted the verified D19 offer: %d %s", response.Code, response.Body.String())
	}
	response = httptest.NewRecorder()
	control.Handler(c).ServeHTTP(response, httptest.NewRequest(http.MethodGet, control.PathDebugTrust, nil))
	debug = control.TrustDebug{}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &debug) != nil ||
		debug.Digest != hex.EncodeToString(previous[:]) || debug.Document == nil ||
		debug.Refused == nil || debug.Refused.Height == nil || *debug.Refused.Height != 2 ||
		debug.Refused.Digest != hex.EncodeToString(proof.Digest[:]) {
		t.Fatalf("public debug omitted the verified D19 offer: %d %s", response.Code, response.Body.String())
	}
	if err := os.WriteFile(trustPath, []byte("unsigned"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := c.ReloadFrom(configPath); err == nil || !strings.Contains(err.Error(), "D19") {
		t.Fatalf("unverified step-8 refusal: %v", err)
	}
	response = httptest.NewRecorder()
	control.Handler(c).ServeHTTP(response, httptest.NewRequest(http.MethodGet, control.PathStatus, nil))
	status = control.Status{}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &status) != nil ||
		status.Trust == nil || status.Trust.Refused == nil || status.Trust.Refused.Height != nil ||
		status.Trust.Refused.Digest != "" || status.Trust.Digest != hex.EncodeToString(previous[:]) {
		t.Fatalf("public status attributed an unverified offer: %d %s", response.Code, response.Body.String())
	}
	response = httptest.NewRecorder()
	control.Handler(c).ServeHTTP(response, httptest.NewRequest(http.MethodGet, control.PathDebugTrust, nil))
	debug = control.TrustDebug{}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &debug) != nil ||
		debug.Refused == nil || debug.Refused.Height != nil || debug.Refused.Digest != "" {
		t.Fatalf("public debug attributed an unverified offer: %d %s", response.Code, response.Body.String())
	}
	if err := os.WriteFile(trustPath, signed, 0600); err != nil {
		t.Fatal(err)
	}
	writeConfig(t, configPath, cfg)
	oldTTL := defaultTTL
	defaultTTL = func() (uint8, error) { return 64, nil }
	t.Cleanup(func() { defaultTTL = oldTTL })
	if err := c.ReloadFrom(configPath); err != nil {
		t.Fatalf("equal signed reload: %v", err)
	}
	view = c.serving.Load()
	if view.held != initial.Prepared || view.result.Offered != nil || view.result.Prepared != nil ||
		view.result.Refused != nil || view.result.Record == nil || view.result.Record.Marker != nil {
		t.Fatalf("equal serving record retained the signed offer or refusal: %+v", view)
	}
	if after, err := os.ReadFile(storePath); err != nil || !bytes.Equal(after, before) {
		t.Fatalf("refused and equal reloads changed the store: %x, %v", after, err)
	}
}

// A failed step-9b write leaves the loader owing a key even when the next
// reload stops at step 1 before reading the signed file or changing the store.
func TestDaemonStepOneKeepsOutstandingPersistenceInPublicStatus(t *testing.T) {
	f := localTrustFixtureOf(t)
	first, err := LoadTrust(f.cfg, f.dir, nil, nil, nil)
	if err != nil || !first.Applies || first.Prepared == nil {
		t.Fatalf("signed first snapshot: %+v, %v", first, err)
	}
	storePath := filepath.Join(f.dir, trustStoreName)
	before, err := os.ReadFile(storePath)
	if err != nil {
		t.Fatal(err)
	}
	current := *f.cfg
	current.Auth = f.cfg.Auth
	current.Auth.Revoked = []config.RevokedKey{{Key: base64.StdEncoding.EncodeToString(f.newKey.DER), Height: 3}}
	failed, err := loadTrust(&current, f.dir, first.Record, first.Prepared, nil, trustPersistence{
		replace: func(string, []byte) error {
			return &statefile.ReplaceError{Stage: statefile.StageRename, Err: os.ErrPermission}
		},
		syncDir: statefile.SyncDirectory,
	})
	if err != nil || failed.FailureStage != statefile.StageRename || len(failed.NotPersisted) != 1 ||
		failed.Record.FailureStage != statefile.StageRename {
		t.Fatalf("synthetic step-9b failure: %+v, %v", failed, err)
	}
	mesh, bus := netstack.NewRoutesOnly(), events.New()
	speaker, err := babel.New(current.Babel(), current.Routes(), babel.Runtime{Events: bus, Organization: "example"}, mesh)
	if err != nil {
		t.Fatal(err)
	}
	network := transport.NewMemoryNetwork()
	hub, err := network.NewHub()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); hub.Close(); mesh.Close() })
	device, _ := localAuthority(t, 0x44)
	c := &Client{Mesh: mesh, privateKeys: []trustdoc.DeviceSigner{testSigner(device)}, stateDir: f.dir, trustDir: f.dir, loader: failed.Record, speaker: speaker, hub: hub,
		sessions: newSessionSet(), dialers: make(map[string]*dialer), events: bus, ctx: ctx, cancel: cancel,
		started: time.Now(), stopped: true}
	c.discovery = newDiscovery(c)
	c.serving.Store(&servingState{cfg: &current, held: first.Prepared, index: first.Index, result: frozenTrust(failed, first.Prepared)})
	handler := control.Handler(c)
	readStatus := func() control.Status {
		t.Helper()
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, control.PathStatus, nil))
		var status control.Status
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &status) != nil {
			t.Fatalf("public status: %d %s", response.Code, response.Body.String())
		}
		return status
	}
	owed := base64.StdEncoding.EncodeToString(f.newKey.DER)
	initial := readStatus().Trust
	if initial == nil || initial.NotPersisted == nil || initial.NotPersisted.Stage != "rename" ||
		len(initial.NotPersisted.Keys) != 1 || initial.NotPersisted.Keys[0] != owed {
		t.Fatalf("public status lost failed step-9b key: %+v", initial)
	}
	invalid := current
	invalid.Auth = current.Auth
	invalid.Auth.Authority = nil
	writeConfig(t, f.configPath, &invalid)
	if err := c.ReloadFrom(f.configPath); err == nil || !strings.Contains(err.Error(), "auth.authority") {
		t.Fatalf("step-1 reload refusal: %v", err)
	}
	status := readStatus().Trust
	if status == nil || status.NotPersisted == nil || status.NotPersisted.Stage != "rename" ||
		len(status.NotPersisted.Keys) != 1 || status.NotPersisted.Keys[0] != owed ||
		status.Refused == nil || status.Refused.Reason != "config error" ||
		status.Refused.Height != nil || status.Refused.Digest != "" || status.Digest != initial.Digest ||
		c.loader != failed.Record || c.loader.FailureStage != statefile.StageRename {
		t.Fatalf("step 1 erased loader-owned persistence or offered an invalid file: %+v", status)
	}
	if after, err := os.ReadFile(storePath); err != nil || !bytes.Equal(after, before) {
		t.Fatalf("step 1 changed the store: %x, %v", after, err)
	}
}

// The public readers must never mix the two held snapshots. Adoption against
// the removed peer must refuse while a prior session's close is still blocked.
func TestDaemonPublicationKeepsPublicTrustCoherentAndFencesAdoption(t *testing.T) {
	dir := t.TempDir()
	local := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x44}, ed25519.SeedSize))
	peer := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x33}, ed25519.SeedSize))
	localKey, peerKey := publicKeyText(local.Public().(ed25519.PublicKey)), publicKeyText(peer.Public().(ed25519.PublicKey))
	localID, peerID := "0", "1"
	document := trustdoc.Document{Nodes: []trustdoc.Node{
		{Name: "example/local", Key: &localKey, Endpoints: []trustdoc.Endpoint{{ID: &localID, Family: "ip4", Port: 13000}}},
		{Name: "example/peer", Key: &peerKey, Endpoints: []trustdoc.Endpoint{{ID: &peerID, Family: "ip4", Port: 13000}}},
	}}
	trustPath, keyPath := filepath.Join(dir, "trust.cose"), filepath.Join(dir, "device.pem")
	writeKey(t, keyPath, local)
	firstSignedRoster(t, trustPath, document)
	cfg := &config.Config{Node: identity.MustParse("example/local"),
		Auth: config.Auth{Keys: []string{keyPath}, Trust: trustPath, Authority: []string{syntheticAuthority(t)}},
		Link: config.Link{Listen: true, Port: 13000, Endpoints: []config.Endpoint{{Serial: localID, Family: "ip4"}}}}
	first, err := LoadTrust(cfg, dir, nil, nil, nil)
	if err != nil || !first.Applies || first.Prepared == nil {
		t.Fatalf("signed start: %+v, %v", first, err)
	}
	mesh, bus := netstack.NewRoutesOnly(), events.New()
	speaker, err := babel.New(cfg.Babel(), cfg.Routes(), babel.Runtime{Events: bus, Organization: "example"}, mesh)
	if err != nil {
		t.Fatal(err)
	}
	network := transport.NewMemoryNetwork()
	hub, err := network.NewHub()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); hub.Close(); mesh.Close() })
	c := &Client{Mesh: mesh, privateKeys: []trustdoc.DeviceSigner{testSigner(local)}, stateDir: dir, loader: first.Record, speaker: speaker, hub: hub,
		sessions: newSessionSet(), dialers: make(map[string]*dialer), events: bus, ctx: ctx, cancel: cancel,
		started: time.Now(), stopped: true, tunBudget: cfg.Link.SessionMTU(), borderRefusal: func(*egress.Border) error { return nil }}
	c.discovery = newDiscovery(c)
	setSignedServing(c, cfg, dir, first)
	c.sessions.trust, c.sessions.events = liveTrust{c}, bus
	c.sessions.active = func(*ike.Session) bool { return true }
	c.sessions.endpoint = func(*ike.Session) string { return "192.0.2.2:13000" }
	closing, release := make(chan struct{}), make(chan struct{})
	releaseClose := sync.OnceFunc(func() { close(release) })
	t.Cleanup(releaseClose)
	prior := &ike.Session{}
	c.sessions.close = func(session *ike.Session) {
		if session == prior {
			close(closing)
			<-release
		}
	}
	remote := identity.MustParse("example/peer:1")
	if _, adopted := c.sessions.adoptAt(t, identity.Path(remote, identity.MustParse("example/local:0")), prior,
		identity.MustParse("example/local:0"), remote, peer.Public().(ed25519.PublicKey), false); !adopted {
		t.Fatal("the initial signed peer's session was not adopted")
	}
	status := func() (control.Status, error) {
		response := httptest.NewRecorder()
		control.Handler(c).ServeHTTP(response, httptest.NewRequest(http.MethodGet, control.PathStatus, nil))
		var value control.Status
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &value) != nil {
			return value, fmt.Errorf("status %d: %s", response.Code, response.Body.String())
		}
		return value, nil
	}
	debug := func() (control.TrustDebug, error) {
		response := httptest.NewRecorder()
		control.Handler(c).ServeHTTP(response, httptest.NewRequest(http.MethodGet, control.PathDebugTrust, nil))
		var value control.TrustDebug
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &value) != nil {
			return value, fmt.Errorf("debug trust %d: %s", response.Code, response.Body.String())
		}
		return value, nil
	}
	keylessID := "2"
	successor := trustdoc.Document{Nodes: []trustdoc.Node{document.Nodes[0],
		{Name: "example/keyless", Endpoints: []trustdoc.Endpoint{{ID: &keylessID, Family: "ip4", Port: 13000}}}}}
	signedSuccessor(t, trustPath, first.Prepared, successor)
	signed, err := os.ReadFile(trustPath)
	if err != nil {
		t.Fatal(err)
	}
	authority, err := trustdoc.ParseAuthorityKey(syntheticAuthority(t))
	if err != nil {
		t.Fatal(err)
	}
	verified, err := trustdoc.VerifySignedFile(signed, []trustdoc.AuthorityKey{authority})
	if err != nil {
		t.Fatal(err)
	}
	successorDigest := hex.EncodeToString(verified.Digest[:])
	next := *cfg
	keyless := identity.MustParse("example/keyless:2")
	next.Dial.To = []identity.Identity{keyless}
	next.Auth.Aliases = ike.Aliases{Remote: ike.RemoteAliases{FQDN: map[string]identity.Identity{"keyless.example.net": keyless}}}
	next.Cap.Babel = &babel.Config{Cost: babel.CostOptions{Extra: babel.ExtraCost{Node: map[string]uint16{"example/keyless": 10}}}}
	path := filepath.Join(dir, "reload.yaml")
	writeConfig(t, path, &next)
	assertView := func() error {
		got, err := status()
		if err != nil {
			return err
		}
		if got.Trust == nil || got.Trust.Height == nil || got.Trust.Nodes == nil || got.Initiator ||
			(*got.Trust.Height != 1 || *got.Trust.Nodes != 2 || got.Trust.Digest != hex.EncodeToString(first.Prepared.Verified.Digest[:])) &&
				(*got.Trust.Height != 2 || *got.Trust.Nodes != 2 || got.Trust.Digest != successorDigest) {
			return fmt.Errorf("status mixed published snapshots: %+v", got.Trust)
		}
		read, err := debug()
		if err != nil {
			return err
		}
		if read.Height == nil || read.Nodes == nil || read.Document == nil ||
			(*read.Height != 1 || *read.Nodes != 2 || len(read.Document.Nodes) != 2 || read.Digest != hex.EncodeToString(first.Prepared.Verified.Digest[:]) || read.Document.Nodes[1].Name != "example/peer") &&
				(*read.Height != 2 || *read.Nodes != 2 || len(read.Document.Nodes) != 2 || read.Digest != successorDigest || read.Document.Nodes[1].Name != "example/keyless" || read.Document.Nodes[1].Key != nil) {
			return fmt.Errorf("debug mixed published snapshots: %+v", read)
		}
		return nil
	}
	if err := assertView(); err != nil {
		t.Fatal(err)
	}
	priorTTL := defaultTTL
	defaultTTL = func() (uint8, error) { return 64, nil }
	t.Cleanup(func() { defaultTTL = priorTTL })
	written := capturedLog(t)
	stopReading, readerDone := make(chan struct{}), make(chan error, 1)
	go func() {
		for {
			select {
			case <-stopReading:
				readerDone <- nil
				return
			default:
				if err := assertView(); err != nil {
					readerDone <- err
					return
				}
			}
		}
	}()
	reloaded := make(chan error, 1)
	go func() { reloaded <- c.ReloadFrom(path) }()
	select {
	case <-closing:
	case <-time.After(2 * time.Second):
		releaseClose()
		t.Fatal("reload did not reach the removed peer's close")
	}
	if err := assertView(); err != nil {
		releaseClose()
		t.Fatal(err)
	}
	late := make(chan bool, 1)
	go func() {
		_, accepted := c.sessions.adoptAt(t, identity.Path(remote, identity.MustParse("example/local:0")),
			&ike.Session{}, identity.MustParse("example/local:0"), remote, peer.Public().(ed25519.PublicKey), false)
		late <- accepted
	}()
	select {
	case accepted := <-late:
		if accepted {
			t.Error("a removed peer was adopted after publication")
		}
	case <-time.After(time.Second):
		t.Error("adoption blocked behind the old session's close")
	}
	releaseClose()
	if err := <-reloaded; err != nil {
		t.Fatalf("signed successor reload: %v", err)
	}
	close(stopReading)
	if err := <-readerDone; err != nil {
		t.Fatal(err)
	}
	if got, err := debug(); err != nil || got.Height == nil || *got.Height != 2 || got.Document == nil ||
		len(got.Document.Nodes) != 2 || got.Document.Nodes[1].Name != "example/keyless" || got.Refused != nil {
		t.Fatalf("public held successor: %+v, %v", got, err)
	}
	for _, want := range []string{
		"trust: ignoring cap.babel.cost.extra for keyless node example/keyless",
		"trust: ignoring auth.aliases.remote.fqdn \"keyless.example.net\" for keyless node example/keyless",
		"trust: ignoring dial.to example/keyless:2 for keyless node example/keyless",
	} {
		if count := written.count(want); count != 1 {
			t.Errorf("reload logged %d times for %q", count, want)
		}
	}
	response := httptest.NewRecorder()
	control.Handler(c).ServeHTTP(response, httptest.NewRequest(http.MethodGet, control.PathDebugEvents, nil))
	if response.Code != http.StatusOK || strings.Count(response.Body.String(), `"kind":"trust.accepted"`) != 1 ||
		strings.Count(response.Body.String(), `"kind":"daemon.reload"`) != 1 ||
		!strings.Contains(response.Body.String(), `"reason":"reload"`) ||
		!strings.Contains(response.Body.String(), `"reason":"handshake"`) {
		t.Fatalf("public recorded reload and session events: %d %s", response.Code, response.Body.String())
	}
}
