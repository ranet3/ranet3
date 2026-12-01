// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux

package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/babel"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/dns"
	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/transport"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

const dnsTestZone = "mesh.example.org"

// dnsFixture is a client with cap.dns holding a first signed snapshot that allocates overlay addresses
type dnsFixture struct {
	c                                     *Client
	bus                                   *events.Bus
	cfg                                   *config.Config
	dir, configPath, trustPath, storePath string
	signer                                ed25519.PrivateKey
	authority                             trustdoc.AuthorityKey
	deviceKey                             string
	first                                 trustdoc.Verified
}

// dnsNodes is the first snapshot's members: local with an address of each
// family, ns withheld under the reserved label, and gateway holding none
func dnsNodes(key string, gateway ...string) []trustdoc.Node {
	serial := "0"
	nodes := []trustdoc.Node{
		{Name: "example/gateway", Key: &key, Endpoints: []trustdoc.Endpoint{}},
		{Name: "example/local", Key: &key, Endpoints: []trustdoc.Endpoint{{ID: &serial, Family: "ip4", Port: 13000}}, Addresses: []trustdoc.HostAddress{{Address: "192.0.2.1"}, {Address: "2001:db8::1"}}},
		{Name: "example/ns", Key: &key, Endpoints: []trustdoc.Endpoint{}, Addresses: []trustdoc.HostAddress{{Address: "192.0.2.3"}}},
	}
	for _, address := range gateway {
		nodes[0].Addresses = append(nodes[0].Addresses, trustdoc.HostAddress{Address: address})
	}
	return nodes
}

func dnsDocument(key string, gateway ...string) trustdoc.Document {
	return trustdoc.Document{Overlay: []string{"192.0.2.0/24", "2001:db8::/48"}, Nodes: dnsNodes(key, gateway...)}
}

func newDNSFixture(t *testing.T, overlay ...schema.Prefix) dnsFixture {
	t.Helper()
	dir := t.TempDir()
	device := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x44}, ed25519.SeedSize))
	signer, authority := localAuthority(t, 0x55)
	deviceDER, err := x509.MarshalPKIXPublicKey(device.Public())
	if err != nil {
		t.Fatal(err)
	}
	f := dnsFixture{dir: dir, signer: signer, authority: authority, deviceKey: base64.StdEncoding.EncodeToString(deviceDER),
		configPath: filepath.Join(dir, "config.yaml"), trustPath: filepath.Join(dir, "trust.cose"), storePath: filepath.Join(dir, trustStoreName)}
	signed, err := trustdoc.SignPayload(trustdoc.Payload{Height: 1, Mesh: trustdoc.MeshID{6: 0x70, 8: 0x80}, Document: dnsDocument(f.deviceKey)}, signer)
	if err != nil {
		t.Fatal(err)
	}
	if f.first, err = trustdoc.VerifySignedFile(signed, []trustdoc.AuthorityKey{authority}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.trustPath, signed, 0600); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "device.pem")
	writeKey(t, keyPath, device)
	f.cfg = &config.Config{Node: identity.MustParse("example/local"),
		Auth:    config.Auth{Key: keyPath, Trust: f.trustPath, Authority: []string{base64.StdEncoding.EncodeToString(authority.DER)}},
		Link:    config.Link{Listen: true, Port: 13000, Endpoints: []config.Endpoint{{Serial: "0", Family: "ip4"}}},
		Cap:     config.Caps{DNS: &dns.Config{Zone: dnsTestZone}},
		Overlay: overlay}
	writeConfig(t, f.configPath, f.cfg)
	initial, err := LoadTrust(f.cfg, dir, nil, nil, nil)
	if err != nil || !initial.Applies || initial.Index == nil || initial.Prepared == nil {
		t.Fatalf("signed first load: %+v, %v", initial, err)
	}
	mesh := netstack.NewRoutesOnly()
	f.bus = events.New()
	speaker, err := babel.New(f.cfg.Babel(), f.cfg.Routes(), babel.Runtime{Events: f.bus, Organization: "example"}, mesh)
	if err != nil {
		t.Fatal(err)
	}
	hub, err := transport.NewMemoryNetwork().NewHub()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); hub.Close(); mesh.Close() })
	f.c = &Client{Mesh: mesh, stateDir: dir, privateKey: device, events: f.bus,
		speaker: speaker, hub: hub, sessions: newSessionSet(), dialers: make(map[string]*dialer),
		ctx: ctx, cancel: cancel, started: time.Now(), stopped: true,
		borderRefusal: func(*egress.Border) error { return nil }}
	f.c.sessions.trust, f.c.sessions.events = liveTrust{f.c}, f.bus
	f.c.setInitialTrust(f.cfg, dir, initial)
	emitAnswerEvents(f.bus, f.c.serving.Load().answers)
	oldTTL := defaultTTL
	defaultTTL = func() (uint8, error) { return 64, nil }
	t.Cleanup(func() { defaultTTL = oldTTL })
	return f
}

// successor signs document at height 2 over the first snapshot
func (f dnsFixture) successor(t *testing.T, document trustdoc.Document) []byte {
	t.Helper()
	previous := f.first.Digest
	signed, err := trustdoc.SignPayload(trustdoc.Payload{Height: 2, Previous: &previous, Mesh: f.first.Payload.Mesh, Document: document}, f.signer)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

// cborBytes reads the byte string at the start of body
func cborBytes(t *testing.T, body []byte) (value, rest []byte) {
	t.Helper()
	if len(body) == 0 || body[0]>>5 != 2 {
		t.Fatalf("no byte string at %x", body[:min(len(body), 8)])
	}
	n, head := int(body[0]&0x1f), 1
	switch n {
	case 24:
		n, head = int(body[1]), 2
	case 25:
		n, head = int(binary.BigEndian.Uint16(body[1:])), 3
	case 26:
		n, head = int(binary.BigEndian.Uint32(body[1:])), 5
	}
	return body[head : head+n], body[head+n:]
}

func appendCBORBytes(out, value []byte) []byte {
	switch n := len(value); {
	case n < 24:
		out = append(out, 0x40|byte(n))
	case n < 256:
		out = append(out, 0x58, byte(n))
	case n < 65536:
		out = binary.BigEndian.AppendUint16(append(out, 0x59), uint16(n))
	default:
		out = binary.BigEndian.AppendUint32(append(out, 0x5a), uint32(n))
	}
	return append(out, value...)
}

// resign replaces old in the signed file's payload with next, of the same
// length, and signs the result again with the Ed25519 signer, as an authority
// whose own encoder accepted what this one refuses would
func resign(t *testing.T, file []byte, signer ed25519.PrivateKey, old, next string) []byte {
	t.Helper()
	if len(old) != len(next) || !bytes.HasPrefix(file, []byte{0xd2, 0x84}) {
		t.Fatalf("cannot replace %q with %q in %x", old, next, file[:2])
	}
	protected, rest := cborBytes(t, file[2:])
	if rest[0] != 0xa0 {
		t.Fatalf("unprotected header %x", rest[0])
	}
	payload, _ := cborBytes(t, rest[1:])
	if bytes.Count(payload, []byte(old)) != 1 {
		t.Fatalf("%q is not in the payload once", old)
	}
	payload = bytes.Replace(payload, []byte(old), []byte(next), 1)
	structure := appendCBORBytes(append([]byte{0x84, 0x6a}, "Signature1"...), protected)
	structure = appendCBORBytes(append(structure, 0x40), payload)
	out := append(appendCBORBytes([]byte{0xd2, 0x84}, protected), 0xa0)
	return appendCBORBytes(appendCBORBytes(out, payload), ed25519.Sign(signer, structure))
}

// duplicate is a successor whose gateway takes local's address of a family,
// authenticated under the authority and refused by validation alone
func (f dnsFixture) duplicate(t *testing.T, held, taken string) []byte {
	t.Helper()
	signed := resign(t, f.successor(t, dnsDocument(f.deviceKey, held)), f.signer, held, taken)
	if _, err := trustdoc.AuthenticateSignedFile(signed, []trustdoc.AuthorityKey{f.authority}); err != nil {
		t.Fatalf("the re-signed file does not authenticate: %v", err)
	}
	var duplicate *trustdoc.DuplicateHostError
	if _, err := trustdoc.VerifySignedFile(signed, []trustdoc.AuthorityKey{f.authority}); !errors.As(err, &duplicate) {
		t.Fatalf("the re-signed file verified as %v", err)
	}
	return signed
}

func memberAddresses(view *dns.View, label string) []netip.Addr {
	member, _ := view.Member(label)
	return member.Addresses
}

func TestDNSViewIsPublishedWithTheFirstHeldSnapshot(t *testing.T) {
	f := newDNSFixture(t)
	view := f.c.serving.Load().answers
	if view == nil || view.Zone().String() != dnsTestZone+"." {
		t.Fatalf("serving view %+v", view)
	}
	if got := memberAddresses(view, "local"); !slices.Equal(got, []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}) {
		t.Fatalf("local answers %v", got)
	}
	if _, ok := view.Member("gateway"); ok {
		t.Fatal("a record holding no address is answered")
	}
	withheld := recorded(f.bus, "dns.owner.withheld")
	if len(withheld) != 1 || withheld[0].Attrs["identity"] != "example/ns" || withheld[0].Attrs["reason"] != "reserved_label" {
		t.Fatalf("withheld events %+v", withheld)
	}
}

func TestDNSRefusesADuplicateOverlayHostOnReloadKeepingEverything(t *testing.T) {
	for _, test := range []struct{ family, held, taken string }{
		{"ipv4", "192.0.2.2", "192.0.2.1"},
		{"ipv6", "2001:db8::2", "2001:db8::1"},
	} {
		t.Run(test.family, func(t *testing.T) {
			f := newDNSFixture(t)
			before := f.c.serving.Load()
			store, err := os.ReadFile(f.storePath)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(f.trustPath, f.duplicate(t, test.held, test.taken), 0600); err != nil {
				t.Fatal(err)
			}
			if err := f.c.ReloadFrom(f.configPath); err == nil || !strings.Contains(err.Error(), "D13") {
				t.Fatalf("reload of a duplicate allocation answered %v", err)
			}
			after := f.c.serving.Load()
			if after.held != before.held || after.index != before.index || after.answers != before.answers {
				t.Fatalf("a refused offer changed the held snapshot or its answers: %+v", after)
			}
			if body, err := os.ReadFile(f.storePath); err != nil || !bytes.Equal(body, store) {
				t.Fatalf("a refused offer changed the store: %v", err)
			}
			refused := recorded(f.bus, "trust.refused")
			// the owner is the record holding the address first in document order, which sorts gateway first
			want := map[string]string{"reason": "duplicate_overlay_host", "family": test.family, "owner": "example/gateway", "other": "example/local"}
			if len(refused) != 1 {
				t.Fatalf("refusals %+v", refused)
			}
			for key, value := range want {
				if refused[0].Attrs[key] != value {
					t.Fatalf("refusal %+v, want %s=%s", refused[0].Attrs, key, value)
				}
			}
			// an accepted successor publishes its view with it
			if err := os.WriteFile(f.trustPath, f.successor(t, dnsDocument(f.deviceKey, test.held)), 0600); err != nil {
				t.Fatal(err)
			}
			if err := f.c.ReloadFrom(f.configPath); err != nil {
				t.Fatal(err)
			}
			accepted := f.c.serving.Load().answers
			if got := memberAddresses(accepted, "gateway"); !slices.Equal(got, []netip.Addr{netip.MustParseAddr(test.held)}) || int32(accepted.Serial()-before.answers.Serial()) <= 0 {
				t.Fatalf("accepted view answers gateway %v at serial %d after %d", got, accepted.Serial(), before.answers.Serial())
			}
			if events := recorded(f.bus, "dns.owner.withheld"); len(events) != 2 {
				t.Fatalf("a changed view reports its withheld records once more, got %+v", events)
			}
		})
	}
}

func TestDNSRefusesADuplicateOverlayHostAtStart(t *testing.T) {
	f := newDNSFixture(t)
	if err := os.WriteFile(f.trustPath, f.duplicate(t, "192.0.2.2", "192.0.2.1"), 0600); err != nil {
		t.Fatal(err)
	}
	// a restart over the stored snapshot serves that snapshot and its answers
	restart, err := LoadTrust(f.cfg, f.dir, nil, nil, nil)
	if err != nil || restart.Row != trustdoc.D13 || restart.Index == nil || restart.Refused == nil || restart.Refused.Reason != "duplicate_overlay_host" {
		t.Fatalf("restart over a duplicate allocation: %+v, %v", restart, err)
	}
	if len(restart.Events) != 1 || restart.Events[0].Kind != "trust.refused" || restart.Events[0].Attrs["family"] != "ipv4" || restart.Events[0].Attrs["owner"] != "example/gateway" || restart.Events[0].Attrs["other"] != "example/local" {
		t.Fatalf("restart events %+v", restart.Events)
	}
	view := answerView(f.cfg, restart.Index, time.Now(), nil)
	if !view.Same(f.c.serving.Load().answers) {
		t.Fatalf("the restart answers %+v, the held snapshot %+v", view.Members(), f.c.serving.Load().answers.Members())
	}
	// a first start has no snapshot to keep and starts on none
	fresh := t.TempDir()
	first, err := LoadTrust(f.cfg, fresh, nil, nil, nil)
	if err == nil && (first.Applies || first.Index != nil || first.Prepared != nil) {
		t.Fatalf("a first start accepted a duplicate allocation: %+v", first)
	}
}

func TestAnswerViewSerial(t *testing.T) {
	f := newDNSFixture(t)
	x := f.c.serving.Load().index
	at := time.Unix(1_800_000_000, 0)
	first := answerView(f.cfg, x, at, nil)
	if first.Serial() != uint32(at.Unix()) {
		t.Fatalf("serial %d", first.Serial())
	}
	if answerView(f.cfg, x, at.Add(time.Hour), first) != first {
		t.Fatal("a view answering alike replaced the published one")
	}
	moved, err := trustdoc.NewIndex(dnsDocument(f.deviceKey, "192.0.2.2"))
	if err != nil {
		t.Fatal(err)
	}
	for _, now := range []time.Time{at, at.Add(-time.Hour)} {
		if next := answerView(f.cfg, moved, now, first); next.Serial() != first.Serial()+1 {
			t.Fatalf("serial %d after %d with the clock at %v", next.Serial(), first.Serial(), now)
		}
	}
	if next := answerView(f.cfg, moved, at.Add(time.Minute), first); next.Serial() != first.Serial()+60 {
		t.Fatalf("serial %d", next.Serial())
	}
	// RFC 1982 section 3, a serial past the wrap is greater, and one 2^31-1 behind is smaller
	late := answerView(f.cfg, x, time.Unix(1<<32-16, 0), nil)
	if next := answerView(f.cfg, moved, time.Unix(1<<32+5, 0), late); next.Serial() != 5 {
		t.Fatalf("serial %d past the wrap from %d", next.Serial(), late.Serial())
	}
	ahead := answerView(f.cfg, x, at.Add((1<<31-1)*time.Second), nil)
	if next := answerView(f.cfg, moved, at, ahead); next.Serial() != ahead.Serial()+1 {
		t.Fatalf("serial %d after %d with the clock 2^31-1 seconds behind", next.Serial(), ahead.Serial())
	}
	// the largest step section 3.1 allows, 2^31-1, is taken as the clock reads
	if next := answerView(f.cfg, moved, at.Add((1<<31-1)*time.Second), first); next.Serial() != first.Serial()+(1<<31-1) {
		t.Fatalf("serial %d after %d with the clock 2^31-1 seconds ahead", next.Serial(), first.Serial())
	}
	// section 3.2 leaves a pair exactly 2^31 apart undefined, and this
	// server's choice, not the RFC's, is to read such a clock as no greater
	// and move to previous+1
	if next := answerView(f.cfg, moved, at.Add((1<<31)*time.Second), first); next.Serial() != first.Serial()+1 {
		t.Fatalf("serial %d after %d with the clock 2^31 seconds ahead", next.Serial(), first.Serial())
	}
	off := *f.cfg
	off.Cap.DNS = nil
	if answerView(&off, x, at, first) != nil || answerView(f.cfg, nil, at, nil) != nil {
		t.Fatal("a view without cap.dns or a snapshot")
	}
	zone := *f.cfg
	zone.Cap.DNS = &dns.Config{Zone: "other.example.org"}
	if next := answerView(&zone, x, at, first); next == first || next.Zone().String() != "other.example.org." {
		t.Fatalf("a zone change kept the view %+v", next)
	}
}

// resolverPort is a port UDP leaves free on 127.0.0.153 and ::1, as far as a probe tells
func resolverPort(t *testing.T) uint16 {
	t.Helper()
	for range 20 {
		probe, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.153")})
		if err != nil {
			t.Fatal(err)
		}
		port := probe.LocalAddr().(*net.UDPAddr).Port
		probe.Close()
		if other, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv6loopback, Port: port}); err == nil {
			other.Close()
			return uint16(port)
		}
	}
	t.Fatal("no port is free in both families")
	return 0
}

// lookup asks the resolver at port for name's A record over UDP, and answers its rcode and addresses
func lookup(t *testing.T, port uint16, name string) (dnsmessage.RCode, []netip.Addr, error) {
	t.Helper()
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 7})
	_ = builder.StartQuestions()
	_ = builder.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	query, err := builder.Finish()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.153"), Port: int(port)})
	if err != nil {
		return 0, nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	if _, err := conn.Write(query); err != nil {
		return 0, nil, err
	}
	buffer := make([]byte, 1232)
	n, err := conn.Read(buffer)
	if err != nil {
		return 0, nil, err
	}
	var reply dnsmessage.Message
	if err := reply.Unpack(buffer[:n]); err != nil {
		return 0, nil, err
	}
	var addresses []netip.Addr
	for _, answer := range reply.Answers {
		if a, ok := answer.Body.(*dnsmessage.AResource); ok {
			addresses = append(addresses, netip.AddrFrom4(a.A))
		}
	}
	return reply.Header.RCode, addresses, nil
}

func TestResolverFollowsCapDNSAcrossReloads(t *testing.T) {
	f := newDNSFixture(t)
	f.c.resolverPort = resolverPort(t)
	t.Cleanup(f.c.stopResolver)
	f.c.runResolver(f.cfg)
	local := []netip.Addr{netip.MustParseAddr("192.0.2.1")}
	if rcode, got, err := lookup(t, f.c.resolverPort, "local."+dnsTestZone+"."); err != nil || rcode != dnsmessage.RCodeSuccess || !slices.Equal(got, local) {
		t.Fatalf("local answered %v %v, %v", rcode, got, err)
	}
	// an accepted snapshot reaches the running resolver
	if err := os.WriteFile(f.trustPath, f.successor(t, dnsDocument(f.deviceKey, "192.0.2.2")), 0600); err != nil {
		t.Fatal(err)
	}
	if err := f.c.ReloadFrom(f.configPath); err != nil {
		t.Fatal(err)
	}
	if _, got, err := lookup(t, f.c.resolverPort, "gateway."+dnsTestZone+"."); err != nil || !slices.Equal(got, []netip.Addr{netip.MustParseAddr("192.0.2.2")}) {
		t.Fatalf("gateway answered %v, %v after its acceptance", got, err)
	}
	// a zone change answers under the new zone at once, and the old one is refused
	moved := *f.cfg
	moved.Cap.DNS = &dns.Config{Zone: "other.example.org"}
	writeConfig(t, f.configPath, &moved)
	if err := f.c.ReloadFrom(f.configPath); err != nil {
		t.Fatal(err)
	}
	if _, got, err := lookup(t, f.c.resolverPort, "local.other.example.org."); err != nil || !slices.Equal(got, local) {
		t.Fatalf("local under the new zone answered %v, %v", got, err)
	}
	if rcode, _, err := lookup(t, f.c.resolverPort, "local."+dnsTestZone+"."); err != nil || rcode != dnsmessage.RCodeRefused {
		t.Fatalf("the old zone answered %v, %v", rcode, err)
	}
	// removing cap.dns stops the resolver, and adding it back starts one
	off := moved
	off.Cap.DNS = nil
	writeConfig(t, f.configPath, &off)
	if err := f.c.ReloadFrom(f.configPath); err != nil {
		t.Fatal(err)
	}
	if f.c.serving.Load().answers != nil {
		t.Fatal("a view outlived cap.dns")
	}
	if _, _, err := lookup(t, f.c.resolverPort, "local.other.example.org."); err == nil {
		t.Fatal("a resolver answered after cap.dns was removed")
	}
	writeConfig(t, f.configPath, f.cfg)
	if err := f.c.ReloadFrom(f.configPath); err != nil {
		t.Fatal(err)
	}
	if _, got, err := lookup(t, f.c.resolverPort, "local."+dnsTestZone+"."); err != nil || !slices.Equal(got, local) {
		t.Fatalf("the restarted resolver answered %v, %v", got, err)
	}
}
