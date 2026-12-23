// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package lan

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/trust"
)

var (
	lanNow    = time.Unix(600000, 0)
	lanSource = netip.MustParseAddr("192.0.2.10")
	lanOwn    = netip.MustParseAddr("192.0.2.11")
	lanPeer   = identity.MustParse("example/peer")
	lanSelf   = identity.MustParse("example/self")
)

func lanKey(seed byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
}

func lanDocument(t *testing.T, peers ...struct {
	name string
	seed byte
}) *trust.Index {
	t.Helper()
	var nodes []trust.Node
	for _, peer := range peers {
		der, err := x509.MarshalPKIXPublicKey(lanKey(peer.seed).Public())
		if err != nil {
			t.Fatal(err)
		}
		key := base64.StdEncoding.EncodeToString(der)
		nodes = append(nodes, trust.Node{Name: peer.name, Key: &key, Endpoints: []trust.Endpoint{}})
	}
	index, err := trust.NewIndex(trust.Document{Nodes: nodes})
	if err != nil {
		t.Fatal(err)
	}
	return index
}

func lanNodes() []struct {
	name string
	seed byte
} {
	return []struct {
		name string
		seed byte
	}{{"example/self", 1}, {"example/peer", 2}, {"other/stranger", 3}}
}

func lanMesh() trust.MeshID { return trust.MeshID{6: 0x70, 8: 0x80, 15: 0x19} }

func lanWires(t *testing.T) (*Wire, *Wire) {
	t.Helper()
	index := lanDocument(t, lanNodes()...)
	self, err := New(index, lanMesh(), lanSelf, lanKey(1))
	if err != nil {
		t.Fatal(err)
	}
	peer, err := New(index, lanMesh(), lanPeer, lanKey(2))
	if err != nil {
		t.Fatal(err)
	}
	return self, peer
}

func lanArrival() Arrival {
	return Arrival{Link: "link-a", Underlay: true, TTL: 255, Source: lanSource, Connected: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, Own: []netip.Addr{lanOwn}}
}

func TestMessageVectorAndRoundTrip(t *testing.T) {
	self, peer := lanWires(t)
	got, err := peer.Send(Query, 4500, lanSource, netip.Addr{}, lanNow)
	if err != nil {
		t.Fatal(err)
	}
	if string(got[:4]) != "r3ld" || got[4] != 2 || got[5] != 1 || binary.BigEndian.Uint16(got[6:8]) != 4500 || binary.BigEndian.Uint64(got[8:16]) != 600000 {
		t.Fatalf("wrong vector header: %x", got[:16])
	}
	if want := [16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 10}; !bytes.Equal(got[32:48], want[:]) {
		t.Fatalf("wrong vector address: %x", got[32:48])
	}
	if !bytes.Equal(got[48:64], make([]byte, 16)) {
		t.Fatal("nonzero query answer address")
	}
	keyDER, err := x509.MarshalPKIXPublicKey(lanKey(2).Public())
	if err != nil {
		t.Fatal(err)
	}
	epoch := make([]byte, 8)
	binary.BigEndian.PutUint64(epoch, 1000)
	mesh := lanMesh()
	input := append([]byte("ranet3 lan tag v2"), mesh[:]...)
	input = append(input, []byte("example/peerip4")...)
	input = append(input, keyDER...)
	input = append(input, epoch...)
	sum := sha256.Sum256(input)
	if !bytes.Equal(got[16:32], sum[:16]) {
		t.Fatalf("wrong vector tag: %x", got[16:32])
	}
	payload := append([]byte("ranet3 lan v2\x00"), got[:64]...)
	if len(payload) != 78 || !ed25519.Verify(lanKey(2).Public().(ed25519.PublicKey), payload, got[64:]) {
		t.Fatal("invalid vector signature or signed string")
	}
	fixture, err := os.ReadFile("testdata/vector.txt")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(fixture)), "\n")
	if len(lines) != 6 {
		t.Fatalf("vector has %d lines", len(lines))
	}
	for i, actual := range [][]byte{got[16:32], payload, got[:]} {
		name, encoded, ok := strings.Cut(lines[i+3], " ")
		if !ok || name != []string{"tag", "signed", "packet"}[i] {
			t.Fatalf("invalid vector line %d", i)
		}
		want, err := hex.DecodeString(encoded)
		if err != nil || !bytes.Equal(actual, want) {
			t.Fatalf("%s vector differs: %v", name, err)
		}
	}
	decoded, err := Decode(got[:])
	if err != nil || decoded.Source != lanSource || decoded.Kind != Query || decoded.AnswerTo.IsValid() {
		t.Fatalf("wrong query round trip: %+v, %v", decoded, err)
	}
	if v := self.Receive(lanNow, lanArrival(), got[:]); v.Reason != Accepted || v.Node != lanPeer {
		t.Fatalf("refused vector: %+v", v)
	}
	answer, err := peer.Send(Answer, 500, lanSource, lanOwn, lanNow)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err = Decode(answer[:])
	if err != nil || decoded.AnswerTo != lanOwn || decoded.Port != 500 {
		t.Fatalf("wrong answer round trip: %+v, %v", decoded, err)
	}
	if v := self.Receive(lanNow, lanArrival(), answer[:]); v.Reason != Accepted {
		t.Fatalf("refused answer: %+v", v)
	}
}

func TestReceiveChecksAndCache(t *testing.T) {
	self, peer := lanWires(t)
	packet, err := peer.Send(Answer, 500, lanSource, lanOwn, lanNow)
	if err != nil {
		t.Fatal(err)
	}
	var calls int
	self.verifySignature = func(pub ed25519.PublicKey, text, sig []byte) bool {
		calls++
		return ed25519.Verify(pub, text, sig)
	}
	at := lanArrival()
	cases := []struct {
		name   string
		at     Arrival
		now    time.Time
		packet []byte
		want   Reason
	}{
		{"outside", func() Arrival { a := at; a.Underlay = false; return a }(), lanNow, packet[:], Outside},
		{"ttl", func() Arrival { a := at; a.TTL = 64; return a }(), lanNow, packet[:], Hop},
		{"prefix absent", func() Arrival { a := at; a.Connected = nil; return a }(), lanNow, packet[:], Prefix},
		{"prefix outside", func() Arrival {
			a := at
			a.Connected = []netip.Prefix{netip.MustParsePrefix("192.0.2.128/25")}
			return a
		}(), lanNow, packet[:], Prefix},
		{"source", func() Arrival { a := at; a.Source = lanOwn; return a }(), lanNow, packet[:], Source},
		{"past", at, lanNow.Add(121 * time.Second), packet[:], Clock},
		{"future", at, lanNow.Add(-121 * time.Second), packet[:], Clock},
		{"fractional past", at, lanNow.Add(Skew + time.Nanosecond), packet[:], Clock},
		{"fractional future", at, lanNow.Add(-Skew - time.Nanosecond), packet[:], Clock},
		{"unknown", at, lanNow, func() []byte { b := bytes.Clone(packet[:]); b[16] ^= 1; return b }(), Unknown},
		{"invalid", at, lanNow, func() []byte { b := bytes.Clone(packet[:]); b[64] ^= 1; return b }(), Signature},
		{"target", func() Arrival { a := at; a.Own = nil; return a }(), lanNow, packet[:], Target},
		{"malformed", at, lanNow, packet[:127], Malformed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if v := self.Receive(tc.now, tc.at, tc.packet); v.Reason != tc.want {
				t.Fatalf("got %+v, want %s", v, tc.want)
			}
		})
	}
	if calls != 2 {
		t.Fatalf("signature checks %d, want 2", calls)
	}
	if v := self.Receive(lanNow, at, packet[:]); v.Reason != Accepted || !v.Duplicate {
		t.Fatalf("cache missed verified datagram: %+v", v)
	}
	if calls != 2 {
		t.Fatal("cache repeated signature verification")
	}
	if v := self.Receive(lanNow, Arrival{Link: "link-b", Underlay: true, TTL: 255, Source: lanSource, Connected: at.Connected, Own: at.Own}, packet[:]); v.Reason != Accepted {
		t.Fatalf("second link refused: %+v", v)
	}
	changed, err := peer.Send(Answer, 501, lanSource, lanOwn, lanNow)
	if err != nil {
		t.Fatal(err)
	}
	if v := self.Receive(lanNow.Add(500*time.Millisecond), at, changed[:]); v.Reason != Accepted {
		t.Fatalf("changed port refused: %+v", v)
	}
	if calls != 3 {
		t.Fatalf("changed packet used cache: %d", calls)
	}
	if v := self.Receive(lanNow.Add(120*time.Second), at, packet[:]); v.Reason != Accepted {
		t.Fatalf("expired cache refused: %+v", v)
	}
	if calls != 4 {
		t.Fatal("expired cache did not verify again")
	}
	if v := self.Receive(lanNow.Add(121*time.Second), at, packet[:]); v.Reason != Clock {
		t.Fatalf("expired time accepted: %+v", v)
	}
}

func TestInvalidSignatureIsNotCached(t *testing.T) {
	self, peer := lanWires(t)
	packet, err := peer.Send(Query, 500, lanSource, netip.Addr{}, lanNow)
	if err != nil {
		t.Fatal(err)
	}
	bad := bytes.Clone(packet[:])
	bad[64] ^= 1
	var calls int
	self.verifySignature = func(pub ed25519.PublicKey, text, sig []byte) bool {
		calls++
		return ed25519.Verify(pub, text, sig)
	}
	for i := range 2 {
		at := lanNow.Add(time.Duration(i) * time.Second)
		if v := self.Receive(at, lanArrival(), bad); v.Reason != Signature || v.Duplicate {
			t.Fatalf("invalid signature repeat %d: %+v", i, v)
		}
	}
	if calls != 2 || len(self.verified) != 0 {
		t.Fatalf("invalid signatures cached: checks %d, entries %d", calls, len(self.verified))
	}
	if v := self.Receive(lanNow.Add(2*time.Second), lanArrival(), packet[:]); v.Reason != Accepted || v.Duplicate {
		t.Fatalf("valid datagram refused after invalid repeats: %+v", v)
	}
}

func TestForeignKeyAndOwnRecord(t *testing.T) {
	self, _ := lanWires(t)
	at := lanArrival()
	foreign := lanDocument(t, lanNodes()...)
	stranger, err := New(foreign, lanMesh(), identity.MustParse("other/stranger"), lanKey(3))
	if err != nil {
		t.Fatal(err)
	}
	packet, err := stranger.Send(Query, 500, lanSource, netip.Addr{}, lanNow)
	if err != nil {
		t.Fatal(err)
	}
	self.verifySignature = func(ed25519.PublicKey, []byte, []byte) bool { t.Fatal("foreign tag reached verifier"); return false }
	if v := self.Receive(lanNow, at, packet[:]); v.Reason != Unknown {
		t.Fatalf("foreign key accepted: %+v", v)
	}
	self.verifySignature = ed25519.Verify
	own, err := self.Send(Query, 500, lanSource, netip.Addr{}, lanNow)
	if err != nil {
		t.Fatal(err)
	}
	if v := self.Receive(lanNow, at, own[:]); v.Reason != Self {
		t.Fatalf("own node accepted: %+v", v)
	}
}

func TestSharedKeyOmission(t *testing.T) {
	entries := []struct {
		name string
		seed byte
	}{{"example/self", 1}, {"example/peer", 2}, {"example/sibling", 2}}
	index := lanDocument(t, entries...)
	self, err := New(index, lanMesh(), lanSelf, lanKey(1))
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(lanKey(2).Public())
	if err != nil {
		t.Fatal(err)
	}
	peerPacket, err := Sign(Message{Kind: Query, Port: 500, Time: lanNow.Unix(), Tag: tag(lanMesh(), record{id: lanPeer, der: der}, epochAt(lanNow)), Source: lanSource}, lanKey(2))
	if err != nil {
		t.Fatal(err)
	}
	if v := self.Receive(lanNow, lanArrival(), peerPacket[:]); v.Reason != Unknown {
		t.Fatalf("shared record admitted: %+v", v)
	}
	selfShared := lanDocument(t, []struct {
		name string
		seed byte
	}{{"example/self", 1}, {"example/sibling", 1}, {"example/peer", 2}}...)
	warned, err := New(selfShared, lanMesh(), lanSelf, lanKey(1))
	if err != nil || warned.Warning == "" {
		t.Fatalf("no local warning: %v, %v", warned, err)
	}
	if _, err := warned.Send(Query, 500, lanOwn, netip.Addr{}, lanNow); err == nil {
		t.Fatal("shared local key sent discovery")
	}
	peer, err := New(selfShared, lanMesh(), lanPeer, lanKey(2))
	if err != nil {
		t.Fatal(err)
	}
	packet, err := peer.Send(Query, 500, lanSource, netip.Addr{}, lanNow)
	if err != nil {
		t.Fatal(err)
	}
	for _, datagram := range [][]byte{packet[:], nil} {
		if v := warned.Receive(lanNow, lanArrival(), datagram); v.Reason != Disabled {
			t.Fatalf("shared local key received discovery: %+v", v)
		}
	}
}

func TestSharedEd25519KeyBesideOwnMLDSAKey(t *testing.T) {
	text := func(public any) string {
		t.Helper()
		der, err := x509.MarshalPKIXPublicKey(public)
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(der)
	}
	own, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), bytes.Repeat([]byte{4}, mldsa.PrivateKeySize))
	if err != nil {
		t.Fatal(err)
	}
	shared, peerKey := text(lanKey(1).Public()), text(lanKey(2).Public())
	index, err := trust.NewIndex(trust.Document{Nodes: []trust.Node{
		{Name: lanSelf.String(), Key: &shared, Keys: []string{text(own.Public())}, Endpoints: []trust.Endpoint{}},
		{Name: "example/sibling", Key: &shared, Endpoints: []trust.Endpoint{}},
		{Name: lanPeer.String(), Key: &peerKey, Endpoints: []trust.Endpoint{}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if exclusive, err := index.Exclusive(lanSelf, trust.MLDSA87); err != nil || !exclusive {
		t.Fatalf("ML-DSA key is exclusive %v (%v), want the node's own", exclusive, err)
	}
	self, err := New(index, lanMesh(), lanSelf, lanKey(1))
	if err != nil || self.Warning != "lan: local node shares its key, discovery is off" {
		t.Fatalf("no local warning: %+v, %v", self, err)
	}
	if _, err := self.Send(Query, 500, lanOwn, netip.Addr{}, lanNow); err == nil {
		t.Fatal("shared Ed25519 key sent discovery")
	}
	peer, err := New(index, lanMesh(), lanPeer, lanKey(2))
	if err != nil {
		t.Fatal(err)
	}
	if peer.Key(lanSelf) != nil || peer.Key(lanPeer) == nil {
		t.Fatal("peer admitted the shared Ed25519 key or not its own")
	}
	packet, err := peer.Send(Query, 500, lanSource, netip.Addr{}, lanNow)
	if err != nil {
		t.Fatal(err)
	}
	if v := self.Receive(lanNow, lanArrival(), packet[:]); v.Reason != Disabled {
		t.Fatalf("shared Ed25519 key received discovery: %+v", v)
	}
}

func TestRecordsOnlyEd25519(t *testing.T) {
	text := func(public any) string {
		t.Helper()
		der, err := x509.MarshalPKIXPublicKey(public)
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(der)
	}
	mldsaText := func(seed byte) string {
		t.Helper()
		key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), bytes.Repeat([]byte{seed}, mldsa.PrivateKeySize))
		if err != nil {
			t.Fatal(err)
		}
		return text(key.Public())
	}
	selfKey := text(lanKey(1).Public())
	both := identity.MustParse("example/both")
	index, err := trust.NewIndex(trust.Document{Nodes: []trust.Node{
		{Name: lanSelf.String(), Key: &selfKey, Endpoints: []trust.Endpoint{}},
		{Name: lanPeer.String(), Keys: []string{mldsaText(4)}, Endpoints: []trust.Endpoint{}},
		{Name: both.String(), Keys: []string{text(lanKey(5).Public()), mldsaText(6)}, Endpoints: []trust.Endpoint{}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	self, err := New(index, lanMesh(), lanSelf, lanKey(1))
	if err != nil {
		t.Fatal(err)
	}
	admitted := map[identity.Identity]bool{}
	for _, r := range self.records {
		admitted[r.id] = true
	}
	if admitted[lanPeer] || !admitted[both] {
		t.Fatalf("records %v, want example/both under its Ed25519 key and not the ML-DSA-only peer", admitted)
	}
	forged := text(lanKey(7).Public())
	der, err := base64.StdEncoding.DecodeString(forged)
	if err != nil {
		t.Fatal(err)
	}
	packet, err := Sign(Message{Kind: Query, Port: 500, Time: lanNow.Unix(), Tag: tag(lanMesh(), record{id: lanPeer, der: der}, epochAt(lanNow)), Source: lanSource}, lanKey(7))
	if err != nil {
		t.Fatal(err)
	}
	if v := self.Receive(lanNow, lanArrival(), packet[:]); v.Reason != Unknown {
		t.Fatalf("ML-DSA-only peer admitted: %+v", v)
	}
	sender, err := New(index, lanMesh(), both, lanKey(5))
	if err != nil {
		t.Fatal(err)
	}
	query, err := sender.Send(Query, 500, lanSource, netip.Addr{}, lanNow)
	if err != nil {
		t.Fatal(err)
	}
	if v := self.Receive(lanNow, lanArrival(), query[:]); v.Reason != Accepted || v.Node != both {
		t.Fatalf("Ed25519 key enrolled in keys refused: %+v", v)
	}
	if _, err := New(index, lanMesh(), lanPeer, lanKey(7)); err == nil || !strings.Contains(err.Error(), "no discovery key") {
		t.Fatalf("ML-DSA-only local node: %v, want no discovery key", err)
	}
}

func TestWireKey(t *testing.T) {
	self, _ := lanWires(t)
	if !lanKey(1).Public().(ed25519.PublicKey).Equal(self.Key(lanSelf)) || !lanKey(2).Public().(ed25519.PublicKey).Equal(self.Key(lanPeer)) ||
		self.Key(identity.MustParse("other/stranger")) != nil {
		t.Fatal("the wire's keys did not match the same-organization records")
	}
	index := lanDocument(t, []struct {
		name string
		seed byte
	}{{"example/self", 1}, {"example/peer", 2}, {"example/sibling", 2}}...)
	shared, err := New(index, lanMesh(), lanSelf, lanKey(1))
	if err != nil {
		t.Fatal(err)
	}
	if shared.Key(lanSelf) == nil || shared.Key(lanPeer) != nil || shared.Key(identity.MustParse("example/sibling")) != nil {
		t.Fatal("the wire holds a key two nodes share")
	}
}

func TestMalformedMessages(t *testing.T) {
	_, peer := lanWires(t)
	query, err := peer.Send(Query, 500, lanSource, netip.Addr{}, lanNow)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		change func([]byte)
	}{
		{"magic", func(b []byte) { b[0] ^= 1 }},
		{"version", func(b []byte) { b[4]++ }},
		{"kind", func(b []byte) { b[5] = 3 }},
		{"port", func(b []byte) { b[6], b[7] = 0, 0 }},
		{"source", func(b []byte) { b[42] = 0 }},
		{"query answer", func(b []byte) { b[63] = 1 }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b := query
			tc.change(b[:])
			if _, err := Decode(b[:]); err == nil {
				t.Fatal("accepted malformed datagram")
			}
		})
	}
	answer, err := peer.Send(Answer, 500, lanSource, lanOwn, lanNow)
	if err != nil {
		t.Fatal(err)
	}
	answer[58] = 0
	if _, err := Decode(answer[:]); err == nil {
		t.Fatal("accepted unmapped answer address")
	}
	if _, err := Decode(query[:127]); err == nil {
		t.Fatal("accepted short datagram")
	}
	if _, err := Sign(Message{Kind: Query, Port: 500, Source: lanSource}, nil); err == nil {
		t.Fatal("accepted missing signing key")
	}
	if _, err := Sign(Message{Kind: Query, Port: 0, Source: lanSource}, lanKey(2)); err == nil {
		t.Fatal("accepted empty port")
	}
}

func TestVerificationBuckets(t *testing.T) {
	self, peer := lanWires(t)
	at := lanArrival()
	for i := range 3 {
		packet, err := peer.Send(Query, uint16(500+i), lanSource, netip.Addr{}, lanNow)
		if err != nil {
			t.Fatal(err)
		}
		want := Accepted
		if i == 2 {
			want = Limited
		}
		if v := self.Receive(lanNow, at, packet[:]); v.Reason != want {
			t.Fatalf("source bucket %d: %+v", i, v)
		}
	}
	packet, err := peer.Send(Query, 503, lanSource, netip.Addr{}, lanNow)
	if err != nil {
		t.Fatal(err)
	}
	if v := self.Receive(lanNow.Add(500*time.Millisecond), at, packet[:]); v.Reason != Accepted {
		t.Fatalf("source refill: %+v", v)
	}
	self, peer = lanWires(t)
	for i := range 33 {
		source := netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 30)})
		at.Source = source
		packet, err := peer.Send(Query, 500, source, netip.Addr{}, lanNow)
		if err != nil {
			t.Fatal(err)
		}
		want := Accepted
		if i == 32 {
			want = Limited
		}
		if v := self.Receive(lanNow, at, packet[:]); v.Reason != want {
			t.Fatalf("link bucket %d: %+v", i, v)
		}
	}
}

func TestLinkBucketBoundsSourceState(t *testing.T) {
	self, peer := lanWires(t)
	at := lanArrival()
	for i := range 128 {
		at.Source = netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 30)})
		packet, err := peer.Send(Query, 500, at.Source, netip.Addr{}, lanNow)
		if err != nil {
			t.Fatal(err)
		}
		reason := Accepted
		if i >= 32 {
			reason = Limited
		}
		if v := self.Receive(lanNow, at, packet[:]); v.Reason != reason {
			t.Fatalf("link bucket entry %d: %+v", i, v)
		}
	}
	if got := len(self.buckets); got != 32 {
		t.Fatalf("link limit retained %d source buckets, want 32", got)
	}
}

func TestCachedPostVerifyChecks(t *testing.T) {
	self, peer := lanWires(t)
	own, err := self.Send(Query, 500, lanSource, netip.Addr{}, lanNow)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if v := self.Receive(lanNow, lanArrival(), own[:]); v.Reason != Self {
			t.Fatalf("cached own message accepted: %+v", v)
		}
	}
	answer, err := peer.Send(Answer, 500, lanSource, lanOwn, lanNow)
	if err != nil {
		t.Fatal(err)
	}
	at := lanArrival()
	if v := self.Receive(lanNow, at, answer[:]); v.Reason != Accepted {
		t.Fatal(v)
	}
	at.Own = nil
	if v := self.Receive(lanNow, at, answer[:]); v.Reason != Target {
		t.Fatalf("cached answer to another address accepted: %+v", v)
	}
}

func TestConstructorRefusals(t *testing.T) {
	index := lanDocument(t, lanNodes()...)
	keyless, err := trust.NewIndex(trust.Document{Nodes: []trust.Node{{Name: "example/self", Endpoints: []trust.Endpoint{}}}})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		index *trust.Index
		self  identity.Identity
		key   ed25519.PrivateKey
		want  string
	}{
		{"missing index", nil, lanSelf, lanKey(1), "invalid local identity"},
		{"invalid identity", index, identity.Identity{}, lanKey(1), "invalid local identity"},
		{"endpoint identity", index, lanSelf.At("0"), lanKey(1), "invalid local identity"},
		{"missing key", index, lanSelf, nil, "invalid local identity"},
		{"foreign signing key", index, lanSelf, lanKey(2), "signing key does not match"},
		{"absent own record", index, identity.MustParse("example/absent"), lanKey(3), "no discovery key"},
		{"keyless own record", keyless, lanSelf, lanKey(1), "no discovery key"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := New(tc.index, lanMesh(), tc.self, tc.key); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("New error %v, want %q", err, tc.want)
			}
		})
	}
	if _, err := New(index, trust.MeshID{}, lanSelf, lanKey(1)); err == nil {
		t.Fatal("accepted invalid mesh")
	}
}

func TestEpochWindow(t *testing.T) {
	for _, tc := range []struct {
		name    string
		epoch   int64
		sent    time.Time
		arrived time.Time
		want    Reason
	}{
		{"previous", epochAt(lanNow) - 1, lanNow.Add(-time.Second), lanNow, Accepted},
		{"current", epochAt(lanNow), lanNow, lanNow, Accepted},
		{"next", epochAt(lanNow) + 1, lanNow.Add(600 * time.Second), lanNow.Add(599 * time.Second), Accepted},
		{"distant past", epochAt(lanNow) - 2, lanNow, lanNow, Unknown},
		{"distant future", epochAt(lanNow) + 2, lanNow, lanNow, Unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			self, _ := lanWires(t)
			der, err := x509.MarshalPKIXPublicKey(lanKey(2).Public())
			if err != nil {
				t.Fatal(err)
			}
			packet, err := Sign(Message{Kind: Query, Port: 500, Time: tc.sent.Unix(), Source: lanSource,
				Tag: tag(lanMesh(), record{id: lanPeer, der: der}, tc.epoch)}, lanKey(2))
			if err != nil {
				t.Fatal(err)
			}
			if v := self.Receive(tc.arrived, lanArrival(), packet[:]); v.Reason != tc.want {
				t.Fatalf("epoch %d: %+v, want %s", tc.epoch, v, tc.want)
			}
		})
	}
}

func TestSignatureIdentifiesKeyWithoutTag(t *testing.T) {
	_, peer := lanWires(t)
	packet, err := peer.Send(Query, 500, lanSource, netip.Addr{}, lanNow)
	if err != nil {
		t.Fatal(err)
	}
	signedText := signed(packet[:64])
	keys := []ed25519.PublicKey{
		lanKey(1).Public().(ed25519.PublicKey),
		lanKey(2).Public().(ed25519.PublicKey),
		lanKey(3).Public().(ed25519.PublicKey),
	}
	found := -1
	for i, pub := range keys {
		if ed25519.Verify(pub, signedText[:], packet[64:]) {
			found = i
		}
	}
	if found != 1 {
		t.Fatalf("signature revealed key %d, want 1", found)
	}
}
