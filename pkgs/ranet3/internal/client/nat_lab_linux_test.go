// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package client

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/netip"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/transport"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

const (
	// natOpens bounds a handshake that has to lead to a session, past the repeats of a message IKE sends at 2 and 6 seconds
	natOpens = 20 * time.Second
	// natStaysShut is how long a dial no NAT lets through may try, past the first repeat
	natStaysShut = 5 * time.Second / 2
)

// kinds of NAT a home has, by whether its port is the same for every destination and whom it lets in there
var (
	natByPort    = netnstest.NAT{Mapping: netnstest.PortKept}
	natByAddress = netnstest.NAT{Mapping: netnstest.PortKept, Filtering: netnstest.FilterAddress}
	natOpen      = netnstest.NAT{Mapping: netnstest.PortKept, Filtering: netnstest.FilterNone}
	natMoved     = netnstest.NAT{Mapping: netnstest.PortMoved}
	natEach      = netnstest.NAT{Mapping: netnstest.PortEach}
	natFirewall  = netnstest.NAT{Mapping: netnstest.Untranslated}
	// natTaking takes a datagram ahead of its host's first one for itself
	natTaking = netnstest.NAT{Mapping: netnstest.PortKept, Takes: true}
	// natTakingByAddress is natByAddress that does
	natTakingByAddress = netnstest.NAT{Mapping: netnstest.PortKept, Filtering: netnstest.FilterAddress, Takes: true}
)

// natTrust admits everyone under one key in one family
type natTrust struct {
	key    ed25519.PublicKey
	family ike.Family
}

func (n natTrust) Keys(identity.Identity) ([]trustdoc.DeviceVerifier, ike.Family, error) {
	return []trustdoc.DeviceVerifier{testVerifier(n.key)}, n.family, nil
}

// natLab is an Internet whose nodes share one key and speak IKE over one family
type natLab struct {
	internet *netnstest.Internet
	key      ed25519.PrivateKey
	family   ike.Family
}

func startNATLab(t *testing.T, family ike.Family) *natLab {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &natLab{netnstest.StartInternet(t), key, family}
}

// natNode is a node of a natLab that answers every dial that reaches it
type natNode struct {
	lab *natLab
	id  identity.Identity
	hub *transport.Hub
	// at is its own address and port
	at netip.AddrPort
	// answered brings the session of each dial it answered, which runs
	answered chan *ike.Session
}

func (l *natLab) node(t *testing.T, name string, host *netnstest.Host) *natNode {
	t.Helper()
	n := &natNode{lab: l, id: identity.MustParse("example/" + name + ":0"), at: netip.AddrPortFrom(host.IPv4, labMeshPort), answered: make(chan *ike.Session, 4)}
	if l.family == ike.IPv6 {
		n.at = netip.AddrPortFrom(host.IPv6, labMeshPort)
	}
	if err := host.Do(func() (err error) {
		n.hub, err = transport.NewHub(labMeshPort, transport.Runtime{Prepare: testPrepare()})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.hub.Close() })
	responder, err := ike.NewResponder(ike.ResponderConfig{
		Hub:              n.hub,
		Local:            map[identity.Identity]ike.Family{n.id: l.family},
		LocalPrivateKeys: []trustdoc.DeviceSigner{testSigner(l.key)},
		Trust:            natTrust{l.key.Public().(ed25519.PublicKey), l.family},
	})
	if err != nil {
		t.Fatal(err)
	}
	n.hub.Listen()
	go func() {
		_ = responder.Serve(t.Context(), func(session *ike.Session, _ ike.Accepted) {
			go func() { _ = session.Run(t.Context()) }()
			n.answered <- session
		})
	}()
	return n
}

// dial is the session with peer over to, which runs, and an error where none formed within limit
func (n *natNode) dial(t *testing.T, peer *natNode, to netip.AddrPort, limit time.Duration) (*ike.Session, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), limit)
	defer cancel()
	session, err := ike.InitiateContext(ctx, ike.PeerConfig{
		Hub:              n.hub,
		Local:            n.id,
		LocalPrivateKeys: []trustdoc.DeviceSigner{testSigner(n.lab.key)},
		Remote:           peer.id,
		RemotePublicKeys: []trustdoc.DeviceVerifier{testVerifier(n.lab.key.Public().(ed25519.PublicKey))},
		RemoteAddr:       to.Addr().AsSlice(),
		RemotePort:       int(to.Port()),
	})
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { _ = session.Mux().Close() })
	go func() { _ = session.Run(t.Context()) }()
	return session, nil
}

// open sends one datagram to to, so that a NAT of this end maps the port toward it
func (n *natNode) open(t *testing.T, to netip.AddrPort) {
	t.Helper()
	mux, err := n.hub.NewMux(to.Addr().AsSlice(), int(to.Port()))
	if err != nil {
		t.Fatal(err)
	}
	defer mux.Close()
	if err := mux.SendIKE([]byte{0xff}); err != nil {
		t.Fatal(err)
	}
}

// observed asks the peer of session where this end's packets come from
func observed(t *testing.T, session *ike.Session) ike.SeenAddress {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), natOpens)
	defer cancel()
	ask := session.AskSeen(ctx)
	if !ask.Started() {
		t.Fatalf("the question did not start: %s", ask.NotAsked)
	}
	select {
	case <-ask.Answered:
	case <-ctx.Done():
		t.Fatal("no answer to where this end's packets come from")
	}
	_, seen := session.SeenState()
	return seen
}

// observedBy is where observer sees the packets of n come from
func (n *natNode) observedBy(t *testing.T, observer *natNode) ike.SeenAddress {
	t.Helper()
	session, err := n.dial(t, observer, observer.at, natOpens)
	if err != nil {
		t.Fatalf("%s has no session with %s: %v", n.id, observer.id, err)
	}
	return observed(t, session)
}

// what one peer tells a node is its outer address and port toward that peer and whether a NAT is between
// that port holds for others exactly where two peers tell the same one, and whom the NAT lets in no answer tells
func TestNATLabPeersTellANodeItsPort(t *testing.T) {
	for name, test := range map[string]struct {
		nats []netnstest.NAT
		nat  ike.NAT
		// each is whether two peers tell two ports
		each bool
	}{
		"filter by port":              {[]netnstest.NAT{natByPort}, ike.NATBehind, false},
		"filter by address":           {[]netnstest.NAT{natByAddress}, ike.NATBehind, false},
		"no filter":                   {[]netnstest.NAT{natOpen}, ike.NATBehind, false},
		"a moved port":                {[]netnstest.NAT{natMoved}, ike.NATBehind, false},
		"a port for each destination": {[]netnstest.NAT{natEach}, ike.NATBehind, true},
		"a home behind a carrier":     {[]netnstest.NAT{natByPort, natMoved}, ike.NATBehind, false},
		"a firewall":                  {[]netnstest.NAT{natFirewall}, ike.NATNone, false},
	} {
		t.Run(name, func(t *testing.T) {
			lab := startNATLab(t, ike.IPv4)
			host, outer := lab.internet.Site(t, labMeshPort, test.nats...)
			node := lab.node(t, "node", host)
			first := node.observedBy(t, lab.node(t, "first", lab.internet.Host(t)))
			second := node.observedBy(t, lab.node(t, "second", lab.internet.Host(t)))
			if first.Address.Addr() != outer.Addr() || !test.each && first.Address != outer {
				t.Errorf("the first peer sees %s, want %s", first.Address, outer)
			}
			if second.Address.Addr() != outer.Addr() || (second.Address != first.Address) != test.each {
				t.Errorf("two peers see %s and %s, want two ports %v", first.Address, second.Address, test.each)
			}
			for _, seen := range []ike.SeenAddress{first, second} {
				if seen.Local != node.at || (seen.Address == seen.Local) != (test.nat == ike.NATNone) {
					t.Errorf("the answer that sees %s arrived at %s, want %s and a NAT between %v", seen.Address, seen.Local, node.at, test.nat == ike.NATBehind)
				}
			}
		})
	}
}

// two nodes that a third one told their ports form a session once the answering end sent the first datagram, wherever each has one port for every destination
// where the dialing end has none, or its router took the answering end's datagram for itself, the dial comes from a port nobody told, which a filter by port keeps out
// where the answering end has none, no dial finds its port
func TestNATLabObservedPortsOpenASession(t *testing.T) {
	type side []netnstest.NAT
	for name, test := range map[string]struct {
		dialing, answering side
		family             ike.Family
		// unopened has the answering end send nothing ahead of the dial
		unopened bool
		// forms is whether a session forms, and told whether its dial comes from the port the dialing end was told
		forms, told bool
	}{
		"filters by port":                                       {side{natByPort}, side{natByPort}, ike.IPv4, false, true, true},
		"filters by port and nothing sent ahead":                {side{natByPort}, side{natByPort}, ike.IPv4, true, false, false},
		"moved ports":                                           {side{natMoved}, side{natMoved}, ike.IPv4, false, true, true},
		"no filter and nothing sent ahead":                      {side{natByPort}, side{natOpen}, ike.IPv4, true, true, true},
		"firewalls":                                             {side{natFirewall}, side{natFirewall}, ike.IPv4, false, true, true},
		"firewalls over IPv6":                                   {side{natByPort}, side{natByPort}, ike.IPv6, false, true, true},
		"firewalls over IPv6 and nothing sent ahead":            {side{natByPort}, side{natByPort}, ike.IPv6, true, false, false},
		"a home behind a carrier dials":                         {side{natByPort, natMoved}, side{natByPort}, ike.IPv4, false, true, true},
		"a home behind a carrier answers":                       {side{natByPort}, side{natByPort, natMoved}, ike.IPv4, false, true, true},
		"a port for each destination dials a filter by port":    {side{natEach}, side{natByPort}, ike.IPv4, false, false, false},
		"a port for each destination dials a filter by address": {side{natEach}, side{natByAddress}, ike.IPv4, false, true, false},
		"a port for each destination dials no filter":           {side{natEach}, side{natOpen}, ike.IPv4, false, true, false},
		"a port for each destination answers":                   {side{natByPort}, side{natEach}, ike.IPv4, false, false, false},
		"a port for each destination at both ends":              {side{natEach}, side{natEach}, ike.IPv4, false, false, false},
		"the dialing router takes what comes early":             {side{natTaking}, side{natByPort}, ike.IPv4, false, false, false},
		"the dialing router takes it, filter by address":        {side{natTaking}, side{natByAddress}, ike.IPv4, false, true, false},
		"the answering router takes what comes early":           {side{natByPort}, side{natTaking}, ike.IPv4, false, true, true},
		"both routers take what comes early":                    {side{natTaking}, side{natTakingByAddress}, ike.IPv4, false, true, false},
	} {
		t.Run(name, func(t *testing.T) {
			lab := startNATLab(t, test.family)
			observer := lab.node(t, "observer", lab.internet.Host(t))
			dialingHost, _ := lab.internet.Site(t, labMeshPort, test.dialing...)
			answeringHost, _ := lab.internet.Site(t, labMeshPort, test.answering...)
			dialing, answering := lab.node(t, "dialing", dialingHost), lab.node(t, "answering", answeringHost)
			from, to := dialing.observedBy(t, observer).Address, answering.observedBy(t, observer).Address
			if !test.unopened {
				answering.open(t, from)
			}
			limit := natOpens
			if !test.forms {
				limit = natStaysShut
			}
			session, err := dialing.dial(t, answering, to, limit)
			if (err == nil) != test.forms {
				t.Fatalf("a dial from %s to %s ended with %v, want a session %v", from, to, err, test.forms)
			}
			if err != nil {
				return
			}
			// each end asks the other over it, so requests and answers pass both ways
			seen, answered := observed(t, session), <-answering.answered
			if (seen.Address == from) != test.told {
				t.Errorf("the dial came from %s and the observer saw %s, want the same %v", seen.Address, from, test.told)
			}
			if back := observed(t, answered); back.Address != to {
				t.Errorf("the answering end is seen at %s, want %s", back.Address, to)
			}
		})
	}
}
