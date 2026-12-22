// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"ranet3.com/pkgs/ranet3/esp"
	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/internal/handoff"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/internal/packet"
	"ranet3.com/pkgs/ranet3/transport"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// direct makes sessions over a link between this node and one its own traffic reaches through others
// two such nodes tell each other their addresses there in an exchange, an IKE SA between their overlay addresses
// an attempt is that exchange with the handshake on the link it leads to
type direct struct {
	client  *Client
	speaker directSpeaker
	// demands brings each destination that traffic of this host wants, again and again for as long as it does, and nil brings none
	demands <-chan netip.Addr
	// wake has asking look at the table again
	wake chan struct{}
	// ipv4 and ipv6 carry the exchanges of each family in the mesh
	ipv4, ipv6 *transport.OverlayHub
	// transmit is send, which a test replaces
	transmit func(to netip.Addr, raw []byte) error
	// interfaceOf is net.InterfaceByName, which a test replaces
	interfaceOf func(string) (*net.Interface, error)
	// holds reports whether something still holds back the registration of a session with node, and nil holds back none
	// it runs under the set's mu
	holds func(node identity.Identity) bool
	// takePayload reports whether peer sent a packet that was neither Babel's nor an exchange's since the last call, and nil reports none
	takePayload func(peer *netstack.Peer) bool
	// budget keeps what other nodes can draw from this one here apart from what configured dials need
	budget *ike.Budget
	// began is the origin of every time table and limit are given
	began time.Time
	// working is each exchange, attempt and session under way
	working sync.WaitGroup

	// the set's mu guards the rest
	table    *handoff.Table
	limit    handoff.Limit
	attempts map[*handoff.Attempt]*directAttempt
	// peers has the session of each peer from its adoption to its end, whatever path the set holds it at by then
	peers map[*netstack.Peer]*directSession
}

// stopReason is why an attempt ended ahead of its own outcome, and none of them is a failure
type stopReason int

const (
	notStopped stopReason = iota
	// byForbidden has the trust document or the lists of cap.crypto no longer let the two ends prove themselves
	byForbidden
	// byLostAddress has this host lose the address of its end
	byLostAddress
	// byConfigured has a configured session with the node
	byConfigured
	// byCrossing has the attempt of the other end go on in its place
	byCrossing
	// byLeaving has this node leave the mesh
	byLeaving
	// byNoRoute has no ordinary route to the other end
	byNoRoute
)

// directAttempt is an attempt, or an exchange that draws a refusal, until that exchange is closed
// at the end that answers it begins with the exchange's first message, and until its peer proved itself it is no attempt of the table and has the peer's name from its address alone
type directAttempt struct {
	*handoff.Attempt
	// end has the attempt give up and its exchange close
	end context.CancelFunc
	// why is the first thing that stopped it, and stays though the cause goes
	why stopReason
	// exchange is nil until the other end proved itself in it, and own and other are the overlay addresses of its ends, invalid until they are picked
	exchange   *ike.Session
	own, other netip.Addr
	// left is whether a send of the exchange's question succeeded, and stranded whether none did and the last one found no route
	left, stranded bool
	// held is the session it led to
	held *handoff.Session
	// settled closes once the handshake on the link led to a session that the set took or refused, or to none
	// at the end that answers it is nil until that handshake may come
	settled chan struct{}
}

func newDirect(c *Client, speaker directSpeaker, demands <-chan netip.Addr) *direct {
	d := &direct{client: c, speaker: speaker, demands: demands, wake: make(chan struct{}, 1), interfaceOf: net.InterfaceByName, budget: ike.NewBudget(), began: time.Now(), attempts: make(map[*handoff.Attempt]*directAttempt), peers: make(map[*netstack.Peer]*directSession)}
	d.table, d.transmit = handoff.NewTable(d.self()), d.send
	overlay := transport.Overlay{Own: d.owns, Send: d.pass}
	d.ipv4, d.ipv6 = transport.NewOverlayHub(overlay), transport.NewOverlayHub(overlay)
	return d
}

func (d *direct) close() error { return errors.Join(d.ipv4.Close(), d.ipv6.Close()) }

// owns reports whether address is one an exchange can reach this node at
func (d *direct) owns(address netip.Addr) bool {
	owner, ok := ownerOf(d.client.index(), address)
	return ok && owner == d.self()
}

// deliver takes a packet of an exchange from those a session brought, and reports whether inner was one
func (d *direct) deliver(inner []byte) bool {
	if d == nil {
		return false
	}
	if inner[0]>>4 == 4 {
		return d.ipv4.Deliver(inner)
	}
	return d.ipv6.Deliver(inner)
}

// errNoRoute is why a packet of an exchange never left
var errNoRoute = errors.New("no route")

// pass has transmit take a packet of an exchange, and keeps for its attempt whether the question left
// past the proof the question is the first request of an exchange this node opened, unless the lists of cap.crypto end it first, and nothing asks whether it left once that one is over
func (d *direct) pass(to netip.Addr, raw []byte) error {
	// read ahead of transmit, which can write over raw
	from, _, _ := packet.Addrs(raw)
	offset := 40
	if to.Is4() {
		offset = 20
	}
	// the IKE header, behind those of IP and UDP and the marker
	header := raw[offset+8+ike.NonESPMarkerLen:]
	spi, flags := binary.BigEndian.Uint64(header), header[19]
	err := d.transmit(to, raw)
	if flags&(ike.FlagInitiator|ike.FlagResponse) == ike.FlagInitiator {
		set := d.client.sessions
		set.mu.Lock()
		defer set.mu.Unlock()
		for _, a := range d.attempts {
			// an older exchange between the two can still repeat its proof, under an SPI of its own
			if a.exchange != nil && a.own == from && a.other == to && a.exchange.InitiatorSPI() == spi {
				a.left = a.left || err == nil
				a.stranded = !a.left && errors.Is(err, errNoRoute)
			}
		}
	}
	return err
}

// carrier is the session the ordinary route to an address leads over, since a direct one the route may prefer can be dead
// the speaker keeps the routes of a session a moment longer than the set does
func (d *direct) carrier(to netip.Addr) (*liveSession, error) {
	route, ok := d.speaker.HostRouteExcludingHandoff(to)
	if !ok {
		return nil, fmt.Errorf("%w to %s but over a direct session", errNoRoute, to)
	}
	set := d.client.sessions
	set.mu.Lock()
	defer set.mu.Unlock()
	via := set.live[route.Via]
	if via == nil {
		return nil, fmt.Errorf("%w: the session %s that leads to %s ended", errNoRoute, route.Via, to)
	}
	return via, nil
}

// send has the carrier of to take a packet of an exchange
func (d *direct) send(to netip.Addr, raw []byte) error {
	via, err := d.carrier(to)
	if err != nil {
		return err
	}
	peer, next := via.pmtu.peer, byte(esp.NextHeaderIPv6)
	if to.Is4() {
		next = esp.NextHeaderIPv4
	}
	if mtu := peer.MTU(); len(raw) > mtu {
		return fmt.Errorf("the session %s carries %d octets, and the exchange with %s needs %d", peer.ID, mtu, to, len(raw))
	}
	place, err := peer.ReserveRawOrDrop(raw, next)
	// a packet a full queue has no room for is lost as one on the way is, and IKE sends it again
	if errors.Is(err, netstack.ErrSendQueueFull) {
		return nil
	}
	if err != nil {
		return err
	}
	return place.Send()
}

func (d *direct) now() time.Duration { return time.Since(d.began) }

// run answers other nodes and asks the ones demands lead to until ctx ends, which stops each attempt, and returns once each exchange, attempt and session of this node is over
func (d *direct) run(ctx context.Context) error {
	var responders []*ike.Responder
	for family, hub := range map[ike.Family]*transport.OverlayHub{ike.IPv4: d.ipv4, ike.IPv6: d.ipv6} {
		cfg := d.answering(hub.Hub, family)
		cfg.HandshakeTimeout, cfg.LinkExchange, cfg.Answers = exchangeHandshake, true, d.answers
		cfg.KeyExchange = func(from, to netip.Addr, end context.CancelFunc) *ike.HalfOpen {
			return d.exchanges(ctx, from, to, end)
		}
		responder, err := ike.NewResponder(cfg)
		if err != nil {
			return err
		}
		responders = append(responders, responder)
	}
	for _, responder := range responders {
		d.working.Go(func() {
			// each handshake has its own say in who takes its session
			_ = responder.Serve(ctx, nil)
		})
	}
	d.asking(ctx)
	set := d.client.sessions
	set.mu.Lock()
	d.shut()
	set.mu.Unlock()
	d.working.Wait()
	// a hub that still listened would keep what comes from now on for the next run
	d.ipv4.StopListening()
	d.ipv6.StopListening()
	return ctx.Err()
}

// authority is the Authority of each handshake of a, which keeps the trust document and a still while it signs
// it gives keys toward the node the two overlay addresses lead to alone, and none once a stopped
func (d *direct) authority(a *directAttempt) ike.Authority {
	return func(peer identity.Identity, use func(local []trustdoc.DeviceSigner, remote []trustdoc.DeviceVerifier) error) error {
		set := d.client.sessions
		set.mu.Lock()
		defer set.mu.Unlock()
		if a.why != notStopped {
			return errAttemptOver
		}
		if peer.Node() != a.Node {
			return fmt.Errorf("the attempt is with %s and not with %s", a.Node, peer.Node())
		}
		x := d.client.index()
		// the two were picked under a document that may have gone before a had them
		if err := d.places(x, a.Node, a.own, a.other); err != nil {
			d.stop(a, byForbidden)
			return err
		}
		return use(d.keys(x, a.Node))
	}
}

// contact is the set's, for a handshake that may end with no adoption and no later one to clear its entry
func (d *direct) contact(sess *ike.Session, peer identity.Identity) bool {
	set := d.client.sessions
	alone := set.contact(sess, peer)
	// after the entry is in and outside the lock, since a mux that closed already runs this at once
	sess.Mux().OnClose(func() {
		set.mu.Lock()
		defer set.mu.Unlock()
		delete(set.handshakes, sess)
	})
	return alone
}

// event is ikeEvent at directPath
func (d *direct) event(local, remote identity.Identity, kind string, attrs ...slog.Attr) {
	d.client.ikeEvent(local.Node(), remote.Node(), kind, attrs...)
}

// stop ends a for why, unless something ended it before
// no session of a is adopted after it, whatever becomes of the reason
// the set's mu is held
func (d *direct) stop(a *directAttempt, why stopReason) {
	if a.why != notStopped {
		return
	}
	a.why = why
	// a refusal holds no place, and one that crossed left it to the other attempt
	if a.Answer == handoff.Addresses && why != byCrossing {
		d.table.Cancel(a.Node)
	}
	a.end()
}

// stands says why sess proves node no longer by x, whose exchange with this one is between own and other, and is nil while it does
// the set's mu is held
func (d *direct) stands(x *trustdoc.Index, sess *ike.Session, node identity.Identity, own, other netip.Addr) error {
	local, remote := d.keys(x, node)
	signed, _ := sess.Auth()
	switch err := d.places(x, node, own, other); {
	case err != nil:
		return err
	case !slices.ContainsFunc(remote, sess.PeerKey().Equal):
		return fmt.Errorf("the trust document gives %s no key of its own that proved it", node)
	case !slices.ContainsFunc(local, func(key trustdoc.DeviceSigner) bool { return key.Algorithm == signed }):
		return errors.New("the trust document gives this node no key of its own that proved it")
	}
	return nil
}

// places says why an exchange between own and other is none of this node with node by x, and is nil where it is one
func (d *direct) places(x *trustdoc.Index, node identity.Identity, own, other netip.Addr) error {
	if owner, ok := ownerOf(x, other); !ok || owner != node {
		return fmt.Errorf("the trust document does not give %s to %s", other, node)
	}
	if owner, ok := ownerOf(x, own); !ok || owner != d.self() {
		return fmt.Errorf("the trust document does not give %s to this node", own)
	}
	return nil
}

// await runs the exchange of a until the other end, its lifetime or attempt ends it
func (d *direct) await(ctx, attempt context.Context, a *directAttempt) {
	if a.Answer != handoff.Addresses {
		defer time.AfterFunc(questionWait, a.end).Stop()
	}
	over := make(chan struct{})
	d.working.Go(func() {
		defer close(over)
		_ = a.exchange.Run(context.WithoutCancel(ctx))
	})
	select {
	case <-over:
	case <-attempt.Done():
		d.leave(ctx, a.exchange)
		<-over
	}
	a.end()
	if a.settled != nil {
		<-a.settled
	}
	d.release(a)
}

// leave closes an exchange with a Delete, or without one once ctx is over or the set shut, since a node off the mesh has no session left to carry it
func (d *direct) leave(ctx context.Context, exchange *ike.Session) {
	set := d.client.sessions
	set.mu.Lock()
	off := set.shut
	set.mu.Unlock()
	if !off && ctx.Err() == nil {
		set.close(exchange)
	}
	discard(exchange)
}

func discard(sess *ike.Session) {
	_ = sess.Mux().Close()
	sess.Mux().ReleaseESP()
}

// release closes the exchange of a and then gives back what a held
// it counts a failure where a led to nothing and nothing stopped it
func (d *direct) release(a *directAttempt) {
	if a.exchange != nil {
		discard(a.exchange)
	}
	set := d.client.sessions
	set.mu.Lock()
	defer set.mu.Unlock()
	if a.why == notStopped {
		d.table.Fail(a.Attempt, d.now())
	}
	d.table.Release(a.Attempt)
	delete(d.attempts, a.Attempt)
	d.look()
}

// look has asking look at the table again
func (d *direct) look() {
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

// pair is chosen as the hub keeps to it, with the port the other end has there
// a stops where the interface went since it was chosen
// the set's mu is held
func (d *direct) pair(a *directAttempt, chosen handoff.Pair, port uint16) (transport.Pair, error) {
	iface, ok := linkInterface(d.interfaceOf, chosen.Link)
	if !ok {
		d.stop(a, byLostAddress)
		return transport.Pair{}, fmt.Errorf("the link %s went", chosen.Link)
	}
	return transport.Pair{Local: chosen.Local, Interface: iface.Index, Remote: netip.AddrPortFrom(chosen.Remote, port)}, nil
}

// shut stops each attempt as this node goes
// the set's mu is held
func (d *direct) shut() {
	if d == nil {
		return
	}
	for _, a := range d.attempts {
		d.stop(a, byLeaving)
	}
}

func (d *direct) self() identity.Identity { return d.client.config().Node }

// host is the network of this host as an attempt reads it
func (d *direct) host() handoff.Host {
	view, network := d.client.serving.Load(), d.client.networkState()
	host := handoff.Host{
		Held:    slices.Concat(network.IPv4.Addresses, network.IPv6.Addresses, assignedAddresses(view.cfg)),
		Overlay: slices.Clone(view.index.Overlay()),
	}
	for _, prefix := range view.cfg.Overlay {
		host.Overlay = append(host.Overlay, prefix.Prefix)
	}
	links := func(spelling string, family kernel.NetworkFamily) handoff.Family {
		if !signsPort(view.index, view.cfg.Node, spelling, view.cfg.Link.Port) {
			return handoff.Family{}
		}
		out := handoff.Family{Default: family.Default.Interface}
		for _, link := range family.Links {
			if _, ok := linkInterface(d.interfaceOf, link.Name); ok {
				out.Links = append(out.Links, handoff.Link{Name: link.Name, Prefixes: link.Prefixes})
			}
		}
		return out
	}
	host.IPv4, host.IPv6 = links("ip4", network.IPv4), links("ip6", network.IPv6)
	return host
}

// signsPort reports whether x has an endpoint of node with port in the family spelling names
func signsPort(x *trustdoc.Index, node identity.Identity, spelling string, port uint16) bool {
	return slices.ContainsFunc(x.Targets(node.Node()), func(target trustdoc.Target) bool {
		return target.Family == spelling && target.Port == uint32(port)
	})
}

// signsAddress is signsPort for the family and the port of address
func signsAddress(x *trustdoc.Index, node identity.Identity, address netip.AddrPort) bool {
	spelling := "ip6"
	if address.Addr().Is4() {
		spelling = "ip4"
	}
	return signsPort(x, node, spelling, address.Port())
}

// ownKeys is the keys of node's record that no other record holds
// whoever holds another one can sign as each of its nodes, so it proves none of them
func ownKeys(x *trustdoc.Index, node identity.Identity) []trustdoc.DeviceVerifier {
	keys, err := x.Keys(node)
	if err != nil {
		return nil
	}
	return slices.DeleteFunc(keys, func(key trustdoc.DeviceVerifier) bool {
		alone, err := x.Exclusive(node, key.Algorithm)
		return err != nil || !alone
	})
}

// keys is the keys that count between this node and node under x
func (d *direct) keys(x *trustdoc.Index, node identity.Identity) (local []trustdoc.DeviceSigner, remote []trustdoc.DeviceVerifier) {
	own := ownKeys(x, d.self())
	for _, key := range d.client.privateKeys {
		if slices.ContainsFunc(own, key.Public().Equal) {
			local = append(local, key)
		}
	}
	return local, ownKeys(x, node)
}

// proves reports whether this node and node have such keys of one algorithm cap.crypto.ike.sig lists here
func (d *direct) proves(x *trustdoc.Index, node identity.Identity) bool {
	local, remote := d.keys(x, node)
	return slices.ContainsFunc(d.client.suites().Sig(), func(algorithm trustdoc.DeviceAlgorithm) bool {
		return slices.ContainsFunc(local, func(key trustdoc.DeviceSigner) bool { return key.Algorithm == algorithm }) &&
			slices.ContainsFunc(remote, func(key trustdoc.DeviceVerifier) bool { return key.Algorithm == algorithm })
	})
}

// addressesOf is the single addresses x gives node alone, in the order of its record
func addressesOf(x *trustdoc.Index, node identity.Identity) (single []netip.Addr) {
	for _, prefix := range x.Addresses(node) {
		if owner, ok := x.Owner(prefix.Addr()); prefix.IsSingleIP() && ok && owner == node.Node() {
			single = append(single, prefix.Addr())
		}
	}
	return single
}

// ownerOf is the node x gives address to as a single one
// it names no owner for an address in a signed range, to which a direct session brings no route
func ownerOf(x *trustdoc.Index, address netip.Addr) (identity.Identity, bool) {
	owner, ok := x.Owner(address)
	return owner, ok && slices.Contains(addressesOf(x, owner), address)
}

// endpointOf is the identity node takes on the link and in the exchange before it, the first endpoint of its record, whatever its family
func endpointOf(x *trustdoc.Index, node identity.Identity) (identity.Identity, bool) {
	targets := x.Targets(node.Node())
	if len(targets) == 0 {
		return identity.Identity{}, false
	}
	return targets[0].ID, true
}
