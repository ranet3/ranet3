// SPDX-FileCopyrightText: 2026 Nick Cao
// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: MIT AND FSL-1.1-ALv2

package client

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/esp"
	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/handoff"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/srv6"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// serveSession runs one established IKE SA until it ends, whichever end opened it
// child is the Child SA its handshake established, which the tunnel installs first
// dialed says this node did
// key is the key that verified remote's AUTH
// the resolution against a competing session happens here
// the babel registration goes in under the same decision
// it returns errSessionEstablished when another session already holds the path
// and that is not a failure
// any other end it returns as a *servedEnd
func (c *Client) serveSession(ctx context.Context, sess *ike.Session, child ike.ChildSA, local, remote identity.Identity, key trustdoc.DeviceVerifier, dialed bool) error {
	path := identity.Path(remote, local)
	return c.serve(ctx, sess, child, served{
		path: path, dialed: dialed,
		adopt: func(pmtu *pathDriver, dropped, receiveDone <-chan struct{}, attach func() func()) (func(), bool) {
			return c.sessions.adopt(path, sess, local, remote, key, dialed, pmtu, dropped, receiveDone, attach)
		},
		register: func(peer *netstack.Peer) func() { return c.speaker.AddPeer(peer, remote).Close },
	})
}

// served has the path and role of a session serve runs, and how the set and the speaker take it
type served struct {
	path   string
	dialed bool
	// adopt offers the session to the set, which runs attach under its lock where it takes it
	// dropped closes once whoever serves the session is canceled, as liveSession has it
	adopt func(pmtu *pathDriver, dropped, receiveDone <-chan struct{}, attach func() func()) (release func(), adopted bool)
	// register makes the session's peer a neighbor of the speaker under that lock and returns what ends that
	register func(*netstack.Peer) func()
}

// serve is serveSession for a session the set and the speaker take as its caller says
func (c *Client) serve(ctx context.Context, sess *ike.Session, child ike.ChildSA, as served) error {
	// a session's ESP keys live in its tunnel alone, which reads only from this mux
	// so once the mux closed no key under its SPIs is reachable, and the hub may give each to another session
	defer func() {
		_ = sess.Mux().Close()
		sess.Mux().ReleaseESP()
	}()
	sessionName := as.path
	sess.Mux().SetPeer(sessionName)
	// read before adopt publishes the session
	// after that a rekey may replace the Child SA
	suite := sess.Suite()
	slog.Info(fmt.Sprintf("peer %s: connected (SPI %08x/%08x)", sessionName, child.LocalSPI, child.RemoteSPI))
	established := []slog.Attr{slog.String("role", ikeRole(as.dialed)),
		slog.String("spi_in", fmt.Sprintf("%08x", child.LocalSPI)), slog.String("spi_out", fmt.Sprintf("%08x", child.RemoteSPI)),
		slog.String("ike", suite.IKE()), slog.String("esp", suite.ESP())}

	tunnel, err := sessionTunnel(sess, child, c.config().Crypto().ReplayWindow(), func(err error) {
		if !sess.Mux().IsClosed() {
			slog.Warn(fmt.Sprintf("peer %s: proactive Child SA rekey: %v", sessionName, err))
		}
	})
	if err != nil {
		c.sessions.close(sess)
		return &servedEnd{err: err}
	}
	pmtu := newPathDriver(sess.Mux(), c.speaker.Probe, c.events, &c.probes, cmp.Or(c.probeTimeout, defaultProbeTimeout), cmp.Or(c.confirmEvery, confirmInterval))
	peer := netstack.NewPeer(sessionName, tunnel.reserve, pmtu.transmit, c.events.Emit)
	pmtu.peer = peer
	// the mux closes before Peer.Close
	// Peer.Close waits its grace alone for a sender that may be inside SendESPBatch on it
	defer func() {
		_ = sess.Mux().Close()
		peer.Close()
	}()
	route := pmtu.open()
	receiveDone := make(chan struct{})
	// without a Delete the peer sends into a dead SPI until its own liveness check gives up
	// Run serves under the node's context, so the end of ctx reaches the session only through tellDropped, whose Delete goes before the mux closes
	// and the session ends only once that close has
	told := make(chan struct{})
	// dropped is whether tellDropped ended the session, set before told closes
	var dropped bool
	var stopTell func() bool
	release, adopted := as.adopt(pmtu, ctx.Done(), receiveDone, func() func() {
		// under the set's lock
		// so a reload's sweep of the set either finds this session or stored the link.mtu and the steering table read here
		pmtu.start(c.config().Link.SessionMTU(), c.sessions.steering, route)
		// the end of ctx finds the session held, and closes it beside the one it replaces, whose close adopt waits for
		stopTell = context.AfterFunc(ctx, func() {
			defer close(told)
			dropped = c.tellDropped(ctx, sessionName, sess)
		})
		return as.register(peer)
	})
	if !adopted {
		release()
		return errSessionEstablished
	}
	c.endpointsChanged()
	defer func() {
		// out of the set first, so the pass this wakes reads the live sends without it
		release()
		c.endpointsChanged()
	}()
	// recorded once the session holds its path
	// so one that lost the path is recorded only as resolved
	c.events.Emit("ike.session.established", sessionName, established...)

	emit := c.inboundEmit(sessionName, sess.NoteTraffic, tunnel, peer)
	results := make(chan sessionResult, 2)
	go func() { results <- sessionResult{ikeControl, sess.Run(c.ctx)} }()
	go func() {
		defer close(receiveDone)
		results <- sessionResult{"ESP receive", receiveESP(sess.Mux(), c.workers, tunnel.decryptBatch, emit)}
	}()
	first := pmtu.serve(results)
	_ = sess.Mux().Close()
	first = endOf(first, <-results)
	ended := fmt.Errorf("%s session ended: %w", first.component, first.err)
	// one that a reload's sweep or its peer ended before ctx did keeps that end
	if !stopTell() {
		<-told
		if dropped || c.ctx.Err() != nil {
			ended = ctx.Err()
		}
	}
	// with what its established event carried
	// so a reader pairs the two across a replacement
	c.events.Emit("ike.session.ended", sessionName, append(established, slog.String("err", ended.Error()))...)
	return &servedEnd{err: ended, held: true}
}

// servedEnd is how a session serveSession ran ended, held saying it had held its path
// the end of one that held it is the session's ordinary end, and one that ended before is a failure
type servedEnd struct {
	err  error
	held bool
}

func (e *servedEnd) Error() string { return e.err.Error() }
func (e *servedEnd) Unwrap() error { return e.err }

// inboundEmit is the emit of the session at path, which receiveESP calls on one goroutine with each batch of results in receive order
// beside the outer ECN field of each, nil when every one arrived Not-ECT, and the hold on the storage they lie in, the delivery of the batches their datagrams were received in
// noteTraffic proves the peer alive to the session at the first packet of a batch that passes Frame and once more after the loop where another passed, only where tunnel's replay window, fixed when its SA was set up, is on
// RFC 7296 section 2.4: "Receipt of a fresh cryptographically protected message on an IKE SA or any of its Child SAs ensures liveness of the IKE SA and all of its Child SAs."
// a packet is fresh only where the window refuses a copy of it, so with cap.crypto.replay at 0 no ESP proves the peer, and only IKE, whose Message IDs refuse a copy, does
// a copy the window refuses fails its Frame and is dropped before it proves anything
func (c *Client) inboundEmit(path string, noteTraffic func(), tunnel *tunnel, peer *netstack.Peer) func([]inboundDecrypted, []inboundECN, netstack.Hold) {
	if tunnel.replayWindow == 0 {
		noteTraffic = func() {}
	}
	direct := c.sessions.direct
	over := direct.receives(peer)
	var frames [][]byte
	var ecn sessionECN
	return func(results []inboundDecrypted, outer []inboundECN, hold netstack.Hold) {
		esp.CommitBatch(results)
		frames = frames[:0]
		mtu := peer.MTU()
		drops := inboundDrops{hold: hold}
		passed := 0
		for i, result := range results {
			// each datagram's view is this session's alone, so each packet the loop keeps goes on as a slice of the datagram it was decrypted in, under hold, and the loop copies nothing itself
			frame, nextHeader, err := result.Frame(netstack.TUNHeadroom)
			if err != nil {
				drops.note(i, &result, err)
				continue
			}
			// before the payload work, where speaker.Receive can wait for the speaker's lock, so a liveness deadline that falls in the wait finds this proof
			if passed++; passed == 1 {
				noteTraffic()
			}
			inner, deliver, err := validateESPTunnelPayload(frame[netstack.TUNHeadroom:], nextHeader)
			if err != nil {
				drops.note(i, &result, err)
				continue
			}
			if deliver && outer != nil && !ecn.decapsulate(inner, outer[i]) {
				drops.note(i, &result, errECNDropped)
				continue
			}
			if deliver && !c.speaker.Receive(peer, inner) && !direct.deliver(inner) {
				if over != nil && !over.carries.Load() {
					drops.note(i, &result, errUnregistered)
					continue
				}
				// a SYN from the peer has its MSS lowered to what this session carries back to it
				c.Mesh.ClampMSS(inner, mtu)
				end := netstack.TUNHeadroom + len(inner)
				frames = append(frames, frame[:end:end])
			}
		}
		// once more where another passed, so the newest proof is no earlier than the last packet that passed
		// Run reads the newest proof alone, so during the loop the first stands for the ones behind it, and from here this one stands for them all
		if passed > 1 {
			noteTraffic()
		}
		if drops.count > 0 {
			c.noteInboundDropped(path, &drops)
		}
		c.countInbound(len(results) - drops.count)
		c.settleECN(&ecn, path)
		if over != nil && len(frames) > 0 {
			over.received.Store(true)
		}
		c.Mesh.DeliverInboundBatch(frames, mtu, peer, hold)
		clear(frames)
	}
}

// endOf picks which of its two halves' ends a session reports, first being the half that ended first
// ESP receive ends only as the mux closes, so the IKE control half's end says why the session ended, the IKE SA's replacement for a new handshake among them, whichever half saw the close first
func endOf(first, second sessionResult) sessionResult {
	if second.component == ikeControl {
		return second
	}
	return first
}

const ikeControl = "IKE control"

// sessionResult is how one of a session's two halves ended, IKE's control loop or ESP's receive
type sessionResult struct {
	component string
	err       error
}

// tellDropped tells the peer a session whose dialer was dropped while the node runs is gone
// only a session the set still holds is told, so one the sweep or a replacement closed is told once
// it reports whether that ended the session, which had not ended by itself
func (c *Client) tellDropped(ctx context.Context, path string, sess *ike.Session) bool {
	return dialerWasDropped(ctx, c.ctx) && c.sessions.closeHeld(path, sess)
}

// sessionSet keeps at most one live SA per peer. In a full mesh every node
// dials every other one, so both ends opening an SA at once is ordinary rather
// than exceptional, and both directions land on the same path name.
//
// Newest wins is not enough to settle it. Both ends have to choose the same
// survivor, or each keeps the SA the other just closed and neither carries
// traffic until dead peer detection notices, and the end whose SA loses has to
// know not to dial straight back in, or the two take turns evicting each other
// for as long as the process runs. strongSwan's unique=replace resolves the
// far end by sending a Delete, which this does too, but it also needs a rule
// that does not depend on arrival order.
//
// preferred is that rule. Both nodes compare the same two names with
// identity.Compare and so agree on which of them should be the initiator. The
// SA opened in that direction is the one both keep, whichever order the two
// handshakes finish in. The newer session wins when the incumbent has ended,
// when the two are equally preferred, which is a genuine reconnect rather
// than a collision, or when its IKE_AUTH carried the peer's INITIAL_CONTACT
// and the session it meets was adopted before it started, which the peer no longer holds.
type sessionSet struct {
	mu   sync.Mutex
	live map[string]*liveSession
	// closing holds each session that left live with its path, until its close has returned and serveSession has ended it
	// its receive goes on until its mux closes, so a reload's sweep judges it as it does a live one, and closeAll waits for its close
	closing map[*liveSession]string
	// shut refuses any further session once the node is going. A handshake
	// still in flight completes after closeAll has swept, and without this it
	// would install a session nobody is left to tell the peer about.
	shut bool
	// hurried has closeAll end each session as close does, for a stop that already waited for a verb, for a down that got the
	// node once the stop had begun and for a confirmed reload that conclude resumes in a stop
	hurried bool
	// hurrying closes with hurried, which ends a leave under way at its grace, for a down the stop finds closing its sessions
	hurrying chan struct{}

	// close is closeSession, active is (*ike.Session).Active and rekey is
	// (*ike.Session).RekeyChild in production. A test drives the
	// resolution rule and the rekey verb without standing up two real SAs by
	// replacing them.
	// rekey is the form that fails where the session starts no exchange, so the verb can say so
	close func(*ike.Session)
	// leave is leaveSession under hurrying in production, which closeAll alone calls and not once hurried, replaced the same way
	leave  func(*ike.Session)
	active func(*ike.Session) bool
	rekey  func(*ike.Session) error
	// rekeyWait is how long the rekey verb waits for the rekeys it asked for, control.RekeyWait unless a test shortens it
	rekeyWait time.Duration
	// probe is (*ike.Session).Probe in production, replaced the same way
	probe func(*ike.Session)
	// endpoint is the address a session's mux sends to in production, replaced the same way
	endpoint func(*ike.Session) string
	// ended is whether a handshake's mux has closed and drop is (*ike.Session).EndAtInitialContact in production, replaced the same way
	ended func(*ike.Session) bool
	drop  func(*ike.Session)
	// cut closes a session's mux in production, which ends a close under way without the rest of its grace, replaced the same way
	cut func(*ike.Session)
	// contact is initialContact in production, the decision both ike configs ask, replaced the same way
	contact func(*ike.Session, identity.Identity) bool

	// direct makes the sessions over a link with nodes this one reaches through others, and nil makes none
	// it is set before the first session
	direct *direct

	// handshakes holds the peer's node of each handshake past its IKE_AUTH decision that adopt has not taken, under mu
	handshakes map[*ike.Session]identity.Identity

	// events records each resolution between two sessions for one path, and each session refuses turns away
	events *events.Bus

	// trust is the trust in force, which adopt and revoke ask under mu, so a session adopted after a reload's sweep answers to the document that reload stored
	trust ike.Trust
	// steering is the steering table a session checks its budget against, which a session takes at its start and relink hands every live one, under mu
	// so whether the mesh swaps its table before or after the sweep, every session ends on the table the sweep handed
	steering *srv6.SteerTable
}

type liveSession struct {
	session   *ike.Session
	preferred bool
	// dialed is whether this node sent the session's IKE_SA_INIT
	dialed bool
	// the endpoints the two ends authenticated as, and revoke asks the trust about peer's node
	peer, local identity.Identity
	// key verified peer's AUTH, and the session stays only while the trust gives peer's node that key
	key trustdoc.DeviceVerifier
	// pmtu is the search of the session's path MTU, which sets the MTU of its peer in the mesh
	pmtu *pathDriver
	// receiveDone closes after the receive loop hands off its last in-flight delivery.
	receiveDone <-chan struct{}
	// dropped closes once the dialer or responder that serves the session is canceled
	dropped <-chan struct{}
	// detach takes peer off the mesh, once however often it is called, and is nil for a session that put none on it
	detach func()
	// adopted is when adopt took the session
	adopted time.Time
	// closed closes once the close of a session that left live has returned, and is nil before it leaves
	closed chan struct{}
	// unwound is whether serveSession has ended the session, under the set's mu
	unwound bool
	// direct is nil for a session of a configured dial, at either end
	direct *directSession
}

// keptAgainst reports whether adopt keeps l against a session for its path that preferred tells whether both ends prefer
func (l *liveSession) keptAgainst(preferred bool) bool { return l.preferred && !preferred }

// leaveMesh takes l's peer off the mesh, so no route leads through it, and what still arrives from it is delivered until its mux closes
func (l *liveSession) leaveMesh() {
	if l.detach != nil {
		l.detach()
	}
}

func newSessionSet() *sessionSet {
	set := &sessionSet{
		live:      make(map[string]*liveSession),
		closing:   make(map[*liveSession]string),
		hurrying:  make(chan struct{}),
		close:     closeSession,
		active:    (*ike.Session).Active,
		rekey:     (*ike.Session).RekeyChild,
		rekeyWait: control.RekeyWait,
		probe:     (*ike.Session).Probe,
		endpoint:  func(sess *ike.Session) string { return sess.Mux().Endpoint().String() },
		ended: func(sess *ike.Session) bool {
			mux := sess.Mux()
			return mux == nil || mux.IsClosed()
		},
		drop:       (*ike.Session).EndAtInitialContact,
		cut:        func(sess *ike.Session) { _ = sess.Mux().Close() },
		handshakes: make(map[*ike.Session]identity.Identity),
	}
	set.contact = set.initialContact
	set.leave = func(sess *ike.Session) { leaveSession(sess, set.hurrying) }
	return set
}

// initialContact is the InitialContact decision of ike for sess, a handshake to peer
// its IKE_AUTH carries INITIAL_CONTACT only where this end holds no other IKE SA to peer's node on any path, live or a handshake past this decision whose mux is open
// sess counts as such a handshake from here until adopt takes it or its mux closes, so of 2 handshakes deciding at once under mu the second finds the first
// RFC 7296 section 2.4: "The INITIAL_CONTACT notification asserts that this IKE SA is the only IKE SA currently active between the authenticated identities."
func (s *sessionSet) initialContact(sess *ike.Session, peer identity.Identity) bool {
	node := peer.Node()
	s.mu.Lock()
	defer s.mu.Unlock()
	alone := true
	for other, to := range s.handshakes {
		if s.ended(other) {
			delete(s.handshakes, other)
		} else if to == node {
			alone = false
		}
	}
	for _, live := range s.live {
		alone = alone && live.peer.Node() != node
	}
	s.handshakes[sess] = node
	return alone
}

// preferInitiator reports whether, of the two nodes, the first should be the initiator
// both ends compute it from the same pair of names, so the choice agrees
func preferInitiator(initiator, responder identity.Identity) bool {
	return identity.Compare(initiator, responder) < 0
}

// ikeEvent is the ike Recorder, which records under the session's path
// a change before any peer authenticated has no path
// an endpoint change restarts the search of the session's path MTU on the new path
func (c *Client) ikeEvent(local, remote identity.Identity, kind string, attrs ...slog.Attr) {
	path := ""
	if !remote.IsZero() {
		path = identity.Path(remote, local)
	}
	c.events.Emit(kind, path, attrs...)
	if kind == "ike.endpoint.moved" {
		c.sessions.moved(path)
		c.endpointsChanged()
	}
}

// adopt makes sess the live session for path unless the rule sessionSet states keeps the session already holding it, and reports whether it did
// dialed tells the SA's two roles apart, which both ends compute alike, and the rule never asks whether the incumbent looks alive
// a caller told false has lost and its mux is closed, and the release it gets drops the entry only while the entry is still sess
func (s *sessionSet) adopt(path string, sess *ike.Session, local, remote identity.Identity, key trustdoc.DeviceVerifier, dialed bool, pmtu *pathDriver, dropped, receiveDone <-chan struct{}, attach func() func()) (func(), bool) {
	initiator, responder := remote, local
	if dialed {
		initiator, responder = local, remote
	}
	var contact time.Time
	if sess.InitialContact() {
		contact = sess.StartedAt()
	}
	return s.adoptFor(path, sess, preferInitiator(initiator, responder), dialed, contact, local, remote, key, pmtu, dropped, receiveDone, attach)
}

// adoptFor is adopt with the rule applied, and contact, where it is not zero, the start of sess, whose IKE_AUTH carried the peer's INITIAL_CONTACT
// attach puts the peer on the mesh and has to hand back what takes it off again, never nil, and is itself nil for a session with no peer to put there
func (s *sessionSet) adoptFor(path string, sess *ike.Session, preferred, dialed bool, contact time.Time, local, remote identity.Identity, key trustdoc.DeviceVerifier, pmtu *pathDriver, dropped, receiveDone <-chan struct{}, attach func() func()) (func(), bool) {
	return s.take(path, &liveSession{session: sess, preferred: preferred, dialed: dialed, peer: remote, local: local, key: key, pmtu: pmtu, receiveDone: receiveDone, dropped: dropped}, contact, attach)
}

// configured reports whether a session with node that has not ended is held which is no direct one, on any path
// mu is held
func (s *sessionSet) configured(node identity.Identity) bool {
	for _, live := range s.live {
		if live.direct == nil && live.peer.Node() == node && !s.ended(live.session) {
			return true
		}
	}
	return false
}

// unfit is refuses for live, and says of a direct session also why its ends prove themselves no longer, that no rekey brings it back to the lists in force or that link.direct.exclude matches its interface
// one whose PRF the lists leave out would end itself a moment later, which would count against its node
func (s *sessionSet) unfit(live *liveSession) error {
	if err := s.refuses(live.session, live.peer, live.key); err != nil || live.direct == nil {
		return err
	}
	if err := live.session.PRFUnlisted(); err != nil {
		return err
	}
	a := live.direct.attempt
	if s.direct.excludes(a.link.name) {
		return fmt.Errorf("%s matches its interface %s", config.DirectExcludeKey, a.link.name)
	}
	return s.direct.stands(s.direct.client.index(), live.session, live.peer.Node(), a.own, a.other)
}

// take is adoptFor for next, whose fields say what the set holds the session as
// a direct session is refused beside a configured one with its node, and a configured one ends it, with any attempt at another
func (s *sessionSet) take(path string, next *liveSession, contact time.Time, attach func() func()) (func(), bool) {
	sess := next.session
	s.mu.Lock()
	delete(s.handshakes, sess)
	// A cancel comes ahead of leaveDropped, so either this finds it or leaveDropped finds the session in the set.
	if s.shut || isClosed(next.dropped) {
		s.mu.Unlock()
		// Told rather than dropped: this handshake finished after the node
		// started going or its dialer or responder was canceled, and its peer
		// would otherwise carry the session until its own dead peer detection
		// expires, which is over a minute.
		s.close(sess)
		return func() {}, false
	}
	if err := s.unfit(next); err != nil {
		if next.direct != nil {
			s.direct.stop(next.direct.attempt, byForbidden)
		}
		s.mu.Unlock()
		s.revoked(path, "handshake", sess, next.peer, err)
		s.close(sess)
		return func() {}, false
	}
	if next.direct != nil {
		if err := s.direct.admit(next); err != nil {
			s.mu.Unlock()
			slog.Info(fmt.Sprintf("peer %s: %v, closing the session", path, err))
			s.close(sess)
			return func() {}, false
		}
	}
	previous := s.live[path]
	// contacted is whether sess's IKE_AUTH carried the peer's INITIAL_CONTACT and previous was adopted before sess started
	// sess started here before the peer could decide the notice, and the peer decided it before any SA it still holds to this node passed its own IKE_AUTH, so such an SA was adopted here after sess started
	// so previous is one the peer no longer holds, while a session adopted since comes from a dial that crossed the notice's and goes to the rule below
	contacted := previous != nil && previous.session != sess && !contact.IsZero() && previous.adopted.Before(contact)
	if previous != nil && previous.session != sess && !contacted && previous.keptAgainst(next.preferred) && !s.ended(previous.session) {
		s.mu.Unlock()
		slog.Info(fmt.Sprintf("peer %s: keeping the session the other end also prefers", path))
		s.events.Emit("ike.session.resolved", path, slog.String("kept", "the session already held"))
		s.close(sess)
		return func() {}, false
	}
	// Whatever else this session registers under the path's name registers
	// here, while the decision is still held. Two sessions resolving against
	// each other reach this in the order they take the path, so a session
	// already replaced cannot take the babel neighbor away from the one that
	// replaced it, which would leave the speaker holding a peer whose mux is
	// closed and the adjacency down until that session unwound.
	if attach != nil {
		next.detach = sync.OnceFunc(attach())
	}
	replaces := previous != nil && previous.session != sess
	if replaces {
		s.retire(path, previous)
	}
	next.adopted = time.Now()
	s.live[path] = next
	var beside *liveSession
	if s.direct != nil && next.direct == nil {
		beside = s.direct.yield(next.peer.Node())
	}
	s.mu.Unlock()
	if beside != nil {
		// next waits for no answer to this Delete, which a dead link never brings, and a reload and a stop find the close in closing
		s.direct.parts(beside)
		go s.finish(beside, s.close)
	}
	switch {
	case !replaces:
	case contacted:
		slog.Info(fmt.Sprintf("peer %s: the peer's INITIAL_CONTACT on a newer session ends the one it no longer holds", path))
		s.finish(previous, s.drop)
	default:
		slog.Info(fmt.Sprintf("peer %s: replacing the previous session", path))
		s.events.Emit("ike.session.resolved", path, slog.String("kept", "the new session"))
		s.finish(previous, s.close)
	}
	return func() {
		s.mu.Lock()
		if current := s.live[path]; current != nil && current.session == sess {
			delete(s.live, path)
		}
		if next.direct != nil {
			s.direct.ended(next, s.direct.alone(next))
		}
		next.unwound = true
		s.forget(next)
		s.mu.Unlock()
		next.leaveMesh()
	}, true
}

// retire moves live, which holds path, from live to closing, under mu, and its caller lets go of mu and then has finish end it
func (s *sessionSet) retire(path string, live *liveSession) {
	s.direct.ended(live, handoff.Dropped)
	delete(s.live, path)
	live.closed = make(chan struct{})
	s.closing[live] = path
}

// finish ends a session retire moved, by end
func (s *sessionSet) finish(live *liveSession, end func(*ike.Session)) {
	s.direct.parts(live)
	end(live.session)
	s.mu.Lock()
	defer s.mu.Unlock()
	close(live.closed)
	s.forget(live)
}

// forget drops live from closing, under mu, once its close has returned and serveSession has ended it, which one with no receive does not wait for
func (s *sessionSet) forget(live *liveSession) {
	if _, closing := s.closing[live]; !closing {
		return
	}
	select {
	case <-live.closed:
		if live.unwound || live.receiveDone == nil {
			delete(s.closing, live)
		}
	default:
	}
}

// closeSession tells the peer the SA is gone and then drops it, whether or not
// the Delete was answered.
// it waits deleteGrace and no more, since a new session's receive, a reload, a redial or a stop waits behind it
// a Delete that still waits behind an earlier request then never goes, and the peer keeps the IKE SA until its own dead peer detection
func closeSession(sess *ike.Session) { endSession(sess, nil, nil) }

// leaveSession allows extra time for a Delete when no replacement session
// will end the old one at the peer. A stop cuts only the wait past the grace.
func leaveSession(sess *ike.Session, cut <-chan struct{}) {
	endSession(sess, sess.NextScheduledSend, cut)
}

func endSession(sess *ike.Session, next func(until time.Time) (time.Time, bool), cut <-chan struct{}) {
	waitDelete(sess.DeleteIKE, sess.Mux().Done(), next, cut)
	_ = sess.Mux().Close()
	// as at the end of serveSession, no key under the mux's SPIs is reachable once it closed
	sess.Mux().ReleaseESP()
}

// waitDelete counts a failed Delete as finished only when the mux closes.
// RFC 7296 section 2.4: "In this case, an IKE endpoint SHOULD send a Delete payload indicating that it has closed the IKE SA unless the other endpoint is no longer responding."
// An outstanding request can hold the window until a retry or the end of
// another Delete. Only the wait past the grace can be cut short, even while
// the caller is still waiting for the schedule.
func waitDelete(del func() error, closed <-chan struct{}, next func(until time.Time) (time.Time, bool), cut <-chan struct{}) {
	done := make(chan struct{})
	timer := time.NewTimer(deleteGrace)
	defer timer.Stop()
	go func() {
		defer close(done)
		if err := del(); err != nil {
			<-closed
		}
	}()
	select {
	case <-done:
		return
	case <-timer.C:
	}
	if next == nil {
		return
	}
	capped := time.Now().Add(deleteWaitCap)
	timer.Reset(time.Until(capped))
	// The reader can still be waiting for nextSendMu when the Delete finishes,
	// the wait is cut or the cap expires. NextScheduledSend uses no mux and
	// the buffered reply needs no receiver.
	type send struct {
		at time.Time
		ok bool
	}
	asked := make(chan send, 1)
	go func() {
		at, ok := next(capped)
		asked <- send{at, ok}
	}()
	var sent send
	select {
	case sent = <-asked:
	case <-done:
		return
	case <-timer.C:
		return
	case <-cut:
		return
	}
	if !sent.ok || sent.at.Add(deleteAnswerMargin).After(capped) {
		return
	}
	// A late send still gets its answer margin up to the cap.
	timer.Reset(min(max(time.Until(sent.at), 0)+deleteAnswerMargin, time.Until(capped)))
	select {
	case <-done:
	case <-timer.C:
	case <-cut:
	}
}

// liveSessionView is one entry of the set, copied out so that a caller reads
// it without holding the lock every handshake and every teardown needs.
type liveSessionView struct {
	path        string
	direct      bool
	session     *ike.Session
	preferred   bool
	dialed      bool
	peer, local identity.Identity
	pmtu        *pathDriver
}

// snapshot copies the live set. The sessions themselves are pointers, so a
// caller reads each one through its own accessors afterward. What the lock
// protects is the map, and it is released before any of that happens.
func (s *sessionSet) snapshot() []liveSessionView {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]liveSessionView, 0, len(s.live))
	for path, live := range s.live {
		out = append(out, liveSessionView{path: path, direct: live.direct != nil, session: live.session, preferred: live.preferred, dialed: live.dialed, peer: live.peer, local: live.local, pmtu: live.pmtu})
	}
	return out
}

// holds reports whether a session serves this path that a dial of this end's
// would only be resolved away against, which lets a dialer stand down instead
// of opening it. dialPreferred is whether adopt would prefer that dial. A
// session that has recently proved the peer is there counts, and so does a
// session both ends prefer while the dial would not be preferred, which adopt
// keeps against the dial while its mux is open, whether or not it still proves
// the peer. Behind that one a dialer waits out its dead peer detection, the
// preferred end's dial replacing it, or the other end's INITIAL_CONTACT ending
// it, by the rule sessionSet states. An ended session cannot stand down a dialer.
// Any other session that has stopped proving the peer does not count, so a dialer
// takes over from a dead one instead of waiting out dead peer detection behind it.
func (s *sessionSet) holds(path string, dialPreferred bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	live := s.live[path]
	return live != nil && !s.ended(live.session) && (s.active(live.session) || live.keptAgainst(dialPreferred))
}

// relink hands every live session's search the link.mtu a reload stored and the steering table in force after the reload
// installed says the reload installed steering in place of the table the set holds, which stays otherwise
func (s *sessionSet) relink(link int, installed bool, steering *srv6.SteerTable) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if installed {
		s.steering = steering
	}
	for _, live := range s.live {
		live.pmtu.relink(link, s.steering)
	}
}

// resuite has every live session check its SAs against the cap.crypto lists a reload stored
// a session adopted after the sweep checks them when its Run starts
func (s *sessionSet) resuite() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, live := range s.live {
		live.session.SuitesChanged()
	}
}

// probeAcked is the speaker's Runtime.ProbeAcked, which hands an Ack to the search of the session it came through
func (s *sessionSet) probeAcked(peer *netstack.Peer, nonce uint16) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if live := s.live[peer.ID]; live != nil && live.pmtu.peer == peer {
		live.pmtu.ack(nonce)
	}
}

// moved tells the search of the session at path that IKE moved the session to another endpoint
func (s *sessionSet) moved(path string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if live := s.live[path]; live != nil {
		live.pmtu.move()
	}
}

// liveCount is how many paths a session that has recently proved its peer is
// there serves.
func (s *sessionSet) liveCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for _, live := range s.live {
		if s.active(live.session) {
			count++
		}
	}
	return count
}

// refuses is why sess, a session with remote, is not admitted, asked under mu: remote names no peer, the trust in force no longer admits remote's node under key, the key that verified it, the cap.crypto lists in force refuse an SA of sess under pq required, or cap.crypto.ike.sig leaves out the algorithm of an AUTH of sess
// it asks about the node alone, since a serial selects which endpoint a dial uses and renumbering one is a trust-document edit rather than a revocation
func (s *sessionSet) refuses(sess *ike.Session, remote identity.Identity, key trustdoc.DeviceVerifier) error {
	if remote.IsZero() {
		return errors.New("the session names no peer")
	}
	trusted, _, err := s.trust.Keys(remote.Node())
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(trusted, key.Equal) {
		return fmt.Errorf("the trust document holds another key for %s", remote.Node())
	}
	if err := sess.PQUnmet(); err != nil {
		return err
	}
	return sess.AuthUnmet()
}

// revoke closes every session unfit turns away, one naming no peer, whose peer's node the trust in force no longer admits under the key that verified it, or holding an SA pq required refuses
// a live one closes as closeSession gives, and one whose close is under way already ends at once
// a reload is the only moment this node learns a node left the mesh or took another key or that pq required is on, and the handshake check alone refuses only the next session
func (s *sessionSet) revoke() { s.publishAndRevoke(nil, nil) }

// publishAndRevoke is sweep, returning once its closes have
func (s *sessionSet) publishAndRevoke(x *trustdoc.Index, publish func()) { s.sweep(x, publish)() }

// sweep excludes adoption between publication and the choice of the sessions revoke closes, and takes their peers off the mesh
// x is the trust document publish puts in force, and nil where that stays
// closes ends those sessions, and is the caller's to run because a close may block on peer I/O
func (s *sessionSet) sweep(x *trustdoc.Index, publish func()) (closes func()) {
	type refused struct {
		path string
		live *liveSession
		err  error
	}
	s.mu.Lock()
	s.direct.setOwners(x)
	s.direct.silences(x)
	if publish != nil {
		publish()
	}
	s.direct.published()
	var leaving, gone []refused
	for live, path := range s.closing {
		if err := s.unfit(live); err != nil {
			leaving = append(leaving, refused{path, live, err})
			s.direct.revokes(live)
		}
	}
	for path, live := range s.live {
		if err := s.unfit(live); err != nil {
			gone = append(gone, refused{path, live, err})
			s.direct.revokes(live)
			s.retire(path, live)
		}
	}
	s.mu.Unlock()
	for _, session := range leaving {
		if !s.ended(session.live.session) {
			s.revoked(session.path, "reload", session.live.session, session.live.peer, session.err)
			s.cut(session.live.session)
		}
		session.live.leaveMesh()
	}
	for _, session := range gone {
		s.revoked(session.path, "reload", session.live.session, session.live.peer, session.err)
		session.live.leaveMesh()
	}
	return func() {
		var closing sync.WaitGroup
		for _, session := range gone {
			closing.Go(func() { s.finish(session.live, s.close) })
		}
		closing.Wait()
		// Closing the mux prevents new reads, but a receive already in its emit
		// can still hand packets to the mesh. Do not acknowledge revoked trust
		// until that in-flight handoff has finished.
		for _, session := range slices.Concat(leaving, gone) {
			<-session.live.closed
			if session.live.receiveDone != nil {
				<-session.live.receiveDone
			}
		}
	}
}

func (s *sessionSet) revoked(path, reason string, sess *ike.Session, peer identity.Identity, err error) {
	slog.Warn(fmt.Sprintf("peer %s: %v, closing the session", path, err))
	s.events.Emit("ike.session.revoked", path, slog.String("reason", reason), slog.String("peer", peer.String()),
		slog.String("endpoint", s.endpoint(sess)), slog.String("err", err.Error()))
}

// closeMatching closes every live session naming one peer, or every live
// session, and reports which went, which is the half of a redial this side can
// do about a peer holding a session this node no longer has.
//
// The entry leaves the map before the session is closed, as revoke does, so
// the dialer woken straight afterward sees the path as free rather than
// standing down behind a session that is already going. serveSession's own
// release then finds the path held by nobody and leaves it alone.
func (s *sessionSet) closeMatching(peer string, all bool) []string {
	s.mu.Lock()
	var paths []string
	var sessions []*liveSession
	for path, live := range s.live {
		if !all && !identity.Names(path, peer) {
			continue
		}
		paths = append(paths, path)
		sessions = append(sessions, live)
		s.retire(path, live)
	}
	s.mu.Unlock()
	var closing sync.WaitGroup
	for _, live := range sessions {
		closing.Go(func() { s.finish(live, s.close) })
	}
	closing.Wait()
	slices.Sort(paths)
	return paths
}

// matching runs act, nil for none, on every live session naming one peer, or every session at all, and reports their paths sorted
func (s *sessionSet) matching(peer string, all bool, act func(liveSessionView)) []string {
	var paths []string
	for _, live := range s.snapshot() {
		if all || identity.Names(live.path, peer) {
			paths = append(paths, live.path)
			if act != nil {
				act(live)
			}
		}
	}
	slices.Sort(paths)
	return paths
}

// rekeyEach has each session given replace its Child SA, all at once, and returns the paths that rekeyed and each that did not with why
// a rekey against a peer that is gone runs a whole retransmit schedule, so the answer waits rekeyWait at most, and no longer than the caller asking, and lists a rekey still running then among those that did not
func (s *sessionSet) rekeyEach(ctx context.Context, asked []liveSessionView) ([]string, []control.Missed) {
	type outcome struct {
		path string
		err  error
	}
	outcomes := make(chan outcome, len(asked))
	for _, live := range asked {
		go func() {
			err := s.rekey(live.session)
			if err != nil {
				slog.Warn(fmt.Sprintf("peer %s: rekey asked for on the control socket: %v", live.path, err))
			}
			outcomes <- outcome{live.path, err}
		}()
	}
	ended := make(map[string]error, len(asked))
	wait := time.NewTimer(s.rekeyWait)
	defer wait.Stop()
	running := "still rekeying after " + control.Spelled(s.rekeyWait)
waiting:
	for len(ended) < len(asked) {
		select {
		case o := <-outcomes:
			ended[o.path] = o.err
		case <-wait.C:
			break waiting
		case <-ctx.Done():
			running = "still rekeying when the caller went away"
			break waiting
		}
	}
	var rekeyed []string
	var missed []control.Missed
	for _, live := range asked {
		err, done := ended[live.path]
		switch {
		case !done:
			missed = append(missed, control.Missed{Entry: live.path, Reason: running + ", and ike.rekey.completed or ike.rekey.failed tells how it ends"})
		case err != nil:
			missed = append(missed, control.Missed{Entry: live.path, Reason: err.Error()})
		default:
			rekeyed = append(rekeyed, live.path)
		}
	}
	slices.Sort(rekeyed)
	slices.SortFunc(missed, func(a, b control.Missed) int { return strings.Compare(a.Entry, b.Entry) })
	return rekeyed, missed
}

// startProbe asks one session to prove its path now, and its search to confirm the budget
// a probe never blocks, so the answer comes before any of the liveness checks it starts
func (s *sessionSet) startProbe(live liveSessionView) {
	s.probe(live.session)
	live.pmtu.confirmNow()
}

// closeAll tells every live peer the session is ending and drops it, and shuts
// the set so nothing can be adopted behind the sweep. Each is closed in
// parallel, so one unreachable peer costs at most deleteGrace and
// deleteWaitCap rather than that per peer.
// it waits beside them for the closes that began before it, each deleteGrace at most
// it reports the paths it closed, sorted
func (s *sessionSet) closeAll() []string {
	s.mu.Lock()
	s.shut = true
	end := s.leave
	if s.hurried {
		end = s.close
	}
	paths := make([]string, 0, len(s.live))
	sessions := make([]*ike.Session, 0, len(s.live))
	for path, live := range s.live {
		paths = append(paths, path)
		sessions = append(sessions, live.session)
		s.direct.ended(live, handoff.Dropped)
	}
	leaving := slices.Collect(maps.Keys(s.closing))
	s.direct.shut()
	s.mu.Unlock()
	var closing sync.WaitGroup
	for _, sess := range sessions {
		closing.Go(func() { end(sess) })
	}
	closing.Wait()
	for _, live := range leaving {
		<-live.closed
	}
	// Dropped here rather than left for each serveSession to unwind, so a
	// scrape taken during shutdown does not report sessions that have already
	// been told to go.
	s.mu.Lock()
	clear(s.live)
	s.mu.Unlock()
	slices.Sort(paths)
	return paths
}

// hurry has closeAll wait the grace alone from here on, and ends the longer wait of each leave already under way
func (s *sessionSet) hurry() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.hurried {
		s.hurried = true
		close(s.hurrying)
	}
}

// open lets sessions into the set again after closeAll shut it, which up does before it starts anything that adopts one
func (s *sessionSet) open() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.shut = false
}

// leaveDropped takes off the mesh the peer of each session whose dialer or responder was canceled, where tellDropped may have yet to begin its close
func (s *sessionSet) leaveDropped() {
	s.mu.Lock()
	held := slices.AppendSeq(slices.Collect(maps.Values(s.live)), maps.Keys(s.closing))
	s.mu.Unlock()
	for _, live := range held {
		if isClosed(live.dropped) {
			live.leaveMesh()
		}
	}
}

// isClosed reports whether ch is closed, without waiting
func isClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

// closeHeld closes sess where it still holds path, and reports whether that ended it
// its peer is off the mesh ahead of the close, so no route leads through it for as long as that takes
// a session the set no longer holds for path, swept by closeAll or replaced, is left alone
func (s *sessionSet) closeHeld(path string, sess *ike.Session) bool {
	s.mu.Lock()
	live := s.live[path]
	if live == nil || live.session != sess {
		s.mu.Unlock()
		return false
	}
	s.retire(path, live)
	s.mu.Unlock()
	live.leaveMesh()
	ends := !s.ended(sess)
	s.finish(live, s.close)
	return ends
}
