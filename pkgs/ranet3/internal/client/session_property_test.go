// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package client

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"maps"
	"slices"
	"sync"
	"testing"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/internal/pbt"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// trustPool is the nodes the sessions of these properties are with, in two organizations that both name a node a
var trustPool = [...]struct{ org, name string }{{"alpha", "a"}, {"alpha", "b"}, {"bravo", "a"}, {"bravo", "c"}}

// trustKeys is the keys a trust holds a node under and a session was verified with
var trustKeys = []ed25519.PublicKey{seeded(1), seeded(2), seeded(3), seeded(4), seeded(5), seeded(6)}

// what a reload does to one node of the pool
const (
	keepsNode = iota
	changesKey
	dropsNode
	renumbersSerial
	reloadChanges
)

// trustedNode is one node of the pool as a trust document holds it
type trustedNode struct {
	org, name string
	listed    bool
	// key indexes trustKeys
	key     int
	serials []string
}

// refusal is the error a trust holding node gives a session of it verified under trustKeys[key], or "" where it admits the session
func (node trustedNode) refusal(key int) string {
	switch {
	case !node.listed:
		return fmt.Sprintf("trust: %s/%s is not in the document", node.org, node.name)
	case node.key != key:
		return fmt.Sprintf("the trust document holds another key for %s/%s", node.org, node.name)
	}
	return ""
}

// drawReload draws the trust before a reload and after it, the pool's nodes going through every change a reload makes, one each
func drawReload(ht *hegel.T) (before, after []trustedNode) {
	rotation := hegel.Draw(ht, pbt.Spanning(0, reloadChanges-1))
	for i, node := range trustPool {
		first := 0
		if node.org == "bravo" {
			first = 3
		}
		was := trustedNode{org: node.org, name: node.name, listed: true, key: first + hegel.Draw(ht, pbt.Spanning(0, 2)), serials: []string{"0", "1"}}
		now := was
		switch (i + rotation) % reloadChanges {
		case changesKey:
			now.key = first + (was.key-first+hegel.Draw(ht, pbt.Spanning(1, 2)))%3
		case dropsNode:
			now.listed = false
		case renumbersSerial:
			now.serials = []string{"0", "2"}
		}
		before, after = append(before, was), append(after, now)
	}
	return before, after
}

// indexOf is the trust document holding nodes as they say, one block for each node it lists
func indexOf(ht *hegel.T, nodes []trustedNode) *trustdoc.Index {
	var document trustdoc.Document
	for _, node := range nodes {
		if !node.listed {
			continue
		}
		der, err := x509.MarshalPKIXPublicKey(trustKeys[node.key])
		if err != nil {
			ht.Fatal(err)
		}
		key := base64.StdEncoding.EncodeToString(der)
		listed := trustdoc.Node{Name: node.org + "/" + node.name, Key: &key}
		for _, serial := range node.serials {
			id := serial
			listed.Endpoints = append(listed.Endpoints, trustdoc.Endpoint{ID: &id, Family: "ip4", Port: 13000})
		}
		document.Nodes = append(document.Nodes, listed)
	}
	x, err := trustdoc.NewIndex(document)
	if err != nil {
		ht.Fatalf("%v", err)
	}
	return x
}

// drawnSession is a session with node trustPool[node], or naming no peer where node is noPeer, verified under trustKeys[key]
type drawnSession struct {
	path        string
	node        int
	peer, local identity.Identity
	key         int
	dialed      bool
	session     *ike.Session
}

const noPeer = -1

// refusal is the error refuses gives s under the trust after a reload, or "" where it admits s
func (s drawnSession) refusal(after []trustedNode) string {
	if s.node == noPeer {
		return "the session names no peer"
	}
	return after[s.node].refusal(s.key)
}

// drawSessions draws whether a session runs between each endpoint the trust before a reload lists and each of this node's two
// a session's key is its node's key before the reload or any key
// and whether one session naming no peer runs, at a drawn place among them
func drawSessions(ht *hegel.T, before []trustedNode) []drawnSession {
	var drawn []drawnSession
	for i, node := range before {
		for _, serial := range node.serials {
			for _, localSerial := range []string{"0", "1"} {
				if !hegel.Draw(ht, hegel.Booleans()) {
					continue
				}
				peer, local := identity.MustParse(node.org+"/"+node.name+":"+serial), identity.MustParse("alpha/self:"+localSerial)
				key := node.key
				if hegel.Draw(ht, hegel.Booleans()) {
					key = hegel.Draw(ht, pbt.Spanning(0, len(trustKeys)-1))
				}
				drawn = append(drawn, drawnSession{path: identity.Path(peer, local), node: i, peer: peer, local: local, key: key,
					dialed: hegel.Draw(ht, hegel.Booleans()), session: &ike.Session{}})
			}
		}
	}
	if hegel.Draw(ht, hegel.Booleans()) {
		local := identity.MustParse("alpha/self:" + fmt.Sprint(hegel.Draw(ht, pbt.Spanning(0, 1))))
		at := hegel.Draw(ht, pbt.Spanning(0, len(drawn)))
		drawn = slices.Insert(drawn, at, drawnSession{path: identity.Path(identity.Identity{}, local), node: noPeer, local: local,
			key: hegel.Draw(ht, pbt.Spanning(0, len(trustKeys)-1)), dialed: hegel.Draw(ht, hegel.Booleans()), session: &ike.Session{}})
	}
	return drawn
}

// drawnRefusal is a session the model refuses and the attributes of its ike.session.revoked
type drawnRefusal struct {
	session *ike.Session
	attrs   map[string]string
}

// expectSessions checks that set holds exactly kept, by path, and closed exactly the sessions of refused, each once
// and that it recorded one ike.session.revoked at each path of refused, with the attributes refused gives it
func expectSessions(ht *hegel.T, set *sessionSet, closed *closedSessions, kept map[string]*ike.Session, refused map[string]drawnRefusal) {
	held := make(map[string]*ike.Session, len(set.live))
	for path, live := range set.live {
		held[path] = live.session
	}
	if !maps.Equal(held, kept) {
		ht.Fatalf("the set holds %v, want %v", held, kept)
	}
	gone, told := make(map[*ike.Session]bool), make(map[*ike.Session]bool)
	for _, refusal := range refused {
		gone[refusal.session] = true
	}
	all := closed.all()
	for _, sess := range all {
		told[sess] = true
	}
	if len(all) != len(refused) || !maps.Equal(told, gone) {
		ht.Fatalf("the set closed %d sessions, want exactly the %d it refused, each once", len(all), len(refused))
	}
	revoked := recorded(set.events, "ike.session.revoked")
	if len(revoked) != len(refused) {
		ht.Fatalf("the set recorded %v, want one revocation at each of %v", revoked, refused)
	}
	for _, event := range revoked {
		if want, ok := refused[event.Peer]; !ok || !maps.Equal(event.Attrs, want.attrs) {
			ht.Fatalf("the set recorded %v at %s, want %v", event.Attrs, event.Peer, want.attrs)
		}
	}
}

// a reload's sweep keeps exactly the sessions whose node the trust it stored holds under the key that verified them, whichever end dialed and at whichever endpoint
// and closes every other one with its ike.session.revoked
func TestRevokeKeepsExactlyTheSessionsTheTrustHoldsUnderTheirKey(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		tb := &caseTB{TB: ht}
		defer tb.end()
		before, after := drawReload(ht)
		set, closed := revokingSet()
		drawn := drawSessions(ht, before)
		for _, s := range drawn {
			if s.node == noPeer {
				// adopt refuses it, so it stands for a session the set came to hold without adopt asking the trust
				set.live[s.path] = &liveSession{session: s.session, dialed: s.dialed, local: s.local, key: testVerifier(trustKeys[s.key]), pmtu: testDriver(tb, s.path)}
				continue
			}
			set.trust = admittingUnder(trustKeys[s.key], s.peer)
			if _, ok := set.adoptAt(tb, s.path, s.session, s.local, s.peer, trustKeys[s.key], s.dialed); !ok {
				ht.Fatalf("%s was refused under a trust holding its key, so this proves nothing", s.path)
			}
		}
		set.trust = indexTrust{indexOf(ht, after)}
		set.revoke()
		kept, refused := make(map[string]*ike.Session), make(map[string]drawnRefusal)
		for _, s := range drawn {
			if why := s.refusal(after); why != "" {
				refused[s.path] = drawnRefusal{s.session, map[string]string{"reason": "reload", "peer": s.peer.String(), "endpoint": set.endpoint(s.session), "err": why}}
			} else {
				kept[s.path] = s.session
			}
		}
		expectSessions(ht, set, closed, kept, refused)
	})
}

// adopt admits a handshake exactly when the trust in force holds its peer's node under the key that verified it, whichever end dialed and at whichever endpoint
// so a handshake verified before a reload and adopted after its sweep answers to the trust the reload stored, and each refusal is recorded
func TestAdoptAdmitsExactlyTheHandshakesTheTrustHoldsUnderTheirKey(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		tb := &caseTB{TB: ht}
		defer tb.end()
		before, after := drawReload(ht)
		set, closed := revokingSet()
		set.trust = indexTrust{indexOf(ht, after)}
		kept, refused := make(map[string]*ike.Session), make(map[string]drawnRefusal)
		for _, s := range drawSessions(ht, before) {
			_, admitted := set.adoptAt(tb, s.path, s.session, s.local, s.peer, trustKeys[s.key], s.dialed)
			why := s.refusal(after)
			if admitted != (why == "") {
				ht.Fatalf("%s verified under key %d was admitted %t, where the trust gives %q", s.path, s.key, admitted, why)
			}
			if admitted {
				kept[s.path] = s.session
			} else {
				refused[s.path] = drawnRefusal{s.session, map[string]string{"reason": "handshake", "peer": s.peer.String(), "endpoint": set.endpoint(s.session), "err": why}}
			}
		}
		expectSessions(ht, set, closed, kept, refused)
	})
}

// replacedSessions is how many sessions at one path a case has replaced at most, each with its close still in its grace
const replacedSessions = 2

// a reload's sweep returns with exactly the sessions ended that the trust it stored refuses, those whose close was still in its grace as it began as well as the live ones
// one it admits goes on, live on its path or in its grace, and the set forgets each one once its close has returned
func TestRevokeEndsExactlyTheRefusedOfTheLiveAndTheReplacedSessions(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		tb := &caseTB{TB: ht}
		defer tb.end()
		before, after := drawReload(ht)
		set, _ := revokingSet()
		var mu sync.Mutex
		// ending holds a channel for each session whose close takes its grace, closed as the session ends
		ended, ending := make(map[*ike.Session]bool), make(map[*ike.Session]chan struct{})
		end := func(sess *ike.Session) {
			mu.Lock()
			defer mu.Unlock()
			if grace := ending[sess]; grace != nil && !ended[sess] {
				close(grace)
			}
			ended[sess] = true
		}
		set.ended = func(sess *ike.Session) bool {
			mu.Lock()
			defer mu.Unlock()
			return ended[sess]
		}
		entered := make(chan struct{})
		set.close = func(sess *ike.Session) {
			mu.Lock()
			grace := ending[sess]
			mu.Unlock()
			if grace != nil {
				entered <- struct{}{}
				<-grace
			}
			end(sess)
		}
		set.cut = end
		var adopting sync.WaitGroup
		defer adopting.Wait()
		defer func() {
			for sess := range ending {
				end(sess)
			}
		}()
		kept := make(map[string]*ike.Session)
		refused := make(map[*ike.Session]bool)
		for _, first := range drawSessions(ht, before) {
			if first.node == noPeer {
				continue
			}
			at := []drawnSession{first}
			for range hegel.Draw(ht, pbt.Spanning(0, replacedSessions)) {
				next := first
				next.key, next.session = hegel.Draw(ht, pbt.Spanning(0, len(trustKeys)-1)), &ike.Session{}
				at = append(at, next)
			}
			for i, s := range at {
				if i < len(at)-1 {
					mu.Lock()
					ending[s.session] = make(chan struct{})
					mu.Unlock()
				}
				refused[s.session] = s.refusal(after) != ""
				set.mu.Lock()
				set.trust = admittingUnder(trustKeys[s.key], s.peer)
				set.mu.Unlock()
				adopt := func() { set.adoptAt(tb, s.path, s.session, s.local, s.peer, trustKeys[s.key], s.dialed) }
				if i == 0 {
					adopt()
					continue
				}
				adopting.Go(adopt)
				<-entered
			}
			if last := at[len(at)-1]; !refused[last.session] {
				kept[last.path] = last.session
			}
		}

		set.publishAndRevoke(nil, func() { set.trust = indexTrust{indexOf(ht, after)} })
		held, revocations := make(map[string]*ike.Session), 0
		for path, live := range set.live {
			held[path] = live.session
		}
		if !maps.Equal(held, kept) {
			ht.Fatalf("the sweep left %v live, want %v", held, kept)
		}
		for sess, want := range refused {
			if set.ended(sess) != want {
				ht.Fatalf("the sweep returned with a session ended %t that the trust refuses %t", set.ended(sess), want)
			}
			if want {
				revocations++
			}
		}
		if got := recorded(set.events, "ike.session.revoked"); len(got) != revocations {
			ht.Fatalf("the set recorded %v, want one revocation for each of %d refused sessions", got, revocations)
		}
		for sess := range ending {
			end(sess)
		}
		adopting.Wait()
		if len(set.closing) != 0 {
			ht.Fatalf("the set still holds %d sessions whose close has returned", len(set.closing))
		}
	})
}
