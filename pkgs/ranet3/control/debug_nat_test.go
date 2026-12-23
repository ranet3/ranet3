// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package control

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

type natSource struct {
	fakeSource
	peer string
	all  bool
	err  error
}

func (s *natSource) DebugNAT(_ context.Context, peer string, all bool) ([]Session, error) {
	s.peer, s.all = peer, all
	if s.err != nil {
		return nil, s.err
	}
	return natFixture(), nil
}

func natFixture() []Session {
	sessions := sessionsFixture()
	sessions[0].Question = &SeenQuestion{Asked: true}
	sessions[1].Question = &SeenQuestion{NotAsked: "unannounced"}
	sessions[2].Question = &SeenQuestion{NotAsked: "interval"}
	return append(sessions,
		announcedSession("router", 3, "unknown", SeenQuestion{NotAsked: "outstanding"}),
		announcedSession("hub", 5, "behind", SeenQuestion{Asked: true}),
		announcedSession("edge", 7, "none", SeenQuestion{NotAsked: "held"}),
		announcedSession("spoke", 9, "behind", SeenQuestion{NotAsked: "late"}),
		announcedSession("border", 11, "unknown", SeenQuestion{NotAsked: "ended"}),
		answered(announcedSession("transit", 13, "behind", SeenQuestion{Asked: true}), "192.0.2.33:13000", "203.0.113.9:40112", time.Second))
}

func answered(session Session, local, address string, ago time.Duration) Session {
	session.Seen = &SeenAddress{Address: netip.MustParseAddrPort(address), Ago: Duration(ago)}
	if local != "" {
		session.Seen.Local = netip.MustParseAddrPort(local)
	}
	return session
}

// Both peers must support IKE fragmentation to announce this capability.
func announcedSession(name string, spi uint32, nat string, question SeenQuestion) Session {
	return Session{Path: "example/" + name + ":0@0", Peer: "example/" + name, Remote: fmt.Sprintf("192.0.2.%d:13000", 37+spi), Role: "initiator",
		LocalSPI: spi, RemoteSPI: spi + 1, StartedAt: time.Date(2026, 10, 4, 13, 59, 1, 0, time.UTC), Age: Duration(time.Minute), Idle: Duration(time.Second),
		IKEFragments: true, IKEFragmentThreshold: 1280, NAT: nat, Announced: true, Question: &question}
}

func clientOf(server *httptest.Server) *Client {
	return &Client{direct: &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", server.Listener.Addr().String())
		},
	}}}
}

// an unanswered question leaves the last accepted observation in place, so only a session without one reads never
func TestNATRendersAsTheGoldenFiles(t *testing.T) {
	sessions := natFixture()
	var out strings.Builder
	RenderNAT(&out, sessions)
	golden(t, "nat.txt", []byte(out.String()))
	goldenJSON(t, "nat.json", sessions)
}

func TestNATComparesWhatPeersSee(t *testing.T) {
	const (
		home     = "192.0.2.33:13000"
		outer    = "203.0.113.9:40112"
		moved    = "203.0.113.9:40113"
		noAnswer = "NAT: unknown whether peers see one address and port, no answer of the last minute can be compared"
		oneAlone = "NAT: unknown whether peers see 192.0.2.33:13000 as one address and port, the answers of the last minute that can be compared came from 1 peer address and 2 are needed"
		same     = "NAT: peers at 2 addresses see 192.0.2.33:13000 as one address and port, 203.0.113.9:40112"
		differ   = "NAT: peers see 192.0.2.33:13000 as different addresses or ports"
	)
	saw := func(peer, nat, local, address string, ago time.Duration) Session {
		return answered(Session{Remote: peer, NAT: nat}, local, address, ago)
	}
	near := saw("198.51.100.4:13000", "behind", home, outer, time.Second)
	for _, tt := range []struct {
		name     string
		sessions []Session
		want     []string
	}{
		{"one port at two peers", []Session{near, saw("198.51.100.5:13000", "behind", home, outer, time.Second)}, []string{same}},
		{"a port for each peer", []Session{near, saw("198.51.100.5:13000", "behind", home, moved, time.Second)}, []string{differ}},
		{"an address for each peer", []Session{near, saw("198.51.100.5:13000", "behind", home, "203.0.113.10:40112", time.Second)}, []string{differ}},
		{"a port for each port of one peer", []Session{near, saw("198.51.100.4:13001", "behind", home, moved, time.Second)}, []string{differ}},
		{"one port at two ports of one peer", []Session{near, saw("198.51.100.4:13001", "behind", home, outer, time.Second)}, []string{oneAlone}},
		{"one peer", []Session{near}, []string{oneAlone}},
		{"a peer that never answered", []Session{near, {Remote: "198.51.100.5:13000", NAT: "behind"}}, []string{oneAlone}},
		{"an answer one minute old", []Session{near, saw("198.51.100.5:13000", "behind", home, outer, time.Minute)}, []string{same}},
		{"an older answer", []Session{near, saw("198.51.100.5:13000", "behind", home, moved, time.Minute+time.Second)}, []string{oneAlone}},
		{"an answer from before a network change", []Session{saw("198.51.100.5:13000", "unknown", home, outer, time.Second)}, []string{noAnswer}},
		{"a peer not asked again since a network change", []Session{near, saw("198.51.100.5:13000", "unknown", home, outer, 20*time.Second)}, []string{oneAlone}},
		{"a peer at no address", []Session{near, saw("", "behind", home, outer, time.Second)}, []string{oneAlone}},
		{"a peer at an address that does not read", []Session{near, saw("198.51.100.5", "behind", home, outer, time.Second)}, []string{oneAlone}},
		{"a peer before the NAT", []Session{near, saw("192.0.2.40:13000", "none", home, home, time.Second)}, []string{oneAlone}},
		{"a peer before the NAT and two behind it", []Session{saw("192.0.2.40:13000", "none", home, home, time.Second), near, saw("198.51.100.5:13000", "behind", home, outer, time.Second)}, []string{same}},
		{"no NAT", []Session{saw("198.51.100.4:13000", "none", home, home, time.Second), saw("198.51.100.5:13000", "none", home, home, time.Second)},
			[]string{"NAT: peers at 2 addresses see 192.0.2.33:13000 as one address and port, 192.0.2.33:13000"}},
		{"a local address for each family", []Session{near, saw("[2001:db8::4]:13000", "none", "[2001:db8:1::33]:13000", "[2001:db8:1::33]:13000", time.Second),
			saw("198.51.100.5:13000", "behind", home, outer, time.Second), saw("[2001:db8::5]:13000", "none", "[2001:db8:1::33]:13000", "[2001:db8:1::33]:13000", time.Second)},
			[]string{same, "NAT: peers at 2 addresses see [2001:db8:1::33]:13000 as one address and port, [2001:db8:1::33]:13000"}},
		{"two uplinks", []Session{near, saw("198.51.100.5:13000", "behind", "192.0.2.65:13000", moved, time.Second)},
			[]string{oneAlone, strings.Replace(oneAlone, home, "192.0.2.65:13000", 1)}},
		{"no answer", []Session{{Remote: "198.51.100.4:13000", NAT: "behind"}}, []string{noAnswer}},
		{"no local address", []Session{saw("198.51.100.4:13000", "unknown", "", outer, time.Second)}, []string{noAnswer}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var out strings.Builder
			RenderNAT(&out, tt.sessions)
			got := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")[1+len(tt.sessions):]
			if !slices.Equal(got, tt.want) {
				t.Errorf("under the table stands %q, want %q", got, tt.want)
			}
		})
	}
}

// Lacking NATSource is distinct from a selection error on a supported source.
func TestNATIsAnActionThatTakesAPost(t *testing.T) {
	source := &natSource{}
	server := served(t, source)
	if status, body := get(t, server.Client(), server.URL+PathDebugNAT); status != http.StatusMethodNotAllowed {
		t.Errorf("a GET of nat was answered %d %q", status, body)
	}
	sessions, err := clientOf(server).NAT("example/gateway", false)
	if err != nil || source.peer != "example/gateway" || source.all {
		t.Fatalf("asking one peer ended with %v and reached the source as %+v", err, source)
	}
	if !slices.EqualFunc(sessions, natFixture(), func(a, b Session) bool {
		return a.Path == b.Path && a.NAT == b.NAT && (a.Seen == nil) == (b.Seen == nil) && a.Question != nil && *a.Question == *b.Question
	}) {
		t.Errorf("the client read %+v, want the source's sessions", sessions)
	}
	if answer := post(t, server.URL+"/v0/debug/nat", `{"all":true}`); answer.StatusCode != http.StatusOK || !source.all {
		t.Errorf("asking every session was answered %s and reached the source as %+v", answer.Status, source)
	}

	source.err = errors.New("no session to example/nowhere")
	answer := post(t, server.URL+PathDebugNAT, `{"peer":"example/nowhere"}`)
	body, _ := io.ReadAll(answer.Body)
	if answer.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "example/nowhere") {
		t.Errorf("a source refusing was answered %s %q, want a bad request that carries its reason", answer.Status, body)
	}

	bare := served(t, fakeSource{})
	if answer := post(t, bare.URL+PathDebugNAT, `{"all":true}`); answer.StatusCode != http.StatusNotImplemented {
		t.Errorf("debug nat on a source without sessions was answered %s", answer.Status)
	}
}
