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
		announcedSession("border", 11, "unknown", SeenQuestion{NotAsked: "ended"}))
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
