// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package control

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"time"
)

func init() { registerDebug(PathDebugNAT, reflect.TypeFor[[]Session](), serveNAT) }

// NATSource is a Source whose sessions can ask their peers where this node's packets come from
type NATSource interface {
	// DebugNAT waits only for started questions to complete.
	// The deadline or earlier cancellation can end that wait without an error or fresh observation.
	DebugNAT(ctx context.Context, peer string, all bool) ([]Session, error)
}

// A question can send traffic to a peer, so it requires a write request.
func serveNAT(d *debugServer, w http.ResponseWriter, r *http.Request) {
	journal(r, "control debug call")
	if !writing(w, r) {
		return
	}
	if !noQuery(w, r) {
		return
	}
	source, ok := implements[NATSource](d, w, "nat")
	if !ok {
		return
	}
	request, ok := readRequest(w, r, decodeRequest)
	if !ok {
		return
	}
	sessions, err := source.DebugNAT(r.Context(), request.Peer, request.All)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, sessions)
}

// NAT accepts either a single peer or all sessions.
func (c *Client) NAT(peer string, all bool) ([]Session, error) {
	return call[[]Session](c, PathDebugNAT, Request{Peer: peer, All: all})
}

var notAskedAs = map[string]string{
	"unannounced": "support was not negotiated",
	"outstanding": "a request was outstanding",
	"held":        "liveness checks were held back",
	"interval":    "the last question went within the interval",
	"late":        "the call was canceled or timed out",
	"ended":       "the session ended",
}

// The last accepted observation can predate this call, including when a session skipped the question.
func RenderNAT(w io.Writer, sessions []Session) {
	rows := make([][]string, 0, len(sessions))
	for _, s := range sessions {
		from, answered := "-", "never"
		if s.Seen != nil {
			if s.Seen.Local.IsValid() {
				from = s.Seen.Local.String()
			}
			answered = shortDuration(time.Duration(s.Seen.Ago)) + " ago"
		}
		if s.Question != nil && !s.Question.Asked {
			why := notAskedAs[s.Question.NotAsked]
			if s.Seen != nil {
				why += ", last answer " + answered
			}
			answered = "not asked, " + why
		}
		rows = append(rows, []string{s.Path, s.Peer, s.NAT, seenAs(s.Seen), from, answered})
	}
	table(w, []string{"Path", "Peer", "NAT", "Seen as", "From", "Answered"}, rows)
	var doubts [][]string
	for _, s := range sessions {
		if s.Doubt != nil {
			doubts = append(doubts, []string{s.Path, s.Remote, s.Doubt.From.String(), shortDuration(time.Duration(s.Doubt.Age))})
		}
	}
	if len(doubts) > 0 {
		fmt.Fprintln(w)
		table(w, []string{"Path", "Sends to", "Heard from", "In doubt for"}, doubts)
	}
}
