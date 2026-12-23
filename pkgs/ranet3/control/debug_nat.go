// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package control

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"reflect"
	"slices"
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
	for _, note := range natNotes(sessions) {
		fmt.Fprintln(w, "NAT: "+note)
	}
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

type natView struct {
	local  netip.AddrPort
	behind bool
	peers  []netip.Addr
	seen   []netip.AddrPort
}

// natNotes compares what peers see for each local address and port.
// RFC 4787 section 4.1 has NATs whose port depends on the peer's address, so one port at two peer addresses is the least that tells.
func natNotes(sessions []Session) []string {
	var views []natView
	for _, s := range sessions {
		remote, err := netip.ParseAddrPort(s.Remote)
		if err != nil || s.NAT == "unknown" || s.Seen == nil || time.Duration(s.Seen.Ago) > natCompared {
			continue
		}
		at := slices.IndexFunc(views, func(v natView) bool { return v.local == s.Seen.Local })
		if at < 0 {
			at = len(views)
			views = append(views, natView{local: s.Seen.Local, behind: natBehind(sessions, s.Seen.Local)})
		}
		view := &views[at]
		// a peer that finds no NAT cannot tell what a NAT shows the others
		if view.behind && s.NAT != "behind" {
			continue
		}
		if !slices.Contains(view.peers, remote.Addr()) {
			view.peers = append(view.peers, remote.Addr())
		}
		if !slices.Contains(view.seen, s.Seen.Address) {
			view.seen = append(view.seen, s.Seen.Address)
		}
	}
	if len(views) == 0 {
		return []string{"unknown whether peers see one address and port, no answer of the last minute can be compared"}
	}
	notes := make([]string, len(views))
	for i, view := range views {
		switch {
		case len(view.peers) == 0:
			notes[i] = fmt.Sprintf("unknown whether peers see %s as one address and port, a peer that finds this node behind a NAT has no answer of the last minute", view.local)
		case len(view.seen) > 1:
			notes[i] = fmt.Sprintf("peers see %s as different addresses or ports", view.local)
		case len(view.peers) > 1:
			notes[i] = fmt.Sprintf("peers at %d addresses see %s as one address and port, %s", len(view.peers), view.local, view.seen[0])
		default:
			notes[i] = fmt.Sprintf("unknown whether peers see %s as one address and port, the answers of the last minute that can be compared came from 1 peer address and 2 are needed", view.local)
		}
	}
	return notes
}

// natBehind reports whether a peer finds this node behind a NAT at local, with or without an answer that can be compared.
// A session that never had an answer does not say which local address it uses, so it counts at each one of its address family.
func natBehind(sessions []Session, local netip.AddrPort) bool {
	return slices.ContainsFunc(sessions, func(s Session) bool {
		remote, err := netip.ParseAddrPort(s.Remote)
		if err != nil || s.NAT != "behind" {
			return false
		}
		if s.Seen != nil {
			return s.Seen.Local == local
		}
		return remote.Addr().Is4() == local.Addr().Is4()
	})
}
