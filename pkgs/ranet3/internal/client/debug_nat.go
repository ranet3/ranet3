// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"log/slog"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/ike"
)

// DebugNAT may return a session's previous answer if the new one arrives late
func (c *Client) DebugNAT(ctx context.Context, peer string, all bool) (_ []control.Session, err error) {
	var asked []string
	defer func() { c.noteVerb(ctx, "nat", peer, control.Result{Acted: asked}, err, slog.Bool("all", all)) }()
	var matched []liveSessionView
	asks, err := askSeen(ctx, func() ([]seenAsker, error) {
		if _, err := c.askSessions("nat", peer, all, func(live liveSessionView) { matched = append(matched, live) }); err != nil {
			return nil, err
		}
		askers := make([]seenAsker, len(matched))
		for i, live := range matched {
			askers[i] = live.session
		}
		return askers, nil
	})
	if err != nil {
		return nil, err
	}
	questions := make(map[string]*control.SeenQuestion, len(matched))
	for i, live := range matched {
		questions[live.path] = &control.SeenQuestion{Asked: asks[i].Started(), NotAsked: string(asks[i].NotAsked)}
		if asks[i].Started() {
			asked = append(asked, live.path)
		}
	}
	entries := sessionEntries(matched)
	for i := range entries {
		entries[i].Question = questions[entries[i].Path]
	}
	return entries, nil
}

type seenAsker interface {
	AskSeen(ctx context.Context) ike.SeenAsk
}

// One deadline covers selection, handoff and replies. Synchronous selection can outlast it.
func askSeen(ctx context.Context, pick func() ([]seenAsker, error)) ([]ike.SeenAsk, error) {
	call, cancel := context.WithTimeout(ctx, seenWait)
	defer cancel()
	sessions, err := pick()
	if err != nil {
		return nil, err
	}
	asks := make([]ike.SeenAsk, len(sessions))
	for i, session := range sessions {
		asks[i] = session.AskSeen(call)
	}
	for _, asked := range asks {
		if !asked.Started() {
			continue
		}
		select {
		case <-asked.Answered:
		case <-call.Done():
			return asks, nil
		}
	}
	return asks, nil
}
