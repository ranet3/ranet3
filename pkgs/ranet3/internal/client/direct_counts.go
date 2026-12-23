// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"fmt"
	"io"
	"log/slog"
	"maps"
	"slices"
	"sync/atomic"
	"time"

	"ranet3.com/pkgs/ranet3/internal/handoff"
)

var (
	// stopResults has the result of an attempt for each reason, and for one nothing stopped that led to no session
	stopResults = [...]string{notStopped: "failed", byForbidden: "forbidden", byLostAddress: "network", byConfigured: "configured_session", byCrossing: "crossed", byLeaving: "leaving", byNoRoute: "no_route", byRefusal: "refused"}
	// endingCauses has the cause of each end of a session
	endingCauses = [...]string{handoff.Dropped: "dropped", handoff.Unused: "unused", handoff.Used: "used"}
)

// directCounts has how many attempts came to each result, and how many sessions to each end
type directCounts struct {
	results map[string]uint64
	endings [len(endingCauses)]uint64
	// limited counts the first messages of exchanges past the limits of handoff.Limit
	limited uint64
	// public counts the attempts at a public address, and spent those that failed without one since their node had its share
	public, spent uint64
}

// result names how a ended
func (a *directAttempt) result() string {
	switch {
	case a.held != nil:
		return resultSession
	case a.Answer != handoff.Addresses:
		return resultTurnedAway
	}
	return stopResults[a.why]
}

// starts records that a began, at the end that asks before its first message and at the one that answers once the other end proved itself
// the set's mu is held
func (d *direct) starts(a *directAttempt) {
	a.began = time.Now()
	d.client.events.Emit("handoff.attempt.started", directPath(a.Node, d.self()), slog.String("role", ikeRole(a.asks)))
}

// counts records the result of a, whose exchange is closed, unless a ended before it began, as one does each second while traffic goes to a node without a route
// the set's mu is held
func (d *direct) counts(a *directAttempt) {
	started, result := !a.began.IsZero(), a.result()
	if started || result == resultTurnedAway {
		d.counted.results[result]++
	}
	if a.Limited && result == stopResults[notStopped] {
		d.counted.spent++
		d.client.events.Emit("handoff.public.limited", directPath(a.Node, d.self()), slog.String("role", ikeRole(a.asks)))
	}
	if started {
		d.client.events.Emit("handoff.attempt.ended", directPath(a.Node, d.self()), slog.String("role", ikeRole(a.asks)), slog.String("result", result))
	}
}

// finishes has the table take the end of the session a led to, and records the first one
// the set's mu is held
func (d *direct) finishes(a *directAttempt, how handoff.Ending) {
	if d.table.End(a.held, how, d.now()) {
		d.counted.endings[how]++
		d.client.events.Emit("handoff.session.ended", directPath(a.Node, d.self()), slog.String("cause", endingCauses[how]))
	}
}

// taggedRequests counts the requests of attempts that reached the responder of configured sessions
func (d *direct) taggedRequests() *atomic.Uint64 {
	if d == nil {
		return nil
	}
	return &d.tagged
}

// render writes the metrics of attempts and direct sessions, and none for a node without them
func (d *direct) render(w io.Writer) {
	if d == nil {
		return
	}
	set := d.client.sessions
	set.mu.Lock()
	counted, held := d.counted, 0
	counted.results = maps.Clone(counted.results)
	for _, live := range set.live {
		if live.direct != nil {
			held++
		}
	}
	set.mu.Unlock()
	fmt.Fprint(w, "# HELP ranet3_handoff_sessions Direct sessions this node holds.\n")
	fmt.Fprint(w, "# TYPE ranet3_handoff_sessions gauge\n")
	fmt.Fprintf(w, "ranet3_handoff_sessions %d\n", held)
	fmt.Fprint(w, "# HELP ranet3_handoff_sessions_ended_total Direct sessions that ended, by cause.\n")
	fmt.Fprint(w, "# TYPE ranet3_handoff_sessions_ended_total counter\n")
	for how, cause := range endingCauses {
		fmt.Fprintf(w, "ranet3_handoff_sessions_ended_total{cause=%q} %d\n", cause, counted.endings[how])
	}
	fmt.Fprint(w, "# HELP ranet3_handoff_attempts_total Attempts at a direct session that ended, at either end, by result.\n")
	fmt.Fprint(w, "# TYPE ranet3_handoff_attempts_total counter\n")
	for _, result := range slices.Concat([]string{resultSession}, stopResults[:], []string{resultTurnedAway}) {
		fmt.Fprintf(w, "ranet3_handoff_attempts_total{result=%q} %d\n", result, counted.results[result])
	}
	fmt.Fprint(w, "# HELP ranet3_handoff_exchanges_limited_total Requests of other nodes for an exchange that the limits on key exchanges left unanswered.\n")
	fmt.Fprint(w, "# TYPE ranet3_handoff_exchanges_limited_total counter\n")
	fmt.Fprintf(w, "ranet3_handoff_exchanges_limited_total %d\n", counted.limited)
	fmt.Fprint(w, "# HELP ranet3_handoff_public_attempts_total Attempts at a public address that no link leads to, at either end.\n")
	fmt.Fprint(w, "# TYPE ranet3_handoff_public_attempts_total counter\n")
	fmt.Fprintf(w, "ranet3_handoff_public_attempts_total %d\n", counted.public)
	fmt.Fprint(w, "# HELP ranet3_handoff_public_limited_total Attempts that failed without a public address since their node had its share of the last hour, or since as many others as this node counts had one. A restart begins the count anew.\n")
	fmt.Fprint(w, "# TYPE ranet3_handoff_public_limited_total counter\n")
	fmt.Fprintf(w, "ranet3_handoff_public_limited_total %d\n", counted.spent)
	fmt.Fprint(w, "# HELP ranet3_handoff_tagged_requests_total Requests of attempts that no attempt of this node expected.\n")
	fmt.Fprint(w, "# TYPE ranet3_handoff_tagged_requests_total counter\n")
	fmt.Fprintf(w, "ranet3_handoff_tagged_requests_total %d\n", d.tagged.Load())
}
