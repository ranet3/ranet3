// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"slices"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/ike"
)

func TestProbeRefusalsNeverReachSessions(t *testing.T) {
	c := writable(t)
	gateway, inbound := &ike.Session{}, &ike.Session{}
	c.sessions.adoptPreferred(t, "example/gateway:1@0", gateway, true, nil)
	c.sessions.adoptPreferred(t, "example/inbound:1@0", inbound, true, nil)
	var probed []*ike.Session
	c.sessions.probe = func(sess *ike.Session) { probed = append(probed, sess) }
	result, err := c.DebugProbe(context.Background(), "gateway", false)
	if err != nil || !slices.Equal(probed, []*ike.Session{gateway}) || !slices.Equal(result.Acted, []string{"example/gateway:1@0"}) {
		t.Fatalf("accepted probe reached %v and acted on %v (err %v), want gateway alone", probed, result.Acted, err)
	}
	probed = nil

	refused := []struct {
		name string
		peer string
		all  bool
		down bool
	}{
		{"peer and every session", "gateway", true, false},
		{"neither peer nor every session", "", false, false},
		{"peer with no session", "nobody", false, false},
		{"node down", "gateway", false, true},
	}
	for _, ask := range refused {
		t.Run(ask.name, func(t *testing.T) {
			if ask.down {
				since := time.Now()
				c.downSince.Store(&since)
			}
			before := len(recorded(c.events, "control.verb"))
			result, err := c.DebugProbe(context.Background(), ask.peer, ask.all)
			if err == nil {
				t.Fatalf("probe of %q with all=%v while down=%v succeeded: %+v", ask.peer, ask.all, ask.down, result)
			}
			if len(result.Acted) != 0 || len(result.Missed) != 0 || len(probed) != 0 {
				t.Errorf("refused probe acted on %v, missed %v, and called the hook on %d sessions", result.Acted, result.Missed, len(probed))
			}
			verbs := recorded(c.events, "control.verb")
			if len(verbs) != before+1 {
				t.Fatalf("refused probe recorded %d new verbs, want one", len(verbs)-before)
			}
			if event := verbs[before]; event.Peer != "" || event.Attrs["verb"] != "probe" || event.Attrs["err"] != err.Error() {
				t.Errorf("refused probe recorded an acted session or missed its error: %+v", event)
			}
		})
	}
}
