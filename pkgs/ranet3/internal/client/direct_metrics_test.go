// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/babel"
)

// a session that is forbidden counts under a cause of its own and starts no hold
func TestMetricsCountForbiddenDirectSessions(t *testing.T) {
	c := testClient(t)
	h := c.speaker.AddDirectPeer(sinkPeer(t, "direct"), directThird)
	t.Cleanup(h.Close)
	for _, count := range []string{"0", "1"} {
		var out strings.Builder
		c.Metrics(&out)
		for _, line := range []string{`ranet3_handoff_signaled_total{cause="session_forbidden"} ` + count, "ranet3_handoff_holddowns_total 0"} {
			if !strings.Contains(out.String(), "\n"+line+"\n") {
				t.Errorf("missing metric %s", line)
			}
		}
		h.Unselect(babel.SessionForbidden)
	}
}
