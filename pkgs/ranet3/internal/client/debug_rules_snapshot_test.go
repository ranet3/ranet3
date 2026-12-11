// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/kernel"
)

func TestDebugRulesPairsLookupsWithSteeringFromOnePass(t *testing.T) {
	c := testClient(t)
	pass := 0
	c.SetReconciler(Reconciler{
		Status: func() control.KernelStatus {
			return control.KernelStatus{
				PassAt:   time.Unix(int64(pass+1), 0),
				ExitPath: &control.KernelExitPath{State: []string{"up", "down"}[pass]},
			}
		},
		Lookups: func() []kernel.Lookup {
			current := pass
			if pass == 0 {
				pass = 1
			}
			return []kernel.Lookup{{Family: kernel.FamilyIPv4, Answer: []string{"old route", "new route"}[current]}}
		},
	})
	info := c.DebugRules()
	if len(info.Lookups) != 1 || info.Steered == nil || info.Lookups[0].Answer != "new route" || info.Steered.State != "down" {
		t.Errorf("the reply pairs lookups %+v with steering %+v, want the second pass", info.Lookups, info.Steered)
	}
}
