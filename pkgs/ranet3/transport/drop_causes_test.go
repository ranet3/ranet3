// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package transport

import (
	"encoding/json"
	"testing"

	"ranet3.com/pkgs/ranet3/control"
)

// each cause a drop is counted under carries one label, the same in the drop's log line, in the cause label of the metric and in the field of the status JSON, which read Dropped through control.ReceiveDropped
func TestDropCauseLabelsAgreeWithStatusAndMetrics(t *testing.T) {
	for cause := range dropCauseCount {
		h := &Hub{}
		h.dropped[cause].Add(uint64(cause) + 1)
		status := control.ReceiveDropped(h.Dropped())
		var named []string
		for _, drop := range status.Causes() {
			if drop.Datagrams != 0 {
				named = append(named, drop.Label)
			}
		}
		encoded, err := json.Marshal(status)
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]uint64
		if err := json.Unmarshal(encoded, &fields); err != nil {
			t.Fatal(err)
		}
		if len(named) != 1 || named[0] != dropCauses[cause] || len(fields) != int(dropCauseCount) || fields[dropCauses[cause]] != uint64(cause)+1 {
			t.Errorf("the log names cause %d %s, the metric labels it %v and the status JSON reads %s", cause, dropCauses[cause], named, encoded)
		}
	}
}
