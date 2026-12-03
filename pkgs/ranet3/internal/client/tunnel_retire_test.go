// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"testing"

	"ranet3.com/pkgs/ranet3/esp"
)

func TestReservedBatchRefusesRetiredSA(t *testing.T) {
	for _, reinstall := range []bool{false, true} {
		t.Run(map[bool]string{false: "retired", true: "same SPI reinstalled"}[reinstall], func(t *testing.T) {
			tun := &tunnel{replayWindow: 64}
			child := tunnelChild(31)
			if err := tun.install(child); err != nil {
				t.Fatal(err)
			}
			seal, err := tun.reserve(1)
			if err != nil {
				t.Fatal(err)
			}
			if err := tun.retire(child.LocalSPI); err != nil {
				t.Fatal(err)
			}
			if reinstall {
				if err := tun.install(child); err != nil {
					t.Fatal(err)
				}
			}
			packets, err := seal([][]byte{{1}}, []byte{esp.NextHeaderIPv4}, nil)
			if !errors.Is(err, errNoChildSA) || len(packets) != 0 {
				t.Fatalf("retired reservation sealed %d packets with error %v", len(packets), err)
			}
		})
	}
}
