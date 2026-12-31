// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"

	"ranet3.com/pkgs/ranet3/srv6"
)

// Neither nil steering nor a zero MTU tells whether the device moved.
type deviceBefore struct {
	steering *srv6.SteerTable
	mtu      int
	saved    bool
	resized  bool
}

// moveDevice marks the captured entries that the table of run lacks as leaving
// ahead of that table, which publishReload can put in as well.
func (c *Client) moveDevice(run *reloadRun) (refused, restoreErr error) {
	tun := run.tun
	c.leaveCaptured(tun.steering)
	if tun.to == tun.from {
		if run.table.final != nil && tun.tables {
			run.device = deviceBefore{steering: c.Mesh.Steering(), saved: true}
			c.Mesh.SetSteering(tun.steering)
		}
		return nil, nil
	}

	before := deviceBefore{steering: c.Mesh.Steering(), mtu: c.Mesh.MTU(), saved: true, resized: true}
	if refused = c.Mesh.SetMTU(tun.to, tun.steering); refused != nil {
		if current := c.Mesh.MTU(); before.mtu != 0 && current != 0 && current != before.mtu {
			if restoreErr = c.restoreDeviceMTU(before); restoreErr != nil {
				c.oweMTU()
			}
		}
		c.Mesh.SetSteering(before.steering)
		c.keepCaptured()
		return refused, restoreErr
	}
	run.device = before
	return nil, nil
}

func (c *Client) restoreDevice(run *reloadRun) error {
	defer c.keepCaptured()
	before := run.device
	run.device = deviceBefore{}
	if !before.saved {
		return nil
	}
	var err error
	if before.resized {
		if before.mtu == 0 {
			before.mtu = run.tun.from
		}
		if err = c.restoreDeviceMTU(before); err != nil {
			c.oweMTU()
		}
	}
	c.Mesh.SetSteering(before.steering)
	return err
}

// oweMTU has followExit ask the device again for the MTU that a refused change
// could not put back. The next reload plans from what the device runs. The
// caller holds reloadMu.
func (c *Client) oweMTU() {
	if c.requested.table == nil {
		return
	}
	now := c.Mesh.MTU()
	if now == 0 || now >= c.tunBudget {
		return
	}
	// A growth that waited before is past that MTU.
	c.tunWaits.CompareAndSwap(nil, &tunGrowth{mtu: c.tunBudget})
	c.tunBudget, c.steeringPending = now, true
	c.reread()
	c.noteExit()
}

func (c *Client) restoreDeviceMTU(before deviceBefore) error {
	if err := c.Mesh.SetMTU(before.mtu, before.steering); err != nil {
		return err
	}
	if c.Mesh.MTU() != before.mtu {
		return errors.New("the old tun mtu did not read back")
	}
	return nil
}
