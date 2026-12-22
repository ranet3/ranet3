// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"time"
)

// The caller holds waitMu.
func (c *Client) wakeTableWriters() {
	if c.tableWriters != nil {
		close(c.tableWriters)
		c.tableWriters = nil
	}
}

// admitTable returns with reloadMu held on success. The caller may pass
// release to a continuation. The last owner must call it exactly once
// before unlocking reloadMu, even if it abandons the change with an answer unread.
func (c *Client) admitTable(ctx context.Context, end time.Time, stopping, pending string, late error) (release func(), err error) {
	var interrupted <-chan struct{}
	checkPriority := func(wait <-chan struct{}) error {
		c.waitMu.Lock()
		defer c.waitMu.Unlock()
		// A priority caller can finish before we regain reloadMu.
		// Only an interruption detaches the channel we waited on.
		if c.yields > 0 || interrupted != nil && interrupted != c.tableWriters {
			return errYielded
		}
		if wait != nil {
			if c.tableWriters == nil {
				c.tableWriters = make(chan struct{})
			}
			interrupted = c.tableWriters
		}
		return nil
	}
	reserve := func() (func(), <-chan struct{}, error) {
		if err := c.refuseWhileStopping(stopping); err != nil {
			return nil, nil, err
		}
		if err := c.refuseWhilePending(pending); err != nil {
			return nil, nil, err
		}
		if err := context.Cause(ctx); err != nil {
			return nil, nil, err
		}
		if !time.Now().Before(end) {
			return nil, nil, late
		}
		if err := checkPriority(nil); err != nil {
			return nil, nil, err
		}
		if r := c.reconcilerNow(); r.Reserve != nil {
			return r.Reserve()
		}
		return func() {}, nil, nil
	}
	validate := func(wait <-chan struct{}) error {
		// A successful writer is admitted at this sample. While we
		// hold reloadMu, yields cannot decrease.
		if !time.Now().Before(end) {
			return late
		}
		if err := context.Cause(ctx); err != nil {
			return err
		}
		if err := c.refuseWhileStopping(stopping); err != nil {
			return err
		}
		return checkPriority(wait)
	}

	for {
		c.reloadMu.Lock()
		release, wait, err := reserve()
		if err == nil {
			err = validate(wait)
		}
		if err != nil {
			if release != nil {
				release()
			}
			c.reloadMu.Unlock()
			return nil, err
		}
		if wait == nil {
			// Whether the last change is settled decides how the next one goes in.
			c.publishExit(c.readExit())
			return release, nil
		}
		c.reloadMu.Unlock()

		timer := time.NewTimer(time.Until(end))
		select {
		case <-wait:
		case <-interrupted:
			err = errYielded
		case <-ctx.Done():
			err = context.Cause(ctx)
		case <-timer.C:
			err = late
		}
		timer.Stop()
		if err != nil {
			return nil, err
		}
	}
}
