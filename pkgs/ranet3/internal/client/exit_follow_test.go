// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build (linux && !android) || (darwin && !ios)

package client

import (
	"context"
	"testing"
)

// followsExit runs the loop that has c's tun follow the exit asked for, for a lab that runs no more of the client. A start with an exit chosen, one
// whose choice is held and one that finds what an earlier exit can have left refuse a default until that loop has read the first pass, or has found
// no reconciler that takes tables
func followsExit(t *testing.T, c *Client) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.followExit(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
}
