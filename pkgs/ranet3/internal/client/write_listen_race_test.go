// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"runtime"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/control"
)

func TestResponderEnableAfterListenStopsIsRefused(t *testing.T) {
	node := &listenNode{name: "n", listen: true}
	listenMesh(t, node)
	c := node.client
	c.syncResponder()
	if c.responder == nil {
		t.Fatal("the responder never started")
	}
	if _, err := c.SetSubsystem(context.Background(), control.SubsystemResponder, false); err != nil {
		t.Fatal(err)
	}

	c.reloadMu.Lock()
	c.runningMu.Lock()
	released := false
	defer func() {
		if !released {
			c.runningMu.Unlock()
			c.reloadMu.Unlock()
		}
	}()
	type answer struct {
		result control.Result
		err    error
	}
	done := make(chan answer, 1)
	go func() {
		result, err := c.SetSubsystem(context.Background(), control.SubsystemResponder, true)
		done <- answer{result, err}
	}()
	// the blocked write lets the reload finish before the enable decision
	waitFor(t, convergeBudget, "enable to reach the locked decision", func() bool {
		var stacks [1 << 20]byte
		n := runtime.Stack(stacks[:], true)
		for frame := range strings.SplitSeq(string(stacks[:n]), "\n\n") {
			if strings.Contains(frame, "write_listen_race_test.go") &&
				strings.Contains(frame, "(*Client).SetSubsystem") &&
				strings.Contains(frame, "sync.(*Mutex).Lock") {
				return true
			}
		}
		return false
	})

	// reload publishes link.listen off and stops the listener while it holds reloadMu
	cfg := *c.config()
	cfg.Link.Listen = false
	setServingConfig(c, &cfg)
	c.syncResponder()
	c.runningMu.Unlock()
	c.reloadMu.Unlock()
	released = true

	got := <-done
	if got.err == nil || !strings.Contains(got.err.Error(), "link.listen") || len(got.result.Acted) != 0 {
		t.Errorf("enable after listen stopped answered %+v, %v", got.result, got.err)
	}
	if c.responder != nil || c.subsystemRunning(control.SubsystemResponder) {
		t.Error("enable claimed a responder after the listener stopped")
	}
}
