// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"fmt"
	"log/slog"
	"math"
	"runtime/debug"
	"sync"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/transport"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// budgeted is an exit sized within a memory budget B, which shares Go's memory limit L with the node's own heap N
type budgeted interface {
	// MemoryLimit is the L that holds the exit's budget twice, live and as the collector's headroom, beside node bytes of the node's own heap: 2B + N
	MemoryLimit(node int64) int64
}

// memoryLimit is Go's memory limit as the node holds it beside a budgeted exit
type memoryLimit struct {
	mu sync.Mutex
	// given is sampled only after acquiring the process lease
	given int64
	// node is N as last weighed, and set is the last limit this node installed until it stops
	node, set int64
	// stopped is the exit's Run ended, after which the node sets no limit
	stopped bool
}

// ErrMemoryLimitLeased refuses a second budgeted exit while one holds the process limit
var ErrMemoryLimitLeased = errors.New("egress: another node holds the Go memory limit")

// memoryLease holds one node's sample and settings until its exit stops
var memoryLease struct {
	mu    sync.Mutex
	owner *memoryLimit
}

func (c *Client) acquireMemoryLimit() error {
	c.memory.mu.Lock()
	defer c.memory.mu.Unlock()
	memoryLease.mu.Lock()
	defer memoryLease.mu.Unlock()
	if memoryLease.owner == &c.memory {
		return nil
	}
	if memoryLease.owner != nil {
		return ErrMemoryLimitLeased
	}
	if c.memory.stopped {
		return errors.New("egress: the node's exit has stopped")
	}
	memoryLease.owner = &c.memory
	c.memory.given = debug.SetMemoryLimit(-1)
	return nil
}

// givenLimit reports a foreign change without mistaking it for this node's setting
// memoryLease.mu must be held
func (m *memoryLimit) givenLimit(current int64) int64 {
	if memoryLease.owner == m && m.set != 0 && current != m.set {
		return current
	}
	return m.given
}

// unlimited is whether no limit was given, math.MaxInt64 and a limit of zero or less read as none
func unlimited(given int64) bool {
	return given <= 0 || given == math.MaxInt64
}

// NodeHeap is N, the most Go heap the node holds outside an exit: transport.HeldBytes for each session config and the trust document allow at once, the receive storage one mux's batches hold, at most the hub's receive ceiling for all of them, and the mesh's pools
// the socket buffers are the kernel's and not in it
func (c *Client) NodeHeap() int64 {
	view := c.serving.Load()
	return nodeHeap(view.cfg, view.index, c.Mesh, c.hub.ReceiveStorage().Ceiling)
}

func nodeHeap(cfg *config.Config, x *trustdoc.Index, mesh *netstack.Mesh, received int64) int64 {
	return min(int64(pathCeiling(cfg, x))*transport.HeldBytes, received) + mesh.PoolBytes()
}

// pathCeiling is the most sessions cfg and x allow at once, one a path: each local endpoint with each endpoint of every other node x names where link.listen is on, since any of them may dial in, else the paths this node dials
func pathCeiling(cfg *config.Config, x *trustdoc.Index) int {
	if !cfg.Link.Listen {
		return len(dials(cfg, x))
	}
	remote := 0
	for _, node := range x.Nodes() {
		if node != cfg.Node {
			remote += len(x.Targets(node))
		}
	}
	return len(cfg.Link.Endpoints) * remote
}

// GivenMemoryLimit acquires the process lease before sampling the external Go limit
// an exit's budget reads it beside NodeHeap
func (c *Client) GivenMemoryLimit() (int64, error) {
	if err := c.acquireMemoryLimit(); err != nil {
		return 0, err
	}
	c.memory.mu.Lock()
	defer c.memory.mu.Unlock()
	if unlimited(c.memory.given) {
		return math.MaxInt64, nil
	}
	return c.memory.given, nil
}

// weigh takes N again and holds L = 2B + N for exit
// where no external limit is in force, the node sets L, so a reload that changes N sets L again
// where one was, an N past what the exit's budget leaves of it is accepted, logged and recorded as daemon.memory, since the exit was sized at its start and a restart applies the new N
func (c *Client) weigh(exit budgeted, during string) {
	node := c.NodeHeap()
	c.memory.mu.Lock()
	defer c.memory.mu.Unlock()
	memoryLease.mu.Lock()
	defer memoryLease.mu.Unlock()
	if c.memory.stopped || memoryLease.owner != &c.memory {
		return
	}
	c.memory.node = node
	current := debug.SetMemoryLimit(-1)
	if c.memory.set != 0 && current != c.memory.set {
		return
	}
	given := c.memory.given
	if unlimited(given) {
		c.memory.set = exit.MemoryLimit(node)
		debug.SetMemoryLimit(c.memory.set)
		return
	}
	if room := given - exit.MemoryLimit(0); node > room {
		slog.Warn(fmt.Sprintf("%s: the node's own heap of %d bytes is past the %d Go's memory limit of %d leaves it beside the exit's budget, until a restart sizes the exit again", during, node, room, given))
		c.events.Emit("daemon.memory", "", slog.Int64("limit", given), slog.Int64("node", node), slog.Int64("room", room))
	}
}

// reweigh weighs the exit again where it is budgeted, as a reload does
func (c *Client) reweigh() {
	if exit := c.exit.Load(); exit != nil {
		if b, ok := (*exit).(budgeted); ok {
			c.weigh(b, "reload")
		}
	}
}

// ExitStopped marks the exit stopped, so no reload sets another limit for it
// it resets the owned limit only if it still matches at the read
// SetMemoryLimit cannot protect a foreign writer racing that read and reset
func (c *Client) ExitStopped() {
	c.memory.mu.Lock()
	defer c.memory.mu.Unlock()
	memoryLease.mu.Lock()
	defer memoryLease.mu.Unlock()
	c.memory.stopped = true
	if memoryLease.owner == &c.memory {
		if c.memory.set != 0 && debug.SetMemoryLimit(-1) == c.memory.set {
			debug.SetMemoryLimit(math.MaxInt64)
		}
		memoryLease.owner = nil
	}
	c.memory.set = 0
}

// memoryReading is Go's memory limit beside exit as a debug read reports it: L in force, given or set by the node, zero once the node holds none, N as last weighed, and L - 2B, what the exit's budget leaves the node
func (c *Client) memoryReading(exit budgeted) *control.EgressMemory {
	c.memory.mu.Lock()
	defer c.memory.mu.Unlock()
	memoryLease.mu.Lock()
	defer memoryLease.mu.Unlock()
	current := debug.SetMemoryLimit(-1)
	given := c.memory.givenLimit(current)
	reading := &control.EgressMemory{Node: c.memory.node}
	if memoryLease.owner == &c.memory && c.memory.set != 0 && current == c.memory.set {
		reading.Limit = c.memory.set
	} else if !unlimited(given) {
		reading.Limit, reading.Given = given, true
	}
	if reading.Limit != 0 {
		reading.Room = reading.Limit - exit.MemoryLimit(0)
	}
	return reading
}
