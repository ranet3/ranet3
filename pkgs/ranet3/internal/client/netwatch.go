// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"ranet3.com/pkgs/ranet3/internal/kernel"
)

// networkSource is the host's network as this node follows it, kernel.NetworkWatch in production
type networkSource interface {
	Changes() <-chan kernel.NetworkChange
	State() (kernel.NetworkState, kernel.NetworkChange)
	Health() kernel.WatchHealth
	Snapshot() (kernel.NetworkState, kernel.NetworkChange, kernel.WatchHealth)
	HealthChanged() <-chan struct{}
	Close() error
}

// openNetwork opens the one network watch of this node, nil on a platform the kernel package reads no routes on
// watcher is darwin's reader of the watcher the underlay opened, which the watch takes over, and nil elsewhere
func openNetwork(host kernel.Host, mesh string, watcher kernel.Watcher) (networkSource, error) {
	watch, err := kernel.WatchNetwork(host, mesh, watcher)
	if errors.Is(err, kernel.ErrUnsupported) {
		slog.Info("this platform has no network watch, a moved host waits for each session's own liveness check")
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return watch, nil
}

// followNetwork acts on each change of the host's network until ctx ends
// the route reconciler is handed every change, since the rules of cap.exit follow the links, and the antispoof filter runs a pass for each, since its carve-outs do
// when a default or an address moves, the underlay's selection reads the routes again first, so what is sent after the hub counts the change names no interface chosen before it, unless that read fails
// the hub then counts the change, so earlier answers no longer establish NAT and earlier questions cannot update the observation
// it then closes every socket connected to one peer, since each keeps a source the host may have lost or the route no longer picks
// it counts once more after the closes, since a question sent during them may have left by such a socket
// after that, the client asks each live session to prove its path, and every dialer comes round at once
// a dialer that finds its session healthy stands down as it does after any wake
// a link that comes or goes alone moves no session's path, so a container starting costs no probe
// direct sessions follow every change, since each keeps to one address of one link
func (c *Client) followNetwork(ctx context.Context) {
	failing := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.network.HealthChanged():
			if health := c.network.Health(); health.Failing() != failing {
				failing = health.Failing()
				c.events.Emit("network.read", "", readAttrs(health)...)
			}
		case change := <-c.network.Changes():
			if wake := c.reconcilerNow().Network; wake != nil {
				wake(change)
			}
			c.wakeBorder()
			c.sessions.direct.networkChanged()
			probed, woken := 0, 0
			if slices.ContainsFunc(change.Families(), kernel.FamilyChange.PathMoved) {
				if c.selection != nil {
					c.selection.Refresh()
				}
				c.hub.NetworkChanged()
				probed = len(c.sessions.matching("", true, c.sessions.startProbe))
				dialers := c.matchingDialers("", true)
				c.wakeDialers(dialers)
				woken = len(dialers)
				slog.Info("the host's network changed, every session probed and every dialer woken", "probed", probed, "woken", woken)
			}
			c.events.Emit("network.changed", "", append(changeAttrs(change), slog.Int("probed", probed), slog.Int("woken", woken))...)
		}
	}
}

// wakeBorder asks the antispoof filter for a pass, which joins one already asked for
func (c *Client) wakeBorder() {
	select {
	case c.borderNetwork <- struct{}{}:
	default:
	}
}

// networkState is the host's network as the watch last read it, the zero state where no watch runs
func (c *Client) networkState() kernel.NetworkState {
	if c.network == nil {
		return kernel.NetworkState{}
	}
	state, _ := c.network.State()
	return state
}

// readAttrs says whether the watch's reads fail, how many in a row and the last error, which is empty while they succeed
func readAttrs(health kernel.WatchHealth) []slog.Attr {
	err := ""
	if health.Err != nil {
		err = health.Err.Error()
	}
	return []slog.Attr{slog.Bool("failing", health.Failing()), slog.Int("failures", health.Failures), slog.String("err", err)}
}

// changeAttrs names what moved in each family that moved, the default with what it was, the addresses added and removed, and the links added, removed and replaced under their name or whose prefixes, far ends or neighbors' networks moved
func changeAttrs(change kernel.NetworkChange) []slog.Attr {
	var attrs []slog.Attr
	for _, family := range change.Families() {
		name := string(family.Family)
		if family.DefaultMoved() {
			attrs = append(attrs, slog.String(name+"_default", netmonDefault(family.DefaultAfter).String()),
				slog.String(name+"_default_was", netmonDefault(family.DefaultBefore).String()))
		}
		if len(family.Added) > 0 {
			attrs = append(attrs, slog.String(name+"_added", joinAddrs(family.Added)))
		}
		if len(family.Removed) > 0 {
			attrs = append(attrs, slog.String(name+"_removed", joinAddrs(family.Removed)))
		}
		added, removed, changed := linkMoves(family.LinksBefore, family.LinksAfter)
		for _, moved := range []struct {
			key   string
			names []string
		}{{"_links_added", added}, {"_links_removed", removed}, {"_links_changed", changed}} {
			if len(moved.names) > 0 {
				attrs = append(attrs, slog.String(name+moved.key, strings.Join(moved.names, " ")))
			}
		}
	}
	return attrs
}

// linkMoves names the links that came, those that went and those that another interface replaced under their name or whose prefixes, far ends or neighbors' networks moved, each sorted
func linkMoves(before, after []kernel.Link) (added, removed, changed []string) {
	was := make(map[string]kernel.Link, len(before))
	for _, link := range before {
		was[link.Name] = link
	}
	for _, link := range after {
		old, ok := was[link.Name]
		switch {
		case !ok:
			added = append(added, link.Name)
		case old.Index != link.Index || !slices.Equal(old.Prefixes, link.Prefixes) || !slices.Equal(old.Peers, link.Peers) || !slices.Equal(old.OnLink, link.OnLink):
			changed = append(changed, link.Name)
		}
		delete(was, link.Name)
	}
	return added, slices.Sorted(maps.Keys(was)), changed
}

func joinAddrs(addresses []netip.Addr) string {
	words := make([]string, len(addresses))
	for i, address := range addresses {
		words[i] = address.String()
	}
	return strings.Join(words, " ")
}
