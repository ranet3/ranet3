// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

type secondSkipAdd struct {
	route Route
	err   error
	reads int
}

type secondSkipPlatform struct {
	*routePlatform
	t            *testing.T
	r            *Reconciler
	socket       *fakeRouteSocket
	reads, dumps int
	adds         []secondSkipAdd
}

func secondSkipSetup(t *testing.T) *secondSkipPlatform {
	t.Helper()
	r, _, _ := harness(t, Table{})
	plat, socket := testPlatform(t, r.table, r.rt)
	p := &secondSkipPlatform{routePlatform: plat, t: t, r: r, socket: socket}
	r.use(p)
	return p
}

func (p *secondSkipPlatform) Routes() ([]Route, error) {
	p.dumps++
	routes, err := p.ownedRoutes(dumpRIB(p.t))
	if got, ok := p.sampledAddrs(); ok || got != nil || p.reads != 1 {
		p.t.Fatalf("after route dump, sample %v, present %v, address reads %d", got, ok, p.reads)
	}
	return routes, err
}

func (p *secondSkipPlatform) AddRoute(r Route) error {
	if len(p.adds) == 0 && (p.dumps != 1 || p.reads != 1) {
		p.t.Fatalf("before first add %s, route dumps %d, address reads %d", r, p.dumps, p.reads)
	}
	err := p.routePlatform.AddRoute(r)
	if err != nil && !errors.Is(err, errRouteSkipped) {
		if got, ok := p.sampledAddrs(); ok || got != nil {
			p.t.Fatalf("add %s failed with %v but left sample %v, present %v", r, err, got, ok)
		}
	}
	p.adds = append(p.adds, secondSkipAdd{r, err, p.reads})
	return err
}

func secondSkipSnapshot[T any](_ func([]T, passNetwork, bool) []Route, n int) []T {
	return make([]T, n)
}

func secondSkipPass(t *testing.T, p *secondSkipPlatform, first, second netip.Prefix, failure error, want ...secondSkipAdd) (bool, string) {
	t.Helper()
	p.reads, p.dumps, p.adds = 0, 0, nil
	p.addrs = func() ([]netip.Prefix, error) {
		p.reads++
		switch {
		case p.reads == 1:
			return []netip.Prefix{first}, nil
		case p.reads == 2 && failure != nil:
			return nil, failure
		default:
			return []netip.Prefix{second}, nil
		}
	}
	r := p.r
	held, listed, err := r.applyAddresses()
	if err != nil || !listed || !slices.Equal(held, []netip.Prefix{first}) || p.reads != 1 {
		t.Fatalf("first listing %v, listed %v, reads %d, error %v", held, listed, p.reads, err)
	}
	r.bare, r.tun = bareFamilies(held), held
	snapshot := secondSkipSnapshot(r.projected, len(want))
	routes := make([]Route, len(want))
	for i, add := range want {
		routes[i] = add.route
		snapshot[i].Destination, snapshot[i].Source = add.route.Destination, add.route.Source
	}
	desired := r.projected(snapshot, passNetwork{}, false)
	if !slices.Equal(desired, routes) {
		t.Fatalf("projected %v, want %v", desired, routes)
	}
	input := &routeInput{bare: r.bare, listed: listed}
	evaluated, err := r.applyRoutes(desired, nil, input, nil)
	if len(p.adds) != len(want) {
		t.Fatalf("issued %v, want adds for %v", p.adds, routes)
	}
	if failure != nil {
		failed := want[0].route
		if !errors.Is(err, failure) || errors.Is(err, errRouteSkipped) ||
			err.Error() != fmt.Sprintf("add route %s: %v", failed, failure) || !slices.Equal(r.unanswered, []Route{failed}) {
			t.Fatalf("failed add %s returned %v, unanswered %v", failed, err, r.unanswered)
		}
	} else if err != nil || len(r.unanswered) != 0 {
		t.Fatalf("apply %v returned %v, unanswered %v", desired, err, r.unanswered)
	}
	got, ok := p.sampledAddrs()
	if !ok || !slices.Equal(got, []netip.Prefix{second}) || p.reads != want[len(want)-1].reads || p.dumps != 1 {
		t.Fatalf("cached %v, present %v, reads %d, dumps %d", got, ok, p.reads, p.dumps)
	}
	added, skipped := 0, 0
	for i, add := range p.adds {
		if add != want[i] {
			t.Fatalf("add %s returned %#v after %d reads, want %s returning %#v after %d",
				add.route, add.err, add.reads, want[i].route, want[i].err, want[i].reads)
		}
		switch add.err {
		case nil:
			added++
		case omitNonlocal:
			skipped++
			if !errors.Is(add.err, errRouteSkipped) || errors.Unwrap(add.err) != errRouteSkipped || add.err.Error() != errRouteSkipped.Error() {
				t.Fatalf("nonlocal add %s returned %T %v, unwraps to %v", add.route, add.err, add.err, errors.Unwrap(add.err))
			}
		}
		if r.installed[add.route] != (add.err == nil) || r.refused.last[add.route] != (add.err == omitNonlocal) {
			t.Fatalf("after add %s, installed %v, refused %v", add.route, r.installed, r.refused.last)
		}
	}
	s := r.routePass
	if s.Desired != len(want) || s.Added != added || s.Installed != added || s.Skipped != skipped || s.Removed != 0 ||
		len(r.installed) != added || len(p.scoped) != added || len(p.socket.sent) != added {
		t.Fatalf("after %v, stats %+v, installed %v, scoped %v, writes %d", desired, s, r.installed, p.scoped, len(p.socket.sent))
	}
	return evaluated, input.pending
}

func TestExitSkipSecond(t *testing.T) {
	outside := prefix("2001:db8:1:0:1::7/64")
	local := prefix("2001:db8:1::7/64")
	first := Route{Destination: prefix("2001:db8:2::/64"), Source: prefix("2001:db8:1::/80"), Metric: defaultIPv6Metric}
	next := first
	next.Destination = prefix("2001:db8:3::/64")
	other := Route{Destination: prefix("2001:db8:4::/64"), Source: prefix("2001:db8:5::/64"), Metric: defaultIPv6Metric}

	t.Run("failed lookup retries on next add and caches success", func(t *testing.T) {
		p := secondSkipSetup(t)
		failure := errors.New("second address listing failed")
		ok, pending := secondSkipPass(t, p, outside, outside, failure,
			secondSkipAdd{first, failure, 2}, secondSkipAdd{next, omitNonlocal, 3}, secondSkipAdd{other, omitNonlocal, 3})
		if !ok || pending != "" {
			t.Fatalf("after lookup error on %s and retry on %s, evaluated %v, pending %q", first, next, ok, pending)
		}
	})

	t.Run("shared network skips until second listing finds local host", func(t *testing.T) {
		p := secondSkipSetup(t)
		var warnings strings.Builder
		defer slog.SetDefault(slog.Default())
		slog.SetDefault(slog.New(slog.NewTextHandler(&warnings, &slog.HandlerOptions{Level: slog.LevelWarn})))
		for i := range 2 {
			ok, pending := secondSkipPass(t, p, outside, outside, nil, secondSkipAdd{first, omitNonlocal, 2})
			if !ok || pending != "" {
				t.Fatalf("pass %d for %s, evaluated %v, pending %q", i+1, first, ok, pending)
			}
			log := warnings.String()
			if strings.Count(log, "\n") != 1 || !strings.Contains(log, "no address of ours falls inside the source prefix") ||
				!strings.Contains(log, first.Destination.String()) || !strings.Contains(log, first.Source.String()) {
				t.Fatalf("pass %d for %s, want one warning across passes, got %q", i+1, first, log)
			}
		}
		ok, pending := secondSkipPass(t, p, outside, local, nil, secondSkipAdd{first, nil, 2})
		if !ok || pending != "" || p.scoped[first.Destination] != first.Source || strings.Count(warnings.String(), "\n") != 1 {
			t.Fatalf("local add %s, evaluated %v, pending %q, scoped %v, warnings %q", first, ok, pending, p.scoped, warnings.String())
		}
		messages := p.socket.messages(t)
		if len(messages) != 1 {
			t.Fatalf("local add %s wrote %d messages", first, len(messages))
		}
		m := messages[0]
		dst, valid := dumpedPrefix(m)
		if !valid || dst != first.Destination || m.Type != unix.RTM_ADD || m.Flags != unix.RTF_UP|unix.RTF_STATIC|unix.RTF_IFSCOPE {
			t.Fatalf("local add %s wrote %+v, destination %v", first, m, dst)
		}
		gateway, link := m.Addrs[unix.RTAX_GATEWAY].(*route.LinkAddr)
		if m.Index != testIndex || !link || gateway.Index != testIndex {
			t.Fatalf("local add %s used index %d and gateway %+v", first, m.Index, m.Addrs[unix.RTAX_GATEWAY])
		}
	})

	t.Run("lost host stays pending through later nonlocal skip", func(t *testing.T) {
		p := secondSkipSetup(t)
		lost := secondSkipAdd{first, omitNonlocal, 2}
		ok, reason := secondSkipPass(t, p, local, outside, nil, lost)
		if ok || reason == "" {
			t.Fatalf("lost %s for %s, evaluated %v, pending %q", local, first, ok, reason)
		}
		ok, pending := secondSkipPass(t, p, local, outside, nil, lost, secondSkipAdd{other, omitNonlocal, 2})
		if ok || pending != reason {
			t.Fatalf("after %s followed by %s, evaluated %v, pending %q, want %q", first, other, ok, pending, reason)
		}
	})
}
