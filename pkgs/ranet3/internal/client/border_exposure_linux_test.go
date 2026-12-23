// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package client

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

// exposure judges a node whose filter and reconciler are stand-ins. The none
// sets are those the client derives for each request the filter takes, and
// the reconciler routes a destination once it holds a table whose
// cap.table.sourced covers it. A destination is exposed where the reconciler
// routes it while the none sets hold it, or while no request read back
// without it.
type exposure struct {
	target                [2]netip.Addr
	none, excluded, armed [2]bool
	exposed               [2]bool
	history               []string
}

func (e *exposure) step(event string) {
	e.history = append(e.history, fmt.Sprintf("%s none=%v excluded=%v routed=%v", event, e.none, e.excluded, e.armed))
	for i := range e.target {
		if e.armed[i] && (e.none[i] || !e.excluded[i]) {
			e.exposed[i] = true
		}
	}
}

// filter takes the none sets of a request that read back
func (e *exposure) filter(none []egress.Range) {
	for i, ip := range e.target {
		e.none[i] = slices.ContainsFunc(none, func(r egress.Range) bool { return !ip.Less(r.First) && !r.Last.Less(ip) })
		e.excluded[i] = !e.none[i]
	}
	e.step("filter")
}

// table takes the table the reconciler holds
func (e *exposure) table(table kernel.Table) {
	for i, ip := range e.target {
		e.armed[i] = table.Sourced != nil && slices.ContainsFunc(table.Sourced.To, func(to schema.Prefix) bool { return to.Prefix.Contains(ip) })
	}
	e.step("table")
}

// exposureFilter is the antispoof filter as a reload drives it. Its host reads
// each request back with the none sets the client derives for it, but for the
// request numbered unread where that is set: the filter keeps that one, and
// the host's sets stay as they were.
type exposureFilter struct {
	*borderRecord
	sets          func(*egress.Border) egress.BorderSets
	trace         *exposure
	taken, unread int
}

func (f *exposureFilter) Apply(ctx context.Context, cfg egress.Border) error {
	f.mu.Lock()
	f.border = cfg
	f.taken++
	unread := f.taken == f.unread
	f.mu.Unlock()
	if unread {
		f.trace.step("unread")
		return errors.New("the host did not read the request back")
	}
	f.trace.filter(f.sets(&cfg).None)
	return ctx.Err()
}

// A reload never has the reconciler route a destination the none sets hold,
// or that no request of the filter's read back without, whichever way the
// overlay and the sourced key move between two LANs of a none class, each
// learned or held unreachable. That holds as well where the host does not read
// one of the reload's requests back: the node stops, and a request ahead of the
// table hands the reconciler none.
func TestReloadRoutesNoDestinationTheNoneSetsHold(t *testing.T) {
	first, second, spare := schema.MustPrefix("3fff:10:2::/96"), schema.MustPrefix("3fff:10:3::/96"), schema.MustPrefix("3fff:10:4::/96")
	type policy struct {
		inside   []schema.Prefix
		selected schema.Prefix
	}
	configure := func(cfg *config.Config, p policy) {
		cfg.Overlay = append([]schema.Prefix{schema.MustPrefix("3fff:20::/64")}, p.inside...)
		cfg.Cap.Table = &kernel.Table{ID: 200, Proto: kernel.DefaultProtocol, Sourced: &kernel.Sourced{To: []schema.Prefix{p.selected}, ID: 201}, Reconcile: schema.Duration(time.Minute)}
	}
	none := func(p policy) [2]bool {
		return [2]bool{slices.Contains(p.inside, first), slices.Contains(p.inside, second)}
	}
	routed := func(p policy) [2]bool { return [2]bool{p.selected == first, p.selected == second} }
	// an entry the mesh holds unreachable keeps its LAN out of the none sets as a learned one does
	for held, entry := range map[string]*netstack.Peer{"learned": {ID: "example/lan"}, "unreachable": netstack.Unreachable} {
		t.Run(held, func(t *testing.T) {
			for name, move := range map[string][2]policy{
				"nothing":                   {{[]schema.Prefix{first}, second}, {[]schema.Prefix{first}, second}},
				"overlay alone":             {{[]schema.Prefix{first}, second}, {nil, second}},
				"key alone":                 {{[]schema.Prefix{first}, second}, {[]schema.Prefix{first}, spare}},
				"key onto a LAN outside":    {{nil, second}, {nil, first}},
				"LAN entering the overlay":  {{nil, second}, {[]schema.Prefix{second}, spare}},
				"LAN leaving the overlay":   {{[]schema.Prefix{first}, second}, {nil, first}},
				"one entering, one leaving": {{[]schema.Prefix{first}, second}, {[]schema.Prefix{second}, first}},
			} {
				t.Run(name, func(t *testing.T) {
					// requests is how many requests the reload makes of the filter, which the run with each read back counts
					requests := 0
					for unread := 0; unread <= requests; unread++ {
						label := "each request read back"
						if unread != 0 {
							label = fmt.Sprintf("request %d not read back", unread)
						}
						t.Run(label, func(t *testing.T) {
							c, path, _, _ := reloadOf(t, func(cfg *config.Config) {
								cfg.Dial = config.Dial{}
								cfg.Link.Listen = true
								cfg.Cap.Egress = &egress.Egress{
									Advertise: []schema.Prefix{schema.MustPrefix("2001:db8:90::/48")},
									Translate: []egress.Class{{From: schema.MustPrefix("3fff:10::/32"), To: egress.Translation{None: true}}},
								}
								configure(cfg, move[0])
							})
							for _, lan := range []schema.Prefix{first, second} {
								c.Mesh.Routes.Set(netip.MustParsePrefix("2001:db8:40::/48"), lan.Prefix, entry)
							}
							trace := &exposure{target: [2]netip.Addr{first.Addr().Next(), second.Addr().Next()}}
							filter := &exposureFilter{borderRecord: &borderRecord{border: *c.config().Border()}, sets: c.BorderRuntime().Sets, trace: trace, unread: unread}
							c.SetBorder(filter)
							c.SetReconciler(Reconciler{Table: func(table kernel.Table, _ []schema.Prefix, _ []netip.Prefix) (<-chan error, error) {
								trace.table(table)
								return answerOf(nil), nil
							}})
							// a start reads the filter back, then hands the reconciler its table
							trace.filter(filter.sets(c.config().Border()).None)
							trace.table(*c.config().ReconcilerTable())
							if trace.none != none(move[0]) || trace.armed != routed(move[0]) || trace.exposed != [2]bool{} {
								t.Fatalf("the start holds none %v, routes %v and exposes %v, want %v, %v and neither", trace.none, trace.armed, trace.exposed, none(move[0]), routed(move[0]))
							}
							next := *c.config()
							configure(&next, move[1])
							writeConfig(t, path, &next)
							err := c.ReloadFrom(path)
							if unread == 0 {
								requests = filter.taken
								if err != nil {
									t.Fatalf("the reload was refused: %v", err)
								}
								if trace.none != none(move[1]) || trace.armed != routed(move[1]) {
									t.Errorf("the reload left none %v and routes %v, want %v and %v", trace.none, trace.armed, none(move[1]), routed(move[1]))
								}
							} else {
								if !errors.Is(err, errUnread) || c.ctx.Err() == nil {
									t.Errorf("the reload answered %v and the node stopped %t, want it stopped on the request its host did not read back", err, c.ctx.Err() != nil)
								}
								if unread == 1 && trace.armed != routed(move[0]) {
									t.Errorf("the reconciler routes %v behind a first request the host did not read back, want %v as before the reload", trace.armed, routed(move[0]))
								}
							}
							if trace.exposed != [2]bool{} {
								t.Errorf("the reconciler routed a destination the none sets held or had not read back without, %v, through\n%s", trace.exposed, strings.Join(trace.history, "\n"))
							}
						})
					}
				})
			}
		})
	}
}
