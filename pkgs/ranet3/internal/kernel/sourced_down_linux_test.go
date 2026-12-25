// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/internal/nftables"
	"ranet3.com/pkgs/ranet3/schema"
)

const (
	// sourcedPutBack is the warning of a stopped pass that wrote the filter again
	sourcedPutBack = "kernel put back its sourced filter, which another writer had changed or removed"
	// sourcedStoppedPasses is how many passes of a stopped reconciler a test
	// that wants no filter written waits for
	sourcedStoppedPasses = 3
)

func deleteSourcedTable(t *testing.T) {
	t.Helper()
	anotherWriter(t)(nftables.DeleteTable(unix.NFPROTO_INET, nftables.Table))
}

// sourcedTableRules is every rule of table inet ranet3 with its handle, which
// a rule written again does not keep
func sourcedTableRules(t *testing.T) []string {
	t.Helper()
	conn, err := nftables.Dial()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	replies, err := conn.Dump(nftables.Command(unix.NFT_MSG_GETRULE),
		netlink.PutAttrString(nftables.PutNfgenmsg(nil, unix.NFPROTO_INET), unix.NFTA_RULE_TABLE, nftables.Table))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, reply := range replies {
		// the header counts the generations of the whole ruleset
		if len(reply.Data) > nftables.SizeofNfgenmsg {
			out = append(out, string(reply.Data[nftables.SizeofNfgenmsg:]))
		}
	}
	return out
}

// rulesAndRoutes is every policy rule and route of the namespace, sorted
func rulesAndRoutes(t *testing.T) []string {
	t.Helper()
	conn, err := dialNetlink()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var out []string
	rules, err := DumpRules()
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range rules {
		out = append(out, fmt.Sprintf("rule %+v", rule))
	}
	for _, family := range []uint8{unix.AF_INET, unix.AF_INET6} {
		body := make([]byte, unix.SizeofRtMsg)
		body[0] = family
		replies, err := conn.execute(unix.RTM_GETROUTE, unix.NLM_F_DUMP, body)
		if err != nil {
			t.Fatal(err)
		}
		for _, reply := range replies {
			if reply.Kind != unix.RTM_NEWROUTE || len(reply.Data) < unix.SizeofRtMsg {
				continue
			}
			route, links, err := decodeMatchedRoute(reply)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, fmt.Sprintf("route %+v by links %v", route, links))
		}
	}
	slices.Sort(out)
	return out
}

// deleteRefusal deletes a sourced refusal at 5404, as another writer does: that
// of a supported network's packets where forwarded, and the host's own else
func deleteRefusal(t *testing.T, forwarded bool) {
	t.Helper()
	conn, err := dialNetlink()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	body := make([]byte, sizeofFibRuleHdr)
	body[0] = unix.AF_INET6
	replies, err := conn.execute(unix.RTM_GETRULE, unix.NLM_F_DUMP, body)
	if err != nil {
		t.Fatal(err)
	}
	held := slices.IndexFunc(replies, func(reply netlink.Message) bool {
		rule, ok := decodeDumpedRule(reply)
		return ok && rule.Priority == prioritySourcedRefused && rule.From.IsValid() == forwarded
	})
	if held < 0 {
		t.Fatal("no refusal stands on the node that is down")
	}
	if _, err := conn.execute(unix.RTM_DELRULE, unix.NLM_F_ACK, replies[held].Data); err != nil {
		t.Fatalf("delete a refusal: %v", err)
	}
}

// meshRules is how many of r's policy rules look the mesh's table up
func meshRules(t *testing.T, r *Reconciler) int {
	t.Helper()
	rules, err := DumpRules()
	if err != nil {
		t.Fatal(err)
	}
	table, held := r.Table(), 0
	for _, rule := range rules {
		if rule.Protocol == table.Proto && rule.Table == uint32(table.ID) {
			held++
		}
	}
	return held
}

// ownSourcedTable replaces table inet ranet3 by one the answered socket owns,
// which the kernel deletes at the socket's close and lets no other write
func ownSourcedTable(t *testing.T) *nftables.Conn {
	t.Helper()
	owner, err := nftables.Dial()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = owner.Close() })
	if err := owner.Batch([]nftables.Request{
		nftables.DeleteTable(unix.NFPROTO_INET, nftables.Table),
		{Kind: nftables.Command(unix.NFT_MSG_NEWTABLE), Flags: unix.NLM_F_CREATE,
			Body: nftables.PutAttrBE32(netlink.PutAttrString(nftables.PutNfgenmsg(nil, unix.NFPROTO_INET), unix.NFTA_TABLE_NAME, nftables.Table), unix.NFTA_TABLE_FLAGS, 0x2)},
	}); err != nil {
		t.Fatalf("replace the table by an owned one: %v", err)
	}
	return owner
}

// awaitEnforced waits for the kernel to enforce the sourced filter again,
// without a sample of the status, for a reconciler that took a reload
func awaitEnforced(t *testing.T, r *Reconciler) {
	t.Helper()
	for since := time.Now(); ; time.Sleep(sourcedPoll) {
		enforcing, held := sourcedEnforced()
		if enforcing {
			break
		}
		if time.Since(since) > sourcedRestoreBudget {
			t.Fatalf("no pass put the filter back within %s, %s", sourcedRestoreBudget, held)
		}
	}
	quietSourced(t, r)
}

// startedSourcedLoop is the running loop of a sourced key on a node that is
// up, its filter enforced
func startedSourcedLoop(t *testing.T, killSwitch bool) (*Reconciler, *netstack.RouteTable) {
	t.Helper()
	r, mesh := sourcedLoop(t, killSwitch, nil)
	if err := r.FirstPassError(); err != nil {
		t.Fatal(err)
	}
	awaitSourced(t, r, time.Now(), waitBudget, "no healthy status over an enforced filter", func(s sourcedSample) bool { return s.healthy() && s.enforcing })
	return r, mesh
}

// awaitSourcedDown waits for a pass of r stopped after since that reads the
// key in state and the filter held over an enforced one
func awaitSourcedDown(t *testing.T, r *Reconciler, since time.Time, state, what string) sourcedSample {
	t.Helper()
	return awaitSourced(t, r, since, sourcedRestoreBudget, what, func(s sourcedSample) bool {
		return s.status.State == state && s.status.Filter.State == "held" && s.enforcing && r.Stats().Stopped && s.passAt.After(since)
	})
}

// sourcedDown stops r as a down of the node does and waits until it is quiet
func sourcedDown(t *testing.T, r *Reconciler) {
	t.Helper()
	asked := time.Now()
	if err := r.SetEnabled(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	awaitSourcedDown(t, r, asked, "withdrawn", "the down left no withdrawn status over an enforced filter")
	quietSourced(t, r)
}

// stoppedPasses has the mesh wake sourcedStoppedPasses passes of r one after
// the other, and fails t where one leaves the filter enforced
func stoppedPasses(t *testing.T, r *Reconciler, mesh *netstack.RouteTable, first int) {
	t.Helper()
	for i := range sourcedStoppedPasses {
		asked := time.Now()
		mesh.Set(netip.Prefix{}, prefix(fmt.Sprintf("2001:db8:%x::/48", first+i)), nil)
		for !r.Stats().At.After(asked) {
			if time.Since(asked) > waitBudget {
				t.Fatalf("no pass within %s of a change of the mesh", waitBudget)
			}
			time.Sleep(sourcedPoll)
		}
		if !r.Stats().Stopped {
			t.Fatal("the pass was not a stopped reconciler's")
		}
		if enforcing, held := sourcedEnforced(); enforcing {
			t.Fatalf("pass %d of the stopped reconciler wrote the filter, %s", i+1, held)
		}
	}
}

// putBack fails t unless the logs hold want warnings of a filter put back
func putBack(t *testing.T, logs *capturedLogs, want int) {
	t.Helper()
	if held := strings.Count(logs.String(), sourcedPutBack); held != want {
		t.Errorf("the logs warn of a filter put back %d times, want %d\n%s", held, want, logs)
	}
}

// On a node that is down another writer that deletes table inet ranet3 or one
// of the sourced filter's chains, empties its check or sets the table dormant
// finds the filter written again within sourcedRestoreBudget, as on a node
// that is up, with one warning. The pass that writes it adds and removes no
// policy rule and no route: a refusal the other writer deleted before stays
// away, which keeps the status at failing.
func TestNetlinkSourcedFilterIsPutBackOnANodeThatIsDown(t *testing.T) {
	for _, change := range []struct {
		name                string
		killSwitch, refusal bool
		apply               func(t *testing.T)
	}{
		{"deleted", false, false, deleteSourcedTable},
		{"deleted under the kill switch", true, false, deleteSourcedTable},
		{"deleted after a refusal", false, true, deleteSourcedTable},
		{"chain deleted", false, false, func(t *testing.T) {
			anotherWriter(t)(sourcedOutput.Flush(unix.NFPROTO_INET), sourcedOutput.Delete(unix.NFPROTO_INET))
		}},
		{"flushed", false, false, func(t *testing.T) { anotherWriter(t)(sourcedCheck.Flush(unix.NFPROTO_INET)) }},
		{"dormant", false, false, func(t *testing.T) { flaggedTable(t, unix.NFT_TABLE_F_DORMANT, false, nil) }},
	} {
		t.Run(change.name, func(t *testing.T) {
			netnstest.RunIsolated(t, func(t *testing.T) {
				logs := captureKernelLogs(t)
				r, _ := startedSourcedLoop(t, change.killSwitch)
				sourcedDown(t, r)
				state := "withdrawn"
				if change.refusal {
					state = "failing"
					deleted := time.Now()
					deleteRefusal(t, false)
					awaitSourcedDown(t, r, deleted, state, "the deleted refusal left no failing status over an enforced filter")
					quietSourced(t, r)
				}
				putBack(t, logs, 0)
				before := rulesAndRoutes(t)
				change.apply(t)
				changed := time.Now()
				if enforcing, held := sourcedEnforced(); enforcing {
					t.Fatalf("the change left the filter enforced, %s", held)
				}
				s := awaitSourcedDown(t, r, changed, state, "no pass of the stopped reconciler put the filter back")
				t.Logf("put back and read held %s after the change", s.at.Round(time.Millisecond))
				quietSourced(t, r)
				putBack(t, logs, 1)
				if after := rulesAndRoutes(t); !slices.Equal(before, after) {
					t.Errorf("the policy rules and routes moved with the filter\nbefore %q\nafter %q", before, after)
				}
			})
		})
	}
}

// With a unicast route of main for exactly the destination, a node that is down
// reads withdrawn after another writer has deleted the host's own refusal, and
// after the forwarded one too, with main as each answer
func TestNetlinkDeletedSourcedRefusalReadsWithdrawnOnANodeThatIsDownWhereMainAnswers(t *testing.T) {
	netnstest.RunIsolated(t, func(t *testing.T) {
		r, _ := sourcedLoop(t, false, func() {
			const device = "ranetmain0"
			createTUN(t, device)
			conn, err := dialNetlink()
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			link, err := conn.link(0, device)
			if err != nil {
				t.Fatal(err)
			}
			setLinkFlags(t, conn, link.index, unix.IFF_UP)
			writeBatchRoute(t, conn, unix.RT_TABLE_MAIN, prefix("2001:db8:64::/96"), batchHop{index: link.index})
		})
		sourcedDown(t, r)
		for _, forwarded := range []bool{false, true} {
			deleted := time.Now()
			deleteRefusal(t, forwarded)
			awaitSourcedDown(t, r, deleted, "withdrawn", "no pass after the deleted refusal read withdrawn over an enforced filter")
			quietSourced(t, r)
			if status, _ := r.SourcedStatus(); status.State != "withdrawn" || len(status.Answers) == 0 ||
				slices.ContainsFunc(status.Answers, func(answer SourcedAnswer) bool { return answer.Kind != "main" }) {
				t.Errorf("with the refusal deleted, forwarded %t, the status reads %s with %+v, want withdrawn with main alone", forwarded, status.State, status.Answers)
			}
		}
	})
}

// A filter another writer deletes right before a down is put back by the pass
// of the down
func TestNetlinkSourcedFilterDeletedRightBeforeADownIsPutBack(t *testing.T) {
	netnstest.RunIsolated(t, func(t *testing.T) {
		r, _ := startedSourcedLoop(t, false)
		quietSourced(t, r)
		deleteSourcedTable(t)
		asked := time.Now()
		if err := r.SetEnabled(context.Background(), false); err != nil {
			t.Fatal(err)
		}
		awaitSourcedDown(t, r, asked, "withdrawn", "the down did not put the filter back")
	})
}

// The last withdrawal of a stop of the daemon puts no filter back
func TestNetlinkSourcedFilterDeletedRightBeforeAStopStaysAway(t *testing.T) {
	netnstest.RunIsolated(t, func(t *testing.T) {
		createTUN(t, sourcedLoopDevice)
		r, _ := newSourcedLoop(t, false)
		stop := runSourcedLoop(t, r)
		sourcedDown(t, r)
		deleteSourcedTable(t)
		stop()
		if enforcing, held := sourcedEnforced(); enforcing {
			t.Errorf("the stop put the filter back, %s", held)
		}
		// the end of this run clears the standing rules the stop left
		startSourcedDown(t)
	})
}

// earlierSourcedRun runs the loop of the sourced key to its first pass and
// stops it as a stop of the daemon does, which leaves the filter
func earlierSourcedRun(t *testing.T) {
	t.Helper()
	r, _ := newSourcedLoop(t, false)
	stop := runSourcedLoop(t, r)
	if err := r.FirstPassError(); err != nil {
		t.Fatal(err)
	}
	stop()
	if enforcing, held := sourcedEnforced(); !enforcing {
		t.Fatalf("the stop left the filter unenforced, %s", held)
	}
}

// startSourcedDown starts the loop of the sourced key on a node that is down
func startSourcedDown(t *testing.T) (*Reconciler, *netstack.RouteTable) {
	t.Helper()
	r, mesh := newSourcedLoop(t, false)
	if err := r.SetEnabled(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	runSourcedLoop(t, r)
	if err := r.FirstPassError(); err != nil {
		t.Fatalf("the first pass of a start on a node that is down failed: %v", err)
	}
	return r, mesh
}

// A start on a node that is down takes over the filter an earlier run left
// where it reads as the key in force writes it, with no write, and puts it back
// once another writer has deleted it. No policy rule and no route moves. The
// status covers the forwarded pairs the filter protects, so a refusal of theirs
// another writer deletes reads failing.
func TestNetlinkSourcedFilterOfAnEarlierRunIsPutBackAfterAStartOnANodeThatIsDown(t *testing.T) {
	for _, test := range []struct {
		name    string
		refusal bool
	}{{"with its refusals", false}, {"after a forwarded refusal is deleted", true}} {
		t.Run(test.name, func(t *testing.T) {
			netnstest.RunIsolated(t, func(t *testing.T) {
				logs := captureKernelLogs(t)
				createTUN(t, sourcedLoopDevice)
				earlierSourcedRun(t)
				left := sourcedTableRules(t)
				started := time.Now()
				r, _ := startSourcedDown(t)
				state := "withdrawn"
				awaitSourcedDown(t, r, started, state, "the start did not read the earlier run's filter held")
				quietSourced(t, r)
				if held := sourcedTableRules(t); !slices.Equal(held, left) {
					t.Error("the start wrote the earlier run's filter again")
				}
				if test.refusal {
					state = "failing"
					deleted := time.Now()
					deleteRefusal(t, true)
					awaitSourcedDown(t, r, deleted, state, "the deleted forwarded refusal left no failing status over an enforced filter")
					quietSourced(t, r)
				}
				putBack(t, logs, 0)
				before := rulesAndRoutes(t)
				deleteSourcedTable(t)
				awaitSourcedDown(t, r, time.Now(), state, "no pass of the stopped reconciler put the earlier run's filter back")
				quietSourced(t, r)
				putBack(t, logs, 1)
				if after := rulesAndRoutes(t); !slices.Equal(before, after) {
					t.Errorf("the policy rules and routes moved with the filter\nbefore %q\nafter %q", before, after)
				}
			})
		})
	}
}

// A start on a node that is down leaves a filter that differs in one line from
// the one the key in force writes as it is, puts none back once another writer
// has deleted it, and writes none where it finds none, as after a reboot.
func TestNetlinkStartOnANodeThatIsDownWritesNoSourcedFilter(t *testing.T) {
	for _, found := range []string{"one line different", "none"} {
		t.Run(found, func(t *testing.T) {
			netnstest.RunIsolated(t, func(t *testing.T) {
				logs := captureKernelLogs(t)
				createTUN(t, sourcedLoopDevice)
				if found != "none" {
					earlierSourcedRun(t)
					line := sourcedFilter{to: []netip.Prefix{prefix("2001:db8:65::/96")}, tun: sourcedLoopDevice}.lines(nftables.Table)[2][0]
					rule, err := sourcedOutput.Rule(unix.NFPROTO_INET, line.Spec, line.Expressions)
					if err != nil {
						t.Fatal(err)
					}
					anotherWriter(t)(sourcedOutput.Flush(unix.NFPROTO_INET), rule)
				}
				left := sourcedTableRules(t)
				r, mesh := startSourcedDown(t)
				quietSourced(t, r)
				before := rulesAndRoutes(t)
				if held := sourcedTableRules(t); !slices.Equal(held, left) {
					t.Errorf("the start changed table inet %s from %d rules to %d", nftables.Table, len(left), len(held))
				}
				if status, _ := r.SourcedStatus(); status.State != "failing" || status.Filter.State == "held" {
					t.Errorf("the status reads %s with the filter %s, want failing with none held", status.State, status.Filter.State)
				}
				if found != "none" {
					deleteSourcedTable(t)
				}
				stoppedPasses(t, r, mesh, 1)
				putBack(t, logs, 0)
				if after := rulesAndRoutes(t); !slices.Equal(before, after) {
					t.Errorf("the passes after the start moved the policy rules and routes\nbefore %q\nafter %q", before, after)
				}
			})
		})
	}
}

// A node that is down writes no filter after an explicit disable and none once
// a reload has removed the key, whatever another writer does to the table
func TestNetlinkNoSourcedFilterIsPutBackAfterADisableOrWithoutTheKey(t *testing.T) {
	for _, test := range []struct {
		name string
		take func(t *testing.T, r *Reconciler)
	}{
		{"after a disable", func(t *testing.T, r *Reconciler) {
			r.DropHold()
			if err := r.SetEnabled(context.Background(), false); err != nil {
				t.Fatal(err)
			}
		}},
		{"without the key", func(t *testing.T, r *Reconciler) {
			keyless := r.Table()
			keyless.Sourced = nil
			if err := r.setTable(keyless, []schema.Prefix{schema.MustPrefix("2001:db8:40::/48")}, []netip.Prefix{prefix("2001:db8:40::/48")}); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			netnstest.RunIsolated(t, func(t *testing.T) {
				logs := captureKernelLogs(t)
				r, mesh := startedSourcedLoop(t, false)
				sourcedDown(t, r)
				test.take(t, r)
				for since := time.Now(); ; time.Sleep(sourcedPoll) {
					enforcing, held := sourcedEnforced()
					if !enforcing {
						break
					}
					if time.Since(since) > waitBudget {
						t.Fatalf("the filter stands, %s", held)
					}
				}
				stoppedPasses(t, r, mesh, 1)
				anotherWriter(t)(nftables.NewTable(unix.NFPROTO_INET, nftables.Table), sourcedCheck.Create(unix.NFPROTO_INET))
				stoppedPasses(t, r, mesh, 1+sourcedStoppedPasses)
				// a disabled reconciler can have taken the table with its chains
				anotherWriter(t)(nftables.NewTable(unix.NFPROTO_INET, nftables.Table), nftables.DeleteTable(unix.NFPROTO_INET, nftables.Table))
				stoppedPasses(t, r, mesh, 1+2*sourcedStoppedPasses)
				putBack(t, logs, 0)
			})
		})
	}
}

// While the clear a disable or the key's removal asks for has not succeeded, the
// filter that stood last is still known, and one another writer deletes then is
// not put back
func TestNetlinkNoSourcedFilterIsPutBackBeforeItsClear(t *testing.T) {
	netnstest.RunIsolated(t, func(t *testing.T) {
		createTUN(t, sourcedLoopDevice)
		r, _ := newSourcedLoop(t, false)
		p := r.plat.(*netlinkPlatform)
		if _, err := p.standSourcedFilter(sourcedFilter{to: []netip.Prefix{prefix("2001:db8:64::/96")}, from: []netip.Prefix{prefix("2001:db8:40::/48")}, tun: sourcedLoopDevice}); err != nil {
			t.Fatal(err)
		}
		deleteSourcedTable(t)
		mend := func(what string, want bool) {
			t.Helper()
			if err := r.mendFilter(); err != nil {
				t.Fatalf("%s: %v", what, err)
			}
			if enforcing, held := sourcedEnforced(); enforcing != want {
				t.Fatalf("%s the filter is enforced %t, want %t, %s", what, enforcing, want, held)
			}
		}
		r.dropHold.Store(true)
		mend("after a disable", false)
		r.dropHold.Store(false)
		key := r.table.Sourced
		r.table.Sourced = nil
		mend("without the key", false)
		r.table.Sourced = key
		mend("with the key in force", true)
		if err := p.clearSourcedFilter(); err != nil {
			t.Fatal(err)
		}
	})
}

// Where the socket of another program owns the table that replaced the one the
// filter stood in before the down, each write of a stopped pass is refused: the
// mesh's policy rules leave all the same, the status reads failing, never held,
// and no line warns of a filter put back. Once the socket is closed, which
// deletes its table, a pass puts the filter back with one warning.
func TestNetlinkRefusedWriteOfTheSourcedFilterOnANodeThatIsDownReadsFailing(t *testing.T) {
	netnstest.RunIsolated(t, func(t *testing.T) {
		logs := captureKernelLogs(t)
		r, mesh := startedSourcedLoop(t, false)
		quietSourced(t, r)
		if meshRules(t, r) == 0 {
			t.Fatal("no policy rule looks the mesh's table up on the node that is up")
		}
		owner := ownSourcedTable(t)
		at := time.Now()
		if err := r.SetEnabled(context.Background(), false); err != nil {
			t.Fatal(err)
		}
		for i := range refusals {
			if i > 0 {
				mesh.Set(netip.Prefix{}, prefix(fmt.Sprintf("2001:db8:%x::/48", i)), nil)
			}
			s := awaitSourced(t, r, at, waitBudget, "no stopped pass over the owned table", func(s sourcedSample) bool {
				if s.passAt.After(at) && s.healthy() {
					t.Fatalf("the status reads the filter held over an owned table: %s", s)
				}
				return s.passAt.After(at) && r.Stats().Stopped
			})
			if s.status.State != "failing" || !strings.Contains(s.status.Error, unix.EPERM.Error()) || r.Stats().Err == "" {
				t.Fatalf("a refused write left %s and the pass's error %q, want failing with %v in both", s, r.Stats().Err, unix.EPERM)
			}
			if held := meshRules(t, r); held != 0 {
				t.Fatalf("a stopped pass whose write is refused leaves %d policy rules that look the mesh's table up", held)
			}
			at = s.passAt
		}
		putBack(t, logs, 0)
		released := time.Now()
		if err := owner.Close(); err != nil {
			t.Fatal(err)
		}
		awaitSourced(t, r, released, releasedBudget, "the filter not put back after the close", func(s sourcedSample) bool {
			return s.status.State == "withdrawn" && s.healthy() && s.enforcing && s.passAt.After(released)
		})
		quietSourced(t, r)
		putBack(t, logs, 1)
	})
}

// reloadSourcedDown hands r, which is stopped, a key for the destinations to
func reloadSourcedDown(r *Reconciler, to ...string) error {
	table := r.Table()
	key := *table.Sourced
	key.To = nil
	for _, destination := range to {
		key.To = append(key.To, schema.MustPrefix(destination))
	}
	table.Sourced = &key
	return r.setTable(table, []schema.Prefix{schema.MustPrefix("2001:db8:40::/48")}, []netip.Prefix{prefix("2001:db8:40::/48")})
}

// A reload a node that is down could not take leaves its key's protection owed,
// so the passes after it stand the refusals and the filter together. The one
// that puts the filter back warns of it once, as any other pass of a node that
// is down, and a pass of a node that is up does not.
func TestNetlinkSourcedFilterOwedFromAReloadOnANodeThatIsDownIsPutBackWithOneWarning(t *testing.T) {
	netnstest.RunIsolated(t, func(t *testing.T) {
		logs := captureKernelLogs(t)
		r, _ := startedSourcedLoop(t, false)
		quietSourced(t, r)
		deleteSourcedTable(t)
		awaitSourced(t, r, time.Now(), sourcedRestoreBudget, "the running pass did not write the filter again", func(s sourcedSample) bool {
			return s.healthy() && s.enforcing
		})
		sourcedDown(t, r)
		putBack(t, logs, 0)
		owner := ownSourcedTable(t)
		if err := reloadSourcedDown(r, "2001:db8:64::/96"); !errors.Is(err, ErrUnrestored) || !errors.Is(err, unix.EPERM) {
			t.Fatalf("the reload over an owned table returned %v, want %v with %v", err, ErrUnrestored, unix.EPERM)
		}
		putBack(t, logs, 0)
		if err := owner.Close(); err != nil {
			t.Fatal(err)
		}
		awaitEnforced(t, r)
		putBack(t, logs, 1)
	})
}

// The filter a reload changes on a node that is down is no filter put back,
// neither where the new key adds a destination nor where it retires one. The
// changed filter another writer then deletes is put back with one warning.
func TestNetlinkSourcedFilterAReloadChangesOnANodeThatIsDownIsNotPutBack(t *testing.T) {
	netnstest.RunIsolated(t, func(t *testing.T) {
		logs := captureKernelLogs(t)
		r, _ := startedSourcedLoop(t, false)
		sourcedDown(t, r)
		const added = "ip6 saddr 2001:db8:40::/48 ip6 daddr 2001:db8:65::/96 goto sourcedcheck"
		const retired = "ip6 saddr 2001:db8:40::/48 ip6 daddr 2001:db8:64::/96 goto sourcedcheck"
		for _, to := range [][]string{{"2001:db8:64::/96", "2001:db8:65::/96"}, {"2001:db8:65::/96"}} {
			if err := reloadSourcedDown(r, to...); err != nil {
				t.Fatalf("reload with %v: %v", to, err)
			}
			quietSourced(t, r)
			if specs := sourcedFilterSpecs(t); !slices.Contains(specs, added) || slices.Contains(specs, retired) != (len(to) == 2) {
				t.Fatalf("the filter did not follow the reload with %v: %q", to, specs)
			}
		}
		putBack(t, logs, 0)
		deleteSourcedTable(t)
		awaitEnforced(t, r)
		if specs := sourcedFilterSpecs(t); !slices.Contains(specs, added) || slices.Contains(specs, retired) {
			t.Errorf("the filter put back is not the one of the last reload: %q", specs)
		}
		putBack(t, logs, 1)
	})
}
