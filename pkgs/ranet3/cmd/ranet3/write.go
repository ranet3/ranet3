// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"context"
	"maps"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"ranet3.com/pkgs/ranet3/control"
)

// This file is the write half of the command tree: the verbs that act on a
// running node rather than reading one.
//
// None of them changes the node's configuration, which keeps its two entry
// points, the file and SIGHUP. What each acts on is operational state the file
// already decides. The control package doc says who may ask for them.

func verbHelp(text string) string {
	return text + "\n\nThe command waits up to " + control.Spelled(control.VerbTimeout) + " for the daemon's answer."
}

func (r *reader) writeCommands() []*cobra.Command {
	commands := []*cobra.Command{
		r.subsystemCommand("disable", "Disable a subsystem", `The subsystem stays stopped until it is enabled again or the node
restarts, and a reload does not start it. A node refuses the command for
a subsystem it does not run.`, false),
		r.subsystemCommand("enable", "Enable a subsystem", `This starts a subsystem that somebody disabled. A node refuses the
command for a subsystem it does not run. Under cap.table.sourced a start
of the reconciler waits for the pass that judges it, up to `+control.Spelled(control.PassWait)+`
from when the command was asked. Where that pass fails, the command
fails and the reconciler stays disabled. Where the pass has not ended by
then, or ranet3 down is asked or the daemon stops first, the start is
withdrawn and the command fails the same way, unless the pass had
committed the start before the withdrawal: the command then succeeds,
and the down or the stop comes after it. A node refuses to start the
reconciler while a reload is pending.`, true),
		r.redialCommand(),
		r.rekeyCommand(),
		r.reloadCommand(),
		r.meshCommand("down", "Take this node off the mesh", `The node closes every session with an IKE Delete and stops dialing,
answering and speaking Babel, and it withdraws the routes, rules and
addresses it installed and the kill switch. On Linux with cap.table the
node leaves the down set the routing page gives under "The overlay while
a node is down", unless ranet3 disable reconciler stopped the reconciler
first. A Linux exit keeps its translation chain and writes stopped rules
in place of its own, whose drops the exit nodes page gives under
"Reloads, down and up". The daemon, its tun, the control socket and the
metrics stay. A flag in the state directory keeps the node down through
a restart or a reboot until ranet3 up. Down waits for no pass of the
reconciler, and it ends the wait of a reload, an up or an enable that is
in one.`, false),
		r.meshCommand("up", "Put this node back on the mesh", `This removes the flag ranet3 down left and starts Babel, the responder
and every dialer at once. The addresses, rules and routes and the kill
switch come back on the reconciler's next pass, which up does not wait
for. Under cap.table.sourced up does wait for that pass, up to `+control.Spelled(control.PassWait)+`
from when it was asked. Where the pass fails, up fails and the node
stays down. Where the pass has not ended by then, or ranet3 disable
reconciler is asked or the daemon stops first, the start is withdrawn
and up fails the same way, unless the pass had committed the start
before the withdrawal: up then goes on to remove the flag and succeeds,
and the disable or the stop comes after it. A flag that is already gone
by then counts as removed. Where the flag is there and cannot be
removed, up fails and the node stays down. A node refuses up while a
reload is pending. A subsystem somebody disabled stays disabled.`, true),
	}
	for _, cmd := range commands {
		cmd.Long = verbHelp(cmd.Long)
	}
	return commands
}

// meshCommand builds down and up, which differ only in the place on the mesh they ask for
func (r *reader) meshCommand(use, short, long string, on bool) *cobra.Command {
	cmd := &cobra.Command{
		Use:               use,
		Short:             short,
		Long:              long,
		Args:              noArguments,
		ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, _ []string) error {
			client := control.Dial(r.socket)
			ask := client.Down
			if on {
				ask = client.Up
			}
			result, err := ask()
			return r.report(cmd, result, err)
		},
	}
	r.flags(cmd)
	return cmd
}

// subsystemCommand builds disable and enable, which differ only in the state
// they ask for. The argument is completed from the closed set rather than from
// the daemon, because the set is the same on every node and a completion that
// needed a running one would offer nothing where it is most wanted.
func (r *reader) subsystemCommand(use, short, long string, on bool) *cobra.Command {
	cmd := &cobra.Command{
		Use:       use + " <" + strings.Join(control.SubsystemNames(), "|") + ">",
		Short:     short,
		Long:      long,
		Args:      cobra.ExactArgs(1),
		ValidArgs: control.SubsystemNames(),
		RunE: func(cmd *cobra.Command, args []string) error {
			client, subsystem := control.Dial(r.socket), control.Subsystem(args[0])
			ask := client.Disable
			if on {
				ask = client.Enable
			}
			result, err := ask(subsystem)
			return r.report(cmd, result, err)
		},
	}
	r.flags(cmd)
	return cmd
}

// redialCommand answers a peer holding a session this node no longer has. A
// peer in that state was seen to carry a dead session for sixteen minutes and
// came back only when its own daemon was reloaded by hand.
func (r *reader) redialCommand() *cobra.Command {
	var all bool
	cmd := &cobra.Command{
		Use:   "redial [peer]",
		Short: "Reconnect to a peer now",
		Long: `This drops the sessions held for the peer and sets its dialers going at
once, instead of after the reconnect delay. Pass --all to do this for every
peer, which helps after a network change the node did not see, such as a
captive portal that left every address and route in place.`,
		Args:              peerOrAll(&all),
		ValidArgsFunction: r.completePeers,
		RunE: func(cmd *cobra.Command, args []string) error {
			peer := ""
			if !all {
				peer = args[0]
			}
			result, err := control.Dial(r.socket).Redial(peer, all)
			return r.report(cmd, result, err)
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "Redial every peer")
	r.flags(cmd)
	return cmd
}

func (r *reader) rekeyCommand() *cobra.Command {
	var all bool
	cmd := &cobra.Command{
		Use:   "rekey [peer]",
		Short: "Rekey sessions now",
		Long: `Each session replaces its child SA without waiting for its own schedule.
Name a peer to rekey its sessions, or pass --all to rekey every session
this node holds. The daemon waits up to ` + control.Spelled(control.RekeyWait) + ` for the rekeys together.
It lists each session that did not rekey with the reason. The command
exits 1 when any session did not rekey.`,
		Args:              peerOrAll(&all),
		ValidArgsFunction: r.completePeers,
		RunE: func(cmd *cobra.Command, args []string) error {
			peer := ""
			if !all {
				peer = args[0]
			}
			result, err := control.Dial(r.socket).Rekey(peer, all)
			return r.report(cmd, result, err)
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "Rekey every session")
	r.flags(cmd)
	return cmd
}

// peerOrAll takes one peer, or none under --all.
// The peer and --all are exclusive, and the daemon says so as well:
// this is the local half, so a command line that names neither is
// answered without a round trip.
func peerOrAll(all *bool) cobra.PositionalArgs {
	return func(cmd *cobra.Command, args []string) error {
		if *all {
			return noArguments(cmd, args)
		}
		return cobra.ExactArgs(1)(cmd, args)
	}
}

// reloadCommand is SIGHUP over the socket once the node runs, so a supervisor is
// not the only way to ask and an operator on a node they did not start can ask
// at all. The start's wait for the key and the trust document answers it alone.
func (r *reader) reloadCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "reload",
		Short: "Reload the config and trust document",
		Long: `This does what SIGHUP does once the node runs. The node reads its config
file and the trust document again without restarting, and a subsystem
that was disabled stays disabled. While the start waits for the key or
the trust document, the daemon reads the config file again and answers
at once with its refusal or success, where a SIGHUP waits until the node
dials.

Under cap.table.sourced the reconciler judges a changed cap.table in one
pass, which the reload waits for, up to ` + control.Spelled(control.PassWait) + ` from when it was asked.
Where the pass has not ended by then, or ranet3 down or ranet3 disable
reconciler is asked first, the reload is pending: the command says so
and exits 1 with nothing of the file applied. Once the pass has
confirmed the cap.table, the daemon runs the remaining steps of the
reload, and each of them can still refuse it. Where the pass has failed
the reload is refused. ranet3 status shows how it ended, and the
reloading page gives each outcome under "A pending reload". Until then
the node refuses another reload, ranet3 up and a start of the
reconciler. The daemon's stop ends a pending reload as refused, unless
its remaining steps have begun by then: those run to their end, and the
stop waits for them.`,
		Args: noArguments,
		RunE: func(cmd *cobra.Command, _ []string) error {
			result, err := control.Dial(r.socket).Reload()
			return r.report(cmd, result, err)
		},
	}
	r.flags(cmd)
	return cmd
}

// report prints one verb's answer, as the wire form under --json and as the
// sentence otherwise. The error goes back untouched, because the daemon's
// refusals already name what this node does not run.
func (r *reader) report(cmd *cobra.Command, result control.Result, err error) error {
	if err != nil {
		return err
	}
	w := cmd.OutOrStdout()
	if err := emit(w, r.asJSON, result, func() { control.RenderResult(w, result) }); err != nil {
		return err
	}
	if len(result.Missed) > 0 {
		return writeMissed
	}
	return nil
}

// completePeers offers the peers this node dials or holds a session with, and nothing when the daemon cannot be reached, since an error would land in the command line
// both reads together take completionTimeout at most
func (r *reader) completePeers(_ *cobra.Command, args []string, toComplete string) ([]cobra.Completion, cobra.ShellCompDirective) {
	if len(args) > 0 {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	ctx, cancel := context.WithTimeout(context.Background(), completionTimeout)
	defer cancel()
	client := control.Dial(r.socket)
	named := make(map[string]struct{})
	if peers, err := client.PeersWithin(ctx); err == nil {
		for _, peer := range peers {
			named[peer.Peer] = struct{}{}
		}
	}
	// a peer that only dials this node has a session and no peers entry
	if sessions, err := client.SessionsWithin(ctx); err == nil {
		for _, session := range sessions {
			if session.Peer != "" {
				named[session.Peer] = struct{}{}
			}
		}
	}
	out := make([]cobra.Completion, 0, len(named))
	for _, name := range slices.Sorted(maps.Keys(named)) {
		if strings.HasPrefix(name, toComplete) {
			out = append(out, name)
		}
	}
	return out, cobra.ShellCompDirectiveNoFileComp
}
