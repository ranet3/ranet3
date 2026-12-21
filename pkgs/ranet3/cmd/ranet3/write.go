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
a subsystem it does not run.

A disable of the reconciler can cut short the pass wait of a reload,
an up or an enable. It waits for no pass and does not report a later
withdrawal failure. The exception is a daemon that stops after a
failure of the mesh. A disable that finds the reconciler's last
withdrawal begun waits for it, and fails if that withdrawal failed or
left the kill switch, or if the command's wait ends first.

The daemon can drop the reply while work continues.

See "A pending reload" on the reloading page for pass waits.`, false),
		r.subsystemCommand("enable", "Enable a subsystem", `This starts a disabled subsystem. The node must be up and configured
to run that subsystem. A node that is stopping does not start the
reconciler.

Under cap.table.sourced, starting the reconciler requires a
successful pass. If the pass fails or the start is withdrawn,
enable fails. The daemon keeps the reconciler marked as disabled.
An unfinished pass can still write to the kernel. Route withdrawal
and cleanup can outlast the command.

The daemon can drop the reply while work continues.

See "A pending reload" on the reloading page for the pass wait.`, true),
		r.redialCommand(),
		r.rekeyCommand(),
		r.reloadCommand(),
		r.meshCommand("down", "Take this node off the mesh", `The down flag keeps the node off the mesh through restarts and
reboots until ranet3 up. If the node cannot write the flag before
leaving the mesh, it stays up.

On leaving the mesh the node closes every session, trying to send an
IKE Delete for each, and stops dialing, answering and speaking Babel.
The daemon, its tun, the control socket and the metrics stay. On the
move from up to down, and on a repeated down once the daemon has begun
to stop, the node asks its reconciler, if any, to withdraw its routes,
rules, addresses and kill switch. The command waits for no pass and
does not report a later withdrawal failure. The exception is a daemon
that stops after a failure of the mesh. A down that finds the
reconciler's last withdrawal begun waits for it, and fails if that
withdrawal failed or left the kill switch, or if the command's wait
ends first.

On Linux with cap.table, see "The overlay while a node is down" on
the routing page for the down set the reconciler leaves unless
ranet3 disable reconciler stopped it first. On leaving the mesh,
down asks a Linux exit to keep its translation chain and replace
its rules with stopped rules. See "Reloads, down and up" on the
exit nodes page for what the stopped rules drop.

The daemon can drop the reply while work continues.

See "Taking a node off the mesh" on the control socket page for the
flag and repeated requests, and "A pending reload" on the reloading
page for pass waits.`, false),
		r.meshCommand("up", "Put this node back on the mesh", `The node needs a state directory and must not be stopping.

Disabled subsystems stay disabled. If up starts the reconciler, its
next pass handles the addresses, rules, routes and kill switch. Under
cap.table.sourced, up waits for that pass. If the pass fails or
the start is withdrawn, up fails. If the daemon begins to stop during
the start, up fails even where it waits for no pass. In each case the
daemon marks the node down again and asks the reconciler to stop,
which waits as a down does where the daemon stops after a failure of
the mesh. An unfinished pass can still write to the kernel. Route
withdrawal and cleanup may still be due.

If up cannot remove the down flag after a committed start, the node
stays down. On success the node resumes Babel, answering and dialing
as configured. The daemon can drop the reply while work continues.

See "Taking a node off the mesh" on the control socket page for the
flag and "A pending reload" on the reloading page for the pass wait.`, true),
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
once, instead of after the reconnect delay. This helps when a peer this
node dialed has moved to an address the session does not follow. Pass
--all to do this for every peer, which helps after a network change the
node did not see, such as a captive portal that left every address and
route in place.`,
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
		Long: `Once the node runs, this rereads its config file and trust document
without restarting, as SIGHUP does. Disabled subsystems stay disabled.
While startup waits for the key or trust document, the daemon can
answer the command by rereading the config file. A SIGHUP waits until
the node may dial.

The daemon can drop the reply while work continues.

The command exits 1 on a pending reply, which lists the file in
Missed. The daemon can still apply or refuse the reload.

A restoring reload was refused. Restoration can fail.

Use ranet3 status --long to check the last recorded state before
the next reload reads the file.

See the reloading page under "A pending reload".`,
		Args: noArguments,
		RunE: func(cmd *cobra.Command, _ []string) error {
			result, err := control.Dial(r.socket).Reload()
			return r.report(cmd, result, err)
		},
	}
	r.flags(cmd)
	return cmd
}

// report returns refusals unchanged because the daemon already explains them.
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
	if exit := result.Exit; exit != nil {
		complete := exit.State == "applied" || exit.State == "saved"
		durable := exit.Record == "saved" || exit.Record == "ended"
		if !complete || !durable {
			return writeMissed
		}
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
