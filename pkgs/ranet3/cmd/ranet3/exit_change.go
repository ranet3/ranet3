// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/srv6"
)

func (r *reader) exitUseCommand() *cobra.Command {
	var raw []string
	cmd := &cobra.Command{
		Use:   "use (<path>|auto|default|--sids <SID>[,<SID>...])",
		Short: "Send this host's internet traffic through an exit",
		Long: verbHelp(fmt.Sprintf(`Name an entry of cap.exit paths, or auto for the exit the mesh selects.
Both are saved and outrank cap.exit default until the next choice. default
removes the saved choice, so that cap.exit default is in force again, and
is refused where the file writes none. To take no exit whatever that
default says, run ranet3 exit clear.

--sids takes 1 to %d segments in the order the packets visit them, the
exit's egress segment last. Any valid list is taken, whether or not
cap.exit paths names it.

From one exit to another this host's internet traffic is refused until
the reconciler has put in the change, with the kill switch unless
cap.exit fallback is uplink: for a moment, for up to 250 milliseconds
more after a change in the mesh or another program's write, and for as
long as its passes fail. The exit already in force goes on, whether it
is named again or given by its segments.

From direct egress, as on a first choice where cap.exit writes no default,
nothing is refused at first. The host's own uplink carries the traffic, in
each family, until a pass puts in the new exit's default or its kill
switch, and for as long as passes fail before that. On Linux a pass that
cannot write the switch's chains refuses the traffic all the same. What
the host sends from one of its overlay addresses is refused until the
change is in place.

On a node that is an exit itself, a path or --sids alone is taken, on Linux
and beside a written cap.exit fallback of uplink. It carries only TCP and
UDP the host sends on its own account, with no source chosen or from an
overlay address of its own, and from the ports the host gives to new
connections. Everything else leaves by the uplink, what the exit forwards
and what its services answer among it, as does all of it while the path is
down. A strict reverse path check on the host, an rp_filter of 1 or a
firewall's own, can drop the answers that come back over the path. See "An
exit's own connections over a path" on the exit nodes page.

The command waits until %s after it was asked, for its turn behind other
commands and a reload as well. While a reload is under way a refusal can
come later than that. While the node is down or its reconciler is
disabled, the choice is saved for when it runs again.

The command exits 1 on a refusal, on a change that is still pending, which
goes on and whose cause ranet3 exit list shows, on one that a later change
replaced, and on one that was saved or removed without the daemon knowing
that it survives a crash.

See "Choosing the exit" on the routing page.`, srv6.MaxSegments, control.Spelled(control.ExitWait))),
		ValidArgsFunction: func(cmd *cobra.Command, args []string, toComplete string) ([]cobra.Completion, cobra.ShellCompDirective) {
			if len(args) > 0 || len(raw) > 0 {
				return nil, cobra.ShellCompDirectiveNoFileComp
			}
			return r.completeExits(toComplete), cobra.ShellCompDirectiveNoFileComp
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			choice, _, err := parseExitUse(args, raw)
			if err != nil {
				return err
			}
			result, err := control.Dial(r.socket).UseExit(strings.Join(args, ""), choice.SIDs)
			return r.reportExit(cmd, result, err)
		},
	}
	cmd.Flags().StringArrayVar(&raw, "sids", nil, "Segments to send through, separated by commas")
	cmd.RegisterFlagCompletionFunc("sids", cobra.NoFileCompletions)
	r.flags(cmd)
	return cmd
}

func (r *reader) exitClearCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "clear",
		Short: "Send this host's internet traffic by its own uplink",
		Long: verbHelp(`This leaves the exit and removes the kill switch. Direct egress is saved
as the choice and outranks cap.exit default. ranet3 exit use default
returns to that default.

What the host sends from one of its overlay addresses is then routed as
without cap.exit, so it can leave by the exit the mesh selects, and an
open connection from such an address goes on by that one. ranet3 exit
list names it. A node that is an exit itself takes none the mesh selects,
so there this traffic leaves by the uplink too.

The exit in force carries until the reconciler has applied the change. If
another change is still pending, the traffic is refused until then. Where
that one leaves direct egress and no pass has put any of it in, the host's
own uplink goes on carrying the traffic. The command waits as ranet3 exit
use does.

See "Choosing the exit" on the routing page.`),
		Args:              noArguments,
		ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, _ []string) error {
			result, err := control.Dial(r.socket).ClearExit()
			return r.reportExit(cmd, result, err)
		},
	}
	r.flags(cmd)
	return cmd
}

// reportExit prints what an answer carries beside the error that it is incomplete.
func (r *reader) reportExit(cmd *cobra.Command, result *control.Result, err error) error {
	if result == nil {
		return err
	}
	if reported := r.report(cmd, *result, nil); err == nil {
		err = reported
	}
	return err
}

func (r *reader) completeExits(toComplete string) []cobra.Completion {
	ctx, cancel := context.WithTimeout(context.Background(), completionTimeout)
	defer cancel()
	list, err := control.Dial(r.socket).ExitsWithin(ctx)
	if err != nil {
		return nil
	}
	var names []string
	// a node that is an exit itself takes none the mesh selects
	if list.Exit.Own == nil {
		names = append(names, "auto")
	}
	if list.Exit.Default != "" {
		names = append(names, "default")
	}
	for _, path := range list.Paths {
		names = append(names, path.Name)
	}
	slices.Sort(names)
	return slices.DeleteFunc(names, func(name string) bool { return !strings.HasPrefix(name, toComplete) })
}
