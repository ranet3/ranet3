// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"github.com/spf13/cobra"

	"ranet3.com/pkgs/ranet3/control"
)

func (r *reader) exitCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "exit",
		Short: "Show and choose the exit",
		Long: `The exit is where this host's internet traffic leaves the mesh. A node
with a cap.exit block chooses it while it runs, and the choice stays through
restarts until the next one.`,
	}
	refuseUnknownCommands(cmd)
	cmd.AddCommand(r.exitListCommand(), r.exitUseCommand(), r.exitClearCommand())
	return cmd
}

func (r *reader) exitListCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the exit in use and those to choose from",
		Long: `The first lines tell which exit this node takes and why, and what a
change still waits for. The first table is what ranet3 exit use can choose,
with its state.

The second table has a row for each default route that a node advertises, or
for each of the two /1 halves of a family that one node advertises together.
Its state is selected by the mesh for the one that auto takes, withdrawn for
one that its node stopped advertising, and advertised by this node for this
node's own. A node whose other advertisement counts as a default, such as
2000::/3, carries its family's traffic with no row here: routes shows its
route, and whois names the peer an address inside it takes.`,
		Args: noArguments,
		RunE: func(cmd *cobra.Command, _ []string) error {
			list, err := control.Dial(r.socket).Exits()
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			return emit(w, r.asJSON, list, func() { control.RenderExitList(w, list) })
		},
	}
	r.flags(cmd)
	return cmd
}
