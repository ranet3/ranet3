// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"fmt"
	"net/netip"

	"github.com/spf13/cobra"

	"ranet3.com/pkgs/ranet3/control"
)

// This file is the commands that ask a question of what the read paths return
// rather than printing one of them: which prefix covers an address, which
// addresses this node holds and which defaults the mesh offers. Each one reads
// and nothing more.

// queryCommands are added beside the plain reads.
func (r *reader) queryCommands() []*cobra.Command {
	return []*cobra.Command{
		r.whoisCommand(),
		r.addressCommand(),
		r.exitNodeCommand(),
	}
}

// whoisCommand answers where an address goes, by longest prefix match over the
// mesh route table.
//
// It names the peer this node reaches the prefix through rather than the node
// that originates it. Babel carries a router id and no name, and this tree
// gives each speaker a random one, which it keeps in its state directory, so
// the origin is nameable only where it is a neighbor. The router id is printed
// as it arrives, which at least tells two origins apart.
func (r *reader) whoisCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "whois <address>",
		Short: "Show the prefix and peer that reach an IP",
		Long: `The longest prefix that covers the address comes first, then the shorter
ones it would fall back to. The peer is the next hop of this node, which
is the originating node only when that node is a neighbor.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			address, err := netip.ParseAddr(args[0])
			if err != nil {
				return fmt.Errorf("whois takes an address, not %q: %w", args[0], err)
			}
			routes, err := control.Dial(r.socket).Routes()
			if err != nil {
				return err
			}
			covering := control.Covering(routes, address)
			w := cmd.OutOrStdout()
			return emit(w, r.asJSON, covering, func() { control.RenderWhois(w, address, covering) })
		},
	}
	r.flags(cmd)
	return cmd
}

// addressCommand is `tailscale ip`
func (r *reader) addressCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "ip",
		Short: "Show mesh IP addresses",
		Long: `The addresses are the address of each host prefix cap.route announces
or cap.table assigns, as the node reports them. They print one per line
and nothing else, so the output goes into a shell variable as it is.`,
		Args: noArguments,
		RunE: func(cmd *cobra.Command, _ []string) error {
			status, err := control.Dial(r.socket).Status()
			if err != nil {
				return err
			}
			addresses := status.MeshAddresses
			w := cmd.OutOrStdout()
			return emit(w, r.asJSON, addresses, func() { control.RenderAddresses(w, addresses) })
		},
	}
	r.flags(cmd)
	return cmd
}

// exitNodeCommand is a parent, so that whatever else an exit grows a verb for
// later has a place to go and `exit` on its own prints what it can do.
func (r *reader) exitNodeCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "exit",
		Short: "Show exit nodes",
		Long: `An exit node advertises a default route into the mesh. Run the list
command to see which ones the mesh offers and which one this node takes.`,
	}
	refuseUnknownCommands(cmd)
	list := &cobra.Command{
		Use:   "list",
		Short: "List exit nodes and the one in use",
		Long: `Each row is a default route that a node advertises, or one of the two
/1 halves of a family that one node advertises together. Its state is
selected for the one this node takes, withdrawn for one that its node
stopped advertising, and advertised by this node for this node's own.
A node whose other advertisement counts as a default, such as 2000::/3,
carries its family's traffic with no row here: routes shows its route,
and whois names the peer an address inside it takes.`,
		Args: noArguments,
		RunE: func(cmd *cobra.Command, _ []string) error {
			routes, err := control.Dial(r.socket).Routes()
			if err != nil {
				return err
			}
			defaults := control.Defaults(routes)
			w := cmd.OutOrStdout()
			return emit(w, r.asJSON, defaults, func() { control.RenderExitNodes(w, defaults) })
		},
	}
	r.flags(list)
	cmd.AddCommand(list)
	return cmd
}
