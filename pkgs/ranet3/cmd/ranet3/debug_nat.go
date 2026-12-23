// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"github.com/spf13/cobra"

	"ranet3.com/pkgs/ranet3/control"
)

func init() { debugCommands = append(debugCommands, (*reader).natCommand) }

func (r *reader) natCommand() *cobra.Command {
	var all bool
	cmd := &cobra.Command{
		Use:   "nat [peer]",
		Short: "Check NAT and the source address and port observed by peers",
		Long: verbHelp(`Each matching session whose peer announced in IKE_AUTH that it answers
asks the peer, inside the session, the address and port its packets come
from. The output shows the last observation each session accepted and
the local address and port the answer reached, if known. The NAT column
says whether this node is behind a NAT. The comparison cannot rule out
a NAT on the peer's side. A line under the table says whether peers see
one address and port, which takes peers at 2 addresses, or different
ones, or that this is unknown. JSON leaves this line out. Both ends
announce only where both support IKE fragmentation, so a peer without
it is never asked. A session asks at most once in 30 seconds and never
while a request is outstanding. Handing off questions and waiting for
replies share a deadline of 3 seconds from the call. The command can
take longer. Name a peer to ask its sessions, or pass --all to ask
every session this node holds.`),
		Args: peerOrAll(&all),
		ValidArgsFunction: func(cmd *cobra.Command, args []string, toComplete string) ([]cobra.Completion, cobra.ShellCompDirective) {
			if all {
				return nil, cobra.ShellCompDirectiveNoFileComp
			}
			return r.completePeers(cmd, args, toComplete)
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			peer := ""
			if !all {
				peer = args[0]
			}
			sessions, err := control.Dial(r.socket).NAT(peer, all)
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			return emit(w, r.asJSON, sessions, func() { control.RenderNAT(w, sessions) })
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "Ask every session")
	return cmd
}
