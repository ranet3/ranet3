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
says whether this node is behind a NAT. It cannot rule out a NAT on the
peer's side. Under the table, each local address and port that an answer
of the last minute reached has a line. Answers where the NAT column says
unknown do not count. The line says that peers at 2 or more addresses
see one address and port, that peers see different ones, or that this is
unknown. It is unknown when the answers that can be compared came from 1
peer address and agree, or when a peer finds this node behind a NAT
there and only peers that find none answered in that minute. With no
answer to compare, a single line says unknown. JSON leaves these lines
out. Both ends announce only where both support IKE fragmentation, so a
peer without it is never asked. A session asks at most once in 30
seconds, counted from the first send of its last question that left the
host. They end early once this node notices that the host's default
route or one of its addresses changed, but no change starts a question
by itself. One move of the host can count as several changes, and all
those before the next question allow 1 question together. No question
starts while a request is outstanding or the session's liveness checks
are held back. Handing off questions and waiting for replies share a
deadline of 3 seconds from the call. The command can take longer. Name a
peer to ask its sessions, or pass --all to ask every session this node
holds.`),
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
