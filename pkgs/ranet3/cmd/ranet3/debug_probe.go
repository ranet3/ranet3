// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"github.com/spf13/cobra"

	"ranet3.com/pkgs/ranet3/control"
)

func init() { debugCommands = append(debugCommands, (*reader).probeCommand) }

func (r *reader) probeCommand() *cobra.Command {
	var all bool
	cmd := &cobra.Command{
		Use:   "probe [peer]",
		Short: "Probe sessions now",
		Long: verbHelp(`Each matching session is asked to prove its path at once, as every session
is after a move of the host's default or one of its addresses. A change of
links alone probes no session. A session with a request outstanding sends
nothing and records an ike.probe event naming that request, so the request
keeps its schedule, unless the path's MTU fell or the request is due its step
to its family's floor, and it goes cut again. One with none sends no liveness
check while its IKE SA is past its lifetime or closing, or while a rekey holds
its requests, as the debugging page's entry for this command lists.
Name a peer to probe its sessions, or pass --all to probe every session this
node holds.`),
		Args:              peerOrAll(&all),
		ValidArgsFunction: r.completePeers,
		RunE: func(cmd *cobra.Command, args []string) error {
			peer := ""
			if !all {
				peer = args[0]
			}
			result, err := control.Dial(r.socket).Probe(peer, all)
			return r.report(cmd, result, err)
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "Probe every session")
	return cmd
}
