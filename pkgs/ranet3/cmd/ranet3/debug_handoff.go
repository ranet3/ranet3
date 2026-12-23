// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"github.com/spf13/cobra"
	"ranet3.com/pkgs/ranet3/control"
)

func init() { debugCommands = append(debugCommands, (*reader).handoffCommand) }

func (r *reader) handoffCommand() *cobra.Command {
	return &cobra.Command{
		Use: "handoff", Short: "Show direct sessions with other nodes and attempts at them",
		Args: noArguments, ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, _ []string) error {
			nodes, err := control.Dial(r.socket).Handoff()
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			return emit(w, r.asJSON, nodes, func() { control.RenderHandoff(w, nodes) })
		},
	}
}
