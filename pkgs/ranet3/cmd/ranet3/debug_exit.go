// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"github.com/spf13/cobra"

	"ranet3.com/pkgs/ranet3/control"
)

func init() { debugCommands = append(debugCommands, (*reader).exitDebugCommand) }

func (r *reader) exitDebugCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "exit",
		Short: "Show how far the chosen exit is",
		Long: `The output covers what ranet3 exit list tells of the exit, the number of
the change that asked for it and of the last one applied, the MTU the tun
runs until it follows, and the reconciler's last report with each step's
error.`,
		Args:              noArguments,
		ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, _ []string) error {
			info, err := control.Dial(r.socket).DebugExit()
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			return emit(w, r.asJSON, info, func() { control.RenderExitDebug(w, info) })
		},
	}
}
