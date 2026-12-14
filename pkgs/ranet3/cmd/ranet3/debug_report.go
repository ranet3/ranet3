// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"time"

	"github.com/spf13/cobra"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/version"
)

func init() { debugCommands = append(debugCommands, (*reader).reportCommand) }

// debugReport is assembled by the client out of the reads that answered, so no path serves it
type debugReport struct {
	Binary    string             `json:"binary"`
	Socket    string             `json:"socket"`
	TakenAt   time.Time          `json:"taken_at"`
	Status    *control.Status    `json:"status,omitempty"`
	Neighbors []control.Neighbor `json:"neighbors,omitempty"`
	Routes    []control.Route    `json:"routes,omitempty"`
	Sessions  []control.Session  `json:"sessions,omitempty"`
	Peers     []control.Peer     `json:"peers,omitempty"`
	Metrics   string             `json:"metrics,omitempty"`
	// Refused names the reads that did not answer, in the order they were asked
	Refused []string `json:"refused,omitempty"`
}

func (r *reader) reportCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "report",
		Short: "Print node state for a bug report",
		Long: `The output is one JSON object with the status, neighbors, routes,
sessions, peers and metrics of the node, with or without --json. A read
that fails is named in the object and does not stop the report.`,
		Args:              noArguments,
		ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, _ []string) error {
			client := control.Dial(r.socket)
			report := debugReport{Binary: version.String(), Socket: client.Path(), TakenAt: time.Now()}
			collect(&report.Refused, "status", func() error {
				status, err := client.Status()
				// a status that never arrived would read as a node with no name and no counts
				if status.Version != "" {
					report.Status = &status
				}
				return err
			})
			collect(&report.Refused, "neighbors", func() (err error) {
				report.Neighbors, err = client.Neighbors()
				return err
			})
			collect(&report.Refused, "routes", func() (err error) {
				report.Routes, err = client.Routes()
				return err
			})
			collect(&report.Refused, "sessions", func() (err error) {
				report.Sessions, err = client.Sessions()
				return err
			})
			collect(&report.Refused, "peers", func() (err error) {
				report.Peers, err = client.Peers()
				return err
			})
			collect(&report.Refused, "metrics", func() (err error) {
				report.Metrics, err = client.Metrics()
				return err
			})
			return emit(cmd.OutOrStdout(), true, report, nil)
		},
	}
}

// collect runs one read and records its failure, so a node that answers five of six still produces a report
func collect(refused *[]string, name string, read func() error) {
	if err := read(); err != nil {
		*refused = append(*refused, name+": "+err.Error())
	}
}
