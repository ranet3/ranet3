// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package control

import (
	"fmt"
	"io"
	"strings"
)

// PathDebugExit is the requested exit beside the reconciler's own words on it
const PathDebugExit = PathDebug + "exit"

func init() {
	debugRead(PathDebugExit, "exit", ExitSource.DebugExit)
}

// ExitSource is a Source whose exit can be chosen
type ExitSource interface {
	DebugExit() ExitDebug
}

// ExitDebug is the requested exit, the number its table carries and what the
// reconciler last reported
type ExitDebug struct {
	Exit  ExitStatus `json:"exit"`
	Paths []ExitPath `json:"paths"`
	// RecordError is why the saved choice could not be read at the start
	RecordError string `json:"record_error,omitempty"`
	// Change numbers the requested table, and Applied is the newest number
	// whose routes and rules a pass has applied
	Change  uint64 `json:"change"`
	Applied uint64 `json:"applied"`
	// Owed says that the tun still has to follow the requested exit
	Owed bool `json:"owed"`
	// MTU is the size the tun runs, and Waiting the larger one its device has
	// not taken yet, under an exit the tun follows too
	MTU     int         `json:"mtu"`
	Waiting *MTUWaiting `json:"mtu_waiting,omitempty"`
	// Report is absent on a node with no reconciler
	Report *ExitReport `json:"report,omitempty"`
}

// ExitReport is the reconciler's report of its last turn: the change in force,
// what the pass judged, each step's error, and the change it could not take
type ExitReport struct {
	Change uint64 `json:"change"`
	// Outdated is a turn from before a stop, a start or a refused table, which
	// tells of none of them
	Outdated     bool   `json:"outdated,omitempty"`
	Stopped      bool   `json:"stopped"`
	Judged       bool   `json:"judged"`
	Asked        bool   `json:"asked"`
	Switch       string `json:"switch,omitempty"`
	SwitchError  string `json:"switch_error,omitempty"`
	RouteError   string `json:"route_error,omitempty"`
	RoutePending string `json:"route_pending,omitempty"`
	RuleError    string `json:"rule_error,omitempty"`
	OtherError   string `json:"other_error,omitempty"`
	// Doubt says that OtherError leaves the change itself in doubt
	Doubt bool `json:"doubt,omitempty"`
	// Left is why something of a refused table can still be there, where the
	// table before it could not be put back
	Left  string    `json:"left,omitempty"`
	Leads ExitLeads `json:"leads"`
	// StillDeleted is a switch deleted before a turn that did not try again
	StillDeleted  bool   `json:"still_deleted,omitempty"`
	Blocked       uint64 `json:"blocked,omitempty"`
	AdoptionError string `json:"adoption_error,omitempty"`
}

// ExitLeads tells of each family whether a default route and the rule to it lead
// the host's internet traffic into the tun. It is "into the tun" where they do,
// and else names what is missing, empty for the route.
type ExitLeads struct {
	IPv4 string `json:"ipv4,omitempty"`
	IPv6 string `json:"ipv6,omitempty"`
}

// DebugExit reads the requested exit and the reconciler's last report on it
func (c *Client) DebugExit() (ExitDebug, error) { return read[ExitDebug](c, PathDebugExit) }

// RenderExitDebug writes the exit as the list does and the report below it
func RenderExitDebug(w io.Writer, info ExitDebug) {
	for _, line := range ExitText(info.Exit) {
		fmt.Fprintln(w, line)
	}
	tun := fmt.Sprintf("MTU %d", info.MTU)
	if info.Owed {
		tun += ", the requested exit still owed"
	}
	if waiting := info.Waiting; waiting != nil {
		tun += fmt.Sprintf(", MTU %d waiting", waiting.MTU)
		if waiting.Error != "" {
			tun += ": " + waiting.Error
		}
	}
	rows := [][]string{
		{"Requested", info.Exit.Requested.Kind + " " + strings.TrimSpace(info.Exit.Requested.Name+" "+sidText(info.Exit.Requested.SIDs))},
		{"Applied", info.Exit.Applied.Kind + " " + strings.TrimSpace(info.Exit.Applied.Name+" "+sidText(info.Exit.Applied.SIDs))},
		{"Change", fmt.Sprintf("%d, %d applied last", info.Change, info.Applied)},
		{"TUN", tun},
		{"Report", reportLine(info.Report, info.Exit)},
	}
	if info.RecordError != "" {
		rows = append(rows, []string{"Choice", "unreadable: " + info.RecordError})
	}
	for _, path := range info.Paths {
		rows = append(rows, []string{"Path " + path.Name, sidText(path.SIDs)})
	}
	for i := range rows {
		rows[i][1] = strings.TrimSpace(rows[i][1])
	}
	pairs(w, rows)
}

func leadText(traffic, lead string) string {
	switch lead {
	case "":
		return ""
	case leadTUN:
		return ", " + traffic + " led " + lead
	case leadUnread:
		return ", " + traffic + " not known to be led into the tun: " + lead
	}
	return ", " + traffic + " not led into the tun: " + lead
}

func reportLine(r *ExitReport, exit ExitStatus) string {
	if r == nil {
		line := "none, this node runs no reconciler"
		if exit.Switch != "" {
			line += " and tries again to delete a kill switch an earlier instance may have left"
		}
		return line
	}
	state := "not judged"
	switch {
	case r.Stopped:
		state = "stopped"
	case r.Judged:
		state = "judged"
	}
	line := fmt.Sprintf("change %d %s", r.Change, state)
	if r.Outdated {
		line += ", outdated"
	}
	if r.Switch != "" {
		line += ", kill switch " + r.Switch
	}
	if r.StillDeleted {
		line += ", still deleted"
	}
	if r.Leads.IPv4 == r.Leads.IPv6 {
		line += leadText("host traffic", r.Leads.IPv4)
	} else {
		line += leadText("IPv4 host traffic", r.Leads.IPv4) + leadText("IPv6 host traffic", r.Leads.IPv6)
	}
	other := "other"
	if r.Doubt {
		other = "the change in doubt"
	}
	for _, step := range []struct{ name, err string }{
		{"kill switch", r.SwitchError}, {"routes", r.RouteError}, {"routes pending", r.RoutePending},
		{"rules", r.RuleError}, {other, r.OtherError}, {"left of a refused table", r.Left},
	} {
		if step.err != "" {
			line += ", " + step.name + ": " + reloadLineBreaks.Replace(step.err)
		}
	}
	if r.Blocked != 0 {
		line += fmt.Sprintf(", change %d not taken: %s", r.Blocked, r.AdoptionError)
	}
	return line
}
