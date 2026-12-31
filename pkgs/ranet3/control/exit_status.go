// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package control

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// ExitChoice is one exit by its kind, with the name of a path and the segments
// of a path or a list in packet order
type ExitChoice struct {
	Kind string       `json:"kind"`
	Name string       `json:"name,omitempty"`
	SIDs []netip.Addr `json:"sids,omitempty"`
}

// ExitStatus is the exit the saved choice or the file asks for and what the
// node runs of it
type ExitStatus struct {
	Requested ExitChoice `json:"requested"`
	// Applied is the exit the tun steers to now, none while it refuses and where no
	// exit is chosen. It follows Requested once a pass has put in the routes, the
	// rules and the kill switch where Requested needs one, or while Stopped is set
	// once all is withdrawn. An exit left for direct egress stays until then.
	Applied ExitChoice `json:"applied"`
	// Traffic is where the host's internet traffic goes, exit where Applied
	// carries at least one family, refused or uplink. It is empty where the
	// reconciler's report does not settle that, and on a node with none while
	// Switch is set.
	Traffic string `json:"traffic,omitempty"`
	// LeftOut is the family Applied does not carry beside the one it does
	LeftOut *ExitLeftOut `json:"left_out,omitempty"`
	// MeshExits holds the exit the mesh selects, in each family this node has an
	// overlay address of, for what the host sends from that address. It is set only
	// while Requested is none and Verified, with no kill switch left.
	MeshExits []ExitMesh `json:"mesh_exits,omitempty"`
	// Own is set on a node that is an exit itself, whose Applied carries only a
	// part of what the host sends and nothing it forwards
	Own *ExitOwn `json:"own,omitempty"`
	// Verified is set while the reconciler's latest report shows Requested in
	// place, its routes, its rules and the kill switch as asked, and the tun
	// steers to it. A Fault does not clear it.
	Verified bool `json:"verified"`
	// Fault is the error of a step Requested does not wait for, from the pass
	// that shows Requested in place
	Fault string `json:"fault,omitempty"`
	// By is choice for a saved choice and default for cap.exit default
	By string `json:"by,omitempty"`
	// At is when the saved choice was made
	At      time.Time `json:"at,omitzero"`
	Default string    `json:"default,omitempty"`
	// Held is why the node runs no exit in place of the one it was asked for
	Held string `json:"held,omitempty"`
	// Sourced is set under cap.table.sourced, where no command changes the exit
	Sourced bool `json:"sourced,omitempty"`
	// Pending is the step Requested still waits for, absent once it is verified.
	// While Stopped is set it is the withdrawal, and once that is complete the
	// kill switch where one of another run or a rule of it may still refuse the
	// traffic, or with no reconciler where one may still stand.
	Pending *ExitPending `json:"pending,omitempty"`
	// Stopped is down or disabled where no reconciler pass takes the exit
	Stopped string `json:"stopped,omitempty"`
	// Uncarried is why Applied carries no family, empty where it carries one,
	// where it is no exit, once Stopped has withdrawn it and where the last pass
	// could not read the rules
	Uncarried string `json:"uncarried,omitempty"`
	// Record is how the last write or removal of the saved choice ended, where
	// it may not hold after a crash, and RecordCause why
	Record      string `json:"record,omitempty"`
	RecordCause string `json:"record_cause,omitempty"`
	Fallback    string `json:"fallback,omitempty"`
	// Switch is the kill switch as the reconciler's latest report gives it,
	// whichever change that is about. It is deletion failed as well while one of
	// another run or a rule of it may still refuse the host's traffic. On a node
	// with no reconciler it is that while one may still stand, and else empty.
	Switch string `json:"switch,omitempty"`
	// Paths counts cap.exit paths, and Defaults the default routes the mesh
	// gives this node a next hop for
	Paths    int `json:"paths"`
	Defaults int `json:"defaults"`
}

// ExitOwn is which part of its own traffic a node that is an exit itself sends
// over the exit it takes: TCP and UDP from the ports the host gives to new flows
type ExitOwn struct {
	// Ports is that range as the last pass read it, empty where none has
	Ports string `json:"ports,omitempty"`
	// Longer counts main's routes longer than /0 as last read, which go ahead of
	// the exit
	Longer ExitLonger `json:"longer"`
	// Strict is an rp_filter of 1 in force on the tun, under which Linux drops
	// each IPv4 answer that comes back over the exit. The check of a firewall
	// and the one of IPv6, which only a firewall makes, are not seen.
	Strict bool `json:"strict,omitempty"`
}

// ExitLonger is a count of routes in each family
type ExitLonger struct {
	IPv4 int `json:"ipv4"`
	IPv6 int `json:"ipv6"`
}

// ExitLeftOut is a family that an exit does not carry, why, and where its
// traffic goes instead, refused or uplink, or empty as in [ExitStatus]
type ExitLeftOut struct {
	Family  string `json:"family"`
	Traffic string `json:"traffic,omitempty"`
	Reason  string `json:"reason"`
}

// ExitMesh is the exit the mesh selects in a family by its own metric, with its
// router ID and the neighbor that leads to it, both empty where it selects none
type ExitMesh struct {
	Family   string `json:"family"`
	RouterID string `json:"router_id,omitempty"`
	Via      string `json:"via,omitempty"`
}

// ExitPending is the step a requested exit waits for and its last error, empty
// before the step has run
type ExitPending struct {
	Step  string `json:"step"`
	Error string `json:"error,omitempty"`
}

// ExitList is the answer exit list prints, from one read
type ExitList struct {
	Exit     ExitStatus `json:"exit"`
	Paths    []ExitPath `json:"paths"`
	Defaults []Route    `json:"defaults"`
}

// ExitPath is one entry of cap.exit paths
type ExitPath struct {
	Name string       `json:"name"`
	SIDs []netip.Addr `json:"sids"`
}

// MTUWaiting is a larger MTU the tun does not run yet
type MTUWaiting struct {
	MTU int `json:"mtu"`
	// Error is the device's last refusal, empty before the first try
	Error string `json:"error,omitempty"`
}

// Exits reads the requested exit, the paths and the mesh's defaults
func (c *Client) Exits() (ExitList, error) { return read[ExitList](c, PathExit) }

// ExitsWithin is Exits, ctx bounding the exchange beside the client's own
// timeout
func (c *Client) ExitsWithin(ctx context.Context) (ExitList, error) {
	return readWithin[ExitList](ctx, c, PathExit)
}

func (c ExitChoice) equal(other ExitChoice) bool {
	return c.Kind == other.Kind && c.Name == other.Name && slices.Equal(c.SIDs, other.SIDs)
}

func (c ExitChoice) exits() bool {
	return c.Kind == ExitKindAuto || c.Kind == ExitKindPath || c.Kind == ExitKindList
}

func (c ExitChoice) off() bool { return c.Kind == "" || c.Kind == ExitKindOff }

func (c ExitChoice) text() string {
	switch c.Kind {
	case ExitKindPath:
		return c.Name
	case ExitKindList:
		return "the segments " + sidText(c.SIDs)
	case ExitKindAuto:
		return "auto, the exit the mesh selects"
	case ExitKindUnknown:
		return "a choice it cannot read"
	}
	return "direct egress"
}

func sidText(sids []netip.Addr) string {
	text := make([]string, len(sids))
	for i, sid := range sids {
		text[i] = sid.String()
	}
	return strings.Join(text, " ")
}

// chosen says where Requested comes from, and names the default it overrides
func (e ExitStatus) chosen() string {
	if e.By == ExitByDefault {
		return "the file's default"
	}
	command := "ranet3 exit use"
	switch e.Requested.Kind {
	case ExitKindNone:
		command = "ranet3 exit clear"
	case ExitKindList:
		command += " --sids"
	}
	text := "chosen with " + command + " at " + utc(e.At)
	if e.overrides() {
		text += ", over the file's default " + e.Default
	}
	return text
}

func (e ExitStatus) overrides() bool {
	return e.By == ExitByChoice && e.Default != "" && e.Default != e.requestedName()
}

// requestedName is Requested as cap.exit default would write it, empty where
// it could not
func (e ExitStatus) requestedName() string {
	switch e.Requested.Kind {
	case ExitKindPath:
		return e.Requested.Name
	case ExitKindAuto:
		return ExitKindAuto
	}
	return ""
}

func utc(at time.Time) string { return at.UTC().Format(time.DateTime) + " UTC" }

// unchosen is a cap.exit block under which nothing was chosen, so its fallback
// holds nothing
func (e ExitStatus) unchosen() bool { return e.Requested.Kind == ExitKindNone && e.By == "" }

func (e ExitStatus) off() bool { return e.Requested.off() }

// inPlace reports whether the host's internet traffic goes where Requested
// sends it
func (e ExitStatus) inPlace() bool {
	switch {
	case e.off():
		return e.Traffic == ExitTrafficUplink && e.Applied.off()
	case e.Stopped != "" || e.Held != "":
		return false
	case e.Requested.Kind == ExitKindNone:
		return e.Traffic == ExitTrafficUplink
	}
	return e.Traffic == ExitTrafficExit && e.Applied.equal(e.Requested) && !e.unguarded()
}

// unguarded reports a choice that needs the kill switch, which the reconciler's
// report does not show standing. The tun then steers to an exit only where that
// was in before.
func (e ExitStatus) unguarded() bool {
	return e.Requested.exits() && e.Fallback != "uplink" && e.Switch != switchHolding && e.Switch != switchPassing
}

// unswitched reports an exit in use without a kill switch where the fallback asks
// for none
func (e ExitStatus) unswitched() bool {
	return e.Traffic == ExitTrafficExit && e.Fallback == "uplink" && (e.Switch == "" || e.Switch == switchDeleted)
}

// withdrawn reports a stopped node with nothing of its exit left, also where it
// waits for a kill switch that another run left
func (e ExitStatus) withdrawn() bool {
	return e.Stopped != "" && (e.Pending == nil || e.Pending.Step == "kill switch")
}

// awaits reports a stopped node that takes an exit once it runs again
func (e ExitStatus) awaits() bool {
	return e.withdrawn() && e.Held == "" && e.Requested.exits()
}

// stoppedBy says why no pass takes the exit, and which command ends that
func (e ExitStatus) stoppedBy() (state, ends string) {
	if e.Stopped == ExitStoppedDisabled {
		return "its reconciler is disabled", "ranet3 enable reconciler"
	}
	return "it is down", "ranet3 up"
}

// now tells where the host's internet traffic goes, whatever was asked for
func (e ExitStatus) now() string {
	state, ends := e.stoppedBy()
	switch {
	case e.awaits():
		return "takes no exit until " + ends + ", since " + state + e.without()
	case e.withdrawn() && e.Pending == nil && e.Held != "" && e.Fallback != "uplink":
		return "takes no exit" + e.without() + " until " + ends + " has it refused again"
	case e.withdrawn(), !e.Applied.exits():
		return "takes no exit" + e.without()
	case e.unguarded() && e.Traffic == ExitTrafficExit:
		return "still sends its internet traffic by " + e.Applied.text() + ", and its kill switch is not confirmed"
	}
	text := "takes " + e.Applied.text()
	switch {
	case e.unguarded():
		text = "still steers to " + e.Applied.text()
	case e.Stopped != "" || !e.Applied.equal(e.Requested):
		text = "still " + text
	}
	switch {
	case e.Uncarried != "":
		text += ", which carries nothing" + e.without() + ": " + e.Uncarried
	case e.Traffic != ExitTrafficExit:
		text += ", and the last pass could not tell whether it carries"
	}
	return text
}

// without tells where the internet traffic of a node goes that no exit carries
func (e ExitStatus) without() string {
	switch {
	case e.Traffic == ExitTrafficRefused:
		return ", and its internet traffic is refused"
	case e.Traffic == ExitTrafficUplink:
		return ", and its internet traffic leaves by its own uplink"
	case e.Switch == switchNotHolding:
		return ", and its kill switch does not hold"
	case e.Switch == switchDeleted:
		return ", and part of its internet traffic can go nowhere"
	case e.Switch != "" || e.Stopped != "":
		return ", and a kill switch may still refuse its internet traffic"
	}
	return ""
}

// asked names Requested and what asked for it, not whether it is in place
func (e ExitStatus) asked() string {
	switch {
	case e.off():
		return "writes no cap.exit now"
	case e.Held != "":
		text := "holds " + e.Requested.text()
		if e.By != "" && e.Requested.Kind != ExitKindUnknown {
			text += ", " + e.chosen()
		}
		return text + ": " + e.Held
	case e.unchosen():
		return "has none to take, since cap.exit writes no default and no exit is chosen"
	}
	return "was asked for " + e.Requested.text() + ", " + e.chosen()
}

// ExitText tells what the node's internet traffic takes, what the node was
// asked for and what stands between the two, one sentence or two an entry
func ExitText(e ExitStatus) []string {
	var lines []string
	add := func(line string) {
		if line != "" {
			lines = append(lines, line)
		}
	}
	switch {
	case !e.inPlace():
		line := "This node " + e.now() + ". It " + e.asked() + "."
		if e.unswitched() {
			line += e.switchText()
		}
		switch {
		case e.Held == "":
		case e.Sourced:
			line += " Under cap.table.sourced no command changes that. A reload of a file without cap.exit ends the choice, and the next one can write the block again."
		default:
			line += " Run ranet3 exit use or ranet3 exit clear to choose again."
		}
		add(line)
	case e.off():
		add("This node writes no cap.exit, so it chooses no exit. Its host traffic leaves by its uplink. " +
			"Traffic from its own prefixes takes the mesh's default where the mesh has one and this node is no exit itself.")
	case e.unchosen():
		add("This node sends its internet traffic by its own uplink, since cap.exit writes no default and no exit is chosen." + e.meshText())
		add(e.idleText())
	case e.Requested.Kind == ExitKindNone:
		add("This node sends its internet traffic by its own uplink, " + e.chosen() + "." + e.meshText())
		add(e.idleText())
	default:
		add("This node takes " + e.Requested.text() + ", " + e.chosen() + "." + e.switchText())
	}
	add(e.ownText())
	if e.LeftOut != nil {
		add(e.leftOutText() + ".")
	}
	switch {
	case e.Stopped != "" && (!e.off() || e.Pending != nil):
		add(e.stopText() + ".")
	case e.Pending != nil:
		add("The change is not in place yet, " + e.pendingText() + ".")
	case e.Fault != "":
		add(e.faultText() + ".")
	}
	if e.Record != "" {
		add(e.recordText() + ".")
	}
	return lines
}

// ownText says which part of its traffic a node that is an exit itself sends by
// the exit it takes, and is empty where that carries nothing
func (e ExitStatus) ownText() string {
	if e.Own == nil || e.Traffic != ExitTrafficExit {
		return ""
	}
	ports := "the ports the host gives to new connections"
	if e.Own.Ports != "" {
		ports = "ports " + e.Own.Ports
	}
	text := "This node is an exit itself, so that exit carries only TCP and UDP the host sends on its own account from " + ports +
		", and the rest of its internet traffic, ping's and what it forwards among it, leaves by its uplink. " +
		fmt.Sprintf("Its main table held %d IPv4 and %d IPv6 routes longer than /0 when last read, which go ahead of that exit.", e.Own.Longer.IPv4, e.Own.Longer.IPv6)
	if e.Own.Strict {
		text += " The rp_filter in force on its tun is 1, so Linux drops each IPv4 answer that comes back over that exit, and 2 lets them in."
	}
	return text
}

// meshText names the exit the mesh selects for what the host sends from an
// overlay address, with a space ahead of it, and is empty without MeshExits
func (e ExitStatus) meshText() string {
	const sent = " What it sends from an overlay address can leave by the exit the mesh selects, "
	if len(e.MeshExits) == 0 {
		return ""
	}
	if !slices.ContainsFunc(e.MeshExits, func(exit ExitMesh) bool { return exit.Via != "" }) {
		return sent + "which is none now."
	}
	if first := e.MeshExits[0]; !slices.ContainsFunc(e.MeshExits, func(exit ExitMesh) bool { return exit.RouterID != first.RouterID || exit.Via != first.Via }) {
		return sent + "now " + first.text() + "."
	}
	each := make([]string, len(e.MeshExits))
	for i, exit := range e.MeshExits {
		each[i] = exit.text() + " for " + familyLabel(exit.Family)
	}
	return sent + "now " + strings.Join(each, " and ") + "."
}

func (e ExitMesh) text() string {
	if e.Via == "" {
		return "none"
	}
	return "router ID " + e.RouterID + " via " + e.Via
}

// idleText says that a fallback which is not the uplink holds nothing while no
// exit is chosen, and what chooses one
func (e ExitStatus) idleText() string {
	switch {
	case e.Fallback == "uplink":
		return ""
	case e.Sourced && e.By == ExitByChoice:
		return "The fallback holds nothing until an exit is chosen. The saved choice outranks cap.exit default, and under cap.table.sourced no command changes that. " +
			"A reload of a file without cap.exit ends the choice, and the next one can write the block with the default to take."
	case e.Sourced:
		return "The fallback holds nothing until cap.exit default names an exit, since no command changes the exit under cap.table.sourced."
	}
	return "The fallback holds nothing until ranet3 exit use chooses an exit."
}

func (e ExitStatus) faultText() string {
	return "The reconciler's last pass failed at something else: " + reloadLineBreaks.Replace(e.Fault)
}

func (e ExitStatus) leftOutText() string {
	text := "The exit does not carry " + familyLabel(e.LeftOut.Family)
	switch {
	case e.LeftOut.Traffic == ExitTrafficRefused:
		text += ", which is refused"
	case e.LeftOut.Traffic == ExitTrafficUplink:
		text += ", which leaves by this node's own uplink"
	case e.Switch == switchDeleted:
		text += ", which can go nowhere"
	}
	return text + ": " + e.LeftOut.Reason
}

func (e ExitStatus) switchText() string {
	switch {
	case e.unswitched():
		return " No kill switch, since the fallback is the uplink."
	case e.Pending != nil:
		return ""
	case e.Switch != "":
		return " Kill switch " + e.Switch + "."
	}
	return ""
}

func (e ExitStatus) pendingText() string {
	text := "waiting for the " + e.Pending.Step
	if e.Pending.Error != "" {
		text += ": " + reloadLineBreaks.Replace(e.Pending.Error)
	}
	return text
}

// stopText tells how far a stopped node has withdrawn its exit, or what it waits
// for where it has none to withdraw
func (e ExitStatus) stopText() string {
	state, _ := e.stoppedBy()
	text := strings.ToUpper(state[:1]) + state[1:]
	switch {
	case e.Pending != nil && e.Pending.Step != "withdrawal":
		return text + ", " + e.pendingText()
	case e.awaits():
		return "The kernel holds no exit and no kill switch"
	case e.Pending == nil:
		return text + ", and the kernel holds no exit and no kill switch"
	case e.Pending.Error == "":
		return text + " and has yet to withdraw the exit and its kill switch"
	}
	return text + " and could not finish withdrawing the exit: " + reloadLineBreaks.Replace(e.Pending.Error)
}

func (e ExitStatus) recordText() string {
	text := "The choice is " + e.Record
	switch {
	case strings.HasPrefix(e.Record, "not"):
		text += ", and the next reload or start without cap.exit tries again, as does a reload that writes it, which is refused while that fails"
	case strings.HasPrefix(e.Record, "saved"):
		text += ", so a crash can undo it"
	default:
		text += ", so a crash can bring it back"
	}
	if e.RecordCause != "" {
		text += ": " + reloadLineBreaks.Replace(e.RecordCause)
	}
	return text
}

func exitLine(e ExitStatus) string {
	state, taken, pending := "not ready", 0, 0
	switch {
	case e.off():
		state = "off"
	case e.Verified && e.Held == "" && e.Uncarried == "":
		state = "ready"
	}
	if e.Traffic == ExitTrafficExit {
		taken = 1
	}
	if e.Pending != nil {
		pending = 1
	}
	return fmt.Sprintf("%s, %d in force, %d pending, %d paths, %d defaults", state, taken, pending, e.Paths, e.Defaults)
}

func exitNotes(e ExitStatus) []string {
	var notes []string
	add := func(note string) { notes = append(notes, note) }
	lower := func(text string) string { return strings.ToLower(text[:1]) + text[1:] }
	switch {
	case !e.inPlace():
		add(e.now() + ", " + e.asked())
	case e.unchosen() && e.Fallback != "uplink":
		add("no exit is chosen, so host traffic leaves by the uplink and fallback holds nothing")
	case e.By == ExitByChoice:
		add(e.Requested.text() + ", " + e.chosen())
	}
	if text := strings.TrimSuffix(strings.TrimSpace(e.meshText()), "."); text != "" && e.inPlace() {
		add(lower(text))
	}
	if e.unswitched() {
		add("no kill switch, since the fallback is the uplink")
	}
	if text := e.ownText(); text != "" {
		add(lower(strings.TrimSuffix(text, ".")))
	}
	if e.LeftOut != nil {
		add(lower(e.leftOutText()))
	}
	switch {
	case e.Stopped != "" && !e.awaits() && (!e.off() || e.Pending != nil):
		add(lower(e.stopText()))
	case e.Pending != nil:
		add(e.pendingText())
	case e.Fault != "":
		add(lower(e.faultText()))
	}
	if e.Record != "" {
		add(lower(e.recordText()))
	}
	return notes
}

// RenderExitList writes the requested exit, each path exit use can choose and
// the defaults the mesh offers
func RenderExitList(w io.Writer, list ExitList) {
	for _, line := range ExitText(list.Exit) {
		fmt.Fprintln(w, line)
	}
	if !list.Exit.off() {
		rows := make([][]string, 0, len(list.Paths)+2)
		row := func(segments string, choice ExitChoice) {
			name := choice.Name
			switch choice.Kind {
			case ExitKindAuto:
				name = ExitKindAuto
			case ExitKindList:
				name = "--sids"
			}
			rows = append(rows, []string{name, segments, list.Exit.stateOf(choice)})
		}
		for _, path := range list.Paths {
			row(sidText(path.SIDs), ExitChoice{Kind: ExitKindPath, Name: path.Name, SIDs: path.SIDs})
		}
		// a node that is an exit itself is refused auto
		if list.Exit.Own == nil {
			row("the exit the mesh selects", ExitChoice{Kind: ExitKindAuto})
		}
		for i, choice := range []ExitChoice{list.Exit.Requested, list.Exit.Applied} {
			if choice.Kind == ExitKindList && (i == 0 || !choice.equal(list.Exit.Requested)) {
				row(sidText(choice.SIDs), choice)
			}
		}
		table(w, []string{"Path", "Segments", "State"}, rows)
	}
	RenderExitNodes(w, list.Defaults)
}

// stateOf is a choice's place in the exit list. A path whose segments the file
// has changed since the tun took it is requested while the tun takes the old.
func (e ExitStatus) stateOf(choice ExitChoice) string {
	var states []string
	requested := choice.equal(e.Requested)
	switch {
	case requested && e.Held != "":
		states = append(states, "held")
	case choice.equal(e.Applied) && e.Traffic == ExitTrafficExit:
		states = append(states, "in force")
	case requested:
		states = append(states, "requested")
	}
	if choice.equal(e.Applied) && e.Uncarried != "" {
		states = append(states, "carries nothing")
	}
	if name := (ExitStatus{Requested: choice}).requestedName(); name != "" && name == e.Default {
		states = append(states, "default")
	}
	if len(states) == 0 {
		return "not chosen"
	}
	return strings.Join(states, ", ")
}
