// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"fmt"
	"strconv"
	"strings"
)

// The protocols and the port a rule of the reconciler's selects by, as an IP header numbers them and as BGP listens
const (
	protocolTCP = 6
	protocolUDP = 17
	portBGP     = 179
)

// lastRulePort is the last port a range of a rule can hold
const lastRulePort = 65534

// Ports is a range of ports with both its ends, the zero value being none. Linux takes no range that begins at 0 or ends at 65535
// (fib_rule_port_range_valid).
type Ports struct{ First, Last uint16 }

// ParsePorts reads net.ipv4.ip_local_port_range, the range Linux gives a flow of either family that asks for no port, as the range
// of a rule, so one that ends at 65535 is cut by that port
func ParsePorts(text string) (Ports, error) {
	fields := strings.Fields(text)
	if len(fields) != 2 {
		return Ports{}, fmt.Errorf("kernel: net.ipv4.ip_local_port_range reads %q, want two ports", text)
	}
	first, firstErr := strconv.ParseUint(fields[0], 10, 16)
	last, lastErr := strconv.ParseUint(fields[1], 10, 16)
	if firstErr != nil || lastErr != nil {
		return Ports{}, fmt.Errorf("kernel: net.ipv4.ip_local_port_range reads %q, want two ports", text)
	}
	last = min(last, lastRulePort)
	if first == 0 || first > last {
		return Ports{}, fmt.Errorf("kernel: net.ipv4.ip_local_port_range reads %q, which no rule can select", text)
	}
	return Ports{First: uint16(first), Last: uint16(last)}, nil
}

// String is the range as `ip rule` spells it
func (p Ports) String() string {
	if p.First == p.Last {
		return fmt.Sprint(p.First)
	}
	return fmt.Sprintf("%d-%d", p.First, p.Last)
}

// Flow is the protocol and the ports a rule selects a packet by, the zero value selecting by none of them
type Flow struct {
	Proto        uint8
	Sport, Dport Ports
}

// String is the selectors as `ip rule` spells them, empty for none
func (f Flow) String() string {
	var parts []string
	switch f.Proto {
	case 0:
	case protocolTCP:
		parts = append(parts, "ipproto tcp")
	case protocolUDP:
		parts = append(parts, "ipproto udp")
	default:
		parts = append(parts, fmt.Sprintf("ipproto %d", f.Proto))
	}
	if f.Sport != (Ports{}) {
		parts = append(parts, "sport "+f.Sport.String())
	}
	if f.Dport != (Ports{}) {
		parts = append(parts, "dport "+f.Dport.String())
	}
	return strings.Join(parts, " ")
}

// selectors is the set of what f selects by
func (f Flow) selectors() Selectors {
	var out Selectors
	if f.Proto != 0 {
		out |= SelectorIPProto
	}
	if f.Sport != (Ports{}) {
		out |= SelectorSport
	}
	if f.Dport != (Ports{}) {
		out |= SelectorDport
	}
	return out
}

// flowPriority reports a priority at which the reconciler writes rules that select by a Flow. At any other one a rule that does is
// another writer's, whatever protocol it carries.
func flowPriority(priority uint32) bool {
	switch priority {
	case priorityCapturedPast, priorityCapturedOwn, priorityCapturedUnsourced, priorityHostPastMesh, priorityOwn, priorityCatchAll:
		return true
	}
	return false
}
