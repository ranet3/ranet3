// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"fmt"
	"strconv"
	"strings"
)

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

// String is the range as `ip rule` spells it, empty for none
func (p Ports) String() string {
	switch {
	case p == Ports{}:
		return ""
	case p.First == p.Last:
		return fmt.Sprint(p.First)
	}
	return fmt.Sprintf("%d-%d", p.First, p.Last)
}

// Flow is the protocol and the ports a rule selects a packet by, the zero value selecting by none of them
type Flow struct {
	Proto        uint8
	Sport, Dport Ports
}

// Protocol is the protocol as `ip rule` spells it, empty for none
func (f Flow) Protocol() string {
	switch f.Proto {
	case 0:
		return ""
	case protocolTCP:
		return "tcp"
	case protocolUDP:
		return "udp"
	}
	return fmt.Sprint(f.Proto)
}

// String is the selectors as `ip rule` spells them, empty for none
func (f Flow) String() string {
	var parts []string
	if f.Proto != 0 {
		parts = append(parts, "ipproto "+f.Protocol())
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
