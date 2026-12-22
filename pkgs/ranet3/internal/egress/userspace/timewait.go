// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package userspace

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"sync"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// The stack forwards no SYN in TIME_WAIT. Only a SYN past the same
// endpoint's last RCV.NXT may retire it before delivery.
type timeWait struct {
	mu    sync.Mutex
	fins  map[stack.TransportEndpointID]finRecord
	order []stack.TransportEndpointID
	limit int
}

type finRecord struct {
	endpoint *tcp.Endpoint
	next     uint32
	acked    bool
}

func newTimeWait(limit int) *timeWait {
	return &timeWait{fins: map[stack.TransportEndpointID]finRecord{}, limit: limit}
}

// segment is the four-tuple, flags and sequence number of raw, a TCP
// segment in an unfragmented packet with no IPv6 extension header, and false
// for any other packet
func segment(raw []byte) (id stack.TransportEndpointID, network tcpip.NetworkProtocolNumber, flags header.TCPFlags, seq uint32, ok bool) {
	var body []byte
	switch {
	case len(raw) >= header.IPv4MinimumSize && raw[0]>>4 == 4:
		ihl := int(raw[0]&0x0f) * 4
		if raw[9] != 6 || binary.BigEndian.Uint16(raw[6:8])&0x3fff != 0 || len(raw) < ihl {
			return id, 0, 0, 0, false
		}
		network, body = header.IPv4ProtocolNumber, raw[ihl:]
	case len(raw) >= header.IPv6MinimumSize && raw[0]>>4 == 6:
		if raw[6] != 6 {
			return id, 0, 0, 0, false
		}
		network, body = header.IPv6ProtocolNumber, raw[40:]
	default:
		return id, 0, 0, 0, false
	}
	if len(body) < header.TCPMinimumSize || len(body) < int(body[12]>>4)*4 {
		return id, 0, 0, 0, false
	}
	tcp := header.TCP(body)
	from, to := packetAddresses(raw)
	id.Remote, id.Local = netip.AddrPortFrom(from, tcp.SourcePort()), netip.AddrPortFrom(to, tcp.DestinationPort())
	return id, network, tcp.Flags(), tcp.SequenceNumber(), true
}

func (w *timeWait) see(s *stack.Stack, raw []byte) bool {
	id, network, flags, seq, ok := segment(raw)
	if !ok {
		return false
	}
	if flags&header.TCPFlagFin != 0 {
		ep, isTCP := s.FindTransportEndpoint(network, tcp.ProtocolNumber, id, nicID).(*tcp.Endpoint)
		if isTCP {
			w.record(id, ep)
		}
		return false
	}
	if flags&(header.TCPFlagSyn|header.TCPFlagAck|header.TCPFlagRst) != header.TCPFlagSyn {
		return false
	}
	// The stack sends the closing ACK before entering TIME_WAIT. Reading
	// the record first could pick up an earlier cumulative ACK.
	ep, isTCP := s.FindTransportEndpoint(network, tcp.ProtocolNumber, id, nicID).(*tcp.Endpoint)
	if !isTCP || !inTimeWait(ep) {
		return false
	}
	w.mu.Lock()
	last := w.fins[id]
	w.mu.Unlock()
	if last.endpoint != ep || !last.acked || !reuses(last.next, seq) {
		return false
	}
	ep.Abort()
	return true
}

// Every ACK the stack sends without RST names its endpoint's RCV.NXT, even
// one to an out-of-window FIN. A reset to a segment no endpoint holds
// acknowledges that segment instead (RFC 9293 section 3.5.2).
func (w *timeWait) acknowledge(pkt *stack.PacketBuffer) {
	network, body := pkt.NetworkHeader().Slice(), pkt.TransportHeader().Slice()
	if len(body) < header.TCPMinimumSize {
		return
	}
	tcpHeader := header.TCP(body)
	if tcpHeader.Flags()&(header.TCPFlagAck|header.TCPFlagRst) != header.TCPFlagAck {
		return
	}
	from, to := packetAddresses(network)
	id := stack.TransportEndpointID{Local: netip.AddrPortFrom(from, tcpHeader.SourcePort()), Remote: netip.AddrPortFrom(to, tcpHeader.DestinationPort())}
	w.mu.Lock()
	if record, ok := w.fins[id]; ok && (!record.acked || record.next != tcpHeader.AckNumber()) {
		record.next, record.acked = tcpHeader.AckNumber(), true
		w.fins[id] = record
	}
	w.mu.Unlock()
}

func (w *timeWait) record(id stack.TransportEndpointID, ep *tcp.Endpoint) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if record, ok := w.fins[id]; ok {
		if record.endpoint == ep {
			return
		}
		at := slices.Index(w.order, id)
		w.order = slices.Delete(w.order, at, at+1)
	}
	w.order = append(w.order, id)
	w.fins[id] = finRecord{endpoint: ep}
	for len(w.order) > w.limit {
		delete(w.fins, w.order[0])
		w.order = w.order[1:]
	}
}

// The stack compares sequence numbers alone, a departure from the
// timestamp rule in RFC 9293 section 3.6.1 and RFC 6191 section 2.
func reuses(next, syn uint32) bool { return int32(syn-next) > 0 }

// closedEndpoints keeps endpoints admitted in TIME_WAIT, oldest first.
// Only endpoints still read in TIME_WAIT may give way to the cap.
type closedEndpoints struct {
	mu    sync.Mutex
	queue []*tcp.Endpoint
	limit int
}

// add admits only endpoints read in TIME_WAIT and counts those read there
// before calls to Abort for room. An endpoint can end before Abort takes its
// lock, so the count can include one that has already ended.
func (c *closedEndpoints) add(ep *tcp.Endpoint) int {
	c.mu.Lock()
	if !inTimeWait(ep) {
		c.mu.Unlock()
		return 0
	}
	c.queue = append(c.queue, ep)
	if len(c.queue) > c.limit {
		c.queue = slices.DeleteFunc(c.queue, func(ep *tcp.Endpoint) bool { return !inTimeWait(ep) })
	}
	var aborted []*tcp.Endpoint
	if over := len(c.queue) - c.limit; over > 0 {
		aborted = slices.Clone(c.queue[:over])
		c.queue = slices.Delete(c.queue, 0, over)
	}
	c.mu.Unlock()
	count := 0
	for _, ep := range aborted {
		if inTimeWait(ep) {
			ep.Abort()
			count++
		}
	}
	return count
}

// inTimeWait reports whether ep still holds TIME_WAIT
func inTimeWait(ep *tcp.Endpoint) bool {
	return ep.EndpointState() == tcp.StateTimeWait
}
