// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package dns

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"ranet3.com/pkgs/ranet3/internal/netnstest"
)

// counted answers through respond, counting each query it is handed
func counted(calls *atomic.Int32, respond answerer) answerer {
	return func(query []byte, datagram bool) []byte {
		calls.Add(1)
		return respond(query, datagram)
	}
}

// upstream stands for a server a forwarding resolver would ask, counting
// every datagram and connection reaching port 53 of its address
type upstream struct {
	address netip.Addr
	heard   atomic.Int32
}

func startUpstream(t *testing.T, thread *netnstest.Thread, address netip.Addr) *upstream {
	t.Helper()
	u := &upstream{address: address}
	var closers []io.Closer
	if err := thread.Do(func() error {
		datagrams, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(address, 53)))
		if err != nil {
			return err
		}
		streams, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(netip.AddrPortFrom(address, 53)))
		if err != nil {
			datagrams.Close()
			return err
		}
		closers = append(closers, datagrams, streams)
		go func() {
			buffer := make([]byte, maxDatagram)
			for {
				if _, _, err := datagrams.ReadFrom(buffer); err != nil {
					return
				}
				u.heard.Add(1)
			}
		}()
		go func() {
			for {
				conn, err := streams.Accept()
				if err != nil {
					return
				}
				u.heard.Add(1)
				conn.Close()
			}
		}()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, closer := range closers {
			closer.Close()
		}
	})
	return u
}

// streamExchange sends message to address over TCP and parses the reply
func streamExchange(address netip.AddrPort, message []byte) (dnsmessage.Message, error) {
	var reply dnsmessage.Message
	conn, err := net.DialTimeout("tcp", address.String(), replyWait)
	if err != nil {
		return reply, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(replyWait)); err != nil {
		return reply, err
	}
	if _, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(message))), message...)); err != nil {
		return reply, err
	}
	var length [2]byte
	if _, err := io.ReadFull(conn, length[:]); err != nil {
		return reply, err
	}
	body := make([]byte, binary.BigEndian.Uint16(length[:]))
	if _, err := io.ReadFull(conn, body); err != nil {
		return reply, err
	}
	return reply, reply.Unpack(body)
}

// TestListenerForwardsNothingArrivingOffHost is row Lc5: an out-of-zone query
// by each sender of Lc3 over UDP, and a connection by each over TCP as Lc4
// opens it, arrives on the capture and is never answered, and no upstream on
// the host or the LAN hears anything, while the host's own out-of-zone query
// is refused by the resolver over each transport and forwarded nowhere
func TestListenerForwardsNothingArrivingOffHost(t *testing.T) {
	s := newSiteAnswering(t, func(s *site) answerer { return counted(&s.calls, testResponder(viewTest).respond) })
	upstreams := []*upstream{
		startUpstream(t, s.host, netip.MustParseAddr("127.0.0.1")),
		startUpstream(t, s.lan, lanAddress[4].Addr()),
		startUpstream(t, s.lan, lanAddress[6].Addr()),
	}
	outside := ask(t, "example.com.", dnsmessage.TypeA, 0, 0)
	port := uint16(42000)
	for _, address := range listenAddresses {
		for _, from := range s.senders() {
			t.Run(fmt.Sprintf("ipv%d/%s", family(address), from.name), func(t *testing.T) {
				port++
				source, target := netip.AddrPortFrom(from.from(family(address)), port), netip.AddrPortFrom(address, 53)
				if err := from.send(udpPacket(source, target, outside)); err != nil {
					t.Fatal(err)
				}
				if !s.arrived(from.link, func(raw []byte) bool {
					src, dst, ok := parseUDP(raw)
					return ok && src == source && dst == target
				}) {
					t.Fatalf("unverified: the capture on %s shows no datagram arriving", from.link)
				}
				if s.left(from.link, func(raw []byte) bool {
					src, dst, ok := parseUDP(raw)
					return ok && src == target && dst == source
				}) {
					t.Fatalf("an answer left %s", from.link)
				}
				port++
				source = netip.AddrPortFrom(source.Addr(), port)
				if err := from.send(tcpPacket(source, target, 1, 0, tcpSYN)); err != nil {
					t.Fatal(err)
				}
				if !s.arrived(from.link, func(raw []byte) bool {
					src, dst, flags, _, _, ok := parseTCP(raw)
					return ok && src == source && dst == target && flags == tcpSYN
				}) {
					t.Fatalf("unverified: the capture on %s shows no SYN arriving", from.link)
				}
				if s.left(from.link, synAck(target, source)) || s.left("lo", synAck(target, source)) {
					t.Fatal("port 53 answered a SYN arriving off the host")
				}
				if s.calls.Load() != 0 {
					t.Fatalf("the resolver was handed %d queries arriving off the host", s.calls.Load())
				}
			})
		}
	}
	for _, address := range listenAddresses {
		target := netip.AddrPortFrom(address, 53)
		if err := s.host.Do(func() error {
			for transport, exchange := range map[string]func() (dnsmessage.Message, error){
				"udp": func() (dnsmessage.Message, error) { return exchange(target, outside, replyWait) },
				"tcp": func() (dnsmessage.Message, error) { return streamExchange(target, outside) },
			} {
				if reply, err := exchange(); err != nil || reply.Header.RCode != dnsmessage.RCodeRefused || len(reply.Answers) != 0 {
					return fmt.Errorf("the host's out-of-zone query over %s at %s answered %+v, %v", transport, target, reply.Header, err)
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(silence)
	for _, u := range upstreams {
		if heard := u.heard.Load(); heard != 0 {
			t.Errorf("the upstream at %s heard %d datagrams or connections", u.address, heard)
		}
	}
	if s.calls.Load() != 4 {
		t.Fatalf("the resolver answered %d of the host's 4 queries", s.calls.Load())
	}
}
