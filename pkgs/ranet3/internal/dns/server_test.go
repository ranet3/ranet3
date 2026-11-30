// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package dns

import (
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// freePort is a port UDP and TCP leave free on every listen address, as far as a probe tells
func freePort(t *testing.T) uint16 {
	t.Helper()
	for range 20 {
		probe, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(listenAddresses[0], 0)))
		if err != nil {
			t.Fatal(err)
		}
		port := uint16(probe.LocalAddr().(*net.UDPAddr).Port)
		probe.Close()
		free := true
		for _, address := range listenAddresses {
			datagrams, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(address, port)))
			if err != nil {
				free = false
				break
			}
			datagrams.Close()
			streams, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(netip.AddrPortFrom(address, port)))
			if err != nil {
				free = false
				break
			}
			streams.Close()
		}
		if free {
			return port
		}
	}
	t.Fatal("no port is free on every listen address")
	return 0
}

// exchange sends message to address over UDP and parses the reply
func exchange(address netip.AddrPort, message []byte, wait time.Duration) (dnsmessage.Message, error) {
	var reply dnsmessage.Message
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(address))
	if err != nil {
		return reply, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(wait)); err != nil {
		return reply, err
	}
	if _, err := conn.Write(message); err != nil {
		return reply, err
	}
	buffer := make([]byte, maxDatagram)
	n, err := conn.Read(buffer)
	if err != nil {
		return reply, err
	}
	return reply, reply.Unpack(buffer[:n])
}

// emitted records each event's kind and address
type emitted struct {
	mu     sync.Mutex
	events []string
}

func (e *emitted) emit(kind string, attrs ...slog.Attr) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, attr := range attrs {
		if attr.Key == "address" {
			kind += " " + attr.Value.String()
		}
	}
	e.events = append(e.events, kind)
}

func (e *emitted) list() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.events)
}

// authority is the addresses ns.Z answers at address
func authority(t *testing.T, address netip.AddrPort) []netip.Addr {
	t.Helper()
	reply, err := exchange(address, ask(t, "ns."+testZone+".", dnsmessage.TypeALL, 0, 0), replyWait)
	if err != nil {
		t.Fatal(err)
	}
	var addresses []netip.Addr
	for _, answer := range reply.Answers {
		switch body := answer.Body.(type) {
		case *dnsmessage.AResource:
			addresses = append(addresses, netip.AddrFrom4(body.A))
		case *dnsmessage.AAAAResource:
			addresses = append(addresses, netip.AddrFrom16(body.AAAA))
		}
	}
	return addresses
}

func TestServerBindsEachFamilyRetriesAFailedOneAndCloses(t *testing.T) {
	for blockedAt := range listenAddresses {
		blocked := listenAddresses[blockedAt]
		t.Run(blocked.String(), func(t *testing.T) {
			port := freePort(t)
			holder, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(blocked, port)))
			if err != nil {
				t.Fatal(err)
			}
			var events emitted
			s := newServer(port, func() *View { return viewTest }, events.emit, 20*time.Millisecond)
			t.Cleanup(s.Close)
			var others []netip.Addr
			for i, state := range s.Listeners() {
				if i == blockedAt {
					if state.Bound || state.Error == "" {
						t.Fatalf("the blocked family %+v", state)
					}
					continue
				}
				if !state.Bound {
					t.Fatalf("a family bound nothing while another was blocked: %+v", s.Listeners())
				}
				others = append(others, state.Address)
			}
			// ns.Z answers the families that bound alone
			if got := authority(t, netip.AddrPortFrom(others[0], port)); !slices.Equal(got, others) {
				t.Fatalf("ns answers %v, want %v", got, others)
			}
			time.Sleep(10 * 20 * time.Millisecond)
			if got := events.list(); !slices.Equal(got, []string{"dns.listen.failed " + blocked.String()}) {
				t.Fatalf("events %v, want one report of the run of failures", got)
			}
			holder.Close()
			deadline := time.Now().Add(replyWait)
			for !s.Listeners()[blockedAt].Bound {
				if time.Now().After(deadline) {
					t.Fatalf("the freed family never bound: %+v", s.Listeners())
				}
				time.Sleep(10 * time.Millisecond)
			}
			if got := authority(t, netip.AddrPortFrom(blocked, port)); !slices.Equal(got, listenAddresses) {
				t.Fatalf("ns answers %v once every family bound", got)
			}
			s.Close()
			s.Close()
			for _, state := range s.Listeners() {
				if state.Bound {
					t.Fatalf("closed server keeps %+v", state)
				}
			}
			if _, err := exchange(netip.AddrPortFrom(others[0], port), ask(t, testZone+".", dnsmessage.TypeSOA, 0, 0), 300*time.Millisecond); err == nil {
				t.Fatal("a closed server answered")
			}
		})
	}
}
