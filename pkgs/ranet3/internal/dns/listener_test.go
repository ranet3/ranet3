// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build (linux && !android) || (darwin && !ios)

package dns

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

// replyWait bounds each wait for a reply or a datagram in these tests
const replyWait = 5 * time.Second

// echo answers each query with the query itself, QR set, and counts the calls
func echo(calls *atomic.Int32) answerer {
	return func(query []byte, _ bool) []byte {
		calls.Add(1)
		if len(query) < 12 {
			return nil
		}
		reply := bytes.Clone(query)
		reply[2] |= 0x80
		return reply
	}
}

// query is a header-only query message carrying id
func query(id uint16) []byte {
	message := make([]byte, 12)
	binary.BigEndian.PutUint16(message, id)
	return message
}

// listenFree listens on address at a port free for both transports when it binds
func listenFree(t *testing.T, address netip.Addr, answer answerer, drops *Drops) *listener {
	t.Helper()
	var lastErr error
	for range 20 {
		probe, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(netip.AddrPortFrom(address, 0)))
		if err != nil {
			t.Fatal(err)
		}
		port := probe.Addr().(*net.TCPAddr).AddrPort().Port()
		_ = probe.Close()
		l, err := listen(netip.AddrPortFrom(address, port), answer, drops)
		if err == nil {
			t.Cleanup(l.close)
			return l
		}
		lastErr = err
	}
	t.Fatalf("no port free for both transports on %s: %v", address, lastErr)
	return nil
}

func TestListenerAnswersTheHostOverUDPAndTCP(t *testing.T) {
	for _, address := range []string{"127.0.0.1", "::1"} {
		t.Run(address, func(t *testing.T) {
			var calls atomic.Int32
			drops := &Drops{}
			l := listenFree(t, netip.MustParseAddr(address), echo(&calls), drops)

			datagram, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(l.address))
			if err != nil {
				t.Fatal(err)
			}
			defer datagram.Close()
			if _, err := datagram.Write(query(7)); err != nil {
				t.Fatal(err)
			}
			_ = datagram.SetReadDeadline(time.Now().Add(replyWait))
			reply := make([]byte, 512)
			size, err := datagram.Read(reply)
			if err != nil || size != 12 || binary.BigEndian.Uint16(reply) != 7 || reply[2]&0x80 == 0 {
				t.Fatalf("the UDP reply reads %x, %v", reply[:size], err)
			}

			stream, err := net.DialTimeout("tcp", l.address.String(), replyWait)
			if err != nil {
				t.Fatal(err)
			}
			defer stream.Close()
			// two queries in one write, each answered in its own frame in the order sent
			var pipelined []byte
			for _, id := range []uint16{1, 2} {
				pipelined = binary.BigEndian.AppendUint16(pipelined, 12)
				pipelined = append(pipelined, query(id)...)
			}
			if _, err := stream.Write(pipelined); err != nil {
				t.Fatal(err)
			}
			_ = stream.SetReadDeadline(time.Now().Add(replyWait))
			for _, id := range []uint16{1, 2} {
				frame := make([]byte, 14)
				if _, err := io.ReadFull(stream, frame); err != nil {
					t.Fatalf("read the reply to query %d: %v", id, err)
				}
				if binary.BigEndian.Uint16(frame) != 12 || binary.BigEndian.Uint16(frame[2:]) != id {
					t.Fatalf("the reply to query %d reads %x", id, frame)
				}
			}
			if calls.Load() != 3 || drops.OffHost.Load() != 0 || drops.Unreported.Load() != 0 {
				t.Fatalf("%d queries answered, %d off-host and %d unreported datagrams dropped", calls.Load(), drops.OffHost.Load(), drops.Unreported.Load())
			}
		})
	}
}

func TestListenerClosesAConnectionWhoseQueryGetsNoReply(t *testing.T) {
	var calls atomic.Int32
	l := listenFree(t, netip.MustParseAddr("127.0.0.1"), echo(&calls), &Drops{})
	stream, err := net.DialTimeout("tcp", l.address.String(), replyWait)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	// a frame too short to hold a header has no reply
	if _, err := stream.Write([]byte{0, 2, 0, 0}); err != nil {
		t.Fatal(err)
	}
	_ = stream.SetReadDeadline(time.Now().Add(replyWait))
	if size, err := stream.Read(make([]byte, 16)); err != io.EOF {
		t.Fatalf("the connection read %d bytes and %v, not its close", size, err)
	}
}

func TestListenerClosesConnectionsPastItsLimit(t *testing.T) {
	var calls atomic.Int32
	drops := &Drops{}
	l := listenFree(t, netip.MustParseAddr("127.0.0.1"), echo(&calls), drops)
	held := make([]net.Conn, 0, maxConnections)
	defer func() {
		for _, conn := range held {
			_ = conn.Close()
		}
	}()
	for range maxConnections {
		conn, err := net.DialTimeout("tcp", l.address.String(), replyWait)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, conn)
	}
	deadline := time.Now().Add(replyWait)
	for {
		l.mu.Lock()
		served := len(l.conns)
		l.mu.Unlock()
		if served == maxConnections {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d of %d connections served", served, maxConnections)
		}
		time.Sleep(10 * time.Millisecond)
	}
	extra, err := net.DialTimeout("tcp", l.address.String(), replyWait)
	if err != nil {
		t.Fatal(err)
	}
	defer extra.Close()
	_ = extra.SetReadDeadline(time.Now().Add(replyWait))
	if _, err := extra.Read(make([]byte, 1)); err == nil {
		t.Fatal("a connection past the limit read data")
	}
	if drops.Busy.Load() != 1 {
		t.Fatalf("%d connections counted busy, want 1", drops.Busy.Load())
	}
}
