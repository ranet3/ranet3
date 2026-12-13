// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package transport

import (
	"fmt"
	"net"
	"testing"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

// countedConn counts the calls and the messages the kernel takes
type countedConn struct {
	conn            udpBatchConn
	calls, messages int
}

func (c *countedConn) WriteBatch(messages []ipv4.Message, flags int) (int, error) {
	n, err := c.conn.WriteBatch(messages, flags)
	c.calls++
	c.messages += max(n, 0)
	return n, err
}

// sealedSize is the bytes an inner packet of size leaves ESP with, padded to 4 bytes behind 16 bytes of header and IV and ahead of 16 of ICV
func sealedSize(size int) int { return (size+2+3)&^3 + 32 }

// benchReader takes what arrives on a loopback socket and throws it away
// with gro it takes a segmented send whole as a hub does, and without it the kernel cuts the send into its datagrams first, as it does for a device that cannot
func benchReader(b *testing.B, gro bool) *net.UDPAddr {
	b.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = conn.Close() })
	raw, err := conn.SyscallConn()
	if err != nil {
		b.Fatal(err)
	}
	if gro {
		var optionErr error
		if err := raw.Control(func(fd uintptr) { optionErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_GRO, 1) }); err != nil || optionErr != nil {
			b.Fatal(err, optionErr)
		}
	}
	read := newUDPReader(raw, receiveVector(espSendBatch))
	for i := range read.messages {
		read.messages[i].Buffers[0] = make([]byte, readBufferSize)
	}
	go func() {
		for {
			if _, err := read.read(); err != nil {
				return
			}
		}
	}()
	return conn.LocalAddr().(*net.UDPAddr)
}

// BenchmarkSend is one sender's sends of 128 datagrams of one size over loopback, next to each other in memory as one batch seals them, or apart as 128 batches of one packet do
// on the shared socket, and on the socket connected to the peer that a busy pair sends on
// ns/packet holds the kernel's whole path to the reader's queue, since loopback runs it inside the send
func BenchmarkSend(b *testing.B) {
	for _, inner := range []int{64, 512, 1400} {
		for _, gro := range []bool{true, false} {
			for _, connected := range []bool{false, true} {
				for _, separate := range []bool{false, true} {
					b.Run(fmt.Sprintf("inner=%d/gro=%v/connected=%v/apart=%v", inner, gro, connected, separate), func(b *testing.B) {
						benchmarkSend(b, sealedSize(inner), gro, connected, separate)
					})
				}
			}
		}
	}
}

func benchmarkSend(b *testing.B, size int, gro, connected, separate bool) {
	to := benchReader(b, gro)
	bind, _, _, err := openPacketBind(0, testPrepare(), nil, nil)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = bind.Close() })
	udp, ep := bind.(*udpBind), &udpEndpoint{addr: to}
	socket := udp.v4
	send := func(packets [][]byte) error { return udp.Send(packets, ep) }
	if connected {
		pair, _, err := udp.connectPair(udp.pairOf(ep))
		if err != nil {
			b.Fatal(err)
		}
		b.Cleanup(func() { _ = pair.Close() })
		socket = pair.(*udpPair).socket
		send = func(packets [][]byte) error {
			_, _, err := pair.transmit(packets, ep)
			return err
		}
	}
	count := &countedConn{conn: socket.pc}
	socket.pc = count
	packets := numbered(espSendBatch, size)
	if separate {
		packets = apart(packets)
	}
	b.ReportAllocs()
	for b.Loop() {
		if err := send(packets); err != nil {
			b.Fatal(err)
		}
	}
	sent := float64(b.N * espSendBatch)
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/sent, "ns/packet")
	b.ReportMetric(float64(count.calls)/sent, "calls/packet")
	b.ReportMetric(float64(count.messages)/sent, "messages/packet")
}
