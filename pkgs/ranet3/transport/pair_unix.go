// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package transport

import (
	"errors"
	"net"
	"os"
	"slices"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// longPast is a deadline that is over whatever the clock says
var longPast = time.Unix(1, 0)

// pairReader ends the reads of a socket connected to one peer once its pair let go of it and what the kernel queued in it is read
type pairReader struct {
	conn *net.UDPConn
	raw  syscall.RawConn
}

// empty fails the read under way and every later read and write before it looks at the socket, which has receiver take over
// a send that still found the socket takes the shared one
func (r *pairReader) empty() { _ = r.conn.SetDeadline(longPast) }

// receiver is receive until empty, and from then on for as long as something is queued, pairEmptying at most
// what receive still has of an earlier read goes out ahead of that, since it reads for none of it
func (r *pairReader) receiver(receive receiveFunc) receiveFunc {
	var until time.Time
	return func(pool *blockPool, bufs [][]byte, sizes []int, endpoints []Endpoint, records []receiveRecord, refused *refusals) (int, error) {
		n, err := receive(pool, bufs, sizes, endpoints, records, refused)
		if err == nil || !errors.Is(err, os.ErrDeadlineExceeded) {
			return n, err
		}
		if until.IsZero() {
			until = time.Now().Add(pairEmptying)
			// the write lock is free once the send under way is over, and no other starts
			_ = r.raw.Write(func(uintptr) bool { return true })
			leavePeer(r.raw)
		}
		if !readable(r.raw) {
			return 0, errPairEmptied
		}
		// not without a deadline, since a read can find what poll reported to be a datagram with a bad checksum and wait
		_ = r.conn.SetReadDeadline(until)
		n, err = receive(pool, bufs, sizes, endpoints, records, refused)
		_ = r.conn.SetReadDeadline(longPast)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return 0, errPairEmptied
		}
		return n, err
	}
}

// readable reports whether a read of raw's socket finds something, and false once the socket closed
func readable(raw syscall.RawConn) bool {
	found := false
	_ = raw.Control(func(fd uintptr) {
		polled := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		for {
			if _, err := unix.Poll(polled, 0); !errors.Is(err, unix.EINTR) {
				break
			}
		}
		found = polled[0].Revents&unix.POLLIN != 0
	})
	return found
}

// retryICMP reads once more after a connected socket reports an earlier datagram's ICMP error
// a repeated error drops the pair through receiveLoop instead of starving its datagrams
func retryICMP(fn receiveFunc) receiveFunc {
	return func(pool *blockPool, bufs [][]byte, sizes []int, endpoints []Endpoint, records []receiveRecord, refused *refusals) (int, error) {
		n, err := fn(pool, bufs, sizes, endpoints, records, refused)
		if err == nil || !icmpReported(err) {
			return n, err
		}
		return fn(pool, bufs, sizes, endpoints, records, refused)
	}
}

// pastICMP sends packets with write, once more past an error the kernel handed the socket for an ICMP error an earlier datagram drew
// the send that returns such an error consumes it, so a write that fails again fails for a cause of its own
// the socket still carries the pair past a refusal for size, whose datagrams the shared socket reports in a PathMTUError
func pastICMP(write func([][]byte) (int, error), packets [][]byte) (int, bool, error) {
	sent, err := write(packets)
	if err == nil {
		return sent, true, nil
	}
	if !icmpReported(err) {
		return sent, false, err
	}
	more, err := write(packets[sent:])
	return sent + more, err == nil || errors.Is(err, unix.EMSGSIZE), err
}

// icmpReported reports whether err is one the kernel hands a connected socket for an ICMP error
func icmpReported(err error) bool {
	errno, ok := errors.AsType[unix.Errno](err)
	return ok && slices.Contains(icmpErrnos, errno)
}
