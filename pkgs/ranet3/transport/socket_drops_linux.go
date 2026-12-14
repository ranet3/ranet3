// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package transport

import (
	"fmt"
	"log/slog"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// dropTally adds up what linux dropped at the sockets of a bind, those that closed since among them
type dropTally struct {
	// read is the count linux keeps of a socket, which a test answers in its place
	read func(syscall.RawConn) (uint32, error)

	mu sync.Mutex
	// open holds each socket from when it opened until just before it closes
	open  map[*udpSocket]*dropReading
	total SocketDrops
	// unread is set once a socket could not be read, which is logged that one time
	unread bool
}

// dropReading is the total a socket counts in and what linux answered for it last
type dropReading struct {
	total *uint64
	last  uint32
}

// follow counts the drops of socket in total, one of t's, from the 0 linux starts a new socket at
func (t *dropTally) follow(socket *udpSocket, total *uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.open[socket] = &dropReading{total: total}
}

// leave reads socket a last time before its caller closes it
// sum reads under the same lock, so it finds a socket open or its drops in the total, and reads none that closed
func (t *dropTally) leave(socket *udpSocket) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if reading := t.open[socket]; reading != nil {
		t.add(socket, reading)
		delete(t.open, socket)
	}
}

// sum reads every open socket and answers the totals, which never go back
func (t *dropTally) sum() SocketDrops {
	t.mu.Lock()
	defer t.mu.Unlock()
	for socket, reading := range t.open {
		t.add(socket, reading)
	}
	return t.total
}

// add needs t.mu held
// linux counts up in 32 bits from a socket's start to its end, so the difference in 32 bits is exact across a wrap while fewer than 2^32 drops fall between two readings
// a socket that cannot be read adds nothing until a reading of it succeeds, which adds what it dropped meanwhile, and the others still count
func (t *dropTally) add(socket *udpSocket, reading *dropReading) {
	count, err := t.read(socket.raw)
	if err != nil {
		if !t.unread {
			t.unread = true
			slog.Warn("transport could not read the kernel's count of drops at a socket, which adds nothing to the total until a reading of it succeeds", "err", err)
		}
		return
	}
	*reading.total += uint64(count - reading.last)
	reading.last = count
}

// socketDropped is linux's count of its drops at raw's socket since the socket opened, for whatever reason it dropped
// linux answers SO_MEMINFO from 4.12, and raw refuses once the socket closed
func socketDropped(raw syscall.RawConn) (uint32, error) {
	var meminfo [unix.SK_MEMINFO_VARS]uint32
	size := uint32(unsafe.Sizeof(meminfo))
	var errno syscall.Errno
	if err := raw.Control(func(fd uintptr) {
		// x/sys wraps no getsockopt that reads SO_MEMINFO's array
		_, _, errno = unix.Syscall6(unix.SYS_GETSOCKOPT, fd, unix.SOL_SOCKET, unix.SO_MEMINFO, uintptr(unsafe.Pointer(&meminfo)), uintptr(unsafe.Pointer(&size)), 0)
	}); err != nil {
		return 0, err
	}
	if errno != 0 {
		return 0, errno
	}
	return meminfoDrops(&meminfo, size)
}

// meminfoDrops is the drop count of an SO_MEMINFO reply of size bytes, and a reply that ends before the count is a reading that failed
func meminfoDrops(meminfo *[unix.SK_MEMINFO_VARS]uint32, size uint32) (uint32, error) {
	if end := uint32(unsafe.Sizeof(meminfo[0])) * (unix.SK_MEMINFO_DROPS + 1); size < end {
		return 0, fmt.Errorf("transport: SO_MEMINFO answered %d bytes, and the drop count ends at byte %d", size, end)
	}
	return meminfo[unix.SK_MEMINFO_DROPS], nil
}

func (b *udpBind) socketDrops() SocketDrops { return b.drops.sum() }
