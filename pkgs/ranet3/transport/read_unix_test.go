// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package transport

import (
	"errors"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"
)

// shortOfMemory is how many reads in a row a test fails for a lack of memory
const shortOfMemory = 1000

// a read that fails for a lack of memory runs again only after the backoff, however often it fails, and ends with the first answer that is none
// each error comes as a platform's reader hands it, bare, from a system call or from Go's net
func TestReadsShortOfMemoryRunAgainABackoffApart(t *testing.T) {
	for _, wrap := range []func(unix.Errno) error{
		func(errno unix.Errno) error { return errno },
		func(errno unix.Errno) error { return os.NewSyscallError("recvmmsg", errno) },
		func(errno unix.Errno) error {
			return &net.OpError{Op: "read", Net: "udp4", Err: os.NewSyscallError("recvmsg", errno)}
		},
	} {
		for _, last := range []error{nil, wrap(unix.EIO), wrap(unix.ECONNREFUSED), net.ErrClosed} {
			synctest.Test(t, func(t *testing.T) {
				start, reads := time.Now(), 0
				err := pastTransient(func() error {
					reads++
					switch {
					case reads > shortOfMemory:
						return last
					case reads%2 == 0:
						return wrap(unix.ENOBUFS)
					}
					return wrap(unix.ENOMEM)
				})
				if !errors.Is(err, last) || reads != shortOfMemory+1 {
					t.Errorf("%d reads ended in %v, want %d ending in %v", reads, err, shortOfMemory+1, last)
				}
				if took := time.Since(start); took != shortOfMemory*transientReadBackoff {
					t.Errorf("%d failed reads took %s, want %s", shortOfMemory, took, shortOfMemory*transientReadBackoff)
				}
			})
		}
	}
}
