// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package transport

import (
	"errors"
	"time"

	"golang.org/x/sys/unix"
)

// pastTransient runs read again, transientReadBackoff apart, while the kernel answers it with a lack of memory, which passes
// any other error of a shared socket's read ends its hub
func pastTransient(read func() error) error {
	for {
		err := read()
		if !errors.Is(err, unix.ENOMEM) && !errors.Is(err, unix.ENOBUFS) {
			return err
		}
		time.Sleep(transientReadBackoff)
	}
}
