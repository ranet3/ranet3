// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package esp

import "errors"

// ErrByteLimit refuses a packet that would exceed the Child SA's byte lifetime.
var ErrByteLimit = errors.New("esp: Child SA byte lifetime exhausted")

// ByteLimit returns the number of ESP wire bytes permitted in this direction.
func (o *OutboundSA) ByteLimit() uint64 { return o.byteLimit }

func (o *OutboundSA) countBytes(n uint64) error {
	if o.byteLimit == 0 {
		return nil
	}
	for {
		used := o.bytes.Load()
		if used >= o.byteLimit || n > o.byteLimit-used {
			o.askByteRekey()
			return ErrByteLimit
		}
		if o.bytes.CompareAndSwap(used, used+n) {
			if used+n >= o.byteLimit-o.byteLimit/10 {
				o.askByteRekey()
			}
			return nil
		}
	}
}

func (o *OutboundSA) askByteRekey() {
	if !o.byteRekey.Load() && o.onByteRekey != nil && o.onByteRekey() {
		o.byteRekey.Store(true)
	}
}
