// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux

package netstack

func (m *Mesh) writeInbound(lane int, frames [][]byte) {
	m.writeInboundCounted(lane, frames, nil, hostWriteOther)
}
