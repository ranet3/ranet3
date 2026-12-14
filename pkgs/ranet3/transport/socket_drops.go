// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package transport

// SocketDrops counts what the kernel dropped at a hub's sockets before the hub read it, the drops of sockets that closed since among them
type SocketDrops struct {
	// Shared is of the sockets every peer shares, and Pair of those connected to one peer
	Shared, Pair uint64
}

// SocketDrops reads the kernel's count of every open socket, and answers false where the platform's kernel keeps none
func (h *Hub) SocketDrops() (SocketDrops, bool) {
	bind, ok := h.bind.(interface{ socketDrops() SocketDrops })
	if !ok {
		return SocketDrops{}, false
	}
	return bind.socketDrops(), true
}
