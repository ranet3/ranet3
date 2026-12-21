// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package transport

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

// BenchmarkDeliver measures the look a hub over the mesh takes at each packet a session delivers, one packet an op
// a TCP packet and a UDP one of another port, which stay the tun's, and an IKE datagram, which is copied into the queue
func BenchmarkDeliver(b *testing.B) {
	for i, family := range []string{"IPv4", "IPv6"} {
		from := &overlayEndpoint{local: overlayNear[i], remote: netip.AddrPortFrom(overlayFar[i], OverlayPort)}
		header := []int{overlayIPv4Header, overlayIPv6Header}[i]
		ike := from.wrap(withMarker(ikeMessage(1, 1200)))
		tcp, udp := append([]byte(nil), ike...), append([]byte(nil), ike...)
		tcp[[]int{9, 6}[i]] = 6
		binary.BigEndian.PutUint16(udp[header:], OverlayPort+1)
		for _, bench := range []struct {
			name string
			raw  []byte
			take bool
		}{{"TCP", tcp, false}, {"UDP", udp, false}, {"IKE", ike, true}} {
			b.Run(family+" "+bench.name, func(b *testing.B) {
				mesh := &overlayBind{Overlay: Overlay{Own: func(addr netip.Addr) bool { return addr == overlayFar[i] }}, arrived: make(chan overlayArrival, 1), closed: make(chan struct{})}
				h := &OverlayHub{Hub: startHub(mesh, nil, OverlayPort, Runtime{}), mesh: mesh}
				defer h.Close()
				b.ReportAllocs()
				for b.Loop() {
					if h.Deliver(bench.raw) != bench.take {
						b.Fatalf("the hub took the packet %v", !bench.take)
					}
					if bench.take {
						<-mesh.arrived
					}
				}
			})
		}
	}
}
