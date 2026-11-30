// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package control

import (
	"fmt"
	"io"
	"net/netip"
	"strings"
)

// RenderDNSDebug writes the resolver and the holds for a reader
func RenderDNSDebug(w io.Writer, d DNSDebug) {
	switch {
	case d.Zone == "":
		fmt.Fprintln(w, "resolver off, cap.dns not set")
	case !d.Snapshot:
		fmt.Fprintf(w, "zone %s, no verified snapshot held, every name answers SERVFAIL\n", d.Zone)
	default:
		fmt.Fprintf(w, "zone %s, serial %d, %d published, %d withheld\n", d.Zone, d.Serial, len(d.Members), len(d.Withheld))
	}
	for _, listener := range d.Listeners {
		if listener.Bound {
			fmt.Fprintf(w, "  listener %s udp and tcp bound\n", listener.Address)
		} else {
			fmt.Fprintf(w, "  listener %s not bound: %s\n", listener.Address, listener.Error)
		}
	}
	for _, member := range d.Members {
		fmt.Fprintf(w, "  %s %s %s\n", member.Label, member.Identity, addressList(member.Addresses))
	}
	for _, withheld := range d.Withheld {
		if withheld.Label != "" {
			fmt.Fprintf(w, "  withheld label %s %s %s\n", withheld.Label, strings.Join(withheld.Identities, ","), withheld.Reason)
		} else {
			fmt.Fprintf(w, "  withheld %s %s\n", strings.Join(withheld.Identities, ","), withheld.Reason)
		}
	}
	if d.Zone != "" {
		fmt.Fprintf(w, "  refused off-host %d, unreported %d, busy %d\n", d.Drops.OffHost, d.Drops.Unreported, d.Drops.Busy)
	}
	if len(d.Mismatch) != 0 {
		fmt.Fprintf(w, "signed overlay differs from the local one in %s, routing refused\n", strings.Join(d.Mismatch, " and "))
	}
	if len(d.Held) != 0 {
		fmt.Fprintf(w, "held %s\n", addressList(d.Held))
	}
}

func addressList(addresses []netip.Addr) string {
	texts := make([]string, 0, len(addresses))
	for _, address := range addresses {
		texts = append(texts, address.String())
	}
	return strings.Join(texts, " ")
}
