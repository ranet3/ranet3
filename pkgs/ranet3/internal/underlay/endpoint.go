// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package underlay

import (
	"context"
	"errors"
	"fmt"
	"net"

	"ranet3.com/pkgs/ranet3/schema"
)

// A missing preparer must refuse even a literal endpoint, before a lookup
// could open a socket that the caller cannot keep on the underlay.
var errUnprepared = errors.New("registry: no Prepare to keep the resolver's sockets out of the mesh")

// ResolveRemote resolves a dial target in its declared address family.
func ResolveRemote(ctx context.Context, family, address, endpoint string, overlay []schema.Prefix, prepare Prepare) (net.IP, error) {
	if prepare == nil {
		return nil, errUnprepared
	}
	if ip := net.ParseIP(address); ip != nil {
		if !addressFamilyMatches(family, ip) {
			return nil, fmt.Errorf("registry: endpoint %s address %s does not match declared family %s", endpoint, address, family)
		}
		return ip, nil
	}
	ips, err := ResolverFor(overlay, prepare).LookupIP(ctx, family, address)
	if err != nil {
		return nil, fmt.Errorf("registry: resolve %s: %w", address, err)
	}
	for _, ip := range ips {
		if addressFamilyMatches(family, ip) {
			return ip, nil
		}
	}
	return nil, fmt.Errorf("registry: %s has no %s address", address, family)
}

func addressFamilyMatches(family string, ip net.IP) bool {
	switch family {
	case "ip4":
		return ip.To4() != nil
	case "ip6":
		return ip.To4() == nil
	default:
		return false
	}
}
