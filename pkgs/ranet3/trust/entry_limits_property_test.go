// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package trust

import (
	"errors"
	"fmt"
	"testing"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/pbt"
)

// however the endpoints of a document are spread over nodes that each stay in their own limit, their sum alone decides
func TestDocumentEndpointLimitProperty(t *testing.T) {
	list := make([]Endpoint, MaxEntries)
	for i := range list {
		list[i] = Endpoint{Family: "ip4", Port: 1}
	}
	pbt.Check(t, func(ht *hegel.T) {
		total := MaxEndpoints + hegel.Draw(ht, pbt.Spanning(-1, 1))
		least := (total + MaxEntries - 1) / MaxEntries
		document := Document{Nodes: make([]Node, least+hegel.Draw(ht, pbt.Spanning(0, 4)))}
		left := total
		for i := range document.Nodes {
			rest := (len(document.Nodes) - 1 - i) * MaxEntries
			count := hegel.Draw(ht, pbt.Spanning(max(0, left-rest), min(MaxEntries, left)))
			document.Nodes[i] = Node{Name: fmt.Sprintf("example/n%d", i), Endpoints: list[:count]}
			left -= count
		}
		err := document.Validate()
		if total <= MaxEndpoints && err != nil || total > MaxEndpoints && !errors.Is(err, errEndpoints) {
			ht.Fatalf("%d endpoints over %d nodes: %v", total, len(document.Nodes), err)
		}
	})
}
