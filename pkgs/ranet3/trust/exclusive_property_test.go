// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package trust

import (
	"fmt"
	"testing"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/pbt"
)

// modelKey names a key by how the model drew it, so two of them are one key only where they are equal
type modelKey struct {
	organization int
	algorithm    DeviceAlgorithm
	number       int
}

func TestExclusiveProperty(t *testing.T) {
	const organizations, numbers = 2, 2
	algorithms := []DeviceAlgorithm{Ed25519, MLDSA44, MLDSA65, MLDSA87}
	texts := make(map[modelKey]string)
	for organization := range organizations {
		for _, algorithm := range algorithms {
			for number := range numbers {
				seed := byte(1 + organization*numbers + number)
				key := modelKey{organization, algorithm, number}
				if algorithm == Ed25519 {
					texts[key] = seededNodeKey(t, seed)
				} else {
					_, _, texts[key] = mldsaFixture(t, algorithm, seed)
				}
			}
		}
	}
	pbt.Check(t, func(ht *hegel.T) {
		document := Document{Nodes: []Node{}}
		var records [][]modelKey
		for i := range hegel.Draw(ht, pbt.Spanning(1, 6)) {
			organization := hegel.Draw(ht, pbt.Spanning(0, organizations-1))
			node := Node{Name: fmt.Sprintf("org-%d/node-%d", organization, i), Endpoints: []Endpoint{}}
			var record []modelKey
			for _, algorithm := range pbt.Subset(ht, algorithms, 0, len(algorithms)) {
				key := modelKey{organization, algorithm, hegel.Draw(ht, pbt.Spanning(0, numbers-1))}
				record = append(record, key)
				if algorithm == Ed25519 && hegel.Draw(ht, pbt.Spanning(0, 1)) == 1 {
					node.Key = new(texts[key])
				} else {
					node.Keys = append(node.Keys, texts[key])
				}
			}
			document.Nodes = append(document.Nodes, node)
			records = append(records, record)
		}
		index, err := NewIndex(document)
		if err != nil {
			ht.Fatal(err)
		}
		for i, record := range records {
			id := identity.MustParse(document.Nodes[i].Name)
			holders := make(map[DeviceAlgorithm]int)
			for _, key := range record {
				for _, other := range records {
					for _, held := range other {
						if held == key {
							holders[key.algorithm]++
						}
					}
				}
			}
			for _, algorithm := range algorithms {
				exclusive, err := index.Exclusive(id, algorithm)
				if enrolled := holders[algorithm] != 0; (err == nil) != enrolled || exclusive != (holders[algorithm] == 1) {
					ht.Fatalf("%s key of %s is exclusive %v (%v), want %d records to hold it in %v", mustDeviceName(algorithm), id, exclusive, err, holders[algorithm], records)
				}
			}
		}
	})
}
