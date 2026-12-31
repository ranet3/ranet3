// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package config

import (
	"bytes"
	"encoding/json"
	"maps"
	"os"
	"testing"
)

// readList reads a list of cases that checks/modules reads too, refusing a field T lacks and an empty list
func readList[T any](t *testing.T, name string) []T {
	t.Helper()
	text, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	var out []T
	decoder := json.NewDecoder(bytes.NewReader(text))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&out); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if len(out) == 0 {
		t.Fatalf("%s holds nothing", name)
	}
	return out
}

// TestExitNodesLoadAsListed holds the refusal of cap.exit to testdata/exit-nodes.json and testdata/exit-blocks.json, the lists
// checks/modules holds the assertion of the NixOS and nix-darwin modules to. exit is why a node is an exit, empty for one that is
// none, and left marks an exit whose refusal the modules leave to the daemon. refused names what an exit is refused a block for, empty
// for one it takes, and leaf marks a block the daemon refuses on a leaf too. Without cap.exit each node loads.
func TestExitNodesLoadAsListed(t *testing.T) {
	nodes := readList[struct {
		Name    string          `json:"name"`
		Overlay json.RawMessage `json:"overlay"`
		Cap     map[string]any  `json:"cap"`
		Exit    string          `json:"exit"`
		Left    bool            `json:"left"`
	}](t, "testdata/exit-nodes.json")
	blocks := readList[struct {
		Name    string         `json:"name"`
		Cap     map[string]any `json:"cap"`
		Refused string         `json:"refused"`
		Leaf    bool           `json:"leaf"`
	}](t, "testdata/exit-blocks.json")
	for _, node := range nodes {
		t.Run(node.Name, func(t *testing.T) {
			if node.Left && node.Exit == "" {
				t.Error("a node that is no exit is left to the daemon, which refuses nothing")
			}
			loaded := func(caps map[string]any) error {
				t.Helper()
				blocks := maps.Clone(node.Cap)
				maps.Copy(blocks, caps)
				body, err := json.Marshal(map[string]any{
					"node":    "example/laptop",
					"auth":    map[string]any{"keys": []string{"key.pem"}, "trust": "trust.json"},
					"link":    map[string]any{"port": 13000, "endpoints": []any{map[string]string{"serial": "0", "family": "ip4"}}},
					"dial":    map[string]any{"to": []string{"example/gateway"}},
					"overlay": node.Overlay,
					"cap":     blocks,
				})
				if err != nil {
					t.Fatal(err)
				}
				_, err = load(t, ".json", string(body))
				return err
			}
			if err := loaded(map[string]any{"table": map[string]any{}}); err != nil {
				t.Fatalf("without cap.exit it was refused with %v", err)
			}
			for _, block := range blocks {
				caps := map[string]any{"table": map[string]any{}}
				maps.Copy(caps, block.Cap)
				err := loaded(caps)
				if node.Exit == "" && block.Leaf {
					if err == nil {
						t.Errorf("%s was taken, want it refused on a leaf too", block.Name)
					}
				} else if node.Exit == "" || block.Refused == "" {
					if err != nil {
						t.Errorf("%s was refused with %v, want it taken", block.Name, err)
					}
				} else if want := exitRefused(node.Exit, block.Refused); err == nil || err.Error() != want.Error() {
					t.Errorf("%s was refused with %v, want %v", block.Name, err, want)
				}
			}
		})
	}
}
