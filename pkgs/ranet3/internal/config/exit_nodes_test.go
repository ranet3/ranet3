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

// TestExitNodesLoadAsListed holds the refusal of cap.exit to testdata/exit-nodes.json, the list checks/modules holds the
// assertion of the NixOS and nix-darwin modules to. exit is why a node is an exit, empty for one that is none, and left
// marks an exit whose refusal the modules leave to the daemon. Without cap.exit each node loads.
func TestExitNodesLoadAsListed(t *testing.T) {
	text, err := os.ReadFile("testdata/exit-nodes.json")
	if err != nil {
		t.Fatal(err)
	}
	var nodes []struct {
		Name    string          `json:"name"`
		Overlay json.RawMessage `json:"overlay"`
		Cap     map[string]any  `json:"cap"`
		Exit    string          `json:"exit"`
		Left    bool            `json:"left"`
	}
	decoder := json.NewDecoder(bytes.NewReader(text))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&nodes); err != nil {
		t.Fatal(err)
	}
	if len(nodes) == 0 {
		t.Fatal("the list holds no node")
	}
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
			table := map[string]any{"table": map[string]any{}}
			if err := loaded(table); err != nil {
				t.Fatalf("without cap.exit it was refused with %v", err)
			}
			table["exit"] = map[string]any{}
			switch err := loaded(table); {
			case node.Exit == "" && err != nil:
				t.Errorf("it is no exit and was refused with %v", err)
			case node.Exit != "" && (err == nil || err.Error() != exitRefused(node.Exit).Error()):
				t.Errorf("it was refused with %v, want %v", err, exitRefused(node.Exit))
			}
		})
	}
}
