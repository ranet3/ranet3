// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package config

import (
	"errors"
	"fmt"

	"go.yaml.in/yaml/v3"
)

var errReturnBoolean = errors.New("cap.egress.return is a table and no longer a boolean: write {} in place of true, and leave it out in place of false")

// refuseReturnBoolean refuses a boolean where body writes cap.egress.return, and
// leaves every other fault to the decode of Config.
// A decoder on egress.Return would end the walk of fillBlocks above it, and an
// empty "return:" in yaml would then be off where an empty table in toml is on
func refuseReturnBoolean(unmarshal func([]byte, any) error, body []byte) error {
	var file struct {
		Cap struct {
			Egress struct{ Return returnForm }
		}
	}
	if err := unmarshal(body, &file); file.Cap.Egress.Return.boolean {
		return err
	}
	return nil
}

// returnForm records the boolean it refuses, since toml.ParseError unwraps to nothing
type returnForm struct{ boolean bool }

func (r *returnForm) UnmarshalYAML(node *yaml.Node) error {
	var value bool
	if node.Kind == yaml.ScalarNode && node.Decode(&value) == nil {
		r.boolean = true
		return fmt.Errorf("line %d: %w", node.Line, errReturnBoolean)
	}
	return nil
}

func (r *returnForm) UnmarshalTOML(value any) error {
	if _, r.boolean = value.(bool); r.boolean {
		return errReturnBoolean
	}
	return nil
}
