// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package exitchoice

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// DecodeUse requires a size-limited body. The caller must still run CheckRequest.
func DecodeUse(body []byte) (Choice, bool, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return Choice{}, false, errors.New("exit use body must be an object")
	}
	field, err := recordString(dec)
	if err != nil {
		return Choice{}, false, errors.New("expected an exit or sids field")
	}
	var c Choice
	var useDefault bool
	switch field {
	case "exit":
		name, err := recordString(dec)
		if err != nil {
			return Choice{}, false, fmt.Errorf("exit: %w", err)
		}
		switch name {
		case "default":
			useDefault = true
		case "auto":
			c.Kind = "auto"
		default:
			c = Choice{Kind: "path", Name: name}
		}
		if !useDefault {
			if err := c.Validate(); err != nil {
				return Choice{}, false, err
			}
		}
	case "sids":
		c.Kind = "list"
		c.SIDs, err = readSIDs(dec)
		if err != nil {
			return Choice{}, false, err
		}
	default:
		return Choice{}, false, errors.New("unknown exit use field")
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return Choice{}, false, errors.New("exit use body must contain exactly one field")
	}
	if _, err := dec.Token(); err != io.EOF {
		return Choice{}, false, errors.New("trailing data after exit use body")
	}
	return c, useDefault, nil
}
