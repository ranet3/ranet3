// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package exitchoice

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
)

func EncodeUse(c Choice, useDefault bool) ([]byte, error) {
	var body struct {
		Exit string       `json:"exit,omitempty"`
		SIDs []netip.Addr `json:"sids,omitempty"`
	}
	if useDefault {
		if !c.isZero() {
			return nil, errors.New("default does not take a choice")
		}
		body.Exit = "default"
	} else {
		if err := c.Validate(); err != nil {
			return nil, err
		}
		switch c.Kind {
		case "auto":
			body.Exit = "auto"
		case "path":
			body.Exit = c.Name
		case "list":
			body.SIDs = c.SIDs
		default:
			return nil, fmt.Errorf("exit use does not accept kind %q", c.Kind)
		}
	}
	return json.Marshal(body)
}
