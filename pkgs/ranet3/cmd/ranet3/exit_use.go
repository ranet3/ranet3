// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

func parseExitUse(args []string, raw []string) (exitchoice.Choice, bool, error) {
	var choice exitchoice.Choice
	switch {
	case len(raw) > 1:
		return exitchoice.Choice{}, false, errors.New("--sids may appear only once")
	case len(raw) == 1:
		if len(args) != 0 {
			return exitchoice.Choice{}, false, errors.New("--sids takes no positional operand")
		}
		parts := strings.SplitN(raw[0], ",", srv6.MaxSegments+1)
		if len(parts) > srv6.MaxSegments {
			return exitchoice.Choice{}, false, fmt.Errorf("--sids accepts at most %d segments", srv6.MaxSegments)
		}
		choice.Kind = "list"
		choice.SIDs = make([]netip.Addr, len(parts))
		for i, part := range parts {
			if part == "" {
				return exitchoice.Choice{}, false, fmt.Errorf("--sids segment %d is empty", i+1)
			}
			address, err := schema.ParseAddr(part)
			if err != nil {
				return exitchoice.Choice{}, false, fmt.Errorf("--sids segment %d: %w", i+1, err)
			}
			choice.SIDs[i] = address.Addr
		}
	case len(args) != 1:
		return exitchoice.Choice{}, false, errors.New("exit use requires one operand or --sids")
	case args[0] == "default":
		return exitchoice.Choice{}, true, nil
	case args[0] == "auto":
		choice.Kind = "auto"
	default:
		choice = exitchoice.Choice{Kind: "path", Name: args[0]}
	}
	if err := choice.Validate(); err != nil {
		return exitchoice.Choice{}, false, err
	}
	return choice, false, nil
}
