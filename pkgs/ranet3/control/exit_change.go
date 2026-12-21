// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package control

import (
	"errors"
	"net/netip"

	"ranet3.com/pkgs/ranet3/internal/exitchoice"
)

// UseExit takes a path name, "auto" or "default" with nil sids. "default"
// ends the override. To specify segments, pass an empty name and a nonempty
// list of SIDs.
//
// UseExit returns a nil result on validation, transport, status, read or
// decoding errors. Otherwise it returns a pointer to the decoded result,
// even for {} or null. A missing, incomplete or contradictory exit
// acknowledgment yields that pointer and an error. Success requires a nil
// error, no missed entries, state "applied" or "saved" and record "ended"
// for "default" or "saved" otherwise.
func (c *Client) UseExit(name string, sids []netip.Addr) (*Result, error) {
	var choice exitchoice.Choice
	var useDefault bool
	switch {
	case sids != nil:
		choice = exitchoice.Choice{Kind: "list", Name: name, SIDs: sids}
	case name == "default":
		useDefault = true
	case name == "auto":
		choice.Kind = "auto"
	default:
		choice = exitchoice.Choice{Kind: "path", Name: name}
	}
	body, err := exitchoice.EncodeUse(choice, useDefault)
	if err != nil {
		return nil, err
	}
	result, err := postVerb[Result](c, PathExitUse, body)
	return c.exitAnswer(result, err, useDefault)
}

// ClearExit saves an override that selects direct routing.
//
// ClearExit returns a nil result on transport, status, read or decoding
// errors. Otherwise it returns a pointer to the decoded result, even for
// {} or null. A missing, incomplete or contradictory exit acknowledgment
// yields that pointer and an error. Success requires a nil error, no missed
// entries, state "applied" or "saved" and record "saved".
func (c *Client) ClearExit() (*Result, error) {
	result, err := call[Result](c, PathExitClear, Request{})
	return c.exitAnswer(result, err, false)
}

func (c *Client) exitAnswer(result Result, err error, useDefault bool) (*Result, error) {
	if err != nil {
		return nil, err
	}
	exit := result.Exit
	if exit == nil || exit.State == "" || exit.Record == "" {
		return &result, c.lostVerbAnswer(errors.New("control: exit answer lacks a state or record"))
	}
	var mismatch bool
	switch exit.Record {
	case "ended", "removed, durability unknown":
		mismatch = !useDefault
	case "saved", "saved, durability unknown":
		mismatch = useDefault
	}
	if mismatch {
		return &result, c.lostVerbAnswer(errors.New("control: exit record contradicts the request"))
	}
	return &result, nil
}
