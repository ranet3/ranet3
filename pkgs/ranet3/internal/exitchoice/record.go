// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package exitchoice

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"

	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

func encodeRecord(c Choice, at time.Time) ([]byte, error) {
	if err := validateRecordChoice(c); err != nil {
		return nil, err
	}
	if at.IsZero() {
		return nil, errors.New("at must be nonzero")
	}
	raw, err := json.Marshal(struct {
		Version int          `json:"version"`
		Kind    string       `json:"kind"`
		Name    string       `json:"name,omitempty"`
		SIDs    []netip.Addr `json:"sids,omitempty"`
		At      time.Time    `json:"at"`
	}{1, c.Kind, c.Name, c.SIDs, at.UTC()})
	if err != nil {
		return nil, errors.New("at is outside the RFC3339 range")
	}
	if len(raw) >= recordWriteLimit {
		return nil, errors.New("record exceeds the write limit")
	}
	return raw, nil
}

func decodeRecord(raw []byte) (Choice, time.Time, error) {
	if len(raw) > maxRecordRead {
		return Choice{}, time.Time{}, errors.New("record exceeds the read limit")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return Choice{}, time.Time{}, errors.New("record must be an object")
	}
	var c Choice
	var stamp string
	seen := make(map[string]bool)
	for dec.More() {
		field, err := recordString(dec)
		if err != nil {
			return Choice{}, time.Time{}, fmt.Errorf("record key: %w", err)
		}
		if seen[field] {
			return Choice{}, time.Time{}, fmt.Errorf("duplicate %s field", field)
		}
		seen[field] = true
		switch field {
		case "version":
			var version int
			if err := dec.Decode(&version); err != nil || version != 1 {
				return Choice{}, time.Time{}, errors.New("version must be the integer 1")
			}
		case "kind":
			c.Kind, err = recordString(dec)
		case "name":
			c.Name, err = recordString(dec)
		case "sids":
			c.SIDs, err = readSIDs(dec)
		case "at":
			stamp, err = recordString(dec)
		default:
			return Choice{}, time.Time{}, errors.New("unknown record field")
		}
		if err != nil {
			if field != "sids" {
				err = fmt.Errorf("%s: %w", field, err)
			}
			return Choice{}, time.Time{}, err
		}
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return Choice{}, time.Time{}, errors.New("invalid record object")
	}
	if _, err := dec.Token(); err != io.EOF {
		return Choice{}, time.Time{}, errors.New("trailing data after record")
	}
	for _, field := range []string{"version", "kind", "at"} {
		if !seen[field] {
			return Choice{}, time.Time{}, fmt.Errorf("missing %s field", field)
		}
	}
	if seen["name"] != (c.Kind == "path") {
		return Choice{}, time.Time{}, errors.New("name is required for path and forbidden otherwise")
	}
	if seen["sids"] != (c.Kind == "list") {
		return Choice{}, time.Time{}, errors.New("sids is required for list and forbidden otherwise")
	}
	if c.Kind != "list" {
		if err := validateRecordChoice(c); err != nil {
			return Choice{}, time.Time{}, err
		}
	}
	// time.Parse also accepts a single-digit hour, a comma and excess fractional digits.
	at, err := time.Parse(time.RFC3339Nano, stamp)
	if err != nil || at.IsZero() || len(stamp) > 30 || stamp[13] != ':' ||
		!strings.HasSuffix(stamp, "Z") || strings.Contains(stamp, ",") {
		return Choice{}, time.Time{}, errors.New("at must be a nonzero RFC3339 UTC timestamp ending in Z with at most 9 fractional digits")
	}
	return c, at, nil
}

func recordString(dec *json.Decoder) (string, error) {
	tok, err := dec.Token()
	s, ok := tok.(string)
	if err != nil || !ok {
		return "", errors.New("expected a string")
	}
	// encoding/json replaces invalid UTF-8 and unpaired surrogates with U+FFFD, outside every field's alphabet
	if strings.ContainsRune(s, utf8.RuneError) {
		return "", errors.New("invalid Unicode or replacement character")
	}
	return s, nil
}

func readSIDs(dec *json.Decoder) ([]netip.Addr, error) {
	if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
		return nil, errors.New("sids must be an array")
	}
	c := Choice{Kind: "list", SIDs: make([]netip.Addr, 0, srv6.MaxSegments)}
	for len(c.SIDs) < srv6.MaxSegments && dec.More() {
		s, err := recordString(dec)
		if err != nil {
			return nil, fmt.Errorf("sids[%d]: %w", len(c.SIDs)+1, err)
		}
		sid, err := schema.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("sids[%d] must be a canonical address without a zone", len(c.SIDs)+1)
		}
		c.SIDs = append(c.SIDs, sid.Addr)
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, fmt.Errorf("sids must contain 1 to %d addresses", srv6.MaxSegments)
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim(']') {
		return nil, errors.New("invalid sids array")
	}
	return c.SIDs, nil
}

func validateRecordChoice(c Choice) error {
	err := c.Validate()
	if err == nil {
		return nil
	}
	// Validation errors for a path or an unknown kind include the supplied text.
	switch c.Kind {
	case "path":
		return errors.New("path requires a valid name and no sids")
	case "list", "auto", "clear":
		return err
	default:
		return errors.New("invalid kind")
	}
}
