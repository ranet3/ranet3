// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package trust

import (
	"bytes"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
)

func ReadJSON(body []byte) (Document, error) {
	// Null is not a value of any member. Optional members are omitted, not null.
	if bytes.Contains(body, []byte("null")) {
		decoder := jsontext.NewDecoder(bytes.NewReader(body))
		for {
			token, err := decoder.ReadToken()
			if err == io.EOF {
				break
			}
			if err != nil {
				return Document{}, fmt.Errorf("trust: parse JSON: %w", err)
			}
			if token.Kind() == 'n' {
				return Document{}, errors.New("trust: JSON null is not permitted")
			}
		}
	}
	if err := countJSON(body); err != nil {
		return Document{}, err
	}
	var document Document
	if err := jsonv2.Unmarshal(body, &document, jsonv2.RejectUnknownMembers(true)); err != nil {
		return Document{}, fmt.Errorf("trust: parse JSON: %w", err)
	}
	if err := document.Validate(); err != nil {
		return Document{}, err
	}
	return document, nil
}

// refusedCount stops the count as a fault of the text does, and is told apart from one.
type refusedCount struct{ error }

// countJSON walks the lists of body before anything of it is decoded, since the
// decoder stores each entry before it could tell that the document holds too
// many. It refuses as Validate does too many nodes or overlay prefixes, too many
// endpoints or addresses of all nodes, or too many keys of one node. An entry
// counts once it was read whole, so a text that breaks inside an entry, even the
// one past a limit, is a fault of the text. A fault of the text, or data after
// the document, is refused as a parse error, and the decoder never starts on it.
func countJSON(body []byte) error {
	decoder := jsontext.NewDecoder(bytes.NewReader(body))
	// list calls each for every element of an array, and skips a value of another kind. A fault reads as no kind,
	// and each meets it at once.
	list := func(each func() error) error {
		if decoder.PeekKind() != '[' {
			return decoder.SkipValue()
		}
		if _, err := decoder.ReadToken(); err != nil {
			return err
		}
		for decoder.PeekKind() != ']' {
			if err := each(); err != nil {
				return err
			}
		}
		_, err := decoder.ReadToken()
		return err
	}
	// members calls each for every member of an object, which reads or skips its value
	members := func(each func(name string) error) error {
		if decoder.PeekKind() != '{' {
			return decoder.SkipValue()
		}
		if _, err := decoder.ReadToken(); err != nil {
			return err
		}
		for decoder.PeekKind() != '}' {
			name, err := decoder.ReadToken()
			if err != nil {
				return err
			}
			if err := each(name.String()); err != nil {
				return err
			}
		}
		_, err := decoder.ReadToken()
		return err
	}
	count := func(total *int, limit int, refusal error) error {
		return list(func() error {
			if err := decoder.SkipValue(); err != nil {
				return err
			}
			if *total++; *total > limit {
				return refusedCount{refusal}
			}
			return nil
		})
	}
	nodes, overlay, endpoints, addresses := 0, 0, 0, 0
	err := members(func(member string) error {
		switch member {
		case "nodes":
			return list(func() error {
				keys, name := 0, ""
				err := members(func(member string) error {
					switch member {
					case "endpoints":
						return count(&endpoints, MaxEndpoints, errEndpoints)
					case "addresses":
						return count(&addresses, MaxHostAddresses, errHostAddresses)
					case "keys":
						// the name that the refusal gives may come after the keys
						return count(&keys, len(body), nil)
					case "name":
						if decoder.PeekKind() == '"' {
							token, err := decoder.ReadToken()
							name = token.String()
							return err
						}
					}
					return decoder.SkipValue()
				})
				if err != nil {
					return err
				}
				if nodes++; nodes > MaxEntries {
					return refusedCount{errNodes}
				}
				if keys > int(MLDSA87) {
					return refusedCount{errKeys(name)}
				}
				return nil
			})
		case "overlay":
			return count(&overlay, MaxEntries, errOverlay)
		}
		return decoder.SkipValue()
	})
	if err == nil {
		// the document is the one value of the text
		if _, err = decoder.ReadToken(); err == io.EOF {
			return nil
		} else if err == nil {
			err = errors.New("data after the document")
		}
	}
	var refused refusedCount
	if errors.As(err, &refused) {
		return refused.error
	}
	if err == io.EOF {
		// a text of no value holds no document
		err = io.ErrUnexpectedEOF
	}
	return fmt.Errorf("trust: parse JSON: %w", err)
}

func RenderJSON(document Document) ([]byte, error) {
	if err := document.Validate(); err != nil {
		return nil, err
	}
	body, err := jsonv2.Marshal(document)
	if err != nil {
		return nil, fmt.Errorf("trust: render JSON: %w", err)
	}
	return body, nil
}
