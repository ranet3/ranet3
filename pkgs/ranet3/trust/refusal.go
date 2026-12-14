// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package trust

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

// ErrEnvelope means a file is not one whole signed envelope. Its signature was
// never checked, so the refusal names no part of the file, not even the place
// where it breaks.
var ErrEnvelope = errors.New("trust: signed file is not a whole COSE_Sign1 envelope")

// envelopeRefusal gives the text of ErrEnvelope for any fault of the envelope
// and keeps the parser's own error for errors.Is and errors.As.
type envelopeRefusal struct{ fault error }

func (r *envelopeRefusal) Error() string { return ErrEnvelope.Error() }

func (r *envelopeRefusal) Unwrap() []error { return []error{ErrEnvelope, r.fault} }

// signedRefusal is a check that a file with a verified signature failed. The
// check may quote a name of any length, so the text is bounded here for every
// error, log line, event and status that repeats it.
type signedRefusal struct {
	text  string
	check error
}

func refuseSigned(check error) error {
	text := check.Error()
	var duplicate *DuplicateHostError
	if len(text) > maxRefusalBytes && errors.As(check, &duplicate) && strings.HasSuffix(text, duplicate.Error()) {
		lead := strings.TrimSuffix(text, duplicate.Error())
		text = lead + duplicate.bounded(maxRefusalBytes-len(lead))
	}
	return &signedRefusal{text: shortened(text, maxRefusalBytes), check: check}
}

func (r *signedRefusal) Error() string { return r.text }

func (r *signedRefusal) Unwrap() error { return r.check }

// bounded gives each of the two names the same part of room, cut in its middle,
// and the place of each node in the document, which a cut name alone may not
// tell apart.
func (e *DuplicateHostError) bounded(room int) string {
	text := func(owner, other string) string {
		return fmt.Sprintf("trust: overlay %s is allocated to both nodes[%d] %q and nodes[%d] %q", hostText(e.Entry), e.ownerNumber, owner, e.otherNumber, other)
	}
	each := (room - len(text("", ""))) / 2
	return text(shortened(e.Owner, each), shortened(e.Other, each))
}

// shortened cuts the middle out of a text longer than limit, since a check
// names the node before the value it quotes and the rule after it.
func shortened(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	const gap = "..."
	side := max(0, limit-len(gap)) / 2
	head, tail := side, len(text)-side
	for head > 0 && !utf8.RuneStart(text[head]) {
		head--
	}
	for tail < len(text) && !utf8.RuneStart(text[tail]) {
		tail++
	}
	return text[:head] + gap + text[tail:]
}
