// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package site

import (
	"bytes"
	"encoding/json"
	"html"
	"regexp"
	"strings"

	"ranet3.com/pkgs/raweb3/internal/pages"
)

// section is the text of a page under one heading, or above the first when it
// has no level.
type section struct {
	level           int
	id, title, text string
}

// headingTag is a heading of rendered markdown
var headingTag = regexp.MustCompile(`(?s)<h([2-6]) id="([^"]*)">(.*?)</h[2-6]>`)

// sections splits a rendered page at its headings.
func sections(rendered string) []section {
	out := []section{{}}
	from := 0
	for _, m := range headingTag.FindAllStringSubmatchIndex(rendered, -1) {
		out[len(out)-1].text = plain(rendered[from:m[0]])
		out = append(out, section{
			level: int(rendered[m[2]] - '0'),
			id:    html.UnescapeString(rendered[m[4]:m[5]]),
			title: plain(rendered[m[6]:m[7]]),
		})
		from = m[1]
	}
	out[len(out)-1].text = plain(rendered[from:])
	return out
}

// plain is the text rendered markdown shows, on one line.
func plain(rendered string) string {
	return strings.Join(strings.Fields(html.UnescapeString(htmlTag.ReplaceAllString(rendered, ""))), " ")
}

// searchEntry is one section of a docs page in the search index. The section
// above the first heading has none and holds the page's description too.
type searchEntry struct {
	Page    string `json:"page"`
	Heading string `json:"heading"`
	Path    string `json:"path"`
	Text    string `json:"text"`
}

// searchFile is where the search index is served
var searchFile = strings.TrimPrefix(pages.SearchIndex, "/")

// searchIndex is every section of every docs page.
func (s *Site) searchIndex() ([]byte, error) {
	entries := []searchEntry{}
	for _, p := range s.pages {
		for _, sec := range p.sections {
			e := searchEntry{Page: p.front.Title, Heading: sec.title, Path: p.path, Text: sec.text}
			if sec.level == 0 {
				e.Text = strings.TrimSpace(p.front.Description + " " + sec.text)
			} else {
				e.Path += "#" + sec.id
			}
			entries = append(entries, e)
		}
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	// the file is never part of a page, so it needs no escapes for one
	enc.SetEscapeHTML(false)
	err := enc.Encode(entries)
	return b.Bytes(), err
}
