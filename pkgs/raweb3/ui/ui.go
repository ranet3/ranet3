// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

// Package ui holds the page head, its metadata, charts and Open Graph images.
package ui

import "time"

// Site holds what every page says about the site it belongs to.
type Site struct {
	Name string
	URL  string
	// Year is the year of the most recent page update.
	Year int
	// Metas go on every page in this order, the 404 page included
	Metas     []Meta
	Analytics Analytics
	// Nav are the links of every page's header
	Nav []Link
	// Feed is the absolute path of the site's Atom feed, empty when it has none
	Feed string
}

// Link is a title and the address it leads to.
type Link struct {
	Title string
	Href  string
}

// Meta is one name and content pair of a meta element.
type Meta struct {
	Name    string
	Content string
}

// Analytics names the script that counts visits and the domain it counts them under.
type Analytics struct {
	Src    string
	Domain string
}

// Page holds what the head of one page says about it.
type Page struct {
	Title       string
	Description string
	// Path is the page's absolute path on the site, empty for a page that has
	// no address of its own and must not be indexed, such as the 404 page
	Path string
	// Image is the absolute path of the page's Open Graph image
	Image string
	// Markdown is the absolute path of the page's Markdown file, if it has one
	Markdown string
	// Published is the day an article was published, zero on any other page
	Published time.Time
}
