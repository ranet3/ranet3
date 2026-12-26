// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package site

const (
	// configFile names the site's settings, relative to the root
	configFile = "site.yaml"
	// pagesDir holds the markdown pages, relative to the root, where the
	// stylesheet's @source looks for the classes they use
	pagesDir = "pages"
	// staticDir holds the files served beside the pages, relative to the root
	staticDir = "static"
	// styleInput is the stylesheet tailwind compiles, relative to the root
	styleInput = "ui/style.css"
	// styleOutput is where the compiled stylesheet is served
	styleOutput = "style.css"
	// docsDir is the directory of the pages directory whose pages take the
	// docs layout and make up its navigation
	docsDir = "docs"
	// newsDir is the directory of the pages directory whose index is the
	// news and whose every other page a post
	newsDir = "news"
	// indexFile is the file a directory path serves
	indexFile = "index.html"
	// markdownFile is a docs page's Markdown file, beside its indexFile
	markdownFile = "index.md"
	// docsListFile lists the Markdown files of the docs, at the root under the
	// name readers of such a list look for
	docsListFile = "llms.txt"
	// ogFile is a page's Open Graph image, beside its indexFile
	ogFile = "og.png"
	// notFoundFile is the page GitHub Pages serves for a path it has no file for
	notFoundFile = "404.html"
	// sitemapFile and robotsFile are served at the root, where crawlers look
	sitemapFile = "sitemap.xml"
	robotsFile  = "robots.txt"
	// feedFile is the Atom feed of the news posts
	feedFile = newsDir + "/atom.xml"
	// pageSuffix marks a page's source file
	pageSuffix = ".md"
	// pageIndex is the stem of the page a directory serves at its own path
	pageIndex = "index"
	// fence opens and closes a page's frontmatter on a line of its own
	fence = "---\n"
	// dirMode and fileMode are the modes of what a build writes
	dirMode  = 0o755
	fileMode = 0o644
	// highlightPriority puts the code highlighter ahead of goldmark's own
	// renderer, which registers at 1000, a lower value going first
	highlightPriority = 100
	// readingRate is the words a minute a page's reading time counts
	readingRate = 200
)

// mediaTypes are the types of the files the site renders, by extension. A
// file of another extension is a bug of the generator.
var mediaTypes = map[string]string{
	".html": "text/html",
	".json": "application/json",
	".md":   "text/markdown",
	".txt":  "text/plain",
	".xml":  "application/xml",
}

// minifiedTypes are the types of the files a build minifies among those it
// does not render, by extension, the same on every machine
var minifiedTypes = map[string]string{
	".js":  "text/javascript",
	".svg": "image/svg+xml",
}

// layouts a page's frontmatter may name
const (
	layoutBare = "bare"
	layoutPage = "page"
	layoutDocs = "docs"
)

// layouts the place of a page decides
const (
	layoutNews = "news"
	layoutPost = "post"
)
