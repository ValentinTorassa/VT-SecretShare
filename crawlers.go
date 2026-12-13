package main

// What an instance tells search engines and AI crawlers: robots.txt,
// sitemap.xml and llms.txt. The create page is the only thing to index. A
// view page, the API and everything else answer X-Robots-Tag: noindex
// (headers.go).

import (
	"bytes"
	_ "embed"
	"encoding/xml"
	"errors"
	"net/http"
	"os"
	"strings"
	"time"
	"unicode"
)

// robotsTxt allows the create page, keeps crawlers away from the API and
// names the sitemap. Disallow comes before Allow for the crawlers that stop
// at the first rule that matches instead of taking the longest.
//
// /s/ is not disallowed, on purpose. Fetching a view page opens nothing, and
// a crawler that may not fetch it never reads the noindex it answers with, so
// the link could still be listed by its address alone. Leaving it open also
// lets the link preview fetchers that obey robots.txt keep showing the card.
//
// contentSignal is CONTENT_SIGNAL: empty leaves the line out.
func robotsTxt(baseURL, contentSignal string) []byte {
	var b strings.Builder
	b.WriteString("User-agent: *\n")
	if contentSignal != "" {
		b.WriteString("Content-Signal: " + contentSignal + "\n")
	}
	b.WriteString("Disallow: /api/\nAllow: /\n\nSitemap: " + baseURL + "/sitemap.xml\n")
	return []byte(b.String())
}

// parseContentSignal checks CONTENT_SIGNAL, the text robots.txt gives after
// "Content-Signal: " (contentsignals.org), for example
// "search=yes, ai-input=yes, ai-train=no". It says what the create page may
// be used for, which is for whoever runs the instance to decide, so there is
// no default. The value goes into robots.txt as it is: it has to be one line.
func parseContentSignal(value string) (string, error) {
	value = strings.TrimSpace(value)
	if strings.ContainsFunc(value, unicode.IsControl) {
		return "", errors.New("CONTENT_SIGNAL must be one line, without control characters")
	}
	return value, nil
}

// llmsTxt describes the tool for language models (llmstxt.org). It is written
// by hand from what the create page and the README say.
//
//go:embed llms.txt
var llmsTxt []byte

// sitemapXML lists the create page, the only URL to index. lastmod is left
// out when the date is not known.
func sitemapXML(baseURL string, lastmod time.Time) []byte {
	var b strings.Builder
	b.WriteString(xml.Header)
	b.WriteString(`<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">` + "\n  <url>\n    <loc>")
	_ = xml.EscapeText(&b, []byte(baseURL+"/"))
	b.WriteString("</loc>\n")
	if !lastmod.IsZero() {
		b.WriteString("    <lastmod>" + lastmod.UTC().Format(time.DateOnly) + "</lastmod>\n")
	}
	b.WriteString("  </url>\n</urlset>\n")
	return []byte(b.String())
}

// buildDate is when this binary was built, read from the modification time of
// its own file. The pages are embedded in the binary, so that is when they
// last changed. Zero when the file cannot be read.
func buildDate() time.Time {
	exe, err := os.Executable()
	if err != nil {
		return time.Time{}
	}
	info, err := os.Stat(exe)
	if err != nil {
		return time.Time{}
	}
	return info.ModTime()
}

// serveFile answers with a body that is the same for every request.
func serveFile(contentType string, body []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", contentType)
		_, _ = w.Write(body)
	}
}

// crawlerRoutes adds the three files. They are plain text and XML, so the base
// URL goes in as it is, except in the sitemap, which escapes it.
func (s *server) crawlerRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /robots.txt", serveFile("text/plain; charset=utf-8", robotsTxt(s.cfg.baseURL, s.cfg.contentSignal)))
	mux.HandleFunc("GET /sitemap.xml", serveFile("application/xml; charset=utf-8", sitemapXML(s.cfg.baseURL, buildDate())))
	llms := bytes.ReplaceAll(llmsTxt, []byte(baseURLPlaceholder), []byte(s.cfg.baseURL))
	mux.HandleFunc("GET /llms.txt", serveFile("text/plain; charset=utf-8", llms))
}
