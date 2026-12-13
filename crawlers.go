package main

// What an instance tells search engines and AI crawlers: robots.txt,
// sitemap.xml and llms.txt. The create page is the only thing to index. A
// link to a secret and the API are disallowed here, and they answer
// X-Robots-Tag: noindex for the crawlers that come anyway (headers.go).

import (
	"bytes"
	_ "embed"
	"encoding/xml"
	"net/http"
	"os"
	"strings"
	"time"
)

// robotsTxt allows the create page and keeps crawlers away from the secret
// links and the API. The Disallow lines come before Allow for the crawlers
// that stop at the first rule that matches instead of taking the longest.
// Content-Signal (contentsignals.org) says what the page may be used for.
const robotsTxt = `User-agent: *
Content-Signal: search=yes, ai-input=yes, ai-train=yes
Disallow: /s/
Disallow: /api/
Allow: /

Sitemap: {{BASE_URL}}/sitemap.xml
`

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
	fill := func(text []byte) []byte {
		return bytes.ReplaceAll(text, []byte(baseURLPlaceholder), []byte(s.cfg.baseURL))
	}
	mux.HandleFunc("GET /robots.txt", serveFile("text/plain; charset=utf-8", fill([]byte(robotsTxt))))
	mux.HandleFunc("GET /sitemap.xml", serveFile("application/xml; charset=utf-8", sitemapXML(s.cfg.baseURL, buildDate())))
	mux.HandleFunc("GET /llms.txt", serveFile("text/plain; charset=utf-8", fill(llmsTxt)))
}
