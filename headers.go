package main

// Security headers sent on every response, and the version stamped on the
// URLs of the embedded static assets.
//
// The key that decrypts a secret lives in the #fragment of the share link, so
// any script that runs on the view page can read it. The Content-Security-Policy
// therefore lets the pages run only this origin's own files: no inline
// <script>, import maps, event-handler attributes or style attributes, no
// eval, nothing from a CDN. web/ is written to fit it (see headers_test.go).
// The typeface is vendored under web/fonts for the same reason, which is what
// font-src 'self' is for. The only inline blocks are the JSON-LD of the create
// page, for search engines: a <script> of that type is data that a browser
// never runs, so the policy does not apply to it. The view page has none.

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"html"
	"io/fs"
	"log"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

func init() {
	// Go's built-in table has no entry for web fonts, and the distroless image
	// has no /etc/mime.types to fill it in.
	if err := mime.AddExtensionType(".woff2", "font/woff2"); err != nil {
		log.Fatalf("cannot register the woff2 media type: %v", err)
	}
}

var contentSecurityPolicy = strings.Join([]string{
	"default-src 'none'",
	"script-src 'self'",
	"style-src 'self'",
	"img-src 'self'",
	"font-src 'self'",
	"connect-src 'self'",
	"base-uri 'none'",
	"form-action 'self'",
	"frame-ancestors 'none'",
	"require-trusted-types-for 'script'",
	// No Trusted Types policy may be created at all: the pages build every
	// node with the DOM API, so any string reaching an HTML sink throws.
	"trusted-types 'none'",
}, "; ")

// permissionsPolicy turns off the powerful features the UI never uses. The
// clipboard stays writable by the page itself: the copy buttons need it.
var permissionsPolicy = strings.Join([]string{
	"accelerometer=()",
	"autoplay=()",
	"browsing-topics=()",
	"camera=()",
	"clipboard-read=()",
	"clipboard-write=(self)",
	"display-capture=()",
	"encrypted-media=()",
	"fullscreen=()",
	"geolocation=()",
	"gyroscope=()",
	"hid=()",
	"idle-detection=()",
	"magnetometer=()",
	"microphone=()",
	"midi=()",
	"payment=()",
	"picture-in-picture=()",
	"publickey-credentials-get=()",
	"screen-wake-lock=()",
	"serial=()",
	"usb=()",
	"xr-spatial-tracking=()",
}, ", ")

// hstsPolicy is sent even though the app itself speaks plain HTTP: browsers
// ignore Strict-Transport-Security over HTTP (localhost, a LAN port), and every
// remote deployment is HTTPS already, because WebCrypto only exists in secure
// contexts. In production Cloudflare terminates TLS and passes the header on.
// No includeSubDomains or preload: an instance on someone's apex domain must
// not pin every sibling service to HTTPS.
const hstsPolicy = "max-age=31536000"

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", contentSecurityPolicy)
		h.Set("Referrer-Policy", "no-referrer") // the key is in the page URL
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY") // frame-ancestors for older browsers
		h.Set("Permissions-Policy", permissionsPolicy)
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Strict-Transport-Security", hstsPolicy)
		if !indexable(r.URL.Path) {
			h.Set("X-Robots-Tag", robotsTag)
		}
		// Static assets are cached for a year when their URL carries this build's
		// ?v=<assetVersion>: a build that changes them changes the URL. With any
		// other query the content is not tied to the URL (during a deploy, the
		// previous build may be asked for the next one's version), so it is not
		// stored. HTML pages and API responses must not be cached (zero-knowledge
		// ensures nothing sensitive is there, but stale UI or error pages are
		// confusing). servePage also marks the pages no-transform: see
		// pageCacheControl.
		if strings.HasPrefix(r.URL.Path, "/web/") && r.URL.RawQuery == "v="+assetVersion() {
			h.Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

// robotsTag keeps a response out of search engines. It goes on everything that
// indexable does not list: a view page, the API, the installer and every
// error. A link to a secret must not end up in an index, and a route added
// later stays out until it is listed. robots.txt leaves /s/ open so that a
// crawler can fetch a view page and read this.
const robotsTag = "noindex, nofollow"

// indexable reports whether a response goes out without X-Robots-Tag: the
// create page, the three files written for crawlers (crawlers.go) and what the
// pages load from /web/. The HTML under /web/ is the raw templates of the two
// pages and the directory listings, so that stays out.
func indexable(path string) bool {
	switch path {
	case "/", "/robots.txt", "/sitemap.xml", "/llms.txt":
		return true
	}
	return strings.HasPrefix(path, "/web/") && !strings.HasSuffix(path, "/") && !strings.HasSuffix(path, ".html")
}

// assetVersionPlaceholder is replaced by assetVersion() in the served pages.
const assetVersionPlaceholder = "{{ASSET_VERSION}}"

// baseURLPlaceholder is replaced by the public base URL (BASE_URL) in the
// served pages: link previews need an absolute address for og:image, and so
// do the canonical link and og:url.
const baseURLPlaceholder = "{{BASE_URL}}"

// baseURLJSONPlaceholder is the base URL again, for the JSON-LD of the create
// page. A browser does not decode HTML escapes inside a <script>, so there
// the URL is escaped as JSON instead.
const baseURLJSONPlaceholder = "{{BASE_URL_JSON}}"

// assetVersion is a short hash of everything under web/. Browsers and the
// Cloudflare edge keep /web/ files for a year, so the pages and the stylesheet
// load them as /web/<file>?v=<assetVersion>: any change to web/ gives every
// asset a new URL instead of a stale copy. Only og.png goes without it, in the
// link preview tags, and is not cached.
var assetVersion = sync.OnceValue(func() string {
	sum := sha256.New()
	err := fs.WalkDir(webFS, "web", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		body, err := webFS.ReadFile(path)
		if err != nil {
			return err
		}
		sum.Write([]byte(path))
		sum.Write([]byte{0})
		sum.Write(body)
		sum.Write([]byte{0})
		return nil
	})
	if err != nil {
		log.Fatalf("cannot hash embedded web files: %v", err)
	}
	return hex.EncodeToString(sum.Sum(nil))[:12]
})

// renderPage fills in the asset version and the public base URL of an
// embedded HTML page. The base URL comes from the operator's configuration
// and is escaped anyway, for the place it lands in: an attribute, or the JSON
// of the structured data.
func renderPage(page []byte, baseURL string) []byte {
	page = bytes.ReplaceAll(page, []byte(assetVersionPlaceholder), []byte(assetVersion()))
	page = bytes.ReplaceAll(page, []byte(baseURLJSONPlaceholder), []byte(jsonEscape(baseURL)))
	return bytes.ReplaceAll(page, []byte(baseURLPlaceholder), []byte(html.EscapeString(baseURL)))
}

// jsonEscape returns s as the inside of a JSON string. encoding/json writes
// <, > and & as \u00XX, so the value cannot close the <script> around it.
func jsonEscape(s string) string {
	quoted, err := json.Marshal(s)
	if err != nil {
		log.Fatalf("cannot escape %q as JSON: %v", s, err)
	}
	return string(quoted[1 : len(quoted)-1])
}

// pageCacheControl goes on the HTML pages. no-transform tells every proxy on
// the way to deliver them exactly as sent. Without it Cloudflare adds its Web
// Analytics script to each page: the CSP refuses it and the browser logs the
// refusal, and a page that holds a key and a plaintext secret should not carry
// code its server did not send. The directive also stops the proxy from
// compressing the pages, so servePage sends them gzipped itself.
const pageCacheControl = "no-store, no-transform"

// gzipPage compresses a rendered page once, at start-up. A page is the same
// for every request and nothing from the request ends up in it, so
// compressing it leaks nothing (BREACH needs a secret and attacker-chosen
// input in the same compressed body).
func gzipPage(page []byte) []byte {
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err == nil {
		_, err = zw.Write(page)
	}
	if err == nil {
		err = zw.Close()
	}
	if err != nil {
		log.Fatalf("cannot gzip a page: %v", err)
	}
	return buf.Bytes()
}

// acceptsGzip reports whether an Accept-Encoding header lets a response be
// gzipped. A weight of zero ("gzip;q=0") refuses it.
func acceptsGzip(header string) bool {
	for part := range strings.SplitSeq(header, ",") {
		name, params, _ := strings.Cut(part, ";")
		if !strings.EqualFold(strings.TrimSpace(name), "gzip") {
			continue
		}
		for param := range strings.SplitSeq(params, ";") {
			if v, ok := strings.CutPrefix(strings.ToLower(strings.TrimSpace(param)), "q="); ok {
				q, err := strconv.ParseFloat(v, 64)
				return err == nil && q > 0
			}
		}
		return true
	}
	return false
}
