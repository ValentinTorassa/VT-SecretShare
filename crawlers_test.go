package main

import (
	"encoding/json"
	"encoding/xml"
	"html"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"
)

// What a crawler gets: the head and the structured data of the create page,
// a view page that asks to stay out, and robots.txt, sitemap.xml and llms.txt.
// The X-Robots-Tag of every kind of route is in headers_test.go.

func fetch(t *testing.T, path string) string {
	t.Helper()
	return fetchWith(t, testConfig(), path)
}

func fetchWith(t *testing.T, cfg config, path string) string {
	t.Helper()
	h := newServer(cfg, deadStore(t)).routes()
	rec := do(t, h, request{method: http.MethodGet, path: path, remote: "127.0.0.1:1"})
	if rec.Code != http.StatusOK {
		t.Fatalf("%s: status %d", path, rec.Code)
	}
	return rec.Body.String()
}

var metaDescription = regexp.MustCompile(`<meta name="description" content="([^"]+)">`)

func TestCreatePageHead(t *testing.T) {
	page := fetch(t, "/")
	for _, want := range []string{
		`<html lang="es">`,
		`<link rel="canonical" href="http://example.test/">`,
		`<meta property="og:url" content="http://example.test/">`,
		`<meta property="og:locale" content="es_AR">`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the create page has no %s", want)
		}
	}
	if strings.Contains(page, `name="robots"`) {
		t.Error("the create page has a robots meta: it is the one page to index")
	}
	// The headline is in the HTML, not only written by i18n.js: a crawler and a
	// browser without JavaScript read it too. tests/i18n.test.mjs keeps the
	// text of the page equal to the Spanish dictionary.
	if h1 := regexp.MustCompile(`<h1[^>]*>([^<]*)</h1>`).FindAllStringSubmatch(page, -1); len(h1) != 1 || strings.TrimSpace(h1[0][1]) == "" {
		t.Errorf("the create page needs one <h1> with text, got %q", h1)
	}
}

// structuredData returns the JSON-LD block of that @type. The create page has
// two: what the tool is, and the questions it answers further down.
func structuredData(t *testing.T, page, kind string) string {
	t.Helper()
	blocks := jsonLDBlock.FindAllStringSubmatch(page, -1)
	if len(blocks) != 2 {
		t.Fatalf("%d JSON-LD blocks, want 2 (WebApplication and FAQPage)", len(blocks))
	}
	for _, block := range blocks {
		var head struct {
			Context string `json:"@context"`
			Type    string `json:"@type"`
		}
		if err := json.Unmarshal([]byte(block[1]), &head); err != nil {
			t.Fatalf("a JSON-LD block does not parse: %v\n%s", err, block[1])
		}
		if head.Context != "https://schema.org" {
			t.Errorf("%s: @context %q", head.Type, head.Context)
		}
		if head.Type == kind {
			return block[1]
		}
	}
	t.Fatalf("no %s block", kind)
	return ""
}

func TestCreatePageStructuredData(t *testing.T) {
	page := fetch(t, "/")
	block := structuredData(t, page, "WebApplication")
	var app struct {
		Context     string `json:"@context"`
		Type        string `json:"@type"`
		Name        string `json:"name"`
		Description string `json:"description"`
		URL         string `json:"url"`
		Category    string `json:"applicationCategory"`
		Language    string `json:"inLanguage"`
		Free        bool   `json:"isAccessibleForFree"`
		License     string `json:"license"`
		SameAs      string `json:"sameAs"`
		Author      struct {
			Type string `json:"@type"`
			ID   string `json:"@id"`
		} `json:"author"`
		Publisher struct {
			Type string `json:"@type"`
			ID   string `json:"@id"`
			Name string `json:"name"`
		} `json:"publisher"`
	}
	if err := json.Unmarshal([]byte(block), &app); err != nil {
		t.Fatalf("the JSON-LD does not parse: %v\n%s", err, block)
	}
	description := metaDescription.FindStringSubmatch(page)
	if description == nil {
		t.Fatal("no meta description")
	}
	for name, got := range map[string][2]string{
		"@context":            {app.Context, "https://schema.org"},
		"@type":               {app.Type, "WebApplication"},
		"name":                {app.Name, "SecretShare"},
		"description":         {app.Description, description[1]},
		"url":                 {app.URL, "http://example.test/"},
		"applicationCategory": {app.Category, "SecurityApplication"},
		"inLanguage":          {app.Language, "es"},
		"license":             {app.License, "https://www.apache.org/licenses/LICENSE-2.0"},
		"sameAs":              {app.SameAs, "https://github.com/ValentinTorassa/VT-SecretShare"},
		"author.@type":        {app.Author.Type, "Person"},
		"author.@id":          {app.Author.ID, "https://valentorassa.com/#person"},
		"publisher.@type":     {app.Publisher.Type, "Organization"},
		"publisher.@id":       {app.Publisher.ID, "https://vtsecurity.com.ar/#organization"},
		"publisher.name":      {app.Publisher.Name, "VT Security"},
	} {
		if got[0] != got[1] {
			t.Errorf("%s: %q want %q", name, got[0], got[1])
		}
	}
	if !app.Free {
		t.Error("isAccessibleForFree is not true")
	}
}

// The FAQPage block repeats the four questions a person reads further down
// the page, and nothing else: same questions, same answers, same order.
// tests/i18n.test.mjs holds both to the Spanish dictionary.
func TestCreatePageFAQStructuredData(t *testing.T) {
	page := fetch(t, "/")
	var faq struct {
		Language string `json:"inLanguage"`
		Entities []struct {
			Type   string `json:"@type"`
			Name   string `json:"name"`
			Answer struct {
				Type string `json:"@type"`
				Text string `json:"text"`
			} `json:"acceptedAnswer"`
		} `json:"mainEntity"`
	}
	if err := json.Unmarshal([]byte(structuredData(t, page, "FAQPage")), &faq); err != nil {
		t.Fatal(err)
	}
	if faq.Language != "es" {
		t.Errorf("inLanguage %q want es", faq.Language)
	}
	onPage := regexp.MustCompile(`<h3 data-i18n="faq\d+_q">([^<]+)</h3><p data-i18n="faq\d+_a">([^<]+)</p>`).FindAllStringSubmatch(page, -1)
	if len(onPage) != 4 || len(faq.Entities) != len(onPage) {
		t.Fatalf("%d questions on the page and %d in the JSON-LD, want 4 and 4", len(onPage), len(faq.Entities))
	}
	for i, entity := range faq.Entities {
		if entity.Type != "Question" || entity.Answer.Type != "Answer" {
			t.Errorf("question %d: types %q and %q", i+1, entity.Type, entity.Answer.Type)
		}
		if want := html.UnescapeString(onPage[i][1]); entity.Name != want {
			t.Errorf("question %d: %q, the page says %q", i+1, entity.Name, want)
		}
		if want := html.UnescapeString(onPage[i][2]); entity.Answer.Text != want {
			t.Errorf("answer %d: %q, the page says %q", i+1, entity.Answer.Text, want)
		}
	}
}

// Inside a <script> the base URL is JSON, and it must not be able to end the
// block: the operator's BASE_URL is not trusted to be a tidy URL.
func TestRenderPageEscapesTheBaseURLAsJSON(t *testing.T) {
	const hostile = `https://a.example/"\</script><script>x&y`
	got := string(renderPage([]byte(`{"url": "{{BASE_URL_JSON}}/"}`), hostile))
	if strings.ContainsAny(got, "<>&") {
		t.Fatalf("unescaped base URL: %s", got)
	}
	var data struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal([]byte(got), &data); err != nil || data.URL != hostile+"/" {
		t.Fatalf("%s decodes to %q (%v)", got, data.URL, err)
	}
}

// A view page is somebody's secret link. It says noindex in the HTML as well
// as in the header, and gives a crawler no address to file it under.
func TestViewPageStaysOutOfSearchEngines(t *testing.T) {
	page := fetch(t, "/s/abc")
	if want := `<meta name="robots" content="noindex, nofollow">`; !strings.Contains(page, want) {
		t.Errorf("the view page has no %s", want)
	}
	for _, bad := range []string{`rel="canonical"`, `property="og:url"`, "application/ld+json"} {
		if strings.Contains(page, bad) {
			t.Errorf("the view page has %s", bad)
		}
	}
}

func TestIndexable(t *testing.T) {
	for path, want := range map[string]bool{
		"/":                      true,
		"/robots.txt":            true,
		"/sitemap.xml":           true,
		"/llms.txt":              true,
		"/web/app.css":           true,
		"/web/og.png":            true,
		"/web/fonts/Geist.woff2": true,
		"/web/":                  false,
		"/web/index.html":        false,
		"/web/view.html":         false,
		"/web/fonts/":            false,
		"/s/abc":                 false,
		"/s/":                    false,
		"/api/secret":            false,
		"/api/secret/abc/meta":   false,
		"/healthz":               false,
		"/install.sh":            false,
		"/nope":                  false,
		"/robots.txt/":           false,
	} {
		if got := indexable(path); got != want {
			t.Errorf("indexable(%q) = %v, want %v", path, got, want)
		}
	}
}

// /s/ is not disallowed: a crawler has to be able to fetch a view page to
// read its noindex. Without CONTENT_SIGNAL there is no Content-Signal line.
func TestRobotsTxt(t *testing.T) {
	const want = "User-agent: *\n" +
		"Disallow: /api/\n" +
		"Allow: /\n" +
		"\n" +
		"Sitemap: http://example.test/sitemap.xml\n"
	if got := fetch(t, "/robots.txt"); got != want {
		t.Errorf("robots.txt:\n%s\nwant:\n%s", got, want)
	}
}

func TestRobotsTxtWithAContentSignal(t *testing.T) {
	cfg := testConfig()
	cfg.contentSignal = "search=yes, ai-input=yes, ai-train=no"
	const want = "User-agent: *\n" +
		"Content-Signal: search=yes, ai-input=yes, ai-train=no\n" +
		"Disallow: /api/\n" +
		"Allow: /\n" +
		"\n" +
		"Sitemap: http://example.test/sitemap.xml\n"
	if got := fetchWith(t, cfg, "/robots.txt"); got != want {
		t.Errorf("robots.txt:\n%s\nwant:\n%s", got, want)
	}
}

// CONTENT_SIGNAL goes into robots.txt as it is, so it must not be able to add
// a line of its own.
func TestParseContentSignal(t *testing.T) {
	for value, want := range map[string]string{
		"":                            "",
		"   ":                         "",
		"search=yes":                  "search=yes",
		" search=yes, ai-train=no \n": "search=yes, ai-train=no",
		"search=yes,ai-input=yes":     "search=yes,ai-input=yes",
	} {
		if got, err := parseContentSignal(value); err != nil || got != want {
			t.Errorf("parseContentSignal(%q) = %q, %v, want %q", value, got, err, want)
		}
	}
	for _, value := range []string{
		"search=yes\nDisallow: /",
		"search=yes\r\nUser-agent: x",
		"search=yes\tai-train=no",
		"search=yes\x00",
	} {
		if got, err := parseContentSignal(value); err == nil {
			t.Errorf("parseContentSignal(%q) = %q, want an error", value, got)
		}
	}
}

type sitemap struct {
	XMLName xml.Name `xml:"http://www.sitemaps.org/schemas/sitemap/0.9 urlset"`
	URLs    []struct {
		Loc     string `xml:"loc"`
		LastMod string `xml:"lastmod"`
	} `xml:"url"`
}

func TestSitemapListsOnlyTheCreatePage(t *testing.T) {
	var got sitemap
	if err := xml.Unmarshal([]byte(fetch(t, "/sitemap.xml")), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.URLs) != 1 || got.URLs[0].Loc != "http://example.test/" {
		t.Fatalf("sitemap URLs %+v, want only http://example.test/", got.URLs)
	}
	// The date is that of the test binary here: only its shape can be checked.
	if _, err := time.Parse(time.DateOnly, got.URLs[0].LastMod); err != nil {
		t.Errorf("lastmod %q is not a date", got.URLs[0].LastMod)
	}
}

func TestSitemapXML(t *testing.T) {
	built := time.Date(2026, 12, 13, 23, 30, 0, 0, time.FixedZone("ART", -3*3600))
	var got sitemap
	if err := xml.Unmarshal(sitemapXML("https://a.example/?x=1&y=<2>", built), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.URLs) != 1 || got.URLs[0].Loc != "https://a.example/?x=1&y=<2>/" {
		t.Errorf("loc %+v", got.URLs)
	}
	if got.URLs[0].LastMod != "2026-12-14" {
		t.Errorf("lastmod %q, want the UTC date 2026-12-14", got.URLs[0].LastMod)
	}
	if body := string(sitemapXML("https://a.example", time.Time{})); strings.Contains(body, "lastmod") {
		t.Errorf("a sitemap without a known date still has a lastmod:\n%s", body)
	}
}

func TestLLMSTxt(t *testing.T) {
	got := fetch(t, "/llms.txt")
	description := metaDescription.FindStringSubmatch(fetch(t, "/"))
	if description == nil {
		t.Fatal("no meta description")
	}
	// The summary line is the description of the create page, word for word.
	if want := "# SecretShare\n\n> " + description[1] + "\n"; !strings.HasPrefix(got, want) {
		t.Errorf("llms.txt starts with %q, want %q", got[:min(len(got), len(want))], want)
	}
	if want := "- [SecretShare](http://example.test/): "; !strings.Contains(got, want) {
		t.Errorf("llms.txt does not link the create page (%s)", want)
	}
	if strings.ContainsAny(got, "{}") {
		t.Error("llms.txt has an unfilled placeholder")
	}
}
