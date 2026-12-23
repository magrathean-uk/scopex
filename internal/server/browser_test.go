package server

import (
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var (
	// Inline styles, event handlers, script addresses and scripts without a
	// file. The Content-Security-Policy makes the browser drop all of them.
	inlineCode = regexp.MustCompile(`(?i)<style|\sstyle\s*=|\son[a-z]+\s*=|javascript:|<script>`)
	scriptTag  = regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script>`)
	pageLink   = regexp.MustCompile(`(?i)\s(?:src|href)="([^"]*)"`)
)

func TestBrowserPagesMatchSecurityPolicy(t *testing.T) {
	f := newServer(t, nil, Options{})
	pages, err := filepath.Glob("../../web/*.html")
	if err != nil || len(pages) == 0 {
		t.Fatalf("no browser pages found: %v", err)
	}
	for _, page := range pages {
		raw, err := os.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		name, text := filepath.Base(page), string(raw)
		if found := inlineCode.FindString(text); found != "" {
			t.Errorf("%s: inline style or script %q", name, found)
		}
		for _, script := range scriptTag.FindAllStringSubmatch(text, -1) {
			if !strings.Contains(script[1], "src=") || strings.TrimSpace(script[2]) != "" {
				t.Errorf("%s: inline script", name)
			}
		}
		for _, link := range pageLink.FindAllStringSubmatch(text, -1) {
			if w := f.call(http.MethodGet, link[1], nil, nil, nil); w.Code != http.StatusOK {
				t.Errorf("%s: %s returns HTTP %d", name, link[1], w.Code)
			}
		}
	}

	page := f.call(http.MethodGet, "/passkeys", nil, nil, nil)
	if !strings.Contains(string(expect(t, page, http.StatusOK)), `href="/passkeys.css"`) {
		t.Error("/passkeys does not link its style sheet")
	}
	policy := strings.Split(page.Header().Get("Content-Security-Policy"), "; ")
	for _, directive := range []string{"default-src 'none'", "script-src 'self'", "style-src 'self'"} {
		if !slices.Contains(policy, directive) {
			t.Errorf("/passkeys policy lacks %q: %q", directive, policy)
		}
	}
	sheet := f.call(http.MethodGet, "/passkeys.css", nil, nil, nil)
	expect(t, sheet, http.StatusOK)
	if got := sheet.Header().Get("Content-Type"); got != "text/css; charset=utf-8" {
		t.Errorf("style sheet has content type %q", got)
	}
}
