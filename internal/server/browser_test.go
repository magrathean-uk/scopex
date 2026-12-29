package server

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/magrathean-uk/scopex/internal/grant"
	"github.com/magrathean-uk/scopex/internal/verify"
	"github.com/magrathean-uk/scopex/web"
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
	if scripts := scriptTag.FindAllStringSubmatch(page.Body.String(), -1); len(scripts) != 1 || !strings.Contains(scripts[0][1], `src="/ceremony.js"`) {
		t.Fatalf("/passkeys must load its application in one script: %v", scripts)
	}
	readAsset := func(name string) string {
		t.Helper()
		data, err := web.Assets.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	app := expect(t, f.call(http.MethodGet, "/ceremony.js", nil, nil, nil), http.StatusOK)
	if string(app) != readAsset("shared.js")+"\n"+readAsset("ceremony.js") {
		t.Error("passkeys script must include the shared helpers before the application")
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

// The page treats an answer with a status, a reason or a version that it does
// not know as undecided, so it must know all of the verifier's.
func TestVerifyPageKnowsTheVerdict(t *testing.T) {
	f := newServer(t, nil, Options{})
	// Whoever receives a letter has no account.
	page := string(expect(t, f.call(http.MethodGet, "/verify", nil, nil, nil), http.StatusOK))
	script := string(expect(t, f.call(http.MethodGet, "/verify.js", nil, nil, nil), http.StatusOK))
	if want := fmt.Sprintf("const verdictVersion = %d;", verify.VerdictVersion); !strings.Contains(script, want) {
		t.Errorf("the page lacks %q", want)
	}
	for _, reason := range verify.Reasons() {
		if !strings.Contains(script, "\n  "+string(reason)+": ") {
			t.Errorf("the page has no words for reason %s", reason)
		}
	}
	for _, status := range []verify.Status{
		verify.Valid, verify.ValidWithWarnings, verify.Invalid, verify.Expired, verify.NotYetValid, verify.Revoked,
		verify.TargetNotInScope, verify.TargetPartiallyExcluded, verify.Unverifiable, verify.ActivityNotAuthorised, verify.TesterNotBound,
	} {
		if !strings.Contains(script, fmt.Sprintf("\n  %q: ", status)) {
			t.Errorf("the page has no words for status %s", status)
		}
	}
	shared, err := web.Assets.ReadFile("shared.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, activity := range grant.Activities() {
		if !strings.Contains(page, fmt.Sprintf("<option value=%q>", activity)) {
			t.Errorf("the page does not offer activity %s", activity)
		}
		if !strings.Contains(string(shared), fmt.Sprintf("[%q, ", activity)) {
			t.Errorf("the pages have no words for activity %s", activity)
		}
	}
}
