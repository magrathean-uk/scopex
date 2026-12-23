package server

import (
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/magrathean-uk/scopex/internal/authz"
)

type registeredRoute struct{ method, path string }

// registeredRoutes reads the routes from the source, because a ServeMux does not
// list them. It fails on a registration that it cannot read, so that no new
// route is left out unnoticed.
func registeredRoutes(t *testing.T) []registeredRoute {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	anyCall := regexp.MustCompile(`mux\.Handle(Func)?\(`)
	literal := regexp.MustCompile(`mux\.HandleFunc\("([A-Z]+) (/[^"]*)",`)
	pages := regexp.MustCompile(`mux\.HandleFunc\("GET "\+`)
	parameter := regexp.MustCompile(`\{[^}]+\}`)
	var routes []registeredRoute
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		source, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		found := literal.FindAllStringSubmatch(string(source), -1)
		if len(anyCall.FindAll(source, -1)) != len(found)+len(pages.FindAll(source, -1)) {
			t.Fatalf("%s registers a route in a form that this test cannot read", name)
		}
		for _, match := range found {
			routes = append(routes, registeredRoute{match[1], parameter.ReplaceAllString(match[2], "x")})
		}
	}
	return routes
}

// A session cookie alone must never change anything: the browser sends it with
// requests that another site started.
func TestChangingRoutesNeedTheCSRFToken(t *testing.T) {
	// These take no organisation session.
	otherwiseProtected := map[string]bool{
		"/v1/login/registration": true, // has a cookie and a CSRF token of its own
		"/v1/testers":            true,
		"/v1/verify":             true,
		"/v1/revocation-status":  true,
	}
	f := newServer(t, func(c *Config) { c.IPPerMinute, c.AccountPerMinute = 5000, 5000 }, Options{})
	alice := f.login("alice")
	checked := 0
	for _, route := range registeredRoutes(t) {
		if route.method == http.MethodGet || otherwiseProtected[route.path] {
			continue
		}
		if strings.HasPrefix(route.path, "/v1/tester/") {
			expectCode(t, f.call(route.method, route.path, nil, map[string]string{"X-CSRF-Token": alice.csrf}, alice.cookie),
				http.StatusUnauthorized, "tester_token_required")
			continue
		}
		checked++
		for name, headers := range map[string]map[string]string{
			"no token":       nil,
			"wrong token":    {"X-CSRF-Token": authz.Token(), "Origin": fakeOrigin},
			"foreign origin": {"X-CSRF-Token": alice.csrf, "Origin": "https://attacker.test"},
		} {
			w := f.call(route.method, route.path, nil, headers, alice.cookie)
			if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `"error":"csrf"`) {
				t.Errorf("%s %s with %s: HTTP %d %s", route.method, route.path, name, w.Code, w.Body)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no organisation route was checked")
	}
	expect(t, f.org(alice, http.MethodGet, "/v1/session", nil), http.StatusOK) // the refused logout did nothing
}

func TestWrongMethodNamesTheRightOnes(t *testing.T) {
	f := newServer(t, nil, Options{})
	w := f.call(http.MethodPut, "/v1/verify", nil, nil, nil)
	expectCode(t, w, http.StatusMethodNotAllowed, "method_not_allowed")
	if got := w.Header().Get("Allow"); got != http.MethodPost {
		t.Fatalf("Allow is %q", got)
	}
	expectCode(t, f.call(http.MethodPost, "/v1/unknown", nil, nil, nil), http.StatusNotFound, "not_found")
}
