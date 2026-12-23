package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"net/http"

	"github.com/magrathean-uk/scopex/web"
)

func (s *Server) browserRoutes() {
	for route, name := range map[string]string{
		"/login": "login.html", "/login/complete": "complete.html",
		"/passkeys": "passkeys.html", "/ceremony.js": "ceremony.js",
	} {
		s.mux.HandleFunc("GET "+route, func(w http.ResponseWriter, r *http.Request) {
			data, err := web.Assets.ReadFile(name)
			if err != nil {
				failed(w, r, err)
				return
			}
			contentType := "text/html; charset=utf-8"
			if name == "ceremony.js" {
				contentType = "text/javascript; charset=utf-8"
			}
			h := w.Header()
			h.Set("Content-Type", contentType)
			if source := styleSource(data); source != "" {
				h.Set("Content-Security-Policy", h.Get("Content-Security-Policy")+"; style-src "+source)
			}
			w.Write(data)
		})
	}
}

// styleSource returns the CSP hash source for a page's embedded style element,
// or "" if it has none. Any other inline style stays blocked.
func styleSource(page []byte) string {
	_, rest, _ := bytes.Cut(page, []byte("<style>"))
	style, _, found := bytes.Cut(rest, []byte("</style>"))
	if !found {
		return ""
	}
	digest := sha256.Sum256(style)
	return "'sha256-" + base64.StdEncoding.EncodeToString(digest[:]) + "'"
}
