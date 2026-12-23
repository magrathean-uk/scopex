package server

import (
	"net/http"

	"github.com/magrathean-uk/scopex/web"
)

func (s *Server) browserRoutes() {
	for route, name := range map[string]string{
		"/login": "login.html", "/login/complete": "complete.html",
		"/passkeys": "passkeys.html", "/passkeys.css": "passkeys.css",
		"/ceremony.js":    "ceremony.js",
		"/login/register": "register.html", "/register.js": "register.js",
		"/verify": "verify.html", "/verify.js": "verify.js",
	} {
		s.mux.HandleFunc("GET "+route, func(w http.ResponseWriter, r *http.Request) {
			data, err := web.Assets.ReadFile(name)
			if err != nil {
				failed(w, r, err)
				return
			}
			contentType := "text/html; charset=utf-8"
			switch name {
			case "ceremony.js", "register.js", "verify.js":
				contentType = "text/javascript; charset=utf-8"
			case "passkeys.css":
				contentType = "text/css; charset=utf-8"
			}
			// Only these routes may load a style sheet; inline styles stay blocked.
			w.Header().Set("Content-Security-Policy", w.Header().Get("Content-Security-Policy")+"; style-src 'self'")
			w.Header().Set("Content-Type", contentType)
			w.Write(data)
		})
	}
}
