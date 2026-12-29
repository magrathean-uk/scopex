package server

import (
	"net/http"

	"github.com/magrathean-uk/scopex/web"
)

func (s *Server) browserRoutes() {
	for route, name := range map[string]string{
		"/shared.js": "shared.js",
		"/login":     "login.html", "/login.js": "login.js", "/login/complete": "complete.html",
		"/passkeys": "passkeys.html", "/passkeys.css": "passkeys.css",
		"/ceremony.js":    "ceremony.js",
		"/login/register": "register.html", "/register.js": "register.js",
		"/verify": "verify.html", "/verify.js": "verify.js",
	} {
		data, err := web.Assets.ReadFile(name)
		if name == "ceremony.js" && err == nil {
			// The passkeys page needs one script request even when the server is busy.
			var helpers []byte
			helpers, err = web.Assets.ReadFile("shared.js")
			data = append(append(helpers, '\n'), data...)
		}
		s.mux.HandleFunc("GET "+route, func(w http.ResponseWriter, r *http.Request) {
			if err != nil {
				failed(w, r, err)
				return
			}
			contentType := "text/html; charset=utf-8"
			switch name {
			case "shared.js", "login.js", "ceremony.js", "register.js", "verify.js":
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
