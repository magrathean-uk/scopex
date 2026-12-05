package server

import (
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
			w.Header().Set("Content-Type", contentType)
			w.Write(data)
		})
	}
}
