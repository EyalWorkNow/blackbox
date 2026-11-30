package main

import (
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"

	"github.com/EyalWorkNow/blackbox/services/control/internal/apierr"
)

// webApp serves the built Data Pool web application (apps/datapool-web/dist)
// on the API origin, so the browser calls the API same-origin (no CORS). Only
// three things are served: the shell (GET /), its hashed build assets
// (GET /assets/<name>) and the public sign-in configuration
// (GET /web-config.json). Every page response carries a strict CSP: scripts
// and styles only from this origin, network only to this origin and the IdP,
// no framing, no inline script, no plugins.
type webApp struct {
	files fs.FS
	csp   string
	cfg   []byte
}

var assetName = regexp.MustCompile(`^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*\.(js|css|svg|woff2)$`)

var assetTypes = map[string]string{".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8",
	".svg": "image/svg+xml", ".woff2": "font/woff2"}

func newWebApp(dir, issuer, clientID string) (*webApp, error) {
	if _, err := os.Stat(path.Join(dir, "index.html")); err != nil {
		return nil, errors.New("BLACKBOX_WEB_DIR: index.html not found (build apps/datapool-web first)")
	}
	u, err := url.Parse(issuer)
	if err != nil || u.Host == "" {
		return nil, errors.New("web: issuer must be an absolute URL")
	}
	idp := u.Scheme + "://" + u.Host
	cfg, _ := json.Marshal(map[string]string{"issuer": issuer, "client_id": clientID})
	return &webApp{
		files: os.DirFS(dir),
		csp: "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; " +
			"connect-src 'self' " + idp + "; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'",
		cfg: cfg,
	}, nil
}

func (a *webApp) headers(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", a.csp)
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer") // the OIDC code is in the URL of the callback
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
}

func (a *webApp) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		a.serve(w, "index.html", "text/html; charset=utf-8")
	})
	mux.HandleFunc("GET /assets/{name}", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		if !assetName.MatchString(name) {
			apierr.Write(w, apierr.NotFound, w.Header().Get("X-Correlation-ID"))
			return
		}
		a.serve(w, "assets/"+name, assetTypes[path.Ext(name)])
	})
	mux.HandleFunc("GET /web-config.json", func(w http.ResponseWriter, r *http.Request) {
		a.headers(w)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(a.cfg)
	})
}

func (a *webApp) serve(w http.ResponseWriter, name, ctype string) {
	b, err := fs.ReadFile(a.files, name)
	if err != nil {
		apierr.Write(w, apierr.NotFound, w.Header().Get("X-Correlation-ID"))
		return
	}
	a.headers(w)
	w.Header().Set("Content-Type", ctype)
	_, _ = w.Write(b)
}
