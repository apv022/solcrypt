package solcrypt

import (
	"embed"
	"io/fs"
	"net/http"
	"strings"

	"github.com/apv022/sol/sdk/go/sol"
	"github.com/apv022/sol/sdk/js"
	"github.com/apv022/sol/ui/kit"
)

// The web UI (ui/), the Sol UI kit at /kit/ and the SDK's sol.js bridge at /sol.js, the same
// layout as Sol's own apps. Nothing here is cached by a service worker or holds secrets: the
// UI asks for everything through actions. Its tests (ui/test) are not part of the app.

//go:embed ui/*.html ui/*.css ui/*.js ui/*.svg
var uiFS embed.FS

func (a *App) buildHandler() http.Handler {
	mux := http.NewServeMux()
	act := sol.NewActions(a.manifest)
	a.registerActions(act)
	act.Handle("solcrypt.desktop_extension", a.desktopExtension)
	mux.HandleFunc("POST /desktop-ticket", a.issueDesktopTicket)
	act.Handle("solcrypt.nostr", a.nostrOwner)
	act.Handle("solcrypt.nostr_decision", a.nostrDecision)
	act.Handle("solcrypt.nostr_request", a.nostrRequest)
	if miss := act.Missing(); len(miss) > 0 {
		panic("solcrypt: actions without a handler: " + strings.Join(miss, ", "))
	}
	mux.Handle("POST /_sol/actions/", act)
	mux.HandleFunc("GET /lockstate", a.serveLockState)
	mux.Handle("GET /kit/", http.StripPrefix("/kit/", http.FileServerFS(kit.FS)))
	mux.HandleFunc("GET /sol.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		b, _ := js.FS.ReadFile("sol.js")
		_, _ = w.Write(b)
	})
	ui, _ := fs.Sub(uiFS, "ui")
	mux.Handle("GET /", http.FileServerFS(ui))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		// Revalidate unversioned UI modules after an in-place desktop upgrade.
		w.Header().Set("Cache-Control", "no-cache")
		// Never store action responses containing secrets.
		if strings.HasPrefix(r.URL.Path, "/_sol/actions/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		mux.ServeHTTP(w, r)
	})
}
