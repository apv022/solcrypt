package solcrypt

import (
	"context"
	"crypto/rand"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/apv022/sol/sdk/go/sol"
)

// Sol's app proxy authenticates either a browser cookie OR the local socket
// owner. Require a cookie-free fetch at the exact local origin, outside the
// action bridge. Only the matching local human can redeem this short-lived
// ticket. It grants no operation without password and native confirmation.
func (a *App) issueDesktopTicket(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	host, port, err := net.SplitHostPort(r.Host)
	n, _ := strconv.Atoi(port)
	if err != nil || host != "solcrypt.localhost" || n < 1 || n > 65535 || port != strconv.Itoa(n) ||
		r.Header.Get("Origin") != "http://"+r.Host || r.Header.Get("Sec-Fetch-Site") != "same-origin" ||
		r.Header.Get("Sec-Fetch-Dest") != "empty" || len(r.Header.Values("Cookie")) != 0 ||
		r.Header.Get("X-SolCrypt-Desktop") != "prepare" || r.ContentLength != 0 || r.URL.RawQuery != "" ||
		!a.localHuman(sol.Call{Caller: sol.CallerOf(r)}) || a.cfg.Desktop == nil {
		w.WriteHeader(403)
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.vk == nil || a.desktopBusy {
		w.WriteHeader(403)
		return
	}
	a.desktopEpoch = a.lockEpoch
	a.desktopUntil = time.Now().Add(20 * time.Second)
	a.desktopTicket = rand.Text()
	w.Header().Set("Content-Type", "text/plain")
	_, _ = w.Write([]byte(a.desktopTicket))
}

func (a *App) desktopExtension(ctx context.Context, c sol.Call) (any, error) {
	var in struct{ Browser, Ticket, Password string }
	if !a.localHuman(c) || a.cfg.Desktop == nil || len(c.Args) > 8192 || c.Decode(&in) != nil || in.Password == "" || in.Ticket == "" ||
		(in.Browser != "brave" && in.Browser != "chromium") {
		return nil, sol.Errorf("forbidden", "Local extension setup denied")
	}
	a.mu.Lock()
	epoch := a.desktopEpoch
	if a.vk == nil || a.lockEpoch != epoch || a.desktopBusy || a.desktopTicket != in.Ticket || !time.Now().Before(a.desktopUntil) {
		a.mu.Unlock()
		return nil, sol.Errorf("forbidden", "Local extension setup denied")
	}
	a.desktopTicket = ""
	a.desktopBusy = true
	a.mu.Unlock()
	defer func() { a.mu.Lock(); a.desktopBusy = false; a.mu.Unlock() }()
	vk, _, err := a.checkPassword(ctx, in.Password)
	clear(vk)
	active := func() bool { return ctx.Err() == nil && a.stillUnlocked(epoch) }
	if err != nil || !active() {
		return nil, sol.Errorf("forbidden", "Local extension setup denied")
	}
	path, err := a.cfg.Desktop(ctx, in.Browser, active)
	if err != nil || !active() {
		return nil, sol.Errorf("unavailable", "Desktop setup stopped. Check the local signed installation, browser profile, helper registration and Zenity or KDialog.")
	}
	version, _, _, err := DesktopExtension()
	if err != nil {
		return nil, sol.Errorf("forbidden", "Local extension setup denied")
	}
	return map[string]string{"path": path, "version": version}, nil
}
