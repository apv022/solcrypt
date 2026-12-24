package solcrypt

import (
	"context"
	"encoding/json"
	"github.com/apv022/sol/sdk/go/sol"
	"net/http/httptest"
	"testing"
	"time"
)

func TestDesktopConsent(t *testing.T) {
	a := newEnv(t).a1
	const name = "solcrypt.desktop_extension"
	const origin = "http://solcrypt.localhost:9234"
	calls := 0
	a.cfg.Desktop = func(_ context.Context, b string, active func() bool) (string, error) {
		calls++
		if b != "brave" || !active() {
			t.Fatal("bad desktop context")
		}
		if calls == 2 {
			a.lock()
			if active() {
				t.Fatal("lock race")
			}
		}
		return "/fixture/current", nil
	}
	ticket := func(field, val string) string {
		r := httptest.NewRequest("POST", origin+"/desktop-ticket", nil)
		for k, v := range map[string]string{"Sol-Self": "1", "Sol-Person": a.me, "Sol-Device": a.dev, "Origin": origin, "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Dest": "empty", "X-SolCrypt-Desktop": "prepare"} {
			r.Header.Set(k, v)
		}
		if field == "Host" {
			r.Host = val
		} else if field != "" {
			r.Header.Set(field, val)
		}
		w := httptest.NewRecorder()
		a.Handler().ServeHTTP(w, r)
		if w.Code != 200 {
			return ""
		}
		return w.Body.String()
	}
	if ticket("", "") != "" {
		t.Fatal("locked")
	}
	call(t, a, "solcrypt.setup", map[string]string{"password": pw})
	for k, v := range map[string]string{"Sol-Self": "0", "Sol-Person": "other", "Sol-Device": "paired", "Sol-Agent": "robot", "Cookie": "sol_app=test", "Host": "peer.localhost:9234", "Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site", "Sec-Fetch-Dest": "iframe", "X-SolCrypt-Desktop": ""} {
		if ticket(k, v) != "" {
			t.Fatal(k)
		}
	}
	a.cfg.DialogAvailable = func() bool { return false }
	if ticket("", "") != "" || a.desktopTicket != "" {
		t.Fatal("missing dialog")
	}
	a.cfg.DialogAvailable = func() bool { return true }
	if ticket("X-SolCrypt-Desktop", "check") != "" || a.desktopTicket != "" {
		t.Fatal("preflight minted ticket")
	}
	in := map[string]string{"ticket": ticket("", ""), "browser": "brave", "password": pw}
	b, _ := json.Marshal(in)
	for _, who := range []sol.Caller{{Self: true, Person: a.me, Device: a.dev, Agent: "bot"}, {Self: true, Person: a.me, Device: "paired"}} {
		if _, err := a.desktopExtension(context.Background(), sol.Call{Caller: who, Args: b}); err == nil {
			t.Fatal("caller")
		}
	}
	if raw(a, name, in, opts{dry: true}).code == 200 {
		t.Fatal("dry run")
	}
	in["browser"] = "../other"
	if raw(a, name, in, opts{}).code == 200 {
		t.Fatal("path")
	}
	in["browser"] = "brave"
	call(t, a, name, in)
	if raw(a, name, in, opts{}).code == 200 {
		t.Fatal("replay")
	}
	in["ticket"] = ticket("", "")
	a.desktopUntil = time.Now().Add(-time.Second)
	if raw(a, name, in, opts{}).code == 200 {
		t.Fatal("expired")
	}
	in["ticket"] = ticket("", "")
	a.lock()
	call(t, a, "solcrypt.unlock", map[string]string{"password": pw})
	if raw(a, name, in, opts{}).code == 200 {
		t.Fatal("old epoch")
	}
	in["ticket"] = ticket("", "")
	if raw(a, name, in, opts{}).code == 200 || calls != 2 {
		t.Fatal("lock during confirmation")
	}
}
