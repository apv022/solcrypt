package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// A script-free, owner-only local document. The ticket never enters an
// argument, URL, Sol response, or log. A website cannot read this file.
// Only one explicit navigation from the local document can answer.
func fileReview(ctx context.Context, title, text string, open func(string) error) bool {
	dir, err := os.MkdirTemp("/tmp", "solcrypt-review-")
	if err != nil {
		return false
	}
	defer os.Remove(dir)
	file := filepath.Join(dir, "SolCrypt.html")
	defer os.Remove(file)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return false
	}
	defer listener.Close()
	host := listener.Addr().String()
	token := rand.Text()
	result := make(chan bool, 1)
	page := fmt.Sprintf(`<!doctype html><meta charset=utf-8>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action http://%s">
<meta name="referrer" content="no-referrer">
<title>SolCrypt local approval</title>
<style>body{color-scheme:light dark;background:Canvas;color:CanvasText;font:18px/1.6 system-ui;margin:10vh auto;padding:1em;max-width:34em}button{display:block;margin:1em 0;font:inherit;padding:.65em 1em;border-radius:.5em}</style>
<h1>%s</h1><p>%s</p><p>Only approve a request you started. No password is needed here. This page expires shortly.</p>
<form method="post" action="http://%s/decision"><input type=hidden name=token value="%s">
<button name=answer value=no>Cancel</button><button name=answer value=yes>Approve once</button></form>`, host, html.EscapeString(title), html.EscapeString(text), host, token)
	if os.WriteFile(file, []byte(page), 0600) != nil {
		return false
	}
	server := http.Server{ReadTimeout: 3 * time.Second, WriteTimeout: 3 * time.Second, MaxHeaderBytes: 4096, ErrorLog: log.New(io.Discard, "", 0),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
			if r.Host != host || r.Method != "POST" || r.RequestURI != "/decision" || r.Header.Get("Origin") != "null" ||
				r.Header.Get("Sec-Fetch-User") != "?1" || r.Header.Get("Sec-Fetch-Dest") != "document" ||
				r.Header.Get("Sec-Fetch-Mode") != "navigate" || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
				w.WriteHeader(403)
				return
			}
			b, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 128))
			prefix := "token=" + token + "&answer="
			if e != nil || (string(b) != prefix+"yes" && string(b) != prefix+"no") {
				w.WriteHeader(403)
				return
			}
			fmt.Fprint(w, "Decision received. Close this tab and return to SolCrypt to check the result.")
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			select {
			case result <- string(b) == prefix+"yes":
			default:
			}
		})}
	go server.Serve(listener)
	defer server.Close()
	if open(file) != nil {
		return false
	}
	select {
	case yes := <-result:
		return yes && ctx.Err() == nil
	case <-ctx.Done():
		return false
	}
}

func launchReview(ctx context.Context, file string) error {
	u := url.URL{Scheme: "file", Path: file}
	cmd := exec.CommandContext(ctx, "/usr/bin/xdg-open", u.String())
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	for _, k := range []string{"HOME", "DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "XAUTHORITY", "LANG", "XDG_CURRENT_DESKTOP"} {
		if v := os.Getenv(k); v != "" {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait()
	return nil
}
