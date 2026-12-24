package main

import (
	"archive/zip"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/apv022/solcrypt"
)

func fixture(t *testing.T) (string, files) {
	t.Helper()
	v, h, b, err := solcrypt.DesktopExtension()
	if err != nil {
		t.Fatal(err)
	}
	f, err := unpack(v, h, b)
	if err != nil {
		t.Fatal(err)
	}
	return v, f
}

func TestArchive(t *testing.T) {
	v, h, b, _ := solcrypt.DesktopExtension()
	for _, x := range [][]byte{nil, b[:len(b)/2], append([]byte("x"), b...)} {
		if _, err := unpack(v, h, x); err == nil {
			t.Fatal("accepted corruption")
		}
	}
	if _, err := unpack("1.2.3", h, b); err == nil {
		t.Fatal("version")
	}
	_, good := fixture(t)
	for _, bad := range []string{"../out", "/abs", "x\\y", "x/../y", ".secret", "manifest.json", marker, "link", "wrong-key", "huge"} {
		t.Run(bad, func(t *testing.T) {
			var buf bytes.Buffer
			z := zip.NewWriter(&buf)
			for p, data := range good {
				w, _ := z.Create(p)
				if bad == "wrong-key" && p == "manifest.json" {
					data = bytes.Replace(data, []byte(`"key"`), []byte(`"bad"`), 1)
				}
				w.Write(data)
			}
			header := &zip.FileHeader{Name: bad, Method: zip.Deflate}
			if bad == "link" {
				header.SetMode(os.ModeSymlink | 0777)
			}
			w, _ := z.CreateHeader(header)
			if bad == "huge" {
				w.Write(make([]byte, limit+1))
			}
			z.Close()
			if _, err := unpack(v, digest(buf.Bytes()), buf.Bytes()); err == nil {
				t.Fatal("accepted unsafe archive")
			}
		})
	}
}

func send(t *testing.T, root, v string, f files, req any, ask func(string, string) bool) string {
	t.Helper()
	var in, out bytes.Buffer
	b, _ := json.Marshal(map[string]any{"request": req})
	binary.Write(&in, binary.LittleEndian, uint32(len(b)))
	in.Write(b)
	if err := serveUpdate(&in, &out, root, v, f, ask); err != nil {
		return "refused"
	}
	var r struct{ Status string }
	if json.Unmarshal(out.Bytes()[4:], &r) != nil {
		t.Fatal("invalid response")
	}
	return r.Status
}

func TestUpdateAndRollback(t *testing.T) {
	root := t.TempDir()
	current := filepath.Join(root, "current")
	v, f := fixture(t)
	if err := stage(root, v, f, ""); err != nil {
		t.Fatal(err)
	}
	r, h, err := inspect(current)
	if err != nil {
		t.Fatal(err)
	}
	target := "1.10.0"
	next := files{}
	for name, b := range f {
		next[name] = b
	}
	var m map[string]any
	json.Unmarshal(f["manifest.json"], &m)
	m["version"] = target
	next["manifest.json"], _ = json.Marshal(m)
	reject := func(string, string) bool { t.Fatal("unexpected approval"); return false }
	check := []string{"check", r.Token, v, ""}
	apply := []string{"apply", r.Token, v, target}
	for _, bad := range []any{nil, []string{"apply", r.Token, v, target, "/tmp"}, []string{"apply", r.Token, v, "0.0.1"}, []string{"apply", "", v, target}, []string{"apply", r.Token, "0.1.1", target}, map[string]string{"path": "/tmp"}} {
		if send(t, root, target, next, bad, reject) != "refused" {
			t.Fatal("accepted input")
		}
	}
	if send(t, root, v, f, check, reject) != "current" || send(t, root, target, next, check, reject) != "available" || send(t, root, "0.0.0", f, check, reject) != "refused" {
		t.Fatal("version")
	}
	if send(t, root, target, next, apply, func(string, string) bool { return false }) != "cancelled" || !matches(current, f) {
		t.Fatal("cancel")
	}
	if stage(root, target, next, "wrong") == nil || !matches(current, f) {
		t.Fatal("stale")
	}
	if send(t, root, target, next, apply, func(a, b string) bool { return a == v && b == target }) != "installed" || !matches(current, next) {
		t.Fatal("install")
	}
	if send(t, root, target, next, apply, reject) != "refused" {
		t.Fatal("replay")
	}
	if restore(root) != nil || !matches(current, f) {
		t.Fatal("rollback")
	}
	if _, after, _ := inspect(current); after != h {
		t.Fatal("receipt")
	}
	if !newer("1.10.0", "1.9.0") || newer("1.01.0", "1.0.9") {
		t.Fatal("numeric ordering")
	}
	if os.WriteFile(filepath.Join(current, "background.js"), []byte("modified"), 0600) != nil || send(t, root, target, next, check, reject) != "refused" {
		t.Fatal("corruption")
	}
}

func TestRegistrationAndLinks(t *testing.T) {
	home := t.TempDir()
	cfg := filepath.Join(home, ".config", "chromium")
	if os.MkdirAll(cfg, 0700) != nil {
		t.Fatal("profile")
	}
	for range 2 {
		if err := registerUpdate(home, "chromium", "/test"); err != nil {
			t.Fatal(err)
		}
	}
	if registerUpdate(home, "chromium", "/other") == nil || registerUpdate(home, "../x", "/test") == nil {
		t.Fatal("registration change")
	}
	if os.Symlink(cfg, filepath.Join(home, ".config", "BraveSoftware")) != nil || registerUpdate(home, "brave", "/test") == nil {
		t.Fatal("profile link")
	}
	v, f := fixture(t)
	if stage(home, v, f, "") != nil {
		t.Fatal("setup")
	}
	current := filepath.Join(home, "current")
	if os.Symlink(cfg, filepath.Join(current, "extra")) != nil || matches(current, f) {
		t.Fatal("linked tree")
	}
	if os.Symlink(current, filepath.Join(home, "alias")) != nil {
		t.Fatal("link")
	}
	if _, _, e := inspect(filepath.Join(home, "alias")); e == nil {
		t.Fatal("linked root")
	}
	t.Setenv("SOL_AGENT_KEY", "test")
	if local() {
		t.Fatal("agent")
	}
}

func TestChannelAlias(t *testing.T) {
	home := t.TempDir()
	exe := filepath.Join(home, "apps/solcrypt/solcrypt")
	if os.MkdirAll(filepath.Dir(exe), 0700) != nil || os.WriteFile(exe, []byte("fixture"), 0700) != nil || os.Mkdir(filepath.Join(home, ".config"), 0700) != nil {
		t.Fatal("fixture")
	}
	if _, err := channelAlias(home, exe, false); err == nil {
		t.Fatal("unregistered")
	}
	alias, err := channelAlias(home, exe, true)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := channelAlias(home, exe, false); err != nil || got != alias {
		t.Fatal("alias")
	}
	if os.Remove(alias) != nil || os.Symlink("/wrong", alias) != nil {
		t.Fatal("fixture")
	}
	if _, err := channelAlias(home, exe, true); err == nil {
		t.Fatal("replaced an unrelated link")
	}
}

func TestAutomaticRequiresCurrentReceipt(t *testing.T) {
	root := t.TempDir()
	os.Chmod(root, 0700)
	v, f := fixture(t)
	if stage(root, v, f, "") != nil {
		t.Fatal("stage")
	}
	target := "1.11.0"
	next := files{}
	for name, b := range f {
		next[name] = b
	}
	var m map[string]any
	json.Unmarshal(f["manifest.json"], &m)
	m["version"] = target
	next["manifest.json"], _ = json.Marshal(m)
	if refreshManaged(root, target, next) == nil {
		t.Fatal("no opt-in")
	}
	if setAutomatic(root, true) != nil || refreshManaged(root, target, next) != nil {
		t.Fatal("automatic refresh")
	}
	if refreshManaged(root, v, f) == nil || refreshManaged(root, target, next) == nil {
		t.Fatal("downgrade or duplicate")
	}
	if restore(root) != nil || refreshManaged(root, target, next) == nil {
		t.Fatal("rollback ignored")
	}
	if setAutomatic(root, true) != nil || setAutomatic(root, false) != nil || refreshManaged(root, target, next) == nil {
		t.Fatal("disable")
	}
	if setAutomatic(root, true) != nil {
		t.Fatal("enable")
	}
	if os.WriteFile(filepath.Join(root, "current", "background.js"), []byte("tampered"), 0600) != nil || refreshManaged(root, target, next) == nil {
		t.Fatal("tamper")
	}
}

func TestManagedApprovalRequiresOriginalBundle(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	root := filepath.Join(home, managed)
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	v, f := fixture(t)
	if err := stage(root, v, f, ""); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "current")
	r, _, err := inspect(dir)
	if err != nil {
		t.Fatal(err)
	}
	msg := "solcrypt.approve.v1|one|identity|once|"
	mac := hmac.New(sha256.New, []byte(r.Token))
	mac.Write([]byte(msg))
	proof := hex.EncodeToString(mac.Sum(nil))
	if !verifyManagedApproval(msg, proof) || verifyManagedApproval(msg+"changed", proof) || verifyManagedApproval(msg, r.Token) {
		t.Fatal("managed proof binding")
	}
	// Even rewriting the local checksums must not make a changed script trusted.
	data := []byte("changed")
	if err := os.WriteFile(filepath.Join(dir, "background.js"), data, 0600); err != nil {
		t.Fatal(err)
	}
	r.Hashes["background.js"] = digest(data)
	raw, _ := json.Marshal(r)
	if err := os.WriteFile(filepath.Join(dir, marker), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if verifyManagedApproval(msg, proof) {
		t.Fatal("accepted modified bundle")
	}
}
