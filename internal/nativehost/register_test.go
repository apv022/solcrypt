package nativehost

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestRegisterDesktop(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux desktop only")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	for _, key := range []string{"SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY", "SOL_API", "SOL_APP_TOKEN", "SOL_TOKEN", "SOL_DIR"} {
		t.Setenv(key, "")
	}
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("SOL_BIN", bin)
	t.Setenv("RAYPASS_FAKE_SOL", "1")
	var out bytes.Buffer
	run := func(name string) error { return register([]string{name}, &out) }
	if run("brave") == nil {
		t.Fatal("missing profile accepted")
	}
	for _, target := range targets("linux", home) {
		if err := os.MkdirAll(target.Probe, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, key := range []string{"SSH_CONNECTION", "SOL_API"} {
		t.Setenv(key, "remote")
		if run("brave") == nil {
			t.Fatal("remote registration accepted")
		}
		t.Setenv(key, "")
	}
	if run("../brave") == nil || register([]string{"brave", "--all"}, &out) == nil {
		t.Fatal("unscoped registration accepted")
	}
	cfg, _ := configPath()
	if _, err := os.Stat(cfg); !os.IsNotExist(err) {
		t.Fatal("failed registration wrote configuration")
	}
	if err := run("brave"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, ".config/BraveSoftware/Brave-Browser/NativeMessagingHosts", hostName+".json")
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, manifestJSON(false, bin, []string{devChromeID}, "")) {
		t.Fatal("unexpected registration")
	}
	for _, target := range targets("linux", home) {
		if target.Browser == "Brave" {
			continue
		}
		if _, err := os.Stat(filepath.Join(target.Dir, hostName+".json")); !os.IsNotExist(err) {
			t.Fatal("another browser registered")
		}
	}
	before, _ := os.Stat(path)
	if err := run("brave"); err != nil {
		t.Fatal(err)
	}
	after, _ := os.Stat(path)
	if !os.SameFile(before, after) {
		t.Fatal("registration rewritten")
	}
	if err := os.WriteFile(path, []byte("other"), 0600); err != nil {
		t.Fatal(err)
	}
	if run("brave") == nil {
		t.Fatal("conflict ignored")
	}
	if b, _ := os.ReadFile(path); string(b) != "other" {
		t.Fatal("registration overwritten")
	}
}

func TestChannelPreservesLegacy(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux only")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	for _, k := range []string{"SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY", "SOL_API", "SOL_APP_TOKEN", "SOL_TOKEN", "SOL_DIR"} {
		t.Setenv(k, "")
	}
	bin, _ := os.Executable()
	t.Setenv("SOL_BIN", bin)
	t.Setenv("RAYPASS_FAKE_SOL", "1")
	dir := filepath.Join(home, ".config/BraveSoftware/Brave-Browser/NativeMessagingHosts")
	if os.MkdirAll(dir, 0700) != nil {
		t.Fatal("setup")
	}
	path := filepath.Join(dir, hostName+".json")
	old := manifestJSON(false, filepath.Join(home, "old/solcrypt-native"), []string{devChromeID}, "")
	if os.WriteFile(path, old, 0600) != nil {
		t.Fatal("setup")
	}
	alias := filepath.Join(home, ".config/solcrypt/solcrypt-native")
	if err := RegisterChannel("brave", alias); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	side := filepath.Join(dir, "app.solcrypt.channel.json")
	extra, _ := os.ReadFile(side)
	if !bytes.Equal(data, old) || !bytes.Equal(extra, bytes.Replace(manifestJSON(false, alias, []string{devChromeID}, ""), []byte(hostName), []byte("app.solcrypt.channel"), 1)) {
		t.Fatal("unexpected channel")
	}
	if os.WriteFile(side, []byte("other"), 0600) != nil || RegisterChannel("brave", alias) == nil {
		t.Fatal("side conflict")
	}
	if os.WriteFile(path, []byte("other"), 0600) != nil || RegisterChannel("brave", alias) == nil {
		t.Fatal("main conflict")
	}
}
