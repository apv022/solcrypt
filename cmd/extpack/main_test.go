package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/apv022/solcrypt/internal/browserzip"
)

// The real extension packs, both zips are reproducible, and the Firefox manifest is right.
func TestPackExtension(t *testing.T) {
	out := t.TempDir()
	if err := pack("../../extension", out); err != nil {
		t.Fatal(err)
	}
	first := map[string][]byte{}
	for _, n := range []string{"solcrypt-extension-chrome.zip", "solcrypt-extension-firefox.zip"} {
		b, err := os.ReadFile(filepath.Join(out, n))
		if err != nil {
			t.Fatal(err)
		}
		first[n] = b
	}
	again := t.TempDir()
	if err := pack("../../extension", again); err != nil {
		t.Fatal(err)
	}
	for n, b := range first {
		b2, _ := os.ReadFile(filepath.Join(again, n))
		if !bytes.Equal(b, b2) {
			t.Errorf("%s is not reproducible", n)
		}
	}

	read := func(b []byte) (map[string]bool, map[string]any) {
		zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
		if err != nil {
			t.Fatal(err)
		}
		names := map[string]bool{}
		var m map[string]any
		for _, f := range zr.File {
			names[f.Name] = true
			if f.Name == "manifest.json" {
				rc, _ := f.Open()
				if err := json.NewDecoder(rc).Decode(&m); err != nil {
					t.Fatal(err)
				}
				rc.Close()
			}
		}
		return names, m
	}
	names, cm := read(first["solcrypt-extension-chrome.zip"])
	for _, want := range []string{"manifest.json", "background.js", "content.js", "lib/forms.js", "lib/urlmatch.js", "popup/popup.html", "options/options.html", "offscreen/offscreen.html", "icons/icon-128.png"} {
		if !names[want] {
			t.Errorf("chrome zip lacks %s", want)
		}
	}
	for n := range names {
		if strings.HasPrefix(n, "test/") || strings.HasSuffix(n, ".md") {
			t.Errorf("chrome zip has %s", n)
		}
	}
	// Named after the version, which a release stamps before it runs this.
	worker := fmt.Sprintf("background-%v.js", cm["version"])
	if asMap(cm["background"])["service_worker"] != worker || !names[worker] || cm["key"] == nil {
		t.Errorf("chrome manifest: %v", cm)
	}

	_, fm := read(first["solcrypt-extension-firefox.zip"])
	gecko := asMap(asMap(fm["browser_specific_settings"])["gecko"])
	if gecko["id"] != geckoID {
		t.Errorf("gecko id %v", gecko)
	}
	bg := asMap(fm["background"])
	if bg["service_worker"] != nil || len(asList(bg["scripts"])) != 1 || bg["type"] != "module" {
		t.Errorf("firefox background %v", bg)
	}
	if fm["key"] != nil {
		t.Error("firefox manifest has the Chrome key")
	}
	for _, p := range asList(fm["permissions"]) {
		if p == "offscreen" {
			t.Error("firefox manifest asks for offscreen")
		}
	}
}

// The ID the key yields is the one the native host allows by default.
func TestChromeIDMatchesHost(t *testing.T) {
	raw, err := os.ReadFile("../../extension/manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	json.Unmarshal(raw, &m)
	id, err := browserzip.IDFromKey(str(m["key"]))
	if err != nil || id != browserzip.ChromeID {
		t.Fatalf("%s %v", id, err)
	}
	src, err := os.ReadFile("../../internal/nativehost/install.go")
	if err != nil {
		t.Fatal(err)
	}
	if got := regexp.MustCompile(`devChromeID = "([a-p]{32})"`).FindSubmatch(src); got == nil || string(got[1]) != browserzip.ChromeID {
		t.Fatalf("cmd/solcrypt-native devChromeID %q, want %s", got, browserzip.ChromeID)
	}
}

// The extension's copy of the public-suffix list is the urlmatch package's, so the extension's
// frame policy and the vault's matching agree.
func TestSuffixesMatchURLMatch(t *testing.T) {
	txt, err := os.ReadFile("../../urlmatch/suffixes.txt")
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, l := range strings.Split(string(txt), "\n") {
		if !strings.HasPrefix(strings.TrimSpace(l), "#") {
			want = append(want, strings.Fields(l)...)
		}
	}
	js, err := os.ReadFile("../../extension/lib/suffixes.js")
	if err != nil {
		t.Fatal(err)
	}
	block := regexp.MustCompile("(?s)suffixes = `(.*?)`;").FindSubmatch(js)
	if block == nil {
		t.Fatal("no suffixes in lib/suffixes.js")
	}
	if got := strings.Fields(string(block[1])); strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("extension/lib/suffixes.js has %d rules, urlmatch/suffixes.txt %d, or they differ: run cmd/suffixes", len(got), len(want))
	}
}

// The extension's equivalent-domain groups are urlmatch/equivalent.txt's, line for line.
func TestEquivalentMatchesURLMatch(t *testing.T) {
	txt, err := os.ReadFile("../../urlmatch/equivalent.txt")
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, l := range strings.Split(string(txt), "\n") {
		if !strings.HasPrefix(strings.TrimSpace(l), "#") && strings.TrimSpace(l) != "" {
			want = append(want, strings.Join(strings.Fields(l), " "))
		}
	}
	js, err := os.ReadFile("../../extension/lib/urlmatch.js")
	if err != nil {
		t.Fatal(err)
	}
	block := regexp.MustCompile(`(?s)const EQUIVALENT = \[(.*?)\n  \];`).FindSubmatch(js)
	if block == nil {
		t.Fatal("no EQUIVALENT list in urlmatch.js")
	}
	var got []string
	for _, g := range regexp.MustCompile(`\[([^\]]*)\]`).FindAllSubmatch(block[1], -1) {
		var ds []string
		for _, m := range regexp.MustCompile(`'([^']+)'`).FindAllSubmatch(g[1], -1) {
			ds = append(ds, string(m[1]))
		}
		got = append(got, strings.Join(ds, " "))
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("extension/lib/urlmatch.js EQUIVALENT differs from urlmatch/equivalent.txt:\n%v\n%v", got, want)
	}
}

func TestIDFromKnownKey(t *testing.T) {
	if _, err := browserzip.IDFromKey("not base64!"); err == nil {
		t.Fatal("bad key accepted")
	}
	id, _ := browserzip.IDFromKey("AAAA")
	if len(id) != 32 || strings.Trim(id, "abcdefghijklmnop") != "" {
		t.Fatalf("%q", id)
	}
}

func TestMissingReference(t *testing.T) {
	m := map[string]any{"background": map[string]any{"service_worker": "nope.js"}}
	if err := checkReferences(m, []string{"background.js"}); err == nil {
		t.Fatal("missing file not reported")
	}
}
