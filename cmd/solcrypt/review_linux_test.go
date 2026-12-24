package main

import (
	"context"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestFileReview(t *testing.T) {
	for _, yes := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		var path string
		got := fileReview(ctx, "Local review", "<script>", func(file string) error {
			path = file
			info, err := os.Lstat(file)
			if err != nil || !private(info, false) {
				t.Fatal("permissions")
			}
			data, err := os.ReadFile(file)
			if err != nil || strings.Contains(string(data), "<script>") {
				t.Fatal("markup")
			}
			m := regexp.MustCompile(`action="([^"]+)"><input type=hidden name=token value="([^"]+)"`).FindSubmatch(data)
			if m == nil {
				t.Fatal("form")
			}
			token := string(m[2])
			try := func(origin, value, choice string, want int) {
				r, _ := http.NewRequest("POST", string(m[1]), strings.NewReader("token="+value+"&answer="+choice))
				r.Header.Set("Sec-Fetch-Dest", "document")
				r.Header.Set("Sec-Fetch-Mode", "navigate")
				r.Header.Set("Sec-Fetch-User", "?1")
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				r.Header.Set("Origin", origin)
				resp, e := http.DefaultClient.Do(r)
				if e != nil || resp.StatusCode != want {
					t.Fatal("review decision")
				}
				resp.Body.Close()
			}
			try("https://site.example", token, "yes", 403)
			try("null", "wrong", "yes", 403)
			choice := "no"
			if yes {
				choice = "yes"
			}
			if os.Getenv("SOLCRYPT_REVIEW_BROWSER") != "" {
				cmd := exec.CommandContext(ctx, "python3", "-c", `from playwright.sync_api import sync_playwright
import sys,os,pathlib
with sync_playwright() as p:
 b=p.chromium.launch(executable_path=os.environ['SOLCRYPT_REVIEW_BROWSER'])
 page=b.new_page()
 page.goto(pathlib.Path(sys.argv[1]).as_uri())
 page.click('button[value='+sys.argv[2]+']')
 assert 'Decision received' in page.inner_text('body')
 b.close()`, file, choice)
				if cmd.Run() != nil {
					t.Fatal("local browser decision")
				}
			} else {
				try("null", token, choice, 200)
			}
			return nil
		})
		cancel()
		if got != yes {
			t.Fatal("wrong result")
		}
		if _, e := os.Stat(path); !os.IsNotExist(e) {
			t.Fatal("review not removed")
		}
	}
}
