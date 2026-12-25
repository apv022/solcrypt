package solcrypt

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// The words and the refusals here are also what android/test/app/solcrypt/test/RemoteTest.java checks, so that the
// phone and the computer can't drift apart.
func TestMarketSharedVectors(t *testing.T) {
	var v struct {
		Now   int64
		Me    string
		Cases []struct {
			Name, Type, Raw, Peer, Title string
			Sending, Order, Trivial      bool
			Titles                       map[string]string
			Lines                        []string
		}
	}
	b, err := os.ReadFile("testdata/market.json")
	if err != nil || json.Unmarshal(b, &v) != nil || len(v.Cases) < 100 {
		t.Fatal("vectors", err)
	}
	for _, c := range v.Cases {
		r := &review{}
		switch c.Type {
		case "event":
			n, err := parseMarket(c.Raw, v.Me, time.Unix(v.Now, 0))
			if err == nil {
				r = reviewMarket(n, c.Titles)
				if n.Pub != v.Me {
					t.Fatal("author")
				}
			} else if err != denied {
				t.Fatal("a reason leaked", err)
			}
		case "letter":
			m, err := readLetter(c.Raw)
			if err == nil {
				r = m.review(v.Me, c.Peer, c.Sending)
				if m.order() != c.Order || m.trivial() != c.Trivial {
					t.Errorf("%s: order %v, trivial %v", c.Name, m.order(), m.trivial())
				}
			}
		default:
			t.Fatal(c.Type)
		}
		if r.Title != c.Title || strings.Join(r.Lines, "\n") != strings.Join(c.Lines, "\n") {
			t.Errorf("%s:\n%s\n%s\nwant\n%s\n%s", c.Name, r.Title, strings.Join(r.Lines, "\n"), c.Title, strings.Join(c.Lines, "\n"))
		}
	}
}
