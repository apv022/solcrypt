// Package urlmatch decides whether a saved login belongs to a page or an app
// (design/DESIGN.md "URL matching").
//
// Rules: URLs are normalized (lowercase scheme and host, https when no scheme is given). Two web
// (http or https) URLs match when their registrable domains (eTLD+1, from the embedded Public Suffix
// List, suffixes.txt, else the last two labels) are equal; for IP addresses and localhost, host
// and port must be equal. Any other scheme matches only the same scheme, host and port (so
// javascript://bank.com/ is not bank.com). Android apps are androidapp://<package> and match exactly.
// A few groups of registrable domains share one account (equivalent.txt: x.com and twitter.com,
// …); a web URL under one matches a web URL under another, ranked below any same-domain match.
// A login saved with an https URL that matches an http page is Insecure: clients warn before
// filling it.
//
// Invariant: matching is pure string work; nothing is fetched from the network.
package urlmatch

import (
	_ "embed"
	"net"
	"net/url"
	"strings"
	"sync"
)

//go:embed suffixes.txt
var suffixesTxt string

//go:embed equivalent.txt
var equivalentTxt string

// suffixes holds the rules of suffixes.txt: "co.uk", "*.ck" (every name under ck) and "!www.ck"
// (except that one). Read once, when first asked: many commands never match a URL.
var suffixes = sync.OnceValue(func() map[string]bool {
	out := make(map[string]bool, 10000)
	for _, line := range strings.Split(suffixesTxt, "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		for _, s := range strings.Fields(line) {
			out[s] = true
		}
	}
	return out
})

// group maps a registrable domain of equivalent.txt to its group's number (its line).
var group = map[string]int{}

func init() {
	for n, line := range strings.Split(equivalentTxt, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		for _, d := range strings.Fields(line) {
			group[strings.ToLower(d)] = n + 1
		}
	}
}

// Match scores, best first. Callers compare scores (higher is better) or test for NoMatch.
const (
	NoMatch    = 0 // not the same site
	Equivalent = 1 // registrable domains in one group of equivalent.txt (x.com and twitter.com)
	SameDomain = 2 // the same registrable domain (gist.github.com and github.com)
	SameHost   = 3 // the same host, www. ignored, or the same app
)

// EquivalentDomains reports whether two registrable domains are different domains of one group in
// equivalent.txt (the same account works on both).
func EquivalentDomains(a, b string) bool {
	ga, gb := group[strings.ToLower(a)], group[strings.ToLower(b)]
	return ga != 0 && ga == gb && !strings.EqualFold(a, b)
}

// URL is a normalized URL.
type URL struct {
	Scheme  string // lowercase; "androidapp" for apps
	Host    string // lowercase, no trailing dot, no brackets for IPv6
	Port    string // as given, or the scheme's default ("443" for https, "80" for http)
	Android string // the package of an androidapp:// URL
}

// Parse normalizes a URL as typed or saved. ok is false for something that has no host.
func Parse(raw string) (URL, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return URL{}, false
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return URL{}, false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "androidapp" {
		pkg := strings.ToLower(u.Host + strings.TrimSuffix(u.Path, "/"))
		if pkg == "" || strings.ContainsAny(pkg, "/?#") {
			return URL{}, false
		}
		return URL{Scheme: scheme, Android: pkg}, true
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return URL{}, false
	}
	port := u.Port()
	if port == "" {
		switch scheme {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	return URL{Scheme: scheme, Host: host, Port: port}, true
}

// String is the normalized form.
func (u URL) String() string {
	if u.Android != "" {
		return "androidapp://" + u.Android
	}
	h := u.Host
	if strings.Contains(h, ":") {
		h = "[" + h + "]"
	}
	if (u.Scheme == "https" && u.Port == "443") || (u.Scheme == "http" && u.Port == "80") || u.Port == "" {
		return u.Scheme + "://" + h
	}
	return u.Scheme + "://" + h + ":" + u.Port
}

// literal reports hosts that are compared with their port, not by registrable domain.
func literal(host string) bool {
	return net.ParseIP(host) != nil || host == "localhost" || strings.HasSuffix(host, ".localhost") || !strings.Contains(host, ".")
}

// Registrable returns the registrable domain of a host (eTLD+1), or the host itself for IP
// addresses, localhost and single-label names.
func Registrable(host string) string {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if literal(host) {
		return host
	}
	rules := suffixes()
	// tail is host without its first labels, before the label in front of it with the rest. The
	// longest known suffix wins (s3.amazonaws.com over amazonaws.com).
	for before, tail := host, host; ; {
		_, parent, more := strings.Cut(tail, ".")
		switch {
		case !more: // one label left: always a suffix
			return before
		case rules["!"+tail]:
			return tail
		case rules[tail] || rules["*."+parent]:
			return before // host itself when it is a suffix
		}
		before, tail = tail, parent
	}
}

// Host returns the lowercased host of a URL ("" if none), the package for androidapp:// URLs.
func Host(raw string) string {
	u, ok := Parse(raw)
	if !ok {
		return ""
	}
	if u.Android != "" {
		return u.Android
	}
	return u.Host
}

// Match scores how well saved matches page: NoMatch, Equivalent, SameDomain or SameHost.
func Match(saved, page string) int {
	a, ok1 := Parse(saved)
	b, ok2 := Parse(page)
	if !ok1 || !ok2 {
		return 0
	}
	if a.Android != "" || b.Android != "" {
		if a.Android != "" && a.Android == b.Android {
			return SameHost
		}
		return NoMatch
	}
	// Registrable-domain matching is for web pages only. A javascript://bank.com/ or
	// ftp://bank.com URL has bank.com as its host but is not the bank's page: anything not
	// http(s) on either side matches only the same scheme, host and port.
	if !web(a.Scheme) || !web(b.Scheme) {
		if a.Scheme == b.Scheme && a.Host == b.Host && a.Port == b.Port {
			return SameHost
		}
		return NoMatch
	}
	if literal(a.Host) || literal(b.Host) {
		if a.Host == b.Host && a.Port == b.Port {
			return SameHost
		}
		return NoMatch
	}
	if a.Host == b.Host || strings.TrimPrefix(a.Host, "www.") == strings.TrimPrefix(b.Host, "www.") {
		return SameHost
	}
	ra, rb := Registrable(a.Host), Registrable(b.Host)
	if ra == rb {
		return SameDomain
	}
	if EquivalentDomains(ra, rb) {
		return Equivalent
	}
	return NoMatch
}

// web reports the schemes of web pages, which match by registrable domain.
func web(scheme string) bool { return scheme == "http" || scheme == "https" }

// Insecure reports whether page is a plain http page that urls match only through https URLs:
// a login saved for a secure site, offered on an insecure page of the same site, where anyone on
// the network can read what is typed. A login that also has a matching http URL was saved for
// the insecure page on purpose, so it is not reported; but not when an https URL matches the page
// better (http://twitter.com says nothing about x.com, nor http://old.bank.com about bank.com).
func Insecure(urls []string, page string) bool {
	p, ok := Parse(page)
	if !ok || p.Scheme != "http" {
		return false
	}
	secure, plain := NoMatch, NoMatch
	for _, raw := range urls {
		if u, _ := Parse(raw); u.Scheme == "https" {
			secure = max(secure, Match(raw, page))
		} else {
			plain = max(plain, Match(raw, page))
		}
	}
	return secure > plain
}

// Best is the best Match of any of urls against page.
func Best(urls []string, page string) int {
	best := 0
	for _, u := range urls {
		if s := Match(u, page); s > best {
			best = s
		}
	}
	return best
}
