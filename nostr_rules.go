package solcrypt

import (
	"strconv"
	"time"
)

// Rules are local to one unlocked session. An explicit identity pin narrows
// the choices on subsequent requests. A separate receipt permits limited public key reads only.
type signerRule struct {
	receipt                  string
	remaining                int
	Client, Scope, Preferred string
	Muted                    bool
	Until                    time.Time
}

func (p *request) scope() string {
	if p.Event != nil && p.Method == "sign_event" {
		return "sign_event kind " + strconv.Itoa(p.Event.Kind)
	}
	return p.Method
}

func (s *signerState) prune(now time.Time) {
	for k, r := range s.rules {
		if !now.Before(r.Until) {
			delete(s.rules, k)
		}
	}
}

// Caller holds App.mu. Scope and client always come from a validated ticket.
func (s *signerState) remember(p *request, key string, now time.Time) {
	if !p.popup || !now.Before(p.until) {
		return
	}
	s.prune(now)
	if s.rules == nil {
		s.rules = make(map[[2]string]signerRule)
	}
	k := [2]string{p.Client, p.scope()}
	if _, exists := s.rules[k]; !exists && len(s.rules) >= 128 {
		for old := range s.rules {
			delete(s.rules, old)
			break
		}
	}
	s.rules[k] = signerRule{Client: p.Client, Scope: p.scope(), Preferred: key, Muted: key == "", Until: now.Add(10 * time.Minute)}
}

// What a person can let a website do again without asking. Nothing here signs anything: a signature always has its own
// question. Both live in memory only, name one website and one identity, and end with the vault's lock, with a block,
// with "Reset to ask" in Settings, or when their time is up.
const (
	// shareScope lets the website read the public key it was already given.
	shareScope = "share public key"
	// readScope lets it read messages that are part of an order, and no others.
	readScope = "read order messages"

	shareTime = 8 * time.Hour
	readTime  = time.Hour
)

// grant remembers one of the two. Caller holds App.mu.
func (s *signerState) grant(p *request, what, key string, now time.Time) {
	scope, until := shareScope, now.Add(shareTime)
	if what == "read" {
		scope, until = readScope, now.Add(readTime)
	}
	s.prune(now)
	k := [2]string{p.Client, scope}
	if _, exists := s.rules[k]; !exists && len(s.rules) >= 128 {
		return
	}
	if s.rules == nil {
		s.rules = make(map[[2]string]signerRule)
	}
	s.rules[k] = signerRule{Client: p.Client, Scope: scope, Preferred: key, Until: until}
}
