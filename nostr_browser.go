package solcrypt

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/apv022/sol/sdk/go/sol"
	"github.com/apv022/solcrypt/vault"
	"github.com/nbd-wtf/go-nostr/nip44"
)

// Requests from the browser extension, version 2. Each one is either answered at once (nothing to ask a person), or
// becomes the one pending ticket with everything the approval window shows, or is refused with a fixed word for the
// extension. What may be answered at once:
//   - the public key, to a website a person said may read it again;
//   - the envelope and the sender's own copy of a private message a person just approved, once each;
//   - the inside of an order message a person just let it read, once;
//   - an order message, if a person said the website may read those.
// Nothing published is ever signed at once. RemoteSession.java has the same rules for the phone.

const browserVersion = 2

const (
	letterTime = 10 * time.Minute
	maxLetters = 32
)

// approvedLetter is a message a person approved for sending: its text, and the ciphertexts made from it that still need an
// envelope.
type approvedLetter struct {
	key, text string
	until     time.Time
	copied    bool
	sealed    map[string]bool
}

// counter is what one website is in the middle of. It holds opened messages, so it is dropped on lock.
type counter struct {
	letters []*approvedLetter
	opened  map[string]openedLetter // envelope inside -> message, once
	titles  map[string]string       // listings signed here, so a later delete can name them
}

type openedLetter struct {
	text  string
	until time.Time
}

func (s *signerState) counter(client string, now time.Time) *counter {
	c := s.counters[client]
	if c == nil {
		if s.counters == nil {
			s.counters = map[string]*counter{}
		}
		if len(s.counters) >= 32 {
			clear(s.counters)
		}
		c = &counter{opened: map[string]openedLetter{}, titles: map[string]string{}}
		s.counters[client] = c
	}
	keep := c.letters[:0]
	for _, l := range c.letters {
		if now.Before(l.until) {
			keep = append(keep, l)
		}
	}
	clear(c.letters[len(keep):])
	c.letters = keep
	for k, o := range c.opened {
		if !now.Before(o.until) {
			delete(c.opened, k)
		}
	}
	return c
}

func refuse(reason string) error { return sol.Errorf("forbidden", reason) }

// answer is a request that needed no person.
type answer struct {
	V      int
	ID     string
	Answer any
}

// consider looks at one request with App.mu held, the vault unlocked and the website not blocked. It returns the
// answer, or nil after filling in p for the approval window.
func (a *App) consider(p *request, id, peer, raw string, keys []identity) (any, []identity, error) {
	s, now := &a.signer, a.now()
	s.prune(now)
	shared := s.rules[[2]string{p.Client, shareScope}].Preferred
	has := func(key string) bool {
		for _, k := range keys {
			if k.Hex == key {
				return true
			}
		}
		return false
	}
	only := func(key string) []identity {
		for _, k := range keys {
			if k.Hex == key {
				return []identity{k}
			}
		}
		return nil
	}
	reply := func(v any, err error) (any, []identity, error) {
		if err != nil {
			return nil, nil, refuse("nostr_unsupported")
		}
		return answer{browserVersion, id, v}, nil, nil
	}
	no := func(reason string) (any, []identity, error) { return nil, nil, refuse(reason) }
	c := s.counter(p.Client, now)
	switch p.Method {
	case "get_public_key":
		if raw != "" || peer != "" {
			return no("nostr_unsupported")
		}
		if has(shared) {
			return reply(shared, nil)
		}
		return nil, keys, nil

	case "sign_event":
		if peer != "" || len(raw) > maxMarket {
			return no("nostr_unsupported")
		}
		var peek struct{ Kind int }
		if json.Unmarshal([]byte(raw), &peek) != nil {
			return no("nostr_unsupported")
		}
		if peek.Kind == 13 {
			return reply(a.envelope(c, raw, now))
		}
		if !marketKind(peek.Kind) {
			n, err := parseNote(raw, now)
			if err != nil {
				return no("nostr_unsupported")
			}
			p.Event = &n
			return nil, keys, nil
		}
		// A listing's own address names its seller, so only the identities it can belong to are offered.
		var fits []identity
		for _, k := range keys {
			n, err := parseMarket(raw, k.Hex, now)
			if err != nil {
				continue
			}
			fits = append(fits, k)
			if p.Event == nil || k.Hex == shared {
				p.Event, p.Review = &n, reviewMarket(n, c.titles)
			}
		}
		if len(fits) == 0 {
			return no("nostr_unsupported")
		}
		if len(fits) > 1 {
			p.Event.Pub = "" // still to be chosen
		}
		p.raw = raw
		return nil, fits, nil

	case "nip44_encrypt":
		// Only for the identity this website was given. Otherwise it could find out whose vault this is by trying.
		if !has(shared) {
			return no("nostr_sign_in")
		}
		for _, l := range c.letters {
			if l.text == raw && l.key == peer && !l.copied {
				l.copied = true // the sender's own copy of the message just approved
				return reply(a.sealLetter(l, peer))
			}
		}
		m, err := readLetter(raw)
		if err != nil || !m.order() || m.val("p") != peer || peer == m.Pub || !hexID.MatchString(peer) {
			return no("nostr_unsupported")
		}
		if m.Pub != shared {
			return no("nostr_no_identity")
		}
		p.Review, p.Raw, p.peer, p.raw = m.review(m.Pub, peer, true), raw, peer, raw
		return nil, only(m.Pub), nil

	case "nip44_decrypt":
		me := shared
		if !has(me) {
			return no("nostr_sign_in")
		}
		if o, ok := c.opened[me+peer+raw]; ok {
			delete(c.opened, me+peer+raw)
			return reply(o.text, nil) // the second layer of a message already approved
		}
		envelope, seal, plain, m, err := a.openLetter(me, peer, raw)
		if err != nil || !m.order() || m.trivial() {
			return no("nostr_not_order")
		}
		p.envelope, p.inside, p.Raw = envelope, me+seal.Pub+seal.Content, plain
		own := false
		for _, l := range c.letters {
			own = own || m.Pub == me && l.key == me && l.text == plain // the website wrote this one itself
		}
		if own || s.rules[[2]string{p.Client, readScope}].Preferred == me {
			return reply(c.hand(p, now), nil)
		}
		p.Review = m.review(me, me, false)
		return nil, only(me), nil
	}
	return no("nostr_unsupported")
}

// complete does what a person just said yes to, for one identity. App.mu is held.
func (a *App) complete(p *request, vk []byte, key string) (any, error) {
	now := a.now()
	c := a.signer.counter(p.Client, now)
	switch {
	case p.Method == "sign_event" && p.raw != "":
		n, err := parseMarket(p.raw, key, now)
		if err != nil {
			return nil, denied
		}
		k, err := readKey(a.st, vk, key)
		if err != nil {
			return nil, denied
		}
		defer k.Zero()
		if n, err = n.sign(k); err != nil {
			return nil, denied
		}
		if n.Kind == 30402 {
			if len(c.titles) >= 200 {
				clear(c.titles)
			}
			c.titles[one(n.Tags, "d")] = one(n.Tags, "title")
		}
		return n, nil
	case p.Method == "nip44_encrypt":
		l := &approvedLetter{key: key, text: p.raw, until: now.Add(letterTime), sealed: map[string]bool{}}
		out, err := a.sealLetter(l, p.peer)
		if err != nil {
			return nil, denied
		}
		if len(c.letters) >= maxLetters {
			c.letters = c.letters[1:]
		}
		c.letters = append(c.letters, l)
		return out, nil
	case p.Method == "nip44_decrypt":
		return c.hand(p, now), nil
	}
	return nil, denied
}

// hand gives out a signed envelope and remembers what is in it for the website's next question.
func (c *counter) hand(p *request, now time.Time) string {
	if len(c.opened) >= maxLetters {
		clear(c.opened)
	}
	c.opened[p.inside] = openedLetter{p.Raw, now.Add(letterTime)}
	return p.envelope
}

// conversation is the NIP-44 key between one of the vault's identities and somebody else. App.mu is held.
func (a *App) conversation(key, peer string) (out [32]byte, err error) {
	if a.vk == nil || a.st == nil || !hexID.MatchString(peer) {
		return out, denied
	}
	k, err := readKey(a.st, a.vk, key)
	if err != nil {
		return out, denied
	}
	defer k.Zero()
	raw := k.Serialize()
	defer clear(raw)
	if out, err = nip44.GenerateConversationKey(peer, hex.EncodeToString(raw)); err != nil {
		return out, denied
	}
	return out, nil
}

func (a *App) sealLetter(l *approvedLetter, peer string) (string, error) {
	key, err := a.conversation(l.key, peer)
	if err != nil {
		return "", err
	}
	defer clear(key[:])
	out, err := nip44.Encrypt(l.text, key)
	if err != nil {
		return "", denied
	}
	l.sealed[out] = true
	return out, nil
}

func (a *App) decrypt(key, peer, payload string) (string, error) {
	if len(payload) < 132 || len(payload) > 87472 {
		return "", denied
	}
	k, err := a.conversation(key, peer)
	if err != nil {
		return "", err
	}
	defer clear(k[:])
	out, err := nip44.Decrypt(payload, k)
	if err != nil {
		return "", denied
	}
	return out, nil
}

// openLetter opens a gift wrap all the way, here, so that a person can see the message before the website does. Whoever
// signed the envelope has to have written the message.
func (a *App) openLetter(me, peer, payload string) (envelope string, seal note, plain string, m orderLetter, err error) {
	if envelope, err = a.decrypt(me, peer, payload); err != nil {
		return
	}
	if seal, err = readEnvelope(envelope); err != nil {
		return
	}
	if !verify(seal) {
		err = denied
		return
	}
	if plain, err = a.decrypt(me, seal.Pub, seal.Content); err != nil {
		return
	}
	if m, err = readLetter(plain); err == nil && m.Pub != seal.Pub {
		err = denied
	}
	return
}

// readEnvelope reads a signed kind 13.
func readEnvelope(raw string) (n note, err error) {
	defer checked(&err)
	e := object(strictJSON(raw))
	str := func(name string) string {
		s, ok := e[name].(string)
		require(ok)
		return s
	}
	n = note{Kind: int(whole(e["kind"])), Created: whole(e["created_at"]), Pub: str("pubkey"), ID: str("id"), Sig: str("sig"), Content: str("content"), Tags: [][]string{}}
	require(n.Kind == 13 && len(e) == 7 && len(list(e["tags"])) == 0)
	return n, nil
}

// envelope signs a kind 13 only around a ciphertext made here a moment ago, and each one once.
func (a *App) envelope(c *counter, raw string, now time.Time) (out note, err error) {
	defer checked(&err)
	e := object(strictJSON(raw))
	content, ok := e["content"].(string)
	created := whole(e["created_at"])
	// NIP-59 dates envelopes up to two days back on purpose.
	require(ok && created >= now.Unix()-2*86400-600 && created <= now.Unix()+60 && len(list(e["tags"])) == 0)
	for _, l := range c.letters {
		if !l.sealed[content] {
			continue
		}
		require(len(e) == 4 || len(e) == 5 && e["pubkey"] == l.key)
		k, err := readKey(a.st, a.vk, l.key)
		if err != nil {
			return note{}, denied
		}
		defer k.Zero()
		delete(l.sealed, content)
		return note{Kind: 13, Created: created, Tags: [][]string{}, Content: content}.sign(k)
	}
	return note{}, denied
}

// browserRequest is version 2 of solcrypt.nostr_request. The caller has checked who is asking and the shape of the origin
// and id.
func (a *App) browserRequest(ctx context.Context, client, method, id, peer, raw string) (any, error) {
	if err := a.fresh(ctx); err != nil {
		return nil, denied
	}
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	s := &a.signer
	switch {
	case ctx.Err() != nil:
		return nil, denied
	case a.vk == nil || a.st == nil:
		return nil, refuse("locked")
	case s.blocking[client] || a.st.SignerRecord(blockName(client)) != "":
		return nil, refuse("nostr_blocked")
	case !s.first(client, id, now):
		return nil, denied
	}
	p := &request{ctx: context.Background(), Client: client, Method: method, Token: vault.RandomHex(16), until: now.Add(requestTTL), answer: make(chan any, 1), popup: true}
	out, keys, err := a.consider(p, id, peer, raw, a.review().Keys)
	if err != nil {
		return nil, err
	}
	rule := s.rules[[2]string{client, p.scope()}]
	if rule.Muted {
		return nil, refuse("nostr_muted")
	}
	if out != nil {
		return out, nil
	}
	preferred := s.rules[[2]string{client, shareScope}].Preferred
	if rule.Preferred != "" {
		preferred, p.pinned = rule.Preferred, rule.Preferred
		var pinned []identity
		for _, k := range keys {
			if k.Hex == rule.Preferred {
				pinned = append(pinned, k)
			}
		}
		if keys = pinned; len(keys) == 0 {
			return nil, refuse("nostr_pin")
		}
	}
	if len(keys) == 0 {
		return nil, refuse("nostr_no_identity")
	}
	if s.pending != nil {
		return nil, refuse("nostr_busy")
	}
	p.offered = map[string]bool{}
	for _, k := range keys {
		p.offered[k.Hex] = true
	}
	s.pending = p
	a.clock.AfterFunc(requestTTL, func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		if s.pending == p {
			s.cancelPending()
		}
	})
	return reviewState{V: browserVersion, Pending: p, Keys: keys, Preferred: preferred}, nil
}

// first is false for a request id this website has used in the last ten minutes.
func (s *signerState) first(client, id string, now time.Time) bool {
	if s.seen == nil {
		s.seen = map[string]time.Time{}
	}
	for k, t := range s.seen {
		if now.After(t) {
			delete(s.seen, k)
		}
	}
	replay := client + "\x00" + id
	if len(s.seen) >= 4096 || !s.seen[replay].IsZero() {
		return false
	}
	s.seen[replay] = now.Add(10 * time.Minute)
	return true
}
