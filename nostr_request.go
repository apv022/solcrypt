package solcrypt

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/apv022/sol/sdk/go/sol"
	"github.com/apv022/solcrypt/vault"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

type note struct {
	Pub     string     `json:"pubkey,omitempty"`
	Created int64      `json:"created_at"`
	Kind    int        `json:"kind"`
	Tags    [][]string `json:"tags"`
	Content string     `json:"content"`
	ID      string     `json:"id,omitempty"`
	Sig     string     `json:"sig,omitempty"`
}

func visible(s string) bool {
	for _, r := range s {
		if r == utf8.RuneError || r == '\u2028' || r == '\u2029' || unicode.Is(unicode.Cf, r) || unicode.IsControl(r) && r != '\n' {
			return false
		}
	}
	return true
}

// Reject duplicates, null, case aliases, extra fields and trailing JSON before decoding.
func fields(raw string, allowed ...string) bool {
	if !utf8.ValidString(raw) || len(raw) > 16384 {
		return false
	}
	d := json.NewDecoder(strings.NewReader(raw))
	t, e := d.Token()
	if e != nil || t != json.Delim('{') {
		return false
	}
	left := map[string]bool{}
	for _, k := range allowed {
		left[k] = true
	}
	for d.More() {
		k, e := d.Token()
		if e != nil {
			return false
		}
		key, ok := k.(string)
		if !ok || !left[key] {
			return false
		}
		delete(left, key)
		var value json.RawMessage
		if d.Decode(&value) != nil || string(value) == "null" {
			return false
		}
	}
	t, e = d.Token()
	if e != nil || t != json.Delim('}') {
		return false
	}
	_, e = d.Token()
	return e == io.EOF
}

func parseNote(raw string, now time.Time) (note, error) {
	var n note
	if !fields(raw, "kind", "created_at", "tags", "content", "pubkey") || json.Unmarshal([]byte(raw), &n) != nil ||
		n.Kind != 3 && n.Kind != 6 && n.Kind != 10002 && n.Kind != 1 && n.Kind != 0 && n.Kind != 7 && n.Kind != 1111 && n.Kind != 30023 || n.Created < now.Unix()-300 || n.Created > now.Unix()+30 || n.Tags == nil || len(n.Tags) > 32 && (n.Kind != 3 || len(n.Tags) > 128) ||
		n.Kind != 3 && n.Kind != 10002 && n.Content == "" || len(n.Content) > 4096 || !visible(n.Content) || n.Pub != "" && keyName(n.Pub) == "" {
		return note{}, denied
	}
	if n.Kind == 3 || n.Kind == 10002 || n.Kind == 1 || n.Kind == 7 {
		// Require explicit content and reject JSON nulls even in optional empty slots.
		var exact struct {
			Content *string
			Tags    [][]*string
		}
		if json.Unmarshal([]byte(raw), &exact) != nil || exact.Content == nil || (n.Kind == 3 || n.Kind == 10002) && !publicListOK(n) {
			return note{}, denied
		}
		for _, t := range exact.Tags {
			for _, v := range t {
				if v == nil {
					return note{}, denied
				}
			}
		}
	}
	for _, tag := range n.Tags {
		if len(tag) == 0 || len(tag) > 8 || tag[0] == "" {
			return note{}, denied
		}
		for i, s := range tag {
			// NIP-10 positional relay hint. Keep the placeholder in the hash.
			if i == 2 && s == "" && (n.Kind == 1 || n.Kind == 7) && keyName(tag[1]) != "" &&
				(tag[0] == "p" && len(tag) == 3 || tag[0] == "e" && (len(tag) == 3 ||
					(len(tag) == 4 || len(tag) == 5 && keyName(tag[4]) != "") &&
						(tag[3] == "root" || tag[3] == "reply" || tag[3] == "mention"))) {
				continue
			}
			if n.Kind != 3 && s == "" || len(s) > 512 || !visible(s) {
				return note{}, denied
			}
		}
	}
	if n.Kind == 6 && !repostOK(n) {
		return note{}, denied
	}
	if n.Kind == 7 || n.Kind == 1111 || n.Kind == 30023 {
		refs := map[string]int{}
		for _, t := range n.Tags {
			switch t[0] {
			case "e", "p", "E", "P":
				if len(t) < 2 || keyName(t[1]) == "" {
					return note{}, denied
				}
			case "k", "K":
				if len(t) != 2 || !regexp.MustCompile(`^[0-9]{1,5}$`).MatchString(t[1]) {
					return note{}, denied
				}
			case "d":
				if len(t) != 2 || len(t[1]) > 128 {
					return note{}, denied
				}
			}
			refs[t[0]]++
		}
		if n.Kind == 7 && (refs["e"] != 1 || refs["p"] != 1 || len(n.Content) > 64) ||
			n.Kind == 1111 && (refs["e"] != 1 || refs["E"] != 1 || refs["K"] != 1 || refs["k"] != 1) ||
			n.Kind == 30023 && refs["d"] != 1 {
			return note{}, denied
		}
	}
	if n.Kind == 0 {
		var explicit struct {
			Kind *int `json:"kind"`
		}
		if json.Unmarshal([]byte(raw), &explicit) != nil || explicit.Kind == nil || !profileOK(n) {
			return note{}, denied
		}
	}
	return n, nil
}

func (n note) digest() [32]byte {
	var b bytes.Buffer
	b.WriteString("[0,")
	quoted(&b, n.Pub)
	fmt.Fprintf(&b, ",%d,%d,[", n.Created, n.Kind)
	for i, t := range n.Tags {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteByte('[')
		for j, s := range t {
			if j > 0 {
				b.WriteByte(',')
			}
			quoted(&b, s)
		}
		b.WriteByte(']')
	}
	b.WriteString("],")
	quoted(&b, n.Content)
	b.WriteByte(']')
	return sha256.Sum256(b.Bytes())
}

func (n note) sign(k *btcec.PrivateKey) (note, error) {
	n.Pub = public(k).Hex
	h := n.digest()
	var aux [32]byte
	rand.Read(aux[:])
	sig, err := schnorr.Sign(k, h[:], schnorr.CustomNonce(aux))
	if err != nil {
		return note{}, denied
	}
	n.ID = hex.EncodeToString(h[:])
	n.Sig = hex.EncodeToString(sig.Serialize())
	return n, nil
}

type request struct {
	Token, Client, Method string
	Event                 *note
	Review                *review `json:",omitempty"` // in plain words, for what a shop asks
	Raw                   string  `json:",omitempty"` // a private message, whole

	raw, peer        string          // what to check and do again on approval
	envelope, inside string          // an opened gift wrap
	offered          map[string]bool // the identities on the screen (version 2)

	until    time.Time
	answer   chan any
	resolved bool
	popup    bool
	pinned   string
	ctx      context.Context
}

// All transitions are serialized by App.mu. No durable grant is created by approval.
type signerState struct {
	rules    map[[2]string]signerRule
	blocking map[string]bool // Local refusal starts before the encrypted feed write.
	counters map[string]*counter
	remote   *bunker
	pending  *request
	seen     map[string]time.Time
	recent   map[string]bool
}

func (s *signerState) cancelPending() {
	if s.pending != nil {
		close(s.pending.answer)
		s.pending = nil
	}
}
func (s *signerState) cancelAll() {
	s.cancelPending()
	s.recent = nil
	s.rules = nil
	s.counters = nil
	s.blocking = nil
	if s.remote != nil {
		s.remote.cancel()
		s.remote = nil
	}
}
func (s *signerState) cancelClient(client string) {
	delete(s.counters, client)
	for k := range s.rules {
		if k[0] == client {
			delete(s.rules, k)
		}
	}
	if s.remote != nil && s.remote.client == client {
		s.remote.cancel()
		s.remote = nil
	}
	if s.pending != nil && s.pending.Client == client {
		s.cancelPending()
	}
}

func validClient(client string) bool {
	if strings.HasPrefix(client, "remote:") {
		return keyName(client[7:]) != ""
	}
	u, e := url.Parse(client)
	return e == nil && len(client) < 300 && u.Scheme == "https" && u.Hostname() != "" && client == "https://"+u.Host && u.User == nil && visible(client)
}

const loginRetry = "public key login retries"

var retryToken = regexp.MustCompile(`^[0-9a-f]{32}$`)

func (a *App) nostrRequest(ctx context.Context, c sol.Call) (any, error) {
	var in struct {
		Origin, Method, ID, Event, Retry, Peer string
		Popup                                  bool
		V                                      int
	}
	if !a.localHuman(c) || len(c.Args) > 262144 || c.Decode(&in) != nil || !strings.HasPrefix(in.Origin, "https://") || !validClient(in.Origin) || len(in.ID) != 32 {
		return nil, denied
	}
	if _, e := hex.DecodeString(in.ID); e != nil || strings.ToLower(in.ID) != in.ID {
		return nil, denied
	}
	if in.V >= browserVersion && in.Popup && in.Retry == "" {
		return a.browserRequest(ctx, in.Origin, in.Method, in.ID, in.Peer, in.Event)
	}
	if len(c.Args) > 32768 || in.Method != "sign_event" && in.Method != "get_public_key" {
		return nil, denied
	}
	if in.Retry != "" && (!in.Popup || in.Method != "get_public_key" || !retryToken.MatchString(in.Retry)) {
		return nil, denied
	}
	return a.enqueue(ctx, in.Origin, in.Method, in.ID, in.Event, in.Popup, in.Retry)
}

func (a *App) queue(ctx context.Context, client, method, id, raw string) (any, error) {
	return a.enqueue(ctx, client, method, id, raw, false, "")
}

func (a *App) enqueue(ctx context.Context, client, method, id, raw string, popup bool, retry string) (any, error) {
	if err := a.fresh(ctx); err != nil {
		return nil, denied
	}
	now := a.now()
	p := &request{ctx: ctx, Client: client, Method: method, Token: vault.RandomHex(16), until: now.Add(requestTTL), answer: make(chan any, 1)}
	switch method {
	case "sign_event":
		n, e := parseNote(raw, now)
		if e != nil || !popup && n.Kind != 0 && n.Kind != 1 {
			return nil, denied
		}
		p.Event = &n
	case "connect", "get_public_key":
		if raw != "" {
			return nil, denied
		}
	default:
		return nil, denied
	}
	a.mu.Lock()
	s := &a.signer
	if s.seen == nil {
		s.seen = make(map[string]time.Time)
	}
	for k, t := range s.seen {
		if now.After(t) {
			delete(s.seen, k)
		}
	}
	replay := client + "\x00" + id
	if popup {
		// Only the local browser gets a diagnostic. The bridge always answers
		// the page with the same generic rejection.
		reason := ""
		switch {
		case a.vk == nil || a.st == nil:
			reason = "locked"
		case s.blocking[client] || a.st.SignerRecord(blockName(client)) != "":
			reason = "nostr_blocked"
		case s.pending != nil:
			reason = "nostr_busy"
		}
		if reason != "" {
			a.mu.Unlock()
			return nil, sol.Errorf("forbidden", reason)
		}
	}
	if ctx.Err() != nil || a.vk == nil || s.pending != nil || s.blocking[client] || a.st.SignerRecord(blockName(client)) != "" || len(s.seen) >= 4096 || !s.seen[replay].IsZero() {
		a.mu.Unlock()
		return nil, denied
	}
	s.seen[replay] = now.Add(10 * time.Minute)
	if popup {
		// Only return the validated event and public identities to the trusted
		// extension. The original HTTP call ends now. Lock and revoke still
		// cancel the same pending slot, including during reauthentication.
		defer a.mu.Unlock()
		keys := a.review().Keys
		rule := s.rules[[2]string{client, p.scope()}]
		if rule.Muted {
			return nil, sol.Errorf("forbidden", "nostr_muted")
		}
		if rule.Preferred != "" {
			p.pinned = rule.Preferred
			found := false
			for _, key := range keys {
				if key.Hex == p.pinned {
					keys = []identity{key}
					found = true
					break
				}
			}
			if !found || p.Event != nil && p.Event.Pub != "" && p.Event.Pub != p.pinned {
				return nil, sol.Errorf("forbidden", "nostr_pin")
			}
		}
		if len(keys) == 0 {
			return nil, sol.Errorf("forbidden", "nostr_no_identity")
		}
		if retry != "" {
			// A retry can only repeat the public disclosure. No private key read,
			// signature, new grant, or extension of the deadline.
			k := [2]string{client, loginRetry}
			grant, ok := s.rules[k]
			if !ok || grant.receipt != retry || grant.remaining < 1 || !a.now().Before(grant.Until) {
				return nil, denied
			}
			for _, key := range keys {
				if key.Hex == grant.Preferred {
					grant.remaining--
					if grant.remaining == 0 {
						delete(s.rules, k)
					} else {
						s.rules[k] = grant
					}
					return map[string]string{"public": key.Hex, "id": id}, nil
				}
			}
			return nil, denied
		}
		p.popup = true
		p.ctx = context.Background()
		s.pending = p
		a.clock.AfterFunc(requestTTL, func() {
			a.mu.Lock()
			defer a.mu.Unlock()
			if s.pending == p {
				s.cancelPending()
			}
		})
		return reviewState{Pending: p, Keys: keys, Preferred: rule.Preferred}, nil
	}
	expired := make(chan struct{})
	stop := a.clock.AfterFunc(requestTTL, func() { close(expired) })
	defer stop()
	s.pending = p
	epoch := a.lockEpoch
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		if s.pending == p {
			s.cancelPending()
		}
	}()
	select {
	case <-ctx.Done():
		return nil, denied
	case <-expired:
		return nil, denied
	case out := <-p.answer:
		a.mu.Lock()
		defer a.mu.Unlock()
		if s.pending != p || out == nil || ctx.Err() != nil || epoch != a.lockEpoch || a.st == nil || a.st.SignerRecord(blockName(client)) != "" || !a.now().Before(p.until) {
			return nil, denied
		}
		return out, nil
	}
}

func (a *App) approve(ctx context.Context, st *vault.State, vk []byte, in ownerInput) (any, error) {
	if err := a.fresh(ctx); err != nil {
		return nil, denied
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	p := a.signer.pending
	if a.st != st || p == nil || p.popup != in.popup || p.resolved || p.ctx.Err() != nil || in.Token != p.Token || !a.now().Before(p.until) || st.SignerRecord(blockName(p.Client)) != "" || ctx.Err() != nil {
		return nil, denied
	}
	if p.pinned != "" && p.pinned != in.Key {
		return nil, denied
	}
	if p.offered != nil && !p.offered[in.Key] {
		return nil, denied
	}
	if in.Proof != "" {
		if !p.popup || a.vk == nil {
			return nil, denied
		}
		vk = a.vk // held only under the vault mutex
	}
	k, err := readKey(st, vk, in.Key)
	if err != nil {
		return nil, denied
	}
	defer k.Zero()
	var out any = in.Key
	switch {
	case p.offered != nil && (p.raw != "" || p.envelope != ""):
		if out, err = a.complete(p, vk, in.Key); err != nil {
			return nil, denied
		}
	case p.Event != nil:
		if p.Event.Pub != "" && p.Event.Pub != in.Key {
			return nil, denied
		}
		out, err = p.Event.sign(k)
		if err != nil {
			return nil, denied
		}
	}
	if a.signer.recent == nil {
		a.signer.recent = map[string]bool{}
	}
	if len(a.signer.recent) < 128 {
		a.signer.recent[p.Client] = true
	}
	p.resolved = true
	if p.popup {
		if in.Remember {
			a.signer.remember(p, in.Key, a.now())
		}
		if in.Grant != "" {
			a.signer.grant(p, in.Grant, in.Key, a.now())
		}
		if p.Method == "get_public_key" {
			key := [2]string{p.Client, loginRetry}
			delete(a.signer.rules, key)
			if in.Retry != "" && len(a.signer.rules) < 128 {
				if a.signer.rules == nil {
					a.signer.rules = make(map[[2]string]signerRule)
				}
				a.signer.rules[key] = signerRule{Client: p.Client, Scope: loginRetry, Preferred: in.Key, Until: a.now().Add(time.Minute), receipt: in.Retry, remaining: 6}
			}
		}
		a.signer.cancelPending()
		return out, nil
	}
	p.answer <- out
	return true, nil
}

func verify(n note) bool {
	h := n.digest()
	if n.ID != hex.EncodeToString(h[:]) || keyName(n.Pub) == "" || len(n.Sig) != 128 {
		return false
	}
	b, _ := hex.DecodeString(n.Pub)
	pk, err := schnorr.ParsePubKey(b)
	if err != nil {
		return false
	}
	b, err = hex.DecodeString(n.Sig)
	if err != nil {
		return false
	}
	sig, err := schnorr.ParseSignature(b)
	return err == nil && sig.Verify(h[:], pk)
}

var profileURL = regexp.MustCompile(`^https://[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?([.][a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+(/[A-Za-z0-9_./?&=%+~:#@!,-]*)?$`)
var profileLUD16 = regexp.MustCompile(`^[a-z0-9_-]+([.][a-z0-9_-]+)*@([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?[.])+[a-zA-Z]{2,63}$`)
var profileNIP05 = regexp.MustCompile(`^[a-z0-9._-]+@[a-zA-Z0-9-]+([.][a-zA-Z0-9-]+)+$`)

// A metadata event replaces the complete public profile. Never fetch links,
// grant a standing permission or allow a tag to override a reviewed field.
func profileOK(n note) bool {
	if !fields(n.Content, "name", "display_name", "displayName", "about", "picture", "banner", "website", "nip05", "lud16", "pronouns") {
		return false
	}
	var m map[string]string
	if json.Unmarshal([]byte(n.Content), &m) != nil || len(m) == 0 {
		return false
	}
	// Primal submits both spellings. Do not let clients see different names.
	if alias, present := m["displayName"]; present && alias != m["display_name"] {
		return false
	}
	for k, v := range m {
		if v == "" || !visible(v) || len(v) > 2048 || k != "about" && strings.Contains(v, "\n") {
			return false
		}
		switch k {
		case "picture", "banner", "website":
			u, e := url.Parse(v)
			if e != nil || u.User != nil || len(u.Hostname()) > 253 || !profileURL.MatchString(v) {
				return false
			}
		case "lud16":
			if len(v) > 254 || strings.IndexByte(v, '@') > 64 || !profileLUD16.MatchString(v) {
				return false
			}
		case "nip05":
			if len(v) > 254 || !profileNIP05.MatchString(v) {
				return false
			}
		case "about":
		default:
			if len(v) > 128 {
				return false
			}
		}
	}
	seen := map[string]bool{}
	for _, t := range n.Tags {
		if len(t) < 2 {
			return false
		}
		k := t[0]
		switch k {
		case "client":
			if len(t) > 3 {
				return false
			}
		case "imeta":
			image := ""
			attrs := map[string]bool{}
			for _, part := range t[1:] {
				a, b, ok := strings.Cut(part, " ")
				if !ok || b == "" || attrs[a] {
					return false
				}
				attrs[a] = true
				switch a {
				case "url":
					image = b
				case "m", "x", "dim", "size", "blurhash", "alt":
				default:
					return false
				}
			}
			if image == "" || image != m["picture"] && image != m["banner"] {
				return false
			}
			k += image
		default:
			if len(t) != 2 || m[k] != t[1] {
				return false
			}
		}
		if seen[k] {
			return false
		}
		seen[k] = true
	}
	return true
}
