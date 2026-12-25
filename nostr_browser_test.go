package solcrypt

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/apv022/solcrypt/vault"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/nbd-wtf/go-nostr/nip44"
)

const decider = "solcrypt.nostr_decision"

// shop is a website using version 2 of the extension's protocol against one unlocked vault.
type shop struct {
	*env
	t      *testing.T
	a      *App
	me     string
	origin string
}

func newShop(t *testing.T) *shop {
	e := newEnv(t)
	s := &shop{env: e, t: t, a: e.a1, me: createTestIdentity(t, e.a1), origin: site}
	call(t, s.a, "solcrypt.settings", map[string]any{"auto_lock": 0}) // the clock is moved by hours here
	return s
}

func (s *shop) in(method, peer, raw string) map[string]any {
	return map[string]any{"v": 2, "popup": true, "origin": s.origin, "id": vault.RandomHex(16), "method": method, "peer": peer, "event": raw}
}

// refused returns the fixed word the extension gets.
func (s *shop) refused(method, peer, body string) string {
	s.t.Helper()
	return expectErr(s.t, raw(s.a, requester, s.in(method, peer, body), opts{}), 403, "forbidden")
}

func (s *shop) direct(method, peer, body string) any {
	s.t.Helper()
	in := s.in(method, peer, body)
	r := call(s.t, s.a, requester, in).obj(s.t)
	if r["Answer"] == nil || r["ID"] != in["id"] || r["Pending"] != nil {
		s.t.Fatalf("%s was not answered at once: %v", method, r)
	}
	return r["Answer"]
}

type ticket struct {
	V         int
	Preferred string
	Keys      []identity
	Answer    any
	Pending   struct {
		Token, Client, Method, Raw string
		Event                      *note
		Review                     *review
	}
}

func (s *shop) asks(method, peer, body string) ticket {
	s.t.Helper()
	var k ticket
	if json.Unmarshal(call(s.t, s.a, requester, s.in(method, peer, body)).body, &k) != nil || k.V != 2 || k.Pending.Token == "" || k.Answer != nil {
		s.t.Fatalf("%s must ask a person", method)
	}
	return k
}

func (s *shop) decide(k ticket, more ...any) result {
	in := map[string]any{"op": "approve", "token": k.Pending.Token, "key": s.me, "password": pw}
	for i := 0; i < len(more); i += 2 {
		in[more[i].(string)] = more[i+1]
	}
	return raw(s.a, decider, in, opts{})
}

func (s *shop) yes(k ticket, more ...any) string {
	s.t.Helper()
	r := s.decide(k, more...)
	if r.code != 200 {
		s.t.Fatalf("approval refused: %s", r.body)
	}
	var text string
	if json.Unmarshal(r.body, &text) == nil {
		return text
	}
	return string(r.body)
}

func (s *shop) signs(k ticket) note {
	s.t.Helper()
	var n note
	if json.Unmarshal([]byte(s.yes(k)), &n) != nil || !verify(n) || n.Pub != s.me {
		s.t.Fatal("signature")
	}
	return n
}

func (s *shop) no(k ticket) {
	s.t.Helper()
	call(s.t, s.a, decider, map[string]any{"op": "deny", "token": k.Pending.Token})
}

func (s *shop) unsigned(kind int, tags, content string) string {
	b, _ := json.Marshal(content)
	return fmt.Sprintf(`{"kind":%d,"created_at":%d,"tags":%s,"content":%s}`, kind, s.a.now().Unix(), tags, b)
}

func (s *shop) listing(stock int) string {
	return s.unsigned(30402, fmt.Sprintf(`[["d","fm-abc"],["title","Pen"],["price","500","SATS"],["stock","%d"]]`, stock), "A pen")
}

// share lets the website read the public key, which private messages need.
func (s *shop) share() { s.t.Helper(); s.yes(s.asks("get_public_key", "", ""), "grant", "share") }

func (s *shop) relock() {
	s.a.lock()
	call(s.t, s.a, "solcrypt.unlock", map[string]string{"password": pw})
}

func (t ticket) says(tb testing.TB, words ...string) {
	tb.Helper()
	all := ""
	if t.Pending.Review != nil {
		all = t.Pending.Review.Title + "\n" + strings.Join(t.Pending.Review.Lines, "\n")
	}
	for _, w := range words {
		if !strings.Contains(all, w) {
			tb.Fatalf("the question doesn't say %q:\n%s", w, all)
		}
	}
}

func TestShopTakeDown(t *testing.T) {
	s := newShop(t)
	// The same request from an extension that can't show it stays refused.
	old := map[string]any{"popup": true, "origin": site, "id": vault.RandomHex(16), "method": "sign_event", "event": s.listing(0)}
	if raw(s.a, requester, old, opts{}).code == 200 {
		t.Fatal("version 1 took a listing")
	}
	s.yes(s.asks("get_public_key", "", ""), "grant", "share")
	for i, body := range []string{s.listing(3), s.listing(0), s.unsigned(5, `[["a","30402:`+s.me+`:fm-abc"],["k","30402"]]`, "")} {
		if s.direct("get_public_key", "", "") != s.me {
			t.Fatal("key")
		}
		k := s.asks("sign_event", "", body)
		k.says(t, []string{"List for sale: Pen", "Mark as sold: Pen", "Delete a listing"}[i])
		if i == 2 {
			k.says(t, "Pen (fm-abc)")
		}
		n := s.signs(k)
		if n.Kind != k.Pending.Event.Kind || s.decide(k).code == 200 {
			t.Fatal("signed something else, or twice")
		}
	}
	for _, kind := range []int{4, 13, 1059, 9734, 10050, 22242, 23194, 27235, 30078} {
		if s.refused("sign_event", "", s.unsigned(kind, `[["relay","wss://a.example"],["challenge","x"]]`, "x")) != "nostr_unsupported" {
			t.Fatal(kind)
		}
	}
	if s.refused("nip04_decrypt", s.me, "x") != "nostr_unsupported" || s.refused("sign_event", "", "not json") != "nostr_unsupported" {
		t.Fatal("method")
	}
	// A listing that is approved after its time is not signed.
	k := s.asks("sign_event", "", s.listing(2))
	s.clk.advance(requestTTL)
	if s.decide(k).code == 200 {
		t.Fatal("late")
	}
}

func TestSharedKeyPermission(t *testing.T) {
	s := newShop(t)
	ask := func() ticket { t.Helper(); return s.asks("get_public_key", "", "") }
	share := func() { t.Helper(); s.yes(ask(), "grant", "share"); s.direct("get_public_key", "", "") }
	if s.yes(ask()) != s.me {
		t.Fatal("key")
	}
	for _, bad := range [][]any{{"grant", "read"}, {"grant", "all"}, {"grant", "share", "remember", true}, {"grant", "share", "retry", vault.RandomHex(16)}, {"grant", "share", "op", "deny"}} {
		k := ask() // once was once
		if s.decide(k, bad...).code == 200 {
			t.Fatal(bad)
		}
		s.no(k)
	}
	k := s.asks("sign_event", "", s.listing(1))
	if s.decide(k, "grant", "share").code == 200 || raw(s.a, owner, map[string]any{"op": "review", "grant": "share"}, opts{}).code == 200 {
		t.Fatal("a signature can't be remembered")
	}
	s.no(k)

	share()
	if raw(s.a, requester, s.in("get_public_key", "", ""), opts{peer: true}).code == 200 {
		t.Fatal("another device")
	}
	in := s.in("get_public_key", "", "")
	call(t, s.a, requester, in)
	if raw(s.a, requester, in, opts{}).code == 200 {
		t.Fatal("the same request twice")
	}
	s.origin = "https://other.example"
	s.no(ask())
	s.origin = site
	k = s.asks("sign_event", "", s.unsigned(1, `[]`, "hello"))
	if k.Preferred != s.me {
		t.Fatal("the identity the site knows is not preselected")
	}
	s.no(k)

	// Reading the key is not using the vault: a website can't keep it from locking itself.
	call(t, s.a, "solcrypt.settings", map[string]any{"auto_lock": 15})
	s.clk.advance(14 * time.Minute)
	s.direct("get_public_key", "", "")
	s.clk.advance(time.Minute)
	if s.refused("get_public_key", "", "") != "locked" {
		t.Fatal("a website kept the vault open")
	}
	call(t, s.a, "solcrypt.unlock", map[string]string{"password": pw})
	call(t, s.a, "solcrypt.settings", map[string]any{"auto_lock": 0})
	share()

	s.clk.advance(shareTime - time.Second)
	s.direct("get_public_key", "", "")
	s.clk.advance(time.Second)
	s.no(ask())
	share()
	s.relock()
	s.no(ask())
	share()
	call(t, s.a, owner, map[string]string{"op": "forget", "client": site, "key": shareScope, "password": pw})
	k = ask()
	call(t, s.a, decider, map[string]any{"op": "deny", "token": k.Pending.Token, "remember": true})
	if s.refused("get_public_key", "", "") != "nostr_muted" {
		t.Fatal("mute")
	}
	s.relock()
	share()
	s.a.lock()
	if s.refused("get_public_key", "", "") != "locked" {
		t.Fatal("answered while locked")
	}
	call(t, s.a, "solcrypt.unlock", map[string]string{"password": pw})
	share()
	call(t, s.a, owner, map[string]string{"op": "revoke", "client": site, "password": pw})
	if s.refused("get_public_key", "", "") != "nostr_blocked" {
		t.Fatal("answered after a block")
	}
}

// The managed extension proves which thing is to be remembered, so an approval can't be turned into more.
func TestGrantIsPartOfTheProof(t *testing.T) {
	s := newShop(t)
	k := s.asks("get_public_key", "", "")
	s.a.cfg.ManagedApproval = func(message, proof string) bool {
		return proof == message && strings.HasPrefix(message, "solcrypt.approve.v1|"+k.Pending.Token+"|"+s.me+"|")
	}
	once := "solcrypt.approve.v1|" + k.Pending.Token + "|" + s.me + "|once|"
	if s.decide(k, "password", "", "proof", once, "grant", "share").code == 200 {
		t.Fatal("once became always")
	}
	s.yes(k, "password", "", "proof", strings.Replace(once, "once", "share", 1), "grant", "share")
	s.direct("get_public_key", "", "")
}

func TestTwoIdentities(t *testing.T) {
	s := newShop(t)
	other := call(t, s.a, owner, map[string]string{"op": "create", "password": pw}).obj(t)["Hex"].(string)
	k := s.asks("sign_event", "", s.listing(1))
	if len(k.Keys) != 2 || k.Preferred != "" || k.Pending.Event.Pub != "" {
		t.Fatal("a listing could be either's")
	}
	if n := s.signs(k); n.Pub != s.me {
		t.Fatal("wrong author")
	}
	k = s.asks("sign_event", "", s.unsigned(5, `[["a","30402:`+other+`:x"]]`, ""))
	if len(k.Keys) != 1 || k.Keys[0].Hex != other || s.decide(k).code == 200 {
		t.Fatal("a delete belongs to the listing's owner")
	}
	s.no(k)
	if s.refused("nip44_decrypt", s.me, strings.Repeat("A", 132)) != "nostr_sign_in" {
		t.Fatal("whose inbox?")
	}
	s.yes(s.asks("get_public_key", "", ""), "grant", "share")
	k = s.asks("sign_event", "", s.listing(1))
	if k.Preferred != s.me || len(k.Keys) != 2 {
		t.Fatal("preselect the one the site knows")
	}
	s.no(k)
}

// ---- private messages ----

type person struct {
	k   *btcec.PrivateKey
	pub string
}

func somebody() person {
	k, _ := btcec.NewPrivateKey()
	return person{k, public(k).Hex}
}

func (p person) key(peer string) [32]byte {
	k, _ := nip44.GenerateConversationKey(peer, hex.EncodeToString(p.k.Serialize()))
	return k
}

func (p person) seal(to, text string) string { out, _ := nip44.Encrypt(text, p.key(to)); return out }

func letterOf(from string, kind int, at int64, tags [][]string, content string) string {
	n := note{Pub: from, Created: at, Kind: kind, Tags: tags, Content: content}
	h := n.digest()
	n.ID = hex.EncodeToString(h[:])
	b, _ := json.Marshal(n)
	return string(b)
}

// wrap is NIP-59: who signed the outside, the outside, the seal's author, its content, and the seal itself.
func (p person) wrap(to, text string, at int64) (outer, payload string, seal note, raw string) {
	seal, _ = note{Kind: 13, Created: at, Tags: [][]string{}, Content: p.seal(to, text)}.sign(p.k)
	b, _ := json.Marshal(seal)
	once := somebody()
	return once.pub, once.seal(to, string(b)), seal, string(b)
}

func TestSendingAnOrderMessage(t *testing.T) {
	s := newShop(t)
	buyer := somebody()
	now := s.a.now().Unix()
	tags := [][]string{{"p", buyer.pub}, {"order", "ord-0123456789ab"}, {"fm_action", "accept"}, {"pay_to", "me@cake.example"}}
	text := letterOf(s.me, 16, now, tags, "See you soon")
	envelope := func(content string, at int64, tags string) string {
		return fmt.Sprintf(`{"kind":13,"created_at":%d,"tags":%s,"content":%q}`, at, tags, content)
	}
	// A website that wasn't given the key learns nothing about whose vault this is.
	stranger := letterOf(buyer.pub, 16, now, [][]string{{"p", s.me}, {"order", "x"}}, "x")
	if s.refused("nip44_encrypt", buyer.pub, text) != "nostr_sign_in" || s.refused("nip44_encrypt", s.me, stranger) != "nostr_sign_in" || s.refused("nip44_decrypt", buyer.pub, "x") != "nostr_sign_in" {
		t.Fatal("an answer that depends on the identity")
	}
	s.share()
	if s.refused("nip44_encrypt", s.me, text) != "nostr_unsupported" {
		t.Fatal("a copy before the question")
	}
	k := s.asks("nip44_encrypt", buyer.pub, text)
	k.says(t, "Accept an order", "Paid to: me@cake.example", "See you soon")
	if k.Pending.Raw != text {
		t.Fatal("raw")
	}
	sealed := s.yes(k)
	if got, err := nip44.Decrypt(sealed, buyer.key(s.me)); err != nil || got != text {
		t.Fatal("the buyer reads something else")
	}
	for _, bad := range []string{envelope(sealed+"x", now, "[]"), envelope(sealed, now, `[["p","x"]]`), envelope(sealed, now-3*86400, "[]"), envelope(sealed, now+100, "[]"),
		strings.Replace(envelope(sealed, now, "[]"), "{", `{"pubkey":"`+buyer.pub+`",`, 1), strings.Replace(envelope(sealed, now, "[]"), "{", `{"kind":13,`, 1)} {
		if s.refused("sign_event", "", bad) != "nostr_unsupported" {
			t.Fatal(bad)
		}
	}
	check := func(out any, content string) {
		t.Helper()
		b, _ := json.Marshal(out)
		var n note
		if json.Unmarshal(b, &n) != nil || !verify(n) || n.Pub != s.me || n.Kind != 13 || n.Content != content {
			t.Fatal("envelope")
		}
	}
	check(s.direct("sign_event", "", envelope(sealed, now-100000, "[]")), sealed)
	if s.refused("sign_event", "", envelope(sealed, now, "[]")) != "nostr_unsupported" {
		t.Fatal("one envelope each")
	}
	mine := s.direct("nip44_encrypt", s.me, text).(string)
	check(s.direct("sign_event", "", envelope(mine, now, "[]")), mine)
	if s.refused("nip44_encrypt", s.me, text) != "nostr_unsupported" {
		t.Fatal("one copy")
	}
	s.no(s.asks("nip44_encrypt", buyer.pub, text)) // the same words again are a new question
	for _, bad := range []string{"hello", letterOf(s.me, 14, now, [][]string{{"p", buyer.pub}, {"subject", "Dinner"}}, "hi"), letterOf(s.me, 1, now, tags, "x"),
		letterOf(s.me, 16, now, [][]string{{"p", s.me}, {"order", "x"}}, "x")} {
		if s.refused("nip44_encrypt", buyer.pub, bad) != "nostr_unsupported" {
			t.Fatal(bad)
		}
	}
	if s.refused("nip44_encrypt", s.me, stranger) != "nostr_no_identity" {
		t.Fatal("somebody else's message")
	}
	// An approval doesn't outlive a lock, another site, or ten minutes.
	for _, end := range []func(){s.relock, func() { s.origin = "https://other.example" }, func() { s.origin = site; s.clk.advance(letterTime) }} {
		s.origin = site
		if s.a.signer.rules[[2]string{site, shareScope}].Preferred == "" {
			s.share()
		}
		sealed = s.yes(s.asks("nip44_encrypt", buyer.pub, letterOf(s.me, 16, s.a.now().Unix(), tags, "x")))
		end()
		if s.refused("sign_event", "", envelope(sealed, s.a.now().Unix(), "[]")) != "nostr_unsupported" {
			t.Fatal("an envelope for an old approval")
		}
	}
}

func TestReadingOrderMessages(t *testing.T) {
	s := newShop(t)
	s.share()
	buyer := somebody()
	now := s.a.now().Unix()
	order := [][]string{{"p", s.me}, {"type", "1"}, {"order", "ord-0123456789ab"}, {"title", "Pen"}, {"amount", "500"}, {"currency", "SATS"}, {"fm_action", "create_order"}}
	refused := func(outer, payload string) {
		t.Helper()
		if s.refused("nip44_decrypt", outer, payload) != "nostr_not_order" {
			t.Fatal("not refused as somebody's private message")
		}
	}
	outer, payload, seal, _ := buyer.wrap(s.me, letterOf(buyer.pub, 14, now, [][]string{{"p", s.me}, {"subject", "Dinner"}}, "a private thing"), now)
	refused(outer, payload)
	refused(seal.Pub, seal.Content)
	text := letterOf(buyer.pub, 16, now, order, "")
	outer, payload, _, _ = somebody().wrap(s.me, text, now)
	refused(outer, payload) // an envelope signed by somebody else
	outer, payload, _, _ = buyer.wrap(s.me, letterOf(buyer.pub, 16, now, [][]string{{"p", s.me}, {"sale", s.me}, {"fm_action", "sale_opened"}}, ""), now)
	refused(outer, payload)

	outer, payload, seal, raw1 := buyer.wrap(s.me, text, now)
	refused(seal.Pub, seal.Content) // the inside alone
	k := s.asks("nip44_decrypt", outer, payload)
	k.says(t, "Let it read an order message", "Order something", "Item: Pen", "Total: 500 sats")
	s.no(k)
	refused(seal.Pub, seal.Content) // no is no for both layers
	if s.yes(s.asks("nip44_decrypt", outer, payload)) != raw1 || s.direct("nip44_decrypt", seal.Pub, seal.Content) != text {
		t.Fatal("not what was sent")
	}
	refused(seal.Pub, seal.Content)

	// Letting it read order messages is for order messages, this site and this identity, for an hour.
	if s.decide(s.asks("nip44_decrypt", outer, payload), "grant", "share").code == 200 {
		t.Fatal("wrong grant")
	}
	s.relock()
	s.share()
	s.yes(s.asks("nip44_decrypt", outer, payload), "grant", "read")
	next := func() (string, string) {
		o, p, _, _ := buyer.wrap(s.me, letterOf(buyer.pub, 16, s.a.now().Unix(), order, vault.RandomHex(4)), now)
		return o, p
	}
	o, p := next()
	s.direct("nip44_decrypt", o, p)
	o, p, _, _ = buyer.wrap(s.me, letterOf(buyer.pub, 14, now, [][]string{{"p", s.me}}, "a private thing"), now)
	refused(o, p)
	s.no(s.asks("nip44_encrypt", buyer.pub, letterOf(s.me, 16, now, [][]string{{"p", buyer.pub}, {"order", "x"}}, "x")))
	s.no(s.asks("sign_event", "", s.listing(1)))
	s.origin = "https://other.example"
	s.share()
	o, p = next()
	s.no(s.asks("nip44_decrypt", o, p))
	s.origin = site
	s.clk.advance(readTime)
	s.no(s.asks("nip44_decrypt", o, p))
	s.yes(s.asks("nip44_decrypt", o, p), "grant", "read")
	s.relock()
	s.share()
	s.no(s.asks("nip44_decrypt", o, p))
}
