package solcrypt

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/apv022/sol/sdk/go/sol"
	"github.com/apv022/solcrypt/vault"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

const owner = "solcrypt.nostr"
const requester = "solcrypt.nostr_request"
const site = "https://client.example"

func createTestIdentity(t *testing.T, a *App) string {
	t.Helper()
	call(t, a, "solcrypt.setup", map[string]string{"password": pw})
	r := call(t, a, owner, map[string]string{"op": "create", "password": pw}).obj(t)
	if len(r) != 2 || !strings.HasPrefix(r["Npub"].(string), "npub1") {
		t.Fatal("identity output")
	}
	return r["Hex"].(string)
}

func TestNostrBackupAndSync(t *testing.T) {
	e := newEnv(t)
	a := e.a1
	pub := createTestIdentity(t, a)
	call(t, e.a2, "solcrypt.unlock", map[string]string{"password": pw})
	for _, app := range []*App{a, e.a2} {
		r := call(t, app, owner, map[string]string{"op": "review"})
		if !bytes.Contains(r.body, []byte(pub)) {
			t.Fatal("missing synced key")
		}
		if len(call(t, app, "solcrypt.list", nil).arr(t)) != 0 {
			t.Fatal("visible item")
		}
	}
	args := map[string]string{"op": "backup", "key": pub, "password": "incorrect", "passphrase": "dummy-passphrase"}
	if raw(a, owner, args, opts{}).code == 200 {
		t.Fatal("reauthentication")
	}
	args["password"] = pw
	backup := call(t, a, owner, args)
	other := newEnv(t).a1
	call(t, other, "solcrypt.setup", map[string]string{"password": pw})
	restore := map[string]string{"op": "restore", "password": pw, "passphrase": "incorrect", "backup": string(backup.body)}
	if raw(other, owner, restore, opts{}).code == 200 {
		t.Fatal("wrong backup password")
	}
	restore["passphrase"] = args["passphrase"]
	if call(t, other, owner, restore).obj(t)["Hex"] != pub {
		t.Fatal("wrong restored key")
	}
	if raw(other, owner, restore, opts{}).code == 200 {
		t.Fatal("duplicate")
	}
	for _, s := range e.feedBodies(t, FeedVault) {
		if strings.Contains(s, pub) || strings.Contains(s, "s.nk.") {
			t.Fatal("plaintext feed")
		}
	}
	for _, op := range []string{"create", "backup", "restore", "approve", "review", "revoke"} {
		args["op"] = op
		for _, o := range []opts{{peer: true}, {dry: true}} {
			if raw(a, owner, args, o).code == 200 {
				t.Fatal("caller bypass")
			}
		}
	}
	for _, caller := range []sol.Caller{{Self: true, Person: a.me, Device: a.dev, Agent: "agent"}, {Self: true, Person: a.me, Device: "elsewhere"}, {Self: true, Device: a.dev, Person: "other"}} {
		if a.localHuman(sol.Call{Caller: caller}) {
			t.Fatal("authority bypass")
		}
	}
}

func pending(t *testing.T, a *App) string {
	t.Helper()
	var token string
	waitFor(t, func() bool {
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.signer.pending == nil {
			return false
		}
		token = a.signer.pending.Token
		return true
	})
	return token
}

func TestNostrDecision(t *testing.T) {
	e := newEnv(t)
	a := e.a1
	pub := createTestIdentity(t, a)
	call(t, e.a2, "solcrypt.unlock", map[string]string{"password": pw})
	for _, op := range []string{"deny", "get", "sign", "profile", "lock", "timeout", "revoke"} {
		args := map[string]string{"origin": site, "method": "get_public_key", "id": vault.RandomHex(16)}
		if op == "profile" {
			b, _ := json.Marshal(note{Kind: 0, Created: a.now().Unix(), Tags: [][]string{{"name", "demo"}}, Content: profileFixture})
			args["method"] = "sign_event"
			args["event"] = string(b)
		}
		if op == "sign" {
			b, _ := json.Marshal(note{Kind: 1, Content: "<&> ☀", Created: a.now().Unix(), Tags: [][]string{{"t", "example"}}})
			args["method"] = "sign_event"
			args["event"] = string(b)
		}
		done := make(chan result, 1)
		go func() { done <- raw(a, requester, args, opts{}) }()
		token := pending(t, a)
		decision := map[string]string{"op": "approve", "token": token, "key": pub, "password": pw}
		switch op {
		case "deny":
			decision["op"] = "deny"
			call(t, a, owner, decision)
		case "get", "sign", "profile":
			call(t, a, owner, decision)
		case "lock":
			a.lock()
			call(t, a, "solcrypt.unlock", map[string]string{"password": pw})
		case "timeout":
			e.clk.advance(requestTTL)
		case "revoke":
			call(t, e.a2, owner, map[string]string{"op": "revoke", "client": site, "password": pw})
			_ = a.fresh(context.Background())
		}
		select {
		case r := <-done:
			switch op {
			case "get":
				if string(bytes.TrimSpace(r.body)) != `"`+pub+`"` {
					t.Fatal("pubkey response")
				}
			case "profile":
				var n note
				if json.Unmarshal(r.body, &n) != nil || n.Kind != 0 || n.Pub != pub || n.Content != profileFixture || !verify(n) {
					t.Fatal("invalid profile signature")
				}
				n.Kind = 1
				if verify(n) {
					t.Fatal("signature not bound to kind")
				}
			case "sign":
				var n note
				if json.Unmarshal(r.body, &n) != nil || n.Pub != pub || n.Content != "<&> ☀" {
					t.Fatal("signed event")
				}
				if !verify(n) {
					t.Fatal("bad signature")
				}
			default:
				if r.code == 200 {
					t.Fatal("released after " + op)
				}
			}
		case <-time.After(3 * time.Second):
			t.Fatal("still pending", op)
		}
		if raw(a, owner, decision, opts{}).code == 200 || raw(a, requester, args, opts{}).code == 200 {
			t.Fatal("replay")
		}
	}
	a.lock()
	call(t, a, "solcrypt.unlock", map[string]string{"password": pw})
	if raw(a, requester, map[string]string{"origin": site, "method": "get_public_key", "id": vault.RandomHex(16)}, opts{}).code == 200 {
		t.Fatal("block lost")
	}
}

func TestNostrReject(t *testing.T) {
	now := time.Unix(1000, 0)
	valid := `{"kind":1,"tags":[],"content":"hello","created_at":1000}`
	if _, e := parseNote(valid, now); e != nil {
		t.Fatal("valid rejected")
	}
	for _, pair := range [][2]string{{"kind", "KIND"}, {"1,", "22242,"}, {"1,", "23194,"}, {"1,", "24133,"}, {"1,", "4,"}, {"1,", `1,"kind":1,`}, {"1,", `1,"sig":"x",`}, {"[]", "null"}, {"[]", "[null]"}, {"[]", "[[null]]"}, {"1000", "0"}, {"hello", `\u202e`}, {"hello", strings.Repeat("x", 4097)}, {"hello", `\ud800`}, {"}", "}{}"}} {
		if _, e := parseNote(strings.Replace(valid, pair[0], pair[1], 1), now); e == nil {
			t.Fatal("accepted malformed note")
		}
	}
	for _, origin := range []string{"http://a", "https://x@y", "https://x/a", "https://x#y", "null", "https://"} {
		if validClient(origin) {
			t.Fatal("bad origin")
		}
	}
}

func TestBIP340VectorZero(t *testing.T) {
	var v struct{ Pub, Npub, ID, Sig, Sealed string }
	b, err := os.ReadFile("testdata/nostr.json")
	if err != nil || json.Unmarshal(b, &v) != nil {
		t.Fatal("fixture")
	}
	n := note{Pub: v.Pub, Created: 1000, Kind: 1, Tags: [][]string{{"t", "dummy"}}, Content: "<&> ☀"}
	h := n.digest()
	if hex.EncodeToString(h[:]) != v.ID {
		t.Fatal("canonical hash")
	}
	raw := make([]byte, 32)
	raw[31] = 3
	k, e := scalar(raw)
	if e != nil {
		t.Fatal("scalar")
	}
	defer k.Zero()
	blob, err := vault.Seal(make([]byte, 32), make([]byte, 12), raw, "solcrypt/nostr/v1/"+v.Pub)
	if err != nil || vault.B64.EncodeToString(blob) != v.Sealed || public(k).Npub != v.Npub || public(k).Hex != v.Pub {
		t.Fatal("cross-language identity")
	}
	sig, e := schnorr.Sign(k, make([]byte, 32), schnorr.CustomNonce([32]byte{}))
	if e != nil || hex.EncodeToString(sig.Serialize()) != v.Sig {
		t.Fatal("BIP340 vector 0")
	}
}

func TestRevokeBeforeFeedAcknowledgement(t *testing.T) {
	a := newEnv(t).a1
	createTestIdentity(t, a)
	st, _ := a.state()
	remote := "remote:" + strings.Repeat("a", 64)
	for _, client := range []string{site, remote} {
		if !a.beginRevoke(st, client) {
			t.Fatal("could not start block")
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { _, err := a.queue(ctx, client, "get_public_key", vault.RandomHex(16), ""); done <- err }()
		select {
		case err := <-done:
			if err != denied {
				t.Fatal("request not denied")
			}
		case <-time.After(2 * time.Second):
			cancel()
			t.Fatal("admitted request while revoke was awaiting persistence")
		}
		cancel()
	}
	a.lock()
	call(t, a, "solcrypt.unlock", map[string]string{"password": pw})
	if a.beginRevoke(st, site) {
		t.Fatal("stale revoke touched a fresh session")
	}
}

func TestSignerBackupRejectsShortUnicodePassphrase(t *testing.T) {
	a := newEnv(t).a1
	key := createTestIdentity(t, a)
	args := map[string]string{"op": "backup", "password": pw, "passphrase": "🌿🌿🌿", "key": key}
	if raw(a, owner, args, opts{}).code == 200 {
		t.Fatal("accepted three-character passphrase")
	}
}

// Cross-check the Android fixtures applicable to Nostr's 32-byte event IDs.
func TestBIP340SharedSigningVectors(t *testing.T) {
	data, err := os.ReadFile("testdata/bip340.csv")
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, row := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		f := strings.Split(row, ",")
		if len(f) != 7 {
			t.Fatal("bad vector")
		}
		if f[1] == "" || len(f[4]) != 64 {
			continue
		}
		decode := func(s string) []byte {
			b, err := hex.DecodeString(s)
			if err != nil {
				t.Fatal(err)
			}
			return b
		}
		k, err := scalar(decode(f[1]))
		if err != nil {
			t.Fatal(err)
		}
		sig, err := schnorr.Sign(k, decode(f[4]), schnorr.CustomNonce([32]byte(decode(f[3]))))
		k.Zero()
		if err != nil || !bytes.Equal(sig.Serialize(), decode(f[5])) {
			t.Fatal("sign vector", f[0])
		}
		count++
	}
	if count != 4 {
		t.Fatal("missing vectors")
	}
}

const profileFixture = `{"name":"demo","display_name":"Demo","about":"A public bio","picture":"https://example.org/avatar","banner":"https://example.org/banner","nip05":"demo@example.org","lud16":"test.pay@example.org"}`

func TestMetadataPolicy(t *testing.T) {
	if !profileOK(note{Content: `{"display_name":"Demo","displayName":"Demo"}`}) ||
		profileOK(note{Content: `{"display_name":"A","displayName":"B"}`}) ||
		profileOK(note{Content: `{"displayName":"B"}`}) {
		t.Fatal("inconsistent display name")
	}
	now := time.Unix(1000, 0)
	for _, content := range []string{`{}`, `{"name":null}`, `{"name":123}`, `{"name":"a","name":"b"}`, `{"wallet":"x"}`, `{"picture":"javascript:bad"}`, `{"picture":"https://-bad.example.org/"}`, `{"nip05":"bad"}`, `{"lud16": "a@-bad.org"}`, `{"lud16": "x@host"}`, `{"lud16": "a..b@example.org"}`, `{"lud16": "x@example.org/pay"}`, `{"lud16": "x@example.org:443"}`, `{"lud16": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa@example.org"}`, `{"lud16": "x@127.0.0.1"}`, `{"lud16": "a@@example.org"}`, `{"about":"\u202emasked"}`, `{"name":"` + strings.Repeat("x", 129) + `"}`} {
		raw, _ := json.Marshal(note{Kind: 0, Content: content, Created: 1000, Tags: [][]string{}})
		if _, err := parseNote(string(raw), now); err == nil {
			t.Fatal("unsafe profile")
		}
	}
	raw, _ := json.Marshal(note{Kind: 0, Content: profileFixture, Created: 1000, Tags: [][]string{{"name", "other"}}})
	if _, err := parseNote(string(raw), now); err == nil {
		t.Fatal("contradictory tags")
	}
	if _, err := parseNote(`{"created_at":1000,"tags":[],"content":"{\"name\":\"a\"}"}`, now); err == nil {
		t.Fatal("implicit kind")
	}
}

func TestOwnerIdentityList(t *testing.T) {
	e := newEnv(t)
	pub := createTestIdentity(t, e.a1)
	args := map[string]string{"op": "identities"}
	call(t, e.a2, "solcrypt.unlock", map[string]string{"password": pw})
	for _, a := range []*App{e.a1, e.a2} {
		a.lock()
		if raw(a, owner, args, opts{}).code == 200 {
			t.Fatal("locked signer list")
		}
		call(t, a, "solcrypt.unlock", map[string]string{"password": pw})
		rows := call(t, a, owner, args).arr(t)
		if len(rows) != 1 || len(rows[0]) != 2 || rows[0]["Hex"] != pub || !strings.HasPrefix(rows[0]["Npub"].(string), "npub1") {
			t.Fatal("unexpected public fields")
		}
		if len(call(t, a, "solcrypt.list", nil).arr(t)) != 0 {
			t.Fatal("signer entered generic list")
		}
		if raw(a, owner, args, opts{peer: true}).code == 200 {
			t.Fatal("peer enumeration")
		}
	}
}

func TestExtensionPrompt(t *testing.T) {
	e := newEnv(t)
	a := e.a1
	pub := createTestIdentity(t, a)
	const decision = "solcrypt.nostr_decision"
	for _, op := range []string{"deny", "wrong", "timeout", "lock", "approve", "revoke"} {
		in := map[string]any{"origin": site, "id": vault.RandomHex(16), "method": "get_public_key", "popup": true}
		review := call(t, a, requester, in).obj(t)
		token := review["Pending"].(map[string]any)["Token"].(string)
		if call(t, a, owner, map[string]string{"op": "review"}).obj(t)["Pending"] != nil {
			t.Fatal("cross-surface prompt")
		}
		args := map[string]string{"op": "approve", "token": token, "password": pw, "key": pub}
		if raw(a, owner, args, opts{}).code == 200 || raw(a, decision, args, opts{dry: true}).code == 200 || raw(a, requester, in, opts{}).code == 200 {
			t.Fatal("confused approval")
		}
		for _, bad := range []string{"create", "backup", "restore", "review", "revoke", "bunker"} {
			if raw(a, decision, map[string]string{"op": bad, "token": token, "password": pw, "key": pub}, opts{}).code == 200 {
				t.Fatal(bad)
			}
		}
		switch op {
		case "deny":
			if expectErr(t, raw(a, requester, in, opts{}), 403, "forbidden") != "nostr_busy" {
				t.Fatal("pending approval diagnostic")
			}
			call(t, a, decision, map[string]string{"op": "deny", "token": token})
		case "wrong":
			args["password"] = "bad"
			if raw(a, decision, args, opts{}).code == 200 {
				t.Fatal("password")
			}
			call(t, a, decision, map[string]string{"op": "deny", "token": token})
		case "timeout":
			e.clk.advance(requestTTL)
		case "lock":
			a.lock()
			call(t, a, "solcrypt.unlock", map[string]string{"password": pw})
		case "approve":
			var got string
			if json.Unmarshal(call(t, a, decision, args).body, &got) != nil || got != pub {
				t.Fatal("key mismatch")
			}
		case "revoke":
			call(t, a, owner, map[string]string{"op": "revoke", "password": pw, "client": site})
			in["id"] = vault.RandomHex(16)
			if expectErr(t, raw(a, requester, in, opts{}), 403, "forbidden") != "nostr_blocked" {
				t.Fatal("revoked client diagnostic")
			}
		}
		if raw(a, decision, args, opts{}).code == 200 || raw(a, requester, in, opts{}).code == 200 {
			t.Fatal("stale prompt")
		}
	}
}

func TestPopupReadiness(t *testing.T) {
	a := newEnv(t).a1
	call(t, a, "solcrypt.setup", map[string]string{"password": pw})
	for _, reason := range []string{"nostr_no_identity", "locked"} {
		args := map[string]any{"origin": site, "method": "get_public_key", "id": vault.RandomHex(16), "popup": true}
		if msg := expectErr(t, raw(a, requester, args, opts{}), 403, "forbidden"); msg != reason {
			t.Fatal("wrong local signer diagnostic")
		}
		if msg := expectErr(t, raw(a, requester, args, opts{peer: true}), 403, "forbidden"); msg == reason {
			t.Fatal("remote diagnostic")
		}
		a.lock()
	}
}

func TestScopedBrowserRules(t *testing.T) {
	e := newEnv(t)
	a := e.a1
	pub := createTestIdentity(t, a)
	const decision = "solcrypt.nostr_decision"
	request := func(client string) map[string]any {
		return map[string]any{"origin": client, "id": vault.RandomHex(16), "method": "get_public_key", "popup": true}
	}
	start := func(client string, preferred string) string {
		r := call(t, a, requester, request(client)).obj(t)
		if r["Preferred"] != preferred {
			t.Fatal("wrong key preference")
		}
		return r["Pending"].(map[string]any)["Token"].(string)
	}
	call(t, a, decision, map[string]any{"op": "approve", "token": start(site, ""), "key": pub, "password": pw, "remember": true})
	other := call(t, a, owner, map[string]string{"op": "create", "password": pw}).obj(t)["Hex"].(string)
	token := start(site, pub)
	if raw(a, decision, map[string]any{"op": "approve", "token": token, "key": other, "password": pw}, opts{}).code == 200 {
		t.Fatal("identity pin bypass")
	}
	if raw(a, decision, map[string]any{"op": "approve", "token": token, "key": pub}, opts{}).code == 200 {
		t.Fatal("skipped authentication")
	}
	call(t, a, owner, map[string]string{"op": "forget", "client": site, "key": "get_public_key", "password": pw})
	if raw(a, decision, map[string]string{"op": "approve", "token": token, "key": pub, "password": pw}, opts{}).code == 200 {
		t.Fatal("revoked preference left ticket active")
	}
	mute := func() { call(t, a, decision, map[string]any{"op": "deny", "token": start(site, ""), "remember": true}) }
	mute()
	if expectErr(t, raw(a, requester, request(site), opts{}), 403, "forbidden") != "nostr_muted" {
		t.Fatal("mute")
	}
	call(t, a, decision, map[string]string{"op": "deny", "token": start("https://other.example", "")})
	e.clk.advance(10 * time.Minute)
	mute()
	a.lock()
	call(t, a, "solcrypt.unlock", map[string]string{"password": pw})
	call(t, a, decision, map[string]string{"op": "deny", "token": start(site, "")})
}

func TestPublicSocialKinds(t *testing.T) {
	k := strings.Repeat("a", 64)
	for kind, tags := range map[int][][]string{7: {{"e", k}, {"p", k}}, 1111: {{"E", k}, {"e", k}, {"K", "1"}, {"k", "1"}}, 30023: {{"d", "article"}}} {
		for _, valid := range []bool{true, false} {
			if !valid {
				tags = tags[1:]
			}
			b, _ := json.Marshal(note{Kind: kind, Tags: tags, Content: "+", Created: 1000})
			n, err := parseNote(string(b), time.Unix(1000, 0))
			if (err == nil) != valid || valid && n.Kind != kind {
				t.Fatalf("kind %d", kind)
			}
		}
	}
}

func TestPublicListsAndRepost(t *testing.T) {
	k, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer k.Zero()
	pub := public(k).Hex
	relay := "wss://relay.example.org/"
	check := func(kind int, tags [][]string, body string, valid bool) {
		t.Helper()
		b, _ := json.Marshal(note{Kind: kind, Content: body, Tags: tags, Created: 1000})
		n, err := parseNote(string(b), time.Unix(1000, 0))
		if valid != (err == nil) {
			t.Fatalf("unexpected kind %d decision", kind)
		}
		if valid {
			signed, e := n.sign(k)
			if e != nil || signed.Kind != kind || signed.Content != body {
				t.Fatal("changed event")
			}
		}
	}
	check(3, [][]string{}, "", true)
	check(3, [][]string{{"client", "Primal Web"}}, "", true)
	check(10002, [][]string{{"client", "Primal Web"}}, "", false)
	check(10002, [][]string{{"client", "Primal Web"}, {"client", "Amethyst"}}, "", false)
	check(3, [][]string{{"p", pub, "", "Alias"}}, "{}", true)
	check(3, [][]string{{"p", pub}, {"p", pub}}, "", false)
	check(3, [][]string{{"p", pub, "https://example.org"}}, "", false)
	check(3, [][]string{{"p", pub}}, "hidden", false)
	check(3, [][]string{{"p", pub, "", "bad\nlabel"}}, "", false)
	check(10002, [][]string{}, "", false)
	check(10002, [][]string{{"client", "Amethyst"}}, "", false)
	check(10002, [][]string{{"r", relay, "read"}, {"r", "wss://other.example.org", "write"}}, "", true)
	check(10002, [][]string{{"r", relay, "sign"}}, "", false)
	check(10002, [][]string{{"r", "wss://user@relay.example.org"}}, "", false)
	check(10002, [][]string{{"r", relay}, {"r", relay, "read"}}, "", false)
	check(22242, [][]string{{"relay", relay}}, "", false)
	for _, raw := range []string{`{"kind":3,"tags":[],"created_at":1000}`, `{"kind":3,"tags":[["p","` + pub + `",null]],"created_at":1000,"content":""}`} {
		if _, err := parseNote(raw, time.Unix(1000, 0)); err == nil {
			t.Fatal("missing or null field")
		}
	}
	for _, protected := range []bool{false, true} {
		tags := [][]string{}
		if protected {
			tags = append(tags, []string{"-"})
		}
		original, err := (note{Kind: 1, Content: "old note", Tags: tags, Created: 100}).sign(k)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(original)
		refs := [][]string{{"e", original.ID, relay, pub}, {"p", pub}, {"k", "1"}}
		check(6, refs, string(b), !protected)
		check(6, [][]string{{"e", original.ID}, {"p", pub}, {"client", "Primal Web"}}, string(b), !protected)
		check(6, [][]string{{"e", original.ID, "http://bad.test"}, {"p", pub}}, string(b), false)
		check(6, refs, strings.Replace(string(b), "old note", "changed", 1), false)
		check(6, refs, strings.Replace(string(b), original.Sig, strings.Repeat("0", 128), 1), false)
		refs[1][1] = strings.Repeat("0", 64)
		check(6, refs, string(b), false)
	}
}

func TestLoginRetryDisclosure(t *testing.T) {
	e := newEnv(t)
	a := e.a1
	key := createTestIdentity(t, a)
	const decision = "solcrypt.nostr_decision"
	proof := vault.RandomHex(16)
	req := func(token string) map[string]any {
		return map[string]any{"method": "get_public_key", "origin": site, "id": vault.RandomHex(16), "popup": true, "retry": token}
	}
	approve := func(token string) {
		r := call(t, a, requester, req("")).obj(t)
		ticket := r["Pending"].(map[string]any)["Token"].(string)
		call(t, a, decision, map[string]any{"op": "approve", "token": ticket, "key": key, "password": pw, "retry": token})
	}
	refuse := func(args map[string]any) {
		t.Helper()
		if raw(a, requester, args, opts{}).code == 200 {
			t.Fatal("unexpected retry")
		}
	}
	approve("")
	refuse(req(proof))
	approve(proof)
	wrong := req(proof)
	wrong["origin"] = "https://other.example"
	refuse(wrong)
	refuse(req(vault.RandomHex(16)))
	wrong = req(proof)
	wrong["method"] = "sign_event"
	wrong["event"] = `{"kind":1,"tags":[],"content":"test","created_at":1000}`
	refuse(wrong)
	wrong = req(proof)
	wrong["popup"] = false
	refuse(wrong)
	if raw(a, requester, req(proof), opts{peer: true}).code == 200 {
		t.Fatal("remote disclosure")
	}
	review, _ := json.Marshal(call(t, a, owner, map[string]string{"op": "review"}).obj(t))
	if bytes.Contains(review, []byte(proof)) {
		t.Fatal("receipt exposed")
	}
	for i := 0; i < 6; i++ {
		input := req(proof)
		out := call(t, a, requester, input).obj(t)
		if out["public"] != key || out["id"] != input["id"] || len(out) != 2 {
			t.Fatal("answer")
		}
		refuse(input)
	}
	refuse(req(proof))
	approve(proof)
	e.clk.advance(time.Minute)
	refuse(req(proof))
	approve(proof)
	call(t, a, owner, map[string]string{"op": "forget", "client": site, "key": loginRetry, "password": pw})
	refuse(req(proof))
	approve(proof)
	a.lock()
	call(t, a, "solcrypt.unlock", map[string]string{"password": pw})
	refuse(req(proof))
	approve(proof)
	call(t, a, owner, map[string]string{"op": "revoke", "client": site, "password": pw})
	refuse(req(proof))
}

func TestReplyPosition(t *testing.T) {
	k := strings.Repeat("a", 64)
	raw := `{"kind":1,"created_at":1000,"content":"reply","tags":[["e","` + k + `","","reply","` + k + `"]]}`
	for _, x := range []string{raw, strings.Replace(raw, `""`, "null", 1), strings.Replace(raw, `,"reply",`, `,"bad",`, 1), strings.Replace(raw, k, "bad", 1)} {
		n, e := parseNote(x, time.Unix(1000, 0))
		if (e == nil) != (x == raw) || e == nil && n.Tags[0][2] != "" {
			t.Fatal("reply placeholder")
		}
	}
}

func TestManagedDecision(t *testing.T) {
	e := newEnv(t)
	a := e.a1
	pub := createTestIdentity(t, a)
	const action = "solcrypt.nostr_decision"
	for _, race := range []string{"allow", "lock", "expiry", "revoke"} {
		event, _ := json.Marshal(note{Kind: 1, Created: a.now().Unix(), Tags: [][]string{}, Content: "hello"})
		args := map[string]any{"origin": site, "id": vault.RandomHex(16), "popup": true, "method": "sign_event", "event": string(event)}
		ticket := call(t, a, requester, args).obj(t)["Pending"].(map[string]any)["Token"].(string)
		in := map[string]any{"op": "approve", "key": pub, "token": ticket}
		check := func(ok bool) {
			t.Helper()
			if (raw(a, action, in, opts{}).code == 200) != ok {
				t.Fatal(race)
			}
		}
		check(false)
		in["proof"] = "unknown"
		check(false)
		a.cfg.ManagedApproval = func(message, proof string) bool {
			return proof == ticket && message == "solcrypt.approve.v1|"+ticket+"|"+pub+"|once|"
		}
		in["proof"] = ticket
		if raw(a, action, in, opts{peer: true}).code == 200 || raw(a, owner, in, opts{}).code == 200 {
			t.Fatal("wrong channel")
		}
		in["remember"] = true
		check(false)
		delete(in, "remember")
		switch race {
		case "lock":
			a.lock()
			call(t, a, "solcrypt.unlock", map[string]string{"password": pw})
		case "expiry":
			e.clk.advance(requestTTL)
		case "revoke":
			call(t, a, owner, map[string]string{"op": "revoke", "client": site, "password": pw})
		}
		check(race == "allow")
		check(false)
	}
}
