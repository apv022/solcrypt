package solcrypt

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/apv022/solcrypt/vault"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/nbd-wtf/go-nostr/nip44"
)

func TestNIP44Vector(t *testing.T) {
	// nip44-vectors.json, v2 valid encrypt_decrypt, first case.
	var key, nonce [32]byte
	nonce[31] = 1
	hex.Decode(key[:], []byte("c41c775356fd92eadc63ff5a0dc1da211b268cbea22316767095b2871ea1412d"))
	const want = "AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABee0G5VSK0/9YypIObAtDKfYEAjD35uVkHyB0F4DwrcNaCXlCWZKaArsGrY6M9wnuTMxWfp1RTN9Xga8no+kF5Vsb"
	got, e := nip44.Encrypt("a", key, nip44.WithCustomNonce(nonce[:]))
	if e != nil || got != want {
		t.Fatal("NIP44 encryption")
	}
	if s, e := nip44.Decrypt(want, key); e != nil || s != "a" {
		t.Fatal("NIP44 decryption")
	}
	if _, e := nip44.Decrypt(want, [32]byte{}); e == nil {
		t.Fatal("wrong key")
	}
}

func TestBunkerLoopback(t *testing.T) {
	a := newEnv(t).a1
	pub := createTestIdentity(t, a)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	relay := make(chan *websocket.Conn, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, e := websocket.Accept(w, r, nil)
		if e != nil {
			return
		}
		relay <- c
	}))
	defer srv.Close()
	st, _ := a.state()
	link, e := a.startBunker(st, "ws"+strings.TrimPrefix(srv.URL, "http"))
	if e != nil {
		t.Fatal("start")
	}
	uri, _ := url.Parse(link)
	var c *websocket.Conn
	select {
	case c = <-relay:
	case <-ctx.Done():
		t.Fatal("dial")
	}
	defer c.CloseNow()
	var sub []json.RawMessage
	if wsjson.Read(ctx, c, &sub) != nil || len(sub) != 3 {
		t.Fatal("subscribe")
	}
	peer, _ := btcec.NewPrivateKey()
	defer peer.Zero()
	key, e := nip44.GenerateConversationKey(uri.Host, hex.EncodeToString(peer.Serialize()))
	if e != nil {
		t.Fatal("conversation")
	}
	send := func(id, method string, args ...string) {
		if args == nil {
			args = []string{}
		}
		plain, _ := json.Marshal(rpc{id, method, args})
		content, _ := nip44.Encrypt(string(plain), key)
		n, e := (note{Created: a.now().Unix(), Kind: 24133, Tags: [][]string{{"p", uri.Host}}, Content: content}).sign(peer)
		if e != nil || wsjson.Write(ctx, c, []any{"EVENT", sub[1], n}) != nil {
			t.Fatal("send")
		}
	}
	read := func(id string) map[string]string {
		var resp []json.RawMessage
		var event note
		if wsjson.Read(ctx, c, &resp) != nil || len(resp) != 2 || json.Unmarshal(resp[1], &event) != nil || event.Pub != uri.Host || !verify(event) || event.Tags[0][1] != public(peer).Hex {
			t.Fatal("response envelope")
		}
		plain, e := nip44.Decrypt(event.Content, key)
		var out map[string]string
		if e != nil || json.Unmarshal([]byte(plain), &out) != nil || out["id"] != id {
			t.Fatal("response binding")
		}
		return out
	}
	approve := func() {
		call(t, a, owner, map[string]string{"op": "approve", "token": pending(t, a), "password": pw, "key": pub})
	}
	send("bad", "connect", uri.Host, vault.RandomHex(32))
	send("pair", "connect", uri.Host, uri.Query().Get("secret"), "sign_event:22242,nip44_decrypt")
	approve()
	if read("pair")["result"] != "ack" {
		t.Fatal("pair")
	}
	send("pair", "ping")
	send("relay", "switch_relays")
	if read("relay")["result"] != "" {
		t.Fatal("unexpected relay")
	}
	for method, want := range map[string]string{"ping": "pong", "get_public_key": pub, "nip04_decrypt": "", "nip44_decrypt": "", "nip04_encrypt": "", "nip44_encrypt": "", "unknown": ""} {
		send(method, method)
		out := read(method)
		if out["result"] != want || want == "" && out["error"] != "denied" {
			t.Fatal(method)
		}
	}
	n := note{Created: a.now().Unix(), Kind: 1, Tags: [][]string{}, Content: "disposable"}
	raw, _ := json.Marshal(n)
	send("sig", "sign_event", string(raw))
	approve()
	var signed note
	if json.Unmarshal([]byte(read("sig")["result"]), &signed) != nil || !verify(signed) || signed.Pub != pub {
		t.Fatal("remote signing")
	}
	n.Kind, n.Content = 0, profileFixture
	raw, _ = json.Marshal(n)
	send("metadata", "sign_event", string(raw))
	approve()
	if json.Unmarshal([]byte(read("metadata")["result"]), &signed) != nil || !verify(signed) || signed.Kind != 0 || signed.Content != profileFixture {
		t.Fatal("profile readback")
	}
	send("end", "logout")
	if read("end")["result"] != "ack" {
		t.Fatal("logout")
	}
	waitFor(t, func() bool { a.mu.Lock(); defer a.mu.Unlock(); return a.signer.remote == nil })
}
