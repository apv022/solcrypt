package solcrypt

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"time"

	"github.com/apv022/solcrypt/vault"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/coder/websocket"
	"github.com/nbd-wtf/go-nostr/nip44"
)

// The owner chooses to start one short-lived session. Never dial a client-supplied
// destination or answer a relay AUTH challenge. No pairing material is persisted.
const relayURL = "wss://relay.nip46.com"

type bunker struct {
	cancel context.CancelFunc
	client string // protected by App.mu
}

type rpc struct {
	ID     string   `json:"id"`
	Method string   `json:"method"`
	Params []string `json:"params"`
}

func (a *App) startBunker(st *vault.State, relay string) (string, error) {
	k, err := btcec.NewPrivateKey()
	if err != nil {
		return "", denied
	}
	pub := public(k).Hex
	secret := vault.RandomHex(32)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	b := &bunker{cancel: cancel}
	a.mu.Lock()
	if a.st != st || a.signer.remote != nil {
		a.mu.Unlock()
		k.Zero()
		cancel()
		return "", denied
	}
	a.signer.remote = b
	a.mu.Unlock()
	go func() {
		defer k.Zero()
		defer cancel()
		defer func() {
			a.mu.Lock()
			defer a.mu.Unlock()
			if a.signer.remote == b {
				a.signer.remote = nil
			}
		}()
		opts := &websocket.DialOptions{HTTPClient: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return denied }}}
		conn, _, err := websocket.Dial(ctx, relay, opts)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		conn.SetReadLimit(24576)
		sub := vault.RandomHex(12)
		req, _ := json.Marshal([]any{"REQ", sub, map[string]any{"kinds": []int{24133}, "#p": []string{pub}, "since": a.now().Unix() - 30}})
		if conn.Write(ctx, websocket.MessageText, req) != nil {
			return
		}
		seen := map[string]bool{}
		var user string
		for len(seen) < 256 {
			typ, data, err := conn.Read(ctx)
			if err != nil {
				return
			}
			if typ != websocket.MessageText {
				continue
			}
			var msg []json.RawMessage
			if json.Unmarshal(data, &msg) != nil || len(msg) != 3 || string(msg[0]) != `"EVENT"` || string(msg[1]) != `"`+sub+`"` {
				continue
			}
			var event note
			if !fields(string(msg[2]), "content", "tags", "kind", "created_at", "pubkey", "id", "sig") || json.Unmarshal(msg[2], &event) != nil {
				continue
			}
			if b.client != "" && b.client != "remote:"+event.Pub {
				continue
			}
			call, key, err := openRPC(k, event, a.now())
			if err != nil || seen[call.ID] {
				clear(key[:])
				continue
			}
			if b.client == "" {
				if call.Method != "connect" || len(call.Params) < 2 || len(call.Params) > 4 || call.Params[0] != pub || subtle.ConstantTimeCompare([]byte(call.Params[1]), []byte(secret)) != 1 {
					clear(key[:])
					continue
				}
				a.mu.Lock()
				if a.st != st || a.signer.remote != b || a.signer.blocking["remote:"+event.Pub] || st.SignerRecord(blockName("remote:"+event.Pub)) != "" {
					a.mu.Unlock()
					clear(key[:])
					return
				}
				b.client = "remote:" + event.Pub
				a.mu.Unlock()
				secret = ""
			} else if call.Method == "connect" {
				clear(key[:])
				continue
			}
			seen[call.ID] = true
			result := ""
			logout := false
			switch call.Method {
			case "connect":
				out, e := a.queue(ctx, b.client, "connect", call.ID, "")
				if e != nil {
					clear(key[:])
					return
				}
				user = out.(string)
				result = "ack"
			case "ping", "logout", "get_public_key", "switch_relays":
				if len(call.Params) == 0 {
					switch call.Method {
					case "ping":
						result = "pong"
					case "logout":
						result = "ack"
						logout = true
					case "get_public_key":
						result = user
					case "switch_relays":
						result = "null"
					}
				}
			case "sign_event":
				if len(call.Params) == 1 {
					n, e := parseNote(call.Params[0], a.now())
					if e == nil && (n.Pub == "" || n.Pub == user) {
						n.Pub = user
						body, _ := json.Marshal(n)
						if out, e := a.queue(ctx, b.client, "sign_event", call.ID, string(body)); e == nil {
							signed, _ := json.Marshal(out)
							result = string(signed)
						}
					}
				}
			}
			response := map[string]any{"id": call.ID, "result": result}
			if call.Method == "switch_relays" && result == "null" {
				response["result"] = nil
			}
			if result == "" {
				response["error"] = "denied"
			}
			plain, _ := json.Marshal(response)
			encrypted, err := nip44.Encrypt(string(plain), key)
			clear(key[:])
			if err != nil {
				return
			}
			reply, err := (note{Kind: 24133, Created: a.now().Unix(), Tags: [][]string{{"p", event.Pub}}, Content: encrypted}).sign(k)
			if err != nil {
				return
			}
			payload, _ := json.Marshal([]any{"EVENT", reply})
			if ctx.Err() != nil || conn.Write(ctx, websocket.MessageText, payload) != nil || logout {
				return
			}
		}
	}()
	return "bunker://" + pub + "?relay=" + url.QueryEscape(relay) + "&secret=" + secret, nil
}

func openRPC(k *btcec.PrivateKey, n note, now time.Time) (rpc, [32]byte, error) {
	var empty [32]byte
	if n.Kind != 24133 || n.Created < now.Unix()-90 || n.Created > now.Unix()+30 || len(n.Tags) != 1 || len(n.Tags[0]) != 2 || n.Tags[0][0] != "p" || n.Tags[0][1] != public(k).Hex || !verify(n) {
		return rpc{}, empty, denied
	}
	data, e := base64.StdEncoding.Strict().DecodeString(n.Content)
	if e != nil || len(data) < 99 || data[0] != 2 || base64.StdEncoding.EncodeToString(data) != n.Content {
		return rpc{}, empty, denied
	}
	raw := k.Serialize()
	defer clear(raw)
	key, e := nip44.GenerateConversationKey(n.Pub, hex.EncodeToString(raw))
	if e != nil {
		return rpc{}, empty, denied
	}
	plain, e := nip44.Decrypt(n.Content, key)
	var call rpc
	if e != nil || !fields(plain, "id", "method", "params") || json.Unmarshal([]byte(plain), &call) != nil || call.ID == "" || len(call.ID) > 128 || !visible(call.ID) || call.Params == nil {
		return rpc{}, empty, denied
	}
	return call, key, nil
}
