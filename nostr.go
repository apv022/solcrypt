package solcrypt

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/apv022/sol/sdk/go/sol"
	"github.com/apv022/solcrypt/vault"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/btcutil/bech32"
)

var denied = sol.Errorf("forbidden", "Nostr request denied")

func (a *App) localHuman(c sol.Call) bool {
	return c.Caller.Self && !c.Caller.IsAgent() && c.Caller.Person == a.me && c.Caller.Device == a.dev && a.dev != "" && !c.DryRun
}

func keyName(pub string) string {
	raw, err := hex.DecodeString(pub)
	if err != nil || len(raw) != 32 || hex.EncodeToString(raw) != pub {
		return ""
	}
	return "k." + base64.RawURLEncoding.EncodeToString(raw)
}

func blockName(client string) string {
	h := sha256.Sum256([]byte(client))
	return "b." + base64.RawURLEncoding.EncodeToString(h[:])
}

type identity struct{ Hex, Npub string }

func public(k *btcec.PrivateKey) identity {
	p := schnorr.SerializePubKey(k.PubKey())
	n, _ := bech32.EncodeFromBase256("npub", p)
	return identity{hex.EncodeToString(p), n}
}

func scalar(raw []byte) (*btcec.PrivateKey, error) {
	var n btcec.ModNScalar
	defer n.Zero()
	if len(raw) != 32 || n.SetByteSlice(raw) || n.IsZero() {
		return nil, denied
	}
	return btcec.PrivKeyFromScalar(&n), nil
}

func readKey(st *vault.State, vk []byte, pub string) (*btcec.PrivateKey, error) {
	name := keyName(pub)
	data, err := base64.StdEncoding.DecodeString(st.SignerRecord(name))
	if name == "" || err != nil || len(data) != 60 {
		return nil, denied
	}
	raw, err := vault.Open(vk, data[:12], data[12:], "solcrypt/nostr/v1/"+pub)
	if err != nil {
		return nil, denied
	}
	defer clear(raw)
	k, err := scalar(raw)
	if err != nil {
		return nil, denied
	}
	if public(k).Hex != pub {
		k.Zero()
		return nil, denied
	}
	return k, nil
}

type ownerInput struct {
	Proof, Retry, Grant                                  string
	Remember                                             bool
	Op, Password, Passphrase, Backup, Key, Token, Client string
	popup                                                bool
}

func (a *App) nostrOwner(ctx context.Context, c sol.Call) (any, error) {
	return a.ownerOperation(ctx, c, false)
}

// grantFits: "share" goes only with a request for the public key and "read" only with one to read an order message. One
// decision remembers one thing.
func (in *ownerInput) grantFits(p *request) bool {
	switch in.Grant {
	case "":
		return true
	case "share":
		return in.Op == "approve" && !in.Remember && in.Retry == "" && p.offered != nil && p.Method == "get_public_key"
	case "read":
		return in.Op == "approve" && !in.Remember && in.Retry == "" && p.offered != nil && p.Method == "nip44_decrypt"
	}
	return false
}

// Only a decision for the matching browser ticket, never general signer management.
func (a *App) nostrDecision(ctx context.Context, c sol.Call) (any, error) {
	return a.ownerOperation(ctx, c, true)
}

func (a *App) ownerOperation(ctx context.Context, c sol.Call, popup bool) (any, error) {
	var in ownerInput
	if !a.localHuman(c) || len(c.Args) > 16384 || c.Decode(&in) != nil {
		return nil, denied
	}
	if in.Grant != "" && !popup {
		return nil, denied
	}
	if in.Retry != "" && (!popup || in.Op != "approve" || !retryToken.MatchString(in.Retry)) {
		return nil, denied
	}
	if popup {
		if in.Op != "approve" && in.Op != "deny" {
			return nil, denied
		}
		a.mu.Lock()
		p := a.signer.pending
		match := p != nil && p.popup && p.Token == in.Token && (in.Retry == "" || p.Method == "get_public_key") && in.grantFits(p)
		a.mu.Unlock()
		if !match {
			return nil, denied
		}
		in.popup = true
	}
	if err := a.fresh(ctx); err != nil {
		return nil, denied
	}
	st, epoch, err := a.stateGen()
	if err != nil {
		return nil, err
	}
	if in.Op == "review" || in.Op == "identities" {
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.st != st {
			return nil, denied
		}
		if in.Op == "identities" {
			return a.review().Keys, nil
		}
		return a.review(), nil
	}
	if in.Op == "deny" {
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.st != st || a.signer.pending == nil || a.signer.pending.popup != popup || a.signer.pending.Token != in.Token {
			return nil, denied
		}
		if popup && a.signer.pending.Method == "get_public_key" {
			delete(a.signer.rules, [2]string{a.signer.pending.Client, loginRetry})
		}
		if popup && in.Remember {
			a.signer.remember(a.signer.pending, "", a.now())
		}
		a.signer.cancelPending()
		return true, nil
	}
	if in.Proof != "" {
		if !popup || in.Op != "approve" || in.Password != "" || keyName(in.Key) == "" || a.cfg.ManagedApproval == nil {
			return nil, denied
		}
		mode := "once"
		if in.Remember {
			mode = "pin"
		} else if in.Grant != "" {
			mode = in.Grant
		}
		message := "solcrypt.approve.v1|" + in.Token + "|" + in.Key + "|" + mode + "|" + in.Retry
		if !a.cfg.ManagedApproval(message, in.Proof) {
			return nil, denied
		}
		out, err := a.approve(ctx, st, nil, in)
		if !a.stillUnlocked(epoch) {
			return nil, errLocked()
		}
		return out, err
	}
	if in.Password == "" {
		return nil, denied
	}
	vk, ring, err := a.checkPassword(ctx, in.Password)
	if err != nil {
		return nil, denied
	}
	defer clear(vk)
	a.mu.Lock()
	valid := a.st == st && a.kid == ring.ID
	a.mu.Unlock()
	if !valid {
		return nil, denied
	}
	out, err := a.manageSigner(ctx, st, vk, in)
	if !a.stillUnlocked(epoch) {
		return nil, errLocked()
	}
	return out, err
}

func (a *App) manageSigner(ctx context.Context, st *vault.State, vk []byte, in ownerInput) (any, error) {
	switch in.Op {
	case "create", "restore":
		var k *btcec.PrivateKey
		var err error
		if in.Op == "restore" {
			data, e := vault.OpenExport([]byte(in.Backup), in.Passphrase, vault.MinIter)
			if e != nil {
				return nil, denied
			}
			defer clear(data)
			const marker = "solcrypt/nostr/v1\x00"
			if len(data) != len(marker)+32 || string(data[:len(marker)]) != marker {
				return nil, denied
			}
			k, err = scalar(data[len(marker):])
		} else {
			k, err = btcec.NewPrivateKey()
		}
		if err != nil {
			return nil, denied
		}
		defer k.Zero()
		id := public(k)
		raw := k.Serialize()
		defer clear(raw)
		nonce := vault.RandomBytes(12)
		blob, err := vault.Seal(vk, nonce, raw, "solcrypt/nostr/v1/"+id.Hex)
		if err != nil {
			return nil, denied
		}
		name := keyName(id.Hex)
		if st.SignerRecord(name) != "" {
			return nil, denied
		}
		return id, a.saveSigner(ctx, st, name, base64.StdEncoding.EncodeToString(append(nonce, blob...)))
	case "backup":
		if utf8.RuneCountInString(in.Passphrase) < 12 || in.Passphrase == in.Password {
			return nil, denied
		}
		k, err := readKey(st, vk, in.Key)
		if err != nil {
			return nil, denied
		}
		defer k.Zero()
		raw := k.Serialize()
		defer clear(raw)
		data := append([]byte("solcrypt/nostr/v1\x00"), raw...)
		defer clear(data)
		return vault.SealExport(in.Passphrase, data, vault.DefaultIter)
	case "bunker":
		return a.startBunker(st, relayURL)
	case "stop":
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.st != st || a.signer.remote == nil {
			return nil, denied
		}
		a.signer.cancelClient(a.signer.remote.client)
		return true, nil
	case "forget":
		a.mu.Lock()
		defer a.mu.Unlock()
		k := [2]string{in.Client, in.Key}
		if _, ok := a.signer.rules[k]; !ok || a.st != st {
			return nil, denied
		}
		delete(a.signer.rules, k)
		if in.Key == "get_public_key" {
			delete(a.signer.rules, [2]string{in.Client, loginRetry})
		}
		if p := a.signer.pending; p != nil && p.popup && p.Client == in.Client && p.scope() == in.Key {
			a.signer.cancelPending()
		}
		return true, nil
	case "revoke":
		if !validClient(in.Client) {
			return nil, denied
		}
		if !a.beginRevoke(st, in.Client) {
			return nil, denied
		}
		// Do not reopen the session on an append error. The caller gets an
		// error and can retry, while the temporary refusal lasts until lock.
		if err := a.saveSigner(ctx, st, blockName(in.Client), in.Client); err != nil {
			return nil, err
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.st != st || st.SignerRecord(blockName(in.Client)) != in.Client {
			return nil, denied
		}
		delete(a.signer.blocking, in.Client)
		return true, nil
	case "approve":
		return a.approve(ctx, st, vk, in)
	}
	return nil, denied
}

func (a *App) beginRevoke(st *vault.State, client string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.st != st || st == nil {
		return false
	}
	if a.signer.blocking == nil {
		a.signer.blocking = map[string]bool{}
	}
	a.signer.blocking[client] = true
	a.signer.cancelClient(client)
	return true
}

// Bind encryption to the same unlocked state that passed reauthentication.
func (a *App) saveSigner(ctx context.Context, st *vault.State, name, value string) error {
	ops := st.PutSignerRecord(name, value)
	a.mu.Lock()
	if a.st != st {
		a.mu.Unlock()
		return denied
	}
	entries, err := vault.EncryptOps(a.vk, a.kid, ops)
	a.mu.Unlock()
	if err != nil || len(entries) != 1 {
		return denied
	}
	if _, err = a.api.Append(ctx, FeedVault, entries[0]); err != nil {
		return denied
	}
	return a.pull(ctx, a.addr(FeedVault))
}

type reviewState struct {
	V         int `json:",omitempty"`
	Rules     []signerRule
	Preferred string
	Recent    []string
	Remote    string
	Listening bool
	Keys      []identity
	Blocked   []string
	Pending   *request
}

func (a *App) review() reviewState {
	r := reviewState{Pending: a.signer.pending}
	a.signer.prune(a.now())
	for _, rule := range a.signer.rules {
		r.Rules = append(r.Rules, rule)
	}
	if r.Pending != nil && r.Pending.popup {
		r.Pending = nil
	}
	for c := range a.signer.recent {
		if a.st.SignerRecord(blockName(c)) == "" {
			r.Recent = append(r.Recent, c)
		}
	}
	if b := a.signer.remote; b != nil {
		r.Remote = b.client
		r.Listening = true
	}
	for _, name := range a.st.Keys() {
		if strings.HasPrefix(name, "s.nk.") {
			raw, e := base64.RawURLEncoding.DecodeString(name[5:])
			if e != nil || len(raw) != 32 {
				continue
			}
			npub, _ := bech32.EncodeFromBase256("npub", raw)
			r.Keys = append(r.Keys, identity{hex.EncodeToString(raw), npub})
		} else if strings.HasPrefix(name, "s.nb.") {
			r.Blocked = append(r.Blocked, a.st.SignerRecord(name[3:]))
		}
	}
	return r
}

const requestTTL = 60 * time.Second
