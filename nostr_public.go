package solcrypt

import (
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strings"

	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

// Only public hints. Never connect to a supplied relay or grant relay authority.
var relayHint = regexp.MustCompile(`^wss://([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?[.])+[a-z]{2,63}(/[a-zA-Z0-9._~/-]*)?$`)

func publicListOK(n note) bool {
	if n.Content != "" && !(n.Kind == 3 && n.Content == "{}") {
		return false
	}
	client := false
	seen := map[string]bool{}
	for _, t := range n.Tags {
		if len(t) < 2 || seen[t[1]] {
			return false
		}
		seen[t[1]] = true
		if t[0] == "client" && !client && len(t) == 2 && (t[1] == "Amethyst" || t[1] == "Primal Web") {
			client = true
			continue
		}
		if n.Kind == 3 {
			if t[0] != "p" || len(t) > 4 || keyName(t[1]) == "" || len(t) > 2 && t[2] != "" && !relayHint.MatchString(t[2]) || len(t) == 4 && (len(t[3]) > 128 || strings.Contains(t[3], "\n")) {
				return false
			}
		} else if t[0] != "r" || len(t) > 3 || !relayHint.MatchString(t[1]) || len(t) == 3 && t[2] != "read" && t[2] != "write" {
			return false
		}
	}
	return n.Kind == 3 || len(seen) > 1 || len(seen) == 1 && !client
}

// Only repost a complete, authenticated public note. Verify author, event,
// and original signature before displaying any attribution to the owner.
func repostOK(n note) bool {
	var post note
	raw := n.Content
	if !fields(raw, "id", "pubkey", "created_at", "kind", "tags", "content", "sig") || json.Unmarshal([]byte(raw), &post) != nil || post.Kind != 1 || post.Created <= 0 || post.Created > n.Created+30 || post.Tags == nil || len(post.Tags) > 32 || post.Content == "" || !visible(post.Content) || keyName(post.Pub) == "" || len(post.Sig) != 128 || strings.ToLower(post.Sig) != post.Sig {
		return false
	}
	for _, t := range post.Tags {
		if len(t) == 0 || len(t) > 8 || t[0] == "-" {
			return false
		}
		for _, s := range t {
			if s == "" || len(s) > 512 || !visible(s) {
				return false
			}
		}
	}
	seen := map[string]bool{}
	for _, t := range n.Tags {
		if len(t) < 2 || seen[t[0]] {
			return false
		}
		seen[t[0]] = true
		switch t[0] {
		case "p":
			if len(t) > 3 || t[1] != post.Pub || len(t) == 3 && !relayHint.MatchString(t[2]) {
				return false
			}
		case "e":
			// Primal omits the NIP-18 retrieval location entirely.
			// Require the complete verified original regardless of any hint.
			if len(t) > 4 || t[1] != post.ID || len(t) >= 3 && !relayHint.MatchString(t[2]) || len(t) == 4 && t[3] != post.Pub {
				return false
			}
		case "k":
			if len(t) != 2 || t[1] != "1" {
				return false
			}
		case "client":
			if len(t) != 2 || t[1] != "Amethyst" && t[1] != "Primal Web" {
				return false
			}
		default:
			return false
		}
	}
	h := post.digest()
	if !seen["p"] || !seen["e"] || post.ID != hex.EncodeToString(h[:]) {
		return false
	}
	pub, _ := hex.DecodeString(post.Pub)
	key, e := schnorr.ParsePubKey(pub)
	if e != nil {
		return false
	}
	b, e := hex.DecodeString(post.Sig)
	if e != nil {
		return false
	}
	sig, e := schnorr.ParseSignature(b)
	return e == nil && sig.Verify(h[:], key)
}
