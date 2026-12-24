package solcrypt

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/apv022/sol/sdk/go/sol"
)

// TestManifestMarksSecrets checks that Sol is told which action arguments and outputs are
// secrets (API.md §8–9), so an agent's call waiting for approval never puts a password, seed,
// key or decrypted item into Sol's inbox on disk.
func TestManifestMarksSecrets(t *testing.T) {
	m, err := sol.ParseManifest(ManifestJSON)
	if err != nil {
		t.Fatal(err)
	}
	secretArgs := map[string][]string{
		"solcrypt.desktop_extension": {"ticket", "password"},
		"solcrypt.nostr":             {"password", "passphrase", "backup", "key", "token", "client"},
		"solcrypt.nostr_decision":    {"password", "token", "key", "proof", "retry"},
		"solcrypt.nostr_request":     {"origin", "event", "id"},
		"solcrypt.setup":             {"password"},
		"solcrypt.unlock":            {"password"},
		"solcrypt.change_password":   {"old", "new"},
		"solcrypt.recover":           {"password", "keyring"},
		"solcrypt.export":            {"password"},
		"solcrypt.import":            {"data", "password"},
		"solcrypt.save_login":        {"pass"},
		"solcrypt.add":               {"pass", "totp", "notes", "fields", "seed", "privkey", "passphrase", "number", "cvv", "history"},
		"solcrypt.update":            {"pass", "totp", "notes", "fields", "seed", "privkey", "passphrase", "number", "cvv", "history"},
	}
	for name, keys := range secretArgs {
		a, ok := m.Action(name)
		if !ok {
			t.Fatalf("%s missing", name)
		}
		args := map[string]any{}
		for _, k := range keys {
			args[k] = "s3cr3t-" + k
		}
		raw, _ := json.Marshal(args)
		red, _ := a.Input.Redact(raw)
		if strings.Contains(string(red), "s3cr3t") {
			t.Errorf("%s: a secret survives redaction: %s", name, red)
		}
	}
	for _, name := range []string{"solcrypt.desktop_extension", "solcrypt.nostr", "solcrypt.nostr_request", "solcrypt.nostr_decision", "solcrypt.get", "solcrypt.fill", "solcrypt.totp", "solcrypt.export", "solcrypt.generate"} {
		if a, _ := m.Action(name); !a.OutputSecret {
			t.Errorf("%s: output not marked output_secret", name)
		}
	}
	// update must still accept null to clear a secret field.
	a, _ := m.Action("solcrypt.update")
	if err := a.Input.Validate(json.RawMessage(`{"id":"0123456789abcdef","pass":null,"seed":"x"}`)); err != nil {
		t.Fatal(err)
	}
}
