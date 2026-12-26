package solcrypt

import (
	"encoding/json"
	"os"
	"slices"
	"testing"

	"github.com/apv022/sol/sdk/go/sol"
)

// The Android registration is deliberately narrower than the desktop app.
// Pin the public release identities independently of the packaged manifests.
func TestUpdateDeclarations(t *testing.T) {
	want := sol.UpdateSource{Method: "github-channel", Repository: "apv022/solcrypt", Publisher: "jomidbuxucdsuiiajcjndfat3zi5fxs6rx3yf6b76dqn62ogt5nq", Format: "sol-app"}
	desktop, err := sol.ParseManifest(ManifestJSON)
	if err != nil {
		t.Fatal(err)
	}
	if desktop.ID != "solcrypt" || desktop.Exec != "solcrypt" || desktop.Updates == nil || *desktop.Updates != want || !slices.Equal(desktop.Scopes, []string{"feeds", "actions", "raypass-v1"}) || desktop.PairedUI {
		t.Fatal("desktop identity, permissions or channel changed")
	}
	data, err := os.ReadFile("android/connect.json")
	if err != nil {
		t.Fatal(err)
	}
	var mobile sol.Manifest
	if err = json.Unmarshal(data, &mobile); err != nil {
		t.Fatal(err)
	}
	want.Format = "apk"
	want.Package = "app.solcrypt"
	want.Cert = "84c184c00d42e72dd26558a2f5c4e157860aab232004ca710aa043306cb07260"
	if mobile.ID != desktop.ID || mobile.Name != desktop.Name || mobile.Updates == nil || *mobile.Updates != want ||
		!slices.Equal(mobile.Scopes, []string{"feeds", "raypass-v1"}) || mobile.PairedUI || mobile.UI != "" || len(mobile.Actions)+len(mobile.Folders)+len(mobile.Reads)+len(mobile.Android) != 0 {
		t.Fatal("Android identity, permissions or channel changed")
	}
	// Sol supplies the verified calling package. SolCrypt supplies versionName.
	mobile.Exec, mobile.Version = "external:android:"+want.Package, desktop.Version
	if err := mobile.Validate(); err != nil {
		t.Fatal(err)
	}
	mobile.Exec = "external:android:app.other"
	if mobile.Validate() == nil {
		t.Fatal("accepted a different package")
	}
}
