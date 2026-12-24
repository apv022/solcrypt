package solcrypt

import (
	"bytes"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io/fs"
	"sync"

	"github.com/apv022/sol/sdk/go/sol"
	"github.com/apv022/solcrypt/internal/browserzip"
)

// Ship only browser runtime files. There is no fetch of mutable "latest"
// assets, no user-supplied path and no route to the desktop installer.
//
//go:embed extension/*.js extension/manifest.json extension/icons extension/lib extension/offscreen extension/options extension/popup extension/ui
var extensionFS embed.FS

// The optional fallback contains just the helper sources. No executables
// from the server filesystem, install scripts, or network dependencies.
//
//go:embed internal/nativehost/host.go internal/nativehost/install.go internal/nativehost/main.go internal/nativehost/register.go internal/nativehost/sol.go
var helperFS embed.FS

type extensionDownload struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
	Data    string `json:"data"`
}

var bundledExtension = sync.OnceValues(func() (extensionDownload, error) {
	src, err := fs.Sub(extensionFS, "extension")
	if err != nil {
		return extensionDownload{}, err
	}
	return extensionArchive(src, ManifestJSON)
})

func extensionArchive(src fs.FS, app []byte) (extensionDownload, error) {
	var manifest struct{ Version, Key string }
	var release struct{ Version string }
	raw, err := fs.ReadFile(src, "manifest.json")
	if err != nil {
		return extensionDownload{}, err
	}
	if json.Unmarshal(raw, &manifest) != nil || json.Unmarshal(app, &release) != nil || manifest.Version == "" || release.Version != manifest.Version {
		return extensionDownload{}, fmt.Errorf("extension version mismatch")
	}
	if id, err := browserzip.IDFromKey(manifest.Key); err != nil || id != browserzip.ChromeID {
		return extensionDownload{}, fmt.Errorf("unexpected extension identity")
	}
	files, err := browserzip.Files(src)
	if err != nil {
		return extensionDownload{}, err
	}
	data, err := browserzip.Pack(src, files, raw)
	if err != nil {
		return extensionDownload{}, err
	}
	return download(manifest.Version, data), nil
}

func download(version string, data []byte) extensionDownload {
	return extensionDownload{version, fmt.Sprintf("%x", sha256.Sum256(data)), base64.StdEncoding.EncodeToString(data)}
}

func (a *App) browserExtension(_ context.Context, c sol.Call) (any, error) {
	var in struct {
		Helper bool `json:"helper_source"`
	}
	if err := decode(c, &in); err != nil {
		return nil, err
	}
	result, err := bundledExtension()
	if err != nil {
		return nil, sol.Errorf("unavailable", "matching extension unavailable")
	}
	if !in.Helper {
		return result, nil
	}
	src, err := fs.Sub(helperFS, "internal/nativehost")
	if err != nil {
		return nil, err
	}
	files, err := browserzip.Files(src)
	if err != nil {
		return nil, err
	}
	data, err := browserzip.WithHeader(helperSource{src}, files, "go.mod", []byte("module solcrypt-native\n\ngo 1.27.5\n"))
	if err != nil {
		return nil, err
	}
	return download(result.Version, data), nil
}

// DesktopExtension returns only the identity-checked archive embedded in this
// executable. The local desktop updater has no URL or caller-provided payload.
func DesktopExtension() (string, string, []byte, error) {
	d, err := bundledExtension()
	if err != nil {
		return "", "", nil, err
	}
	b, err := base64.StdEncoding.DecodeString(d.Data)
	return d.Version, d.SHA256, b, err
}

// Preserve the standalone, dependency-free source download after extracting
// the shared host package. The CLI wrapper normally supplies the build version.
type helperSource struct{ fs.FS }

func (h helperSource) ReadFile(name string) ([]byte, error) {
	b, err := fs.ReadFile(h.FS, name)
	if err != nil {
		return nil, err
	}
	b = bytes.Replace(b, []byte("package nativehost"), []byte("package main"), 1)
	if name == "main.go" {
		b = append(b, []byte("\nfunc main() { Main(version) }\n")...)
	}
	return b, nil
}
