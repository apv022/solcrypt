package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"github.com/apv022/solcrypt/internal/browserzip"
)

const marker = "solcrypt-managed.json"
const limit = 4 << 20

var refused = errors.New("extension check failed, no automatic repair")
var number = regexp.MustCompile(`^(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})$`)
var tokenRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

type files map[string][]byte

func digest(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }
func validManifest(b []byte, v string) bool {
	var m struct {
		Name, Version, Key string
		MV                 int `json:"manifest_version"`
	}
	if !number.MatchString(v) || json.Unmarshal(b, &m) != nil || m.MV != 3 || m.Version != v || m.Name != "SolCrypt" {
		return false
	}
	id, err := browserzip.IDFromKey(m.Key)
	return err == nil && id == browserzip.ChromeID
}

// Only the signed app supplies both bytes and digest. The browser cannot
// select a file, server, archive, hash, downgrade or destination.
func unpack(v, hash string, b []byte) (files, error) {
	if len(b) > limit || digest(b) != hash {
		return nil, refused
	}
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil || len(z.File) > 128 {
		return nil, refused
	}
	out := files{}
	left := int64(limit)
	for _, f := range z.File {
		p := f.Name
		if !fs.ValidPath(p) || !filepath.IsLocal(p) || strings.ContainsAny(p, "\\:\x00") || p == marker || strings.HasPrefix(p, ".") || strings.Contains(p, "/.") || !f.Mode().IsRegular() || f.UncompressedSize64 > uint64(left) || len(p) > 200 {
			return nil, refused
		}
		if _, dup := out[p]; dup {
			return nil, refused
		}
		r, err := f.Open()
		if err != nil {
			return nil, refused
		}
		data, err := io.ReadAll(io.LimitReader(r, left+1))
		r.Close()
		left -= int64(len(data))
		if err != nil || left < 0 {
			return nil, refused
		}
		out[p] = data
	}
	if !validManifest(out["manifest.json"], v) || len(out["options/options.js"]) == 0 || len(out["background.js"]) == 0 {
		return nil, refused
	}
	return out, nil
}

type receipt struct {
	Version, Token, Previous, Parent string
	Hashes                           map[string]string
}

func private(info fs.FileInfo, dir bool) bool {
	if info == nil || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
		return false
	}
	if dir {
		return info.IsDir() && info.Mode().Perm() == 0700
	}
	return info.Mode().IsRegular() && info.Mode().Perm() == 0600 && info.Sys().(*syscall.Stat_t).Nlink == 1
}

func readPrivate(p string, max int64) ([]byte, error) {
	i, err := os.Lstat(p)
	if err != nil || !private(i, false) || i.Size() > max {
		return nil, refused
	}
	b, err := os.ReadFile(p)
	if err != nil || int64(len(b)) != i.Size() {
		return nil, refused
	}
	return b, nil
}

// Check the entire tree, including extra files and directory symlinks.
// A rollback is bound to the previous receipt kept by this generation.
func inspect(dir string) (receipt, string, error) {
	var r receipt
	i, e := os.Lstat(dir)
	if e != nil || !private(i, true) {
		return r, "", refused
	}
	raw, e := readPrivate(filepath.Join(dir, marker), 65536)
	if e != nil || json.Unmarshal(raw, &r) != nil || !tokenRE.MatchString(r.Token) || len(r.Hashes) > 128 || r.Hashes["manifest.json"] == "" {
		return r, "", refused
	}
	n := 0
	left := int64(limit)
	e = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return refused
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return refused
		}
		if rel == marker {
			return nil
		}
		if d.IsDir() {
			i, err := d.Info()
			if err != nil || !private(i, true) {
				return refused
			}
			if rel != "." {
				for name := range r.Hashes {
					if strings.HasPrefix(name, rel+"/") {
						return nil
					}
				}
				return refused
			}
			return nil
		}
		if r.Hashes[rel] == "" {
			return refused
		}
		b, err := readPrivate(p, left)
		if err != nil || digest(b) != r.Hashes[rel] || rel == "manifest.json" && !validManifest(b, r.Version) {
			return refused
		}
		left -= int64(len(b))
		n++
		return nil
	})
	if e != nil || n != len(r.Hashes) {
		return r, "", refused
	}
	return r, digest(raw), nil
}

func matches(dir string, f files) bool {
	r, _, err := inspect(dir)
	if err != nil || len(r.Hashes) != len(f) {
		return false
	}
	for p, b := range f {
		if r.Hashes[p] != digest(b) {
			return false
		}
	}
	return true
}
