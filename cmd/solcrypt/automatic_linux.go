package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/apv022/solcrypt"
	"golang.org/x/sys/unix"
)

// Authority is bound to one exact inspected receipt. An explicit rollback,
// partial exchange or tamper therefore stops unattended updates.
func opted(root, hash string) bool {
	b, e := readPrivate(filepath.Join(root, "automatic"), 64)
	return e == nil && tokenRE.MatchString(hash) && string(b) == hash
}

func setAutomatic(root string, on bool) error {
	path := filepath.Join(root, "automatic")
	if _, e := os.Lstat(path); e == nil {
		if old, err := readPrivate(path, 64); err != nil || !tokenRE.Match(old) {
			return refused
		}
		if err := os.Remove(path); err != nil {
			return err
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	if !on {
		return nil
	}
	_, h, e := inspect(filepath.Join(root, "current"))
	if e != nil {
		return e
	}
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	_, e = f.WriteString(h)
	closeErr := f.Close()
	if e != nil {
		return e
	}
	return closeErr
}

func refreshManaged(root, v string, f files) error {
	info, e := os.Lstat(root)
	if e != nil || !private(info, true) || !secureDir(root) {
		return refused
	}
	d, e := os.Open(root)
	if e != nil {
		return refused
	}
	defer d.Close()
	if unix.Flock(int(d.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		return refused
	}
	current := filepath.Join(root, "current")
	r, h, e := inspect(current)
	if e != nil || !opted(root, h) || !newer(v, r.Version) {
		return refused
	}
	if stage(root, v, f, h) != nil {
		return refused
	}
	return setAutomatic(root, true)
}

// Run only from the installed daemon child, before serving requests. No
// registration, network, profile lookup, vault action or caller input.
func refreshInstalled() {
	home, e := os.UserHomeDir()
	if e != nil || !secureDir(home) || os.Getuid() == 0 || os.Getuid() != os.Geteuid() || os.Getenv("SOL_APP_TOKEN") == "" || !strings.HasPrefix(os.Getenv("SOL_APP_LISTEN"), "unix://") {
		return
	}
	for _, k := range []string{"SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY", "SOL_AGENT", "SOL_AGENT_KEY", "SOL_TOKEN"} {
		if os.Getenv(k) != "" {
			return
		}
	}
	root := filepath.Join(home, managed)
	if _, e := os.Lstat(filepath.Join(root, "automatic")); e != nil {
		return
	}
	exe, e := os.Executable()
	if e != nil || !strings.HasSuffix(exe, "/apps/solcrypt/solcrypt") || !installedFile(exe, false) {
		return
	}
	dir := filepath.Dir(exe)
	daemon, e := os.Readlink("/proc/" + strconv.Itoa(os.Getppid()) + "/exe")
	if e != nil || filepath.Base(daemon) != "sol" || !installedFile(daemon, true) || !secureDir(dir) || !secureDir(filepath.Dir(dir)) || !secureDir(filepath.Dir(filepath.Dir(dir))) {
		return
	}
	alias, e := channelAlias(home, exe, false)
	if e != nil || alias == "" {
		return
	}
	v, h, b, e := solcrypt.DesktopExtension()
	if e != nil {
		return
	}
	f, e := unpack(v, h, b)
	if e == nil {
		_ = refreshManaged(root, v, f)
	}
}

// Read only public build details from the same fixed, private folder.
func managedStatus() string {
	home, e := os.UserHomeDir()
	if e != nil || !secureDir(home) {
		return ""
	}
	root := filepath.Join(home, managed)
	info, e := os.Lstat(root)
	if e != nil || !private(info, true) || !secureDir(root) {
		return ""
	}
	r, h, e := inspect(filepath.Join(root, "current"))
	if e != nil || !number.MatchString(r.Version) {
		return "invalid"
	}
	mode := "off"
	if opted(root, h) {
		mode = "on"
	}
	return r.Version + " " + mode
}

func init() { managedApproval = verifyManagedApproval }

// Only the extension bundle matching this installed app can use the private
// managed receipt. It is not web accessible. Never accept a path or key from
// the caller, nor pass the receipt itself through an action.
func verifyManagedApproval(message, proof string) bool {
	home, err := os.UserHomeDir()
	if err != nil || !secureDir(home) || !tokenRE.MatchString(proof) {
		return false
	}
	root := filepath.Join(home, managed)
	info, err := os.Lstat(root)
	if err != nil || !private(info, true) || !secureDir(root) {
		return false
	}
	dir := filepath.Join(root, "current")
	v, h, b, err := solcrypt.DesktopExtension()
	if err != nil {
		return false
	}
	f, err := unpack(v, h, b)
	if err != nil {
		return false
	}
	r, hash, err := inspect(dir)
	if err != nil || r.Version != v || !matches(dir, f) {
		return false
	}
	if _, after, err := inspect(dir); err != nil || after != hash {
		return false
	}
	mac := hmac.New(sha256.New, []byte(r.Token))
	mac.Write([]byte(message))
	got, _ := hex.DecodeString(proof)
	return hmac.Equal(mac.Sum(nil), got)
}
