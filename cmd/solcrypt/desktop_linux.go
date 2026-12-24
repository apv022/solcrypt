package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/apv022/solcrypt"
	"github.com/apv022/solcrypt/internal/browserzip"
	"golang.org/x/sys/unix"
	"strconv"
)

const origin = "chrome-extension://" + browserzip.ChromeID + "/"
const updater = "app.solcrypt.update"
const managed = ".solcrypt-extension"

func init() { desktop = runDesktop }

func local() bool {
	for _, k := range []string{"SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY", "SOL_API", "SOL_APP_TOKEN", "SOL_TOKEN", "SOL_AGENT_KEY", "SOL_AGENT", "SOL_APP_LISTEN"} {
		if os.Getenv(k) != "" {
			return false
		}
	}
	return os.Getuid() != 0 && os.Geteuid() == os.Getuid()
}

func terminal(word string) bool {
	if _, err := unix.IoctlGetTermios(0, unix.TCGETS); err != nil {
		return false
	}
	fmt.Printf("Type %s to confirm this local extension change: ", word)
	var s string
	_, err := fmt.Scanln(&s)
	return err == nil && s == word
}

func runDesktop(args []string) error {
	if !local() {
		return refused
	}
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) || !secureDir(home) {
		return refused
	}
	root := filepath.Join(home, managed)
	exe, err := os.Executable()
	if err != nil || filepath.Base(exe) != "solcrypt" || !strings.HasSuffix(exe, "/apps/solcrypt/solcrypt") || !secureDir(filepath.Dir(exe)) {
		return refused
	}
	st, err := os.Lstat(exe)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
		return refused
	}
	if filepath.Base(os.Args[0]) == "solcrypt-native" || len(args) > 0 && args[0] == "browser-register-channel" {
		return channelHost(home, exe, args)
	}
	v, h, b, err := solcrypt.DesktopExtension()
	if err != nil {
		return refused
	}
	f, err := unpack(v, h, b)
	if err != nil {
		return refused
	}
	setup := len(args) == 2 && args[0] == "browser-setup" && (args[1] == "brave" || args[1] == "chromium")
	rollback := len(args) == 1 && args[0] == "browser-rollback"
	if setup {
		fmt.Println("Register a separate update host for", args[1], "and prepare", filepath.Join(root, "current"), "from SolCrypt", v)
		if !terminal("SETUP") {
			return refused
		}
		if err := os.Mkdir(root, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return refused
		}
	} else if !rollback && (len(args) != 1 || args[0] != origin) {
		return refused
	}
	i, err := os.Lstat(root)
	if err != nil || !private(i, true) {
		return refused
	}
	d, err := os.Open(root)
	if err != nil {
		return refused
	}
	defer d.Close()
	if unix.Flock(int(d.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		return refused
	}
	current := filepath.Join(root, "current")
	if setup {
		if _, err := os.Lstat(current); errors.Is(err, os.ErrNotExist) {
			entries, err := os.ReadDir(root)
			if err != nil || len(entries) != 0 {
				return refused
			}
			if err = stage(root, v, f, ""); err != nil {
				return refused
			}
		} else if _, _, err := inspect(current); err != nil {
			return refused
		}
		if err := registerUpdate(home, args[1], exe); err != nil {
			return err
		}
		fmt.Println("Load unpacked once from", current, "then use Extension options → Update extension.")
		return nil
	}
	if rollback {
		if !terminal("ROLLBACK") {
			return refused
		}
		if err := restore(root); err != nil {
			return err
		}
		fmt.Println("Restored previous extension. Reload it in the browser.")
		return nil
	}
	return serveUpdate(os.Stdin, os.Stdout, root, v, f, confirm)
}

// Reject linked or writable-by-others setup paths. Never search profiles.
func secureDir(p string) bool {
	clean, err := filepath.EvalSymlinks(p)
	if err != nil || clean != p {
		return false
	}
	st, err := os.Lstat(p)
	return err == nil && st.IsDir() && st.Mode().Perm()&0022 == 0 && st.Sys().(*syscall.Stat_t).Uid == uint32(os.Getuid())
}

func registerUpdate(home, browser, exe string) error {
	rel := map[string]string{"brave": "BraveSoftware/Brave-Browser", "chromium": "chromium"}[browser]
	if rel == "" {
		return refused
	}
	p := home
	for _, part := range strings.Split(".config/"+rel, "/") {
		p = filepath.Join(p, part)
		if !secureDir(p) {
			return errors.New("open the selected browser locally first and check profile directory permissions")
		}
	}
	dir := filepath.Join(p, "NativeMessagingHosts")
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return refused
	}
	if !secureDir(dir) {
		return refused
	}
	data, _ := json.Marshal(map[string]any{"name": updater, "description": "SolCrypt local extension updates", "path": exe, "type": "stdio", "allowed_origins": []string{origin}})
	dest := filepath.Join(dir, updater+".json")
	if old, err := readPrivate(dest, 8192); err == nil && bytes.Equal(old, data) {
		return nil
	}
	tmp, err := os.CreateTemp(dir, ".solcrypt-update-")
	if err != nil {
		return refused
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	closed := tmp.Close()
	if err != nil || closed != nil || os.Link(tmp.Name(), dest) != nil {
		return errors.New("could not register updater, existing registrations are preserved")
	}
	return nil
}

func stage(root, v string, f files, parent string) error {
	current := filepath.Join(root, "current")
	var random [32]byte
	rand.Read(random[:])
	r := receipt{Version: v, Token: hex.EncodeToString(random[:]), Hashes: map[string]string{}, Parent: parent}
	name := "backup-" + r.Token
	tmp := filepath.Join(root, name)
	if os.Mkdir(tmp, 0700) != nil {
		return refused
	}
	// Never remove the exchanged directory. After success it is the rollback copy.
	committed := false
	defer func() {
		if !committed {
			os.RemoveAll(tmp)
		}
	}()
	for p, b := range f {
		dest := filepath.Join(tmp, p)
		if os.MkdirAll(filepath.Dir(dest), 0700) != nil || os.WriteFile(dest, b, 0600) != nil {
			return refused
		}
		r.Hashes[p] = digest(b)
	}
	if parent != "" {
		r.Previous = name
	}
	raw, _ := json.Marshal(r)
	if os.WriteFile(filepath.Join(tmp, marker), raw, 0600) != nil || !matches(tmp, f) {
		return refused
	}
	flags := uint(unix.RENAME_NOREPLACE)
	if parent != "" {
		_, h, err := inspect(current)
		if err != nil || h != parent {
			return refused
		}
		flags = unix.RENAME_EXCHANGE
	}
	if unix.Renameat2(unix.AT_FDCWD, tmp, unix.AT_FDCWD, current, flags) != nil {
		return refused
	}
	committed = true
	return nil
}

func restore(root string) error {
	current := filepath.Join(root, "current")
	r, _, err := inspect(current)
	if err != nil || r.Previous != "backup-"+r.Token || !tokenRE.MatchString(r.Parent) {
		return refused
	}
	old := filepath.Join(root, r.Previous)
	if _, hash, err := inspect(old); err != nil || hash != r.Parent {
		return refused
	}
	return unix.Renameat2(unix.AT_FDCWD, old, unix.AT_FDCWD, current, unix.RENAME_EXCHANGE)
}

func confirm(from, to string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	text := "Update the local SolCrypt browser extension from " + from + " to " + to + "? Only approve if you just clicked Update extension."
	if _, err := os.Stat("/usr/bin/zenity"); err == nil {
		return exec.CommandContext(ctx, "/usr/bin/zenity", "--question", "--default-cancel", "--title=SolCrypt update", "--text="+text).Run() == nil
	}
	return exec.CommandContext(ctx, "/usr/bin/kdialog", "--title", "SolCrypt update", "--yesno", text, "--defaultno").Run() == nil
}

// Chrome opens a fresh process for each direct Options request. One small
// fixed-length array, no vault, Sol client, arbitrary arguments or shell.
func serveUpdate(in io.Reader, out io.Writer, root, v string, f files, ask func(string, string) bool) error {
	var size uint32
	if binary.Read(in, binary.LittleEndian, &size) != nil || size > 512 {
		return refused
	}
	b := make([]byte, size)
	if _, err := io.ReadFull(in, b); err != nil {
		return refused
	}
	// Chrome requires a top-level object. One property with an ordered
	// array avoids any reliance on the browser's JSON member ordering.
	var request struct {
		Request [4]string `json:"request"`
	}
	if json.Unmarshal(b, &request) != nil {
		return refused
	}
	var compact bytes.Buffer
	canonical, _ := json.Marshal(request)
	if json.Compact(&compact, b) != nil || !bytes.Equal(compact.Bytes(), canonical) {
		return refused
	}
	q := request.Request
	if q[3] != v && q[3] != "" {
		return refused
	}
	current := filepath.Join(root, "current")
	r, h, err := inspect(current)
	if err != nil || r.Version != q[2] || r.Token != q[1] {
		return refused
	}
	status := "current"
	if newer(v, r.Version) {
		status = "available"
	} else if v != r.Version || !matches(current, f) {
		return refused
	}
	switch {
	case q[0] == "check" && q[3] == "":
	case q[0] == "apply" && q[3] == v && status == "available":
		if !ask(r.Version, v) {
			status = "cancelled"
		} else if stage(root, v, f, h) != nil {
			return refused
		} else {
			status = "installed"
		}
	default:
		return refused
	}
	result, _ := json.Marshal(map[string]string{"status": status, "version": v})
	if err := binary.Write(out, binary.LittleEndian, uint32(len(result))); err != nil {
		return err
	}
	_, err = out.Write(result)
	return err
}

func newer(a, b string) bool {
	if !number.MatchString(a) || !number.MatchString(b) {
		return false
	}
	parts := strings.Split(b, ".")
	for i, x := range strings.Split(a, ".") {
		l, _ := strconv.Atoi(x)
		r, _ := strconv.Atoi(parts[i])
		if l != r {
			return l > r
		}
	}
	return false
}
