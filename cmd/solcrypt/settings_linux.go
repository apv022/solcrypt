package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/apv022/solcrypt"
	"github.com/apv022/solcrypt/internal/nativehost"
	"golang.org/x/sys/unix"
)

func init() {
	prepare = prepareDesktop
	refreshExtension = refreshInstalled
	folderStatus = managedStatus
	dialogAvailable = func() bool { return dialogPath() != "" }
}

func dialogPath() string {
	for _, path := range []string{"/usr/bin/kdialog", "/usr/bin/zenity", "/usr/bin/xdg-open"} {
		if installedFile(path, true) {
			return path
		}
	}
	return ""
}

func desktopConsent(ctx context.Context, title, text string) bool {
	path := dialogPath()
	if path == "" {
		return false
	}
	if path == "/usr/bin/xdg-open" {
		return fileReview(ctx, title, text, func(file string) error { return launchReview(ctx, file) })
	}
	kde := path == "/usr/bin/kdialog"
	args := []string{"--question", "--default-cancel", "--title=" + title, "--text=" + text}
	if kde {
		// KDialog lacks --defaultno. Enter, Escape and window close must never approve.
		args = []string{"--title", title, "--radiolist", text, "deny", "Cancel", "on", "allow", "Approve once", "off"}
	}
	prompt := exec.CommandContext(ctx, path, args...)
	for _, k := range []string{"HOME", "DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "XAUTHORITY", "LANG"} {
		if val := os.Getenv(k); val != "" {
			prompt.Env = append(prompt.Env, k+"="+val)
		}
	}
	out, err := prompt.Output()
	return err == nil && (!kde || string(out) == "allow\n")
}

func installedFile(path string, system bool) bool {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0111 == 0 || st.Mode().Perm()&0022 != 0 {
		return false
	}
	uid := st.Sys().(*syscall.Stat_t).Uid
	return uid == uint32(os.Getuid()) || system && uid == 0
}

// The daemon launches the installed app directly. Never search PATH for
// either executable or forward Sol credentials to the desktop or helper.
func prepareDesktop(ctx context.Context, browser string, active func() bool) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) || !secureDir(home) || os.Getuid() == 0 || os.Getuid() != os.Geteuid() ||
		!strings.HasPrefix(os.Getenv("SOL_APP_LISTEN"), "unix://") || os.Getenv("SOL_APP_TOKEN") == "" ||
		(os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "") {
		return "", solcrypt.DesktopStage("desktop_session")
	}
	for _, k := range []string{"SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY", "SOL_AGENT", "SOL_AGENT_KEY", "SOL_TOKEN", "XDG_CONFIG_HOME"} {
		if os.Getenv(k) != "" && !(k == "XDG_CONFIG_HOME" && os.Getenv(k) == filepath.Join(home, ".config")) {
			return "", solcrypt.DesktopStage("desktop_session")
		}
	}
	rel := map[string]string{"brave": "BraveSoftware/Brave-Browser", "chromium": "chromium"}[browser]
	if rel == "" {
		return "", solcrypt.DesktopStage("desktop_app")
	}
	exe, err := os.Executable()
	if err != nil || !strings.HasSuffix(exe, "/apps/solcrypt/solcrypt") || !installedFile(exe, false) {
		return "", solcrypt.DesktopStage("desktop_app")
	}
	dir := filepath.Dir(exe)
	base := filepath.Dir(filepath.Dir(dir))
	helper := filepath.Join(dir, "solcrypt-native")
	daemon, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", os.Getppid()))
	if err != nil || filepath.Base(daemon) != "sol" || !installedFile(daemon, true) ||
		!secureDir(dir) || !secureDir(filepath.Dir(dir)) || !secureDir(base) {
		return "", solcrypt.DesktopStage("desktop_app")
	}
	config := filepath.Join(home, ".config")
	profile := filepath.Join(config, rel)
	if !secureDir(config) || !secureDir(profile) || browser == "brave" && !secureDir(filepath.Dir(profile)) {
		return "", solcrypt.DesktopStage("desktop_profile")
	}
	for _, p := range []string{filepath.Join(config, "solcrypt"), filepath.Join(profile, "NativeMessagingHosts")} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) && !secureDir(p) {
			return "", solcrypt.DesktopStage("desktop_registration")
		}
	}
	for _, p := range []string{filepath.Join(config, "solcrypt", "native.json"), filepath.Join(profile, "NativeMessagingHosts", "app.solcrypt.native.json"), filepath.Join(profile, "NativeMessagingHosts", "app.solcrypt.channel.json")} {
		if st, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) && (err != nil || !st.Mode().IsRegular() || st.Size() > 8192 || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid())) {
			return "", solcrypt.DesktopStage("desktop_registration")
		}
	}
	v, h, b, err := solcrypt.DesktopExtension()
	if err != nil {
		return "", solcrypt.DesktopStage("desktop_bundle")
	}
	f, err := unpack(v, h, b)
	if err != nil {
		return "", solcrypt.DesktopStage("desktop_bundle")
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	text := "Prepare SolCrypt " + v + " for " + browser + " in your home folder and register its local vault and update helpers? A recognized older helper stays installed alongside the signed app helper. Only approve if you just clicked Install or update in SolCrypt Settings."
	automatic := solcrypt.AutomaticRequested(ctx)
	if automatic {
		if _, err := os.Lstat(helper); !errors.Is(err, os.ErrNotExist) {
			return "", solcrypt.DesktopStage("desktop_helper")
		}
		text += " Enable future automatic refresh of the shared managed folder from signed app upgrades until disabled. Brave or Chromium controls activation."
	} else {
		text += " Automatic folder refresh will be off."
	}
	if !active() || !desktopConsent(ctx, "SolCrypt extension", text) || !active() {
		return "", solcrypt.DesktopStage("desktop_consent")
	}
	root := filepath.Join(home, managed)
	if err := os.Mkdir(root, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return "", solcrypt.DesktopStage("desktop_permission")
	}
	st, err := os.Lstat(root)
	if err != nil || !private(st, true) {
		return "", solcrypt.DesktopStage("desktop_permission")
	}
	d, err := os.Open(root)
	if err != nil {
		return "", solcrypt.DesktopStage("desktop_permission")
	}
	defer d.Close()
	if unix.Flock(int(d.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		return "", solcrypt.DesktopStage("desktop_permission")
	}
	path := filepath.Join(root, "current")
	parent := ""
	change := true
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		entries, err := os.ReadDir(root)
		if err != nil || len(entries) != 0 {
			return "", solcrypt.DesktopStage("desktop_validation")
		}
	} else {
		r, hash, err := inspect(path)
		if err != nil {
			return "", solcrypt.DesktopStage("desktop_validation")
		}
		parent = hash
		change = newer(v, r.Version)
		if !change && (v != r.Version || !matches(path, f)) {
			return "", solcrypt.DesktopStage("desktop_validation")
		}
	}
	// Reuse the host's local status check and no-clobber registration.
	var cmd *exec.Cmd
	if _, err := os.Lstat(helper); errors.Is(err, os.ErrNotExist) {
		// The signed app-only channel includes the app executable and no
		// sibling helper. Register a second name for its built-in host.
		cmd = exec.CommandContext(ctx, exe, "browser-register-channel", browser)
	} else {
		if !installedFile(helper, false) {
			return "", solcrypt.DesktopStage("desktop_helper")
		}
		cmd = exec.CommandContext(ctx, helper, "register", browser)
	}
	cmd.Env = []string{"HOME=" + home, "SOL_BIN=" + daemon, "SOL_DIR=" + base}
	if !active() || cmd.Run() != nil || !active() || ctx.Err() != nil {
		return "", solcrypt.DesktopStage("desktop_registration")
	}
	if registerUpdate(home, browser, exe) != nil || !active() || ctx.Err() != nil {
		return "", solcrypt.DesktopStage("desktop_updater")
	}
	if change && stage(root, v, f, parent) != nil {
		return "", solcrypt.DesktopStage("desktop_permission")
	}
	if !active() || setAutomatic(root, automatic) != nil {
		return "", solcrypt.DesktopStage("desktop_permission")
	}
	return path, nil
}

// An owner-private alias selects native messaging by argv[0], keeping its
// protocol completely separate from the update-only host. Never copy code or
// replace an existing path. The alias follows signed app upgrades.
func channelAlias(home, exe string, create bool) (string, error) {
	dir := filepath.Join(home, ".config", "solcrypt")
	if !secureDir(home) || !secureDir(filepath.Dir(dir)) || !strings.HasSuffix(exe, "/apps/solcrypt/solcrypt") || !installedFile(exe, false) || !secureDir(filepath.Dir(exe)) {
		return "", refused
	}
	if create {
		if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return "", refused
		}
	}
	if !secureDir(dir) {
		return "", refused
	}
	alias := filepath.Join(dir, "solcrypt-native")
	if create {
		if err := os.Symlink(exe, alias); err != nil && !errors.Is(err, os.ErrExist) {
			return "", refused
		}
	}
	target, err := os.Readlink(alias)
	if err != nil || target != exe {
		return "", refused
	}
	return alias, nil
}

func channelHost(home, exe string, args []string) error {
	setup := len(args) == 2 && args[0] == "browser-register-channel" && (args[1] == "brave" || args[1] == "chromium")
	alias, err := channelAlias(home, exe, setup)
	if err != nil {
		return refused
	}
	if setup {
		return nativehost.RegisterChannel(args[1], alias)
	}
	if len(args) != 1 || args[0] != origin || os.Args[0] != alias {
		return refused
	}
	v, _, _, err := solcrypt.DesktopExtension()
	if err != nil {
		return refused
	}
	return nativehost.ServeChannel(v)
}
