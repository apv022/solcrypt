package nativehost

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// register is a desktop command only. Never expose it through Sol or host
// messaging: a vault page may be served by a different computer.
func register(args []string, out io.Writer) error {
	bin, err := hostBinary(installOptions{})
	if err != nil {
		return err
	}
	return registerAt(args, out, bin)
}

func registerAt(args []string, out io.Writer, bin string) error {
	if runtime.GOOS != "linux" || len(args) != 1 {
		return errors.New("usage on Linux: solcrypt-native register brave|chromium|chrome")
	}
	for _, key := range []string{"SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY", "SOL_API", "SOL_APP_TOKEN", "SOL_TOKEN"} {
		if os.Getenv(key) != "" {
			return errors.New("run in a local desktop terminal with the local Sol session")
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	switch args[0] {
	case "brave", "chromium", "chrome":
	default:
		return errors.New("choose brave, chromium or chrome")
	}
	var chosen target
	for _, t := range targets("linux", home) {
		if strings.ToLower(t.Browser) == args[0] {
			chosen = t
			break
		}
	}
	if chosen.Dir == "" {
		return errors.New("choose brave, chromium or chrome")
	}
	if info, err := os.Stat(chosen.Probe); err != nil || !info.IsDir() {
		return errors.New("browser profile missing: open the browser on this Linux desktop first")
	}
	path := filepath.Join(chosen.Dir, hostName+".json")
	data := manifestJSON(false, bin, []string{devChromeID}, "")
	if current, err := os.ReadFile(path); err == nil {
		if !bytes.Equal(current, data) {
			return errors.New("different registration already exists, left unchanged. Use Test connection in extension options")
		}
		fmt.Fprintln(out, "Already registered for", chosen.Browser, "— use Test connection in extension options.")
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	// Verify the connection the browser will use before writing anything.
	// Never repoint another browser's existing configuration.
	cfg, err := configPath()
	if err != nil {
		return err
	}
	solBin, err := findSol(config{})
	if err != nil || !filepath.IsAbs(solBin) || !isExec(solBin) {
		return errors.New("start Sol locally and put sol on PATH")
	}
	local := config{SolBin: solBin, SolDir: os.Getenv("SOL_DIR")}
	if local.SolDir != "" && !filepath.IsAbs(local.SolDir) {
		return errors.New("SOL_DIR must be absolute")
	}
	b, err := os.ReadFile(cfg)
	missing := errors.Is(err, os.ErrNotExist)
	if err == nil {
		var old config
		if json.Unmarshal(b, &old) != nil || old.SolDir != local.SolDir || old.SolBin != local.SolBin {
			return errors.New("existing helper settings differ, left unchanged. Check SOL_DIR and SOL_BIN")
		}
	} else if !missing {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	reply, failure := (&solRunner{cfg: local}).run(ctx, "solcrypt.status", []byte("{}"))
	var status struct{ Initialized bool }
	if failure != nil || json.Unmarshal(reply, &status) != nil || !status.Initialized {
		return errors.New("existing local vault unavailable. Connect this desktop to your existing vault first")
	}
	if missing {
		b, _ := json.MarshalIndent(local, "", "  ")
		if err := createRegistration(cfg, append(b, '\n')); err != nil {
			return err
		}
	}
	if err := createRegistration(path, data); err != nil {
		return err
	}
	fmt.Fprintln(out, "Registered for", chosen.Browser, "— restart the browser and use Test connection in extension options.")
	return nil
}

// Publish a complete file only if the destination is still absent.
func createRegistration(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".register-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Link(f.Name(), path)
}
