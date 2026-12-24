package nativehost

import (
	"io"
	"os"
)

// RegisterChannel authorizes only the known fixed local browser entry point.
// The caller verifies the owner-only alias to the installed signed executable.
func RegisterChannel(browser, alias string) error {
	return registerAt([]string{browser}, io.Discard, alias, true)
}

// ServeChannel runs the same framed vault host as the standalone CLI. No
// installation commands or updater messages are accepted in this mode.
func ServeChannel(build string) error {
	version = build
	return newHost(loadConfig()).serve(os.Stdin, os.Stdout)
}
