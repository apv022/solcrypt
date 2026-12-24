// Command raypass is the SolCrypt app as Sol runs it: it reads SOL_API and SOL_APP_TOKEN (the
// daemon's API and this app's token) and serves the UI and actions on SOL_APP_LISTEN. Install it
// with `sol app install <dir>` (see README.md); it is not meant to be started by hand.
package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/apv022/sol/sdk/go/sol"
	"github.com/apv022/solcrypt"
)

var dialogAvailable func() bool
var prepare func(context.Context, string, func() bool) (string, error)
var folderStatus func() string
var refreshExtension func()
var managedApproval func(string, string) bool
var desktop func([]string) error

func main() {
	log.SetFlags(0)
	log.SetPrefix("solcrypt: ")
	if desktop != nil && len(os.Args) > 1 {
		if err := desktop(os.Args[1:]); err != nil {
			log.Fatal(err)
		}
		return
	}
	api, err := sol.FromEnv()
	if err != nil {
		log.Fatal(err)
	}
	if refreshExtension != nil {
		refreshExtension()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// Logs carry no secrets: the app never passes vault content or request bodies to Logf.
	app := solcrypt.New(api, solcrypt.Config{Logf: log.Printf, Desktop: prepare, DialogAvailable: dialogAvailable, ManagedStatus: folderStatus, ManagedApproval: managedApproval})
	if err := app.Run(ctx); err != nil {
		log.Fatal(err)
	}
}
