// Command celo-menu is the Windows GUI-subsystem helper binary invoked by
// Windows Explorer's right-click Celo submenu. It coalesces multi-file Explorer
// launches over a per-user named pipe and drives native dialogs via desktop/dialog.
package main

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"syscall"

	"github.com/rrivera/celo/desktop/dialog"
)

// version is overridden at build time via -ldflags "-X main.version=...".
var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	ui := dialog.NewZenityPrompter()
	if err := RunMenuAction(ctx, os.Args[1:], ui); err != nil {
		if !isCanceled(err) && !errors.Is(err, errAlreadyNotified) {
			_ = ui.NotifyError("Celo", err.Error())
		}
		os.Exit(1)
	}
}
