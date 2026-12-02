package main

import (
	"context"
	"os"
	"os/signal"

	"github.com/rrivera/celo/desktop/dialog"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	ui := dialog.NewZenityPrompter()
	if err := RunMenuAction(ctx, os.Args[1:], ui); err != nil {
		if !isCanceled(err) {
			_ = ui.NotifyError("Celo", err.Error())
		}
		os.Exit(1)
	}
}
