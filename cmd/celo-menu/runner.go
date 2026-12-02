package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/rrivera/celo"
	"github.com/rrivera/celo/desktop/dialog"
	"github.com/rrivera/celo/internal/fileio"
)

const maxPopupErrors = 10

// errAlreadyNotified signals to main that a batch error dialog was already
// displayed so main exits non-zero without showing a duplicate popup.
var errAlreadyNotified = errors.New("batch completed with errors")

func isCanceled(err error) bool {
	return errors.Is(err, dialog.ErrCanceled) || errors.Is(err, context.Canceled)
}

// formatPopupErrors joins up to maxPopupErrors lines for a modal error dialog
// so large batches do not overflow the screen.
func formatPopupErrors(errs []string) string {
	if len(errs) <= maxPopupErrors {
		return strings.Join(errs, "\n")
	}
	shown := append([]string(nil), errs[:maxPopupErrors]...)
	shown = append(shown, fmt.Sprintf("...and %d more error(s)", len(errs)-maxPopupErrors))
	return strings.Join(shown, "\n")
}

// RunMenuAction executes a right-click context menu action using native dialogs.
// User cancellations (dialog.ErrCanceled / context.Canceled) abort cleanly and
// return nil without displaying an error popup.
func RunMenuAction(ctx context.Context, args []string, ui dialog.Prompter) error {
	if len(args) == 1 && (args[0] == "version" || args[0] == "-version") {
		return ui.NotifyInfo("Celo", "celo-menu "+version)
	}
	if len(args) < 2 {
		return errors.New("usage: celo-menu <encrypt|decrypt|obfuscate|unobfuscate> [-rm-source] <file...>")
	}

	action := args[0]
	fs := flag.NewFlagSet(action, flag.ContinueOnError)
	var removeSource bool
	fs.BoolVar(&removeSource, "rm-source", false, "Delete source file after operation")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}

	rawFiles := fs.Args()
	if len(rawFiles) == 0 {
		return nil
	}

	actionKey := action
	if removeSource {
		actionKey += "-rm"
	}
	files, isPrimary, err := coalescePlatform(ctx, actionKey, rawFiles)
	if err != nil {
		return err
	}
	if !isPrimary || len(files) == 0 {
		return nil
	}

	switch action {
	case "encrypt":
		return menuEncrypt(ctx, files, removeSource, ui)
	case "decrypt":
		return menuDecrypt(ctx, files, removeSource, ui)
	case "obfuscate":
		return menuObfuscate(ctx, files, ui)
	case "unobfuscate":
		return menuUnobfuscate(ctx, files, ui)
	default:
		return fmt.Errorf("unknown menu action: %s", action)
	}
}

// checkOverwriteInteractive checks whether dst already exists and, if so, asks
// the user via ui.ConfirmOverwrite whether to overwrite or skip the file.
func checkOverwriteInteractive(src, dst string, ui dialog.Prompter) (proceed bool, overwrite bool, err error) {
	if filepath.Clean(src) == filepath.Clean(dst) {
		return true, true, nil
	}
	if _, statErr := os.Lstat(dst); statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return true, false, nil
		}
		return false, false, statErr
	}
	ok, err := ui.ConfirmOverwrite(dst)
	if err != nil {
		return false, false, err
	}
	return ok, ok, nil
}

// totalFileSizes sums the byte lengths of all regular files in paths for batch progress tracking.
func totalFileSizes(paths []string) int64 {
	var total int64
	for _, p := range paths {
		if fi, err := os.Lstat(p); err == nil && fi.Mode().IsRegular() {
			total += fi.Size()
		}
	}
	return total
}

// menuEncrypt prompts for a passphrase or keyfile, streams all files through
// celo.EncryptFile with a cancellable progress dialog, and summarizes the batch.
func menuEncrypt(ctx context.Context, files []string, removeSource bool, ui dialog.Prompter) error {
	method, err := ui.ChooseCredentialMethod("Celo — Encrypt")
	if err != nil {
		if isCanceled(err) {
			return nil
		}
		return err
	}

	var cred celo.Credential
	switch method {
	case dialog.MethodKeyFile:
		kp, err := ui.SelectKeyFile("Celo — Select Keyfile")
		if err != nil {
			if isCanceled(err) {
				return nil
			}
			return err
		}
		cred, err = celo.FromKeyFile(kp)
		if err != nil {
			return err
		}
	default:
		pw, err := ui.ConfirmPassword("Celo — Encrypt", "Enter passphrase:")
		if err != nil {
			if isCanceled(err) {
				return nil
			}
			return err
		}
		defer clear(pw)
		cred, err = celo.FromPhrase(pw)
		if err != nil {
			return err
		}
	}
	defer cred.Wipe()

	totalBytes := totalFileSizes(files)
	progCtx, prog, cancel, err := ui.StartProgress(ctx, "Celo — Encrypting", "Preparing...")
	if err != nil {
		if isCanceled(err) {
			return nil
		}
		return err
	}
	defer func() {
		cancel()
		_ = prog.Close()
	}()

	var (
		completed int
		skipped   int
		errs      []string
		baseBytes int64
		lastPct   = -1
	)

	for _, f := range files {
		if progCtx.Err() != nil {
			return nil
		}
		fi, _ := os.Lstat(f)
		var fSize int64
		if fi != nil && fi.Mode().IsRegular() {
			fSize = fi.Size()
		}

		dst := fileio.OutputPathForAddExt(f, celo.DefaultEncryptExt)
		proceed, overwrite, err := checkOverwriteInteractive(f, dst, ui)
		if err != nil {
			if isCanceled(err) {
				return nil
			}
			errs = append(errs, fmt.Sprintf("%s: %v", filepath.Base(f), err))
			baseBytes += fSize
			continue
		}
		if !proceed {
			skipped++
			baseBytes += fSize
			continue
		}

		_ = prog.SetText("Encrypting " + filepath.Base(f) + "...")
		_, err = celo.EncryptFile(progCtx, f, cred, celo.FileOptions{
			Overwrite:    overwrite,
			RemoveSource: removeSource,
			OnProgress: func(processed, _ int64) {
				if totalBytes > 0 {
					pct := int(((baseBytes + processed) * 100) / totalBytes)
					if pct != lastPct {
						lastPct = pct
						_ = prog.SetPercent(pct)
					}
				}
			},
		})
		baseBytes += fSize
		if err != nil {
			if isCanceled(err) {
				return nil
			}
			errs = append(errs, fmt.Sprintf("%s: %v", filepath.Base(f), err))
			continue
		}
		completed++
	}

	_ = prog.SetPercent(100)
	_ = prog.Close()

	if len(errs) > 0 {
		_ = ui.NotifyError("Celo — Encrypt Errors", formatPopupErrors(errs))
		return errAlreadyNotified
	}
	if completed > 0 {
		_ = ui.NotifyInfo("Celo", fmt.Sprintf("Encrypted %d file(s) (%d skipped).", completed, skipped))
	}
	return nil
}

// menuDecrypt pre-scans CELO v2 headers across files, prompts once per detected
// KeyMode, and decrypts all valid files with a cancellable progress dialog.
func menuDecrypt(ctx context.Context, files []string, removeSource bool, ui dialog.Prompter) error {
	modes := make(map[string]celo.KeyMode, len(files))
	needed := make(map[celo.KeyMode]bool)
	var valid []string
	var errs []string

	for _, f := range files {
		hdr, err := celo.PeekEncryptHeader(f)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", filepath.Base(f), err))
			continue
		}
		modes[f] = hdr.KeyMode
		needed[hdr.KeyMode] = true
		valid = append(valid, f)
	}

	creds := make(map[celo.KeyMode]celo.Credential, len(needed))
	defer func() {
		for k, c := range creds {
			c.Wipe()
			delete(creds, k)
		}
	}()

	for _, m := range []celo.KeyMode{celo.KeyModeKeyFile, celo.KeyModePhrase} {
		if !needed[m] {
			continue
		}
		c, err := promptForMode("Celo — Decrypt", m, ui)
		if err != nil {
			if isCanceled(err) {
				return nil
			}
			return err
		}
		creds[m] = c
	}

	if len(valid) == 0 {
		if len(errs) > 0 {
			_ = ui.NotifyError("Celo — Decrypt Errors", formatPopupErrors(errs))
			return errAlreadyNotified
		}
		return nil
	}

	totalBytes := totalFileSizes(valid)
	progCtx, prog, cancel, err := ui.StartProgress(ctx, "Celo — Decrypting", "Preparing...")
	if err != nil {
		if isCanceled(err) {
			return nil
		}
		return err
	}
	defer func() {
		cancel()
		_ = prog.Close()
	}()

	var (
		completed int
		skipped   int
		baseBytes int64
		lastPct   = -1
	)

	for _, f := range valid {
		if progCtx.Err() != nil {
			return nil
		}
		fi, _ := os.Lstat(f)
		var fSize int64
		if fi != nil && fi.Mode().IsRegular() {
			fSize = fi.Size()
		}

		dst := fileio.OutputPathForStripExt(f, celo.DefaultEncryptExt)
		proceed, overwrite, err := checkOverwriteInteractive(f, dst, ui)
		if err != nil {
			if isCanceled(err) {
				return nil
			}
			errs = append(errs, fmt.Sprintf("%s: %v", filepath.Base(f), err))
			baseBytes += fSize
			continue
		}
		if !proceed {
			skipped++
			baseBytes += fSize
			continue
		}

		_ = prog.SetText("Decrypting " + filepath.Base(f) + "...")
		_, err = celo.DecryptFile(progCtx, f, creds[modes[f]], celo.FileOptions{
			Overwrite:    overwrite,
			RemoveSource: removeSource,
			OnProgress: func(processed, _ int64) {
				if totalBytes > 0 {
					pct := int(((baseBytes + processed) * 100) / totalBytes)
					if pct != lastPct {
						lastPct = pct
						_ = prog.SetPercent(pct)
					}
				}
			},
		})
		baseBytes += fSize
		if err != nil {
			if isCanceled(err) {
				return nil
			}
			errs = append(errs, fmt.Sprintf("%s: %v", filepath.Base(f), err))
			continue
		}
		completed++
	}

	_ = prog.SetPercent(100)
	_ = prog.Close()

	if len(errs) > 0 {
		_ = ui.NotifyError("Celo — Decrypt Errors", formatPopupErrors(errs))
		return errAlreadyNotified
	}
	if completed > 0 {
		_ = ui.NotifyInfo("Celo", fmt.Sprintf("Decrypted %d file(s) (%d skipped).", completed, skipped))
	}
	return nil
}

// menuObfuscate runs keyless in-place sparse obfuscation on files, confirming
// any destination overwrite conflicts via native dialogs.
func menuObfuscate(ctx context.Context, files []string, ui dialog.Prompter) error {
	var (
		completed int
		skipped   int
		errs      []string
	)
	for _, f := range files {
		if ctx.Err() != nil {
			return nil
		}
		dst := fileio.OutputPathForAddExt(f, celo.DefaultObfuscateExt)
		proceed, overwrite, err := checkOverwriteInteractive(f, dst, ui)
		if err != nil {
			if isCanceled(err) {
				return nil
			}
			errs = append(errs, fmt.Sprintf("%s: %v", filepath.Base(f), err))
			continue
		}
		if !proceed {
			skipped++
			continue
		}
		if _, err := celo.ObfuscateFile(ctx, f, celo.Keyless(), celo.ObfuscateOptions{Overwrite: overwrite}); err != nil {
			if isCanceled(err) {
				return nil
			}
			errs = append(errs, fmt.Sprintf("%s: %v", filepath.Base(f), err))
			continue
		}
		completed++
	}
	if len(errs) > 0 {
		_ = ui.NotifyError("Celo — Obfuscate Errors", formatPopupErrors(errs))
		return errAlreadyNotified
	}
	if completed > 0 {
		_ = ui.NotifyInfo("Celo", fmt.Sprintf("Obfuscated %d file(s) (%d skipped).", completed, skipped))
	}
	return nil
}

// menuUnobfuscate pre-scans CLOB v2 footers across files, runs keyless items
// silently, prompts once per keyed mode present, and restores files in-place.
func menuUnobfuscate(ctx context.Context, files []string, ui dialog.Prompter) error {
	modes := make(map[string]celo.KeyMode, len(files))
	needed := make(map[celo.KeyMode]bool)
	var valid []string
	var errs []string

	for _, f := range files {
		if ctx.Err() != nil {
			return nil
		}
		ftr, err := celo.PeekObfuscateFooter(f)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", filepath.Base(f), err))
			continue
		}
		modes[f] = ftr.KeyMode
		needed[ftr.KeyMode] = true
		valid = append(valid, f)
	}

	creds := make(map[celo.KeyMode]celo.Credential, len(needed))
	defer func() {
		for k, c := range creds {
			c.Wipe()
			delete(creds, k)
		}
	}()

	for _, m := range []celo.KeyMode{celo.KeyModeKeyless, celo.KeyModeKeyFile, celo.KeyModePhrase} {
		if !needed[m] {
			continue
		}
		c, err := promptForMode("Celo — Unobfuscate", m, ui)
		if err != nil {
			if isCanceled(err) {
				return nil
			}
			return err
		}
		creds[m] = c
	}

	var (
		completed int
		skipped   int
	)
	for _, f := range valid {
		if ctx.Err() != nil {
			return nil
		}
		dst := fileio.OutputPathForStripExt(f, celo.DefaultObfuscateExt)
		proceed, overwrite, err := checkOverwriteInteractive(f, dst, ui)
		if err != nil {
			if isCanceled(err) {
				return nil
			}
			errs = append(errs, fmt.Sprintf("%s: %v", filepath.Base(f), err))
			continue
		}
		if !proceed {
			skipped++
			continue
		}
		if _, err := celo.UnobfuscateFile(ctx, f, creds[modes[f]], celo.ObfuscateOptions{Overwrite: overwrite}); err != nil {
			if isCanceled(err) {
				return nil
			}
			errs = append(errs, fmt.Sprintf("%s: %v", filepath.Base(f), err))
			continue
		}
		completed++
	}
	if len(errs) > 0 {
		_ = ui.NotifyError("Celo — Unobfuscate Errors", formatPopupErrors(errs))
		return errAlreadyNotified
	}
	if completed > 0 {
		_ = ui.NotifyInfo("Celo", fmt.Sprintf("Unobfuscated %d file(s) (%d skipped).", completed, skipped))
	}
	return nil
}

// promptForMode acquires a Credential matching mode via the appropriate native dialog.
func promptForMode(title string, mode celo.KeyMode, ui dialog.Prompter) (celo.Credential, error) {
	switch mode {
	case celo.KeyModeKeyless:
		return celo.Keyless(), nil
	case celo.KeyModePhrase:
		pw, err := ui.Password(title, "Enter passphrase:")
		if err != nil {
			return celo.Credential{}, err
		}
		defer clear(pw)
		return celo.FromPhrase(pw)
	case celo.KeyModeKeyFile:
		kp, err := ui.SelectKeyFile(title + " — Select Keyfile")
		if err != nil {
			return celo.Credential{}, err
		}
		return celo.FromKeyFile(kp)
	default:
		return celo.Credential{}, fmt.Errorf("%w: unsupported key mode %s", celo.ErrCorruptHeader, mode)
	}
}
