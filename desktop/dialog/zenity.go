package dialog

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/ncruces/zenity"
)

// zenityPrompter implements Prompter using github.com/ncruces/zenity
// (native Win32 dialogs on Windows; zero CGo).
type zenityPrompter struct{}

// NewZenityPrompter returns a Prompter backed by zero-CGo native OS dialogs.
func NewZenityPrompter() Prompter {
	return &zenityPrompter{}
}

// mapZenityErr normalizes zenity.ErrCanceled to dialog.ErrCanceled so callers
// do not depend on the underlying dialog package.
func mapZenityErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, zenity.ErrCanceled) {
		return ErrCanceled
	}
	return err
}

// sanitizeProgressText strips line breaks and NUL bytes so filenames cannot
// inject commands into Unix zenity --progress stdin streams.
func sanitizeProgressText(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == '\x00' {
			return ' '
		}
		return r
	}, s)
}

// Password prompts for a hidden passphrase. Note that ncruces/zenity returns an
// immutable Go string, so callers wiping the returned byte slice still cannot
// zero the upstream string allocation until garbage collection.
func (z *zenityPrompter) Password(title, prompt string) ([]byte, error) {
	pw, err := zenity.Entry(prompt, zenity.Title(title), zenity.HideText())
	if err != nil {
		return nil, mapZenityErr(err)
	}
	return []byte(pw), nil
}

func (z *zenityPrompter) ConfirmPassword(title, prompt string) ([]byte, error) {
	var lastErr error
	for range 3 {
		first, err := z.Password(title, prompt)
		if err != nil {
			return nil, err
		}
		if len(first) == 0 {
			lastErr = errors.New("empty passphrase is not allowed")
			_ = z.NotifyError(title, "Empty passphrase is not allowed.")
			continue
		}
		second, err := z.Password(title, "Confirm passphrase:")
		if err != nil {
			clear(first)
			return nil, err
		}
		if bytes.Equal(first, second) {
			clear(second)
			return first, nil
		}
		clear(first)
		clear(second)
		lastErr = errors.New("passphrases did not match")
		_ = z.NotifyError(title, "Passphrases do not match. Please try again.")
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errors.New("passphrases did not match")
}

func (z *zenityPrompter) SelectKeyFile(title string) (string, error) {
	path, err := zenity.SelectFile(
		zenity.Title(title),
		zenity.FileFilters{
			{Name: "Celo Keyfiles", Patterns: []string{"*.key", "*"}},
		},
	)
	if err != nil {
		return "", mapZenityErr(err)
	}
	return path, nil
}

func (z *zenityPrompter) ChooseCredentialMethod(title string) (Method, error) {
	choice, err := zenity.List(
		"Select credential type:",
		[]string{"Passphrase", "Keyfile"},
		zenity.Title(title),
		zenity.DefaultItems("Passphrase"),
	)
	if err != nil {
		return 0, mapZenityErr(err)
	}
	if choice == "Keyfile" {
		return MethodKeyFile, nil
	}
	return MethodPassphrase, nil
}

func (z *zenityPrompter) ConfirmOverwrite(path string) (bool, error) {
	err := zenity.Question(
		fmt.Sprintf("Destination already exists:\n%s\n\nOverwrite it?", path),
		zenity.Title("Celo — Overwrite File?"),
		zenity.OKLabel("Overwrite"),
		zenity.CancelLabel("Skip"),
		zenity.DefaultCancel(),
	)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, zenity.ErrCanceled) {
		return false, nil
	}
	return false, err
}

// zenityProgressHandle wraps a zenity.ProgressDialog with idempotent Close
// semantics and cancels the associated context when dismissed.
type zenityProgressHandle struct {
	// dlg is the underlying zenity progress dialog handle.
	dlg zenity.ProgressDialog
	// cancel cancels the context tied to this progress dialog.
	cancel context.CancelFunc
	// closeDlg memoizes a single synchronized call to dlg.Close across Close and
	// the context watcher goroutine.
	closeDlg func() error
}

func (h *zenityProgressHandle) SetPercent(pct int) error {
	pct = max(0, min(100, pct))
	return mapZenityErr(h.dlg.Value(pct))
}

func (h *zenityProgressHandle) SetText(text string) error {
	return mapZenityErr(h.dlg.Text(sanitizeProgressText(text)))
}

func (h *zenityProgressHandle) Close() error {
	h.cancel()
	return h.closeDlg()
}

func (z *zenityPrompter) StartProgress(parent context.Context, title, text string) (context.Context, ProgressHandle, context.CancelFunc, error) {
	dlg, err := zenity.Progress(
		zenity.Title(title),
		zenity.MaxValue(100),
	)
	if err != nil {
		return nil, nil, nil, mapZenityErr(err)
	}
	_ = dlg.Text(sanitizeProgressText(text))

	ctx, cancel := context.WithCancel(parent)
	closeDlg := sync.OnceValue(dlg.Close)

	// Bridge UI Cancel clicks and parent context cancellation in both directions
	// without leaking the watcher goroutine or double-closing dlg.
	go func() {
		select {
		case <-dlg.Done():
			cancel()
		case <-ctx.Done():
			_ = closeDlg()
		}
	}()

	handle := &zenityProgressHandle{
		dlg:      dlg,
		cancel:   cancel,
		closeDlg: closeDlg,
	}
	return ctx, handle, cancel, nil
}

func (z *zenityPrompter) NotifyInfo(title, message string) error {
	return mapZenityErr(zenity.Info(message, zenity.Title(title)))
}

func (z *zenityPrompter) NotifyError(title, message string) error {
	return mapZenityErr(zenity.Error(message, zenity.Title(title)))
}
