package dialog

import (
	"bytes"
	"context"
	"errors"
	"fmt"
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

func (z *zenityPrompter) Password(title, prompt string) ([]byte, error) {
	pw, err := zenity.Entry(prompt, zenity.Title(title), zenity.HideText())
	if err != nil {
		return nil, mapZenityErr(err)
	}
	return []byte(pw), nil
}

func (z *zenityPrompter) ConfirmPassword(title, prompt string) ([]byte, error) {
	for range 3 {
		first, err := z.Password(title, prompt)
		if err != nil {
			return nil, err
		}
		if len(first) == 0 {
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
		_ = z.NotifyError(title, "Passphrases do not match. Please try again.")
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
	dlg       zenity.ProgressDialog
	cancel    context.CancelFunc
	closeOnce sync.Once
}

func (h *zenityProgressHandle) SetPercent(pct int) error {
	pct = max(0, min(100, pct))
	return mapZenityErr(h.dlg.Value(pct))
}

func (h *zenityProgressHandle) SetText(text string) error {
	return mapZenityErr(h.dlg.Text(text))
}

func (h *zenityProgressHandle) Close() error {
	var err error
	h.closeOnce.Do(func() {
		h.cancel()
		err = h.dlg.Close()
	})
	return err
}

func (z *zenityPrompter) StartProgress(parent context.Context, title, text string) (context.Context, ProgressHandle, context.CancelFunc, error) {
	dlg, err := zenity.Progress(
		zenity.Title(title),
		zenity.MaxValue(100),
	)
	if err != nil {
		return nil, nil, nil, mapZenityErr(err)
	}
	_ = dlg.Text(text)

	ctx, cancel := context.WithCancel(parent)
	// Bridge UI Cancel clicks and parent context cancellation in both directions
	// without leaking the watcher goroutine when Close() is called.
	go func() {
		select {
		case <-dlg.Done():
			cancel()
		case <-ctx.Done():
			_ = dlg.Close()
		}
	}()

	handle := &zenityProgressHandle{
		dlg:    dlg,
		cancel: cancel,
	}
	return ctx, handle, cancel, nil
}

func (z *zenityPrompter) NotifyInfo(title, message string) error {
	return mapZenityErr(zenity.Info(message, zenity.Title(title)))
}

func (z *zenityPrompter) NotifyError(title, message string) error {
	return mapZenityErr(zenity.Error(message, zenity.Title(title)))
}
