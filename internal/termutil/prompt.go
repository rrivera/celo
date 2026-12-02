// Package termutil provides cross-platform no-echo terminal passphrase prompts
// and confirmation retry loops.
package termutil

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/term"
)

var (
	// ErrPhraseEmpty indicates an empty passphrase was entered.
	ErrPhraseEmpty = errors.New("empty phrase is not allowed")
	// ErrPhraseMismatch indicates passphrase confirmation did not match.
	ErrPhraseMismatch = errors.New("phrases do not match")
	// ErrNoTerminal indicates no interactive terminal is available for a passphrase prompt.
	ErrNoTerminal = errors.New("interactive passphrase prompt requires a terminal (use -key, CELO_KEY_FILE, or -phrase-env)")
)

// PasswordReader reads a secret byte slice without terminal echo.
type PasswordReader func() ([]byte, error)

// readResult carries the outcome of a blocking terminal ReadPassword call.
type readResult struct {
	// data holds the raw password bytes returned by term.ReadPassword.
	data []byte
	// err holds any terminal read error.
	err error
}

// ContextPasswordReader returns a cross-platform PasswordReader that reads
// from stdin or the controlling terminal (/dev/tty or CONIN$) and restores
// terminal echo immediately if ctx is canceled (for example, on Ctrl+C or SIGTERM).
func ContextPasswordReader(ctx context.Context) PasswordReader {
	return func() ([]byte, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		fd := int(os.Stdin.Fd())
		var ttyFile *os.File
		if !term.IsTerminal(fd) {
			f, err := openControllingTTY()
			if err != nil {
				return nil, err
			}
			ttyFile = f
			fd = int(f.Fd())
			if !term.IsTerminal(fd) {
				_ = f.Close()
				return nil, ErrNoTerminal
			}
		}

		oldState, stateErr := term.GetState(fd)
		resCh := make(chan readResult, 1)
		go func() {
			data, err := term.ReadPassword(fd)
			if ctx.Err() != nil {
				clear(data)
				if stateErr == nil {
					_ = term.Restore(fd, oldState)
				}
				if ttyFile != nil {
					_ = ttyFile.Close()
				}
				return
			}
			resCh <- readResult{data: data, err: err}
		}()

		select {
		case <-ctx.Done():
			if stateErr == nil {
				_ = term.Restore(fd, oldState)
			}
			if ttyFile != nil {
				_ = ttyFile.Close()
			}
			return nil, ctx.Err()
		case res := <-resCh:
			if ttyFile != nil {
				_ = ttyFile.Close()
			}
			if res.err != nil {
				clear(res.data)
				return nil, res.err
			}
			return res.data, nil
		}
	}
}

// DefaultPasswordReader returns a cross-platform PasswordReader bound to os.Stdin
// or the controlling terminal.
func DefaultPasswordReader() PasswordReader {
	return ContextPasswordReader(context.Background())
}

// ReadPhrase prints prompt to w and reads a secret phrase using read, wiping
// any partial bytes if read fails.
func ReadPhrase(w io.Writer, prompt string, read PasswordReader) ([]byte, error) {
	if read == nil {
		read = DefaultPasswordReader()
	}
	if prompt != "" && w != nil {
		_, _ = fmt.Fprint(w, prompt+" ")
	}
	phrase, err := read()
	if w != nil && !errors.Is(err, ErrNoTerminal) {
		_, _ = fmt.Fprintln(w)
	}
	if err != nil {
		clear(phrase)
		return nil, err
	}
	if len(phrase) == 0 {
		return nil, ErrPhraseEmpty
	}
	return phrase, nil
}

// ReadAndConfirmPhrase prompts for a passphrase and confirmation up to retries
// attempts, zeroing failed attempts in memory. Passing retries == 0 allows
// unlimited retries.
func ReadAndConfirmPhrase(w io.Writer, retries uint32, read PasswordReader) ([]byte, error) {
	if read == nil {
		read = DefaultPasswordReader()
	}
	for attempt := uint32(1); retries == 0 || attempt <= retries; attempt++ {
		first, err := ReadPhrase(w, "Enter Phrase:", read)
		if errors.Is(err, ErrPhraseEmpty) {
			if retries == 0 || attempt < retries {
				if w != nil {
					_, _ = fmt.Fprintln(w, "Empty phrase is not allowed, please try again.")
				}
				continue
			}
			return nil, ErrPhraseEmpty
		}
		if err != nil {
			return nil, err
		}

		second, err := ReadPhrase(w, "Confirm Phrase:", read)
		if err != nil && !errors.Is(err, ErrPhraseEmpty) {
			clear(first)
			return nil, err
		}

		if bytes.Equal(first, second) {
			clear(second)
			return first, nil
		}
		clear(first)
		clear(second)

		if retries == 0 || attempt < retries {
			if w != nil {
				_, _ = fmt.Fprintln(w, "Phrases do not match, please try again.")
			}
			continue
		}
		return nil, ErrPhraseMismatch
	}
	return nil, ErrPhraseMismatch
}
