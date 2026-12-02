// Package termutil provides cross-platform no-echo terminal passphrase prompts
// and confirmation retry loops.
package termutil

import (
	"bytes"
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
)

// PasswordReader reads a secret byte slice without terminal echo.
type PasswordReader func() ([]byte, error)

// DefaultPasswordReader returns a cross-platform PasswordReader bound to os.Stdin.
func DefaultPasswordReader() PasswordReader {
	return func() ([]byte, error) {
		return term.ReadPassword(int(os.Stdin.Fd()))
	}
}

// ReadPhrase prints prompt to w and reads a secret phrase using read.
func ReadPhrase(w io.Writer, prompt string, read PasswordReader) ([]byte, error) {
	if read == nil {
		read = DefaultPasswordReader()
	}
	if prompt != "" && w != nil {
		_, _ = fmt.Fprint(w, prompt+" ")
	}
	phrase, err := read()
	if w != nil {
		_, _ = fmt.Fprintln(w)
	}
	if err != nil {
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
