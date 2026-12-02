package main

import (
	"errors"
	"fmt"
	"io"

	"github.com/rrivera/celo"
	"github.com/rrivera/celo/internal/termutil"
)

// credFlags groups CLI flags that select how credentials are sourced.
type credFlags struct {
	keyPath   string
	phrase    bool
	phraseEnv string
	noConfirm bool
}

// validateExclusive rejects conflicting combinations of -key with -phrase or -phrase-env.
func (f credFlags) validateExclusive() error {
	if f.keyPath != "" && (f.phrase || f.phraseEnv != "") {
		return errors.New("flags -key and -phrase/-phrase-env are mutually exclusive")
	}
	return nil
}

// resolveEncryptCredential selects the encryption credential using the precedence:
// -phrase-env > -phrase > -key > CELO_KEY_FILE > interactive passphrase prompt.
func resolveEncryptCredential(cf credFlags, env func(string) string, w io.Writer, readPass termutil.PasswordReader) (celo.Credential, error) {
	if err := cf.validateExclusive(); err != nil {
		return celo.Credential{}, err
	}
	if cf.phraseEnv != "" {
		val := env(cf.phraseEnv)
		if val == "" {
			return celo.Credential{}, fmt.Errorf("environment variable %s is empty", cf.phraseEnv)
		}
		return celo.FromPhrase([]byte(val))
	}
	if cf.phrase {
		return readInteractivePhrase(w, !cf.noConfirm, readPass)
	}
	if cf.keyPath != "" {
		return celo.FromKeyFile(cf.keyPath)
	}
	if envKey := env("CELO_KEY_FILE"); envKey != "" {
		return celo.FromKeyFile(envKey)
	}
	return readInteractivePhrase(w, !cf.noConfirm, readPass)
}

// resolveObfuscateCredential selects the obfuscation credential. Unlike encrypt,
// obfuscation defaults to keyless even when CELO_KEY_FILE is set unless a keyed
// flag (-key, -phrase, or -phrase-env) is passed explicitly.
func resolveObfuscateCredential(cf credFlags, env func(string) string, w io.Writer, readPass termutil.PasswordReader) (celo.Credential, error) {
	if err := cf.validateExclusive(); err != nil {
		return celo.Credential{}, err
	}
	if cf.phraseEnv != "" {
		val := env(cf.phraseEnv)
		if val == "" {
			return celo.Credential{}, fmt.Errorf("environment variable %s is empty", cf.phraseEnv)
		}
		return celo.FromPhrase([]byte(val))
	}
	if cf.phrase {
		return readInteractivePhrase(w, !cf.noConfirm, readPass)
	}
	if cf.keyPath != "" {
		return celo.FromKeyFile(cf.keyPath)
	}
	// Obfuscate defaults to keyless even if CELO_KEY_FILE is set in the environment.
	return celo.Keyless(), nil
}

// resolveModeCredential resolves a credential for a specific detected KeyMode
// (used during decrypt and unobfuscate batch pre-scanning).
func resolveModeCredential(mode celo.KeyMode, cf credFlags, env func(string) string, w io.Writer, readPass termutil.PasswordReader) (celo.Credential, error) {
	switch mode {
	case celo.KeyModeKeyless:
		return celo.Keyless(), nil
	case celo.KeyModePhrase:
		if cf.keyPath != "" {
			return celo.Credential{}, fmt.Errorf("%w: file requires passphrase, but -key was specified", celo.ErrKeyModeMismatch)
		}
		if cf.phraseEnv != "" {
			val := env(cf.phraseEnv)
			if val == "" {
				return celo.Credential{}, fmt.Errorf("environment variable %s is empty", cf.phraseEnv)
			}
			return celo.FromPhrase([]byte(val))
		}
		return readInteractivePhrase(w, false, readPass)
	case celo.KeyModeKeyFile:
		if cf.phrase || cf.phraseEnv != "" {
			return celo.Credential{}, fmt.Errorf("%w: file requires keyfile, but -phrase/-phrase-env was specified", celo.ErrKeyModeMismatch)
		}
		kp := cf.keyPath
		if kp == "" {
			kp = env("CELO_KEY_FILE")
		}
		if kp == "" {
			return celo.Credential{}, fmt.Errorf("%w: keyfile required (pass -key or set CELO_KEY_FILE)", celo.ErrMissingCredential)
		}
		return celo.FromKeyFile(kp)
	default:
		return celo.Credential{}, fmt.Errorf("%w: unsupported key mode %s", celo.ErrCorruptHeader, mode)
	}
}

// readInteractivePhrase prompts for a passphrase (with optional 3-try
// confirmation) and zeroes the temporary input buffer after constructing the Credential.
func readInteractivePhrase(w io.Writer, confirm bool, readPass termutil.PasswordReader) (celo.Credential, error) {
	var (
		raw []byte
		err error
	)
	if confirm {
		raw, err = termutil.ReadAndConfirmPhrase(w, 3, readPass)
	} else {
		raw, err = termutil.ReadPhrase(w, "Enter Phrase:", readPass)
	}
	if err != nil {
		return celo.Credential{}, err
	}
	defer clear(raw)
	return celo.FromPhrase(raw)
}
